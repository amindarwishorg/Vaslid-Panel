package agent

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"time"
)

// Minimal client for strongSwan's VICI protocol (the socket swanctl talks
// to), used only to receive SA events with their final byte counters.
//
// Why not `swanctl --monitor-sa`: swanctl prints through stdio, which is
// block-buffered on a pipe, and stdbuf cannot fix it on Ubuntu 24.04
// (libstdbuf.so is missing). Found on a real node: the final counters of a
// short session never reached the agent.
//
// Wire format: every packet is a 4 byte big-endian length followed by a type
// byte; named types carry a 1 byte length + name; messages are a sequence of
// elements (section start/end, key=value, list start/item/end).

// ViciSocket is charon's default VICI socket.
const ViciSocket = "/var/run/charon.vici"

const (
	viciCmdRequest    = 0
	viciCmdResponse   = 1
	viciCmdUnknown    = 2
	viciEventRegister = 3
	viciEventConfirm  = 5
	viciEventUnknown  = 6
	viciEvent         = 7

	viciSectionStart = 1
	viciSectionEnd   = 2
	viciKeyValue     = 3
	viciListStart    = 4
	viciListItem     = 5
	viciListEnd      = 6
)

// viciSAEvents are the events that carry SAs with counters.
var viciSAEvents = []string{"ike-updown", "child-updown", "ike-rekey", "child-rekey"}

// viciMsg is a decoded message: values are string, []string or viciMsg.
type viciMsg map[string]any

func (m viciMsg) str(k string) string {
	s, _ := m[k].(string)
	return s
}

func (m viciMsg) sec(k string) viciMsg {
	s, _ := m[k].(viciMsg)
	return s
}

func viciWrite(w io.Writer, typ byte, name string) error {
	pkt := []byte{typ}
	if name != "" {
		pkt = append(pkt, byte(len(name)))
		pkt = append(pkt, name...)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(pkt)))
	_, err := w.Write(append(hdr[:], pkt...))
	return err
}

// viciRead returns the next packet: type, name (named types) and body.
func viciRead(r io.Reader) (byte, string, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 4<<20 {
		return 0, "", nil, fmt.Errorf("vici: bad packet length %d", n)
	}
	pkt := make([]byte, n)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return 0, "", nil, err
	}
	typ, body := pkt[0], pkt[1:]
	name := ""
	if typ == viciCmdRequest || typ == viciEventRegister || typ == 4 || typ == viciEvent {
		if len(body) < 1 || len(body) < 1+int(body[0]) {
			return 0, "", nil, errors.New("vici: truncated name")
		}
		name, body = string(body[1:1+int(body[0])]), body[1+int(body[0]):]
	}
	return typ, name, body, nil
}

// viciDecode parses a message body.
func viciDecode(b []byte) (viciMsg, error) {
	root := viciMsg{}
	stack := []viciMsg{root}
	var list []string
	listName := ""
	inList := false
	name := func() (string, error) {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return "", errors.New("vici: truncated name")
		}
		s := string(b[1 : 1+int(b[0])])
		b = b[1+int(b[0]):]
		return s, nil
	}
	value := func() (string, error) {
		if len(b) < 2 {
			return "", errors.New("vici: truncated value")
		}
		l := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+l {
			return "", errors.New("vici: truncated value")
		}
		s := string(b[2 : 2+l])
		b = b[2+l:]
		return s, nil
	}
	for len(b) > 0 {
		t := b[0]
		b = b[1:]
		cur := stack[len(stack)-1]
		switch t {
		case viciSectionStart:
			n, err := name()
			if err != nil {
				return nil, err
			}
			s := viciMsg{}
			cur[n] = s
			stack = append(stack, s)
		case viciSectionEnd:
			if len(stack) == 1 {
				return nil, errors.New("vici: unbalanced section")
			}
			stack = stack[:len(stack)-1]
		case viciKeyValue:
			n, err := name()
			if err != nil {
				return nil, err
			}
			v, err := value()
			if err != nil {
				return nil, err
			}
			cur[n] = v
		case viciListStart:
			n, err := name()
			if err != nil {
				return nil, err
			}
			listName, list, inList = n, []string{}, true
		case viciListItem:
			v, err := value()
			if err != nil {
				return nil, err
			}
			if !inList {
				return nil, errors.New("vici: list item outside list")
			}
			list = append(list, v)
		case viciListEnd:
			cur[listName] = list
			inList = false
		default:
			return nil, fmt.Errorf("vici: unknown element %d", t)
		}
	}
	return root, nil
}

// viciSAs converts the SA sections of an event to IKESA values. child-rekey
// events nest the children under "old"/"new"; both carry counters.
func viciSAs(m viciMsg) []IKESA {
	var out []IKESA
	conns := make([]string, 0, len(m))
	for k := range m {
		conns = append(conns, k)
	}
	sort.Strings(conns)
	for _, conn := range conns {
		ike, ok := m[conn].(viciMsg)
		if !ok {
			continue
		}
		id, _ := strconv.Atoi(ike.str("uniqueid"))
		sa := IKESA{Conn: conn, ID: id, State: ike.str("state"), RemoteIP: ike.str("remote-host")}
		sa.Identity = ike.str("remote-eap-id")
		if sa.Identity == "" {
			sa.Identity = ike.str("remote-xauth-id")
		}
		if sa.Identity == "" {
			sa.Identity = ike.str("remote-id")
		}
		if v, ok := ike["remote-vips"].([]string); ok && len(v) > 0 {
			sa.VirtualIP = v[0]
		}
		var children []viciMsg
		for _, c := range ike.sec("child-sas") {
			cm, ok := c.(viciMsg)
			if !ok {
				continue
			}
			if cm.str("uniqueid") == "" { // child-rekey: {old: {...}, new: {...}}
				for _, sub := range []string{"old", "new"} {
					if s := cm.sec(sub); s != nil {
						children = append(children, s)
					}
				}
				continue
			}
			children = append(children, cm)
		}
		for _, cm := range children {
			cid, _ := strconv.Atoi(cm.str("uniqueid"))
			in, _ := strconv.ParseInt(cm.str("bytes-in"), 10, 64)
			outB, _ := strconv.ParseInt(cm.str("bytes-out"), 10, 64)
			sa.Children = append(sa.Children, ChildSA{ID: cid, State: cm.str("state"), SPIIn: cm.str("spi-in"), In: in, Out: outB})
		}
		out = append(out, sa)
	}
	return out
}

// viciWatch registers for SA events on conn and calls fn for each event
// until the connection fails.
func viciWatch(conn net.Conn, fn func([]IKESA)) error {
	r := bufio.NewReader(conn)
	for _, ev := range viciSAEvents {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := viciWrite(conn, viciEventRegister, ev); err != nil {
			return err
		}
		for {
			typ, _, _, err := viciRead(r)
			if err != nil {
				return err
			}
			if typ == viciEventConfirm {
				break
			}
			if typ == viciEventUnknown {
				return fmt.Errorf("vici: event %s unknown", ev)
			}
		}
	}
	conn.SetDeadline(time.Time{})
	for {
		typ, _, body, err := viciRead(r)
		if err != nil {
			return err
		}
		if typ != viciEvent {
			continue
		}
		m, err := viciDecode(body)
		if err != nil {
			return err
		}
		if sas := viciSAs(m); len(sas) > 0 {
			fn(sas)
		}
	}
}
