package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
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
		sa := IKESA{Conn: conn, ID: id, State: ike.str("state"), RemoteIP: ike.str("remote-host"), LocalIP: ike.str("local-host")}
		// users authenticate with EAP (IKEv2) or XAuth. charon omits the
		// EAP/XAuth identity when it equals the IKE ID, so on the user
		// connections (remote auth eap-mschapv2 / xauth) the IKE ID is then
		// the authenticated identity; elsewhere (L2TP's IPsec transport,
		// PSK only) the IKE ID is the client's choice and never an identity
		sa.Identity = ike.str("remote-eap-id")
		if sa.Identity == "" {
			sa.Identity = ike.str("remote-xauth-id")
		}
		if sa.Identity == "" && swanProto(conn) != "" {
			sa.Identity = ike.str("remote-id")
		}
		sa.Age, _ = strconv.ParseInt(ike.str("established"), 10, 64)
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

// viciCommand sends one command request with key=value arguments and returns
// the decoded response.
func viciCommand(conn net.Conn, cmd string, args map[string]string) (viciMsg, error) {
	m := make(map[string]any, len(args))
	for k, v := range args {
		m[k] = v
	}
	return viciCommandAny(conn, cmd, m)
}

// viciCommandAny is viciCommand with string or []string (list) values.
func viciCommandAny(conn net.Conn, cmd string, args map[string]any) (viciMsg, error) {
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetDeadline(time.Time{})
	pkt := []byte{viciCmdRequest, byte(len(cmd))}
	pkt = append(pkt, cmd...)
	pkt = viciEncode(pkt, args)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(pkt)))
	if _, err := conn.Write(append(hdr[:], pkt...)); err != nil {
		return nil, err
	}
	r := bufio.NewReader(conn)
	for {
		typ, _, body, err := viciRead(r)
		if err != nil {
			return nil, err
		}
		switch typ {
		case viciCmdResponse:
			return viciDecode(body)
		case viciCmdUnknown:
			return nil, fmt.Errorf("vici: command %s unknown", cmd)
		}
	}
}

// viciEncode appends the elements of a message: string values, []string
// lists and map[string]any sections (nested), keys in sorted order.
func viciEncode(pkt []byte, args map[string]any) []byte {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	val := func(v string) {
		pkt = append(pkt, byte(len(v)>>8), byte(len(v)))
		pkt = append(pkt, v...)
	}
	for _, k := range keys {
		switch v := args[k].(type) {
		case string:
			pkt = append(pkt, viciKeyValue, byte(len(k)))
			pkt = append(pkt, k...)
			val(v)
		case []string:
			pkt = append(pkt, viciListStart, byte(len(k)))
			pkt = append(pkt, k...)
			for _, it := range v {
				pkt = append(pkt, viciListItem)
				val(it)
			}
			pkt = append(pkt, viciListEnd)
		case map[string]any:
			pkt = append(pkt, viciSectionStart, byte(len(k)))
			pkt = append(pkt, k...)
			pkt = viciEncode(pkt, v)
			pkt = append(pkt, viciSectionEnd)
		}
	}
	return pkt
}

// UnloadShared removes shared secrets (EAP/XAuth passwords) from charon's
// memory by their unique ids. A secret that is not loaded is not an error.
// No file is involved, so this works when the disk is full.
func (s *SwanCollector) UnloadShared(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	conn, err := s.dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	var errs []string
	for _, id := range ids {
		m, err := viciCommand(conn, "unload-shared", map[string]string{"id": id})
		if err != nil {
			return err
		}
		if m.str("success") != "yes" && !strings.Contains(m.str("errmsg"), "not found") {
			errs = append(errs, id+": "+m.str("errmsg"))
		}
	}
	if len(errs) > 0 {
		return errors.New("vici unload-shared: " + strings.Join(errs, "; "))
	}
	return nil
}

// SharedIDs lists the unique ids of the shared secrets loaded in charon.
func (s *SwanCollector) SharedIDs() ([]string, error) {
	conn, err := s.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	m, err := viciCommand(conn, "get-shared", nil)
	if err != nil {
		return nil, err
	}
	ids, _ := m["keys"].([]string)
	return ids, nil
}

func (s *SwanCollector) dial() (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial()
	}
	return net.DialTimeout("unix", ViciSocket, 5*time.Second)
}

// SwanSecret is one EAP or XAuth user secret as charon holds it.
type SwanSecret struct {
	Type   string // "EAP" or "XAUTH"
	Owner  string // the user's identity (u7)
	Secret string
}

// SyncShared moves charon's user secrets from have to want through VICI
// (load-shared / unload-shared of the difference only). With thousands of
// users a full `swanctl --load-all` takes ~15 s on a real node; this takes
// milliseconds per changed user and writes no file.
func (s *SwanCollector) SyncShared(have, want map[string]SwanSecret) error {
	var unload, load []string
	for id := range have {
		if _, ok := want[id]; !ok {
			unload = append(unload, id)
		}
	}
	for id, w := range want {
		if h, ok := have[id]; !ok || h != w {
			load = append(load, id)
		}
	}
	if len(unload) == 0 && len(load) == 0 {
		return nil
	}
	sort.Strings(unload)
	sort.Strings(load)
	if err := s.UnloadShared(unload); err != nil {
		return err
	}
	if len(load) == 0 {
		return nil
	}
	conn, err := s.dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	for _, id := range load {
		w := want[id]
		m, err := viciCommandAny(conn, "load-shared", map[string]any{"id": id, "type": w.Type, "data": w.Secret, "owners": []string{w.Owner}})
		if err != nil {
			return err
		}
		if m.str("success") != "yes" {
			return fmt.Errorf("vici load-shared %s: %s", id, m.str("errmsg"))
		}
	}
	return nil
}

// viciListSAs lists the IKE SAs through VICI ("list-sas" streams one
// "list-sa" event per SA before the command response). Structured fields
// only: the IKE identity a client chooses is never parsed as text (security
// review: a crafted IKE ID made `swanctl --list-sas` output look like
// another user's EAP identity).
func viciListSAs(conn net.Conn) ([]IKESA, error) {
	r := bufio.NewReader(conn)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if err := viciWrite(conn, viciEventRegister, "list-sa"); err != nil {
		return nil, err
	}
	for {
		typ, _, _, err := viciRead(r)
		if err != nil {
			return nil, err
		}
		if typ == viciEventConfirm {
			break
		}
		if typ == viciEventUnknown {
			return nil, fmt.Errorf("vici: event list-sa unknown")
		}
	}
	pkt := []byte{viciCmdRequest, byte(len("list-sas"))}
	pkt = append(pkt, "list-sas"...)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(pkt)))
	if _, err := conn.Write(append(hdr[:], pkt...)); err != nil {
		return nil, err
	}
	var out []IKESA
	for {
		typ, _, body, err := viciRead(r)
		if err != nil {
			return nil, err
		}
		switch typ {
		case viciEvent:
			m, err := viciDecode(body)
			if err != nil {
				return nil, err
			}
			out = append(out, viciSAs(m)...)
		case viciCmdResponse:
			return out, nil
		case viciCmdUnknown:
			return nil, fmt.Errorf("vici: command list-sas unknown")
		}
	}
}

// ListSAs returns charon's IKE SAs: through VICI when charon's socket is
// there (always on a node running strongSwan); the text output of swanctl is
// parsed only without a socket (tests, or charon not running: no SAs).
func (s *SwanCollector) ListSAs(ctx context.Context) ([]IKESA, error) {
	if s.ListDial != nil || (s.Dial == nil && fileExists(ViciSocket)) {
		dial := s.ListDial
		if dial == nil {
			dial = s.dial
		}
		conn, err := dial()
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-ctx.Done():
				conn.SetDeadline(time.Now())
			case <-done:
			}
		}()
		return viciListSAs(conn)
	}
	out, err := s.Runner.Run(ctx, "swanctl", "--list-sas")
	if err != nil {
		return nil, err
	}
	return ParseListSAs(out), nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
