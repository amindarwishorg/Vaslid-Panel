// echo: an independent egress-address observer for the IP pool tests.
//
//	TCP :18080  HTTP GET -> "<source ip>\n"
//	UDP :18053  DNS: every A query is answered with the source IPv4 (TTL 0),
//	            every TXT query with the source address as text.
//	UDP :18054  any datagram -> "<source ip>\n" (plain UDP: clients that
//	            hijack DNS, like Hiddify/sing-box, still pass it through)
//
// Run it on a host outside the node under test; route only this host's /32
// through the test tunnel, then compare the answer with the expected IP.
package main

import (
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"
)

func main() {
	go func() {
		mux := http.NewServeMux()
		// GET /bytes?n=N: exactly N bytes (accounting tests: known payload)
		// &rate=R: paced by the server at R bytes/s, so no large backlog
		// builds up in socket buffers (revocation timing: the client sees
		// the cut, not seconds of data queued before it)
		mux.HandleFunc("GET /bytes", func(w http.ResponseWriter, r *http.Request) {
			n, err := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
			if err != nil || n < 0 || n > 4<<30 {
				http.Error(w, "n", 400)
				return
			}
			w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
			buf := make([]byte, 64<<10)
			for i := range buf {
				buf[i] = byte(i * 7) // not compressible to nothing
			}
			rate, _ := strconv.ParseInt(r.URL.Query().Get("rate"), 10, 64)
			step, tick := int64(len(buf)), time.Duration(0)
			if rate > 0 {
				step, tick = max(rate/50, 1), 20*time.Millisecond
			}
			fl, _ := w.(http.Flusher)
			// each tick sends its whole step (in buffer-sized writes): the
			// first version wrote one 64 KiB buffer per tick, so every rate
			// above 3.2 MB/s was capped there; ticks follow a fixed schedule
			next := time.Now()
			for n > 0 {
				for left := min(step, n); left > 0; {
					k := min(left, int64(len(buf)))
					if _, err := w.Write(buf[:k]); err != nil {
						return
					}
					n, left = n-k, left-k
				}
				if tick > 0 {
					if fl != nil {
						fl.Flush()
					}
					next = next.Add(tick)
					time.Sleep(time.Until(next))
				}
			}
		})
		// POST /sink: reads the body, answers its size (upload tests)
		mux.HandleFunc("POST /sink", func(w http.ResponseWriter, r *http.Request) {
			n, _ := io.Copy(io.Discard, r.Body)
			w.Write([]byte(strconv.FormatInt(n, 10) + "\n"))
		})
		// anything else: the client's address (egress observer)
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			h, _, _ := net.SplitHostPort(r.RemoteAddr)
			w.Header().Set("Cache-Control", "no-store")
			w.Write([]byte(h + "\n"))
		})
		log.Fatal(http.ListenAndServe(":18080", mux))
	}()
	go func() {
		pc, err := net.ListenPacket("udp", ":18054")
		if err != nil {
			log.Fatal(err)
		}
		b := make([]byte, 1500)
		for {
			_, addr, err := pc.ReadFrom(b)
			if err != nil {
				continue
			}
			pc.WriteTo([]byte(addr.(*net.UDPAddr).IP.String()+"\n"), addr)
		}
	}()
	pc, err := net.ListenPacket("udp", ":18053")
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 12 {
			continue
		}
		ua := addr.(*net.UDPAddr)
		if resp := answer(buf[:n], ua.IP); resp != nil {
			pc.WriteTo(resp, addr)
		}
	}
}

// answer builds a DNS response with one answer for the first question.
func answer(q []byte, src net.IP) []byte {
	// header(12) + qname + qtype(2) + qclass(2)
	i := 12
	for i < len(q) && q[i] != 0 {
		i += int(q[i]) + 1
	}
	if i+5 > len(q) {
		return nil
	}
	qend := i + 5
	qtype := binary.BigEndian.Uint16(q[i+1:])
	resp := append([]byte{}, q[:qend]...)
	resp[2] = 0x84 | (q[2] & 0x01) // QR, AA, RD copied
	resp[3] = 0x00
	binary.BigEndian.PutUint16(resp[6:], 1) // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:], 0)
	binary.BigEndian.PutUint16(resp[10:], 0)
	resp = append(resp, 0xc0, 0x0c) // pointer to qname
	v4 := src.To4()
	switch {
	case qtype == 1 && v4 != nil:
		resp = append(resp, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
		resp = append(resp, v4...)
	default: // TXT with the address
		s := src.String()
		resp = append(resp, 0, 16, 0, 1, 0, 0, 0, 0)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(s)+1))
		resp = append(resp, byte(len(s)))
		resp = append(resp, s...)
	}
	return resp
}
