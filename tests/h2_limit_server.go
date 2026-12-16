// Test server: VLESS UDP echo over XHTTP packet-up (HTTP/2 + TLS) that limits requests per connection like nginx / a CDN does
// (keepalive_requests): request N gets GOAWAY, streams opened after it are ignored, running streams finish, then the
// connection is closed. Standard library only.   go run tests/h2_limit_server.go <port> <limit> [drop]
// "drop": the connection is cut without GOAWAY instead (uploads only; the download connection is never cut).
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type sess struct {
	mu    sync.Mutex
	posts map[int][]byte
	next  int
	in    []byte
	head  bool
	down  func([]byte)
	num   uint32 // this session's number = the UDP source port a real server would use
}

var mu sync.Mutex
var sessions = map[string]*sess{}
var conns int

func session(id string) *sess {
	mu.Lock()
	defer mu.Unlock()
	if sessions[id] == nil {
		sessions[id] = &sess{posts: map[int][]byte{}, num: uint32(len(sessions) + 1)}
	}
	return sessions[id]
}

func (s *sess) post(seq int, d []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq < s.next {
		return // duplicate, like Xray
	}
	s.posts[seq] = d
	for {
		b, ok := s.posts[s.next]
		if !ok {
			return
		}
		delete(s.posts, s.next)
		s.next++
		s.in = append(s.in, b...)
		if !s.head { // ver uuid(16) addons(0) cmd port(2) atyp addr
			if len(s.in) < 23 {
				continue
			}
			n := 22 + 4
			if s.in[21] == 2 {
				n = 23 + int(s.in[22])
			}
			s.in = s.in[n:]
			s.head = true
			s.down([]byte{0, 0})
		}
		for len(s.in) >= 2 { // echo every datagram
			l := int(binary.BigEndian.Uint16(s.in)) + 2
			if len(s.in) < l {
				break
			}
			e := append([]byte(nil), s.in[:l]...)
			binary.BigEndian.PutUint32(e[l-4:], s.num) // the last 4 bytes tell the client which session answered
			s.down(e)
			s.in = s.in[l:]
		}
	}
}

func headers(b []byte) map[string]string { // the client sends literals without Huffman only
	h := map[string]string{}
	num := func() int {
		v := int(b[0] & 127)
		b = b[1:]
		if v == 127 {
			for sh := 0; ; sh += 7 {
				c := b[0]
				b = b[1:]
				v += int(c&127) << sh
				if c < 128 {
					break
				}
			}
		}
		return v
	}
	str := func() string { n := num(); s := string(b[:n]); b = b[n:]; return s }
	for len(b) > 0 {
		b = b[1:]
		k := str()
		h[k] = str()
	}
	return h
}

func serve(c net.Conn, limit int, drop bool) {
	defer c.Close()
	io.ReadFull(c, make([]byte, 24)) // preface
	var wmu sync.Mutex
	frame := func(t, f byte, id uint32, d []byte) {
		b := []byte{byte(len(d) >> 16), byte(len(d) >> 8), byte(len(d)), t, f, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[5:], id)
		wmu.Lock()
		c.Write(append(b, d...))
		wmu.Unlock()
	}
	frame(4, 0, 0, nil)
	reqs, away, hasGet := 0, uint32(0), false
	type up struct {
		path string
		body bytes.Buffer
	}
	open := map[uint32]*up{}
	for {
		var h [9]byte
		if _, e := io.ReadFull(c, h[:]); e != nil {
			return
		}
		d := make([]byte, int(h[0])<<16|int(h[1])<<8|int(h[2]))
		io.ReadFull(c, d)
		id := binary.BigEndian.Uint32(h[5:])
		switch h[3] {
		case 4:
			if h[4]&1 == 0 {
				frame(4, 1, 0, nil)
			}
		case 1:
			if away != 0 {
				continue // nginx: new streams after GOAWAY are silently skipped
			}
			reqs++
			hd := headers(d)
			if hd[":method"] == "GET" {
				hasGet = true
				s := session(hd[":path"][strings.LastIndex(hd[":path"], "/")+1:])
				s.down = func(b []byte) { frame(0, 0, id, b) }
				frame(1, 4, id, []byte{0x88})
			} else {
				open[id] = &up{path: hd[":path"]}
			}
			if reqs >= limit && !(drop && hasGet) {
				if drop {
					return
				}
				away = id
				g := make([]byte, 8)
				binary.BigEndian.PutUint32(g, id)
				frame(7, 0, 0, g)
			}
		case 0:
			if len(d) > 0 {
				w := make([]byte, 4)
				binary.BigEndian.PutUint32(w, uint32(len(d)))
				frame(8, 0, 0, w)
			}
			if u := open[id]; u != nil {
				u.body.Write(d)
				if h[4]&1 != 0 {
					p := strings.Split(u.path, "/")
					q, _ := strconv.Atoi(p[len(p)-1])
					session(p[len(p)-2]).post(q, append([]byte(nil), u.body.Bytes()...))
					frame(1, 5, id, []byte{0x88})
					delete(open, id)
				}
			}
			if away != 0 && len(open) == 0 && !hasGet {
				return
			}
		}
	}
}

func main() {
	limit, _ := strconv.Atoi(os.Args[2])
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	l, e := tls.Listen("tcp", "127.0.0.1:"+os.Args[1], &tls.Config{NextProtos: []string{"h2"}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if e != nil {
		panic(e)
	}
	fmt.Println("listening")
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		conns++
		fmt.Println("connection", conns)
		go serve(c, limit, len(os.Args) > 3)
	}
}
