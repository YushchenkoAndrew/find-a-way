package capture

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- packet builders

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }
func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}
func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func eth(et int, payload []byte) []byte {
	return cat([]byte{1, 2, 3, 4, 5, 6}, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, u16(et), payload)
}

func ip4(proto byte, src, dst string, payload []byte) []byte {
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	h := cat([]byte{0x45, 0}, u16(20+len(payload)), u16(0x1234), u16(0x4000), []byte{64, proto, 0, 0}, s[:], d[:])
	return cat(h, payload)
}

func ip6(nh byte, src, dst string, payload []byte) []byte {
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	return cat([]byte{0x60, 0, 0, 0}, u16(len(payload)), []byte{nh, 64}, s[:], d[:], payload)
}

func tcp(sp, dp int, flags byte, seq, ack uint32, payload []byte) []byte {
	return cat(u16(sp), u16(dp), u32(seq), u32(ack), []byte{0x50, flags}, u16(64240), u16(0), u16(0), payload)
}

func udp(sp, dp int, payload []byte) []byte {
	return cat(u16(sp), u16(dp), u16(8+len(payload)), u16(0), payload)
}

func encName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func dnsMsgBytes(id int, resp bool, rcode int, name string, qtype int, answers ...[]byte) []byte {
	fl := 0x0100
	if resp {
		fl |= 0x8000
	}
	fl |= rcode
	h := cat(u16(id), u16(fl), u16(1), u16(len(answers)), u16(0), u16(0))
	q := cat(encName(name), u16(qtype), u16(1))
	return cat(h, q, bytes.Join(answers, nil))
}

func rrA(ip string) []byte { // compressed name pointer to offset 12
	a := netip.MustParseAddr(ip).As4()
	return cat([]byte{0xc0, 0x0c}, u16(1), u16(1), u32(60), u16(4), a[:])
}

func clientHello(sni string) []byte {
	name := []byte(sni)
	sn := cat(u16(len(name)+3), []byte{0}, u16(len(name)), name)
	ext := cat(u16(0), u16(len(sn)), sn, u16(0x002b), u16(3), []byte{2, 3, 4})
	body := cat([]byte{3, 3}, make([]byte, 32), []byte{0}, u16(4), []byte{0x13, 1, 0x13, 2}, []byte{1, 0}, u16(len(ext)), ext)
	hs := cat([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body)
	return cat([]byte{0x16, 3, 1}, u16(len(hs)), hs)
}

func frame(hat uint16, data []byte) Frame {
	return Frame{Time: time.Unix(1700000000, 5000), Iface: "eth0", Hatype: hat, Proto: 0x0800, Len: len(data), Data: data}
}

func ethFrame(data []byte) Frame { return frame(1, data) }

// ---- decoder

func TestTCPSynInfo(t *testing.T) {
	p := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "93.184.216.34", tcp(51234, 443, 0x02, 1000, 0, nil)))))
	if p.Proto != "TCP" || p.Src != "10.0.0.2" || p.Dst != "93.184.216.34" || p.SrcPort != 51234 || p.DstPort != 443 {
		t.Fatalf("%+v", p)
	}
	if p.Info != "51234 → 443 [SYN] Seq=1000 Win=64240 Len=0" {
		t.Errorf("info %q", p.Info)
	}
	p = Decode(ethFrame(eth(0x0800, ip4(6, "1.1.1.1", "10.0.0.2", tcp(443, 51234, 0x12, 5, 1001, nil)))))
	if !strings.Contains(p.Info, "[SYN, ACK]") || !strings.Contains(p.Info, "Ack=1001") {
		t.Errorf("info %q", p.Info)
	}
	p = Decode(ethFrame(eth(0x0800, ip4(6, "1.1.1.1", "10.0.0.2", tcp(443, 51234, 0x04, 5, 0, nil)))))
	if !p.Warn {
		t.Error("RST should be flagged")
	}
}

func TestTLSClientHelloSNI(t *testing.T) {
	p := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.2.3.4", tcp(40000, 443, 0x18, 1, 1, clientHello("www.example.org"))))))
	if p.Proto != "TLS" || p.Info != "Client Hello (SNI=www.example.org)" {
		t.Fatalf("%q %q", p.Proto, p.Info)
	}
	if p.Stack&pTLS == 0 || p.Stack&pTCP == 0 {
		t.Error("stack should hold tcp and tls")
	}
	// cut off in the middle of the hello: still a Client Hello, just no name
	full := ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.2.3.4", tcp(40000, 443, 0x18, 1, 1, clientHello("www.example.org")))))
	full.Data = full.Data[:len(full.Data)-30]
	if q := Decode(full); q.Proto != "TLS" || q.Info != "Client Hello" {
		t.Errorf("cut hello: %q %q", q.Proto, q.Info)
	}
	app := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.2.3.4", tcp(40000, 443, 0x18, 1, 1, cat([]byte{0x17, 3, 3}, u16(5), []byte("abcde")))))))
	if app.Info != "Application Data" {
		t.Errorf("app data %q", app.Info)
	}
}

func TestHTTPAndSSH(t *testing.T) {
	req := []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
	p := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.2.3.4", tcp(40000, 80, 0x18, 1, 1, req)))))
	if p.Proto != "HTTP" || p.Info != "GET /index.html HTTP/1.1" {
		t.Errorf("%q %q", p.Proto, p.Info)
	}
	var found bool
	for _, l := range p.Layers() {
		if l.Name == "Hypertext Transfer Protocol" && len(l.Fields) == 2 && l.Fields[1].Value == "Host: example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("http layer missing: %+v", p.Layers())
	}
	s := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.2.3.4", tcp(40000, 22, 0x18, 1, 1, []byte("SSH-2.0-OpenSSH_9.6\r\n"))))))
	if s.Proto != "SSH" || !strings.Contains(s.Info, "OpenSSH_9.6") {
		t.Errorf("%q %q", s.Proto, s.Info)
	}
}

func TestDNS(t *testing.T) {
	q := Decode(ethFrame(eth(0x0800, ip4(17, "10.0.0.2", "192.168.0.106", udp(40000, 53, dnsMsgBytes(0xabcd, false, 0, "example.com", 1))))))
	if q.Proto != "DNS" || q.Info != "Standard query 0xabcd A example.com" {
		t.Fatalf("%q %q", q.Proto, q.Info)
	}
	r := Decode(ethFrame(eth(0x0800, ip4(17, "192.168.0.106", "10.0.0.2", udp(53, 40000, dnsMsgBytes(0xabcd, true, 0, "example.com", 1, rrA("93.184.216.34"), rrA("1.2.3.4")))))))
	if r.Info != "Standard query response 0xabcd A example.com A 93.184.216.34 A 1.2.3.4" {
		t.Errorf("%q", r.Info)
	}
	nx := Decode(ethFrame(eth(0x0800, ip4(17, "192.168.0.106", "10.0.0.2", udp(53, 40000, dnsMsgBytes(1, true, 3, "nope.invalid", 28))))))
	if !strings.Contains(nx.Info, "No such name AAAA nope.invalid") || !nx.Warn {
		t.Errorf("%q warn=%v", nx.Info, nx.Warn)
	}
	// a pointer loop must not hang
	loop := cat(u16(1), u16(0x8180), u16(1), u16(0), u16(0), u16(0), []byte{0xc0, 12}, u16(1), u16(1))
	_ = Decode(ethFrame(eth(0x0800, ip4(17, "1.1.1.1", "10.0.0.2", udp(53, 40000, loop)))))
}

func TestARPICMPAndIPv6(t *testing.T) {
	arp := cat(u16(1), u16(0x0800), []byte{6, 4}, u16(1), []byte{1, 2, 3, 4, 5, 6}, []byte{10, 0, 0, 2}, make([]byte, 6), []byte{10, 0, 0, 1})
	p := Decode(ethFrame(eth(0x0806, arp)))
	if p.Proto != "ARP" || p.Info != "Who has 10.0.0.1? Tell 10.0.0.2" {
		t.Errorf("%q %q", p.Proto, p.Info)
	}
	echo := cat([]byte{8, 0, 0, 0}, u16(0x77), u16(3), []byte("data"))
	p = Decode(ethFrame(eth(0x0800, ip4(1, "10.0.0.2", "1.1.1.1", echo))))
	if p.Proto != "ICMP" || p.Info != "Echo (ping) request  id=0x0077, seq=3, ttl=64" {
		t.Errorf("%q %q", p.Proto, p.Info)
	}
	unreach := cat([]byte{3, 3, 0, 0, 0, 0, 0, 0}, make([]byte, 28))
	p = Decode(ethFrame(eth(0x0800, ip4(1, "10.0.0.1", "10.0.0.2", unreach))))
	if p.Info != "Destination unreachable (Port unreachable)" || !p.Warn {
		t.Errorf("%q", p.Info)
	}
	v6 := Decode(ethFrame(eth(0x86dd, ip6(17, "fe80::1", "ff02::fb", udp(5353, 5353, dnsMsgBytes(0, false, 0, "printer.local", 1))))))
	if v6.Proto != "MDNS" || v6.Src != "fe80::1" || v6.Stack&pIPv6 == 0 || v6.Stack&pDNS == 0 {
		t.Errorf("%+v", v6)
	}
	ns := cat([]byte{135, 0, 0, 0, 0, 0, 0, 0}, netip.MustParseAddr("fe80::2").AsSlice())
	if p := Decode(ethFrame(eth(0x86dd, ip6(58, "fe80::1", "ff02::1:ff00:2", ns)))); p.Info != "Neighbor solicitation fe80::2" {
		t.Errorf("%q", p.Info)
	}
}

func TestWireGuardQUICAndRawIP(t *testing.T) {
	wg := cat([]byte{4, 0, 0, 0}, make([]byte, 60))
	p := Decode(ethFrame(eth(0x0800, ip4(17, "10.0.0.2", "185.1.1.1", udp(51820, 51820, wg)))))
	if p.Proto != "WireGuard" || p.Info != "Transport Data, 48 bytes" {
		t.Errorf("%q %q", p.Proto, p.Info)
	}
	quic := cat([]byte{0xc3}, u32(1), make([]byte, 20))
	if p := Decode(ethFrame(eth(0x0800, ip4(17, "10.0.0.2", "142.250.1.1", udp(50000, 443, quic))))); p.Proto != "QUIC" || p.Info != "Initial, version 0x00000001" {
		t.Errorf("%q %q", p.Proto, p.Info)
	}
	// interface without link header (wireguard, tun): hatype 65534
	raw := frame(65534, ip4(6, "10.5.0.2", "1.1.1.1", tcp(1, 2, 0x02, 0, 0, nil)))
	if p := Decode(raw); p.Proto != "TCP" || p.Src != "10.5.0.2" {
		t.Errorf("raw ip: %+v", p)
	}
}

func TestVLANAndUnknown(t *testing.T) {
	inner := ip4(17, "10.0.0.2", "10.0.0.3", udp(1, 2, []byte("x")))
	p := Decode(ethFrame(eth(0x8100, cat(u16(0x0064), u16(0x0800), inner))))
	if p.Stack&pVLAN == 0 || p.Proto != "UDP" {
		t.Errorf("%+v", p)
	}
	if p := Decode(ethFrame(eth(0x88cc, []byte{1, 2, 3}))); p.Proto != "LLDP" {
		t.Errorf("%q", p.Proto)
	}
}

func TestLayersTree(t *testing.T) {
	p := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.2.3.4", tcp(40000, 443, 0x18, 1, 1, clientHello("a.example"))))))
	var names []string
	for _, l := range p.Layers() {
		names = append(names, l.Name)
	}
	want := []string{"Ethernet", "Internet Protocol Version 4", "Transmission Control Protocol", "Transport Layer Security"}
	if fmt.Sprint(names) != fmt.Sprint(want) {
		t.Fatalf("layers %v", names)
	}
}

// Whatever the bytes, decoding must not panic or hang.
func TestDecodeSurvivesGarbage(t *testing.T) {
	seeds := [][]byte{
		eth(0x0800, ip4(6, "10.0.0.2", "1.2.3.4", tcp(40000, 443, 0x18, 1, 1, clientHello("a.example")))),
		eth(0x0800, ip4(17, "10.0.0.2", "1.1.1.1", udp(40000, 53, dnsMsgBytes(1, true, 0, "example.com", 1, rrA("1.2.3.4"))))),
		eth(0x86dd, ip6(17, "fe80::1", "ff02::fb", udp(5353, 5353, dnsMsgBytes(0, false, 0, "x.local", 1)))),
		eth(0x0806, make([]byte, 28)),
		eth(0x0800, ip4(1, "10.0.0.2", "1.1.1.1", cat([]byte{8, 0, 0, 0}, make([]byte, 8)))),
		eth(0x8100, cat(u16(5), u16(0x0800), ip4(17, "1.1.1.1", "2.2.2.2", udp(51820, 51820, make([]byte, 148))))),
	}
	rng := rand.New(rand.NewSource(1))
	for _, hat := range []uint16{1, 772, 65534, 0} {
		for _, s := range seeds {
			for n := 0; n <= len(s); n++ { // every truncation
				p := Decode(frame(hat, s[:n]))
				p.Layers()
			}
			for i := 0; i < 300; i++ { // random corruption
				b := append([]byte(nil), s...)
				for j := 0; j < 1+rng.Intn(4); j++ {
					b[rng.Intn(len(b))] = byte(rng.Intn(256))
				}
				p := Decode(frame(hat, b))
				if p.Info == "[malformed packet]" {
					t.Fatalf("decoder panicked on %x", b)
				}
				p.Layers()
			}
		}
	}
	for i := 0; i < 2000; i++ {
		b := make([]byte, rng.Intn(120))
		rng.Read(b)
		Decode(frame(uint16(rng.Intn(3)), b))
	}
}

// ---- filter

func TestFilter(t *testing.T) {
	syn := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "93.184.216.34", tcp(51234, 443, 0x02, 1, 0, nil)))))
	hello := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.2.3.4", tcp(40000, 443, 0x18, 1, 1, clientHello("www.example.org"))))))
	dns := Decode(ethFrame(eth(0x0800, ip4(17, "10.0.0.2", "192.168.0.106", udp(40000, 53, dnsMsgBytes(1, false, 0, "github.com", 1))))))
	arp := Decode(ethFrame(eth(0x0806, cat(u16(1), u16(0x0800), []byte{6, 4}, u16(1), make([]byte, 6), []byte{10, 0, 0, 2}, make([]byte, 6), []byte{10, 0, 0, 1}))))
	v6 := Decode(ethFrame(eth(0x86dd, ip6(17, "fe80::1", "ff02::fb", udp(5353, 5353, dnsMsgBytes(0, false, 0, "x.local", 1))))))
	all := []*Packet{syn, hello, dns, arp, v6}
	names := []string{"syn", "hello", "dns", "arp", "v6"}

	cases := map[string]string{
		"":                                   "syn hello dns arp v6",
		"tcp":                                "syn hello",
		"udp":                                "dns v6",
		"tls":                                "hello",
		"dns":                                "dns v6",
		"mdns":                               "v6",
		"arp":                                "arp",
		"ip":                                 "syn hello dns",
		"ipv6":                               "v6",
		"not tcp":                            "dns arp v6",
		"!tcp":                               "dns arp v6",
		"tcp and port 443":                   "syn hello",
		"tcp port 443":                       "syn hello",
		"port 53 or arp":                     "dns arp",
		"udp.port == 53":                     "dns",
		"tcp.port == 53":                     "",
		"src port 51234":                     "syn",
		"dst port 443":                       "syn hello",
		"host 1.2.3.4":                       "hello",
		"ip.addr == 10.0.0.0/8":              "syn hello dns",
		"ip.src == 192.168.0.106":            "",
		"ip.dst == 192.168.0.106":            "dns",
		"src 10.0.0.2 and dst 93.184.216.34": "syn",
		"ip.addr != 10.0.0.2":                "arp v6",
		"host fe80::1":                       "v6",
		"github":                             "dns",
		"www.example.org":                    "hello",
		"\"client hello\"":                   "hello",
		"(tcp or udp) and not dns":           "syn hello",
		"len > 100":                          "hello",
		"len <= 54 and tcp":                  "syn",
	}
	for expr, want := range cases {
		f, err := Parse(expr)
		if err != nil {
			t.Errorf("%q: %v", expr, err)
			continue
		}
		var got []string
		for i, p := range all {
			if f.Match(p) {
				got = append(got, names[i])
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%-40q got %q want %q", expr, strings.Join(got, " "), want)
		}
	}
	for _, bad := range []string{"(tcp", "tcp)", "host", "host nope", "port abc", "port 70000", "len >", "len 5", "tcp and", "\"open", "ip.addr == 1.2.3.4/99", "and tcp"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q should not parse", bad)
		}
	}
	var nilF *Filter
	if !nilF.Match(syn) || nilF.String() != "" {
		t.Error("nil filter matches everything")
	}
}

// ---- wire format, pcap, session

func TestFrameWireRoundTrip(t *testing.T) {
	f := Frame{Time: time.Unix(1700000000, 123456789), Iface: "wgnord", Hatype: 65534, Proto: 0x86dd, Pkt: 4, Len: 1500, Data: []byte{1, 2, 3, 4}}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, f); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(bufio.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Time.Equal(f.Time) || got.Iface != f.Iface || got.Hatype != f.Hatype || got.Proto != f.Proto || got.Pkt != f.Pkt || got.Len != f.Len || !bytes.Equal(got.Data, f.Data) {
		t.Errorf("got %+v", got)
	}
	// a length field that claims more than any packet is refused, not allocated
	bad := make([]byte, 22)
	binary.BigEndian.PutUint32(bad[12:], 1<<30)
	if _, err := ReadFrame(bufio.NewReader(bytes.NewReader(bad))); err == nil {
		t.Error("corrupt length accepted")
	}
}

func TestWritePcap(t *testing.T) {
	a := Decode(ethFrame(eth(0x0800, ip4(17, "10.0.0.2", "1.1.1.1", udp(1, 2, []byte("hi"))))))
	raw := Decode(frame(65534, ip4(17, "10.5.0.2", "1.1.1.1", udp(1, 2, []byte("hi")))))
	a.Len = len(a.Data) + 100 // a snapped packet
	var buf bytes.Buffer
	if err := WritePcap(&buf, []*Packet{a, raw}); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	le := binary.LittleEndian
	if le.Uint32(b[0:]) != 0xa1b2c3d4 || le.Uint32(b[20:]) != 113 {
		t.Fatalf("global header %x", b[:24])
	}
	rec := b[24:]
	incl, orig := int(le.Uint32(rec[8:])), int(le.Uint32(rec[12:]))
	if le.Uint32(rec[0:]) != 1700000000 || incl != 16+len(a.Data)-14 || orig != 16+a.Len-14 {
		t.Errorf("record 1: incl %d orig %d", incl, orig)
	}
	sll := rec[16 : 16+incl]
	if binary.BigEndian.Uint16(sll[2:]) != 1 || binary.BigEndian.Uint16(sll[4:]) != 6 || !bytes.Equal(sll[6:12], a.Data[6:12]) || binary.BigEndian.Uint16(sll[14:]) != 0x0800 {
		t.Errorf("sll header %x", sll[:16])
	}
	if !bytes.Equal(sll[16:], a.Data[14:]) {
		t.Error("payload should be the ethernet payload")
	}
	rec2 := rec[16+incl:]
	incl2 := int(le.Uint32(rec2[8:]))
	if incl2 != 16+len(raw.Data) || binary.BigEndian.Uint16(rec2[16+2:]) != 65534 {
		t.Errorf("raw record: incl %d", incl2)
	}
}

type fakeSource struct {
	ch     chan Frame
	closed chan struct{}
	once   sync.Once
	err    error
}

func newFake() *fakeSource {
	return &fakeSource{ch: make(chan Frame, 1000), closed: make(chan struct{})}
}

func (f *fakeSource) Next() (Frame, error) {
	select {
	case fr := <-f.ch:
		return fr, nil
	case <-f.closed:
		if f.err != nil {
			return Frame{}, f.err
		}
		return Frame{}, io.EOF
	}
}
func (f *fakeSource) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestSession(t *testing.T) {
	src := newFake()
	s := NewSession(100)
	if err := s.Start(func(iface string) (Source, error) { return src, nil }, "any"); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	pkt := func(port int) Frame {
		return ethFrame(eth(0x0800, ip4(17, "10.0.0.2", "1.1.1.1", udp(port, 53, dnsMsgBytes(1, false, 0, "a.b", 1)))))
	}
	for i := 0; i < 5; i++ {
		src.ch <- pkt(1000 + i)
	}
	waitFor(t, "5 packets", func() bool { k, _ := s.Counts(); return k == 5 })
	ps := s.Packets(nil)
	if ps[0].No != 1 || ps[4].No != 5 {
		t.Errorf("numbering %d..%d", ps[0].No, ps[4].No)
	}
	f, _ := Parse("src port 1003")
	if got := s.Packets(f); len(got) != 1 || got[0].No != 4 {
		t.Errorf("filtered %+v", got)
	}

	s.SetPaused(true)
	src.ch <- pkt(2000)
	time.Sleep(30 * time.Millisecond)
	if k, _ := s.Counts(); k != 5 {
		t.Errorf("paused session kept a packet: %d", k)
	}
	s.SetPaused(false)

	s.Clear()
	src.ch <- pkt(3000)
	waitFor(t, "packet after clear", func() bool { k, _ := s.Counts(); return k == 1 })
	if s.Packets(nil)[0].No != 1 {
		t.Error("numbering should restart after clear")
	}

	// the ring keeps only the newest max packets
	for i := 0; i < 300; i++ {
		src.ch <- pkt(4000 + i)
	}
	waitFor(t, "ring", func() bool { ps := s.Packets(nil); return len(ps) > 0 && ps[len(ps)-1].No == 301 })
	all := s.Packets(nil)
	if len(all) != 100 || all[99].No != 301 || all[0].No != 202 {
		t.Errorf("ring holds %d packets, %d..%d", len(all), all[0].No, all[len(all)-1].No)
	}
}

func TestSessionErrorsAndStop(t *testing.T) {
	src := newFake()
	src.err = &HelperError{Msg: "sudo: a password is required"}
	s := NewSession(10)
	_ = s.Start(func(string) (Source, error) { return src, nil }, "any")
	_ = src.Close() // the source dies
	waitFor(t, "error", func() bool { return s.Err() != nil })
	var he *HelperError
	if !errors.As(s.Err(), &he) || s.Running() {
		t.Errorf("err %v running %v", s.Err(), s.Running())
	}
	// opening can fail outright
	if err := s.Start(func(string) (Source, error) { return nil, errors.New("boom") }, "any"); err == nil || s.Err() == nil {
		t.Error("open error should be kept")
	}
	// Stop closes the source and ignores late frames
	src2 := newFake()
	_ = s.Start(func(string) (Source, error) { return src2, nil }, "lo")
	s.Stop()
	select {
	case <-src2.closed:
	default:
		t.Error("Stop should close the source")
	}
}

// ---- the real thing: a raw socket and a helper process loop (root only)

func TestRunHelperCapturesLoopback(t *testing.T) {
	sock, err := OpenRaw("lo", DefaultSnap)
	if err != nil {
		t.Skipf("no raw socket here: %v", err)
	}
	sock.Close()

	outR, outW := io.Pipe()
	inR, inW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- RunHelper("lo", inR, outW); outW.Close() }()

	r := bufio.NewReader(outR)
	magic := make([]byte, len(Magic))
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != Magic {
		t.Fatalf("magic %q %v", magic, err)
	}

	// five datagrams over loopback: each must show up exactly once
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, _ := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	defer cli.Close()
	port := srv.LocalAddr().(*net.UDPAddr).Port

	hits := make(chan *Packet, 100)
	go func() {
		for {
			f, err := ReadFrame(r)
			if err != nil {
				close(hits)
				return
			}
			if p := Decode(f); p.Proto == "UDP" && p.DstPort == port {
				hits <- p
			}
		}
	}()
	for i := 0; i < 5; i++ {
		_, _ = cli.Write([]byte("hello faw"))
		time.Sleep(30 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	inW.Close() // parent goes away: the helper must stop
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("helper: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("helper did not stop when stdin closed")
	}
	n := 0
	for p := range hits {
		n++
		if p.Iface != "lo" || p.Src != "127.0.0.1" || !bytes.Contains(p.Data, []byte("hello faw")) {
			t.Errorf("unexpected packet %+v", p)
		}
	}
	if n != 5 {
		t.Errorf("saw %d copies of 5 datagrams (loopback duplicates not removed?)", n)
	}
}

// ---- payload (the Data layer)

func TestPayloadTCPHTTP(t *testing.T) {
	body := "GET /api/tags HTTP/1.1\r\nHost: localhost:11434\r\n\r\n"
	f := ethFrame(eth(0x0800, ip4(6, "10.0.0.9", "10.0.0.2", tcp(40000, 11434, 0x18, 1, 1, []byte(body)))))
	p := Decode(f)
	if string(p.Payload()) != body {
		t.Fatalf("payload %q", p.Payload())
	}
	if off := p.PayloadOffset(); off != 14+20+20 || string(p.Data[off:]) != body {
		t.Errorf("offset %d", off)
	}
	if p.Encrypted() {
		t.Error("plain HTTP is not encrypted")
	}
}

func TestPayloadUDPUnknownHasDataLayer(t *testing.T) {
	f := ethFrame(eth(0x0800, ip4(17, "10.0.0.9", "10.0.0.2", udp(5000, 6000, []byte("hello udp")))))
	p := Decode(f)
	if string(p.Payload()) != "hello udp" || p.PayloadOffset() != 14+20+8 {
		t.Fatalf("%q at %d", p.Payload(), p.PayloadOffset())
	}
	L := p.Layers()
	top := L[len(L)-1]
	if top.Name != "Data" {
		t.Fatalf("top layer %q", top.Name)
	}
	var text, length string
	for _, fl := range top.Fields {
		switch fl.Name {
		case "Text":
			text = fl.Value
		case "Length":
			length = fl.Value
		}
	}
	if text != "hello udp" || length != "9 bytes" {
		t.Errorf("fields %+v", top.Fields)
	}
}

func TestPayloadNoneAndEncrypted(t *testing.T) {
	syn := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.1.1.1", tcp(1, 2, 0x02, 1, 0, nil)))))
	if syn.Payload() != nil || syn.PayloadOffset() != len(syn.Data) {
		t.Errorf("a SYN has no payload: %q at %d", syn.Payload(), syn.PayloadOffset())
	}
	arp := Decode(ethFrame(eth(0x0806, make([]byte, 28))))
	if arp.Payload() != nil {
		t.Errorf("ARP has no payload")
	}
	hello := Decode(ethFrame(eth(0x0800, ip4(6, "10.0.0.2", "1.1.1.1", tcp(50000, 443, 0x18, 1, 1, clientHello("example.org"))))))
	if !hello.Encrypted() || len(hello.Payload()) == 0 {
		t.Errorf("TLS: encrypted=%v payload=%d", hello.Encrypted(), len(hello.Payload()))
	}
}

func TestPayloadTruncatedFrame(t *testing.T) {
	full := eth(0x0800, ip4(6, "10.0.0.9", "10.0.0.2", tcp(40000, 80, 0x18, 1, 1, []byte("0123456789"))))
	f := ethFrame(full[:len(full)-4]) // snaplen cut the last 4 bytes
	f.Len = len(full)
	p := Decode(f)
	if string(p.Payload()) != "012345" {
		t.Errorf("payload %q", p.Payload())
	}
}

func TestFullSizePacketsRoundTrip(t *testing.T) {
	// a loopback packet is up to 64 KiB: the helper keeps all of it
	body := bytes.Repeat([]byte("0123456789abcdef"), 4000) // 64000 bytes
	f := frame(772, eth(0x0800, ip4(6, "127.0.0.1", "127.0.0.1", tcp(40000, 11434, 0x18, 1, 1, body))))
	f.Iface = "lo"
	var buf bytes.Buffer
	if err := WriteFrame(&buf, f); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(bufio.NewReader(&buf))
	if err != nil || len(got.Data) != len(f.Data) {
		t.Fatalf("frame lost data: %d of %d, %v", len(got.Data), len(f.Data), err)
	}
	if DefaultSnap < 65535 {
		t.Errorf("DefaultSnap %d would cut loopback packets", DefaultSnap)
	}
}

func TestSessionByteBudget(t *testing.T) {
	src := newFake()
	s := NewSession(1000)
	s.SetBudget(100 * 1024)
	if err := s.Start(func(string) (Source, error) { return src, nil }, "lo"); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	big := ethFrame(eth(0x0800, ip4(17, "10.0.0.2", "1.1.1.1", udp(1, 2, make([]byte, 10000)))))
	for i := 0; i < 40; i++ { // 400 kB against a 100 kB budget
		src.ch <- big
	}
	waitFor(t, "40 packets seen", func() bool { _, seen := s.Counts(); return seen == 40 })
	kept, _ := s.Counts()
	if kept < 1 || kept*len(big.Data) > 100*1024 {
		t.Errorf("kept %d packets of %d bytes against a 100 KiB budget", kept, len(big.Data))
	}
	if ps := s.Packets(nil); ps[len(ps)-1].No != 40 {
		t.Errorf("the newest packet must survive, got %d", ps[len(ps)-1].No)
	}
	s.Clear()
	src.ch <- big
	waitFor(t, "packet after clear", func() bool { k, _ := s.Counts(); return k == 1 })
}
