package vpn

import (
	"net"
	"reflect"
	"testing"
	"time"
)

// fakeDNS answers every A query with 1.2.3.4. It returns its address.
func fakeDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP:", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			q := buf[:n]
			// question section = name labels, 0, type, class (drop EDNS etc.)
			end := 12
			for end < n && q[end] != 0 {
				end += int(q[end]) + 1
			}
			end += 5
			if end > n {
				continue
			}
			// header: id, flags=response/recursion, 1 question, 1 answer
			resp := append([]byte{}, q[:2]...)
			resp = append(resp, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
			resp = append(resp, q[12:end]...)
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
			pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestCheckDNSAnswered(t *testing.T) {
	addr := fakeDNS(t)
	r := CheckDNS(addr, "example.com", time.Second)
	if !r.OK {
		t.Fatalf("a working server should pass: %+v", r)
	}
}

func TestCheckDNSSilentServerTimesOut(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // listens, never answers
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	start := time.Now()
	r := CheckDNS(pc.LocalAddr().String(), "example.com", 300*time.Millisecond)
	if r.OK || r.Err == "" {
		t.Fatalf("a silent server must fail: %+v", r)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("timeout not honoured: %v", time.Since(start))
	}
}

func TestCheckDNSClosedPort(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := pc.LocalAddr().String()
	pc.Close()
	if r := CheckDNS(addr, "example.com", 500*time.Millisecond); r.OK {
		t.Fatalf("nothing is listening: %+v", r)
	}
}

func hooked(down ...string) (*Client, *[]string) {
	var asked []string
	bad := map[string]bool{}
	for _, d := range down {
		bad[d] = true
	}
	c := &Client{DNS: "192.168.0.106", Fallback: []string{"9.9.9.9", "1.1.1.1"}, CheckName: "example.com"}
	c.Check = func(s string) DNSResult {
		asked = append(asked, s)
		if bad[s] {
			return DNSResult{Server: s, Err: "timeout"}
		}
		return DNSResult{Server: s, OK: true, RTT: 5 * time.Millisecond}
	}
	return c, &asked
}

func TestPickDNSPrefersPrimary(t *testing.T) {
	c, asked := hooked()
	s, res := c.PickDNS()
	if s != "192.168.0.106" || len(res) != 1 || !reflect.DeepEqual(*asked, []string{"192.168.0.106"}) {
		t.Fatalf("%q %+v asked=%v", s, res, *asked)
	}
}

func TestPickDNSFallsBackInOrder(t *testing.T) {
	c, asked := hooked("192.168.0.106")
	s, res := c.PickDNS()
	if s != "9.9.9.9" {
		t.Fatalf("want first fallback, got %q", s)
	}
	if len(res) != 2 || res[0].OK || !res[1].OK {
		t.Fatalf("%+v", res)
	}
	// the primary gets a second chance (tunnel warm-up); fallbacks don't
	if !reflect.DeepEqual(*asked, []string{"192.168.0.106", "192.168.0.106", "9.9.9.9"}) {
		t.Fatalf("asked %v", *asked)
	}

	c, _ = hooked("192.168.0.106", "9.9.9.9")
	if s, _ := c.PickDNS(); s != "1.1.1.1" {
		t.Fatalf("second fallback expected, got %q", s)
	}
}

func TestPickDNSAllDownKeepsPrimary(t *testing.T) {
	c, _ := hooked("192.168.0.106", "9.9.9.9", "1.1.1.1")
	s, res := c.PickDNS()
	if s != "192.168.0.106" || len(res) != 3 {
		t.Fatalf("%q %+v", s, res)
	}
	for _, r := range res {
		if r.OK {
			t.Fatal("none should be ok")
		}
	}
}

func TestPickDNSDisabled(t *testing.T) {
	c := &Client{DNS: "192.168.0.106", Fallback: []string{"9.9.9.9"}} // no CheckName, no hook
	if s, res := c.PickDNS(); s != "192.168.0.106" || res != nil {
		t.Fatalf("with the check off the primary is used untested: %q %v", s, res)
	}
	c.DNS = ""
	if s, res := c.PickDNS(); s != "" || res != nil {
		t.Fatalf("empty dns leaves DNS alone: %q %v", s, res)
	}
}

func TestCandidatesDedupe(t *testing.T) {
	c := &Client{DNS: "9.9.9.9", Fallback: []string{"9.9.9.9", "1.1.1.1", ""}}
	if got := c.Candidates(); !reflect.DeepEqual(got, []string{"9.9.9.9", "1.1.1.1"}) {
		t.Fatalf("%v", got)
	}
}

func TestCheckAll(t *testing.T) {
	c, _ := hooked("9.9.9.9")
	res := c.CheckAll()
	if len(res) != 3 || !res[0].OK || res[1].OK || !res[2].OK {
		t.Fatalf("%+v", res)
	}
}
