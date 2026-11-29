package netinfo

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

const netDev = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0
wlp2s0: 5000000    4000    1    2    0     0          0         0   800000    3000    3    4    0     0       0          0
wgnord:12345678     100    0    0    0     0          0         0    22222      50    0    0    0     0       0          0
`

func TestParseNetDev(t *testing.T) {
	got := ParseNetDev(netDev)
	if len(got) != 3 {
		t.Fatalf("got %d interfaces: %+v", len(got), got)
	}
	w := got[1]
	if w.Name != "wlp2s0" || w.RxBytes != 5000000 || w.RxErrs != 1 || w.RxDrop != 2 || w.TxBytes != 800000 || w.TxPackets != 3000 || w.TxErrs != 3 || w.TxDrop != 4 {
		t.Errorf("wlp2s0 = %+v", w)
	}
	if got[2].Name != "wgnord" || got[2].RxBytes != 12345678 { // name glued to the number
		t.Errorf("glued name = %+v", got[2])
	}
	if len(ParseNetDev("")) != 0 || len(ParseNetDev("garbage\nfoo: 1 2\n")) != 0 {
		t.Error("garbage should parse to nothing")
	}
}

func TestMonitorRates(t *testing.T) {
	m := NewMonitor(3)
	t0 := time.Unix(1000, 0)
	snap := func(rx, tx uint64) []Counters {
		return []Counters{{Name: "eth0", RxBytes: rx, TxBytes: tx}, {Name: "lo"}}
	}

	m.Update(t0, snap(1000, 100))
	if r := m.Rate("eth0"); r.Rx != 0 {
		t.Errorf("first sample can't have a rate, got %+v", r)
	}
	if rx, _ := m.History("eth0"); len(rx) != 0 {
		t.Errorf("no history after first sample")
	}

	m.Update(t0.Add(2*time.Second), snap(5000, 300)) // 4000 B in 2 s
	if r := m.Rate("eth0"); r.Rx != 2000 || r.Tx != 100 {
		t.Errorf("rate = %+v, want 2000/100", r)
	}

	// Counter reset (interface recreated): rate 0, not a huge wraparound.
	m.Update(t0.Add(3*time.Second), snap(10, 10))
	if r := m.Rate("eth0"); r.Rx != 0 || r.Tx != 0 {
		t.Errorf("counter reset gave %+v", r)
	}

	m.Update(t0.Add(4*time.Second), snap(110, 20))
	m.Update(t0.Add(5*time.Second), snap(310, 20))
	rx, tx := m.History("eth0")
	if !reflect.DeepEqual(rx, []float64{0, 100, 200}) || !reflect.DeepEqual(tx, []float64{0, 10, 0}) {
		t.Errorf("history should be capped at 3, oldest first: rx %v tx %v", rx, tx)
	}
	rx[0] = 999 // History returns copies
	if rx2, _ := m.History("eth0"); rx2[0] != 0 {
		t.Error("History must return a copy")
	}

	// Interfaces that vanish are forgotten.
	m.Update(t0.Add(6*time.Second), []Counters{{Name: "lo"}})
	if _, ok := m.Counters("eth0"); ok {
		t.Error("eth0 should be forgotten")
	}
	if rx, _ := m.History("eth0"); len(rx) != 0 {
		t.Error("history should be dropped with the interface")
	}
}

func TestNamesOrder(t *testing.T) {
	m := NewMonitor(1)
	m.Update(time.Unix(1, 0), []Counters{{Name: "wlp2s0"}, {Name: "lo"}, {Name: "docker0"}, {Name: "wgnord"}})
	if got := m.Names(); !reflect.DeepEqual(got, []string{"docker0", "wgnord", "wlp2s0", "lo"}) {
		t.Errorf("names = %v", got)
	}
}

func TestBytesFormatting(t *testing.T) {
	tests := map[float64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1536: "1.5 KiB", 5 * 1024 * 1024: "5.0 MiB", 3.5 * 1024 * 1024 * 1024: "3.5 GiB"}
	for in, want := range tests {
		if got := Bytes(in); got != want {
			t.Errorf("Bytes(%v) = %q, want %q", in, got, want)
		}
	}
	if BytesRate(2048) != "2.0 KiB/s" {
		t.Errorf("BytesRate = %q", BytesRate(2048))
	}
	if math.IsNaN(0) {
		t.Fatal()
	}
}

func TestParseRoutes(t *testing.T) {
	routes := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wlp2s0	00000000	0100A8C0	0003	0	0	600	00000000	0	0	0
wlp2s0	0000A8C0	00000000	0001	0	0	600	00FFFFFF	0	0	0
wgnord	00000000	0100000A	0003	0	0	50	00000000	0	0	0
`
	got := ParseRoutes(routes)
	want := map[string]string{"wlp2s0": "192.168.0.1", "wgnord": "10.0.0.1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("routes = %v, want %v", got, want)
	}
}

func TestParseResolv(t *testing.T) {
	got := ParseResolv("# c\nsearch lan\nnameserver 192.168.0.106\nnameserver  1.1.1.1 \noptions edns0\n")
	if !reflect.DeepEqual(got, []string{"192.168.0.106", "1.1.1.1"}) {
		t.Errorf("dns = %v", got)
	}
}

const tcp4 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0
   1: 0100007F:2CA6 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 22222 1 0000000000000000 100 0 0 10 0
   2: 6900A8C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 33333 1 0000000000000000 100 0 0 10 0
   3: 6900A8C0:D2A0 0100A8C0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 44444 1 0000000000000000 100 0 0 10 0
`

const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:2CA6 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 66666 1 0000000000000000 100 0 0 10 0
`

const udp4 = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 77777 2 0000000000000000 0
  11: 6900A8C0:0044 0100A8C0:0043 01 00000000:00000000 00:00000000 00000000     0        0 88888 2 0000000000000000 0
`

func TestParseSockets(t *testing.T) {
	tcp := ParseSockets("tcp", tcp4)
	if len(tcp) != 3 { // the ESTABLISHED one (state 01) is skipped
		t.Fatalf("tcp4: %+v", tcp)
	}
	if tcp[0].Port != 8080 || !tcp[0].IP.IsUnspecified() || tcp[0].UID != 1000 || tcp[0].Inode != 11111 {
		t.Errorf("tcp[0] = %+v", tcp[0])
	}
	if tcp[1].Port != 11430 || !tcp[1].IP.IsLoopback() {
		t.Errorf("tcp[1] = %+v", tcp[1])
	}
	if tcp[2].Port != 22 || tcp[2].IP.String() != "192.168.0.105" {
		t.Errorf("tcp[2] = %+v (ip %v)", tcp[2], tcp[2].IP)
	}

	v6 := ParseSockets("tcp", tcp6)
	if len(v6) != 2 || !v6[0].IP.IsUnspecified() || !v6[1].IP.IsLoopback() || v6[1].IP.String() != "::1" {
		t.Errorf("tcp6: %+v", v6)
	}

	udp := ParseSockets("udp", udp4)
	if len(udp) != 1 || udp[0].Port != 5353 { // connected UDP (state 01) is not a listener
		t.Errorf("udp: %+v", udp)
	}
	if len(ParseSockets("tcp", "")) != 0 || len(ParseSockets("tcp", "header only")) != 0 {
		t.Error("empty input should give nothing")
	}
}

func TestMergeDualStack(t *testing.T) {
	socks := append(ParseSockets("tcp", tcp4), ParseSockets("tcp", tcp6)...)
	socks = append(socks, ParseSockets("udp", udp4)...)
	procs := map[uint64]Proc{
		11111: {PID: 10, Comm: "ollama"}, 55555: {PID: 10, Comm: "ollama"}, // same process, v4+v6
		22222: {PID: 20, Comm: "tool"}, 66666: {PID: 20, Comm: "tool"},
	}
	ls := Merge(socks, procs)

	find := func(proto string, port int) *Listener {
		for i := range ls {
			if ls[i].Proto == proto && ls[i].Port == port {
				return &ls[i]
			}
		}
		return nil
	}
	o := find("tcp", 8080)
	if o == nil || o.Addr != "*" || o.Scope != ScopeAny || !o.V4 || !o.V6 || o.Proc != "ollama" || o.PID != 10 || o.ProtoLabel() != "tcp" {
		t.Errorf("8080 should merge v4+v6 into one: %+v (all: %+v)", o, ls)
	}
	n := 0
	for _, l := range ls {
		if l.Port == 8080 {
			n++
		}
	}
	if n != 1 {
		t.Errorf("port 8080 appears %d times", n)
	}
	if l := find("tcp", 11430); l == nil || l.Scope != ScopeLocal || l.Addr != "127.0.0.1" {
		t.Errorf("loopback listener = %+v", l)
	}
	if l := find("tcp", 22); l == nil || l.Scope != ScopeAddr || l.Addr != "192.168.0.105" || l.PID != 0 || l.Proc != "" {
		t.Errorf("specific-address listener (unknown owner) = %+v", l)
	}
	if l := find("udp", 5353); l == nil || l.ProtoLabel() != "udp" {
		t.Errorf("udp listener = %+v", l)
	}
	// Sorted by port.
	for i := 1; i < len(ls); i++ {
		if ls[i-1].Port > ls[i].Port {
			t.Errorf("not sorted by port: %+v", ls)
		}
	}
	if (Listener{Proto: "tcp", V6: true}).ProtoLabel() != "tcp6" {
		t.Error("v6-only should be labelled tcp6")
	}
}

func TestScanProcesses(t *testing.T) {
	root := t.TempDir()
	mk := func(pid, comm string, fds map[string]string) {
		dir := filepath.Join(root, pid, "fd")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(root, pid, "comm"), []byte(comm+"\n"), 0o644)
		for fd, target := range fds {
			if err := os.Symlink(target, filepath.Join(dir, fd)); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("123", "ollama", map[string]string{"3": "socket:[999]", "4": "/dev/null", "5": "anon_inode:[eventpoll]", "6": "socket:[1000]"})
	mk("456", "sshd", map[string]string{"3": "socket:[2000]"})
	_ = os.MkdirAll(filepath.Join(root, "self-not-a-pid"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "789"), 0o755) // no fd dir (unreadable): skipped

	got := ScanProcesses(root)
	want := map[uint64]Proc{999: {123, "ollama"}, 1000: {123, "ollama"}, 2000: {456, "sshd"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if len(ScanProcesses(filepath.Join(root, "missing"))) != 0 {
		t.Error("missing root should give an empty map")
	}
}

func TestReadAgainstRealProc(t *testing.T) {
	if _, err := os.Stat("/proc/net/dev"); err != nil {
		t.Skip("no /proc")
	}
	cs, err := ReadNetDev()
	if err != nil || len(cs) == 0 {
		t.Errorf("ReadNetDev: %v %v", cs, err)
	}
	if _, err := ReadListeners(); err != nil {
		t.Errorf("ReadListeners: %v", err)
	}
	if UserName(0) == "" {
		t.Error("UserName(0) empty")
	}
}
