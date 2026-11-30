package tui

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"faw/internal/capture"
	"faw/internal/netinfo"
)

// ---- a fake capture helper

type fakeCap struct {
	mu      sync.Mutex
	ch      chan capture.Frame
	closed  chan struct{}
	once    sync.Once
	failMsg string // if set, Next fails immediately with this helper error
}

func (f *fakeCap) Next() (capture.Frame, error) {
	if f.failMsg != "" {
		return capture.Frame{}, &capture.HelperError{Msg: f.failMsg}
	}
	select {
	case fr := <-f.ch:
		return fr, nil
	case <-f.closed:
		return capture.Frame{}, io.EOF
	}
}
func (f *fakeCap) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

type capWorld struct {
	mu      sync.Mutex
	opened  []string
	sources []*fakeCap
	needPW  func() bool // true while the helper would be refused by sudo
}

func (cw *capWorld) deps() *CaptureDeps {
	return &CaptureDeps{
		Open: func(iface string) (capture.Source, error) {
			cw.mu.Lock()
			defer cw.mu.Unlock()
			cw.opened = append(cw.opened, iface)
			s := &fakeCap{ch: make(chan capture.Frame, 100), closed: make(chan struct{})}
			if cw.needPW != nil && cw.needPW() {
				s.failMsg = "sudo: a password is required"
			}
			cw.sources = append(cw.sources, s)
			return s, nil
		},
		Cmd: func(iface string) string { return "sudo faw -capture-helper " + iface },
		Max: 50,
	}
}

func (cw *capWorld) src() *fakeCap {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return cw.sources[len(cw.sources)-1]
}

// ---- packet builders (just enough IPv4)

func be16b(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func eth4(proto byte, src, dst [4]byte, l4 []byte) []byte {
	ip := append([]byte{0x45, 0}, be16b(20+len(l4))...)
	ip = append(ip, 0, 1, 0x40, 0, 64, proto, 0, 0)
	ip = append(ip, src[:]...)
	ip = append(ip, dst[:]...)
	ip = append(ip, l4...)
	return append([]byte{1, 2, 3, 4, 5, 6, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 8, 0}, ip...)
}

func tcpSeg(sp, dp int, flags byte, payload []byte) []byte {
	h := append(be16b(sp), be16b(dp)...)
	h = append(h, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags)
	h = append(h, be16b(64240)...)
	h = append(h, 0, 0, 0, 0)
	return append(h, payload...)
}

func dnsQueryUDP(name string) []byte {
	q := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	h := append(be16b(40000), be16b(53)...)
	h = append(h, be16b(8+len(q))...)
	h = append(h, 0, 0)
	return append(h, q...)
}

func tlsHello(sni string) []byte {
	sn := append(append(be16b(len(sni)+3), 0), be16b(len(sni))...)
	sn = append(sn, sni...)
	ext := append(append(be16b(0), be16b(len(sn))...), sn...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0)
	body = append(body, be16b(len(ext))...)
	body = append(body, ext...)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append(append([]byte{0x16, 3, 1}, be16b(len(hs))...), hs...)
}

var (
	me   = [4]byte{10, 0, 0, 2}
	dnsS = [4]byte{192, 168, 0, 106}
	web  = [4]byte{93, 184, 216, 34}
)

func frames() []capture.Frame {
	mk := func(d []byte) capture.Frame {
		return capture.Frame{Time: time.Unix(1700000000, 0), Iface: "eth0", Hatype: 1, Proto: 0x0800, Len: len(d), Data: d}
	}
	return []capture.Frame{
		mk(eth4(17, me, dnsS, dnsQueryUDP("example.com"))),
		mk(eth4(6, me, web, tcpSeg(51234, 443, 0x02, nil))),
		mk(eth4(6, me, web, tcpSeg(51234, 443, 0x18, tlsHello("www.example.org")))),
	}
}

func capApp(t *testing.T, cw *capWorld) (*App, *world) {
	w := &world{t: t, authed: true, password: "pw"}
	a := testApp(t, w)
	a.capDeps = cw.deps()
	boot(a)
	return a, w
}

func feed(cw *capWorld, fs ...capture.Frame) {
	for _, f := range fs {
		cw.src().ch <- f
	}
}

func waitCount(t *testing.T, a *App, n int) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if _, seen := a.cap.sess.Counts(); seen >= n {
			a.capSync(a.cap)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("capture never reached %d packets", n)
}

func TestCaptureViewShowsPackets(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	if a.cap == nil || len(cw.opened) != 1 || cw.opened[0] != "any" {
		t.Fatalf("capture not started: %v", cw.opened)
	}
	feed(cw, frames()...)
	waitCount(t, a, 3)
	s := a.plainScreen()
	for _, want := range []string{"Packets", "any", "● live", "Source", "Destination", "Protocol",
		"Standard query 0xabcd A example.com", "51234 → 443 [SYN]", "Client Hello (SNI=www.example.org)",
		"Details", "Transport Layer Security", "Server name (SNI): www.example.org", "Bytes", "0000  01 02 03 04 05 06", "3 shown · 3 captured"} {
		if !strings.Contains(s, want) {
			t.Errorf("screen lacks %q:\n%s", want, s)
		}
	}
	if a.cap.selNo != 3 || !a.cap.follow {
		t.Errorf("should follow the newest packet: sel %d follow %v", a.cap.selNo, a.cap.follow)
	}
	// lower layers are folded until you ask for them
	if !strings.Contains(s, "▸ Ethernet") || strings.Contains(s, "Header length: 20 bytes") {
		t.Errorf("ethernet/ip should be folded:\n%s", s)
	}
	press(a, "e")
	if s := a.plainScreen(); !strings.Contains(s, "▾ Ethernet") || !strings.Contains(s, "Time to live: 64") {
		t.Errorf("e should unfold everything:\n%s", s)
	}
	press(a, "e")
	// the firewall panels are gone while the packet view is open
	if strings.Contains(s, "[1] Firewall") {
		t.Error("main panels should be hidden")
	}
}

func TestCaptureNavigationAndFollow(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	feed(cw, frames()...)
	waitCount(t, a, 3)

	press(a, "up")
	if a.cap.selNo != 2 || a.cap.follow {
		t.Fatalf("up: sel %d follow %v", a.cap.selNo, a.cap.follow)
	}
	if s := a.plainScreen(); !strings.Contains(s, "Transmission Control Protocol") || strings.Contains(s, "Server name (SNI)") {
		t.Errorf("details should follow the selection:\n%s", s)
	}
	// a new packet must not move the selection once we left the bottom
	feed(cw, frames()[0])
	waitCount(t, a, 4)
	if a.cap.selNo != 2 {
		t.Errorf("selection jumped to %d", a.cap.selNo)
	}
	press(a, "g")
	if a.cap.selNo != 1 {
		t.Errorf("g: %d", a.cap.selNo)
	}
	press(a, "G")
	if a.cap.selNo != 4 || !a.cap.follow {
		t.Errorf("G: %d follow %v", a.cap.selNo, a.cap.follow)
	}
	press(a, "k", "f")
	if a.cap.selNo != 3 || !a.cap.follow {
		t.Errorf("f should jump back to the newest: %d %v", a.cap.selNo, a.cap.follow)
	}
	a.capSync(a.cap)
	if a.cap.selNo != 4 {
		t.Errorf("following: %d", a.cap.selNo)
	}
}

func TestCaptureFilter(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	feed(cw, frames()...)
	waitCount(t, a, 3)

	press(a, "/", "dns")
	if s := a.plainScreen(); strings.Contains(s, "[SYN]") || !strings.Contains(s, "example.com") || !strings.Contains(s, "1 shown") {
		t.Errorf("dns filter:\n%s", s)
	}
	press(a, "bs", "bs", "bs", "tcp and port 443")
	if s := a.plainScreen(); strings.Contains(s, "example.com A") || !strings.Contains(s, "[SYN]") || !strings.Contains(s, "2 shown") {
		t.Errorf("tcp filter:\n%s", s)
	}
	// a half-typed expression is reported but the working filter stays
	press(a, " (")
	s := a.plainScreen()
	if !strings.Contains(s, "expression ends early") || !strings.Contains(s, "2 shown") {
		t.Errorf("syntax error should show and keep the old filter:\n%s", s)
	}
	press(a, "bs", "enter")
	if a.cap.editing || a.cap.filter == nil {
		t.Error("enter should keep the filter")
	}
	if !strings.Contains(a.plainScreen(), "Filter /: tcp and port 443") {
		t.Error("the bar should show the active filter")
	}
	press(a, "esc") // first esc clears the filter, the view stays
	if a.cap == nil || a.cap.filter != nil || !strings.Contains(a.plainScreen(), "3 shown") {
		t.Fatalf("esc should clear the filter only:\n%s", a.plainScreen())
	}
	press(a, "/", "nomatchatall", "enter")
	if !strings.Contains(a.plainScreen(), "no packet matches the filter") {
		t.Error("empty result should say so")
	}
}

func TestCapturePauseClearAndInterfaces(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	feed(cw, frames()...)
	waitCount(t, a, 3)

	press(a, " ")
	if !strings.Contains(a.plainScreen(), "⏸ paused") {
		t.Error("should say paused")
	}
	feed(cw, frames()[0])
	time.Sleep(40 * time.Millisecond)
	if kept, _ := a.cap.sess.Counts(); kept != 3 {
		t.Errorf("a paused capture kept a packet: %d", kept)
	}
	press(a, " ")
	feed(cw, frames()[0])
	waitCount(t, a, 4)

	press(a, "c")
	if k, _ := a.cap.sess.Counts(); k != 0 || !strings.Contains(a.plainScreen(), "waiting for packets") {
		t.Error("clear should empty the list")
	}

	press(a, "i") // any → lo → eth0 (the order of the fake /proc/net/dev)
	press(a, "i")
	if got := strings.Join(cw.opened, ","); got != "any,lo,eth0" {
		t.Errorf("interfaces tried: %s", got)
	}
	if a.cap.iface != "eth0" || !strings.Contains(a.plainScreen(), "eth0") {
		t.Errorf("iface %q", a.cap.iface)
	}
	select {
	case <-cw.sources[0].closed:
	default:
		t.Error("switching interface should stop the old helper")
	}
}

func TestCaptureSavePcap(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	press(a, "w")
	if !strings.Contains(a.plainScreen(), "nothing to save") {
		t.Error("saving nothing should say so")
	}
	feed(cw, frames()...)
	waitCount(t, a, 3)
	press(a, "/", "tcp", "enter", "w")
	files, _ := filepath.Glob(filepath.Join(home, "faw-any-*.pcap"))
	if len(files) != 1 {
		t.Fatalf("pcap files: %v", files)
	}
	b, _ := os.ReadFile(files[0])
	if binary.LittleEndian.Uint32(b) != 0xa1b2c3d4 || binary.LittleEndian.Uint32(b[20:]) != 113 {
		t.Errorf("bad pcap header %x", b[:24])
	}
	// two records: only the shown (tcp) packets were written
	n, rest := 0, b[24:]
	for len(rest) >= 16 {
		l := int(binary.LittleEndian.Uint32(rest[8:]))
		rest, n = rest[16+l:], n+1
	}
	if n != 2 || len(rest) != 0 {
		t.Errorf("records: %d, leftover %d", n, len(rest))
	}
	if !strings.Contains(a.plainScreen(), "saved 2 packets → ~/faw-any-") {
		t.Errorf("note missing:\n%s", a.plainScreen())
	}
}

func TestCaptureAsksForSudoPassword(t *testing.T) {
	cw := &capWorld{}
	a, w := capApp(t, cw)
	w.authed = false
	cw.needPW = func() bool { return !w.authed }
	press(a, "p")
	for i := 0; i < 400 && a.pop == nil; i++ {
		time.Sleep(5 * time.Millisecond)
		a.capPoll()
	}
	if a.pop == nil || a.pop.kind != popPassword || !strings.Contains(a.plainScreen(), "faw -capture-helper any") {
		t.Fatalf("expected the password popup naming the helper:\n%s", a.plainScreen())
	}
	authenticate(t, a, "pw")
	if len(cw.opened) != 2 {
		t.Fatalf("capture should restart after the password: %v", cw.opened)
	}
	feed(cw, frames()...)
	waitCount(t, a, 3)
	if !strings.Contains(a.plainScreen(), "Client Hello") {
		t.Error("packets should flow after authenticating")
	}
}

func TestCaptureEscAfterPasswordCancelled(t *testing.T) {
	cw := &capWorld{}
	a, w := capApp(t, cw)
	w.authed = false
	cw.needPW = func() bool { return !w.authed }
	press(a, "p")
	for i := 0; i < 400 && a.pop == nil; i++ {
		time.Sleep(5 * time.Millisecond)
		a.capPoll()
	}
	press(a, "esc") // cancel the password
	if a.pop != nil || a.afterAuth != nil {
		t.Error("cancel should clear the popup and the retry")
	}
	if s := a.plainScreen(); !strings.Contains(s, "needs the sudo password — press r") {
		t.Errorf("should explain what to do:\n%s", s)
	}
	press(a, "r")
	for i := 0; i < 400 && a.pop == nil; i++ {
		time.Sleep(5 * time.Millisecond)
		a.capPoll()
	}
	if a.pop == nil {
		t.Error("r should ask again")
	}
}

func TestCaptureCloseStopsHelper(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	press(a, "q")
	if a.cap != nil || a.capLive.Load() {
		t.Error("q should close the packet view")
	}
	select {
	case <-cw.src().closed:
	default:
		t.Error("closing the view must stop the helper")
	}
	if !strings.Contains(a.plainScreen(), "Firewall") {
		t.Error("the panels should be back")
	}
	// esc closes too, when no filter is set
	press(a, "p", "esc")
	if a.cap != nil {
		t.Error("esc should close")
	}
}

func TestCaptureMouse(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	feed(cw, frames()...)
	waitCount(t, a, 3)
	in := a.cap.lay.list.inner()
	// header at in.y; first packet on the next row
	a.handle(keyEvent{key: keyMouse, btn: btnLeft, press: true, mx: 10, my: in.y + 1})
	if a.cap.selNo != 1 || a.cap.follow {
		t.Errorf("click: sel %d follow %v", a.cap.selNo, a.cap.follow)
	}
	a.handle(keyEvent{key: keyMouse, btn: btnWheelDown, press: true, mx: 10, my: in.y + 1})
	if a.cap.selNo != 3 {
		t.Errorf("wheel in the list moves the selection: %d", a.cap.selNo)
	}
	// wheel over the details pane scrolls the details, not the selection
	d := a.cap.lay.detail
	a.handle(keyEvent{key: keyMouse, btn: btnWheelDown, press: true, mx: d.x + 2, my: d.y + 2})
	if a.cap.selNo != 3 {
		t.Error("wheel over details must not change the selection")
	}
	// main-panel clicks don't leak through
	if a.focus != pFirewall {
		t.Error("focus changed")
	}
}

func TestCaptureNarrowTerminalAndHelp(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	a.w, a.h = 80, 30
	press(a, "p")
	feed(cw, frames()...)
	waitCount(t, a, 3)
	s := a.plainScreen()
	if !strings.Contains(s, "Details") || strings.Contains(s, "Bytes") {
		t.Errorf("narrow: details first:\n%s", s)
	}
	press(a, "x")
	if s := a.plainScreen(); !strings.Contains(s, "Bytes") || !strings.Contains(s, "0000  01 02 03") {
		t.Errorf("x should show the bytes:\n%s", s)
	}
	press(a, "?")
	if s := a.plainScreen(); !strings.Contains(s, "Keybindings") {
		t.Error("help should open over the packet view")
	}
	press(a, "q") // closes the help only
	if a.cap == nil || a.pop != nil {
		t.Error("q in help should only close help")
	}
}

func TestCaptureRedrawLoopSafe(t *testing.T) {
	// many frames and many redraws, as the real loop does
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	var out bytes.Buffer
	a.out = &out
	press(a, "p")
	for i := 0; i < 200; i++ {
		feed(cw, frames()...)
		a.draw()
	}
	waitCount(t, a, 100)
	a.draw()
	if kept, _ := a.cap.sess.Counts(); kept > 62 { // Max 50 + 25% slack
		t.Errorf("ring not trimmed: %d", kept)
	}
	if out.Len() == 0 {
		t.Error("nothing drawn")
	}
}

// ---- live traffic preview in the Listeners panel

func selectListener(t *testing.T, a *App, port int) {
	t.Helper()
	press(a, "5", "up", "up", "up")
	for i := 0; i < 6; i++ {
		row, _ := a.current(pListen)
		if l, ok := a.listenerByKey(row.key); ok && l.Port == port {
			return
		}
		press(a, "down")
	}
	t.Fatalf("listener %d not found", port)
}

func listenFrames() []capture.Frame {
	mk := func(d []byte) capture.Frame {
		return capture.Frame{Time: time.Unix(1700000000, 0), Iface: "eth0", Hatype: 1, Proto: 0x0800, Len: len(d), Data: d}
	}
	ollama := [4]byte{10, 0, 0, 9}
	return []capture.Frame{
		mk(eth4(6, ollama, me, tcpSeg(40000, 11434, 0x02, nil))),
		mk(eth4(6, me, web, tcpSeg(51234, 443, 0x02, nil))), // someone else's traffic
		mk(eth4(6, me, ollama, tcpSeg(11434, 40000, 0x12, nil))),
	}
}

func waitPeek(t *testing.T, a *App, n int) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if _, seen := a.peek.sess.Counts(); seen >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("preview never reached %d packets", n)
}

func TestListenerPreview(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	selectListener(t, a, 11434)
	if s := a.plainScreen(); !strings.Contains(s, "press v to capture this port") {
		t.Fatalf("the hint should be there:\n%s", s)
	}
	if len(cw.opened) != 0 {
		t.Fatal("nothing may capture until asked")
	}
	press(a, "v")
	if a.peek == nil || len(cw.opened) != 1 || !a.capLive.Load() {
		t.Fatalf("v should start the preview: %v", cw.opened)
	}
	feed(cw, listenFrames()...)
	waitPeek(t, a, 3)
	s := a.plainScreen()
	for _, want := range []string{"Live traffic", "tcp port 11434", "● live", "2 packets", "1 in · 1 out", "(3 seen in all)",
		"10.0.0.9:40000", "10.0.0.2:11434", "[SYN] Seq=", "[SYN, ACK] Seq=", "● cap"} {
		if !strings.Contains(s, want) {
			t.Errorf("screen lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "51234 → 443") {
		t.Error("traffic on other ports must be filtered out")
	}

	// another listener: the same capture, a different filter
	selectListener(t, a, 5432)
	if s := a.plainScreen(); !strings.Contains(s, "tcp port 5432") || !strings.Contains(s, "waiting for traffic on this port") || strings.Contains(s, "[SYN") {
		t.Errorf("preview should follow the cursor:\n%s", s)
	}
	selectListener(t, a, 11434)
	if !strings.Contains(a.plainScreen(), "2 packets") {
		t.Error("the history of the port is still there")
	}

	// leaving the panel does not stop the capture, nor lose the history
	press(a, "1")
	if a.peek == nil || !a.capLive.Load() {
		t.Fatal("the capture goes on in the background")
	}
	select {
	case <-cw.src().closed:
		t.Fatal("helper stopped")
	default:
	}
	if !strings.Contains(a.plainScreen(), "● cap") {
		t.Error("the status line should say a capture runs")
	}
	selectListener(t, a, 11434)
	if !strings.Contains(a.plainScreen(), "2 packets") {
		t.Error("history lost after leaving the panel")
	}

	press(a, "v") // off
	if a.peek != nil || a.capLive.Load() {
		t.Error("v again should switch it off")
	}
	select {
	case <-cw.src().closed:
	default:
		t.Error("helper still running")
	}
}

func TestTrafficPaneBrowseAndDetails(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	selectListener(t, a, 11434)
	press(a, "v")
	feed(cw, listenFrames()...)
	waitPeek(t, a, 3)

	press(a, "L")
	if !a.peekFocused() {
		t.Fatal("L should move into the traffic pane")
	}
	s := a.plainScreen()
	for _, want := range []string{"Traffic: tcp port 11434", "Packets", "10.0.0.2:11434", "[SYN, ACK] Seq=", "Details", "Transmission Control Protocol",
		"Flags: 0x012 (SYN, ACK)", "x: bytes", "Back: H", "Pause: space", "Filter: /", "2 shown"} {
		if !strings.Contains(s, want) {
			t.Errorf("pane lacks %q:\n%s", want, s)
		}
	}
	if a.peek.selNo != 3 || !a.peek.follow {
		t.Errorf("starts on the newest packet: sel %d follow %v", a.peek.selNo, a.peek.follow)
	}
	// ↑ selects the first packet of the port, and its details replace the others
	press(a, "up")
	if a.peek.selNo != 1 || a.peek.follow {
		t.Fatalf("up: sel %d follow %v", a.peek.selNo, a.peek.follow)
	}
	if s := a.plainScreen(); !strings.Contains(s, "Flags: 0x002 (SYN)") || strings.Contains(s, "Flags: 0x012") {
		t.Errorf("details should follow the selection:\n%s", s)
	}
	// the arrows move the packets, not the listener list
	press(a, "down", "down", "down")
	if row, _ := a.current(pListen); !strings.Contains(row.key, "11434") {
		t.Errorf("list moved: %s", row.key)
	}
	if a.peek.selNo != 3 || !a.peek.follow {
		t.Errorf("down: sel %d follow %v", a.peek.selNo, a.peek.follow)
	}
	press(a, "g")
	// new packets arrive: the selection stays where it was
	feed(cw, listenFrames()[0])
	waitPeek(t, a, 4)
	a.plainScreen()
	if a.peek.selNo != 1 {
		t.Errorf("selection jumped to %d", a.peek.selNo)
	}
	press(a, "e")
	if s := a.plainScreen(); !strings.Contains(s, "Time to live: 64") {
		t.Errorf("e unfolds the lower layers:\n%s", s)
	}
	press(a, "x")
	if s := a.plainScreen(); !strings.Contains(s, "0000  01 02 03 04 05 06") {
		t.Errorf("x shows the bytes:\n%s", s)
	}

	press(a, "H")
	if a.peekFocused() || a.peek == nil {
		t.Fatal("H goes back to the list and keeps capturing")
	}
	press(a, "down") // the list moves again
	if row, _ := a.current(pListen); strings.Contains(row.key, "11434") {
		t.Error("list should be free again")
	}
}

func TestTrafficPanePauseFilterClearSave(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	selectListener(t, a, 11434)
	press(a, "v")
	feed(cw, listenFrames()...)
	waitPeek(t, a, 3)
	press(a, "L")

	press(a, " ")
	if s := a.plainScreen(); !strings.Contains(s, "⏸ paused") {
		t.Errorf("should say paused:\n%s", s)
	}
	feed(cw, listenFrames()[0])
	time.Sleep(40 * time.Millisecond)
	if kept, _ := a.peek.sess.Counts(); kept != 3 {
		t.Errorf("a paused capture kept a packet: %d", kept)
	}
	press(a, " ")

	// the typed filter narrows the port filter, it doesn't replace it
	press(a, "/", "ack")
	if s := a.plainScreen(); !strings.Contains(s, "1 shown") || strings.Contains(s, "[SYN] Seq") {
		t.Errorf("filter ack:\n%s", s)
	}
	press(a, "bs", "bs", "bs", "port 443")
	if s := a.plainScreen(); !strings.Contains(s, "0 shown") && !strings.Contains(s, "no packet matches") {
		t.Errorf("port 443 is outside this listener's port:\n%s", s)
	}
	press(a, "bs", "bs", "bs", "bs", "bs", "bs", "bs", "bs", "syn", "enter")
	if !strings.Contains(a.plainScreen(), "Filter /: syn") {
		t.Error("bar should show the filter")
	}
	press(a, "w")
	files, _ := filepath.Glob(filepath.Join(home, "faw-any-*.pcap"))
	if len(files) != 1 {
		t.Fatalf("pcap files: %v", files)
	}
	if st, _ := os.Stat(files[0]); st.Size() < 24+16+16+54 {
		t.Errorf("pcap too small: %d", st.Size())
	}

	press(a, "esc") // clears the filter, stays in the pane
	if !a.peekFocused() || a.peek.filter != nil {
		t.Fatal("first esc clears the filter")
	}
	press(a, "c")
	if k, _ := a.peek.sess.Counts(); k != 0 {
		t.Error("c clears the history")
	}
	press(a, "esc") // second esc leaves the pane
	if a.peekFocused() || a.peek == nil {
		t.Error("esc leaves the pane, the capture continues")
	}
}

func TestTrafficPaneMouseAndPanelSwitch(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	selectListener(t, a, 11434)
	press(a, "v")
	feed(cw, listenFrames()...)
	waitPeek(t, a, 3)
	press(a, "L")
	a.plainScreen()
	in := a.peek.lay.list.inner()
	a.handle(keyEvent{key: keyMouse, btn: btnLeft, press: true, mx: in.x + 5, my: in.y + 1})
	if a.peek.selNo != 1 || a.peek.follow {
		t.Errorf("click selects the first row: sel %d follow %v", a.peek.selNo, a.peek.follow)
	}
	a.handle(keyEvent{key: keyMouse, btn: btnWheelDown, press: true, mx: in.x + 5, my: in.y + 1})
	if a.peek.selNo != 3 {
		t.Errorf("wheel moves the selection: %d", a.peek.selNo)
	}
	// number keys switch panels and hand the keys back
	press(a, "2")
	if a.focus != pFirewall || a.peek == nil || a.peek.focused {
		t.Errorf("2: focus %v peek %v", a.focus, a.peek)
	}
	// a click on the list leaves the pane too
	press(a, "5", "L")
	a.plainScreen()
	a.handle(keyEvent{key: keyMouse, btn: btnLeft, press: true, mx: 3, my: a.computeLayout().panels[pListen].inner().y})
	if a.peekFocused() {
		t.Error("clicking the list returns the keys to it")
	}
}

func TestPacketViewFromListenerIsFiltered(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	selectListener(t, a, 11434)
	press(a, "v")
	first := cw.src()
	press(a, "L", "/", "ack", "enter") // a typed filter is carried over
	press(a, "p")
	if a.cap == nil || a.peek != nil {
		t.Fatal("p opens the packet view and ends the preview")
	}
	select {
	case <-first.closed:
	default:
		t.Error("only one helper may run: the preview's should be stopped")
	}
	if got := a.cap.filter.String(); got != "tcp port 11434 and (ack)" {
		t.Fatalf("prefilled filter %q", got)
	}
	feed(cw, listenFrames()...)
	waitCount(t, a, 3)
	s := a.plainScreen()
	if !strings.Contains(s, "1 shown · 3 captured") || strings.Contains(s, "51234 → 443") {
		t.Errorf("view should be filtered to the port:\n%s", s)
	}
	// from another panel there is no prefilter
	press(a, "q", "1", "p")
	if a.cap == nil || a.cap.filter != nil {
		t.Error("no listener focused: no prefilter")
	}
}

func TestListenerPreviewAsksForPassword(t *testing.T) {
	cw := &capWorld{}
	a, w := capApp(t, cw)
	w.authed = false
	cw.needPW = func() bool { return !w.authed }
	selectListener(t, a, 11434)
	press(a, "v")
	for i := 0; i < 400 && a.pop == nil; i++ {
		time.Sleep(5 * time.Millisecond)
		a.capPoll()
	}
	if a.pop == nil || a.pop.kind != popPassword {
		t.Fatalf("expected the password popup:\n%s", a.plainScreen())
	}
	authenticate(t, a, "pw")
	if len(cw.opened) != 2 || a.peek == nil {
		t.Fatalf("preview should restart after the password: %v", cw.opened)
	}
	feed(cw, listenFrames()...)
	waitPeek(t, a, 3)
	if !strings.Contains(a.plainScreen(), "2 packets") {
		t.Errorf("packets should flow:\n%s", a.plainScreen())
	}
}

// The highlighted row must stay on its socket when sockets come and go,
// and when the owning pid can't be read for a moment.
func TestListenerCursorSurvivesRefresh(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	selectListener(t, a, 11434)
	before, _ := a.current(pListen)
	cur := a.listeners
	a.sys.Listeners = func() ([]netinfo.Listener, error) {
		var out []netinfo.Listener
		out = append(out, netinfo.Listener{Proto: "tcp", Addr: "*", Port: 22, Scope: netinfo.ScopeAny, V4: true})
		for _, l := range cur {
			l.PID += 100 // the pid changed under us
			out = append(out, l)
		}
		return out, nil
	}
	a.refreshNetMeta()
	after, _ := a.current(pListen)
	if after.key != before.key {
		t.Errorf("cursor moved from %s to %s", before.key, after.key)
	}
}

// ---- data pane

func httpFrame(payload string) capture.Frame {
	d := eth4(6, [4]byte{10, 0, 0, 9}, me, tcpSeg(40000, 11434, 0x18, []byte(payload)))
	return capture.Frame{Time: time.Unix(1700000000, 0), Iface: "eth0", Hatype: 1, Proto: 0x0800, Len: len(d), Data: d}
}

const ollamaReq = "POST /api/generate HTTP/1.1\r\nHost: localhost:11434\r\nContent-Type: application/json\r\n\r\n" +
	`{"model":"llama3","prompt":"why is the sky blue?","stream":false}`

func TestDataLines(t *testing.T) {
	join := func(p *capture.Packet) string {
		l, _ := dataLines(p)
		return strings.Join(l, "\n")
	}
	p := capture.Decode(httpFrame(ollamaReq))
	got := join(p)
	for _, want := range []string{"POST /api/generate HTTP/1.1", "Host: localhost:11434", "{\n  \"model\": \"llama3\",", "  \"stream\": false\n}"} {
		if !strings.Contains(got, want) {
			t.Errorf("data lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\r") {
		t.Error("carriage returns must not reach the screen")
	}
	// a body that is not JSON stays as it was; tabs and control bytes are made safe
	got = join(capture.Decode(httpFrame("HTTP/1.1 200 OK\r\n\r\n{\"a\":")))
	if !strings.Contains(got, `{"a":`) {
		t.Errorf("partial JSON should stay raw: %q", got)
	}
	got = join(capture.Decode(httpFrame("a\tb\x00c\x1b[0m")))
	if got != "a    b·c·[0m" {
		t.Errorf("control bytes: %q", got)
	}
	// non-ASCII text survives
	if got := join(capture.Decode(httpFrame("привіт, світе"))); got != "привіт, світе" {
		t.Errorf("utf-8: %q", got)
	}
	// binary payloads are flagged
	bin := make([]byte, 64)
	for i := range bin {
		bin[i] = byte(i * 7)
	}
	if _, notes := dataLines(capture.Decode(httpFrame(string(bin)))); len(notes) == 0 || !strings.Contains(notes[0], "binary") {
		t.Errorf("binary note missing: %v", notes)
	}
	// TLS is ciphertext, a SYN has nothing
	if _, notes := dataLines(capture.Decode(frames()[2])); len(notes) == 0 || !strings.Contains(notes[0], "encrypted") {
		t.Errorf("TLS note missing: %v", notes)
	}
	if l, n := dataLines(capture.Decode(frames()[1])); l != nil || n != nil {
		t.Errorf("SYN should have no data: %v %v", l, n)
	}
	// cut by the snap length
	f := httpFrame(ollamaReq)
	f.Data, f.Len = f.Data[:len(f.Data)-20], len(f.Data)
	if _, notes := dataLines(capture.Decode(f)); len(notes) == 0 || !strings.Contains(notes[0], "cut off") {
		t.Errorf("truncation note missing: %v", notes)
	}
}

func TestHexLinesDimHeaders(t *testing.T) {
	data := []byte("HEADERpayload!")
	L := hexLines(data, 70, 6)
	if len(L) != 1 {
		t.Fatalf("%d rows", len(L))
	}
	var hdr, pay string
	for _, sg := range L[0] {
		switch sg.st {
		case dim:
			hdr += sg.t
		default:
			pay += sg.t
		}
	}
	if !strings.Contains(hdr, "48 45 41 44 45 52") || !strings.Contains(hdr, "HEADER") || strings.Contains(hdr, "70 61") {
		t.Errorf("header part %q", hdr)
	}
	if !strings.Contains(pay, "70 61 79") || !strings.Contains(pay, "payload!") || strings.Contains(pay, "48 45") {
		t.Errorf("payload part %q", pay)
	}
}

func TestCaptureDataPane(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	feed(cw, frames()[1], httpFrame(ollamaReq))
	waitCount(t, a, 2)
	s := a.plainScreen()
	if !strings.Contains(s, "Bytes") || !strings.Contains(s, "data at 0x0036") || strings.Contains(s, "\"model\": \"llama3\"") {
		t.Errorf("bytes first, pointing at the data:\n%s", s)
	}
	press(a, "d")
	s = a.plainScreen()
	for _, want := range []string{"Data", "bytes · o: editor · d: back", "POST /api/generate HTTP/1.1", "\"model\": \"llama3\"", "\"prompt\": \"why is the sky blue?\"", "Details", "Hypertext Transfer Protocol"} {
		if !strings.Contains(s, want) {
			t.Errorf("data view lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "0000  01 02 03") {
		t.Error("the data pane replaces the bytes beside the details")
	}
	// a packet without data says so
	press(a, "up")
	if s := a.plainScreen(); !strings.Contains(s, "no application data in this packet") {
		t.Errorf("SYN data pane:\n%s", s)
	}
	press(a, "d")
	if s := a.plainScreen(); !strings.Contains(s, "0000  01 02 03") || strings.Contains(s, "d: back") {
		t.Errorf("d again goes back to the bytes:\n%s", s)
	}
}

func TestCaptureDataPaneNarrowAndScroll(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	a.w, a.h = 80, 24
	press(a, "p")
	long := "GET / HTTP/1.1\r\nX-First: 1\r\n" + strings.Repeat("X-Header: value\r\n", 30) + "\r\n"
	feed(cw, httpFrame(long))
	waitCount(t, a, 1)
	press(a, "d")
	s := a.plainScreen()
	if !strings.Contains(s, "Data") || !strings.Contains(s, "X-First: 1") || strings.Contains(s, "Transmission Control Protocol") {
		t.Errorf("narrow: data instead of details:\n%s", s)
	}
	n := strings.Count(s, "X-Header")
	press(a, "J", "J", "J")
	if s2 := a.plainScreen(); strings.Contains(s2, "X-First: 1") || !strings.Contains(s2, "X-Header") || a.cap.dscroll == 0 {
		t.Errorf("J should scroll the data (saw %d headers before):\n%s", n, s2)
	}
	press(a, "x") // bytes, scroll reset
	if a.cap.pane != paneBytes || a.cap.dscroll != 0 {
		t.Errorf("x: pane %v scroll %d", a.cap.pane, a.cap.dscroll)
	}
	press(a, "x")
	if a.cap.pane != paneDetails {
		t.Errorf("x again: pane %v", a.cap.pane)
	}
}

func TestTrafficPaneDataView(t *testing.T) {
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	selectListener(t, a, 11434)
	press(a, "v")
	feed(cw, httpFrame(ollamaReq))
	waitPeek(t, a, 1)
	press(a, "L", "d")
	s := a.plainScreen()
	for _, want := range []string{"Traffic: tcp port 11434", "Data", "POST /api/generate HTTP/1.1", "\"model\": \"llama3\"", "Data: d"} {
		if !strings.Contains(s, want) {
			t.Errorf("pane lacks %q:\n%s", want, s)
		}
	}
	press(a, "d")
	if s := a.plainScreen(); !strings.Contains(s, "Hypertext Transfer Protocol") {
		t.Errorf("d again shows the details:\n%s", s)
	}
}

// ---- open in the editor

// fakeEditor installs an $EDITOR that records what it was given: the file
// name, its content and whether it was still there.
func fakeEditor(t *testing.T, exit int) (outDir string) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "ed.sh")
	body := fmt.Sprintf(`#!/bin/sh
n=$#
for f; do :; done  # the file is the last argument
printf '%%s' "$f" > %[1]s/path
cp "$f" %[1]s/content
echo "$n" > %[1]s/argc
exit %[2]d
`, dir, exit)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", script+" --flag")
	return dir
}

func TestOpenDataInEditor(t *testing.T) {
	dir := fakeEditor(t, 0)
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	var suspended int
	a.suspend = func(run func()) { suspended++; run() }
	press(a, "p")
	feed(cw, httpFrame(ollamaReq))
	waitCount(t, a, 1)
	press(a, "o")
	if suspended != 1 {
		t.Fatalf("the UI should be put away around the editor (%d)", suspended)
	}
	got, err := os.ReadFile(filepath.Join(dir, "content"))
	if err != nil {
		t.Fatal("the editor never ran:", err)
	}
	want := "POST /api/generate HTTP/1.1\nHost: localhost:11434\nContent-Type: application/json\n\n{\n  \"model\": \"llama3\",\n  \"prompt\": \"why is the sky blue?\",\n  \"stream\": false\n}\n"
	if string(got) != want {
		t.Errorf("file content:\n%q\nwant\n%q", got, want)
	}
	path, _ := os.ReadFile(filepath.Join(dir, "path"))
	if !strings.HasSuffix(string(path), "faw-packet-1.http") {
		t.Errorf("file name %q", path)
	}
	if _, err := os.Stat(string(path)); !os.IsNotExist(err) {
		t.Errorf("the temporary file should be gone: %v", err)
	}
	// "$EDITOR --flag" is split by the shell: the editor got the flag and the file
	if argc, _ := os.ReadFile(filepath.Join(dir, "argc")); strings.TrimSpace(string(argc)) != "2" {
		t.Errorf("editor arguments: %s", argc)
	}
	if a.cap == nil || a.pop != nil {
		t.Error("the packet view should still be open")
	}
}

func TestOpenDataKinds(t *testing.T) {
	bin := make([]byte, 64)
	for i := range bin {
		bin[i] = byte(i * 7)
	}
	for _, tc := range []struct {
		name, payload, ext, content string
	}{
		{"bare json", `{"a":1,"b":[true]}`, "json", "{\n  \"a\": 1,\n  \"b\": [\n    true\n  ]\n}\n"},
		{"text", "hello\r\nworld", "txt", "hello\nworld\n"},
		{"binary", string(bin), "bin", string(bin)},
	} {
		d := capture.Decode(httpFrame(tc.payload))
		data, ext := dataFile(d)
		if ext != tc.ext || string(data) != tc.content {
			t.Errorf("%s: ext %q data %q", tc.name, ext, data)
		}
	}
}

func TestOpenDataNeedsDataAndAnEditor(t *testing.T) {
	dir := fakeEditor(t, 0)
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	feed(cw, frames()[1], httpFrame(ollamaReq)) // a SYN, then data
	waitCount(t, a, 2)

	press(a, "up", "o") // the SYN
	if _, err := os.Stat(filepath.Join(dir, "content")); err == nil {
		t.Error("a packet without data must not start the editor")
	}
	if s := a.plainScreen(); !strings.Contains(s, "packet 1 has no data to open") {
		t.Errorf("note missing:\n%s", s)
	}

	// no $EDITOR and nothing installed
	t.Setenv("EDITOR", "")
	t.Setenv("PATH", t.TempDir())
	press(a, "down", "o")
	if s := a.plainScreen(); !strings.Contains(s, "no editor found: set $EDITOR") {
		t.Errorf("no-editor note missing:\n%s", s)
	}
}

func TestOpenDataEditorFails(t *testing.T) {
	fakeEditor(t, 3)
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	feed(cw, httpFrame(ollamaReq))
	waitCount(t, a, 1)
	press(a, "o")
	if s := a.plainScreen(); !strings.Contains(s, "failed: exit status 3") {
		t.Errorf("failure note missing:\n%s", s)
	}
}

func TestOpenDataFromTrafficPane(t *testing.T) {
	dir := fakeEditor(t, 0)
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	selectListener(t, a, 11434)
	press(a, "v")
	feed(cw, httpFrame(ollamaReq))
	waitPeek(t, a, 1)
	press(a, "L", "o")
	got, err := os.ReadFile(filepath.Join(dir, "content"))
	if err != nil || !strings.Contains(string(got), `"model": "llama3"`) {
		t.Errorf("editor from the listener pane: %v %q", err, got)
	}
}

func TestOpenDataTruncatedPacketSaysSo(t *testing.T) {
	fakeEditor(t, 0)
	cw := &capWorld{}
	a, _ := capApp(t, cw)
	press(a, "p")
	f := httpFrame(ollamaReq)
	f.Data, f.Len = f.Data[:len(f.Data)-20], len(f.Data)
	feed(cw, f)
	waitCount(t, a, 1)
	press(a, "o")
	if s := a.plainScreen(); !strings.Contains(s, "only") || !strings.Contains(s, "bytes were captured") {
		t.Errorf("truncation note missing:\n%s", s)
	}
}
