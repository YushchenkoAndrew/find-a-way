package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"faw/internal/config"
	"faw/internal/firewall"
	"faw/internal/netinfo"
	"faw/internal/priv"
	"faw/internal/vpn"
)

// world is a fake machine: firewall state, sudo ticket, wgnord.
type world struct {
	t        *testing.T
	ports    []string // runtime-opened, "tcp 53317"
	config   []string // open by the NixOS configuration; survive a reset
	authed   bool
	password string
	vpnUp    bool
	vpnArg   string
	calls    []string // every command, as run (sudo included)
	failVPN  bool
	badPorts map[string]bool
}

func (w *world) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	cmdline := strings.TrimSpace(name + " " + strings.Join(args, " "))
	if name == "sudo" && len(args) > 0 && args[0] == "-S" { // Authenticate
		if strings.TrimSpace(stdin) != w.password {
			return "Sorry, try again.", errors.New("exit 1")
		}
		w.authed = true
		return "", nil
	}
	w.calls = append(w.calls, cmdline)
	if name == "sudo" {
		if !w.authed {
			return "sudo: a password is required", errors.New("exit 1")
		}
		name, args = args[1], args[2:] // sudo -n <cmd> ...
	}
	switch name {
	case "nixos-firewall-tool":
		switch args[0] {
		case "open":
			k := args[1] + " " + args[2]
			if w.badPorts[k] {
				return "refused", errors.New("exit 1")
			}
			w.ports = append(w.ports, k)
		case "reset":
			w.ports = nil
		case "show":
			var b strings.Builder
			for _, p := range append(append([]string{}, w.config...), w.ports...) {
				f := strings.Fields(p)
				fmt.Fprintf(&b, "-A nixos-fw -p %s -m %s --dport %s -j nixos-fw-accept\n", f[0], f[0], f[1])
			}
			return b.String(), nil
		}
	case "wgnord":
		if args[0] == "d" {
			w.vpnUp, w.vpnArg = false, ""
		} else {
			if w.failVPN {
				return "no such country", errors.New("exit 1")
			}
			w.vpnUp, w.vpnArg = true, args[1]
		}
	case "resolvconf":
		if w.vpnUp == false {
			return "no iface", errors.New("exit 1")
		}
	}
	return "", nil
}

func (w *world) has(sub string) bool {
	for _, c := range w.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func testApp(t *testing.T, w *world) *App {
	t.Helper()
	dir := t.TempDir()
	p := &priv.Sudo{Enabled: true, Run: w.run}
	v := vpn.New(vpn.Config{DNS: "10.0.0.1"}, p)
	v.Tool = "wgnord"
	v.Installed = func() bool { return true }
	v.Connected = func() bool { return w.vpnUp }
	cfg, _ := config.Load(filepath.Join(dir, "none.toml"))
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	sys := &Sys{
		NetDev: func() ([]netinfo.Counters, error) {
			return []netinfo.Counters{{Name: "lo"}, {Name: "eth0", RxBytes: 1000, TxBytes: 500}}, nil
		},
		Listeners: func() ([]netinfo.Listener, error) {
			return []netinfo.Listener{
				{Proto: "tcp", Addr: "*", Port: 11434, Scope: netinfo.ScopeAny, V4: true, PID: 7, Proc: "ollama"},
				{Proto: "tcp", Addr: "127.0.0.1", Port: 5432, Scope: netinfo.ScopeLocal, V4: true, PID: 8, Proc: "postgres"},
			}, nil
		},
		Info: func(n string) (netinfo.Info, error) {
			return netinfo.Info{Name: n, Up: true, MTU: 1500, Addrs: []string{"192.168.0.5/24"}}, nil
		},
		Gateways: func() map[string]string { return map[string]string{"eth0": "192.168.0.1"} },
		DNS:      func() []string { return []string{"192.168.0.106"} },
		Cmdline:  func(int) string { return "" },
	}
	a := newApp(Deps{
		FW: firewall.New("nixos-firewall-tool", p), VPN: v, Priv: p, Config: cfg,
		HistPath: filepath.Join(dir, "hist.json"), Countries: []string{"Germany", "Georgia", "France"},
		Sys: sys, Now: func() time.Time { return now },
	})
	a.w, a.h = 120, 36
	return a
}

func press(a *App, keys ...string) {
	for _, s := range keys {
		switch s {
		case "enter":
			a.handle(keyEvent{key: keyEnter})
		case "esc":
			a.handle(keyEvent{key: keyEsc})
		case "tab":
			a.handle(keyEvent{key: keyTab})
		case "down":
			a.handle(keyEvent{key: keyDown})
		case "up":
			a.handle(keyEvent{key: keyUp})
		case "bs":
			a.handle(keyEvent{key: keyBackspace})
		default:
			for _, r := range s {
				a.handle(keyEvent{key: keyRune, r: r})
			}
		}
	}
}

func boot(a *App) { a.queue = []job{{kind: jobShow}}; a.runJobs() }

func authenticate(t *testing.T, a *App, pw string) {
	t.Helper()
	if a.pop == nil || a.pop.kind != popPassword {
		t.Fatalf("expected password popup, screen:\n%s", a.plainScreen())
	}
	press(a, pw, "enter")
}

func TestLayoutRendersPanels(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	s := a.plainScreen()
	for _, want := range []string{"[1] Status", "[2] Firewall", "[3] VPN", "[4] Network", "[5] Listeners", "Command log", "LocalSend", "Germany", "Quit: q"} {
		if !strings.Contains(s, want) {
			t.Errorf("screen missing %q:\n%s", want, s)
		}
	}
}

func TestNoOverflowAtAnySize(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	for _, sz := range [][2]int{{60, 16}, {80, 24}, {99, 30}, {100, 30}, {120, 36}, {200, 60}, {59, 40}, {120, 15}} {
		a.w, a.h = sz[0], sz[1]
		for p := pStatus; p < nPanels; p++ {
			a.setFocus(p)
			rows := a.plainRows()
			if len(rows) != sz[1] {
				t.Fatalf("%v: %d rows", sz, len(rows))
			}
			for _, r := range rows {
				if n := len([]rune(r)); n != sz[0] {
					t.Fatalf("%v: row width %d: %q", sz, n, r)
				}
			}
		}
	}
	a.w, a.h = 40, 10
	if !strings.Contains(a.plainScreen(), "too small") {
		t.Error("expected too-small message")
	}
}

func TestEnterOpensThenClosesPreset(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "enter")
	if strings.Join(w.ports, ",") != "tcp 53317,udp 53317" {
		t.Fatalf("enter should open the preset: %v", w.ports)
	}
	if !strings.Contains(a.plainScreen(), "[✓] LocalSend") {
		t.Fatalf("row should show open:\n%s", a.plainScreen())
	}
	press(a, "enter")
	if len(w.ports) != 0 {
		t.Fatalf("enter again should close it: %v", w.ports)
	}
	if !strings.Contains(a.plainScreen(), "[ ] LocalSend") {
		t.Fatalf("row should show closed:\n%s", a.plainScreen())
	}
	if !w.has("nixos-firewall-tool reset") {
		t.Errorf("closing goes through reset: %v", w.calls)
	}
}

func TestClosingOnePresetKeepsOthersOpen(t *testing.T) {
	w := &world{t: t, authed: true, config: []string{"tcp 22"}}
	a := testApp(t, w)
	boot(a)
	press(a, "enter", "down", "enter") // open LocalSend and Weylus
	press(a, "up", "enter")            // close LocalSend
	if strings.Join(w.ports, ",") != "tcp 1701,tcp 9001" {
		t.Fatalf("Weylus must survive closing LocalSend: %v", w.ports)
	}
	if w.has("open tcp 22") {
		t.Errorf("config ports must not be re-opened by hand: %v", w.calls)
	}
	s := a.plainScreen()
	if !strings.Contains(s, "[ ] LocalSend") || !strings.Contains(s, "[✓] Weylus") {
		t.Fatalf("rows wrong:\n%s", s)
	}
}

func TestClosingConfigPortExplainsItself(t *testing.T) {
	w := &world{t: t, authed: true, config: []string{"tcp 11434"}}
	a := testApp(t, w)
	boot(a)
	press(a, "5", "enter") // ollama's port is open via the NixOS config
	found := false
	for _, l := range a.logs {
		found = found || (l.lvl == lvlErr && strings.Contains(l.msg, "NixOS configuration"))
	}
	if !found {
		t.Fatalf("expected an explanation in the log: %+v", a.logs)
	}
}

func TestCloseAsksForPasswordBeforeChangingAnything(t *testing.T) {
	w := &world{t: t, authed: true, password: "pw", ports: []string{"tcp 53317", "udp 53317"}}
	a := testApp(t, w)
	boot(a)
	w.authed = false
	press(a, "enter")
	authenticate(t, a, "pw")
	if len(w.ports) != 0 {
		t.Fatalf("close should finish after the password: %v", w.ports)
	}
}

func TestHAndLSwitchPanels(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	if a.focus != pFirewall {
		t.Fatalf("focus %v", a.focus)
	}
	press(a, "l")
	if a.focus != pVPN {
		t.Fatalf("l should go down to VPN, got %v", a.focus)
	}
	press(a, "l", "l", "l")
	if a.focus != pStatus {
		t.Fatalf("l should wrap to Status, got %v", a.focus)
	}
	press(a, "h")
	if a.focus != pListen {
		t.Fatalf("h should wrap up to Listeners, got %v", a.focus)
	}
	press(a, "h")
	if a.focus != pNet {
		t.Fatalf("h -> %v", a.focus)
	}
	if len(w.ports) != 0 {
		t.Error("h/l must not open anything")
	}
}

func TestOpenTwoPresets(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "enter", "down", "enter")
	want := []string{"tcp 53317", "udp 53317", "tcp 1701", "tcp 9001"}
	if strings.Join(w.ports, ",") != strings.Join(want, ",") {
		t.Fatalf("opened %v want %v", w.ports, want)
	}
}

func TestOpenOllamaPreset(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "down", "down", "down", "enter")
	if strings.Join(w.ports, ",") != "tcp 11434" {
		t.Fatalf("got %v", w.ports)
	}
}

func TestSudoPasswordPopupFlow(t *testing.T) {
	w := &world{t: t, password: "hunter2"}
	a := testApp(t, w)
	boot(a) // show needs auth -> popup
	if a.pop == nil || a.pop.kind != popPassword {
		t.Fatalf("expected password popup:\n%s", a.plainScreen())
	}
	s := a.plainScreen()
	if !strings.Contains(s, "Password") && !strings.Contains(s, "password") {
		t.Errorf("popup should mention password:\n%s", s)
	}
	press(a, "wrong", "enter")
	if a.pop == nil || a.pop.err == "" {
		t.Fatalf("wrong password should keep the popup with an error")
	}
	press(a, "bs", "bs", "bs", "bs", "bs", "hunter2")
	if got := a.plainScreen(); strings.Contains(got, "hunter2") {
		t.Fatalf("password must never be rendered:\n%s", got)
	}
	press(a, "enter")
	if a.pop != nil {
		t.Fatalf("popup should close after good password:\n%s", a.plainScreen())
	}
	if !a.authed || !a.rulesKnown {
		t.Errorf("authed=%v rulesKnown=%v", a.authed, a.rulesKnown)
	}
	for _, l := range a.logs {
		if strings.Contains(l.msg, "hunter2") || strings.Contains(l.msg, "wrong") {
			t.Fatalf("password leaked into log: %q", l.msg)
		}
	}
}

func TestPasswordPopupCancel(t *testing.T) {
	w := &world{t: t, password: "pw"}
	a := testApp(t, w)
	boot(a)
	press(a, "esc")
	if a.pop != nil {
		t.Fatal("esc should close the popup")
	}
	if len(a.queue) != 0 {
		t.Errorf("queue should be dropped on cancel: %v", a.queue)
	}
}

func TestQueueResumesAfterPassword(t *testing.T) {
	w := &world{t: t, authed: true, password: "pw"}
	a := testApp(t, w)
	boot(a)
	w.authed = false // ticket expires
	press(a, "enter")
	authenticate(t, a, "pw")
	if strings.Join(w.ports, ",") != "tcp 53317,udp 53317" {
		t.Fatalf("queued job should run after auth: %v", w.ports)
	}
}

func TestFailedPortDoesNotStopOthers(t *testing.T) {
	w := &world{t: t, authed: true, badPorts: map[string]bool{"tcp 53317": true}}
	a := testApp(t, w)
	boot(a)
	press(a, "enter")
	if len(w.ports) != 1 || w.ports[0] != "udp 53317" {
		t.Fatalf("got %v", w.ports)
	}
	found := false
	for _, l := range a.logs {
		found = found || l.lvl == lvlErr
	}
	if !found {
		t.Error("failure should be logged")
	}
}

func TestCustomPort(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "c", "8080, 5353/udp", "enter")
	if strings.Join(w.ports, ",") != "tcp 8080,udp 5353" {
		t.Fatalf("got %v", w.ports)
	}
	press(a, "c", "nope", "enter")
	if a.pop == nil || a.pop.err == "" {
		t.Fatal("bad spec should show an error in the popup")
	}
	press(a, "esc")
}

func TestResetConfirm(t *testing.T) {
	w := &world{t: t, authed: true, ports: []string{"tcp 1"}}
	a := testApp(t, w)
	boot(a)
	press(a, "x")
	if a.pop == nil || a.pop.kind != popConfirm {
		t.Fatal("x should ask for confirmation")
	}
	press(a, "esc")
	if len(w.ports) != 1 {
		t.Fatal("esc must not reset")
	}
	press(a, "x", "y")
	if len(w.ports) != 0 {
		t.Fatalf("reset didn't happen: %v", w.ports)
	}
}

func TestVPNConnectRecordsHistoryAndSorts(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "3")
	// default order starts with Germany; move to Poland (3rd) and connect
	press(a, "down", "down", "enter")
	if w.vpnArg != "Poland" {
		t.Fatalf("connected to %q; calls=%v", w.vpnArg, w.calls)
	}
	if !w.has("resolvconf -a wgnord -m 0 -x") {
		t.Errorf("DNS step missing: %v", w.calls)
	}
	if !a.vpnUp {
		t.Error("vpnUp should be set")
	}
	rows := a.rows(pVPN, 60)
	if len(rows) == 0 || !strings.Contains(rows[0].text, "Poland") {
		t.Fatalf("most recently used should sort first: %+v", rows[:2])
	}
	// persisted to disk
	if _, err := os.Stat(a.histPath); err != nil {
		t.Errorf("history not saved: %v", err)
	}
}

func TestVPNSwitchDisconnectsFirstOrReconnects(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "3", "enter")
	first := w.vpnArg
	press(a, "down", "enter")
	if w.vpnArg == first || w.vpnArg == "" {
		t.Fatalf("expected switch away from %q, got %q", first, w.vpnArg)
	}
}

func TestVPNFailedConnectSkipsDNS(t *testing.T) {
	w := &world{t: t, authed: true, failVPN: true}
	a := testApp(t, w)
	boot(a)
	press(a, "3", "enter")
	if w.has("resolvconf") {
		t.Errorf("DNS must be skipped after a failed connect: %v", w.calls)
	}
	// failed connects don't count as "used"
	if len(a.hist) != 0 {
		t.Errorf("history should stay empty: %v", a.hist)
	}
}

func TestVPNDisconnect(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "3", "enter", "d")
	if w.vpnUp {
		t.Fatal("d should disconnect")
	}
	if !w.has("wgnord d") {
		t.Errorf("calls=%v", w.calls)
	}
}

func TestVPNCustomCountryTabComplete(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "3", "n", "fr", "tab", "enter")
	if w.vpnArg != "France" {
		t.Fatalf("got %q calls=%v", w.vpnArg, w.calls)
	}
	press(a, "n", "bad;rm", "enter")
	if a.pop == nil || a.pop.err == "" {
		t.Fatal("invalid country must be rejected")
	}
}

func TestFilter(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "/", "weyl")
	if rows := a.rows(pFirewall, 60); len(rows) != 1 || !strings.Contains(rows[0].text, "Weylus") {
		t.Fatalf("filter rows: %+v", rows)
	}
	if !strings.Contains(a.plainScreen(), "Filter: weyl") {
		t.Errorf("filter prompt should show:\n%s", a.plainScreen())
	}
	press(a, "enter")
	if a.filtering || len(a.rows(pFirewall, 60)) != 1 {
		t.Fatal("enter keeps the filter, leaves input mode")
	}
	press(a, "esc") // clears the kept filter
	press(a, "/", "esc")
	if len(a.rows(pFirewall, 60)) < 4 {
		t.Fatalf("esc should clear the filter")
	}
}

func TestFilterExclude(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "/", "!local")
	for _, r := range a.rows(pFirewall, 60) {
		if strings.Contains(strings.ToLower(r.text), "localsend") {
			t.Fatal("!term should exclude")
		}
	}
}

func TestListenersPanelAndOpen(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "5")
	s := a.plainScreen()
	if !strings.Contains(s, "11434") || !strings.Contains(s, "ollama") {
		t.Fatalf("listeners missing:\n%s", s)
	}
	press(a, "enter")
	if len(w.ports) != 1 || w.ports[0] != "tcp 11434" {
		t.Fatalf("enter should open the port: %v", w.ports)
	}
	press(a, "enter")
	if len(w.ports) != 0 {
		t.Fatalf("enter again should close it: %v", w.ports)
	}
}

func TestListenersFilterExposed(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "5")
	n := len(a.rows(pListen, 60))
	press(a, "e")
	if m := len(a.rows(pListen, 60)); m >= n {
		t.Fatalf("exposed-only should hide loopback sockets: %d -> %d", n, m)
	}
}

func TestNetworkPanelShowsRates(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "4")
	s := a.plainScreen()
	for _, want := range []string{"eth0", "192.168.0.5", "192.168.0.1"} {
		if !strings.Contains(s, want) {
			t.Errorf("network view missing %q:\n%s", want, s)
		}
	}
}

func TestHelpPopup(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "?")
	if a.pop == nil || !strings.Contains(a.plainScreen(), "Keybindings") {
		t.Fatalf("help popup missing:\n%s", a.plainScreen())
	}
	press(a, "esc")
	if a.pop != nil {
		t.Fatal("esc closes help")
	}
}

func TestPopupIsFloatingAndCentered(t *testing.T) {
	w := &world{t: t, password: "pw"}
	a := testApp(t, w)
	boot(a)
	rows := a.plainRows()
	// the panels behind should still be visible on the left edge
	if !strings.Contains(rows[0], "Status") {
		t.Errorf("background lost behind popup: %q", rows[0])
	}
	found := -1
	for i, r := range rows {
		if strings.Contains(r, "assword") {
			found = i
		}
	}
	if found < a.h/4 || found > 3*a.h/4 {
		t.Errorf("popup not near the vertical center (row %d of %d)", found, a.h)
	}
}

func TestQuit(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "q")
	if !a.quit {
		t.Fatal("q should quit")
	}
	a2 := testApp(t, w)
	a2.handle(keyEvent{key: keyCtrlC})
	if !a2.quit {
		t.Fatal("ctrl-c should quit")
	}
}

func TestTickUpdatesRates(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	for i := 0; i < 4; i++ {
		a.tick()
	}
	_ = a.plainScreen() // must not panic with history present
}

func TestListenerPortNeverTruncated(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	a.listeners = []netinfo.Listener{{Proto: "tcp", Addr: "127.0.0.53", Port: 53, Scope: netinfo.ScopeLocal, V4: true}}
	for _, width := range []int{20, 30, 34, 50} {
		rows := a.listenRows(width)
		var b strings.Builder
		for _, s := range rows[0].line {
			b.WriteString(s.t)
		}
		if !strings.Contains(b.String(), ":53") {
			t.Errorf("width %d lost the port: %q", width, b.String())
		}
	}
}

func TestEnterOnLiveLocationDisconnects(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	press(a, "3", "enter")
	if !w.vpnUp {
		t.Fatal("enter should connect")
	}
	press(a, "enter") // the connected location sorts first, cursor follows it
	if w.vpnUp {
		t.Fatalf("enter on the connected location should disconnect; calls=%v", w.calls)
	}
}

func TestThemeColours(t *testing.T) {
	w := &world{t: t, authed: true}
	a := testApp(t, w)
	boot(a)
	out := a.view()
	if !strings.Contains(out, selBg) {
		t.Error("cursor row should use the selected-line background")
	}
	if !strings.Contains(out, "38;2;166;227;161") {
		t.Error("active border should be catppuccin green")
	}
	if !strings.Contains(out, "38;2;166;173;200") {
		t.Error("inactive borders should be #a6adc8")
	}
}

func TestBrailleGraph(t *testing.T) {
	rows := graph([]float64{0, 0, 100, 100, 0, 0}, 4, 2, 100, green, yellow, red)
	if len(rows) != 2 {
		t.Fatalf("rows=%d", len(rows))
	}
	for _, r := range rows {
		txt := ""
		for _, sg := range r {
			txt += sg.t
		}
		if n := len([]rune(txt)); n != 4 {
			t.Fatalf("width %d: %q", n, txt)
		}
		for _, c := range txt {
			if c != ' ' && (c < 0x2800 || c > 0x28ff) {
				t.Fatalf("non-braille %q in %q", c, txt)
			}
		}
	}
	// peak value fills the whole top cell on its columns; idle keeps a baseline dot
	bottom := []rune(rows[1][0].t)
	if bottom[3] == ' ' || bottom[0] != ' ' { // no data yet in cell 0
		t.Errorf("idle samples should still draw a baseline dot: %q", string(bottom))
	}
	top := []rune(rows[0][0].t)
	if top[2] != 0x28ff {
		t.Errorf("full-scale samples should fill the top cell: %U", top[2])
	}
	// empty history draws nothing, never panics
	_ = graph(nil, 10, 3, 0, green, yellow, red)
}
