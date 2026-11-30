package tui

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"faw/internal/firewall"
	"faw/internal/netinfo"
	"faw/internal/vpn"
)

// listRow is one entry of a list panel. key identifies it across redraws,
// text is what the filter matches against.
type listRow struct {
	key  string
	line line
	text string
}

// matchFilter: every space-separated term must appear (case-insensitive);
// a term starting with "!" must not.
func matchFilter(text, filter string) bool {
	text = strings.ToLower(text)
	for _, term := range strings.Fields(strings.ToLower(filter)) {
		if neg := strings.HasPrefix(term, "!"); neg {
			if t := term[1:]; t != "" && strings.Contains(text, t) {
				return false
			}
		} else if !strings.Contains(text, term) {
			return false
		}
	}
	return true
}

// rows returns the filtered rows of list panel p, built for a panel w
// columns wide, and keeps the panel's cursor valid.
func (a *App) rows(p panelID, w int) []listRow {
	var all []listRow
	switch p {
	case pFirewall:
		all = a.firewallRows(w)
	case pVPN:
		all = a.vpnRows(w)
	case pNet:
		all = a.netRows(w)
	case pListen:
		all = a.listenRows(w)
	}
	ls := &a.lists[p]
	var out []listRow
	for _, r := range all {
		if matchFilter(r.text, ls.filter) {
			out = append(out, r)
		}
	}
	// Keep the cursor on its item, or clamp it.
	if len(out) == 0 {
		ls.cursor, ls.curKey = 0, ""
		return out
	}
	found := false
	if ls.curKey != "" {
		for i, r := range out {
			if r.key == ls.curKey {
				ls.cursor, found = i, true
				break
			}
		}
	}
	if !found {
		ls.cursor = min(max(ls.cursor, 0), len(out)-1)
		ls.curKey = out[ls.cursor].key
	}
	return out
}

// current returns the row under the cursor of panel p.
func (a *App) current(p panelID) (listRow, bool) {
	rs := a.rows(p, 60)
	if len(rs) == 0 {
		return listRow{}, false
	}
	return rs[a.lists[p].cursor], true
}

// ---------------------------------------------------------------- firewall

func (a *App) presetByKey(key string) (firewall.Preset, bool) {
	for _, p := range a.cfg.Presets {
		if a.presetKey(p) == key {
			return p, true
		}
	}
	return firewall.Preset{}, false
}

func portsText(ps []firewall.Port) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, " ")
}

func (a *App) firewallRows(w int) []listRow {
	nameW := 6
	for _, p := range a.cfg.Presets {
		nameW = max(nameW, min(len([]rune(p.Name)), 12))
	}
	var out []listRow
	for _, p := range a.cfg.Presets {
		open, total := a.presetState(p)
		var box, stat seg
		switch {
		case a.rulesKnown && open == total:
			box, stat = styled("[✓]", green), styled("open", green)
		case a.rulesKnown && open > 0:
			box, stat = plain("[ ]"), styled("partial", yellow)
		case !a.rulesKnown:
			box, stat = plain("[ ]"), styled("?", dim)
		default:
			box, stat = plain("[ ]"), styled("closed", dim)
		}
		portsW := max(w-4-nameW-1-8-1, 3)
		out = append(out, listRow{
			key:  a.presetKey(p),
			text: p.Name + " " + portsText(p.Ports),
			line: ln(box, plain(" "), plain(padRight(fit(p.Name, nameW), nameW)), plain(" "),
				styled(padRight(fit(portsText(p.Ports), portsW), portsW), dim), plain(" "),
				styled(padRight(stat.t, 8), stat.st)),
		})
	}
	return out
}

// ---------------------------------------------------------------- vpn

func (a *App) locations() []vpn.Location { return vpn.SortLocations(a.cfg.Locations, a.hist) }

func (a *App) vpnRows(w int) []listRow {
	var out []listRow
	for _, l := range a.locations() {
		connected := a.vpnUp && strings.EqualFold(l.Arg, a.vpnCountry)
		mark := plain("  ")
		if connected {
			mark = styled("● ", green)
		}
		right := ""
		if u, ok := a.hist.Get(l.Arg); ok {
			right = ago(u.Last, a.now())
		}
		nameW := max(w-2-len(right)-1, 4)
		name := fit(l.Name, nameW)
		pad := max(w-2-len([]rune(name))-len(right), 1)
		out = append(out, listRow{
			key:  strings.ToLower(l.Arg),
			text: l.Name + " " + l.Arg,
			line: ln(mark, styled(name, boldIf(connected)), plain(strings.Repeat(" ", pad)), styled(right, dim)),
		})
	}
	return out
}

func boldIf(b bool) string {
	if b {
		return bold
	}
	return ""
}

// ago renders t relative to now: "just now", "5m ago", "3h ago", "2d ago".
func ago(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < 0, d < 45*time.Second:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
	return t.Format("2006-01-02")
}

// ---------------------------------------------------------------- network

func shortRate(b float64) string {
	switch {
	case b < 1:
		return "0"
	case b < 1024:
		return fmt.Sprintf("%.0fB", b)
	case b < 1024*1024:
		return fmt.Sprintf("%.0fK", b/1024)
	case b < 1024*1024*1024:
		return fmt.Sprintf("%.1fM", b/1024/1024)
	}
	return fmt.Sprintf("%.1fG", b/1024/1024/1024)
}

func (a *App) netRows(w int) []listRow {
	var out []listRow
	for _, n := range a.mon.Names() {
		info, haveInfo := a.ifInfo[n]
		rate := a.mon.Rate(n)
		nameSt := ""
		if haveInfo && !info.Up {
			nameSt = dim
		}
		l := ln(styled(padRight(fit(n, 8), 8), nameSt+boldIf(n == a.vpn.Iface)))
		ip := info.FirstIPv4()
		if rest := w - 8 - 1 - 14; rest >= 16 && ip != "" {
			l = append(l, plain(" "), styled(padRight(ip, 15), dim))
		}
		l = append(l,
			plain(" "), styled("↓", green), plain(padRight(shortRate(rate.Rx), 5)),
			plain(" "), styled("↑", cyan), plain(padRight(shortRate(rate.Tx), 5)))
		out = append(out, listRow{key: n, text: n + " " + strings.Join(info.Addrs, " "), line: l})
	}
	return out
}

// ---------------------------------------------------------------- listeners

func (a *App) listenerKey(l netinfo.Listener) string {
	return fmt.Sprintf("%s/%d/%s", l.Proto, l.Port, l.Addr) // not the pid: it can flicker between refreshes
}

// listenerState says how the firewall treats a listener.
func (a *App) listenerState(l netinfo.Listener) (text, st string) {
	switch {
	case l.Scope == netinfo.ScopeLocal:
		return "local", dim
	case !a.rulesKnown:
		return "?", dim
	case a.rules.Has(firewall.Port{Proto: firewall.Proto(l.Proto), Num: l.Port}):
		return "open", green
	}
	return "closed", yellow
}

func (a *App) listenRows(w int) []listRow {
	var out []listRow
	for _, l := range a.listeners {
		if a.exposedOnly && l.Scope == netinfo.ScopeLocal {
			continue
		}
		stText, stSt := a.listenerState(l)
		user := ""
		if l.PID != 0 || l.UID != 0 {
			user = netinfo.UserName(l.UID)
		}
		procW := 0
		if w >= 36 {
			procW = 10
		}
		addrW := max(w-5-1-6-1-procW, 8)
		// squeeze the address, never the port
		portStr := fmt.Sprintf(":%d", l.Port)
		addrPort := fit(l.Addr, max(addrW-len(portStr), 1)) + portStr
		l1 := ln(plain(padRight(l.ProtoLabel(), 5)), plain(padRight(fit(addrPort, addrW), addrW)), plain(" "))
		if procW > 0 {
			l1 = append(l1, styled(padRight(fit(l.Proc, procW-1), procW), dim))
		}
		l1 = append(l1, styled(padRight(stText, 6), stSt))
		out = append(out, listRow{
			key:  a.listenerKey(l),
			text: fmt.Sprintf("%s %d %s %s %s %s", l.ProtoLabel(), l.Port, l.Addr, l.Proc, user, stText),
			line: l1,
		})
	}
	return out
}

func (a *App) listenerByKey(key string) (netinfo.Listener, bool) {
	for _, l := range a.listeners {
		if a.listenerKey(l) == key {
			return l, true
		}
	}
	return netinfo.Listener{}, false
}

// ---------------------------------------------------------------- graphs

// Braille dots fill bottom-up: for each column the bit of the 1st..4th dot
// counted from the bottom of the cell.
var (
	dotsLeft  = [4]rune{0x40, 0x04, 0x02, 0x01}
	dotsRight = [4]rune{0x80, 0x20, 0x10, 0x08}
)

// graph draws values (newest last, right-aligned) as a dotted area chart,
// h rows of w cells. Every cell is a braille character holding 2 samples
// × 4 dot-rows, so the chart has twice the horizontal and four times the
// vertical resolution of the cell grid. Even a zero sample leaves one dot on
// the baseline, so an idle link still draws a dotted line. Colours run
// low→high through the three given styles.
func graph(vals []float64, w, h int, peak float64, lo, mid, hi string) []line {
	if peak <= 0 {
		peak = 1
	}
	n := 2 * w
	if len(vals) > n {
		vals = vals[len(vals)-n:]
	}
	// dots[i] is the dot height of sample slot i; -1 = no data yet
	dots := make([]int, n)
	off := n - len(vals)
	for i := range dots {
		dots[i] = -1
		if i >= off {
			dots[i] = min(max(int(math.Round(vals[i-off]/peak*float64(h*4))), 1), h*4)
		}
	}
	out := make([]line, h)
	for r := 0; r < h; r++ {
		base := (h - 1 - r) * 4
		frac := (float64(h-1-r) + 0.5) / float64(h)
		st := lo
		if frac > 0.8 {
			st = hi
		} else if frac > 0.5 {
			st = mid
		}
		cells := make([]rune, w)
		for c := range cells {
			bits := rune(0)
			for k := 0; k < min(max(dots[2*c]-base, 0), 4); k++ {
				bits |= dotsLeft[k]
			}
			for k := 0; k < min(max(dots[2*c+1]-base, 0), 4); k++ {
				bits |= dotsRight[k]
			}
			cells[c] = ' '
			if bits != 0 {
				cells[c] = 0x2800 + bits
			}
		}
		out[r] = ln(styled(string(cells), st))
	}
	return out
}

func maxOf(vals []float64, floor float64) float64 {
	m := floor
	for _, v := range vals {
		m = math.Max(m, v)
	}
	return m
}

// ---------------------------------------------------------------- detail (main) panel

// detail returns the title and content of the main panel for the focused
// panel, laid out for a w×h inner area.
func (a *App) detail(w, h int) (string, []line) {
	switch a.focus {
	case pFirewall:
		return a.firewallDetail()
	case pVPN:
		return a.vpnDetail()
	case pNet:
		return a.netDetail(w, h)
	case pListen:
		return a.listenDetail(w, h)
	}
	return "Overview", a.overview()
}

func kv(k, v string) line { return ln(styled(padRight(k, 11), dim), plain(v)) }

func (a *App) firewallDetail() (string, []line) {
	row, ok := a.current(pFirewall)
	if !ok {
		return "Firewall", []line{ln(styled("No presets match.", dim))}
	}
	p, _ := a.presetByKey(row.key)
	L := []line{ln(styled(p.Name, bold))}
	if p.Description != "" {
		L = append(L, ln(styled(p.Description, dim)))
	}
	L = append(L, ln(), ln(styled("Ports", bold)))
	for _, pt := range p.Ports {
		st := styled("unknown", dim)
		if a.rulesKnown {
			st = styled("closed", yellow)
			if a.rules.Has(pt) {
				st = styled("open", green)
			}
		}
		L = append(L, ln(plain("  "+padRight(pt.String(), 12)), st))
	}
	L = append(L, ln(), ln(styled("Press <enter> to ", dim), styled(map[bool]string{false: "open", true: "close"}[a.presetOpen(p)], bold), styled(":", dim)))
	if a.presetOpen(p) {
		L = append(L,
			ln(styled("  $ ", dim), styled(a.cmdFor(job{kind: jobReset}), cyan)),
			ln(styled("  then your other runtime-opened ports are opened again", dim)),
			ln(styled("  (the tool has no per-port close; ports from your NixOS", dim)),
			ln(styled("  config stay open)", dim)))
	} else {
		for _, pt := range p.Ports {
			if a.rulesKnown && a.rules.Has(pt) {
				continue
			}
			L = append(L, ln(styled("  $ ", dim), styled(a.cmdFor(job{kind: jobOpen, port: pt}), cyan)))
		}
	}
	L = append(L, ln(), ln(styled("Ports opened here last until the firewall is reset or restarted.", dim)))
	return "Preset: " + p.Name, L
}

func (a *App) vpnDetail() (string, []line) {
	if !a.vpn.Available() {
		return "VPN", []line{ln(styled("wgnord was not found in PATH.", red))}
	}
	var L []line
	title := "VPN"
	row, ok := a.current(pVPN)
	if ok {
		for _, l := range a.locations() {
			if strings.ToLower(l.Arg) != row.key {
				continue
			}
			title = "Location: " + l.Name
			L = append(L, ln(styled(l.Name, bold)), kv("wgnord arg", l.Arg))
			if u, ok := a.hist.Get(l.Arg); ok {
				L = append(L, kv("last used", fmt.Sprintf("%s (%s) · %d connections", ago(u.Last, a.now()), u.Last.Format("2006-01-02 15:04"), u.Count)))
			} else {
				L = append(L, kv("last used", "never"))
			}
			L = append(L, ln(), ln(styled("Will run", bold)))
			for _, j := range []job{{kind: jobVPNConnect, label: l.Arg}, {kind: jobVPNDNS}} {
				if c := a.cmdFor(j); c != "" {
					L = append(L, ln(styled("  $ ", dim), styled(c, cyan)))
				}
			}
			if a.vpn.CheckEnabled() && len(a.vpn.Candidates()) > 1 {
				L = append(L, ln(styled("  (DNS is checked first; if it doesn't answer: "+strings.Join(a.vpn.Candidates()[1:], ", ")+")", dim)))
			}
			if a.vpnUp {
				L = append(L, ln(styled("  (the current tunnel is closed first)", dim)))
			}
		}
	}
	L = append(L, ln(), ln(styled("Connection", bold)))
	if a.vpnUp {
		who := "unknown location"
		if a.vpnCountry != "" {
			who = a.vpnCountry
		}
		L = append(L, kv("state", "up · "+who), kv("interface", a.vpn.Iface))
		r := a.mon.Rate(a.vpn.Iface)
		L = append(L, kv("traffic", "↓ "+netinfo.BytesRate(r.Rx)+"   ↑ "+netinfo.BytesRate(r.Tx)))
	} else {
		L = append(L, kv("state", "down"))
	}
	L = append(L, a.dnsLines()...)
	return title, L
}

// dnsLines describes the DNS setup and the result of the last check.
func (a *App) dnsLines() []line {
	if a.vpn.DNS == "" {
		return []line{kv("dns", "left alone")}
	}
	var L []line
	cands := a.vpn.Candidates()
	L = append(L, kv("dns", cands[0]+" (primary)"))
	if len(cands) > 1 {
		L = append(L, kv("fallback", strings.Join(cands[1:], ", ")))
	}
	if !a.vpn.CheckEnabled() {
		return append(L, kv("check", "off (vpn.dns_check = \"\")"))
	}
	if a.vpnUp && a.dnsUsed != "" {
		how := "primary"
		if a.dnsUsed != a.vpn.DNS {
			how = "fallback"
		}
		L = append(L, kv("in use", a.dnsUsed+" ("+how+")"))
	}
	if a.busy != "" && strings.HasPrefix(a.busy, "Checking DNS") {
		L = append(L, kv("check", a.spinner()+" probing…"))
	}
	if len(a.dnsResults) == 0 {
		if a.busy != "" {
			return L
		}
		return append(L, kv("check", "not run yet — press t"))
	}
	L = append(L, kv("checked", ago(a.dnsChecked, a.now())))
	for _, r := range a.dnsResults {
		if r.OK {
			L = append(L, ln(styled("  ✓ ", green), plain(padRight(r.Server, 16)), styled(fmt.Sprintf("%d ms", r.RTT.Milliseconds()), dim)))
		} else {
			L = append(L, ln(styled("  ✗ ", red), plain(padRight(r.Server, 16)), styled(r.Err, red)))
		}
	}
	return L
}

func (a *App) netDetail(w, h int) (string, []line) {
	row, ok := a.current(pNet)
	if !ok {
		return "Network", []line{ln(styled("No interfaces.", dim))}
	}
	name := row.key
	info := a.ifInfo[name]
	rate := a.mon.Rate(name)
	rx, tx := a.mon.History(name)
	cnt, _ := a.mon.Counters(name)

	state := styled("down", dim)
	if info.Up {
		state = styled("up", green)
	}
	L := []line{ln(styled(name, bold), plain("  "), state, plain("  "), styled(info.Flags, dim))}
	for i, ad := range info.Addrs {
		if i == 2 {
			L = append(L, ln(styled(fmt.Sprintf("  … %d more addresses", len(info.Addrs)-2), dim)))
			break
		}
		L = append(L, ln(plain("  "+ad)))
	}

	footer := []line{}
	gw := a.gateways[name]
	extra := ""
	if gw != "" {
		extra = "gateway " + gw
	}
	if len(a.dns) > 0 && gw != "" {
		extra += " · dns " + strings.Join(a.dns, ", ")
	}
	if extra != "" {
		footer = append(footer, ln(styled(extra, dim)))
	}
	footer = append(footer, ln(styled(fmt.Sprintf("mtu %d · %s · pkts rx %d tx %d · err %d/%d · drop %d/%d",
		info.MTU, info.MAC, cnt.RxPackets, cnt.TxPackets, cnt.RxErrs, cnt.TxErrs, cnt.RxDrop, cnt.TxDrop), dim)))

	fixed := len(L) + 2 + len(footer) + 1
	gh := max((h-fixed)/2, 1)
	dl := ln(styled("↓ Download ", bold+green), plain(netinfo.BytesRate(rate.Rx)),
		styled("   peak "+netinfo.BytesRate(maxOf(rx, 0))+"   total "+netinfo.Bytes(float64(cnt.RxBytes)), dim))
	ul := ln(styled("↑ Upload   ", bold+cyan), plain(netinfo.BytesRate(rate.Tx)),
		styled("   peak "+netinfo.BytesRate(maxOf(tx, 0))+"   total "+netinfo.Bytes(float64(cnt.TxBytes)), dim))

	L = append(L, ln(), dl)
	L = append(L, graph(rx, w, gh, maxOf(rx, 1024), green, yellow, red)...)
	L = append(L, ul)
	L = append(L, graph(tx, w, gh, maxOf(tx, 1024), cyan, blue, magenta)...)
	L = append(L, ln())
	L = append(L, footer...)
	return "Network: " + name, L
}

func (a *App) listenDetail(w, h int) (string, []line) {
	row, ok := a.current(pListen)
	if !ok {
		msg := "No listening sockets match."
		if a.listenErr != "" {
			msg = "Can't read sockets: " + a.listenErr
		}
		return "Listeners", []line{ln(styled(msg, dim))}
	}
	l, ok := a.listenerByKey(row.key)
	if !ok {
		return "Listeners", nil
	}
	L := []line{ln(styled(fmt.Sprintf("%s  %s:%d", l.ProtoLabel(), l.Addr, l.Port), bold)), ln()}
	proc := "unknown (owned by another user — run as root to see it)"
	if l.PID != 0 {
		proc = fmt.Sprintf("%s (pid %d)", l.Proc, l.PID)
	}
	L = append(L, kv("process", proc), kv("user", netinfo.UserName(l.UID)))
	if l.PID != 0 {
		if cl := a.sys.Cmdline(l.PID); cl != "" {
			L = append(L, kv("command", cl))
		}
	}
	scope := map[netinfo.Scope]string{
		netinfo.ScopeLocal: "loopback only — not reachable from other machines",
		netinfo.ScopeAny:   "all addresses — reachable from the network",
		netinfo.ScopeAddr:  "bound to " + l.Addr + " only",
	}[l.Scope]
	L = append(L, kv("scope", scope))
	text, st := a.listenerState(l)
	fwText := map[string]string{
		"local":  "not relevant (loopback)",
		"open":   "open — remote hosts can connect",
		"closed": "closed — remote hosts can't connect",
		"?":      "unknown (firewall state not read yet)",
	}[text]
	L = append(L, ln(styled(padRight("firewall", 11), dim), styled(fwText, st)))
	if text == "closed" {
		L = append(L, ln(), ln(styled("  press enter to open "+firewall.Port{Proto: firewall.Proto(l.Proto), Num: l.Port}.String(), dim)))
	}
	L = append(L, a.peekLines(l, w, h-len(L))...)
	return fmt.Sprintf("Listener: %s %d", l.ProtoLabel(), l.Port), L
}

func (a *App) overview() []line {
	sudo := "not used (running as root)"
	if a.priv.Enabled {
		sudo = "needs password"
		if a.authed {
			sudo = "ready"
		}
	}
	cfg := a.cfgPath
	if _, err := os.Stat(a.cfgPath); err != nil {
		cfg += "  (not found — using defaults; create it with: faw -init-config)"
	}
	if home, err := os.UserHomeDir(); err == nil {
		cfg = strings.Replace(cfg, home, "~", 1)
	}
	open := 0
	for _, p := range a.cfg.Presets {
		if a.presetOpen(p) {
			open++
		}
	}
	rules := "not read yet"
	if a.rulesKnown {
		rules = fmt.Sprintf("%d allow rules · %d/%d presets open", a.rules.Count(), open, len(a.cfg.Presets))
	}
	vpnS := "down"
	if !a.vpn.Available() {
		vpnS = "wgnord not installed"
	} else if a.vpnUp {
		vpnS = "up"
		if a.vpnCountry != "" {
			vpnS += " (" + a.vpnCountry + ")"
		}
	}
	exposed := 0
	for _, l := range a.listeners {
		if l.Scope != netinfo.ScopeLocal {
			exposed++
		}
	}
	defRoute := "none"
	var ifs []string
	for n := range a.gateways {
		ifs = append(ifs, n)
	}
	sort.Strings(ifs)
	if len(ifs) > 0 {
		defRoute = a.gateways[ifs[0]] + " via " + ifs[0]
	}
	return []line{
		ln(styled("faw "+a.version, bold)),
		ln(),
		kv("config", cfg),
		kv("sudo", sudo),
		kv("firewall", filepath.Base(a.fw.Tool)+" · "+rules),
		kv("vpn", vpnS),
		kv("network", fmt.Sprintf("%d interfaces · default route %s", len(a.mon.Names()), defRoute)),
		kv("capture", a.captureStatus()),
		kv("listeners", fmt.Sprintf("%d sockets · %d reachable from the network", len(a.listeners), exposed)),
		ln(),
		ln(styled("Press ? for keybindings. Number keys 1-5 or ←/→ switch panels.", dim)),
	}
}

func (a *App) captureStatus() string {
	switch {
	case a.cap != nil:
		return "packet view open"
	case a.peek != nil:
		return "listener traffic on (v on the Listeners panel stops it)"
	}
	return "off"
}
