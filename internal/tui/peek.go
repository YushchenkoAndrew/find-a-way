package tui

import (
	"fmt"
	"strings"

	"faw/internal/capture"
	"faw/internal/netinfo"
	"faw/internal/priv"
)

// The traffic pane of the Listeners panel. `v` starts a capture that goes on
// in the background (history is kept, up to peekKeep packets, until `v`
// again or quitting). Under the highlighted listener it shows the newest
// packets of that port. `L` moves into the pane, where it works like the
// packet view: select a packet, read its layers and bytes, pause, filter.
// `H` moves back.

const peekKeep = 10000

func (a *App) syncLive() { a.capLive.Store(a.cap != nil || a.peek != nil) }

func (a *App) togglePeek() {
	if a.peek != nil {
		a.stopPeek()
		return
	}
	a.startPeek()
}

func (a *App) startPeek() bool {
	if a.capDeps == nil || a.capDeps.Open == nil {
		a.log(lvlErr, "packet capture is not available in this build")
		return false
	}
	a.peek = &capView{sess: capture.NewSession(peekKeep), iface: "any", follow: true, embedded: true}
	a.syncLive()
	a.startCapture(a.peek)
	return true
}

func (a *App) stopPeek() {
	if a.peek == nil {
		return
	}
	a.peek.sess.Stop()
	a.peek = nil
	a.syncLive()
	if a.cap == nil {
		a.afterAuth = nil
	}
}

// enterTraffic is `L`: move the keys into the traffic pane.
func (a *App) enterTraffic() {
	if a.peek == nil && !a.startPeek() {
		return
	}
	l, ok := a.highlightedListener()
	if !ok {
		a.log(lvlInfo, "no listener to show traffic for")
		return
	}
	a.pinPeek(l)
	a.peek.focused = true
	a.peek.follow = true
}

func (a *App) highlightedListener() (netinfo.Listener, bool) {
	row, ok := a.current(pListen)
	if !ok {
		return netinfo.Listener{}, false
	}
	return a.listenerByKey(row.key)
}

// pinPeek points the pane at one socket. While the pane has the keys the
// listener list can't move, so the port stays put even if the socket goes
// away.
func (a *App) pinPeek(l netinfo.Listener) {
	c := a.peek
	if c == nil {
		return
	}
	expr := listenerFilter(l)
	if c.baseExpr != expr {
		c.baseExpr = expr
		c.base, _ = capture.Parse(expr)
		c.selNo, c.top, c.dscroll, c.follow = 0, 0, 0, true
	}
}

// peekFocused is true while the keys go to the traffic pane.
func (a *App) peekFocused() bool {
	return a.peek != nil && a.peek.focused && a.focus == pListen
}

// listenerFilter is the display filter for one listening socket.
func listenerFilter(l netinfo.Listener) string {
	return fmt.Sprintf("%s port %d", l.Proto, l.Port)
}

// capPrefill is the filter the packet view starts with: the highlighted
// listener's port when the Listeners panel has the focus, plus whatever was
// typed into the traffic pane.
func (a *App) capPrefill() string {
	if a.focus != pListen {
		return ""
	}
	expr := ""
	if a.peek != nil && a.peek.baseExpr != "" {
		expr = a.peek.baseExpr
	} else if l, ok := a.highlightedListener(); ok {
		expr = listenerFilter(l)
	}
	if expr != "" && a.peek != nil && a.peek.filter != nil {
		expr += " and (" + a.peek.filter.String() + ")"
	}
	return expr
}

// drawTraffic fills the details panel with the focused traffic pane: a short
// listener header and then list, details and bytes of the packets.
func (a *App) drawTraffic(cv *canvas, r rect) {
	c := a.peek
	in := r.inner()
	label := c.baseExpr
	cv.border(r, inactive, ln(styled("Traffic: "+label, bold)), nil)
	head := ln(styled(label, bold))
	if l, ok := a.highlightedListener(); ok && listenerFilter(l) == c.baseExpr {
		proc := "unknown process"
		if l.PID != 0 {
			proc = fmt.Sprintf("%s (pid %d)", l.Proc, l.PID)
		}
		text, st := a.listenerState(l)
		head = ln(styled(fmt.Sprintf("%s  %s:%d", l.ProtoLabel(), l.Addr, l.Port), bold), styled("   "+proc+" · firewall ", dim), styled(text, st))
	}
	cv.drawLine(in.x+1, in.y, in.w-2, head, "")
	c.area = rect{in.x, in.y + 1, in.w, in.h - 1}
	a.drawCapPanes(cv, c)
}

// peekLines is the compact preview under the listener's details when the
// pane doesn't have the keys: the newest packets that fit.
func (a *App) peekLines(l netinfo.Listener, w, h int) []line {
	head := ln(styled("Live traffic", bold+green), styled(fmt.Sprintf("  %s port %d", l.Proto, l.Port), dim))
	c := a.peek
	if c == nil {
		return []line{ln(), head, ln(styled("  press v to capture this port (needs sudo) · L then browses the packets · p opens the full view", dim))}
	}
	a.pinPeek(l)
	s := c.sess
	pk := s.Packets(c.eff())
	_, seen := s.Counts()

	var in, out, bytes int
	for _, p := range pk {
		bytes += p.Len
		if p.DstPort == l.Port {
			in++
		}
		if p.SrcPort == l.Port {
			out++
		}
	}
	state := styled("● live", green)
	switch err := s.Err(); {
	case err != nil && priv.NeedsAuth(err.Error()):
		return []line{ln(), head, ln(styled("  needs the sudo password — press v twice to try again", yellow))}
	case err != nil:
		return []line{ln(), head, ln(styled("  capture failed: "+err.Error(), red))}
	case s.Paused():
		state = styled("⏸ paused", yellow)
	case !s.Running():
		state = styled("■ stopped", dim)
	}
	stats := ln(state, styled(fmt.Sprintf("  %d packets · %s · %d in · %d out   (%d seen in all)", len(pk), humanBytes(bytes), in, out, seen), dim))
	if c.filter != nil {
		stats = append(stats, styled("   filter: "+c.filter.String(), yellow))
	}
	L := []line{ln(), head, stats}
	room := h - len(L) - 2 // a column header and the hint line
	if len(pk) == 0 {
		return append(L, ln(styled("  waiting for traffic on this port…  (L: open the pane)", dim)))
	}
	if room < 1 {
		return L
	}
	endpoint := func(ip string, port int) string {
		if strings.Contains(ip, ":") { // IPv6
			ip = "[" + ip + "]"
		}
		if port == 0 {
			return ip
		}
		return fmt.Sprintf("%s:%d", ip, port)
	}
	view := pk[max(len(pk)-room, 0):]
	aw := 0
	for _, p := range view {
		aw = max(aw, len(endpoint(p.Src, p.SrcPort)), len(endpoint(p.Dst, p.DstPort)))
	}
	aw = min(max(aw, len("Destination")), 26)
	col := func(t, src, dst, ln_, info string) string {
		return fmt.Sprintf("%-8s %s → %s %5s  %s", t, padRight(fit(src, aw), aw), padRight(fit(dst, aw), aw), ln_, info)
	}
	L = append(L, ln(styled("  "+col("Time", "Source", "Destination", "Len", "Info"), bold+dim)))
	t0 := pk[0].Time
	for _, p := range view {
		info := strings.TrimPrefix(p.Info, fmt.Sprintf("%d → %d ", p.SrcPort, p.DstPort)) // the ports are in the address columns
		if p.Proto != "TCP" && p.Proto != "UDP" {
			info = p.Proto + " " + info
		}
		text := col(fmt.Sprintf("+%.3f", p.Time.Sub(t0).Seconds()), endpoint(p.Src, p.SrcPort), endpoint(p.Dst, p.DstPort), fmt.Sprint(p.Len), info)
		L = append(L, ln(plain("  "), styled(strings.TrimRight(text, " "), capStyle(p))))
	}
	return append(L, ln(styled("  L: browse packets, details and bytes · space: pause · history is kept", dim)))
}

func humanBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f kB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
