package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"faw/internal/capture"
	"faw/internal/priv"
)

// CaptureDeps wires packet capture in: how to start a capture helper, and
// how that command looks in the sudo password prompt.
type CaptureDeps struct {
	Open capture.Opener
	Cmd  func(iface string) string
	Max  int // packets kept (default 10000)
}

// capView is the full-screen packet view (key p): a Wireshark-style list,
// decoded details and a hex dump of the selected packet.
type capView struct {
	sess     *capture.Session
	iface    string
	filter   *capture.Filter // typed by the user
	base     *capture.Filter // fixed, from outside: the listener's port in the preview
	baseExpr string

	embedded bool // the traffic pane under a listener, not the full-screen view
	focused  bool // embedded: keys go to it
	area     rect // embedded: where it was last drawn

	editing bool
	input   string
	ferr    string

	selNo   int     // number of the selected packet
	follow  bool    // stay on the newest packet
	top     int     // first visible row of the list
	dscroll int     // scroll of the details/hex panes
	shown   int     // selNo the panes were last drawn for
	pane    capPane // what the lower pane shows (wide terminals: details always, and bytes or data beside them)
	openAll bool    // expand every layer, not just the top one

	vis       []*capture.Packet
	note      string
	noteUntil time.Time
	authAsked bool

	layersNo int
	layers   []capture.Layer
	lay      capLayout
}

// capPane picks what the lower part of the view shows for the selected packet.
type capPane int

const (
	paneDetails capPane = iota // the decoded layers (beside the bytes on wide terminals)
	paneBytes                  // the hex dump
	paneData                   // the payload as text
)

type capLayout struct {
	list, detail, hex, bar rect
}

func (a *App) capLayout() capLayout {
	var l capLayout
	avail := a.h - 1
	l.bar = rect{0, a.h - 1, a.w, 1}
	listH := min(max(avail*45/100, 6), avail-6)
	l.list = rect{0, 0, a.w, listH}
	rest := avail - listH
	if a.w >= 110 {
		hexW := min(6+4*16+4, a.w/2)
		l.detail = rect{0, listH, a.w - hexW, rest}
		l.hex = rect{a.w - hexW, listH, hexW, rest}
	} else {
		l.detail = rect{0, listH, a.w, rest}
	}
	return l
}

// layoutOf places the panes of c: the whole screen for the packet view, the
// area under a listener for the embedded one.
func (a *App) layoutOf(c *capView) capLayout {
	if !c.embedded {
		return a.capLayout()
	}
	ar := c.area
	if ar.h < 10 || ar.w < 20 {
		ar = rect{0, 0, 80, 20}
	}
	listH := min(max(ar.h*45/100, 5), ar.h-5)
	return capLayout{
		list:   rect{ar.x, ar.y, ar.w, listH},
		detail: rect{ar.x, ar.y + listH, ar.w, ar.h - listH},
	}
}

// eff is the filter in effect: the fixed one and the typed one.
func (c *capView) eff() *capture.Filter { return c.base.And(c.filter) }

func (a *App) capCmd(iface string) string {
	if a.capDeps != nil && a.capDeps.Cmd != nil {
		return a.capDeps.Cmd(iface)
	}
	return "faw -capture-helper " + iface
}

// ---------------------------------------------------------------- lifecycle

func (a *App) openCapture() {
	if a.capDeps == nil || a.capDeps.Open == nil {
		a.log(lvlErr, "packet capture is not available in this build")
		return
	}
	max := a.capDeps.Max
	if max <= 0 {
		max = 10000
	}
	pre := a.capPrefill()
	a.stopPeek() // one helper at a time
	a.cap = &capView{sess: capture.NewSession(max), iface: "any", follow: true}
	if pre != "" {
		a.cap.filter, _ = capture.Parse(pre)
	}
	a.syncLive()
	a.startCapture(a.cap)
}

func (a *App) closeCapture() {
	if a.cap == nil {
		return
	}
	a.cap.sess.Stop()
	a.cap = nil
	a.syncLive()
	a.afterAuth = nil
	a.last = ""
}

func (a *App) startCapture(c *capView) {
	c.authAsked = false
	c.selNo, c.top, c.dscroll, c.follow = 0, 0, 0, true
	_ = c.sess.Start(a.capDeps.Open, c.iface)
	a.capPoll()
}

// capPoll turns a "sudo wants a password" failure of the packet view or the
// listener traffic pane into the password popup, and restarts the capture
// once the password is in.
func (a *App) capPoll() {
	if a.pop != nil {
		return
	}
	for _, c := range []*capView{a.cap, a.peek} {
		if c == nil || c.authAsked {
			continue
		}
		if err := c.sess.Err(); err != nil && priv.NeedsAuth(err.Error()) {
			c, iface := c, c.iface
			c.authAsked = true
			a.afterAuth = func() {
				if c == a.cap || c == a.peek {
					a.startCapture(c)
				}
			}
			a.beginPassword(a.capCmd(iface))
			return
		}
	}
}

func (a *App) capInterfaces() []string {
	names := []string{"any"}
	if a.sys != nil && a.sys.NetDev != nil {
		if cs, err := a.sys.NetDev(); err == nil {
			for _, c := range cs {
				names = append(names, c.Name)
			}
		}
	}
	return names
}

func (c *capView) setNote(a *App, s string) {
	c.note, c.noteUntil = s, a.now().Add(5*time.Second)
}

// ---------------------------------------------------------------- state

func (c *capView) index() int {
	if len(c.vis) == 0 {
		return -1
	}
	i := sort.Search(len(c.vis), func(i int) bool { return c.vis[i].No >= c.selNo })
	if i >= len(c.vis) {
		i = len(c.vis) - 1
	}
	return i
}

func (c *capView) selected() *capture.Packet {
	if i := c.index(); i >= 0 {
		return c.vis[i]
	}
	return nil
}

// capSync refreshes the visible packets and keeps the selection and scroll
// consistent with them.
func (a *App) capSync(c *capView) {
	c.lay = a.layoutOf(c)
	rows := max(c.lay.list.inner().h-1, 1)
	c.vis = c.sess.Packets(c.eff())
	if len(c.vis) == 0 {
		c.selNo, c.top = 0, 0
		return
	}
	if c.follow || c.selNo == 0 {
		c.selNo = c.vis[len(c.vis)-1].No
	}
	i := c.index()
	c.selNo = c.vis[i].No
	switch {
	case c.follow:
		c.top = len(c.vis) - rows
	case i < c.top:
		c.top = i
	case i >= c.top+rows:
		c.top = i - rows + 1
	}
	c.top = min(max(c.top, 0), max(len(c.vis)-rows, 0))
	if c.shown != c.selNo {
		c.shown, c.dscroll = c.selNo, 0
	}
}

func (a *App) capMove(c *capView, delta int) {
	a.capSync(c)
	if len(c.vis) == 0 {
		return
	}
	i := min(max(c.index()+delta, 0), len(c.vis)-1)
	c.selNo = c.vis[i].No
	c.follow = i == len(c.vis)-1
	a.capSync(c)
}

func (a *App) capPage(c *capView) int { return max(a.layoutOf(c).list.inner().h-2, 1) }

// ---------------------------------------------------------------- keys

func (a *App) capKey(c *capView, k keyEvent) {
	if c.editing {
		a.capEditKey(c, k)
		return
	}
	switch k.key {
	case keyEsc:
		if c.filter != nil {
			c.filter, c.input, c.ferr = nil, "", ""
			return
		}
		a.leaveCapture(c)
	case keyUp:
		a.capMove(c, -1)
	case keyDown:
		a.capMove(c, 1)
	case keyPgUp:
		a.capMove(c, -a.capPage(c))
	case keyPgDn:
		a.capMove(c, a.capPage(c))
	case keyHome:
		a.capMove(c, -1<<20)
	case keyEnd:
		a.capMove(c, 1<<20)
	case keyRune:
		a.capRune(c, k.r)
	}
}

func (a *App) capRune(c *capView, r rune) {
	switch r {
	case '1', '2', '3', '4', '5':
		if c.embedded {
			c.focused = false
			a.setFocus(panelID(r - '1'))
		}
	case 'q', 'H':
		if r == 'q' || c.embedded {
			a.leaveCapture(c)
		}
	case 'v':
		if c.embedded {
			a.stopPeek()
		}
	case 'p':
		if c.embedded {
			a.openCapture()
		}
	case 'j':
		a.capMove(c, 1)
	case 'k':
		a.capMove(c, -1)
	case 'g':
		a.capMove(c, -1<<20)
	case 'G':
		a.capMove(c, 1<<20)
	case 'J':
		c.dscroll += 3
	case 'K':
		c.dscroll = max(c.dscroll-3, 0)
	case ' ':
		c.sess.SetPaused(!c.sess.Paused())
	case 'f':
		c.follow = !c.follow
	case 'x':
		c.setPane(paneBytes)
	case 'd':
		c.setPane(paneData)
	case 'o':
		a.capEdit(c)
	case 'e':
		c.openAll = !c.openAll
		c.dscroll = 0
	case 'c':
		c.sess.Clear()
		c.selNo, c.top, c.follow = 0, 0, true
	case '/':
		c.editing, c.input = true, c.filter.String()
	case 'i':
		if c.embedded {
			return
		}
		names := a.capInterfaces()
		next := 0
		for i, n := range names {
			if n == c.iface {
				next = (i + 1) % len(names)
			}
		}
		c.iface = names[next]
		a.startCapture(c)
	case 'r':
		a.startCapture(c)
	case 'w':
		a.capSave(c)
	case '?':
		a.openHelp()
	}
}

// setPane switches the lower pane to p, or back to the details when it is
// already showing p.
func (c *capView) setPane(p capPane) {
	if c.pane == p {
		p = paneDetails
	}
	c.pane, c.dscroll = p, 0
}

// leaveCapture closes the full-screen view, or hands the keys of the
// embedded traffic pane back to the listener list.
func (a *App) leaveCapture(c *capView) {
	if c.embedded {
		c.focused = false
		return
	}
	a.closeCapture()
}

func (a *App) capEditKey(c *capView, k keyEvent) {
	apply := func() {
		f, err := capture.Parse(c.input)
		if err != nil {
			c.ferr = err.Error()
			return
		}
		c.filter, c.ferr = f, ""
		c.follow = true
	}
	switch k.key {
	case keyEnter:
		c.editing = false
	case keyEsc:
		c.editing, c.input, c.filter, c.ferr = false, "", nil, ""
	case keyBackspace:
		if r := []rune(c.input); len(r) > 0 {
			c.input = string(r[:len(r)-1])
			apply()
		}
	case keyRune:
		if len([]rune(c.input)) < 120 {
			c.input += string(k.r)
			apply()
		}
	}
}

func (a *App) capSave(c *capView) {
	pk := c.sess.Packets(c.eff())
	if len(pk) == 0 {
		c.setNote(a, "nothing to save")
		return
	}
	dir, err := os.UserHomeDir()
	if err != nil {
		dir = "."
	}
	path := filepath.Join(dir, fmt.Sprintf("faw-%s-%s.pcap", c.iface, a.now().Format("20060102-150405")))
	f, err := os.Create(path)
	if err == nil {
		err = capture.WritePcap(f, pk)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		c.setNote(a, "couldn't save: "+err.Error())
		return
	}
	shown := path
	if dir != "." && strings.HasPrefix(path, dir) {
		shown = "~" + strings.TrimPrefix(path, dir)
	}
	c.setNote(a, fmt.Sprintf("saved %d packets → %s", len(pk), shown))
	a.log(lvlOK, fmt.Sprintf("saved %d packets to %s", len(pk), path))
}

func (a *App) capMouse(c *capView, k keyEvent) {
	if !k.press {
		return
	}
	a.capSync(c)
	lay := c.lay
	switch k.btn {
	case btnLeft:
		in := lay.list.inner()
		if in.contains(k.mx, k.my) && k.my > in.y {
			if i := c.top + (k.my - in.y - 1); i >= 0 && i < len(c.vis) {
				c.selNo, c.follow = c.vis[i].No, i == len(c.vis)-1
				a.capSync(c)
			}
		}
	case btnWheelUp, btnWheelDown:
		d := 3
		if k.btn == btnWheelUp {
			d = -3
		}
		if lay.list.contains(k.mx, k.my) {
			a.capMove(c, d)
		} else {
			c.dscroll = max(c.dscroll+d, 0)
		}
	}
}

// ---------------------------------------------------------------- drawing

func capStyle(p *capture.Packet) string {
	if p.Warn {
		return red
	}
	switch p.Proto {
	case "DNS", "MDNS":
		return cyan
	case "TLS", "QUIC":
		return magenta
	case "HTTP", "SSH":
		return green
	case "ARP", "DHCP", "ICMP", "ICMPv6":
		return yellow
	case "WireGuard":
		return blue
	}
	return ""
}

func (a *App) drawCapture(cv *canvas) {
	c := a.cap
	a.drawCapPanes(cv, c)
	a.drawCapBar(cv, c, c.lay.bar)
}

// drawCapPanes draws the list, details and bytes of c (the whole view, or
// the pane under a listener).
func (a *App) drawCapPanes(cv *canvas, c *capView) {
	a.capSync(c)
	lay := c.lay
	a.drawCapList(cv, c, lay.list)
	if lay.hex.w > 0 { // wide: the details, and the bytes or the data beside them
		a.drawCapDetail(cv, c, lay.detail, false)
		if c.pane == paneData {
			a.drawCapData(cv, c, lay.hex)
		} else {
			a.drawCapHex(cv, c, lay.hex)
		}
		return
	}
	switch c.pane {
	case paneBytes:
		a.drawCapHex(cv, c, lay.detail)
	case paneData:
		a.drawCapData(cv, c, lay.detail)
	default:
		a.drawCapDetail(cv, c, lay.detail, true)
	}
}

func (a *App) capState(c *capView) line {
	switch {
	case c.sess.Err() != nil:
		return ln(styled("■ stopped", red))
	case c.sess.Paused():
		return ln(styled("⏸ paused", yellow))
	case c.sess.Running():
		return ln(styled("● live", green))
	}
	return ln(styled("■ stopped", dim))
}

func (a *App) drawCapList(cv *canvas, c *capView, r rect) {
	kept, seen := c.sess.Counts()
	title := append(ln(styled("Packets", bold+green), styled("  "+c.iface+"  ", cyan)), a.capState(c)...)
	sub := ln(styled(fmt.Sprintf("%d shown · %d captured", len(c.vis), seen), dim))
	if kept < seen {
		sub = ln(styled(fmt.Sprintf("%d shown · newest %d of %d", len(c.vis), kept, seen), dim))
	}
	bst := bold + green
	if c.embedded {
		title = append(ln(styled("Packets", bold+green), styled("  "+c.baseExpr+"  ", cyan)), a.capState(c)...)
		if !c.focused {
			bst = inactive
		}
	}
	cv.border(r, bst, title, sub)
	in := r.inner()
	if in.h < 2 {
		return
	}

	// address columns are as wide as the widest visible address
	endpoint := func(p *capture.Packet, src bool) string {
		ip, port := p.Dst, p.DstPort
		if src {
			ip, port = p.Src, p.SrcPort
		}
		if !c.embedded || port == 0 {
			return ip
		}
		if strings.Contains(ip, ":") {
			ip = "[" + ip + "]"
		}
		return fmt.Sprintf("%s:%d", ip, port)
	}
	srcW := len("Destination")
	for i := c.top; i < len(c.vis) && i < c.top+in.h; i++ {
		srcW = max(srcW, len(endpoint(c.vis[i], true)), len(endpoint(c.vis[i], false)))
	}
	srcW = min(srcW, 26)
	row := func(no, tm, src, dst, pr, ln_, info string) string {
		if c.embedded { // narrower: ports ride on the addresses, no protocol column
			return fmt.Sprintf("%5s %8s %s → %s %5s  %s", no, tm, padRight(fit(src, srcW), srcW), padRight(fit(dst, srcW), srcW), ln_, info)
		}
		return fmt.Sprintf("%6s %9s %s %s %-9s %5s %s", no, tm, padRight(fit(src, srcW), srcW), padRight(fit(dst, srcW), srcW), fit(pr, 9), ln_, info)
	}
	cv.drawLine(in.x, in.y, in.w, ln(styled(row("No.", "Time", "Source", "Destination", "Protocol", "Len", "Info"), bold+dim)), "")

	rows := in.h - 1
	if err := c.sess.Err(); err != nil && len(c.vis) == 0 {
		msg := "capture failed: " + err.Error()
		if priv.NeedsAuth(err.Error()) {
			msg = "capturing needs the sudo password — press r to enter it"
		}
		cv.drawLine(in.x+1, in.y+2, in.w-2, ln(styled(msg, red)), "")
		cv.drawLine(in.x+1, in.y+3, in.w-2, ln(styled("r: try again · i: another interface · q: back", dim)), "")
		return
	}
	if len(c.vis) == 0 {
		msg := "waiting for packets…"
		if kept > 0 {
			msg = "no packet matches the filter"
		}
		cv.drawLine(in.x+1, in.y+2, in.w-2, ln(styled(msg, dim)), "")
		return
	}
	t0 := c.sess.T0()
	for i := 0; i < rows && c.top+i < len(c.vis); i++ {
		p := c.vis[c.top+i]
		text := row(fmt.Sprint(p.No), fmt.Sprintf("%.6f", p.Time.Sub(t0).Seconds()), endpoint(p, true), endpoint(p, false), p.Proto, fmt.Sprint(p.Len), p.Info)
		if c.embedded {
			info := strings.TrimPrefix(p.Info, fmt.Sprintf("%d → %d ", p.SrcPort, p.DstPort))
			if p.Proto != "TCP" && p.Proto != "UDP" {
				info = p.Proto + " " + info
			}
			text = row(fmt.Sprint(p.No), fmt.Sprintf("+%.3f", p.Time.Sub(t0).Seconds()), endpoint(p, true), endpoint(p, false), "", fmt.Sprint(p.Len), info)
		}
		st, bg := capStyle(p), ""
		if p.No == c.selNo {
			bg, st = selBg, st+bold
		}
		cv.drawLine(in.x, in.y+1+i, in.w, ln(styled(text, st)), bg)
	}
}

func (a *App) drawCapDetail(cv *canvas, c *capView, r rect, hexHint bool) {
	var sub line
	if hexHint {
		sub = ln(styled("e: all layers · x: bytes · d: data", dim))
	} else {
		sub = ln(styled("e: all layers", dim))
	}
	cv.border(r, inactive, ln(styled("Details", inactive)), sub)
	in := r.inner()
	p := c.selected()
	if p == nil || in.h < 1 {
		return
	}
	if c.layersNo != p.No || c.layers == nil {
		c.layersNo, c.layers = p.No, p.Layers()
	}
	var L []line
	for i, ly := range c.layers {
		open := c.openAll || i == len(c.layers)-1 // only the top layer: the lower ones are one line each
		mark := "▾ "
		if !open {
			mark = "▸ "
		}
		head := ln(styled(mark+ly.Name, bold+green))
		if ly.Summary != "" {
			head = append(head, styled("  "+ly.Summary, dim))
		}
		L = append(L, head)
		if !open {
			continue
		}
		for _, f := range ly.Fields {
			if f.Name == "" {
				L = append(L, ln(plain("    "+f.Value)))
				continue
			}
			L = append(L, ln(plain("    "), styled(f.Name+": ", blue), plain(f.Value)))
		}
	}
	if p.Len > len(p.Data) {
		L = append(L, ln(styled(fmt.Sprintf("  [%d of %d bytes captured]", len(p.Data), p.Len), dim)))
	}
	c.dscroll = min(c.dscroll, max(len(L)-in.h, 0))
	for i := 0; i < in.h && c.dscroll+i < len(L); i++ {
		cv.drawLine(in.x+1, in.y+i, in.w-2, L[c.dscroll+i], "")
	}
}

// hexLines formats data as a hex dump, w columns wide. Bytes before payOff
// (the headers) are dimmed so the application data stands out.
func hexLines(data []byte, w, payOff int) []line {
	bpr := min(max((w-6)/4, 4), 16)
	var out []line
	for off := 0; off < len(data); off += bpr {
		end := min(off+bpr, len(data))
		var hdrHex, payHex, hdrAsc, payAsc strings.Builder
		for i := off; i < off+bpr; i++ {
			hex, asc := &payHex, &payAsc
			if i < payOff {
				hex, asc = &hdrHex, &hdrAsc
			}
			if i >= end {
				hex.WriteString("   ")
				continue
			}
			fmt.Fprintf(hex, "%02x ", data[i])
			if data[i] >= 0x20 && data[i] < 0x7f {
				asc.WriteByte(data[i])
			} else {
				asc.WriteByte('.')
			}
		}
		out = append(out, ln(styled(fmt.Sprintf("%04x  ", off), dim),
			styled(hdrHex.String(), dim), plain(payHex.String()),
			styled(hdrAsc.String(), dim), plain(payAsc.String())))
	}
	return out
}

func (a *App) drawCapHex(cv *canvas, c *capView, r rect) {
	p := c.selected()
	var sub line
	if p != nil && len(p.Payload()) > 0 {
		sub = ln(styled(fmt.Sprintf("data at 0x%04x · d: data", p.PayloadOffset()), dim))
	} else {
		sub = ln(styled("d: data", dim))
	}
	cv.border(r, inactive, ln(styled("Bytes", inactive)), sub)
	in := r.inner()
	if p == nil || in.h < 1 {
		return
	}
	L := hexLines(p.Data, in.w-2, p.PayloadOffset())
	c.dscroll = min(c.dscroll, max(len(L)-in.h, 0))
	for i := 0; i < in.h && c.dscroll+i < len(L); i++ {
		cv.drawLine(in.x+1, in.y+i, in.w-2, L[c.dscroll+i], "")
	}
}

// drawCapData shows the application data of the selected packet as text, the
// way Wireshark's "Data" layer or a packet's ASCII dump would.
func (a *App) drawCapData(cv *canvas, c *capView, r rect) {
	p := c.selected()
	title := ln(styled("Data", inactive))
	var sub line
	if p != nil && len(p.Payload()) > 0 {
		sub = ln(styled(fmt.Sprintf("%d bytes · o: editor · d: back", len(p.Payload())), dim))
	} else {
		sub = ln(styled("d: back", dim))
	}
	cv.border(r, inactive, title, sub)
	in := r.inner()
	if p == nil || in.h < 1 {
		return
	}
	w := max(in.w-2, 1)
	var L []line
	text, notes := dataLines(p)
	if text == nil {
		L = append(L, ln(styled("no application data in this packet (headers only)", dim)))
	}
	for _, n := range notes {
		for _, s := range wrapRunes("["+n+"]", w) {
			L = append(L, ln(styled(s, yellow)))
		}
	}
	for _, t := range text {
		for _, s := range wrapRunes(t, w) {
			L = append(L, ln(plain(s)))
		}
	}
	c.dscroll = min(c.dscroll, max(len(L)-in.h, 0))
	for i := 0; i < in.h && c.dscroll+i < len(L); i++ {
		cv.drawLine(in.x+1, in.y+i, in.w-2, L[c.dscroll+i], "")
	}
}

func (a *App) drawCapBar(cv *canvas, c *capView, r rect) {
	switch {
	case a.pop != nil:
		a.drawHints(cv, r, a.popupHints(), nil)
	case c.editing:
		l := ln(styled("Filter: ", bold+yellow), plain(c.input), styled(" ", reverse))
		if c.ferr != "" {
			l = append(l, styled("   "+c.ferr, red))
		} else {
			l = append(l, styled("   tcp port 443 · host 10.0.0.1 · dns or arp · not udp · len > 500 · text   <enter> keep  <esc> clear", dim))
		}
		cv.drawLine(r.x, r.y, r.w, l, "")
	case c.note != "" && a.now().Before(c.noteUntil):
		cv.drawLine(r.x+1, r.y, r.w-1, ln(styled(c.note, yellow)), "")
	default:
		main := []hint{{"Pause", "space"}, {"Filter", "/"}, {"Interface", "i"}, {"Clear", "c"}, {"Save pcap", "w"}, {"Follow", "f"}, {"Data", "d"}, {"Editor", "o"}}
		tail := []hint{{"Help", "?"}, {"Back", "q"}}
		if c.embedded {
			main = []hint{{"Pause", "space"}, {"Filter", "/"}, {"Clear", "c"}, {"Save pcap", "w"}, {"Follow", "f"}, {"Layers", "e"}, {"Data", "d"}, {"Editor", "o"}, {"Full view", "p"}}
			tail = []hint{{"Help", "?"}, {"Back", "H"}}
		}
		if c.filter != nil {
			main[1] = hint{"Filter /", c.filter.String()}
		}
		a.drawHints(cv, r, main, tail)
	}
}
