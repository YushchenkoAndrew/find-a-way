package tui

import (
	"fmt"
	"io"
	"strings"
)

const (
	minW, minH = 60, 16
	wideW      = 100 // below this the right-hand panels are dropped
)

type layout struct {
	narrow bool
	panels [nPanels]rect
	main   rect
	log    rect
	bar    rect
}

// computeLayout arranges panels like lazygit: a column of stacked panels on
// the left (the focused one gets the most room), details above a command log
// on the right, and a one-line options bar at the bottom.
func (a *App) computeLayout() layout {
	var l layout
	l.narrow = a.w < wideW
	leftW := a.w
	if !l.narrow {
		leftW = min(max(a.w/3, 38), 60)
	}
	avail := a.h - 1
	l.bar = rect{0, a.h - 1, a.w, 1}

	// Status is fixed; the list panels share the rest, focused first.
	var heights [nPanels]int
	for p := range heights {
		heights[p] = 3
	}
	extra := avail - 3*int(nPanels)
	need := func(p panelID) int {
		if !p.isList() {
			return 3
		}
		return max(len(a.rows(p, 60))+2, 3)
	}
	order := []panelID{}
	if a.focus.isList() {
		order = append(order, a.focus)
	}
	for p := pFirewall; p < nPanels; p++ {
		if p != a.focus {
			order = append(order, p)
		}
	}
	for _, p := range order {
		add := min(need(p)-3, max(extra, 0))
		heights[p] += add
		extra -= add
	}
	if extra > 0 {
		target := a.focus
		if !target.isList() {
			target = pFirewall
		}
		heights[target] += extra
	}
	y := 0
	for p := panelID(0); p < nPanels; p++ {
		l.panels[p] = rect{0, y, leftW, heights[p]}
		y += heights[p]
	}

	if !l.narrow {
		logH := min(max(avail/4, 6), 12)
		l.main = rect{leftW, 0, a.w - leftW, avail - logH}
		l.log = rect{leftW, avail - logH, a.w - leftW, logH}
	}
	return l
}

func (a *App) view() string { return a.render().String() }

func (a *App) render() *canvas {
	cv := newCanvas(a.w, a.h)
	if a.w < minW || a.h < minH {
		msg := fmt.Sprintf("Terminal too small (%d×%d) — need at least %d×%d", a.w, a.h, minW, minH)
		cv.text(max((a.w-len([]rune(msg)))/2, 0), a.h/2, msg, yellow, a.w)
		return cv
	}
	if a.cap != nil {
		a.drawCapture(cv)
		a.drawPopup(cv)
		return cv
	}
	lay := a.computeLayout()
	for p := panelID(0); p < nPanels; p++ {
		if p == pStatus {
			a.drawStatus(cv, lay.panels[p])
		} else {
			a.drawList(cv, p, lay.panels[p])
		}
	}
	if !lay.narrow {
		a.drawMain(cv, lay.main)
		a.drawLog(cv, lay.log)
	}
	a.drawBar(cv, lay.bar)
	a.drawPopup(cv)
	return cv
}

func (a *App) draw() {
	if a.out == nil {
		return
	}
	s := a.view()
	if s == a.last {
		return
	}
	a.last = s
	_, _ = io.WriteString(a.out, s)
}

func (a *App) panelTitle(p panelID) line {
	st := a.borderStyle(p)
	return ln(styled(fmt.Sprintf("[%d]", int(p)+1), st), styled(" "+panelNames[p], st))
}

func (a *App) borderStyle(p panelID) string {
	if a.focus == p {
		return bold + green
	}
	return inactive
}

func (a *App) drawStatus(cv *canvas, r rect) {
	cv.border(r, a.borderStyle(pStatus), a.panelTitle(pStatus), nil)
	in := r.inner()
	var l line
	switch {
	case a.busy != "":
		l = ln(styled(a.spinner()+" "+a.busy, yellow))
	default:
		sudo := styled("sudo ✗", yellow)
		switch {
		case !a.priv.Enabled:
			sudo = styled("root", dim)
		case a.authed:
			sudo = styled("sudo ✓", green)
		}
		rules := styled("rules ?", dim)
		if a.rulesKnown {
			rules = plain(fmt.Sprintf("%d rules", a.rules.Count()))
		}
		v := styled("vpn down", dim)
		if a.vpnUp {
			v = styled("vpn up", green)
			if a.vpnCountry != "" {
				v = styled("vpn "+a.vpnCountry, green)
			}
		}
		l = ln(sudo, styled(" · ", dim), rules, styled(" · ", dim), v)
		if a.peek != nil {
			l = append(l, styled(" · ", dim), styled("● cap", cyan))
		}
	}
	cv.drawLine(in.x+1, in.y, in.w-2, l, "")
}

func (a *App) drawList(cv *canvas, p panelID, r rect) {
	focused := a.focus == p
	in := r.inner()
	rows := a.rows(p, in.w-2)
	ls := &a.lists[p]

	// keep the cursor in view
	if ls.cursor < ls.scroll {
		ls.scroll = ls.cursor
	}
	if in.h > 0 && ls.cursor >= ls.scroll+in.h {
		ls.scroll = ls.cursor - in.h + 1
	}
	ls.scroll = max(min(ls.scroll, len(rows)-in.h), 0)

	var sub line
	if len(rows) > 0 {
		sub = ln(styled(fmt.Sprintf("%d of %d", ls.cursor+1, len(rows)), dim))
	}
	title := a.panelTitle(p)
	if p == pListen && a.exposedOnly {
		title = append(title, styled(" (exposed)", yellow))
	}
	cv.border(r, a.borderStyle(p), title, sub)
	if ls.filter != "" || (focused && a.filtering) {
		cur := ""
		if focused && a.filtering {
			cur = "█"
		}
		cv.drawLine(r.x+2, r.y+r.h-1, min(len([]rune(ls.filter))+13, r.w-4),
			ln(styled(" Filter: "+ls.filter+cur+" ", yellow)), "")
	}

	if len(rows) == 0 {
		msg := "nothing here"
		if ls.filter != "" {
			msg = "no matches"
		}
		cv.drawLine(in.x+1, in.y, in.w-2, ln(styled(msg, dim)), "")
		return
	}
	for i := 0; i < in.h && ls.scroll+i < len(rows); i++ {
		row := rows[ls.scroll+i]
		bg, l := "", row.line
		if focused && ls.scroll+i == ls.cursor {
			bg = selBg
		}
		// the highlight spans the whole row
		if bg != "" {
			cv.drawLine(in.x, in.y+i, in.w, ln(), bg)
		}
		cv.drawLine(in.x+1, in.y+i, in.w-2, l, bg)
	}
}

func (a *App) drawMain(cv *canvas, r rect) {
	if a.peekFocused() {
		a.drawTraffic(cv, r)
		return
	}
	in := r.inner()
	title, lines := a.detail(in.w-2, in.h)
	cv.border(r, inactive, ln(styled(title, bold)), nil)
	for i, l := range lines {
		if i >= in.h {
			break
		}
		cv.drawLine(in.x+1, in.y+i, in.w-2, l, "")
	}
}

func (a *App) drawLog(cv *canvas, r rect) {
	cv.border(r, inactive, ln(styled("Command log", bold)), nil)
	in := r.inner()
	start := max(len(a.logs)-in.h, 0)
	for i, e := range a.logs[start:] {
		var l line
		switch e.lvl {
		case lvlCmd:
			l = ln(styled("$ ", dim), styled(e.msg, cyan))
		case lvlOK:
			l = ln(styled("✓ ", green), plain(e.msg))
		case lvlErr:
			l = ln(styled("✗ ", red), styled(e.msg, red))
		default:
			l = ln(styled("· "+e.msg, dim))
		}
		cv.drawLine(in.x+1, in.y+i, in.w-2, l, "")
	}
	if len(a.logs) == 0 {
		cv.drawLine(in.x+1, in.y, in.w-2, ln(styled("commands you run show up here", dim)), "")
	}
}

// ---------------------------------------------------------------- options bar

type hint struct{ desc, key string }

func (a *App) hints() []hint {
	var h []hint
	switch a.focus {
	case pFirewall:
		h = []hint{{"Open/close", "enter"}, {"Custom port", "c"}, {"Reset", "x"}}
	case pVPN:
		h = []hint{{"Connect/disconnect", "enter"}, {"Other country", "n"}, {"Disconnect", "d"}, {"Check DNS", "t"}}
	case pListen:
		h = []hint{{"Open/close port", "enter"}, {"Live traffic", "v"}, {"Browse traffic", "L"}, {"Exposed only", "e"}}
	case pStatus, pNet:
		h = []hint{{"Refresh", "r"}}
	}
	if a.focus.isList() {
		h = append(h, hint{"Filter", "/"})
	}
	return h
}

func (a *App) drawBar(cv *canvas, r rect) {
	if a.filtering {
		ls := a.lists[a.focus]
		cv.drawLine(r.x, r.y, r.w, ln(styled("Filter: ", bold+yellow), plain(ls.filter), styled(" ", reverse),
			styled("   <enter> keep · <esc> clear · space-separated terms, !term excludes", dim)), "")
		return
	}
	if a.peekFocused() {
		a.drawCapBar(cv, a.peek, r)
		return
	}
	tail := []hint{{"Panel", "h/l"}, {"Packets", "p"}, {"Help", "?"}, {"Quit", "q"}}
	main := a.hints()
	if a.pop != nil {
		main, tail = a.popupHints(), nil
	}
	a.drawHints(cv, r, main, tail)
}

// drawHints writes "desc: key │ …" into the one-line bar, dropping entries
// from the end of main until everything fits.
func (a *App) drawHints(cv *canvas, r rect, main, tail []hint) {
	build := func(hs []hint) line {
		var l line
		for i, h := range hs {
			if i > 0 {
				l = append(l, styled(" │ ", dim))
			}
			l = append(l, styled(h.desc+": ", blue), styled(h.key, green))
		}
		return l
	}
	for {
		all := append(append([]hint{}, main...), tail...)
		l := build(all)
		if l.width()+1 <= r.w || len(main) == 0 {
			cv.drawLine(r.x+1, r.y, r.w-1, l, "")
			return
		}
		main = main[:len(main)-1] // drop from the right until it fits
	}
}

// plainRows is the screen as text, for tests and debugging.
func (a *App) plainRows() []string { return a.render().Plain() }

func (a *App) plainScreen() string { return strings.Join(a.plainRows(), "\n") }
