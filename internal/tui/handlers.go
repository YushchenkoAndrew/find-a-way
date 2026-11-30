package tui

import (
	"strings"
	"time"

	"faw/internal/firewall"
	"faw/internal/netinfo"
)

func (a *App) handle(k keyEvent) {
	if k.key == keyCtrlC {
		a.quit = true
		return
	}
	if k.key == keyMouse {
		a.mouse(k)
		return
	}
	switch {
	case a.pop != nil:
		a.popupKey(k)
	case a.cap != nil:
		a.capKey(a.cap, k)
	case a.peekFocused():
		a.capKey(a.peek, k)
	case a.filtering:
		a.filterKey(k)
	default:
		a.mainKey(k)
	}
}

func (a *App) setFocus(p panelID) {
	a.focus = (p%nPanels + nPanels) % nPanels
	a.filtering = false
	if a.peek != nil && a.focus != pListen {
		a.peek.focused = false // it keeps capturing; the keys are ours again
	}
}

func (a *App) mainKey(k keyEvent) {
	switch k.key {
	case keyTab, keyRight:
		a.setFocus(a.focus + 1)
	case keyBackTab, keyLeft:
		a.setFocus(a.focus - 1)
	case keyUp:
		a.move(-1)
	case keyDown:
		a.move(1)
	case keyPgUp:
		a.move(-8)
	case keyPgDn:
		a.move(8)
	case keyHome:
		a.move(-1 << 20)
	case keyEnd:
		a.move(1 << 20)
	case keyEnter:
		a.onEnter()
	case keyEsc:
		if a.focus.isList() {
			a.lists[a.focus].filter = ""
		}
	case keyRune:
		a.runeKey(k.r)
	}
}

func (a *App) runeKey(r rune) {
	switch {
	case r >= '1' && r <= '5':
		a.setFocus(panelID(r - '1'))
		return
	}
	switch r {
	case 'q':
		a.quit = true
	case '?':
		a.openHelp()
	case 'j':
		a.move(1)
	case 'k':
		a.move(-1)
	case 'r':
		a.refreshAll()
	case 'p':
		a.openCapture()
	case '/':
		if a.focus.isList() {
			a.filtering = true
		}
	case 'l': // next panel down
		a.setFocus(a.focus + 1)
	case 'h': // previous panel up
		a.setFocus(a.focus - 1)
	default:
		a.panelKey(r)
	}
}

// panelKey handles the letter keys that belong to one panel.
func (a *App) panelKey(r rune) {
	switch a.focus {
	case pFirewall:
		switch r {
		case 'c':
			a.openCustomPort()
		case 'x':
			a.confirmReset()
		}
	case pVPN:
		switch r {
		case 'n':
			a.openVPNAdd()
		case 'd':
			a.vpnDisconnect()
		case 't':
			a.queue = append(a.queue, job{kind: jobDNSCheck})
			a.runJobs()
		}
	case pListen:
		switch r {
		case 'e':
			a.exposedOnly = !a.exposedOnly
		case 'v':
			a.togglePeek()
		case 'L':
			a.enterTraffic()
		}
	}
}

func (a *App) move(delta int) {
	if !a.focus.isList() {
		return
	}
	rows := a.rows(a.focus, 60)
	if len(rows) == 0 {
		return
	}
	ls := &a.lists[a.focus]
	ls.cursor = min(max(ls.cursor+delta, 0), len(rows)-1)
	ls.curKey = rows[ls.cursor].key
}

func (a *App) filterKey(k keyEvent) {
	ls := &a.lists[a.focus]
	switch k.key {
	case keyEnter:
		a.filtering = false
	case keyEsc:
		ls.filter, a.filtering = "", false
	case keyBackspace:
		if r := []rune(ls.filter); len(r) > 0 {
			ls.filter = string(r[:len(r)-1])
		}
	case keyRune:
		if len([]rune(ls.filter)) < 60 {
			ls.filter += string(k.r)
		}
	case keyUp:
		a.move(-1)
	case keyDown:
		a.move(1)
	}
}

// ---------------------------------------------------------------- enter

// onEnter acts on the highlighted row: a firewall preset or listener port is
// opened (or closed again if it is open), a VPN location is connected (or
// disconnected if it is the live one).
func (a *App) onEnter() {
	switch a.focus {
	case pFirewall:
		a.toggleFirewall()
	case pVPN:
		a.vpnConnectCurrent()
	case pListen:
		a.toggleListener()
	}
}

// ---------------------------------------------------------------- firewall

// toggleFirewall opens the highlighted preset, or closes it if it is fully
// open.
func (a *App) toggleFirewall() {
	row, ok := a.current(pFirewall)
	if !ok {
		return
	}
	p, _ := a.presetByKey(row.key)
	if a.presetOpen(p) {
		a.enqueue(job{kind: jobClose, ports: p.Ports, label: p.Name})
		return
	}
	var jobs []job
	for _, port := range p.Ports {
		if a.rulesKnown && a.rules.Has(port) {
			continue
		}
		jobs = append(jobs, job{kind: jobOpen, port: port, label: p.Name})
	}
	a.enqueue(jobs...)
}

// ---------------------------------------------------------------- vpn

func (a *App) vpnConnectCurrent() {
	row, ok := a.current(pVPN)
	if !ok {
		return
	}
	for _, l := range a.locations() {
		if strings.ToLower(l.Arg) == row.key {
			if a.vpnUp && strings.EqualFold(l.Arg, a.vpnCountry) {
				a.vpnDisconnect() // enter on the live location toggles it off
				return
			}
			a.vpnConnect(l.Arg)
			return
		}
	}
}

func (a *App) vpnConnect(loc string) {
	if !a.vpn.Available() {
		a.log(lvlErr, "wgnord not found in PATH")
		return
	}
	if a.vpnUp && strings.EqualFold(loc, a.vpnCountry) {
		a.log(lvlInfo, "already connected to "+loc)
		return
	}
	var jobs []job
	if a.vpnUp { // switching: tear the old tunnel down first
		jobs = append(jobs, job{kind: jobVPNDown})
	}
	jobs = append(jobs, job{kind: jobVPNConnect, label: loc}, job{kind: jobVPNDNS})
	a.enqueue(jobs...)
}

func (a *App) vpnDisconnect() {
	if !a.vpn.Available() {
		a.log(lvlErr, "wgnord not found in PATH")
		return
	}
	if !a.vpnUp {
		a.log(lvlInfo, "VPN is not connected")
		return
	}
	a.enqueue(job{kind: jobVPNDown})
}

// ---------------------------------------------------------------- listeners

func (a *App) toggleListener() {
	row, ok := a.current(pListen)
	if !ok {
		return
	}
	l, ok := a.listenerByKey(row.key)
	if !ok {
		return
	}
	if l.Scope == netinfo.ScopeLocal {
		a.log(lvlInfo, "bound to loopback only — the firewall doesn't apply")
		return
	}
	port := firewall.Port{Proto: firewall.Proto(l.Proto), Num: l.Port}
	label := l.Proc
	if label == "" {
		label = "listener"
	}
	if a.rulesKnown && a.rules.Has(port) {
		a.enqueue(job{kind: jobClose, ports: []firewall.Port{port}, label: label})
		return
	}
	a.enqueue(job{kind: jobOpen, port: port, label: label})
}

// ---------------------------------------------------------------- mouse

const doubleClick = 400 * time.Millisecond

// clickAt remembers the last click on a list row. Double-clicks are matched
// by screen position, not by row: the first click moves focus, which
// re-flows the panels, so the second click would hit a different row.
type clickAt struct {
	valid bool
	panel panelID
	x, y  int
	t     time.Time
}

// mouse handles a mouse report. Left click focuses a panel and moves the
// cursor to the clicked row; a second click on the same row within 400 ms
// does what enter does. The wheel moves the cursor of the panel under the
// pointer (or of the focused one when the pointer is over the details).
// Popups are modal: clicks are swallowed, the wheel scrolls the help.
func (a *App) mouse(k keyEvent) {
	if !k.press {
		return
	}
	if a.pop != nil {
		if a.pop.kind == popHelp {
			switch k.btn {
			case btnWheelUp:
				a.pop.scroll = max(a.pop.scroll-3, 0)
			case btnWheelDown:
				a.pop.scroll += 3
			}
		}
		return
	}
	if a.w < minW || a.h < minH {
		return
	}
	if a.cap != nil {
		a.capMouse(a.cap, k)
		return
	}
	if a.peekFocused() {
		if a.peek.area.contains(k.mx, k.my) {
			a.capMouse(a.peek, k)
			return
		}
		if k.btn == btnLeft {
			a.peek.focused = false // clicked elsewhere
		}
	}
	if a.filtering && k.btn == btnLeft {
		a.filtering = false // keep the typed filter, like enter
	}
	if c := a.lastClick; k.btn == btnLeft && c.valid && c.x == k.mx && c.y == k.my && a.now().Sub(c.t) < doubleClick {
		a.lastClick = clickAt{}
		if a.focus == c.panel {
			a.onEnter()
		}
		return
	}
	lay := a.computeLayout()
	hit := panelID(-1)
	for p := panelID(0); p < nPanels; p++ {
		if lay.panels[p].contains(k.mx, k.my) {
			hit = p
		}
	}
	switch k.btn {
	case btnLeft:
		if hit >= 0 {
			a.click(hit, lay.panels[hit], k.mx, k.my)
		}
	case btnWheelUp, btnWheelDown:
		delta := 1
		if k.btn == btnWheelUp {
			delta = -1
		}
		if hit > pStatus {
			a.setFocus(hit)
		}
		a.move(delta)
	}
}

func (a *App) click(p panelID, r rect, x, y int) {
	a.setFocus(p)
	in := r.inner()
	if !p.isList() || y < in.y || y >= in.y+in.h {
		return // the status panel, or a border
	}
	row := a.lists[p].scroll + (y - in.y)
	rows := a.rows(p, 60)
	if row >= len(rows) {
		return
	}
	ls := &a.lists[p]
	ls.cursor, ls.curKey = row, rows[row].key

	a.lastClick = clickAt{true, p, x, y, a.now()}
}
