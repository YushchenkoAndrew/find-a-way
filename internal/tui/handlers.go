package tui

import (
	"strings"

	"faw/internal/firewall"
	"faw/internal/netinfo"
)

func (a *App) handle(k keyEvent) {
	if k.key == keyCtrlC {
		a.quit = true
		return
	}
	switch {
	case a.pop != nil:
		a.popupKey(k)
	case a.filtering:
		a.filterKey(k)
	default:
		a.mainKey(k)
	}
}

func (a *App) setFocus(p panelID) {
	a.focus = (p%nPanels + nPanels) % nPanels
	a.filtering = false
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
		}
	case pListen:
		switch r {
		case 'e':
			a.exposedOnly = !a.exposedOnly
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
