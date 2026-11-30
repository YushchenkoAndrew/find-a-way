package tui

import (
	"errors"
	"strings"

	"faw/internal/firewall"
	"faw/internal/priv"
	"faw/internal/vpn"
)

type popupKind int

const (
	popInput popupKind = iota
	popPassword
	popConfirm
	popHelp
)

// popup is a floating window drawn over the panels.
type popup struct {
	kind  popupKind
	title string
	lines []line
	input []rune
	err   string

	// popInput / popPassword: called on Enter; a non-empty result is shown
	// as an error and keeps the popup open.
	submit func(value string) string
	// popConfirm
	confirm func()
	// Optional tab-completion for popInput.
	complete func(prefix string) []string
	cycling  bool   // true while Tab is cycling through matches
	base     string // what was typed before the first Tab
	cycle    int

	scroll int // popHelp
}

// matches are the completion candidates for what's typed (or the pre-Tab text).
func (p *popup) matches() []string {
	if p.complete == nil {
		return nil
	}
	if p.cycling {
		return p.complete(p.base)
	}
	return p.complete(string(p.input))
}

func (a *App) closePopup() {
	if a.pop != nil {
		for i := range a.pop.input {
			a.pop.input[i] = 0
		}
	}
	a.pop = nil
}

// ---------------------------------------------------------------- openers

func (a *App) beginPassword(cmd string) {
	a.authed = false
	a.pop = &popup{
		kind:  popPassword,
		title: "sudo password",
		lines: []line{
			ln(styled("A password is needed to run:", dim)),
			ln(styled("$ ", dim), styled(cmd, cyan)),
		},
		submit: a.submitPassword,
	}
	a.draw()
}

func (a *App) submitPassword(pw string) string {
	a.busy = "Checking password…"
	a.draw()
	var err error
	a.wait(func() { err = a.priv.Authenticate(pw) })
	a.busy = ""
	switch {
	case errors.Is(err, priv.ErrBadPassword):
		return "Incorrect password — try again"
	case err != nil:
		return err.Error()
	}
	a.authed = true
	a.closePopup()
	if f := a.afterAuth; f != nil {
		a.afterAuth = nil
		f()
	}
	a.runJobs()
	return ""
}

func (a *App) openCustomPort() {
	a.pop = &popup{
		kind:  popInput,
		title: "Open custom port(s)",
		lines: []line{
			ln(styled("port[/tcp|udp|both], comma separated — tcp by default", dim)),
			ln(styled("e.g.  8080   5353/udp   80, 443   9000/both", dim)),
		},
		submit: func(v string) string {
			ports, err := firewall.ParseSpec(v)
			if err != nil {
				return err.Error()
			}
			var jobs []job
			for _, p := range ports {
				if a.rulesKnown && a.rules.Has(p) {
					a.log(lvlInfo, p.String()+" is already open")
					continue
				}
				jobs = append(jobs, job{kind: jobOpen, port: p, label: "custom"})
			}
			a.closePopup()
			if len(jobs) > 0 {
				a.enqueue(jobs...)
			}
			return ""
		},
	}
}

func (a *App) openVPNAdd() {
	if !a.vpn.Available() {
		a.log(lvlErr, "wgnord not found in PATH")
		return
	}
	a.pop = &popup{
		kind:  popInput,
		title: "Connect to location",
		lines: []line{ln(styled("country name as wgnord knows it — <tab> completes", dim))},
		complete: func(prefix string) []string {
			return vpn.Complete(prefix, a.countries)
		},
		submit: func(v string) string {
			country, err := vpn.ValidateCountry(v)
			if err != nil {
				return err.Error()
			}
			a.closePopup()
			a.vpnConnect(country)
			return ""
		},
	}
}

func (a *App) confirmReset() {
	a.pop = &popup{
		kind:  popConfirm,
		title: "Reset firewall",
		lines: []line{
			ln(styled("Close every port opened at runtime?", bold+yellow)),
			ln(styled("This restarts the firewall. Ports from your NixOS", dim)),
			ln(styled("configuration stay open.", dim)),
			ln(),
			ln(styled("$ ", dim), styled(a.cmdFor(job{kind: jobReset}), cyan)),
		},
		confirm: func() { a.enqueue(job{kind: jobReset}) },
	}
}

func (a *App) openHelp() {
	key := func(k, d string) line { return ln(styled(padRight(k, 14), cyan), plain(d)) }
	head := func(s string) line { return ln(styled(s, bold+green)) }
	a.pop = &popup{
		kind:  popHelp,
		title: "Keybindings",
		lines: []line{
			head("Global"),
			key("h / l", "previous / next panel (also ← → tab, 1-5)"),
			key("↑/↓ j/k", "move"),
			key("/", "filter the list (esc clears, !term excludes)"),
			key("r", "refresh everything"),
			key("p", "packet capture (like Wireshark)"),
			key("?  q", "this help · quit"),
			ln(),
			head("Mouse"),
			key("click", "focus a panel / highlight a row"),
			key("double-click", "same as enter on that row"),
			key("wheel", "move the cursor (scrolls this help too)"),
			ln(),
			head("Firewall"),
			key("enter", "open the preset's ports (again: close them)"),
			key("c", "open a custom port"),
			key("x", "reset firewall (close runtime ports)"),
			ln(),
			head("VPN"),
			key("enter", "connect to the location (again: disconnect)"),
			key("d", "disconnect"),
			key("n", "connect to another country (tab completes)"),
			key("t", "check DNS now; switch to a working server if needed"),
			ln(),
			head("Network"),
			key("↑/↓", "choose an interface (graphs on the right)"),
			ln(),
			head("Listeners"),
			key("enter", "open the highlighted port (again: close it)"),
			key("e", "toggle: only sockets reachable from the network"),
			key("v", "live packet preview of the highlighted port (while on this panel)"),
			key("p", "open the packet view filtered to that port"),
			ln(),
			head("Packets (p)"),
			key("↑/↓ j/k", "select a packet (g/G first/last, pgup/pgdn)"),
			key("space", "pause / resume capturing"),
			key("/", "display filter: tcp port 443, host 1.2.3.4, dns or arp,"),
			key("", "not udp, len > 500, or any text in the info column"),
			key("i", "next interface (any, then each one)"),
			key("f", "follow the newest packet"),
			key("c  w", "clear · save the shown packets as .pcap in ~"),
			key("J/K", "scroll the details, bytes and data"),
			key("e  x  d", "expand all layers · show the bytes · show the data (payload as text)"),
			key("o", "open the whole data of the packet in $VISUAL / $EDITOR (vim, nano, …)"),
			key("esc q", "clear the filter · back to the panels"),
		},
	}
}

// ---------------------------------------------------------------- keys

func (a *App) popupKey(k keyEvent) {
	p := a.pop
	switch p.kind {
	case popHelp:
		switch {
		case k.key == keyEsc, k.key == keyRune && (k.r == 'q' || k.r == '?'):
			a.closePopup()
		case k.key == keyUp, k.key == keyRune && k.r == 'k':
			p.scroll = max(p.scroll-1, 0)
		case k.key == keyDown, k.key == keyRune && k.r == 'j':
			p.scroll++
		case k.key == keyPgUp:
			p.scroll = max(p.scroll-8, 0)
		case k.key == keyPgDn:
			p.scroll += 8
		}

	case popConfirm:
		a.closePopup()
		if k.key == keyEnter || k.key == keyRune && (k.r == 'y' || k.r == 'Y') {
			p.confirm()
		}

	default: // popInput, popPassword
		switch k.key {
		case keyEsc:
			if p.kind == popPassword {
				a.queue, a.afterAuth = nil, nil
				a.log(lvlInfo, "cancelled — sudo password not entered")
			}
			a.closePopup()
		case keyBackspace:
			if len(p.input) > 0 {
				p.input[len(p.input)-1] = 0
				p.input = p.input[:len(p.input)-1]
			}
			p.err, p.cycling = "", false
		case keyRune:
			if len(p.input) < 80 {
				p.input = append(p.input, k.r)
			}
			p.err, p.cycling = "", false
		case keyTab:
			if p.complete == nil {
				return
			}
			if !p.cycling {
				p.base, p.cycling, p.cycle = string(p.input), true, -1
			}
			if m := p.matches(); len(m) > 0 {
				p.cycle = (p.cycle + 1) % len(m)
				p.input = []rune(m[p.cycle])
				p.err = ""
			}
		case keyEnter:
			if len(p.input) == 0 {
				return
			}
			val := string(p.input)
			msg := p.submit(val)
			if a.pop == p { // not replaced by a follow-up popup
				if msg != "" {
					p.err = msg
					if p.kind == popPassword {
						for i := range p.input {
							p.input[i] = 0
						}
						p.input = nil
					}
				} else {
					a.closePopup()
				}
			}
		}
	}
}

// ---------------------------------------------------------------- drawing

func (a *App) drawPopup(cv *canvas) {
	p := a.pop
	if p == nil {
		return
	}
	var body []line
	body = append(body, p.lines...)

	switch p.kind {
	case popInput:
		body = append(body, ln(), ln(styled("❯ ", bold+green), plain(string(p.input)), styled(" ", reverse)))
		if m := p.matches(); p.complete != nil {
			if len(m) == 0 && len(p.input) > 0 {
				body = append(body, ln(styled("  no known country matches", dim)))
			}
			for i, c := range m {
				if i == 5 {
					body = append(body, ln(styled("  …", dim)))
					break
				}
				st := dim
				if p.cycling && i == p.cycle {
					st = bold + green
				}
				body = append(body, ln(styled("  "+c, st)))
			}
		}
	case popPassword:
		body = append(body, ln(), ln(plain("Password: "), plain(strings.Repeat("•", len(p.input))), styled(" ", reverse)))
	case popHelp:
		body = p.lines
	}
	if p.err != "" {
		body = append(body, ln(), ln(styled(p.err, red)))
	}

	// size
	width := 0
	for _, l := range body {
		width = max(width, l.width())
	}
	width = min(max(width+4, 46), min(a.w-4, 72))
	maxBody := a.h - 4
	scroll := 0
	if p.kind == popHelp {
		scroll = min(p.scroll, max(len(body)-maxBody, 0))
		p.scroll = scroll
	}
	if len(body) > maxBody {
		body = body[scroll:min(scroll+maxBody, len(body))]
	}
	height := len(body) + 2
	r := rect{(a.w - width) / 2, max((a.h-height)/2, 0), width, height}

	cv.clear(r)
	cv.border(r, bold+green, ln(styled(p.title, bold+green)), nil)
	in := r.inner()
	for i, l := range body {
		cv.drawLine(in.x+1, in.y+i, in.w-2, l, "")
	}
}

// popupHints are the options-bar entries while a popup is open.
func (a *App) popupHints() []hint {
	switch a.pop.kind {
	case popConfirm:
		return []hint{{"Yes", "y"}, {"No", "n"}}
	case popHelp:
		return []hint{{"Scroll", "↑↓"}, {"Close", "esc"}}
	}
	h := []hint{{"Confirm", "enter"}}
	if a.pop.complete != nil {
		h = append(h, hint{"Complete", "tab"})
	}
	return append(h, hint{"Cancel", "esc"})
}
