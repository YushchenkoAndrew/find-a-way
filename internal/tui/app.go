package tui

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"faw/internal/config"
	"faw/internal/firewall"
	"faw/internal/netinfo"
	"faw/internal/priv"
	"faw/internal/vpn"
)

type panelID int

const (
	pStatus panelID = iota
	pFirewall
	pVPN
	pNet
	pListen
	nPanels
)

var panelNames = [nPanels]string{"Status", "Firewall", "VPN", "Network", "Listeners"}

func (p panelID) isList() bool { return p != pStatus }

// listState is the cursor/scroll/filter of one list panel. The cursor is
// tracked by row key so it follows its item when the list re-sorts.
type listState struct {
	cursor int
	curKey string
	scroll int
	filter string
}

type jobKind int

const (
	jobOpen jobKind = iota
	jobShow
	jobReset
	jobClose
	jobVPNConnect
	jobVPNDNS
	jobVPNDown
	jobDNSCheck
)

type job struct {
	kind  jobKind
	port  firewall.Port
	ports []firewall.Port // jobClose
	label string          // preset name, or VPN location argument
}

type level int

const (
	lvlInfo level = iota
	lvlCmd
	lvlOK
	lvlErr
)

type logEntry struct {
	lvl level
	msg string
}

// Sys is everything the UI reads from the machine; tests replace it.
type Sys struct {
	NetDev    func() ([]netinfo.Counters, error)
	Listeners func() ([]netinfo.Listener, error)
	Info      func(name string) (netinfo.Info, error)
	Gateways  func() map[string]string
	DNS       func() []string
	Cmdline   func(pid int) string
}

func RealSys() *Sys {
	return &Sys{
		NetDev:    netinfo.ReadNetDev,
		Listeners: netinfo.ReadListeners,
		Info:      netinfo.InterfaceInfo,
		Gateways:  netinfo.ReadGateways,
		DNS:       netinfo.ReadDNS,
		Cmdline:   netinfo.Cmdline,
	}
}

// Deps is everything the UI needs from the outside world.
type Deps struct {
	FW         *firewall.Client
	VPN        *vpn.Client
	Priv       *priv.Sudo
	Config     config.Config
	ConfigPath string
	HistPath   string
	Countries  []string // tab-completion list for VPN locations
	Warnings   []string
	Sys        *Sys
	Now        func() time.Time
	Version    string
	NoMouse    bool // leave the mouse to the terminal
	Capture    *CaptureDeps
}

// App is the whole UI state. All methods run on the single event-loop
// goroutine, so there is no locking.
type App struct {
	cfg       config.Config
	cfgPath   string
	fw        *firewall.Client
	vpn       *vpn.Client
	priv      *priv.Sudo
	sys       *Sys
	now       func() time.Time
	version   string
	hist      vpn.History
	histPath  string
	countries []string

	focus       panelID
	lists       [nPanels]listState
	filtering   bool // typing into the filter prompt
	exposedOnly bool // Listeners: hide loopback-only sockets

	rules      firewall.Rules
	rulesKnown bool
	raw        string

	vpnUp      bool
	vpnCountry string // location connected to during this session
	dnsUsed    string // DNS server registered by us for the tunnel
	dnsResults []vpn.DNSResult
	dnsChecked time.Time
	authed     bool

	mon       *netinfo.Monitor
	ifInfo    map[string]netinfo.Info
	gateways  map[string]string
	dns       []string
	listeners []netinfo.Listener
	listenErr string
	tickN     int

	lastClick clickAt

	queue []job
	busy  string
	spinN int    // spinner frame, advanced while a slow step runs
	pump  func() // set by Run: keeps ticks/resizes flowing during wait
	// suspend runs a program that needs the whole terminal (an editor): Run
	// puts the UI away around it. Nil (tests) runs it in place.
	suspend func(run func())

	capDeps   *CaptureDeps
	cap       *capView    // the packet view, while it is open
	peek      *capView    // the listener traffic pane, while capturing
	capLive   atomic.Bool // read by Run's redraw ticker
	afterAuth func()      // run once the sudo password has been accepted
	logs      []logEntry

	pop *popup

	w, h int
	out  io.Writer
	quit bool
	last string // previous frame, to skip identical redraws
}

func newApp(d Deps) *App {
	a := &App{
		cfg: d.Config, cfgPath: d.ConfigPath, fw: d.FW, vpn: d.VPN, priv: d.Priv,
		sys: d.Sys, now: d.Now, version: d.Version, capDeps: d.Capture,
		hist: vpn.LoadHistory(d.HistPath), histPath: d.HistPath, countries: d.Countries,
		focus: pFirewall,
		mon:   netinfo.NewMonitor(300), ifInfo: map[string]netinfo.Info{},
		w: 120, h: 36,
	}
	if a.sys == nil {
		a.sys = RealSys()
	}
	if a.now == nil {
		a.now = time.Now
	}
	if a.hist == nil {
		a.hist = vpn.History{}
	}
	a.priv.OnExec = func(c string) { a.log(lvlCmd, c) }
	for _, w := range d.Warnings {
		if w != "" {
			a.log(lvlErr, w)
		}
	}
	a.vpnUp = a.vpn.IsUp()
	a.sampleNet()
	a.refreshNetMeta()
	return a
}

func (a *App) log(l level, msg string) {
	a.logs = append(a.logs, logEntry{l, msg})
	if len(a.logs) > 200 {
		a.logs = a.logs[len(a.logs)-200:]
	}
}

// ---------------------------------------------------------------- system reads

func (a *App) sampleNet() {
	if cs, err := a.sys.NetDev(); err == nil {
		a.mon.Update(a.now(), cs)
	}
}

// refreshNetMeta re-reads the slower-changing network facts.
func (a *App) refreshNetMeta() {
	ls, err := a.sys.Listeners()
	a.listeners = ls
	a.listenErr = ""
	if err != nil {
		a.listenErr = err.Error()
	}
	a.gateways = a.sys.Gateways()
	a.dns = a.sys.DNS()
	a.ifInfo = map[string]netinfo.Info{}
	for _, n := range a.mon.Names() {
		if info, err := a.sys.Info(n); err == nil {
			a.ifInfo[n] = info
		}
	}
}

// tick runs once a second: sample traffic, check the tunnel, and every few
// seconds refresh sockets and addresses.
func (a *App) tick() {
	a.tickN++
	a.sampleNet()
	a.vpnUp = a.vpn.IsUp()
	if a.tickN%3 == 0 {
		a.refreshNetMeta()
	}
}

// ---------------------------------------------------------------- firewall state

func (a *App) presetKey(p firewall.Preset) string { return strings.ToLower(p.Name) }

func (a *App) presetState(p firewall.Preset) (open, total int) {
	for _, pt := range p.Ports {
		total++
		if a.rulesKnown && a.rules.Has(pt) {
			open++
		}
	}
	return
}

func (a *App) presetOpen(p firewall.Preset) bool {
	open, total := a.presetState(p)
	return a.rulesKnown && open == total
}

// ---------------------------------------------------------------- jobs

// cmdFor is the shell form of a job, for the command log and the password
// prompt.
func (a *App) cmdFor(j job) string {
	s := a.priv.Enabled
	switch j.kind {
	case jobOpen:
		return priv.Display(s, "", a.fw.Tool, []string{"open", string(j.port.Proto), strconv.Itoa(j.port.Num)})
	case jobReset:
		return priv.Display(s, "", a.fw.Tool, []string{"reset"})
	case jobClose: // the first command it runs; the rest show up in the log
		return priv.Display(s, "", a.fw.Tool, []string{"show"})
	case jobVPNConnect:
		return priv.Display(s, "", a.vpn.Tool, []string{"c", j.label})
	case jobVPNDown:
		return priv.Display(s, "", a.vpn.Tool, []string{"d"})
	case jobVPNDNS, jobDNSCheck:
		if a.vpn.DNS == "" {
			return ""
		}
		return priv.Display(s, "nameserver "+a.vpn.DNS+"\n", a.vpn.Resolvconf, []string{"-a", a.vpn.Iface, "-m", "0", "-x"})
	}
	return priv.Display(s, "", a.fw.Tool, []string{"show"})
}

func (a *App) describe(j job) string {
	switch j.kind {
	case jobOpen:
		return fmt.Sprintf("Opening %s…", j.port)
	case jobReset:
		return "Resetting firewall…"
	case jobClose:
		return "Closing " + portList(j.ports) + "…"
	case jobVPNConnect:
		return "Connecting to " + j.label + "…"
	case jobVPNDNS:
		if a.vpn.CheckEnabled() {
			return "Checking DNS…"
		}
		return "Setting VPN DNS…"
	case jobDNSCheck:
		return "Checking DNS…"
	case jobVPNDown:
		return "Disconnecting VPN…"
	}
	return "Reading firewall state…"
}

// runJobs works through the queue. If sudo needs a password the queue is
// left intact, the password popup is shown, and runJobs is called again once
// authentication succeeds.
func (a *App) runJobs() {
	for len(a.queue) > 0 {
		j := a.queue[0]
		a.busy = a.describe(j)
		a.draw()
		err := a.execJob(j)
		a.busy = ""
		if errors.Is(err, priv.ErrAuth) {
			a.beginPassword(a.cmdFor(j))
			return
		}
		a.queue = a.queue[1:]
	}
	a.draw()
}

// spinFrames is a braille spinner, one frame per redraw while waiting.
var spinFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func (a *App) spinner() string { return spinFrames[a.spinN%len(spinFrames)] }

// wait runs fn, which may block for seconds (DNS probes, a password check),
// on another goroutine and keeps the screen alive meanwhile: the spinner
// turns, traffic graphs keep sampling, resizes are honoured. Keys typed
// while waiting are dropped. fn must not touch App state.
func (a *App) wait(fn func()) {
	done := make(chan struct{})
	var crash any
	go func() {
		defer close(done)
		defer func() { crash = recover() }()
		fn()
	}()
	t := time.NewTicker(80 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-done:
			if crash != nil {
				panic(crash) // re-raise on the UI goroutine so the terminal gets restored
			}
			return
		case <-t.C:
			a.spinN++
			if a.pump != nil {
				a.pump()
			}
			a.draw()
		}
	}
}

func (a *App) execJob(j job) error {
	switch j.kind {
	case jobOpen:
		err := a.fw.Open(j.port)
		if errors.Is(err, priv.ErrAuth) {
			return err
		}
		if err != nil {
			a.log(lvlErr, fmt.Sprintf("%s — %s: %v", j.port, j.label, err))
			return nil
		}
		a.authed = true
		a.log(lvlOK, fmt.Sprintf("%s — %s", j.port, j.label))

	case jobShow:
		a.vpnUp = a.vpn.IsUp()
		out, err := a.fw.Show()
		if errors.Is(err, priv.ErrAuth) {
			return err
		}
		if err != nil {
			a.rulesKnown = false
			a.raw = "error: " + err.Error()
			a.log(lvlErr, "couldn't read firewall state: "+err.Error())
			return nil
		}
		a.authed = true
		a.raw = out
		a.rules = firewall.ParseRules(out)
		a.rulesKnown = true

	case jobClose:
		res, err := a.fw.Close(j.ports)
		if errors.Is(err, priv.ErrAuth) {
			return err
		}
		a.authed = true
		for _, p := range res.Closed {
			a.log(lvlOK, fmt.Sprintf("%s closed — %s", p, j.label))
		}
		for _, p := range res.Idle {
			a.log(lvlInfo, p.String()+" was not open")
		}
		for _, p := range res.Stuck {
			a.log(lvlErr, p.String()+" stays open: it is allowed by your NixOS configuration")
		}
		if len(res.Reopened) > 0 {
			a.log(lvlInfo, "re-opened your other runtime ports: "+portList(res.Reopened))
		}
		if err != nil {
			a.log(lvlErr, err.Error())
		}

	case jobReset:
		err := a.fw.Reset()
		if errors.Is(err, priv.ErrAuth) {
			return err
		}
		if err != nil {
			a.log(lvlErr, "reset failed: "+err.Error())
			return nil
		}
		a.authed = true
		a.log(lvlOK, "firewall reset — runtime-opened ports are closed")

	case jobVPNConnect:
		err := a.vpn.Connect(j.label)
		if errors.Is(err, priv.ErrAuth) {
			return err
		}
		if err != nil {
			a.skipVPNJobs()
			a.log(lvlErr, "VPN connect failed: "+err.Error())
			return nil
		}
		a.authed = true
		a.vpnCountry = j.label
		a.hist.Record(j.label, a.now())
		if err := a.hist.Save(a.histPath); err != nil {
			a.log(lvlInfo, "couldn't save VPN history: "+err.Error())
		}
		a.log(lvlOK, "VPN connected — "+j.label)

	case jobVPNDNS:
		if a.vpn.DNS == "" {
			return nil
		}
		var server string
		var results []vpn.DNSResult
		a.wait(func() { server, results = a.vpn.PickDNS() })
		a.recordDNS(results)
		return a.useDNS(server, results)

	case jobDNSCheck:
		var results []vpn.DNSResult
		a.wait(func() { results = a.vpn.CheckAll() })
		if len(results) == 0 {
			a.log(lvlInfo, "vpn.dns is empty — DNS is left alone")
			return nil
		}
		a.recordDNS(results)
		if !a.vpnUp {
			a.log(lvlInfo, "VPN is down — nothing changed")
			return nil
		}
		best := ""
		for _, r := range results {
			if r.OK {
				best = r.Server
				break
			}
		}
		cur := a.dnsUsed
		if cur == "" {
			cur = a.vpn.DNS
		}
		switch {
		case best == "":
			a.log(lvlErr, "no configured DNS server answers")
		case best == cur:
			a.log(lvlOK, "DNS "+cur+" is working")
		default:
			return a.useDNS(best, results)
		}

	case jobVPNDown:
		err := a.vpn.Disconnect()
		if errors.Is(err, priv.ErrAuth) {
			return err
		}
		if err != nil {
			a.skipVPNJobs()
			a.log(lvlErr, "VPN disconnect failed: "+err.Error())
			return nil
		}
		a.authed = true
		a.vpnCountry = ""
		a.dnsUsed = ""
		a.log(lvlOK, "VPN disconnected")
	}
	return nil
}

// skipVPNJobs drops queued connect/DNS steps after a failed step, so a
// failed connect doesn't go on to rewrite DNS.
func (a *App) skipVPNJobs() {
	if len(a.queue) < 2 {
		return
	}
	rest := a.queue[:1:1]
	for _, j := range a.queue[1:] {
		if j.kind != jobVPNConnect && j.kind != jobVPNDNS {
			rest = append(rest, j)
		}
	}
	a.queue = rest
}

// enqueue adds jobs followed by a state refresh, then runs the queue.
func (a *App) enqueue(jobs ...job) {
	a.queue = append(a.queue, jobs...)
	a.queue = append(a.queue, job{kind: jobShow})
	a.runJobs()
}

// refreshAll re-reads everything, including the firewall (which may ask for
// the sudo password).
func (a *App) refreshAll() {
	a.sampleNet()
	a.refreshNetMeta()
	a.queue = []job{{kind: jobShow}}
	a.runJobs()
}

func portList(ps []firewall.Port) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.String())
	}
	return strings.Join(out, ", ")
}

// recordDNS remembers and logs the outcome of DNS probes.
func (a *App) recordDNS(results []vpn.DNSResult) {
	if len(results) == 0 {
		return
	}
	a.dnsResults, a.dnsChecked = results, a.now()
	for _, r := range results {
		if r.OK {
			a.log(lvlInfo, fmt.Sprintf("DNS %s answers (%d ms)", r.Server, r.RTT.Milliseconds()))
		} else {
			a.log(lvlInfo, fmt.Sprintf("DNS %s did not answer (%s)", r.Server, r.Err))
		}
	}
}

// useDNS registers server for the tunnel and says why it was chosen.
func (a *App) useDNS(server string, results []vpn.DNSResult) error {
	err := a.vpn.SetDNS(server)
	if errors.Is(err, priv.ErrAuth) {
		return err
	}
	if err != nil {
		a.log(lvlErr, "VPN is up but DNS setup failed: "+err.Error())
		return nil
	}
	a.authed = true
	a.dnsUsed = server
	anyOK := false
	for _, r := range results {
		anyOK = anyOK || r.OK
	}
	switch {
	case len(results) > 0 && !anyOK:
		a.log(lvlErr, "no DNS server answered — using "+server+" anyway")
	case server != a.vpn.DNS:
		a.log(lvlOK, "VPN DNS → "+server+" (fallback — "+a.vpn.DNS+" did not answer)")
	default:
		a.log(lvlOK, "VPN DNS → "+server)
	}
	return nil
}
