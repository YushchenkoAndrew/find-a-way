// Package netinfo reads network state from /proc and the net package:
// per-interface traffic rates with history (for btop-style graphs),
// addresses, gateway, DNS servers, and listening sockets with their owners.
package netinfo

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Counters are the cumulative numbers from /proc/net/dev.
type Counters struct {
	Name                               string
	RxBytes, RxPackets, RxErrs, RxDrop uint64
	TxBytes, TxPackets, TxErrs, TxDrop uint64
}

// ParseNetDev parses the contents of /proc/net/dev.
func ParseNetDev(content string) []Counters {
	var out []Counters
	for _, line := range strings.Split(content, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue // the two header lines have no ':' after a name... they contain '|'
		}
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, "|") {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 16 {
			continue
		}
		n := make([]uint64, 16)
		bad := false
		for i := range n {
			v, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				bad = true
				break
			}
			n[i] = v
		}
		if bad {
			continue
		}
		out = append(out, Counters{
			Name:    name,
			RxBytes: n[0], RxPackets: n[1], RxErrs: n[2], RxDrop: n[3],
			TxBytes: n[8], TxPackets: n[9], TxErrs: n[10], TxDrop: n[11],
		})
	}
	return out
}

// ReadNetDev reads /proc/net/dev.
func ReadNetDev() ([]Counters, error) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	return ParseNetDev(string(data)), nil
}

// Rate is a transfer rate in bytes per second.
type Rate struct{ Rx, Tx float64 }

// Monitor turns successive counter snapshots into rates and keeps a bounded
// history per interface.
type Monitor struct {
	Cap int // history length per interface

	prev  map[string]Counters
	prevT time.Time
	cur   map[string]Counters
	rate  map[string]Rate
	hrx   map[string][]float64
	htx   map[string][]float64
}

func NewMonitor(capacity int) *Monitor {
	return &Monitor{
		Cap: capacity, prev: map[string]Counters{}, cur: map[string]Counters{},
		rate: map[string]Rate{}, hrx: map[string][]float64{}, htx: map[string][]float64{},
	}
}

// Update feeds a new snapshot taken at now. Interfaces that disappeared are
// forgotten; new ones start with empty history. Counter resets give rate 0.
func (m *Monitor) Update(now time.Time, snap []Counters) {
	dt := now.Sub(m.prevT).Seconds()
	haveRates := !m.prevT.IsZero() && dt > 0

	seen := map[string]bool{}
	for _, c := range snap {
		seen[c.Name] = true
		m.cur[c.Name] = c
		if p, ok := m.prev[c.Name]; ok && haveRates {
			var r Rate
			if c.RxBytes >= p.RxBytes {
				r.Rx = float64(c.RxBytes-p.RxBytes) / dt
			}
			if c.TxBytes >= p.TxBytes {
				r.Tx = float64(c.TxBytes-p.TxBytes) / dt
			}
			m.rate[c.Name] = r
			m.hrx[c.Name] = push(m.hrx[c.Name], r.Rx, m.Cap)
			m.htx[c.Name] = push(m.htx[c.Name], r.Tx, m.Cap)
		}
	}
	for name := range m.cur {
		if !seen[name] {
			delete(m.cur, name)
			delete(m.rate, name)
			delete(m.hrx, name)
			delete(m.htx, name)
		}
	}
	m.prev = map[string]Counters{}
	for _, c := range snap {
		m.prev[c.Name] = c
	}
	m.prevT = now
}

func push(s []float64, v float64, capacity int) []float64 {
	s = append(s, v)
	if capacity > 0 && len(s) > capacity {
		s = s[len(s)-capacity:]
	}
	return s
}

// Names lists the known interfaces: real ones alphabetically, loopback last.
func (m *Monitor) Names() []string {
	var names []string
	for n := range m.cur {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		li, lj := names[i] == "lo", names[j] == "lo"
		if li != lj {
			return lj
		}
		return names[i] < names[j]
	})
	return names
}

func (m *Monitor) Rate(name string) Rate { return m.rate[name] }

// Counters returns the latest cumulative counters.
func (m *Monitor) Counters(name string) (Counters, bool) {
	c, ok := m.cur[name]
	return c, ok
}

// History returns copies of the receive and transmit rate history, oldest first.
func (m *Monitor) History(name string) (rx, tx []float64) {
	return append([]float64(nil), m.hrx[name]...), append([]float64(nil), m.htx[name]...)
}

// ---------------------------------------------------------------- formatting

// Bytes formats a byte count: 1536 -> "1.5 KiB".
func Bytes(b float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	i := 0
	for b >= 1024 && i < len(units)-1 {
		b /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f B", b)
	}
	return fmt.Sprintf("%.1f %s", b, units[i])
}

// BytesRate formats a rate: "1.5 KiB/s".
func BytesRate(b float64) string { return Bytes(b) + "/s" }

// ---------------------------------------------------------------- addresses

// Info describes an interface's configuration.
type Info struct {
	Name  string
	Up    bool
	MTU   int
	MAC   string
	Addrs []string // CIDR strings, IPv4 first
	Flags string
}

// InterfaceInfo reads an interface's configuration.
func InterfaceInfo(name string) (Info, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return Info{}, err
	}
	info := Info{
		Name: name, Up: ifc.Flags&net.FlagUp != 0, MTU: ifc.MTU,
		MAC: ifc.HardwareAddr.String(), Flags: strings.ReplaceAll(ifc.Flags.String(), "|", " "),
	}
	addrs, _ := ifc.Addrs()
	var v4, v6 []string
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	info.Addrs = append(v4, v6...)
	return info, nil
}

// FirstIPv4 returns the first IPv4 address of an interface ("" if none).
func (i Info) FirstIPv4() string {
	for _, a := range i.Addrs {
		if ip, _, err := net.ParseCIDR(a); err == nil && ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}

// ParseRoutes returns the default gateway per interface from /proc/net/route.
func ParseRoutes(content string) map[string]string {
	gws := map[string]string{}
	for _, line := range strings.Split(content, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&0x2 == 0 { // RTF_GATEWAY
			continue
		}
		if ip := hexIPv4(f[2]); ip != nil {
			if _, dup := gws[f[0]]; !dup {
				gws[f[0]] = ip.String()
			}
		}
	}
	return gws
}

// ReadGateways reads /proc/net/route.
func ReadGateways() map[string]string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	return ParseRoutes(string(data))
}

// ParseResolv returns the nameservers listed in resolv.conf content.
func ParseResolv(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

// ReadDNS reads /etc/resolv.conf.
func ReadDNS() []string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return ParseResolv(string(data))
}

// hexIPv4 decodes /proc's host-order hex ("0100007F" = 127.0.0.1).
func hexIPv4(h string) net.IP {
	v, err := strconv.ParseUint(h, 16, 32)
	if err != nil || len(h) != 8 {
		return nil
	}
	return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}
