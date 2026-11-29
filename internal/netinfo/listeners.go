package netinfo

import (
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Socket is one listening socket from /proc/net/{tcp,tcp6,udp,udp6}.
type Socket struct {
	Proto string // "tcp" or "udp"
	IP    net.IP
	Port  int
	UID   int
	Inode uint64
}

// ParseSockets parses one /proc/net file. TCP sockets count when in LISTEN
// state; UDP sockets when bound and unconnected.
func ParseSockets(proto, content string) []Socket {
	var out []Socket
	lines := strings.Split(content, "\n")
	if len(lines) < 2 {
		return nil
	}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		state := f[3]
		if proto == "tcp" && state != "0A" || proto == "udp" && state != "07" {
			continue
		}
		ip, port, ok := parseHexAddr(f[1])
		if !ok || port == 0 {
			continue
		}
		uid, _ := strconv.Atoi(f[7])
		inode, _ := strconv.ParseUint(f[9], 10, 64)
		out = append(out, Socket{Proto: proto, IP: ip, Port: port, UID: uid, Inode: inode})
	}
	return out
}

// parseHexAddr decodes "0100007F:1F90" (IPv4) or a 32-digit IPv6 form.
func parseHexAddr(s string) (net.IP, int, bool) {
	host, p, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return nil, 0, false
	}
	switch len(host) {
	case 8:
		ip := hexIPv4(host)
		return ip, int(port), ip != nil
	case 32:
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			v, err := strconv.ParseUint(host[w*8:w*8+8], 16, 32)
			if err != nil {
				return nil, 0, false
			}
			ip[w*4], ip[w*4+1], ip[w*4+2], ip[w*4+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
		}
		return ip, int(port), true
	}
	return nil, 0, false
}

// Proc identifies the process that owns a socket.
type Proc struct {
	PID  int
	Comm string
}

// ScanProcesses maps socket inodes to owning processes by reading
// <root>/<pid>/fd. Processes of other users are unreadable unless running as
// root; their sockets simply stay unmapped.
func ScanProcesses(root string) map[uint64]Proc {
	out := map[uint64]Proc{}
	entries, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fds, err := os.ReadDir(filepath.Join(root, e.Name(), "fd"))
		if err != nil {
			continue
		}
		comm := ""
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(root, e.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]"), 10, 64)
			if err != nil {
				continue
			}
			if comm == "" {
				if b, err := os.ReadFile(filepath.Join(root, e.Name(), "comm")); err == nil {
					comm = strings.TrimSpace(string(b))
				}
			}
			out[inode] = Proc{PID: pid, Comm: comm}
		}
	}
	return out
}

// Scope says who can reach a listener.
type Scope int

const (
	ScopeLocal Scope = iota // loopback only
	ScopeAny                // all addresses (0.0.0.0 / ::)
	ScopeAddr               // one specific non-loopback address
)

// Listener is a merged, display-ready listening socket.
type Listener struct {
	Proto string // "tcp" or "udp"
	Addr  string // "*" for all addresses
	Port  int
	Scope Scope
	V4    bool
	V6    bool
	PID   int // 0 = unknown (not readable without root)
	Proc  string
	UID   int
}

// ProtoLabel is "tcp", "tcp6" (IPv6 only), "udp" ...
func (l Listener) ProtoLabel() string {
	if l.V6 && !l.V4 {
		return l.Proto + "6"
	}
	return l.Proto
}

// Merge turns raw sockets into listeners, combining the IPv4 and IPv6
// entries a dual-stack server creates for the same port and process.
func Merge(socks []Socket, procs map[uint64]Proc) []Listener {
	type gk struct {
		proto string
		port  int
		pid   int
		scope Scope
		addr  string
	}
	groups := map[gk]*Listener{}
	var order []gk
	for _, s := range socks {
		sc, addr := ScopeAny, "*"
		switch {
		case s.IP.IsUnspecified():
		case s.IP.IsLoopback():
			sc, addr = ScopeLocal, "127.0.0.1"
		default:
			sc, addr = ScopeAddr, s.IP.String()
		}
		pr := procs[s.Inode]
		k := gk{s.Proto, s.Port, pr.PID, sc, addr}
		l, ok := groups[k]
		if !ok {
			l = &Listener{Proto: s.Proto, Addr: addr, Port: s.Port, Scope: sc, PID: pr.PID, Proc: pr.Comm, UID: s.UID}
			groups[k] = l
			order = append(order, k)
		}
		if s.IP.To4() != nil {
			l.V4 = true
		} else {
			l.V6 = true
		}
	}
	out := make([]Listener, 0, len(order))
	for _, k := range order {
		out = append(out, *groups[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

// ReadListeners reads all listening sockets on this machine.
func ReadListeners() ([]Listener, error) {
	var socks []Socket
	var firstErr error
	got := false
	for _, f := range []struct{ proto, file string }{
		{"tcp", "/proc/net/tcp"}, {"tcp", "/proc/net/tcp6"},
		{"udp", "/proc/net/udp"}, {"udp", "/proc/net/udp6"},
	} {
		data, err := os.ReadFile(f.file)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		got = true
		socks = append(socks, ParseSockets(f.proto, string(data))...)
	}
	if !got {
		return nil, firstErr
	}
	return Merge(socks, ScanProcesses("/proc")), nil
}

// Cmdline returns a process's command line (best effort, "" if unreadable).
func Cmdline(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " "))
}

var userCache = map[int]string{}

// UserName resolves a uid ("1000" if unknown).
func UserName(uid int) string {
	if n, ok := userCache[uid]; ok {
		return n
	}
	name := strconv.Itoa(uid)
	if u, err := user.LookupId(name); err == nil {
		name = u.Username
	}
	userCache[uid] = name
	return name
}
