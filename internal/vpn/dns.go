package vpn

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// DefaultCheckName is the name resolved to test a DNS server.
const DefaultCheckName = "example.com"

const (
	checkTimeout = 1500 * time.Millisecond
	// A fresh tunnel often drops the very first packets, so the preferred
	// server gets a second try before we give up on it.
	primaryAttempts = 2
)

// DNSResult is the outcome of asking one DNS server for an A record.
type DNSResult struct {
	Server string
	OK     bool
	RTT    time.Duration
	Err    string // short reason when !OK
}

// CheckDNS asks server (an IP, or host:port) for the A record of name and
// reports whether it answered in time.
func CheckDNS(server, name string, timeout time.Duration) DNSResult {
	res := DNSResult{Server: server}
	addr := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		addr = net.JoinHostPort(server, "53")
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "udp", addr)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	// The trailing dot stops resolv.conf search domains from being appended.
	ips, err := r.LookupNetIP(ctx, "ip4", strings.TrimSuffix(name, ".")+".")
	res.RTT = time.Since(start)
	switch {
	case err != nil:
		res.Err = shortErr(err)
	case len(ips) == 0:
		res.Err = "empty answer"
	default:
		res.OK = true
	}
	return res
}

func shortErr(err error) string {
	var de *net.DNSError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &de) && de.IsTimeout:
		return "timeout"
	case errors.As(err, &de) && de.IsNotFound:
		return "no such host"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	return s
}

// Candidates is the primary DNS server followed by the fallbacks, without
// duplicates. Empty if DNS handling is switched off (DNS = "").
func (c *Client) Candidates() []string {
	if c.DNS == "" {
		return nil
	}
	out := []string{c.DNS}
	seen := map[string]bool{c.DNS: true}
	for _, s := range c.Fallback {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// CheckEnabled reports whether servers are probed before they are used.
func (c *Client) CheckEnabled() bool { return c.CheckName != "" || c.Check != nil }

func (c *Client) probe(server string, attempts int) DNSResult {
	var r DNSResult
	for i := 0; i < attempts; i++ {
		if c.Check != nil {
			r = c.Check(server)
		} else {
			r = CheckDNS(server, c.CheckName, checkTimeout)
		}
		r.Server = server
		if r.OK {
			break
		}
	}
	return r
}

// PickDNS probes the candidates in order and returns the first that answers.
// If none does, it returns the primary anyway (that is what the original
// wgc function did) together with the failed results. With the check
// disabled it returns the primary without probing.
func (c *Client) PickDNS() (server string, results []DNSResult) {
	cands := c.Candidates()
	if len(cands) == 0 {
		return "", nil
	}
	if !c.CheckEnabled() {
		return cands[0], nil
	}
	for i, s := range cands {
		attempts := 1
		if i == 0 {
			attempts = primaryAttempts
		}
		r := c.probe(s, attempts)
		results = append(results, r)
		if r.OK {
			return s, results
		}
	}
	return cands[0], results
}

// CheckAll probes every candidate once (the preferred one twice).
func (c *Client) CheckAll() []DNSResult {
	var out []DNSResult
	for i, s := range c.Candidates() {
		attempts := 1
		if i == 0 {
			attempts = primaryAttempts
		}
		out = append(out, c.probe(s, attempts))
	}
	return out
}
