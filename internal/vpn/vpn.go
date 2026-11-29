// Package vpn wraps wgnord (NordVPN over WireGuard): connect to a country,
// point DNS at a chosen server through resolvconf, disconnect.
package vpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"faw/internal/priv"
)

// Config holds the VPN settings from config.toml.
type Config struct {
	// DNS server registered with resolvconf after connecting. Empty = leave
	// DNS alone. Default is the address from the original `wgc` function.
	DNS string
	// DNSFallback servers are tried, in order, when DNS doesn't answer.
	DNSFallback []string
	// DNSCheck is the name resolved to test a server; "" skips the check.
	DNSCheck string
	// Locations is the list shown in the VPN panel (before sorting by last use).
	Locations []Location
	// Countries feeds tab-completion when wgnord's own list isn't available.
	Countries []string
}

var countryRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 _-]{0,39}$`)

// ValidateCountry checks a country name/code before it is passed to wgnord
// as a single argument. It must start with a letter so it can never be read
// as an option.
func ValidateCountry(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("enter a country, e.g. de")
	}
	if !countryRe.MatchString(s) {
		return "", errors.New("use letters, digits, space, _ or - (e.g. de, germany, united_states)")
	}
	return s, nil
}

// Client drives wgnord.
type Client struct {
	Tool       string // wgnord
	Resolvconf string // resolvconf
	Iface      string // interface wgnord creates
	DNS        string
	Fallback   []string
	CheckName  string
	P          *priv.Sudo

	// Test hooks; nil means the real thing.
	Installed func() bool
	Connected func() bool
	Check     func(server string) DNSResult
}

func New(cfg Config, p *priv.Sudo) *Client {
	return &Client{Tool: "wgnord", Resolvconf: "resolvconf", Iface: "wgnord",
		DNS: cfg.DNS, Fallback: cfg.DNSFallback, CheckName: cfg.DNSCheck, P: p}
}

// Available reports whether wgnord is installed.
func (c *Client) Available() bool {
	if c.Installed != nil {
		return c.Installed()
	}
	_, err := exec.LookPath(c.Tool)
	return err == nil
}

// IsUp reports whether the VPN interface exists. No root needed.
func (c *Client) IsUp() bool {
	if c.Connected != nil {
		return c.Connected()
	}
	dir := os.Getenv("FAW_SYS_NET_DIR") // test hook; the real one is /sys/class/net
	if dir == "" {
		dir = "/sys/class/net"
	}
	_, err := os.Stat(filepath.Join(dir, c.Iface))
	return err == nil
}

// Connect runs `wgnord c <country>`.
func (c *Client) Connect(country string) error {
	country, err := ValidateCountry(country)
	if err != nil {
		return err
	}
	_, err = c.P.Exec(90*time.Second, "", c.Tool, "c", country)
	return err
}

// SetDNS registers server exclusively for the VPN interface
// (printf 'nameserver X' | resolvconf -a wgnord -m 0 -x). No-op if server is "".
func (c *Client) SetDNS(server string) error {
	if server == "" {
		return nil
	}
	if net.ParseIP(server) == nil {
		return fmt.Errorf("%q is not an IP address", server)
	}
	_, err := c.P.Exec(15*time.Second, "nameserver "+server+"\n", c.Resolvconf, "-a", c.Iface, "-m", "0", "-x")
	return err
}

// Disconnect runs `wgnord d`.
func (c *Client) Disconnect() error {
	_, err := c.P.Exec(30*time.Second, "", c.Tool, "d")
	return err
}
