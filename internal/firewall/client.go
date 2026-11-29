package firewall

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"faw/internal/priv"
)

// Client drives nixos-firewall-tool.
type Client struct {
	Tool string
	P    *priv.Sudo
}

func New(tool string, p *priv.Sudo) *Client { return &Client{Tool: tool, P: p} }

// Open allows a port until the next firewall reset/restart.
func (c *Client) Open(p Port) error {
	if err := p.Validate(); err != nil {
		return err
	}
	_, err := c.P.Exec(15*time.Second, "", c.Tool, "open", string(p.Proto), strconv.Itoa(p.Num))
	return err
}

// Show returns the raw output of `nixos-firewall-tool show`.
func (c *Client) Show() (string, error) {
	return c.P.Exec(15*time.Second, "", c.Tool, "show")
}

// Reset restores the declared NixOS firewall configuration, closing every
// port that was opened at runtime.
func (c *Client) Reset() error {
	_, err := c.P.Exec(45*time.Second, "", c.Tool, "reset")
	return err
}

// CloseResult says what Close did.
type CloseResult struct {
	Closed   []Port // were open, are closed now
	Stuck    []Port // still open: allowed by the NixOS configuration itself
	Idle     []Port // were not open to begin with
	Reopened []Port // other runtime ports restored after the reset
}

// Close shuts the given ports again. nixos-firewall-tool has no per-port
// close, so this resets the firewall (which drops every runtime-opened
// port) and re-opens the other runtime ports that were open before.
//
// If nothing needs closing the firewall is left alone. An error from the
// first two steps (reading the state, the reset itself) means nothing has
// changed; an error after that mentions the ports still to be re-opened.
func (c *Client) Close(ports []Port) (CloseResult, error) {
	var res CloseResult
	out, err := c.Show()
	if err != nil {
		return res, err
	}
	before := ParseRules(out)
	closing := Rules{}
	for _, p := range ports {
		if before.Has(p) {
			closing.Ranges = append(closing.Ranges, Range{p.Proto, p.Num, p.Num})
		} else {
			res.Idle = append(res.Idle, p)
		}
	}
	if len(closing.Ranges) == 0 {
		return res, nil
	}
	keep := before.Singles(closing) // runtime ports that must survive

	if err := c.Reset(); err != nil {
		return res, err
	}

	base := Rules{}
	if out, err := c.Show(); err == nil {
		base = ParseRules(out)
	}
	for _, p := range ports {
		if !before.Has(p) {
			continue
		}
		if base.Has(p) {
			res.Stuck = append(res.Stuck, p)
		} else {
			res.Closed = append(res.Closed, p)
		}
	}

	var failed []string
	for _, p := range keep {
		if base.Has(p) {
			continue // part of the NixOS configuration
		}
		if err := c.Open(p); err != nil {
			failed = append(failed, fmt.Sprintf("%s (%v)", p, err))
			continue
		}
		res.Reopened = append(res.Reopened, p)
	}
	if len(failed) > 0 {
		return res, fmt.Errorf("the firewall was reset but these ports could not be re-opened: %s", strings.Join(failed, ", "))
	}
	return res, nil
}
