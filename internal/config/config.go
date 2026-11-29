// Package config loads faw's settings: the defaults embedded in the binary
// (default.toml) merged with the user's ~/.config/faw/config.toml.
package config

import (
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"faw/internal/firewall"
	"faw/internal/toml"
	"faw/internal/vpn"
)

//go:embed default.toml
var DefaultTOML string

// Config is the merged result.
type Config struct {
	Presets     []firewall.Preset
	DNS         string
	DNSFallback []string
	DNSCheck    string // name resolved to test a DNS server; "" = don't test
	Locations   []vpn.Location
	Countries   []string
}

// Default returns the built-in configuration. The embedded file is covered
// by tests, so a parse failure here is a programming error.
func Default() Config {
	c, err := parseInto(Config{}, DefaultTOML)
	if err != nil {
		panic("config: embedded default.toml is invalid: " + err.Error())
	}
	return c
}

// DefaultPath is $XDG_CONFIG_HOME/faw/config.toml (or ~/.config/...).
func DefaultPath() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "faw", "config.toml")
}

// Load merges the user's file over the defaults. A missing file is fine.
// Any problem (unreadable, bad syntax, bad values) is returned as a warning
// and the defaults are used, so the UI always starts.
func Load(path string) (Config, []string) {
	def := Default()
	var warns []string
	warns = append(warns, legacyWarnings(path)...)

	if path == "" {
		return def, warns
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			warns = append(warns, "config: "+err.Error())
		}
		return def, warns
	}
	merged, err := parseInto(def, string(data))
	if err != nil {
		return def, append(warns, fmt.Sprintf("config: %s: %v — using defaults", filepath.Base(path), err))
	}
	return merged, warns
}

// WriteDefault writes the embedded defaults to path for the user to edit. It
// never overwrites an existing file.
func WriteDefault(path string) error {
	if path == "" {
		return errors.New("no config path (is $HOME set?)")
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(DefaultTOML), 0o644)
}

// legacyWarnings points at the JSON files from earlier versions.
func legacyWarnings(path string) []string {
	if path == "" {
		return nil
	}
	var out []string
	for _, name := range []string{"presets.json", "vpn.json"} {
		old := filepath.Join(filepath.Dir(path), name)
		if _, err := os.Stat(old); err == nil {
			out = append(out, fmt.Sprintf("config: %s is no longer read — move its contents to %s", name, filepath.Base(path)))
		}
	}
	return out
}

// ---------------------------------------------------------------- parsing

func parseInto(base Config, src string) (Config, error) {
	doc, err := toml.Parse(src)
	if err != nil {
		return base, err
	}
	// Work on a copy so a bad file never half-applies.
	c := Config{
		Presets:     append([]firewall.Preset(nil), base.Presets...),
		DNS:         base.DNS,
		DNSFallback: append([]string(nil), base.DNSFallback...),
		DNSCheck:    base.DNSCheck,
		Locations:   append([]vpn.Location(nil), base.Locations...),
		Countries:   append([]string(nil), base.Countries...),
	}
	if err := checkKeys("", doc, "vpn", "firewall", "preset"); err != nil {
		return base, err
	}

	if t, err := table(doc, "vpn"); err != nil {
		return base, err
	} else if t != nil {
		if err := checkKeys("vpn.", t, "dns", "dns_fallback", "dns_check", "locations", "countries"); err != nil {
			return base, err
		}
		if v, ok := t["dns"]; ok {
			s, ok := v.(string)
			if !ok {
				return base, errors.New(`vpn.dns must be a string (use "" to disable)`)
			}
			if s = strings.TrimSpace(s); s != "" && net.ParseIP(s) == nil {
				return base, fmt.Errorf("vpn.dns: %q is not an IP address", s)
			}
			c.DNS = s
		}
		if v, ok := t["dns_fallback"]; ok {
			if c.DNSFallback, err = ipList(v); err != nil {
				return base, err
			}
		}
		if v, ok := t["dns_check"]; ok {
			s, ok := v.(string)
			if !ok {
				return base, errors.New(`vpn.dns_check must be a domain name (use "" to skip the check)`)
			}
			if s = strings.TrimSpace(s); s != "" && !hostRe.MatchString(s) {
				return base, fmt.Errorf("vpn.dns_check: %q is not a domain name", s)
			}
			c.DNSCheck = s
		}
		if v, ok := t["locations"]; ok {
			if c.Locations, err = locations(v); err != nil {
				return base, err
			}
		}
		if v, ok := t["countries"]; ok {
			if c.Countries, err = countries(v); err != nil {
				return base, err
			}
		}
	}

	replace := false
	if t, err := table(doc, "firewall"); err != nil {
		return base, err
	} else if t != nil {
		if err := checkKeys("firewall.", t, "replace_defaults"); err != nil {
			return base, err
		}
		if v, ok := t["replace_defaults"]; ok {
			if replace, ok = v.(bool); !ok {
				return base, errors.New("firewall.replace_defaults must be true or false")
			}
		}
	}

	if raw, ok := doc["preset"]; ok {
		list, ok := raw.([]any)
		if !ok {
			return base, errors.New("use [[preset]] tables to define presets")
		}
		if replace {
			c.Presets = nil
		}
		for i, item := range list {
			p, err := preset(item)
			if err != nil {
				return base, fmt.Errorf("[[preset]] #%d: %w", i+1, err)
			}
			replaced := false
			for j := range c.Presets {
				if strings.EqualFold(c.Presets[j].Name, p.Name) {
					c.Presets[j], replaced = p, true
					break
				}
			}
			if !replaced {
				c.Presets = append(c.Presets, p)
			}
		}
	} else if replace {
		c.Presets = nil
	}
	return c, nil
}

func table(doc map[string]any, key string) (map[string]any, error) {
	v, ok := doc[key]
	if !ok {
		return nil, nil
	}
	t, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a table", key)
	}
	return t, nil
}

// checkKeys rejects unknown keys so typos don't silently do nothing.
func checkKeys(prefix string, t map[string]any, known ...string) error {
	ok := map[string]bool{}
	for _, k := range known {
		ok[k] = true
	}
	var bad []string
	for k := range t {
		if !ok[k] {
			bad = append(bad, prefix+k)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return fmt.Errorf("unknown key %s (known: %s)", strings.Join(bad, ", "), strings.Join(known, ", "))
	}
	return nil
}

func preset(item any) (firewall.Preset, error) {
	t, ok := item.(map[string]any)
	if !ok {
		return firewall.Preset{}, errors.New("not a table")
	}
	if err := checkKeys("", t, "name", "description", "ports"); err != nil {
		return firewall.Preset{}, err
	}
	var p firewall.Preset
	if v, ok := t["name"]; ok {
		if p.Name, ok = v.(string); !ok {
			return p, errors.New("name must be a string")
		}
		p.Name = strings.TrimSpace(p.Name)
	}
	if v, ok := t["description"]; ok {
		if p.Description, ok = v.(string); !ok {
			return p, errors.New("description must be a string")
		}
	}
	raw, _ := t["ports"].([]any)
	for _, v := range raw {
		var spec string
		switch x := v.(type) {
		case string:
			spec = x
		case int64:
			spec = strconv.FormatInt(x, 10)
		default:
			return p, fmt.Errorf("port %v: use a string like \"8080/tcp\" or a number", v)
		}
		ports, err := firewall.ParseSpec(spec)
		if err != nil {
			return p, fmt.Errorf("port %q: %w", spec, err)
		}
		p.Ports = append(p.Ports, ports...)
	}
	if err := p.Validate(); err != nil {
		return p, err
	}
	return p, nil
}

func locations(v any) ([]vpn.Location, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("vpn.locations must be an array")
	}
	var out []vpn.Location
	for _, item := range list {
		var l vpn.Location
		switch x := item.(type) {
		case string:
			l.Name, l.Arg = x, x
		case map[string]any:
			if err := checkKeys("vpn.locations entry: ", x, "name", "country"); err != nil {
				return nil, err
			}
			l.Arg, _ = x["country"].(string)
			l.Name, _ = x["name"].(string)
			if l.Name == "" {
				l.Name = l.Arg
			}
		default:
			return nil, fmt.Errorf("vpn.locations: %v is not a name or { name, country }", item)
		}
		arg, err := vpn.ValidateCountry(l.Arg)
		if err != nil {
			return nil, fmt.Errorf("vpn.locations: %q: %w", l.Arg, err)
		}
		l.Arg = arg
		if strings.TrimSpace(l.Name) == "" {
			l.Name = arg
		}
		out = append(out, l)
	}
	return out, nil
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func ipList(v any) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("vpn.dns_fallback must be an array of IP addresses")
	}
	var out []string
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("vpn.dns_fallback: %v is not a string", item)
		}
		if s = strings.TrimSpace(s); net.ParseIP(s) == nil {
			return nil, fmt.Errorf("vpn.dns_fallback: %q is not an IP address", s)
		}
		out = append(out, s)
	}
	return out, nil
}

func countries(v any) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("vpn.countries must be an array of names")
	}
	var out []string
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("vpn.countries: %v is not a string", item)
		}
		c, err := vpn.ValidateCountry(s)
		if err != nil {
			return nil, fmt.Errorf("vpn.countries: %q: %w", s, err)
		}
		out = append(out, c)
	}
	return out, nil
}
