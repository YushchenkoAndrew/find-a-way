package vpn

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Location is one entry in the VPN panel. Arg is what is passed to
// `wgnord c` (a country name; wgnord matches it case-insensitively, by
// substring). Name is what is displayed.
type Location struct {
	Name string
	Arg  string
}

// ---------------------------------------------------------------- history

// Usage records how a location has been used. wgnord keeps no history of its
// own, so faw tracks connections it makes.
type Usage struct {
	Arg   string    `json:"arg"`
	Last  time.Time `json:"last"`
	Count int       `json:"count"`
}

// History maps lower-cased location arguments to their usage.
type History map[string]Usage

func key(arg string) string { return strings.ToLower(strings.TrimSpace(arg)) }

func DefaultHistoryPath() string {
	d := stateDir()
	if d == "" {
		return ""
	}
	return filepath.Join(d, "faw", "vpn-history.json")
}

func stateDir() string {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "state")
}

// LoadHistory reads the history file; a missing or corrupt file is empty.
func LoadHistory(path string) History {
	h := History{}
	if path == "" {
		return h
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return h
	}
	var raw map[string]Usage
	if json.Unmarshal(data, &raw) != nil {
		return h
	}
	for k, u := range raw {
		if _, err := ValidateCountry(u.Arg); err == nil {
			h[k] = u
		}
	}
	return h
}

// Record notes a successful connection.
func (h History) Record(arg string, now time.Time) {
	u := h[key(arg)]
	u.Arg, u.Last, u.Count = strings.TrimSpace(arg), now, u.Count+1
	h[key(arg)] = u
}

// Get returns the usage of arg.
func (h History) Get(arg string) (Usage, bool) {
	u, ok := h[key(arg)]
	return u, ok
}

// Save writes the history; errors are returned but are not fatal to callers.
func (h History) Save(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// SortLocations returns base plus any previously used locations that aren't
// in it, ordered: used ones by most recent first, then unused ones in their
// original order.
func SortLocations(base []Location, h History) []Location {
	seen := map[string]bool{}
	var all []Location
	for _, l := range base {
		if k := key(l.Arg); !seen[k] {
			seen[k] = true
			all = append(all, l)
		}
	}
	for k, u := range h {
		if !seen[k] {
			seen[k] = true
			all = append(all, Location{Name: u.Arg, Arg: u.Arg})
		}
	}
	// Stable: history-only entries were appended in map order, so make that
	// deterministic before sorting by time.
	sort.SliceStable(all[len(base):], func(i, j int) bool { return key(all[len(base)+i].Arg) < key(all[len(base)+j].Arg) })

	sort.SliceStable(all, func(i, j int) bool {
		ui, iok := h.Get(all[i].Arg)
		uj, jok := h.Get(all[j].Arg)
		switch {
		case iok && jok:
			return ui.Last.After(uj.Last)
		case iok != jok:
			return iok
		}
		return false
	})
	return all
}

// ---------------------------------------------------------------- countries

// CountriesPaths are where wgnord installs its country list.
var CountriesPaths = []string{"/var/lib/wgnord/countries.txt", "/etc/wgnord/countries.txt"}

// ParseCountries reads wgnord's countries.txt ("Name<TAB>id" per line).
func ParseCountries(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		name := strings.TrimSpace(strings.SplitN(line, "\t", 2)[0])
		if name != "" {
			if _, err := ValidateCountry(name); err == nil {
				out = append(out, name)
			}
		}
	}
	return out
}

// LoadCountries returns wgnord's own country list from the first readable
// path, or fallback (the list from config.toml) when there is none.
func LoadCountries(fallback []string, paths ...string) []string {
	for _, p := range paths {
		if data, err := os.ReadFile(p); err == nil {
			if c := ParseCountries(string(data)); len(c) > 0 {
				return c
			}
		}
	}
	return fallback
}

// Complete returns the countries starting with prefix (case-insensitive), or
// if there are none, those containing it — mirroring how wgnord greps.
func Complete(prefix string, countries []string) []string {
	p := strings.ToLower(strings.TrimSpace(prefix))
	var starts, contains []string
	for _, c := range countries {
		lc := strings.ToLower(c)
		switch {
		case strings.HasPrefix(lc, p):
			starts = append(starts, c)
		case p != "" && strings.Contains(lc, p):
			contains = append(contains, c)
		}
	}
	if len(starts) > 0 {
		return starts
	}
	return contains
}
