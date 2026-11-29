package vpn

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"faw/internal/priv"
)

func TestValidateCountry(t *testing.T) {
	good := map[string]string{"de": "de", " Germany ": "Germany", "united_states": "united_states", "new zealand": "new zealand", "us-2": "us-2"}
	for in, want := range good {
		if got, err := ValidateCountry(in); err != nil || got != want {
			t.Errorf("ValidateCountry(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "  ", "-d", "--help", "de;ls", "de$(x)", "../x", "1de", "a\nb", "de|nl", string(make([]byte, 50))} {
		if _, err := ValidateCountry(bad); err == nil {
			t.Errorf("ValidateCountry(%q) should fail", bad)
		}
	}
}

func TestCommands(t *testing.T) {
	var calls [][]string
	var stdins []string
	run := func(_ context.Context, stdin, name string, args ...string) (string, error) {
		calls = append(calls, append([]string{name}, args...))
		stdins = append(stdins, stdin)
		return "", nil
	}
	c := New(Config{DNS: "192.168.0.106"}, &priv.Sudo{Enabled: true, Run: run})

	if err := c.Connect("de"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetDNS("192.168.0.106"); err != nil {
		t.Fatal(err)
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"sudo", "-n", "wgnord", "c", "de"},
		{"sudo", "-n", "resolvconf", "-a", "wgnord", "-m", "0", "-x"},
		{"sudo", "-n", "wgnord", "d"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Errorf("calls = %v\nwant    %v", calls, want)
	}
	if stdins[1] != "nameserver 192.168.0.106\n" {
		t.Errorf("resolvconf stdin = %q", stdins[1])
	}

	// Bad input never reaches the shell; empty DNS skips resolvconf.
	calls = nil
	if err := c.Connect("--help"); err == nil || len(calls) != 0 {
		t.Error("option-looking country must be rejected before running anything")
	}
	if err := c.SetDNS(""); err != nil || len(calls) != 0 {
		t.Error("SetDNS with an empty server must do nothing")
	}
	if err := c.SetDNS("1.1.1.1\nnameserver 6.6.6.6"); err == nil || len(calls) != 0 {
		t.Error("a non-IP server must never reach resolvconf")
	}
}

func TestHistoryAndSorting(t *testing.T) {
	base := []Location{{"Germany", "Germany"}, {"Poland", "Poland"}, {"France", "France"}, {"Japan", "Japan"}}
	h := History{}

	// Nothing used: base order.
	names := func(ls []Location) []string {
		var o []string
		for _, l := range ls {
			o = append(o, l.Arg)
		}
		return o
	}
	if got := names(SortLocations(base, h)); !reflect.DeepEqual(got, []string{"Germany", "Poland", "France", "Japan"}) {
		t.Errorf("unused order = %v", got)
	}

	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	h.Record("france", t0)                     // case-insensitive match with base "France"
	h.Record("Poland", t0.Add(time.Hour))      // newer
	h.Record("Narnia", t0.Add(30*time.Minute)) // not in base: still listed
	h.Record("Poland", t0.Add(2*time.Hour))    // count 2
	got := names(SortLocations(base, h))
	want := []string{"Poland", "Narnia", "France", "Germany", "Japan"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sorted = %v, want %v", got, want)
	}
	if u, _ := h.Get("POLAND"); u.Count != 2 || !u.Last.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("usage = %+v", u)
	}

	// Round trip through disk; corrupt entries are dropped.
	path := filepath.Join(t.TempDir(), "state", "h.json")
	if err := h.Save(path); err != nil {
		t.Fatal(err)
	}
	h2 := LoadHistory(path)
	if !reflect.DeepEqual(names(SortLocations(base, h2)), want) {
		t.Errorf("round trip changed order: %v", names(SortLocations(base, h2)))
	}
	_ = os.WriteFile(path, []byte(`{"x":{"arg":"--evil","count":1}}`), 0o600)
	if len(LoadHistory(path)) != 0 {
		t.Error("invalid arg in history must be ignored")
	}
	_ = os.WriteFile(path, []byte(`not json`), 0o600)
	if len(LoadHistory(path)) != 0 {
		t.Error("corrupt history must load as empty")
	}
	if len(LoadHistory(filepath.Join(t.TempDir(), "missing"))) != 0 {
		t.Error("missing history must load as empty")
	}
}

func TestCountries(t *testing.T) {
	got := ParseCountries("Albania\t2\nUnited States\t228\n\n  Hong Kong \t97\n--bad\t1\n")
	if !reflect.DeepEqual(got, []string{"Albania", "United States", "Hong Kong"}) {
		t.Errorf("ParseCountries = %v", got)
	}

	path := filepath.Join(t.TempDir(), "countries.txt")
	_ = os.WriteFile(path, []byte("Narnia\t1\n"), 0o600)
	fb := []string{"Fallbackia"}
	if got := LoadCountries(fb, "/nonexistent", path); !reflect.DeepEqual(got, []string{"Narnia"}) {
		t.Errorf("LoadCountries = %v", got)
	}
	if got := LoadCountries(fb, "/nonexistent"); !reflect.DeepEqual(got, fb) {
		t.Errorf("fallback should be used when no file exists, got %v", got)
	}

	list := []string{"Germany", "Georgia", "United Kingdom", "United States", "South Korea"}
	if got := Complete("ge", list); !reflect.DeepEqual(got, []string{"Germany", "Georgia"}) {
		t.Errorf("prefix: %v", got)
	}
	if got := Complete("united s", list); !reflect.DeepEqual(got, []string{"United States"}) {
		t.Errorf("multi-word: %v", got)
	}
	if got := Complete("korea", list); !reflect.DeepEqual(got, []string{"South Korea"}) {
		t.Errorf("substring fallback: %v", got)
	}
	if got := Complete("zzz", list); len(got) != 0 {
		t.Errorf("no match: %v", got)
	}
	if got := Complete("", list); len(got) != len(list) {
		t.Errorf("empty prefix should list everything, got %v", got)
	}
}
