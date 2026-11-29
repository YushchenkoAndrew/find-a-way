package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"faw/internal/firewall"
	"faw/internal/vpn"
)

func TestDefaults(t *testing.T) {
	c := Default()

	var names []string
	for _, p := range c.Presets {
		names = append(names, p.Name)
		if err := p.Validate(); err != nil {
			t.Errorf("default preset invalid: %v", err)
		}
	}
	if !reflect.DeepEqual(names, []string{"LocalSend", "Weylus", "SlimeVR", "Ollama"}) {
		t.Errorf("preset names = %v", names)
	}
	// Ports must match the original fw zsh function.
	want := map[string][]firewall.Port{
		"LocalSend": {{Proto: firewall.TCP, Num: 53317}, {Proto: firewall.UDP, Num: 53317}},
		"Weylus":    {{Proto: firewall.TCP, Num: 1701}, {Proto: firewall.TCP, Num: 9001}},
		"SlimeVR":   {{Proto: firewall.UDP, Num: 6969}},
		"Ollama":    {{Proto: firewall.TCP, Num: 11434}},
	}
	for _, p := range c.Presets {
		if !reflect.DeepEqual(p.Ports, want[p.Name]) {
			t.Errorf("%s ports = %v, want %v", p.Name, p.Ports, want[p.Name])
		}
	}

	if c.DNS != "192.168.0.106" {
		t.Errorf("dns = %q", c.DNS)
	}
	if len(c.Locations) < 8 || c.Locations[0].Arg != "Germany" {
		t.Errorf("default locations = %+v", c.Locations)
	}
	if len(c.Countries) < 40 {
		t.Errorf("default countries has only %d entries", len(c.Countries))
	}
	// Every default location must be completable.
	in := map[string]bool{}
	for _, n := range c.Countries {
		in[n] = true
	}
	for _, l := range c.Locations {
		if !in[l.Arg] {
			t.Errorf("default location %q missing from default countries", l.Arg)
		}
	}
}

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "faw", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadMissingFile(t *testing.T) {
	c, warns := Load(filepath.Join(t.TempDir(), "nope.toml"))
	if len(warns) != 0 || len(c.Presets) != 4 {
		t.Errorf("missing file: %d presets, warnings %v", len(c.Presets), warns)
	}
}

func TestLoadMerge(t *testing.T) {
	path := write(t, `
[vpn]
dns = ""
locations = ["Ukraine", { name = "Work", country = "Germany" }]
countries = ["Ukraine", "Germany"]

[[preset]]
name = "ollama"            # replaces the default, case-insensitively
ports = [11435]
description = "local LLM"

[[preset]]
name = "Syncthing"
ports = ["22000/both", "21027/udp"]
`)
	c, warns := Load(path)
	if len(warns) != 0 {
		t.Fatalf("warnings: %v", warns)
	}
	if c.DNS != "" {
		t.Errorf("dns should be disabled, got %q", c.DNS)
	}
	if !reflect.DeepEqual(c.Locations, []vpn.Location{{Name: "Ukraine", Arg: "Ukraine"}, {Name: "Work", Arg: "Germany"}}) {
		t.Errorf("locations = %+v", c.Locations)
	}
	if !reflect.DeepEqual(c.Countries, []string{"Ukraine", "Germany"}) {
		t.Errorf("countries = %v", c.Countries)
	}
	if len(c.Presets) != 5 {
		t.Fatalf("want 4 defaults (one replaced) + 1 new = 5, got %d: %+v", len(c.Presets), c.Presets)
	}
	var oll, sync *firewall.Preset
	for i := range c.Presets {
		switch c.Presets[i].Name {
		case "ollama":
			oll = &c.Presets[i]
		case "Syncthing":
			sync = &c.Presets[i]
		case "Ollama":
			t.Error("default Ollama should have been replaced")
		}
	}
	if oll == nil || oll.Ports[0].Num != 11435 || oll.Description != "local LLM" {
		t.Errorf("override wrong: %+v", oll)
	}
	if sync == nil || len(sync.Ports) != 3 { // 22000 tcp+udp, 21027 udp
		t.Errorf("new preset wrong: %+v", sync)
	}
	// Order: replaced preset keeps its slot, new one is last.
	if c.Presets[3].Name != "ollama" || c.Presets[4].Name != "Syncthing" {
		t.Errorf("order = %v", c.Presets)
	}
}

func TestReplaceDefaults(t *testing.T) {
	path := write(t, "[firewall]\nreplace_defaults = true\n[[preset]]\nname=\"Only\"\nports=[1234]\n")
	c, warns := Load(path)
	if len(warns) != 0 || len(c.Presets) != 1 || c.Presets[0].Name != "Only" {
		t.Errorf("presets = %+v, warns %v", c.Presets, warns)
	}
	// replace_defaults with no presets at all means none.
	path = write(t, "[firewall]\nreplace_defaults = true\n")
	if c, _ = Load(path); len(c.Presets) != 0 {
		t.Errorf("want no presets, got %d", len(c.Presets))
	}
}

func TestLoadErrorsFallBackToDefaults(t *testing.T) {
	bad := map[string]string{
		"syntax":         "[vpn\n",
		"unknown top":    "colour = 1\n",
		"unknown vpn":    "[vpn]\ndsn = \"1.1.1.1\"\n",
		"typo in preset": "[[preset]]\nname=\"x\"\nport=[1]\n",
		"bad dns":        "[vpn]\ndns = \"not-an-ip\"\n",
		"bad port":       "[[preset]]\nname=\"x\"\nports=[\"99999/tcp\"]\n",
		"bad proto":      "[[preset]]\nname=\"x\"\nports=[\"80/icmp\"]\n",
		"no ports":       "[[preset]]\nname=\"x\"\n",
		"no name":        "[[preset]]\nports=[1]\n",
		"port type":      "[[preset]]\nname=\"x\"\nports=[true]\n",
		"bad location":   "[vpn]\nlocations=[\"--help\"]\n",
		"bad country":    "[vpn]\ncountries=[\"de;ls\"]\n",
		"location type":  "[vpn]\nlocations=[5]\n",
		"preset table":   "preset = 3\n",
		"replace type":   "[firewall]\nreplace_defaults = \"yes\"\n",
	}
	for name, body := range bad {
		c, warns := Load(write(t, body))
		if len(warns) == 0 || !strings.Contains(warns[len(warns)-1], "using defaults") {
			t.Errorf("%s: want a 'using defaults' warning, got %v", name, warns)
		}
		if len(c.Presets) != 4 || c.DNS != "192.168.0.106" {
			t.Errorf("%s: should fall back to untouched defaults, got %d presets dns %q", name, len(c.Presets), c.DNS)
		}
	}
}

func TestErrorMessagesAreUseful(t *testing.T) {
	_, warns := Load(write(t, "[[preset]]\nname=\"A\"\nports=[1]\n[[preset]]\nname=\"B\"\nports=[\"99999\"]\n"))
	if len(warns) == 0 || !strings.Contains(warns[0], "[[preset]] #2") || !strings.Contains(warns[0], "99999") {
		t.Errorf("error should point at preset #2 and the bad port: %v", warns)
	}
	_, warns = Load(write(t, "[vpn]\ndsn = \"x\"\n"))
	if len(warns) == 0 || !strings.Contains(warns[0], "vpn.dsn") || !strings.Contains(warns[0], "dns") {
		t.Errorf("typo should name the bad key and the valid ones: %v", warns)
	}
}

func TestLegacyFilesWarn(t *testing.T) {
	path := write(t, "")
	_ = os.WriteFile(filepath.Join(filepath.Dir(path), "presets.json"), []byte("[]"), 0o644)
	_, warns := Load(path)
	if len(warns) != 1 || !strings.Contains(warns[0], "presets.json is no longer read") {
		t.Errorf("warns = %v", warns)
	}
}

func TestWriteDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "dir", "config.toml")
	if err := WriteDefault(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != DefaultTOML {
		t.Error("written file should equal the embedded defaults")
	}
	// The written copy must load to exactly the defaults.
	c, warns := Load(path)
	if len(warns) != 0 || !reflect.DeepEqual(c, Default()) {
		t.Errorf("round trip differs (warns %v)", warns)
	}
	// Never overwrites.
	_ = os.WriteFile(path, []byte("# mine\n"), 0o644)
	if err := WriteDefault(path); err == nil {
		t.Error("must refuse to overwrite")
	}
	if data, _ = os.ReadFile(path); string(data) != "# mine\n" {
		t.Error("existing file was modified")
	}
}
