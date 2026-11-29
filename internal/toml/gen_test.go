package toml

import "testing"

// Shapes produced by nixpkgs' pkgs.formats.toml (remarshal/tomlkit and the
// older python-toml writer): trailing commas, spaces inside brackets,
// nested array-of-tables headers, inline tables.
func TestGeneratorStyles(t *testing.T) {
	docs := map[string]string{
		"tomlkit": `[vpn]
dns = "192.168.0.106"
dns_fallback = ["9.9.9.9", "1.1.1.1"]
locations = ["Germany", "Poland"]

[[preset]]
name = "Syncthing"
ports = ["22000/tcp", "22000/udp"]
`,
		"python-toml": `[vpn]
dns = "192.168.0.106"
dns_fallback = [ "9.9.9.9", "1.1.1.1",]
locations = [ "Germany", "Poland",]

[[preset]]
name = "Syncthing"
ports = [ "22000/tcp", "22000/udp",]
`,
		"nested-aot": `[vpn]
dns = "1.1.1.1"

[[vpn.locations]]
name = "Work"
country = "Germany"

[[vpn.locations]]
name = "Home"
country = "Poland"
`,
		"inline-mixed": `[vpn]
locations = ["Germany", {name = "Work", country = "Germany"}]
`,
		"inline-mixed-trailing": `[vpn]
locations = [ "Germany", { name = "Work", country = "Germany" },]
`,
	}
	for name, src := range docs {
		m, err := Parse(src)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		vpn, ok := m["vpn"].(map[string]any)
		if !ok {
			t.Errorf("%s: no vpn table: %v", name, m)
			continue
		}
		if name == "nested-aot" {
			l, ok := vpn["locations"].([]any)
			if !ok || len(l) != 2 {
				t.Errorf("%s: locations = %#v", name, vpn["locations"])
			}
		}
	}
}
