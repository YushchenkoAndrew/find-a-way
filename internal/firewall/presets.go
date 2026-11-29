package firewall

import "fmt"

// Preset is a named group of ports, e.g. "LocalSend". Presets come from
// config.toml (see internal/config).
type Preset struct {
	Name        string
	Description string
	Ports       []Port
}

// Validate checks that a preset is usable.
func (p Preset) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("a preset needs a name")
	}
	if len(p.Ports) == 0 {
		return fmt.Errorf("preset %q has no ports", p.Name)
	}
	for _, pt := range p.Ports {
		if err := pt.Validate(); err != nil {
			return fmt.Errorf("preset %q: %w", p.Name, err)
		}
	}
	return nil
}
