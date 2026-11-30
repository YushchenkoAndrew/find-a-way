// faw ("find a way") is a lazygit-style terminal UI for NixOS networking: firewall ports
// (via nixos-firewall-tool), NordVPN (via wgnord), interface traffic and
// listening sockets. Ports opened this way are runtime-only: they last until
// the firewall is reset or restarted.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"

	"faw/internal/capture"
	"faw/internal/config"
	"faw/internal/firewall"
	"faw/internal/priv"
	"faw/internal/tui"
	"faw/internal/vpn"
)

var version = "dev"

func main() {
	tool := flag.String("tool", getenv("FAW_TOOL", "nixos-firewall-tool"),
		"path to nixos-firewall-tool (env FAW_TOOL)")
	wgnord := flag.String("wgnord", getenv("FAW_WGNORD", "wgnord"),
		"path to wgnord (env FAW_WGNORD)")
	noSudo := flag.Bool("no-sudo", false, "run commands directly instead of through sudo")
	cfgPath := flag.String("config", config.DefaultPath(), "TOML config file (presets, VPN locations)")
	noMouse := flag.Bool("no-mouse", false, "don't capture the mouse (keeps terminal text selection)")
	capHelper := flag.String("capture-helper", "", "internal: capture packets on this interface and stream them to stdout (run as root by the UI)")
	initCfg := flag.Bool("init-config", false, "write the default config to -config (never overwrites) and exit")
	flag.Parse()

	if *capHelper != "" {
		if err := capture.RunHelper(*capHelper, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "faw:", err)
			os.Exit(1)
		}
		return
	}

	if *initCfg {
		if err := config.WriteDefault(*cfgPath); err != nil {
			fmt.Fprintln(os.Stderr, "faw:", err)
			os.Exit(1)
		}
		fmt.Println("wrote", *cfgPath)
		return
	}

	if _, err := exec.LookPath(*tool); err != nil {
		fmt.Fprintf(os.Stderr, "faw: %s not found — is this NixOS with networking.firewall.enable = true?\n", *tool)
		os.Exit(1)
	}

	// Root doesn't need sudo.
	p := priv.New(os.Geteuid() != 0 && !*noSudo)

	cfg, warnings := config.Load(*cfgPath)
	countries := vpn.LoadCountries(cfg.Countries, vpn.CountriesPaths...)

	v := vpn.New(vpn.Config{DNS: cfg.DNS, DNSFallback: cfg.DNSFallback, DNSCheck: cfg.DNSCheck, Locations: cfg.Locations, Countries: countries}, p)
	v.Tool = *wgnord

	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	capDeps := &tui.CaptureDeps{
		Open: capture.ExecOpener(func(iface string) (string, []string) {
			args := []string{"-capture-helper", iface}
			if p.Enabled {
				return "sudo", append([]string{"-n", exe}, args...)
			}
			return exe, args
		}),
		Cmd: func(iface string) string {
			return priv.Display(p.Enabled, "", "faw", []string{"-capture-helper", iface})
		},
	}

	err = tui.Run(tui.Deps{
		FW:         firewall.New(*tool, p),
		VPN:        v,
		Priv:       p,
		Config:     cfg,
		ConfigPath: *cfgPath,
		HistPath:   vpn.DefaultHistoryPath(),
		Countries:  countries,
		Warnings:   warnings,
		Sys:        tui.RealSys(),
		Version:    version,
		NoMouse:    *noMouse,
		Capture:    capDeps,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "faw:", err)
		os.Exit(1)
	}
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
