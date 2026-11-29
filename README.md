# find a way

*`faw` — the firewall says no; you find a way.*

A lazygit-style terminal UI for NixOS networking — one screen for the things
you otherwise do with the `fw` and `wgc` shell functions and a few `ss`/`btop` runs:

- **Firewall** — open ports with `nixos-firewall-tool`, from presets (LocalSend,
  Weylus, SlimeVR, Ollama, your own) or by hand.
- **VPN** — connect/disconnect NordVPN through `wgnord`; locations are sorted by
  last use.
- **Network** — per-interface traffic with dotted (braille) graphs, like btop.
- **Listeners** — what is listening on which port, which process owns it, and
  whether the firewall lets it through.

Go standard library only; colours are Catppuccin Mocha (needs a truecolor terminal).

## Install

```nix
# flake.nix
inputs.find-a-way = {
  url = "github:YushchenkoAndrew/find-a-way";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

```nix
# NixOS or home-manager module (inputs passed through specialArgs / extraSpecialArgs)
{ pkgs, inputs, ... }: {
  home.packages = [ inputs.find-a-way.packages.${pkgs.system}.default ];  # home-manager
  # environment.systemPackages = [ ... ];                                  # NixOS
  # or: nixpkgs.overlays = [ inputs.find-a-way.overlays.default ];  → pkgs.faw
}
```

Try it without installing: `nix run github:YushchenkoAndrew/find-a-way`.
In a checkout: `nix run .`, `nix develop` for the Go toolchain (a flake only
sees files git knows about, so `git add` new files first). Without nix:
`make install`.

The binary is `faw`; `find-a-way` and `fw` are installed as aliases. It runs
`sudo`, `nixos-firewall-tool`, `wgnord` and `resolvconf` from your PATH.

## Keys

| key | |
|---|---|
| `h` / `l` | previous / next panel (also `←` `→` `tab` `1`–`5`) |
| `j` `k` `↑` `↓` | move |
| `enter` | Firewall: open the preset (again: close it) · VPN: connect (again: disconnect) · Listeners: open the port (again: close it) |
| `c` `x` | Firewall: custom port · reset everything |
| `d` `n` | VPN: disconnect · other country (`tab` completes) |
| `e` | Listeners: only network-reachable sockets |
| `/` | filter (`esc` clears, `!term` excludes) |
| `?` `q` | help · quit |

sudo asks for its password in a popup inside the UI.

## Config

`faw -init-config` writes `~/.config/faw/config.toml` (presets, VPN locations,
country list, DNS); your file is merged over the built-in defaults.

```toml
[[preset]]
name  = "Syncthing"
ports = ["22000/tcp", "22000/udp", "21027/udp"]

[vpn]
dns = "192.168.0.106"
locations = ["Germany", "Poland", { name = "Work", country = "Germany" }]
```

### Changing the config from your NixOS config

The config is a plain file at `~/.config/faw/config.toml`, so manage it like
any other dotfile. With home-manager:

```nix
{ ... }: {
  xdg.configFile."faw/config.toml".text = ''
    [vpn]
    dns = "192.168.0.106"
    locations = ["Germany", "Poland", { name = "Work", country = "Germany" }]

    [[preset]]
    name  = "Syncthing"
    ports = ["22000/tcp", "22000/udp", "21027/udp"]

    [[preset]]
    name  = "Ollama"             # same name as a default: replaces it
    ports = ["11434/tcp"]
  '';

  # or keep it as a real file next to your config:
  # xdg.configFile."faw/config.toml".source = ./faw.toml;
}
```

Change it, `nixos-rebuild switch` (or `home-manager switch`) and restart `faw`.
home-manager makes the file a read-only symlink, which is what you want here.
Mistakes show up in the command log and the built-in defaults are used.

Without home-manager, put the file anywhere and point `faw` at it:

```nix
environment.etc."faw.toml".text = '' ... '';
environment.shellAliases.faw = "faw -config /etc/faw.toml";
```

`faw -init-config` refuses to touch an existing file; run it once on a machine
without a config to get a commented copy of every default to start from.

## Notes

`nixos-firewall-tool` can only open ports or reset all of them, so closing one
port resets the firewall and re-opens your other runtime-opened ports (the log
shows each command). Ports that your NixOS config opens can't be closed at
runtime; faw tells you when that is the case. `x` resets everything. VPN last-use
history lives in `~/.local/state/faw/vpn-history.json`.

Development: `make test`, `make demo` (fake tools, sudo password `secret`),
`make e2e` (pty test, needs root).
