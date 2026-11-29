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

With home-manager, use the module (it also builds the config file, see below):

```nix
# home.nix  (inputs passed via extraSpecialArgs)
{ inputs, ... }: {
  imports = [ inputs.find-a-way.homeManagerModules.default ];
  programs.faw.enable = true;
}
```

Or just the package: `home.packages = [ inputs.find-a-way.packages.${pkgs.system}.default ];`
(NixOS: `environment.systemPackages`), or the overlay
`nixpkgs.overlays = [ inputs.find-a-way.overlays.default ];` → `pkgs.faw`.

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
| `d` `n` `t` | VPN: disconnect · other country (`tab` completes) · check DNS now |
| `e` | Listeners: only network-reachable sockets |
| `/` | filter (`esc` clears, `!term` excludes) |
| `?` `q` | help · quit |

**Mouse:** click focuses a panel and highlights the row, double-click does what
`enter` does, the wheel moves the cursor (and scrolls the help). Start with
`faw -no-mouse` to leave the mouse to your terminal (text selection).

sudo asks for its password in a popup inside the UI.

## Config

`faw -init-config` writes a commented `~/.config/faw/config.toml` with every
default (presets, VPN locations, country list, DNS). Your file is merged over
the built-in defaults: presets with the same name replace the default, new ones
are added, lists such as `vpn.locations` replace the default list.

```toml
[vpn]
dns = "192.168.0.106"                 # registered with resolvconf after connect; "" = leave DNS alone
dns_fallback = ["9.9.9.9", "1.1.1.1"] # used, in this order, when `dns` doesn't answer
dns_check = "google.com"              # name used to test a server; "" = don't test
locations = ["Germany", "Poland", { name = "Work", country = "Germany" }]

[[preset]]
name  = "Syncthing"
ports = ["22000/tcp", "22000/udp", "21027/udp"]
```

Mistakes in the file are reported in the command log and the defaults are used.

### From your NixOS config (no hand-written TOML)

With the home-manager module, `programs.faw.settings` is an ordinary Nix
attribute set; Nix converts it to TOML (`pkgs.formats.toml`) and links it to
`~/.config/faw/config.toml`:

```nix
{ inputs, ... }: {
  imports = [ inputs.find-a-way.homeManagerModules.default ];

  programs.faw = {
    enable = true;
    settings = {
      vpn = {
        dns = "192.168.0.106";
        dns_fallback = [ "9.9.9.9" "1.1.1.1" ];
        locations = [ "Germany" "Poland" "Netherlands" ];
      };
      preset = [
        { name = "Syncthing"; ports = [ "22000/tcp" "22000/udp" "21027/udp" ]; }
        { name = "Ollama"; ports = [ "11434/tcp" ]; description = "local LLM"; }  # replaces the default
      ];
    };
  };
}
```

Edit, `home-manager switch` (or `nixos-rebuild switch`), restart `faw`. The file is
a read-only symlink into the store, which is what you want. Leave `settings`
empty to keep the defaults and write no file. Keep each list uniform (all
strings, or all attribute sets).

Without home-manager, generate the same file yourself and point `faw` at it:

```nix
environment.etc."faw.toml".source = (pkgs.formats.toml { }).generate "faw.toml" {
  vpn.dns = "192.168.0.106";
};
environment.shellAliases.faw = "faw -config /etc/faw.toml";
```

## VPN and DNS

Connecting does what `wgc` did: `sudo wgnord c <country>`, then DNS goes to
`resolvconf -a wgnord -m 0 -x`. Before that, faw checks that the DNS server
actually answers. A LAN resolver such as `192.168.0.106` is often unreachable
through the tunnel, so the first of `dns_fallback` that answers is used instead;
if none does, `dns` is used anyway. The log and the VPN details show what was
tried, and `t` re-checks later (and switches back once the primary recovers).

* Locations are sorted by **last use**. wgnord keeps no history, so faw
  records successful connects in `~/.local/state/faw/vpn-history.json`.
* Connecting while connected disconnects first, so it doubles as "switch".
* If `wgnord c` fails, DNS is left alone.

## Notes

`nixos-firewall-tool` can only open ports or reset all of them, so closing one
port resets the firewall and re-opens your other runtime-opened ports (the log
shows each command). Ports that your NixOS config opens can't be closed at
runtime; faw tells you when that is the case. `x` resets everything.

Development: `make test`, `make demo` (fake tools, sudo password `secret`),
`make e2e` (pty test, needs root).
