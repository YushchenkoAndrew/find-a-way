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
- **Packets** (`p`) — a small Wireshark: live capture with decoded details, a hex
  dump, display filters and `.pcap` export.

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
| `e` `v` `L` | Listeners: only network-reachable sockets · start / stop a live capture of the highlighted port · browse its packets |
| `/` | filter (`esc` clears, `!term` excludes) |
| `p` | packet capture (below) |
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

## Packet capture

`p` opens a full-screen packet view: a packet list on top, the decoded layers
and a hex dump of the selected packet below. It reads an `AF_PACKET` raw
socket, which needs root, so faw starts itself as a helper through sudo
(`sudo faw -capture-helper any`; the password popup appears if needed) and the
helper stops when you leave the view or faw exits. Nothing extra to install.

In the **Listeners** panel, `v` starts a capture of the highlighted port. A live
preview (counters and the newest packets) sits under the socket's details, and the
capture **keeps its history** (up to 10 000 packets) while you move around: it
keeps running when you switch panels or listeners, `● cap` shows in the status
panel, and `v` again stops it. `L` moves into the traffic pane, where you get the
same packet list, decoded details and hex dump as the full view, plus pause and
filters; `H`, `q`, `esc` (twice, the first clears the filter) or `1`–`5` take you
back to the panels. `p` opens the full view with the same port filter. The
details pane needs a terminal ≥ 100 columns.

The **Data** view (`d`) shows what the packet carries above TCP/UDP, as text: newlines
kept, control bytes as `·`, UTF-8 as is. An HTTP message with a JSON body (an Ollama or
REST call, say) is indented. It says so when the payload is encrypted (TLS, QUIC,
WireGuard) or mostly binary. The same bytes are in the hex
dump, where the headers are dimmed and the title shows where the data starts; the
`o` hands the whole payload of the packet to your editor: a text file named `faw-packet-N.json`,
`.http` or `.txt` (JSON indented, LF line endings), or the raw bytes as `.bin` for binary data. It
is a temporary copy, removed when the editor exits. The details tree has a `Data` layer with the length and a text preview for anything faw
doesn't dissect further.

Decoded: Ethernet/VLAN, ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, DNS/mDNS (names
and answers), TLS (Client Hello with the SNI), HTTP request lines, SSH banners,
DHCP, NTP, QUIC, WireGuard. Packets are kept whole (nothing is cut at 1 KiB), up to the
newest 10 000 packets and 128 MiB.

| key | |
|---|---|
| `↑` `↓` `j` `k` `g` `G` | select a packet (the view follows new packets while the last one is selected) |
| `space` | pause / resume |
| `/` | display filter, applied as you type (`esc` clears) |
| `i` | next interface: `any`, then each one |
| `f` `c` | follow the newest packet · clear |
| `w` | save the shown packets to `~/faw-<iface>-<time>.pcap` (open it in Wireshark) |
| `d` | **Data**: the payload of the selected packet as text, next to the details (instead of the bytes); `d` again goes back |
| `o` | open the whole data of the packet in your editor (`$VISUAL`, `$EDITOR`, else vim/nvim/vi/nano); faw steps aside and comes back when you quit it |
| `x` | the bytes (hex dump) instead of the details on narrow terminals and in the listener pane |
| `e` `J` `K` | expand all layers · scroll the lower panes |
| `esc` `q` | clear the filter · back to the panels (in the listener pane: `H` also leaves, `v` stops the capture, `p` opens the full view) |

Filters are a small cut of Wireshark's language:

```
tcp   udp   dns   tls   http   arp   icmp   quic   wireguard    protocol present
host 10.0.0.5      ip.addr == 192.168.0.0/24      src 10.0.0.5      dst fe80::1
port 443           tcp.port == 22      src port 53      dst port 80
len > 1000         google          (any text in the Info column, e.g. a hostname)
and  or  not  !  ( )     — "and" is implicit:  tcp port 443 and not host 1.1.1.1
```

Captures only what this machine sends and receives (no promiscuous mode), and
on `any` a VPN'd packet shows up twice: in the clear on `wgnord` and encrypted
on the real interface.

## Notes

`nixos-firewall-tool` can only open ports or reset all of them, so closing one
port resets the firewall and re-opens your other runtime-opened ports (the log
shows each command). Ports that your NixOS config opens can't be closed at
runtime; faw tells you when that is the case. `x` resets everything.

Development: `make test`, `make demo` (fake tools, sudo password `secret`),
`make e2e` (pty test, needs root).
