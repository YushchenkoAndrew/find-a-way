# nix/hm-module.nix — home-manager module for faw ("find a way").
#
#   imports = [ inputs.find-a-way.homeManagerModules.default ];
#   programs.faw.enable = true;
#   programs.faw.settings = { vpn.dns = "192.168.0.106"; };
#
# `settings` is converted to TOML by nixpkgs' own generator and linked to
# ~/.config/faw/config.toml; no TOML is written by hand.
self:
{ config, lib, pkgs, ... }:

let
  cfg = config.programs.faw;
  toml = pkgs.formats.toml { };
in
{
  options.programs.faw = {
    enable = lib.mkEnableOption "faw (find a way), a TUI for the NixOS firewall, NordVPN and network stats";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "inputs.find-a-way.packages.\${system}.default";
      description = "The faw package to install.";
    };

    settings = lib.mkOption {
      type = toml.type;
      default = { };
      example = lib.literalExpression ''
        {
          vpn = {
            dns = "192.168.0.106";
            dns_fallback = [ "9.9.9.9" "1.1.1.1" ];
            locations = [ "Germany" "Poland" "Netherlands" ];
          };
          preset = [
            { name = "Syncthing"; ports = [ "22000/tcp" "22000/udp" "21027/udp" ]; }
            { name = "Ollama"; ports = [ "11434/tcp" ]; }
          ];
        }
      '';
      description = ''
        Contents of `~/.config/faw/config.toml`, as a Nix attribute set. It is
        merged over faw's built-in defaults (see `faw -init-config` for every
        key): a `preset` with the name of a default replaces it, new names are
        added, `vpn.locations` and `vpn.countries` replace the default lists.
        Leave empty to keep the defaults and write no file. Keep each list
        uniform (all strings or all attribute sets).
      '';
    };
  };

  config = lib.mkIf cfg.enable (lib.mkMerge [
    { home.packages = [ cfg.package ]; }

    # the condition wraps the whole attribute set: an `mkIf false` on a single
    # configFile entry would still create the (source-less) entry
    (lib.mkIf (cfg.settings != { }) {
      xdg.configFile."faw/config.toml".source = toml.generate "faw-config.toml" cfg.settings;
    })
  ]);
}
