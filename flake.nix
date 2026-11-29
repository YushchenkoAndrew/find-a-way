{
  description = "find a way (faw) — lazygit-style TUI for the NixOS firewall, NordVPN (wgnord) and network stats";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        faw = pkgs.callPackage ./nix/package.nix { };
        default = faw;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${pkgs.callPackage ./nix/package.nix { }}/bin/faw";
        };
      });

      # pkgs.faw, for `nixpkgs.overlays = [ inputs.find-a-way.overlays.default ];`
      overlays.default = final: _prev: {
        faw = final.callPackage ./nix/package.nix { };
      };

      # programs.faw.{enable,package,settings}: settings is an attribute set that
      # is converted to ~/.config/faw/config.toml
      homeManagerModules.default = import ./nix/hm-module.nix self;
      homeManagerModules.faw = self.homeManagerModules.default;

      devShells = forAllSystems (pkgs: {
        default = import ./nix/env/shell.nix { inherit pkgs; };
      });

      formatter = forAllSystems (pkgs: pkgs.nixpkgs-fmt);
    };
}
