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

      # pkgs.faw, for `nixpkgs.overlays = [ inputs.faw.overlays.default ];`
      overlays.default = final: _prev: {
        faw = final.callPackage ./nix/package.nix { };
      };

      devShells = forAllSystems (pkgs: {
        default = import ./nix/env/shell.nix { inherit pkgs; };
      });

      formatter = forAllSystems (pkgs: pkgs.nixpkgs-fmt);
    };
}
