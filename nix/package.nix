# nix/package.nix — builds faw ("find a way"); find-a-way and fw are aliases.
#
# Standard library only, so there are no Go dependencies to vendor.
# sudo, nixos-firewall-tool, wgnord and resolvconf are looked up on PATH at
# run time on purpose: sudo has to be the setuid wrapper from
# /run/wrappers/bin, and the others belong to your system configuration.
{ lib, buildGoModule }:

buildGoModule {
  pname = "find-a-way";
  version = "0.1.0";

  src = lib.cleanSource ./..;

  vendorHash = null;

  ldflags = [ "-s" "-w" "-X main.version=0.1.0" ];

  # the module is called faw, so the binary already is; add the long name
  # and the short old habit as aliases
  postInstall = ''
    ln -s faw $out/bin/find-a-way
    ln -s faw $out/bin/fw
  '';

  meta = {
    description = "lazygit-style TUI for the NixOS firewall, NordVPN (wgnord) and network stats";
    homepage = "https://github.com/YushchenkoAndrew/find-a-way";
    mainProgram = "faw";
    platforms = lib.platforms.linux;
  };
}
