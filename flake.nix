{
  description = "Passflick Linux password picker";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  outputs = { self, nixpkgs }: let
    each = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ];
  in {
    packages = each (system: let pkgs = import nixpkgs { inherit system; }; in {
      default = pkgs.callPackage ./package.nix {};
      vaultwarden-preview = pkgs.callPackage ./package.nix { vaultwardenPreview = true; };
    });
    checks = each (system: { package = self.packages.${system}.default; });
    devShells = each (system: let pkgs = import nixpkgs { inherit system; }; in {
      default = pkgs.mkShell {
        inputsFrom = [ self.packages.${system}.default ];
        packages = [ pkgs.cargo pkgs.rustc pkgs.rustfmt pkgs.clippy ];
      };
    });
  };
}
