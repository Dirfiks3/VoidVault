{
  description = "VoidVault — offline password and 2FA manager";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      flake-utils,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };
        inherit (pkgs) lib;

        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [
            "rust-src"
            "clippy"
            "rustfmt"
          ];
        };

        commonInputs = with pkgs; [
          rustToolchain
          cargo-audit
          nodejs_22
          pnpm
          pkg-config
          openssl
          sqlite
        ];

        linuxInputs = with pkgs; [
          webkitgtk_4_1
          gtk3
          libsoup_3
          librsvg
          patchelf
        ];
      in
      {
        devShells.default = pkgs.mkShell {
          buildInputs = commonInputs ++ lib.optionals pkgs.stdenv.isLinux linuxInputs;

          shellHook = ''
            export RUST_BACKTRACE=1
            # WebKitGTK 4.1 на NixOS без этого падает при старте окна.
            ${lib.optionalString pkgs.stdenv.isLinux "export WEBKIT_DISABLE_DMABUF_RENDERER=1"}
          '';
        };
      }
    );
}
