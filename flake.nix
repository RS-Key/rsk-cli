# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{
  description = "RS-Key command line tools";
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachSystem [ "aarch64-darwin" "aarch64-linux" "x86_64-linux" ] (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        inherit (pkgs) lib;
        go = pkgs.go_1_27;
        cli = pkgs.buildGoModule.override { inherit go; } {
          pname = "rsk";
          version = builtins.head (
            builtins.match ".*\n\tversion += \"([^\"]+)\".*" (builtins.readFile ./internal/rsk/app.go)
          );
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./cmd
              ./internal
              ./contracts
              ./go.mod
              ./go.sum
              ./README.md
            ];
          };
          vendorHash = "sha256-UL/AqNENjAvdLGpuXH3a9ID/RVmlUqNLmNM0/BYiyZ0=";
          env.CGO_ENABLED = 0;
          ldflags = [
            "-s"
            "-w"
          ];
          nativeBuildInputs = lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.makeWrapper;
          checkPhase = "go test ./...";
          # The PC/SC client is loaded at run time.
          postInstall = lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
            wrapProgram $out/bin/rsk \
              --suffix LD_LIBRARY_PATH : ${lib.makeLibraryPath [ pkgs.pcsclite ]}
          '';
          meta = {
            description = "RS-Key device CLI";
            license = lib.licenses.agpl3Only;
            mainProgram = "rsk";
          };
        };
        app = {
          type = "app";
          program = lib.getExe cli;
        };
      in
      {
        packages = {
          default = cli;
          rsk = cli;
        };
        apps = {
          default = app;
          rsk = app;
        };
        checks.rsk = cli;
        devShells.default = pkgs.mkShell {
          packages = [
            cli
            go
            pkgs.golangci-lint
            pkgs.goreleaser
          ];
        };
        formatter = pkgs.nixfmt;
      }
    );
}
