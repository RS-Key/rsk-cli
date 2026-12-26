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
        project = (builtins.fromTOML (builtins.readFile ./pyproject.toml)).project;
        runtime = ps: [
          ps.hidapi
          ps.cryptography
          ps.pyscard
          ps.fido2
          ps.mnemonic
          ps.shamir-mnemonic
        ];
        source = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.fileFilter (file: file.hasExt "py" && !lib.hasPrefix "test_" file.name) ./rsk;
        };
        module = pkgs.python3Packages.toPythonModule (
          pkgs.runCommand "rsk-python"
            {
              propagatedBuildInputs = runtime pkgs.python3Packages;
              meta.license = lib.licenses.agpl3Only;
            }
            ''
              mkdir -p "$out/${pkgs.python3.sitePackages}"
              cp -R ${source}/rsk "$out/${pkgs.python3.sitePackages}/"
            ''
        );
        python = pkgs.python3.withPackages (_: [ module ]);
        cli = pkgs.writeShellApplication {
          name = project.name;
          text = ''
            unset PYTHONPATH
            exec ${python}/bin/python -P -m rsk "$@"
          '';
          meta = {
            inherit (project) description;
            license = lib.licenses.agpl3Only;
          };
        };
        app = {
          type = "app";
          program = lib.getExe cli;
        };
        tests = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./rsk
            ./contracts
            ./pyproject.toml
            ./README.md
          ];
        };
      in
      {
        packages = {
          default = cli;
          rsk = cli;
          rsk-python = module;
        };
        apps = {
          default = app;
          rsk = app;
        };
        checks.rsk =
          pkgs.runCommand "rsk-tests"
            {
              nativeBuildInputs = [
                cli
                (pkgs.python3.withPackages (ps: [
                  module
                  ps.pytest
                ]))
              ];
            }
            ''
              cp -R ${tests} source
              chmod -R u+w source
              cd source
              python -m pytest -q
              cd ..
              python -P -c 'from rsk import backup, lock, pq_attestation'
              rsk --help > "$out"
            '';
        devShells.default = pkgs.mkShell {
          packages = [
            cli
            (pkgs.python3.withPackages (ps: [
              module
              ps.pytest
              ps.build
              ps.hatchling
              ps.mypy
            ]))
            pkgs.ruff
            pkgs.uv
          ];
        };
        formatter = pkgs.nixfmt;
      }
    );
}
