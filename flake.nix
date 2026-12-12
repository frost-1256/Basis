{
  description = "Basis VR - server and client builds";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          config.allowUnfreePredicate = pkg: builtins.elem (nixpkgs.lib.getName pkg) [ "unity-cli" ];
        };
        lib = pkgs.lib;

        server = pkgs.callPackage ./nix/server.nix { };
        unity-cli = pkgs.callPackage ./nix/unity-cli.nix { };

        # Unity client / headless builds. Unity is proprietary and licence-bound,
        # so these are `nix run` apps that drive a locally installed editor
        # rather than sandboxed derivations.
        unityBuild = import ./nix/unity.nix { inherit pkgs; };
        mkApp = drv: { type = "app"; program = lib.getExe drv; };
      in
      {
        packages = {
          default = server;
          inherit server unity-cli;
          server-image = pkgs.dockerTools.buildLayeredImage {
            name = "basis-server";
            tag = "nix";
            contents = [ pkgs.curl pkgs.cacert ];
            config = {
              Entrypoint = [ (lib.getExe server) ];
              WorkingDir = "/app";
              Env = [ "BASIS_SERVER_HOME=/app" "HOME=/app" "SetPort=4296" "HealthCheckPort=10666" "EnableConsole=false" ];
              ExposedPorts = { "4296/udp" = { }; "10666/tcp" = { }; };
            };
          };
        } // unityBuild.packages;

        apps = {
          default = mkApp server;
          server = mkApp server;
          unity = mkApp unity-cli;
        } // lib.mapAttrs (_: mkApp) unityBuild.packages;

        devShells.default = pkgs.mkShell {
          packages = [ pkgs.dotnetCorePackages.sdk_10_0 pkgs.nuget-to-json unity-cli ];
        };
      });
}
