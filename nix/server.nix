{ lib, buildDotnetModule, dotnetCorePackages, writeShellScript, rsync }:

let
  # MSBuild reads env vars as properties, so `version` must be a valid
  # assembly version; take it from the server's own .props.
  props = builtins.readFile (../. + "/Basis Server/.props");
  version = builtins.head (builtins.match ".*<Version>([^<]+)</Version>.*" props);
in
buildDotnetModule {
  pname = "basis-server";
  inherit version;

  # Only the standalone server tree; keeps the Unity project out of the build.
  src = builtins.path {
    name = "basis-server-src";
    path = ../. + "/Basis Server";
    filter = lib.cleanSourceFilter;
  };

  projectFile = "BasisServerConsole/BasisNetworkConsole.csproj";
  nugetDeps = ./server-deps.json;

  dotnet-sdk = dotnetCorePackages.sdk_10_0;
  dotnet-runtime = dotnetCorePackages.runtime_10_0;

  # The server keeps config/, logs/ and its database next to its own binary
  # (AppDomain.BaseDirectory), which is read-only in the store. The launcher
  # mirrors the build into a writable state dir and runs it from there.
  executables = [ ];
  postFixup = let
    launcher = writeShellScript "basis-server" ''
      set -eu
      state="''${BASIS_SERVER_HOME:-''${XDG_DATA_HOME:-$HOME/.local/share}/basis-server}"
      mkdir -p "$state"
      ${lib.getExe rsync} -a --chmod=u+w \
        --exclude config --exclude logs --exclude initialresources \
        "@lib@/" "$state/"
      cd "$state"
      exec "@dotnet@" "$state/BasisNetworkConsole.dll" "$@"
    '';
  in ''
    mkdir -p $out/bin
    substitute ${launcher} $out/bin/basis-server \
      --replace-fail @lib@ $out/lib/basis-server \
      --replace-fail @dotnet@ ${lib.getExe dotnetCorePackages.runtime_10_0}
    chmod +x $out/bin/basis-server
  '';

  meta = {
    description = "Basis VR dedicated network server";
    homepage = "https://github.com/BasisVR/Basis";
    license = lib.licenses.mit;
    mainProgram = "basis-server";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
