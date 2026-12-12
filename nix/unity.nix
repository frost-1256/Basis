# Unity player builds for Basis.
#
# Unity cannot run inside the Nix sandbox (proprietary editor, licence check,
# package downloads), so each target is a wrapper script run with `nix run`.
# It needs a licensed Unity editor matching ProjectSettings/ProjectVersion.txt
# with the relevant platform modules installed. The editor is found via
# $UNITY_EDITOR, else ~/Unity/Hub/Editor/<version>/Editor/Unity.
#
#   nix run .#client-linux   [-- <out-dir>]
#   nix run .#client-windows [-- <out-dir>]
#   nix run .#headless-linux [-- <out-dir>]
#   nix run .#headless-windows [-- <out-dir>]
#
# Output defaults to ./build/<target>. Extra args after the out dir are passed
# to Unity verbatim.
{ pkgs }:
let
  lib = pkgs.lib;

  mk = { name, description, unityArgs }:
    pkgs.writeShellApplication {
      inherit name;
      runtimeInputs = [ pkgs.coreutils pkgs.gnugrep pkgs.gnused pkgs.git ];
      text = ''
        root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
        project="$root/Basis"
        if [ ! -f "$project/ProjectSettings/ProjectVersion.txt" ]; then
          echo "error: run inside the Basis repository (no Basis/ProjectSettings found)" >&2
          exit 1
        fi
        version="$(sed -n 's/^m_EditorVersion: //p' "$project/ProjectSettings/ProjectVersion.txt")"

        unity="''${UNITY_EDITOR:-$HOME/Unity/Hub/Editor/$version/Editor/Unity}"
        if [ ! -x "$unity" ]; then
          echo "error: Unity $version not found at $unity" >&2
          echo "       install it via Unity Hub, or set UNITY_EDITOR=/path/to/Unity" >&2
          exit 1
        fi

        out="''${1:-$root/build/${name}}"
        [ $# -gt 0 ] && shift
        mkdir -p "$out"
        out="$(cd "$out" && pwd)"
        log="$out/unity-build.log"

        echo "${description}"
        echo "  editor : $unity ($version)"
        echo "  output : $out"
        echo "  log    : $log"

        exec "$unity" -batchmode -nographics -quit \
          -projectPath "$project" \
          -logFile "$log" \
          ${unityArgs} \
          "$@"
      '';
      meta.description = description;
    };
in
{
  packages = {
    client-linux = mk {
      name = "client-linux";
      description = "Basis desktop client - Linux x86_64";
      unityArgs = ''-buildTarget Linux64 -standaloneBuildSubtarget Player -buildLinux64Player "$out/BasisVR.x86_64"'';
    };
    client-windows = mk {
      name = "client-windows";
      description = "Basis desktop client - Windows x86_64";
      unityArgs = ''-buildTarget Win64 -standaloneBuildSubtarget Player -buildWindows64Player "$out/BasisVR.exe"'';
    };
    headless-linux = mk {
      name = "headless-linux";
      description = "Basis headless (Unity server) - Linux x86_64";
      unityArgs = ''-buildTarget Linux64 -executeMethod BasisHeadlessBuild.BuildLinuxServer -customBuildPath "$out/BasisVR.x86_64" -customBuildName BasisVR'';
    };
    headless-windows = mk {
      name = "headless-windows";
      description = "Basis headless (Unity server) - Windows x86_64";
      unityArgs = ''-buildTarget Win64 -executeMethod BasisHeadlessBuild.BuildWindowsServer -customBuildPath "$out/BasisVR.exe" -customBuildName BasisVR'';
    };
  };
}
