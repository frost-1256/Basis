# Unity CLI (`unity`): installs editors/modules, manages licences and runs
# batch builds. Prebuilt self-contained .NET binary from Unity's CDN.
{ lib, stdenv, fetchurl, autoPatchelfHook, makeWrapper
, icu, openssl, zlib, libsecret, krb5 }:

let
  version = "1.3.0";
  sources = {
    x86_64-linux = {
      file = "unity-linux-x64";
      sha256 = "6b2e2faf63b068d0b46316bf6a98c81fb1402b7b3587f55dd5d70e25f3c38fd0";
    };
    aarch64-linux = {
      file = "unity-linux-arm64";
      sha256 = "c5f23f957121ed4f4a3b24be98dc91c5f291ce5a7eb5b64d1201131887a709c9";
    };
    x86_64-darwin = {
      file = "unity-darwin-x64";
      sha256 = "81063ce4650d9e63cd2fc6487b62f070295fd8126cf2144e9add65f13baba6df";
    };
    aarch64-darwin = {
      file = "unity-darwin-arm64";
      sha256 = "478c4a4accd7724657b9912b8444f85942c160e1c4108cb0b00c35ec3b1ea6ac";
    };
  };
  src' = sources.${stdenv.hostPlatform.system}
    or (throw "unity-cli: unsupported system ${stdenv.hostPlatform.system}");
  runtimeLibs = [ icu openssl zlib libsecret krb5 ];
in
stdenv.mkDerivation {
  pname = "unity-cli";
  inherit version;

  src = fetchurl {
    url = "https://public-cdn.cloud.unity3d.com/hub/prod/cli/${version}/${src'.file}";
    inherit (src') sha256;
  };

  dontUnpack = true;
  dontStrip = true; # single-file .NET bundle; stripping corrupts the payload

  nativeBuildInputs = [ makeWrapper ]
    ++ lib.optionals stdenv.hostPlatform.isLinux [ autoPatchelfHook ];
  buildInputs = lib.optionals stdenv.hostPlatform.isLinux ([ stdenv.cc.cc.lib ] ++ runtimeLibs);

  installPhase = ''
    runHook preInstall
    install -Dm755 $src $out/libexec/unity-cli/unity
    makeWrapper $out/libexec/unity-cli/unity $out/bin/unity \
      ${lib.optionalString stdenv.hostPlatform.isLinux
        "--prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath runtimeLibs}"}
    runHook postInstall
  '';

  meta = {
    description = "Unity command line interface (editor install, licensing, builds)";
    homepage = "https://unity.com";
    license = lib.licenses.unfree;
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
    mainProgram = "unity";
    platforms = builtins.attrNames sources;
  };
}
