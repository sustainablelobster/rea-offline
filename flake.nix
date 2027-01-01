{
  description = "REA offline distribution for Linux x86-64";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs) lib;
      firmware = import ./packaging/firmware.nix { inherit pkgs; };
      tools = with pkgs; [
        python3 curl cacert dpkg unzip zip squashfsTools xz zstd
        binutils gnumake jq git
      ];
      entries = builtins.fromJSON (builtins.readFile ./sources.json);
      # Maven Central rate-limits shared runners. Try Google's mirror first.
      mavenCentral = "https://repo.maven.apache.org/maven2/";
      mavenMirror = "https://maven-central.storage-download.googleapis.com/maven2/";
      ubuntu = "https://archive.ubuntu.com/ubuntu/";
      snapshot = lib.removeSuffix "\n" (builtins.readFile ./packaging/ubuntu-snapshot);
      fetchUrls = url:
        lib.optional (lib.hasPrefix mavenCentral url)
          (mavenMirror + lib.removePrefix mavenCentral url)
        ++ [ url ]
        ++ lib.optional (lib.hasPrefix ubuntu url)
          ("https://snapshot.ubuntu.com/ubuntu/${snapshot}/" + lib.removePrefix ubuntu url);
      inputs = pkgs.linkFarm "rea-sources" (lib.mapAttrsToList (name: entry: {
        inherit name;
        path = pkgs.fetchurl {
          name = lib.replaceStrings ["~"] ["-"] name;
          urls = fetchUrls entry.url;
          inherit (entry) sha256;
        };
      }) entries);
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [ ./LICENSE ./NOTICE ./scripts ./packaging ./sources.json ./inventory.json ./tests ./discovery.json ./flake.nix ./flake.lock ];
      };
      image = pkgs.runCommand "rea-offline" {
        nativeBuildInputs = tools ++ [ pkgs.jdk25_headless ];
        disallowedReferences = [ inputs ];
      } ''
        export REA_FIRMWARE_BUNDLE=${firmware}
        export JAVA_HOME=${pkgs.jdk25_headless}
        export HOME=$TMPDIR
        cd ${src}
        python3 scripts/build.py --cache ${inputs} --work "$TMPDIR/work" --out "$out"
      '';
    in {
      packages.${system} = {
        default = image; appimage = image; fetch = inputs;
        inherit firmware;
        builder = pkgs.runCommand "rea-builder" { inherit firmware; nativeBuildInputs = tools ++ [ pkgs.jdk25_headless ]; } "touch $out";
      };
      devShells.${system}.default = pkgs.mkShell { packages = tools; };
      checks.${system}.unit = pkgs.runCommand "rea-tests" { nativeBuildInputs = tools; } ''
        cd ${src}
        python3 -B -m unittest discover -s tests
        touch "$out"
      '';
    };
}
