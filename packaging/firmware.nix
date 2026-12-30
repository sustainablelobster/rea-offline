# Keep the new libc ABI private to these ELF commands.
{ pkgs }:
with pkgs;
let
  be = sasquatch.override { bigEndian = true; };
  # Wait for every submitted scan, including on a busy single-core host.
  # Our launcher supplies its own PATH. Skip the Nix CLI wrapper.
  scanner = pkgs.binwalk.overrideAttrs (old: {
    patches = (old.patches or []) ++ [ ./binwalk-workers.patch ];
    postInstall = "";
  });
  packages = [ scanner sasquatch erofs-utils glibc libdeflate xz ];
  manifest = writeText "firmware.json" (builtins.toJSON (map (pkg: {
    inherit (pkg) pname version;
    license = map (item: item.spdxId or item.shortName) (lib.toList pkg.meta.license);
  }) packages));
in runCommand "rea-firmware" { nativeBuildInputs = [ patchelf ]; } ''
  mkdir -p $out/{bin,lib,sources}
  cp ${manifest} $out/manifest.json
  cp ${scanner}/bin/binwalk $out/bin/binwalk
  cp ${sasquatch}/bin/sasquatch ${be}/bin/sasquatch-v4be ${erofs-utils}/bin/fsck.erofs $out/bin/
  cp -L ${glibc}/lib/{ld-linux-x86-64.so.2,libc.so.6,libm.so.6,libpthread.so.0,libdl.so.2,librt.so.1} $out/lib/
  cp -L ${libdeflate}/lib/libdeflate.so.0 $out/lib/
  cp -L ${lib.getLib xz}/lib/liblzma.so.5 $out/lib/
  cp ${xz.src} $out/sources/xz-${xz.version}.tar.xz
  chmod u+w $out/bin/* $out/lib/libdeflate* $out/lib/liblzma*
  patchelf --replace-needed libbz2.so.1 libbz2.so.1.0 $out/bin/binwalk
  patchelf --remove-rpath $out/lib/libdeflate.so.0 $out/lib/liblzma.so.5
  for f in $out/bin/*; do
    patchelf --remove-rpath --set-interpreter /lib64/ld-linux-x86-64.so.2 "$f"
  done
  cp ${glibc.src} $out/sources/glibc-${glibc.version}.tar.xz
  cp ${erofs-utils.src} $out/sources/erofs-utils-${erofs-utils.version}.tar.gz
  cp -r ${libdeflate.src} $out/sources/libdeflate
  cp -r ${sasquatch.src} $out/sources/sasquatch
  cp -r ${pkgs.path + "/pkgs/development/libraries/glibc"} $out/sources/glibc-nix
''
