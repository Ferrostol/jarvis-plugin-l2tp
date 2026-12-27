#!/bin/sh
# Собирает dist/jarvis-plugin-arm64.zip и dist/jarvis-plugin-armv7.zip.
# Сначала нужны программы в native/out/<arch>, см. native/build.sh.
set -eu
cd "$(dirname "$0")"
mkdir -p dist
for arch in arm64 armv7; do
    case "$arch" in
        arm64) target=aarch64-unknown-linux-musl ;;
        armv7) target=armv7-unknown-linux-musleabihf ;;
    esac
    cargo build --release --target "$target"
    python3 -I - "$arch" "target/$target/release/plugin" "dist/jarvis-plugin-$arch.zip" <<'PY'
import json, pathlib, sys, zipfile
arch, binary, path = sys.argv[1:]
manifest = json.load(open("plugin.json", encoding="utf-8"))
manifest["arch"] = arch
elf = open(binary, "rb").read(20)
want = {"arm64": (2, 183), "armv7": (1, 40)}[arch]
assert elf[:4] == b"\x7fELF" and (elf[4], int.from_bytes(elf[18:20], "little")) == want, "arch mismatch"
with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as package:
    package.writestr("plugin.json", json.dumps(manifest, ensure_ascii=False))
    package.write(binary, manifest["main"])
    native = pathlib.Path("native/out") / arch
    for name in ["charon", "swanctl", "xl2tpd", "pppd", "SOURCES.txt",
                 "LICENSE.strongswan", "LICENSE.xl2tpd", "LICENSE.ppp"]:
        data = (native / name).read_bytes()
        if not name.startswith(("SOURCES", "LICENSE")):
            assert data[:4] == b"\x7fELF" and (data[4], int.from_bytes(data[18:20], "little")) == want, name
        package.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
size = pathlib.Path(path).stat().st_size
unpacked = sum(i.file_size for i in zipfile.ZipFile(path).infolist())
print(path, size, unpacked)
assert size <= 24 << 20 and unpacked <= 48 << 20, "превышен лимит пакета YaJarvis"
PY
done
