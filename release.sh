#!/bin/sh
# Релиз из dist/*.zip и исходников встроенных программ. Запускается в GitHub Actions (нужен GH_TOKEN).
set -eu
cd "$(dirname "$0")"
tag="v$(python3 -I -c 'import json; print(json.load(open("plugin.json"))["version"])')"
if gh release view "$tag" >/dev/null 2>&1; then
    echo "::notice::Релиз $tag уже есть. Для нового поднимите версию в plugin.json."
    exit 0
fi

out=$(mktemp -d)
cp dist/jarvis-plugin-arm64.zip dist/jarvis-plugin-armv7.zip "$out/"
(cd dist && zip -q "$out/plugin.zip" jarvis-plugin-arm64.zip jarvis-plugin-armv7.zip)

# GPL: к программам прикладываем их исходники тех же коммитов, что в сборке.
unzip -p dist/jarvis-plugin-arm64.zip SOURCES.txt | grep '^https://' | while read -r url version commit _; do
    name="${url##*/}-${version#v}"
    repo=$(mktemp -d)
    git -C "$repo" init -q
    git -C "$repo" fetch -q --depth 1 "$url" "$commit"
    git -C "$repo" archive --prefix="$name/" -o "$out/$name-src.tar.gz" "$commit"
done

gh release create "$tag" "$out"/* --target "${GITHUB_SHA:-HEAD}" --title "$tag" --notes \
"Мини 1 и другие 64-битные Станции: jarvis-plugin-arm64.zip. 32-битные: jarvis-plugin-armv7.zip.
plugin.zip — оба архива вместе. Файлы *-src.tar.gz — исходники встроенных программ."
