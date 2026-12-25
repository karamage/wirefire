#!/bin/bash
# Builds dist/Wirefire.app. Signs ad hoc unless SIGN_IDENTITY names a certificate.
#   CONFIG=debug          faster builds while developing
#   UNIVERSAL=1           Apple silicon and Intel in one binary
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
version=$(cat VERSION)
flags=(-c "${CONFIG:-release}")
[[ -z "${UNIVERSAL:-}" ]] || flags+=(--arch arm64 --arch x86_64)
swift build "${flags[@]}" --product WirefireApp
swift build "${flags[@]}" --product wirefire
bin=$(swift build "${flags[@]}" --show-bin-path)

app=dist/Wirefire.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
cp "$bin/WirefireApp" "$app/Contents/MacOS/Wirefire"
# macOS file systems usually ignore case, so the command-line tool needs its own directory.
cp "$bin/wirefire" "$app/Contents/Helpers/wirefire"
sed "s/@VERSION@/$version/g" Resources/Info.plist > "$app/Contents/Info.plist"
for item in Resources/*.lproj Resources/Sample.pcapng; do [[ ! -e "$item" ]] || cp -R "$item" "$app/Contents/Resources/"; done
if [[ ! -f .build/AppIcon.icns || Scripts/make-icon.swift -nt .build/AppIcon.icns ]]; then
    swift Scripts/make-icon.swift .build/AppIcon.iconset
    iconutil -c icns .build/AppIcon.iconset -o .build/AppIcon.icns
fi
cp .build/AppIcon.icns "$app/Contents/Resources/"
codesign --force --options runtime --sign "${SIGN_IDENTITY:--}" "$app/Contents/Helpers/wirefire"
codesign --force --options runtime --sign "${SIGN_IDENTITY:--}" "$app"
echo "Built $app ($version)"
