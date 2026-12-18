#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
bundle="$root/.build/WMSWiFiScanner.app"
mkdir -p "$bundle/Contents/MacOS"
cp "$root/macos/Info.plist" "$bundle/Contents/Info.plist"
xcrun swiftc -target "$(uname -m)-apple-macosx13.0" \
    "$root/macos/WMSWiFiScanner.swift" -o "$bundle/Contents/MacOS/WMSWiFiScanner"
codesign --force --sign - "$bundle"
printf '%s\n' "$bundle"
