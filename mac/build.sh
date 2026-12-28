#!/bin/bash
# Builds Lanscape.app: compiles main.swift and bundles the Node project into it.
set -euo pipefail
cd "$(dirname "$0")"

APP="Lanscape.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "Building app icon..."
ICONSET="$(mktemp -d)/Lanscape.iconset"
mkdir -p "$ICONSET"
SRC="../public/icon.svg"
for size in 16 32 128 256 512; do
  rsvg-convert -w "$size" -h "$size" "$SRC" -o "$ICONSET/icon_${size}x${size}.png"
  dbl=$((size * 2))
  rsvg-convert -w "$dbl" -h "$dbl" "$SRC" -o "$ICONSET/icon_${size}x${size}@2x.png"
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"

echo "Compiling..."
swiftc -O main.swift -o "$APP/Contents/MacOS/Lanscape"

echo "Bundling server..."
mkdir -p "$APP/Contents/Resources/lanscape"
cp -R ../lib ../public ../server.mjs ../package.json "$APP/Contents/Resources/lanscape/"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Lanscape</string>
  <key>CFBundleDisplayName</key><string>Lanscape</string>
  <key>CFBundleIdentifier</key><string>app.lanscape.mac</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleExecutable</key><string>Lanscape</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string></string>
</dict>
</plist>
PLIST

echo "Built $APP"
