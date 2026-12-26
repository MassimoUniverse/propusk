#!/bin/bash
# Builds Propusk.app (Apple Silicon + Intel) and Propusk-<version>.dmg into ./build
set -euo pipefail
cd "$(dirname "$0")"
VERSION=$(grep -o 'appVersion = "[^"]*"' app/Model.swift | cut -d'"' -f2)          # the app
ENGINE_VERSION=$(grep -o 'engineVersion = "[^"]*"' engine/Server.swift | cut -d'"' -f2)   # the service
B=build
# macOS does not index folders named *.noindex: otherwise the build copy shows up as a second Propusk
# in Spotlight and in the list of programs.
OUT="$B/app.noindex"
APP="$OUT/Propusk.app"
STAGE="$B/dmg.noindex"
DMG="$B/Propusk-$VERSION.dmg"
rm -rf "$APP" "$STAGE" "$DMG"
mkdir -p "$B/arm64" "$B/x86_64" "$APP/Contents/MacOS" "$APP/Contents/Resources"

for arch in arm64 x86_64; do
  echo "== $arch"
  swiftc -O -swift-version 5 -target "$arch-apple-macos13" engine/*.swift -o "$B/$arch/propusk-engine" 2>&1 | grep -v 'libswiftCompatibilityPacks' || true
  swiftc -O -swift-version 5 -parse-as-library -target "$arch-apple-macos13" app/*.swift -o "$B/$arch/Propusk" 2>&1 | grep -v 'libswiftCompatibilityPacks' || true
done
lipo -create "$B/arm64/Propusk" "$B/x86_64/Propusk" -output "$APP/Contents/MacOS/Propusk"
lipo -create "$B/arm64/propusk-engine" "$B/x86_64/propusk-engine" -output "$APP/Contents/Resources/propusk-engine"
cp resources/install.sh resources/uninstall.sh resources/hostlist.txt "$APP/Contents/Resources/"
chmod 755 "$APP/Contents/Resources/"*.sh

# icon
if [ ! -f "$B/AppIcon.icns" ]; then
  swift resources/make_icon.swift "$B/icon1024.png"
  IS="$B/AppIcon.iconset"; rm -rf "$IS"; mkdir -p "$IS"
  for s in 16 32 128 256 512; do
    sips -z $s $s "$B/icon1024.png" --out "$IS/icon_${s}x${s}.png" >/dev/null
    sips -z $((s*2)) $((s*2)) "$B/icon1024.png" --out "$IS/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$IS" -o "$B/AppIcon.icns"
fi
cp "$B/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>Propusk</string>
  <key>CFBundleIdentifier</key><string>local.propusk.app</string>
  <key>CFBundleName</key><string>Propusk</string>
  <key>CFBundleDisplayName</key><string>Пропуск</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>Пропуск — обход блокировок для macOS</string>
</dict>
</plist>
EOF

codesign --force --sign - "$APP/Contents/Resources/propusk-engine"
codesign --force --sign - "$APP"
codesign --verify --deep "$APP" && echo "signed (ad-hoc)"

# DMG: app + Applications shortcut + short instructions
mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
cp resources/README-dmg.txt "$STAGE/Как установить.txt"
hdiutil create -volname "Пропуск $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null 2>&1
rm -rf "$STAGE"
ls -la "$DMG"
echo "done: $APP, $DMG (app $VERSION, service $ENGINE_VERSION)"
