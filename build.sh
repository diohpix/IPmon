#!/bin/bash
# IPMon.app 빌드 스크립트: ./build.sh
set -euo pipefail
cd "$(dirname "$0")"

APP=IPMon.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"

swiftc -O -parse-as-library IPMonApp.swift -o "$APP/Contents/MacOS/IPMon"

cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>IPMon</string>
    <key>CFBundleDisplayName</key><string>IP 모니터</string>
    <key>CFBundleExecutable</key><string>IPMon</string>
    <key>CFBundleIdentifier</key><string>local.ipmon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

codesign --force --sign - "$APP"
echo "빌드 완료: $(pwd)/$APP"
