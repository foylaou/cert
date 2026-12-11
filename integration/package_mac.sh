#!/bin/bash
# 打包 macOS 版：Cert.app → 簽署 → 公證 → Cert-<版本>.dmg
#
# 用法:   ./integration/package_mac.sh
# 輸出:   dist/Cert.app 與 dist/Cert-<版本>.dmg
#
# 環境變數（全部選用）:
#   SIGN_IDENTITY      簽署身分。預設自動偵測鑰匙圈裡的 "Developer ID Application"；找不到就不簽署
#   NOTARY_PROFILE     notarytool 的鑰匙圈設定檔名稱（本機建議，見下方）
#   APPLE_ID / APPLE_TEAM_ID / APPLE_APP_PASSWORD   公證用帳號（CI 使用）；沒設定就略過公證
#   SKIP_SIGN=1        完全不簽署（也不公證）
#   SKIP_NOTARIZE=1    只簽署、不公證
#   UNIVERSAL=1        同時編 arm64 與 x86_64 並合併成通用版（需 rustup target add x86_64-apple-darwin）
#   BUNDLE_ID          預設 org.cert.fileencryptor
#
# 本機一次性設定公證憑證（密碼會存進鑰匙圈，不會出現在腳本或歷史紀錄）:
#   xcrun notarytool store-credentials cert-notary --apple-id <你的AppleID> --team-id <團隊ID>
#   然後:  NOTARY_PROFILE=cert-notary ./integration/package_mac.sh
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"(.*)".*/\1/')"
BUNDLE_ID="${BUNDLE_ID:-org.cert.fileencryptor}"
OUT="dist"
APP="$OUT/Cert.app"
DMG="$OUT/Cert-$VERSION.dmg"

# ── 1. 編譯 ─────────────────────────────────────────
if [ "${UNIVERSAL:-}" = "1" ]; then
  cargo build --release --target aarch64-apple-darwin
  cargo build --release --target x86_64-apple-darwin
  mkdir -p target/universal
  lipo -create -output target/universal/cert \
    target/aarch64-apple-darwin/release/cert target/x86_64-apple-darwin/release/cert
  BIN="target/universal/cert"
else
  cargo build --release
  BIN="target/release/cert"
fi

# ── 2. 組成 .app ────────────────────────────────────
rm -rf "$OUT"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/cert"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Cert</string>
<key>CFBundleDisplayName</key><string>檔案加密工具</string>
<key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
<key>CFBundleExecutable</key><string>cert</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>CFBundleVersion</key><string>$VERSION</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSPrincipalClass</key><string>NSApplication</string>
</dict></plist>
PLIST
plutil -lint "$APP/Contents/Info.plist" >/dev/null

# ── 3. 簽署 ─────────────────────────────────────────
IDENTITY="${SIGN_IDENTITY:-}"
if [ -z "$IDENTITY" ] && [ "${SKIP_SIGN:-}" != "1" ]; then
  IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null \
    | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -1)"
fi
SIGNED=0
if [ -n "$IDENTITY" ]; then
  echo "▶ 簽署: $IDENTITY"
  codesign --force --options runtime --timestamp --sign "$IDENTITY" "$APP"
  codesign --verify --deep --strict --verbose=2 "$APP"
  SIGNED=1
else
  echo "⚠ 找不到 Developer ID Application 憑證，產出未簽署版本（使用者需手動允許開啟）"
fi

# ── 4. 公證 ─────────────────────────────────────────
notary_args=()
if [ -n "${NOTARY_PROFILE:-}" ]; then
  notary_args=(--keychain-profile "$NOTARY_PROFILE")
elif [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; then
  notary_args=(--apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD")
fi
NOTARIZE=0
if [ "$SIGNED" = 1 ] && [ "${SKIP_NOTARIZE:-}" != "1" ] && [ ${#notary_args[@]} -gt 0 ]; then
  NOTARIZE=1
elif [ "$SIGNED" = 1 ]; then
  echo "⚠ 未設定公證帳號或指定 SKIP_NOTARIZE，已簽署但未公證（別台電腦開啟仍會被警告）"
fi

notarize() { # $1 = 要送的檔案
  local log
  log="$(xcrun notarytool submit "$1" "${notary_args[@]}" --wait 2>&1)" || true
  echo "$log" | tail -5
  if ! echo "$log" | grep -q "status: Accepted"; then
    echo "✘ 公證失敗。詳細原因請用: xcrun notarytool log <submission id> ${notary_args[*]:0:2}" >&2
    exit 1
  fi
}

if [ "$NOTARIZE" = 1 ]; then
  echo "▶ 公證 App…"
  ditto -c -k --keepParent "$APP" "$OUT/Cert.zip"
  notarize "$OUT/Cert.zip"
  rm -f "$OUT/Cert.zip"
  xcrun stapler staple "$APP"
fi

# ── 5. DMG ──────────────────────────────────────────
STAGE="$(mktemp -d)"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "Cert" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
rm -rf "$STAGE"
if [ "$SIGNED" = 1 ]; then
  codesign --force --timestamp --sign "$IDENTITY" "$DMG"
fi
if [ "$NOTARIZE" = 1 ]; then
  echo "▶ 公證 DMG…"
  notarize "$DMG"
  xcrun stapler staple "$DMG"
  spctl -a -t open --context context:primary-signature -vv "$DMG" || true
fi

echo
echo "完成："
echo "  $APP"
echo "  $DMG"
echo "  狀態: $([ $SIGNED = 1 ] && echo 已簽署 || echo 未簽署) / $([ $NOTARIZE = 1 ] && echo 已公證 || echo 未公證)"
echo "注意: 使用者請先把 Cert 拖進「應用程式」，再到設定頁按「一鍵安裝右鍵選單」。"
