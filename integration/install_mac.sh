#!/bin/bash
# 安裝 Finder 右鍵「快速動作」：用 Cert 加密/解密（檔案與資料夾各一個動作，選單名稱相同）
# 用法: ./install_mac.sh [/path/to/cert]    (預設使用 ../target/release/cert)
# 解除安裝: ./install_mac.sh --uninstall
set -e
TITLE="Cert 加密解密"
DIR="$HOME/Library/Services"
FILES_WF="$DIR/Cert 加密解密 (檔案).workflow"
FOLDER_WF="$DIR/Cert 加密解密 (資料夾).workflow"
OLD_WF="$DIR/Cert 加密解密.workflow"   # 舊版（單一動作）

if [ "$1" = "--uninstall" ]; then rm -rf "$FILES_WF" "$FOLDER_WF" "$OLD_WF"; echo "已移除"; exit 0; fi
EXE="${1:-$(cd "$(dirname "$0")/.." && pwd)/target/release/cert}"
[ -x "$EXE" ] || { echo "找不到可執行檔: $EXE"; exit 1; }
EXE="$(cd "$(dirname "$EXE")" && pwd)/$(basename "$EXE")"

# make_workflow <目的地> <NSSendFileTypes 的 UTI> <serviceInputTypeIdentifier>
make_workflow() {
  local dest="$1" uti="$2" input_id="$3"
  rm -rf "$dest"; mkdir -p "$dest/Contents"
  cat > "$dest/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>NSServices</key><array><dict>
<key>NSBackgroundColorName</key><string>background</string>
<key>NSIconName</key><string>NSActionTemplate</string>
<key>NSMenuItem</key><dict><key>default</key><string>$TITLE</string></dict>
<key>NSMessage</key><string>runWorkflowAsService</string>
<key>NSRequiredContext</key><dict><key>NSApplicationIdentifier</key><string>com.apple.finder</string></dict>
<key>NSSendFileTypes</key><array><string>$uti</string></array>
</dict></array></dict></plist>
PLIST
  cat > "$dest/Contents/document.wflow" <<WFLOW
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>AMApplicationBuild</key><string>523</string>
<key>AMApplicationVersion</key><string>2.10</string>
<key>AMDocumentVersion</key><string>2</string>
<key>actions</key><array><dict><key>action</key><dict>
<key>AMAccepts</key><dict><key>Container</key><string>List</string><key>Optional</key><true/><key>Types</key><array><string>com.apple.cocoa.path</string></array></dict>
<key>AMActionVersion</key><string>2.0.3</string>
<key>AMApplication</key><array><string>Automator</string></array>
<key>AMParameterProperties</key><dict/>
<key>AMProvides</key><dict><key>Container</key><string>List</string><key>Types</key><array><string>com.apple.cocoa.string</string></array></dict>
<key>ActionBundlePath</key><string>/System/Library/Automator/Run Shell Script.action</string>
<key>ActionName</key><string>Run Shell Script</string>
<key>ActionParameters</key><dict>
<key>COMMAND_STRING</key><string>nohup "$EXE" "\$@" >/dev/null 2>&amp;1 &amp;</string>
<key>CheckedForUserDefaultShell</key><true/>
<key>inputMethod</key><integer>1</integer>
<key>shell</key><string>/bin/bash</string>
<key>source</key><string></string>
</dict>
<key>BundleIdentifier</key><string>com.apple.RunShellScript</string>
<key>CFBundleVersion</key><string>2.0.3</string>
<key>Class Name</key><string>RunShellScriptAction</string>
</dict></dict></array>
<key>workflowMetaData</key><dict>
<key>serviceApplicationBundleID</key><string>com.apple.finder</string>
<key>serviceApplicationPath</key><string>/System/Library/CoreServices/Finder.app</string>
<key>serviceInputTypeIdentifier</key><string>$input_id</string>
<key>serviceOutputTypeIdentifier</key><string>com.apple.Automator.nothing</string>
<key>workflowTypeIdentifier</key><string>com.apple.Automator.servicesMenu</string>
</dict></dict></plist>
WFLOW
  plutil -lint "$dest/Contents/Info.plist" "$dest/Contents/document.wflow" >/dev/null
}

mkdir -p "$DIR"
rm -rf "$OLD_WF"
make_workflow "$FILES_WF"  "public.item"   "com.apple.Automator.fileSystemObject"
make_workflow "$FOLDER_WF" "public.folder" "com.apple.Automator.fileSystemObject.folder"
/System/Library/CoreServices/pbs -flush 2>/dev/null || true
/System/Library/CoreServices/pbs -update 2>/dev/null || true
echo "已安裝。在 Finder 對檔案或資料夾按右鍵 → 快速動作 →「${TITLE}」"
echo "(若沒看到: 執行 killall Finder，或到 系統設定 → 鍵盤 → 鍵盤快速鍵 → 服務 → 檔案和資料夾 勾選)"
echo "注意: 同時選取檔案與資料夾時，選單不會出現；請分開選。"
