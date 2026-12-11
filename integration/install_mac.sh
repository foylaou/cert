#!/bin/bash
# 安裝 Finder 右鍵「快速動作」：用 Cert 加密/解密
# 用法: ./install_mac.sh /path/to/cert    (預設使用 ../target/release/cert)
# 解除安裝: ./install_mac.sh --uninstall
set -e
DEST="$HOME/Library/Services/Cert 加密解密.workflow"
if [ "$1" = "--uninstall" ]; then rm -rf "$DEST"; echo "已移除"; exit 0; fi
EXE="${1:-$(cd "$(dirname "$0")/.." && pwd)/target/release/cert}"
[ -x "$EXE" ] || { echo "找不到可執行檔: $EXE"; exit 1; }
EXE="$(cd "$(dirname "$EXE")" && pwd)/$(basename "$EXE")"

rm -rf "$DEST"; mkdir -p "$DEST/Contents"
cat > "$DEST/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>NSServices</key><array><dict>
<key>NSMenuItem</key><dict><key>default</key><string>Cert 加密解密</string></dict>
<key>NSMessage</key><string>runWorkflowAsService</string>
<key>NSRequiredContext</key><dict><key>NSApplicationIdentifier</key><string>com.apple.finder</string></dict>
<key>NSSendFileTypes</key><array><string>public.item</string></array>
</dict></array></dict></plist>
PLIST
cat > "$DEST/Contents/document.wflow" <<WFLOW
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
<key>serviceInputTypeIdentifier</key><string>com.apple.Automator.fileSystemObject</string>
<key>serviceApplicationBundleID</key><string>com.apple.finder</string>
<key>workflowTypeIdentifier</key><string>com.apple.Automator.servicesMenu</string>
</dict></dict></plist>
WFLOW
plutil -lint "$DEST/Contents/Info.plist" "$DEST/Contents/document.wflow"
/System/Library/CoreServices/pbs -update 2>/dev/null || true
echo "已安裝。在 Finder 對檔案按右鍵 → 快速動作 →「Cert 加密解密」"
echo "(若沒看到: 系統設定 → 鍵盤 → 鍵盤快速鍵 → 服務 → 檔案和資料夾，勾選它)"
