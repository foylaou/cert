//! 右鍵選單整合：Mac 的 Finder 快速動作、Windows 的檔案總管右鍵選單。
//! 安裝內容都指向「目前正在執行的這個執行檔」，執行檔搬家後需重新安裝。

#[derive(PartialEq, Clone, Copy, Debug)]
pub enum State {
    NotInstalled,
    Installed,
    /// 已安裝，但指向別的路徑（執行檔被搬移或重新編譯到別處）
    Stale,
    Unsupported,
}

fn exe() -> Result<String, String> {
    std::env::current_exe()
        .map_err(|e| e.to_string())?
        .to_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "執行檔路徑含有無法處理的字元".to_string())
}

pub const TITLE: &str = "Cert 加密解密";

// ───────────────────────────── macOS ─────────────────────────────
#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::path::PathBuf;

    fn dir() -> Result<PathBuf, String> {
        dirs::home_dir().map(|h| h.join("Library/Services")).ok_or_else(|| "找不到家目錄".to_string())
    }
    fn names() -> [&'static str; 2] {
        ["Cert 加密解密 (檔案).workflow", "Cert 加密解密 (資料夾).workflow"]
    }
    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }

    fn write_workflow(dest: &std::path::Path, uti: &str, input_id: &str, exe: &str) -> Result<(), String> {
        let io = |e: std::io::Error| e.to_string();
        let _ = std::fs::remove_dir_all(dest);
        std::fs::create_dir_all(dest.join("Contents")).map_err(io)?;
        let info = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>NSServices</key><array><dict>
<key>NSBackgroundColorName</key><string>background</string>
<key>NSIconName</key><string>NSActionTemplate</string>
<key>NSMenuItem</key><dict><key>default</key><string>{TITLE}</string></dict>
<key>NSMessage</key><string>runWorkflowAsService</string>
<key>NSRequiredContext</key><dict><key>NSApplicationIdentifier</key><string>com.apple.finder</string></dict>
<key>NSSendFileTypes</key><array><string>{uti}</string></array>
</dict></array></dict></plist>
"#
        );
        // 先轉義成 shell 可用的雙引號字串，再轉義成 XML
        let shell_exe = exe.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('`', "\\`");
        let cmd = xml_escape(&format!("nohup \"{shell_exe}\" \"$@\" >/dev/null 2>&1 &"));
        let wflow = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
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
<key>COMMAND_STRING</key><string>{cmd}</string>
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
<key>serviceInputTypeIdentifier</key><string>{input_id}</string>
<key>serviceOutputTypeIdentifier</key><string>com.apple.Automator.nothing</string>
<key>workflowTypeIdentifier</key><string>com.apple.Automator.servicesMenu</string>
</dict></dict></plist>
"#
        );
        std::fs::write(dest.join("Contents/Info.plist"), info).map_err(io)?;
        std::fs::write(dest.join("Contents/document.wflow"), wflow).map_err(io)?;
        Ok(())
    }

    fn refresh() {
        let pbs = "/System/Library/CoreServices/pbs";
        let _ = std::process::Command::new(pbs).arg("-flush").output();
        let _ = std::process::Command::new(pbs).arg("-update").output();
    }

    pub fn install() -> Result<String, String> {
        let exe = exe()?;
        let d = dir()?;
        std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        let n = names();
        write_workflow(&d.join(n[0]), "public.item", "com.apple.Automator.fileSystemObject", &exe)?;
        write_workflow(&d.join(n[1]), "public.folder", "com.apple.Automator.fileSystemObject.folder", &exe)?;
        let _ = std::fs::remove_dir_all(d.join("Cert 加密解密.workflow")); // 舊版
        refresh();
        Ok("已安裝。請到「系統設定 → 登入項目與延伸功能 → Finder」確認兩個「Cert 加密解密」已開啟，之後在 Finder 右鍵 → 快速動作。".into())
    }

    pub fn uninstall() -> Result<String, String> {
        let d = dir()?;
        for n in names() {
            let _ = std::fs::remove_dir_all(d.join(n));
        }
        let _ = std::fs::remove_dir_all(d.join("Cert 加密解密.workflow"));
        refresh();
        Ok("已移除".into())
    }

    /// 右鍵選單是否已在「系統設定 → Finder 延伸功能」中啟用（讀取 pbs 的設定；讀不到回傳 None）
    pub fn enabled() -> Option<bool> {
        let out = std::process::Command::new("defaults").args(["read", "pbs", "NSServicesStatus"]).output().ok()?;
        if !out.status.success() {
            return Some(false);
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        // defaults 會把非 ASCII 字元輸出成 \Uxxxx
        let key: String = TITLE
            .chars()
            .map(|c| if c.is_ascii() { c.to_string() } else { format!("\\U{:04x}", c as u32) })
            .collect();
        let mut found = false;
        let mut in_block = false;
        for line in text.lines() {
            if line.contains(&key) && line.contains("runWorkflowAsService") {
                found = true;
                in_block = true;
                continue;
            }
            if in_block && line.contains("ContextMenu") {
                return Some(line.contains("= 1"));
            }
            if in_block && line.starts_with("    \"") {
                in_block = false;
            }
        }
        // 完全沒有紀錄 = 使用者還沒在系統設定開啟過
        let _ = found;
        Some(false)
    }

    pub fn state() -> State {
        let Ok(d) = dir() else { return State::Unsupported };
        let Ok(exe) = exe() else { return State::Unsupported };
        let present: Vec<bool> = names().iter().map(|n| d.join(n).join("Contents/document.wflow").exists()).collect();
        if !present.iter().any(|p| *p) {
            return State::NotInstalled;
        }
        let ok = names().iter().all(|n| {
            std::fs::read_to_string(d.join(n).join("Contents/document.wflow"))
                .map(|t| t.contains(&xml_escape(&exe.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('`', "\\`"))))
                .unwrap_or(false)
        });
        if ok { State::Installed } else { State::Stale }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn generated_workflow_is_valid_plist_even_with_odd_paths() {
            let base = std::env::temp_dir().join("cert_wf_test");
            let _ = std::fs::remove_dir_all(&base);
            let odd = r#"/Applications/My "Apps" & <Tools>/cert"#;
            for (uti, id) in [("public.item", "com.apple.Automator.fileSystemObject"), ("public.folder", "com.apple.Automator.fileSystemObject.folder")] {
                let dest = base.join(format!("{uti}.workflow"));
                write_workflow(&dest, uti, id, odd).unwrap();
                for f in ["Info.plist", "document.wflow"] {
                    let st = std::process::Command::new("plutil").arg("-lint").arg(dest.join("Contents").join(f)).output().unwrap();
                    assert!(st.status.success(), "{f}: {}", String::from_utf8_lossy(&st.stdout));
                }
                let t = std::fs::read_to_string(dest.join("Contents/Info.plist")).unwrap();
                assert!(t.contains(uti));
            }
        }
    }

    /// 開啟「Finder 延伸功能」設定頁，讓使用者打開開關
    pub fn open_system_settings() {
        let _ = std::process::Command::new("open")
            .arg("x-apple.systempreferences:com.apple.ExtensionsPreferences")
            .spawn();
    }
}

// ──────────────────────────── Windows ────────────────────────────
#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const KEYS: [&str; 2] = [
        r"HKCU\Software\Classes\*\shell\CertCrypt",
        r"HKCU\Software\Classes\Directory\shell\CertCrypt",
    ];

    fn reg(args: &[&str]) -> Result<String, String> {
        let out = Command::new("reg")
            .args(args)
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    pub fn install() -> Result<String, String> {
        let exe = exe()?;
        for k in KEYS {
            reg(&["add", k, "/ve", "/d", "用 Cert 加密/解密", "/f"])?;
            reg(&["add", k, "/v", "Icon", "/d", &format!("\"{exe}\""), "/f"])?;
            reg(&["add", k, "/v", "MultiSelectModel", "/d", "Player", "/f"])?;
            reg(&["add", &format!(r"{k}\command"), "/ve", "/d", &format!("\"{exe}\" \"%1\""), "/f"])?;
        }
        Ok("已安裝。右鍵檔案或資料夾即可看到（Win11 在「顯示更多選項」裡）。".into())
    }

    pub fn uninstall() -> Result<String, String> {
        for k in KEYS {
            let _ = reg(&["delete", k, "/f"]);
        }
        Ok("已移除".into())
    }

    pub fn state() -> State {
        let Ok(exe) = exe() else { return State::Unsupported };
        let mut found = 0;
        let mut ok = 0;
        for k in KEYS {
            if let Ok(out) = reg(&["query", &format!(r"{k}\command"), "/ve"]) {
                found += 1;
                if out.contains(&exe) {
                    ok += 1;
                }
            }
        }
        match (found, ok) {
            (0, _) => State::NotInstalled,
            (f, o) if f == KEYS.len() && o == f => State::Installed,
            _ => State::Stale,
        }
    }

    pub fn open_system_settings() {}

    pub fn enabled() -> Option<bool> {
        Some(true)
    }
}

// ───────────────────────────── 其他 ──────────────────────────────
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod imp {
    use super::*;
    pub fn install() -> Result<String, String> {
        Err("此系統尚未支援".into())
    }
    pub fn uninstall() -> Result<String, String> {
        Err("此系統尚未支援".into())
    }
    pub fn state() -> State {
        State::Unsupported
    }
    pub fn open_system_settings() {}
    pub fn enabled() -> Option<bool> {
        None
    }
}

pub use imp::{enabled, install, open_system_settings, state, uninstall};
