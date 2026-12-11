#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod creds;
mod crypto;
mod shell_integration;

use eframe::egui;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// 內建的預設更新來源。可在編譯時用環境變數覆蓋：CERT_UPDATE_URL=https://... cargo build --release
const DEFAULT_UPDATE_URL: &str = match option_env!("CERT_UPDATE_URL") {
    Some(u) => u,
    None => "",
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Encrypt,
    Decrypt,
}

#[derive(Clone)]
struct Item {
    path: PathBuf,
    /// 資料夾成員：相對於資料夾上層的路徑（第一段為資料夾名稱）；單一檔案則為 None
    rel: Option<PathBuf>,
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<Item>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let Ok(ft) = e.file_type() else { continue };
        let p = e.path();
        if ft.is_symlink() {
            continue;
        } else if ft.is_dir() {
            walk(&p, base, out);
        } else if ft.is_file() {
            let rel = p.strip_prefix(base).unwrap_or(&p).to_path_buf();
            out.push(Item { path: p, rel: Some(rel) });
        }
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Main,
    Settings,
}

#[derive(Serialize, Deserialize)]
struct Settings {
    #[serde(default = "default_url")]
    update_url: String,
    #[serde(default)]
    use_default_pw: bool,
    /// 加密成功後刪除原始檔
    #[serde(default)]
    delete_original: bool,
    /// 刪除原始檔前不再詢問
    #[serde(default)]
    delete_no_ask: bool,
    /// 解密時覆蓋已存在的輸出檔
    #[serde(default)]
    overwrite_output: bool,
    /// 覆蓋前不再詢問
    #[serde(default)]
    overwrite_no_ask: bool,
}

fn default_url() -> String {
    DEFAULT_UPDATE_URL.to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            update_url: default_url(),
            use_default_pw: false,
            delete_original: false,
            delete_no_ask: false,
            overwrite_output: false,
            overwrite_no_ask: false,
        }
    }
}

fn settings_path() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("cert").join("settings.json"))
}

fn load_settings() -> Settings {
    settings_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_settings(s: &Settings) {
    if let Some(p) = settings_path() {
        let _ = std::fs::create_dir_all(p.parent().unwrap());
        let _ = std::fs::write(p, serde_json::to_string_pretty(s).unwrap_or_default());
    }
}

fn entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new("cert-file-encryptor", "default-password").map_err(|e| e.to_string())
}

fn get_default_pw() -> Option<Zeroizing<String>> {
    entry().ok()?.get_password().ok().filter(|p| !p.is_empty()).map(Zeroizing::new)
}

fn parse_ver(v: &str) -> Vec<u64> {
    v.trim().trim_start_matches('v').split('.').map(|x| x.parse().unwrap_or(0)).collect()
}

/// 更新來源需回傳 JSON: {"version": "1.2.0", "url": "下載頁網址"}
fn check_update(url: &str) -> Result<String, String> {
    let body = ureq::get(url)
        .call()
        .map_err(|e| format!("無法連線: {e}"))?
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|_| "更新來源格式錯誤".to_string())?;
    let latest = v["version"].as_str().ok_or("更新來源缺少 version")?;
    if parse_ver(latest) > parse_ver(VERSION) {
        let dl = v["url"].as_str().unwrap_or("");
        Ok(format!("有新版本 {latest}\n{dl}"))
    } else {
        Ok("目前已是最新版本".to_string())
    }
}

enum Msg {
    One(PathBuf, Result<(PathBuf, String), String>),
    Finished,
}

struct App {
    shell_state: shell_integration::State,
    shell_msg: (bool, String),
    tab: Tab,
    settings: Settings,
    has_default_pw: bool,
    new_default: String,
    new_default2: String,
    show_new: bool,
    settings_msg: (bool, String),
    update_msg: Option<String>,
    update_rx: Option<mpsc::Receiver<Result<String, String>>>,
    mode: Mode,
    files: Vec<Item>,
    out_dir: Option<PathBuf>,
    password: String,
    confirm: String,
    show_pw: bool,
    log: Vec<(bool, String)>,
    progress: Arc<AtomicU64>,
    total: u64,
    rx: Option<mpsc::Receiver<Msg>>,
}

fn output_path(mode: Mode, item: &Item, out_dir: &Option<PathBuf>) -> PathBuf {
    let src = &item.path;
    let name = src.file_name().unwrap_or_default().to_string_lossy().to_string();
    let new_name = match mode {
        Mode::Encrypt => format!("{name}.cert"),
        Mode::Decrypt => match name.strip_suffix(".cert") {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => format!("{name}.decrypted"),
        },
    };
    let Some(rel) = &item.rel else {
        return match out_dir {
            Some(d) => d.join(new_name),
            None => src.with_file_name(new_name),
        };
    };
    let mut comps = rel.components();
    let top = comps.next().map(|c| c.as_os_str().to_string_lossy().to_string()).unwrap_or_default();
    let sub: PathBuf = comps.collect();
    let sub_dir = sub.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let top_dir = match out_dir {
        Some(d) => d.join(&top),
        None => {
            let suffix = if mode == Mode::Encrypt { "_encrypted" } else { "_decrypted" };
            // 解密時去掉上一輪加密留下的 _encrypted，避免變成 xxx_encrypted_decrypted
            let top = if mode == Mode::Decrypt {
                top.strip_suffix("_encrypted").filter(|t| !t.is_empty()).unwrap_or(&top).to_string()
            } else {
                top.clone()
            };
            // 來源資料夾的上層 = 檔案路徑往上退 rel 的層數
            let mut root = src.clone();
            for _ in 0..rel.components().count() {
                root.pop();
            }
            root.join(format!("{top}{suffix}"))
        }
    };
    top_dir.join(sub_dir).join(new_name)
}

impl App {
    fn new(cc: &eframe::CreationContext) -> Self {
        load_cjk_font(&cc.egui_ctx);
        let mut app = Self::blank();
        // 右鍵選單傳入的檔案或資料夾
        let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
        app.add_files(args);
        // 全部都是 .cert 檔就自動切到解密
        if !app.files.is_empty() && app.files.iter().all(|f| f.path.extension().is_some_and(|e| e == "cert")) {
            app.mode = Mode::Decrypt;
        }
        app
    }

    fn blank() -> Self {
        let settings = load_settings();
        Self {
            shell_state: shell_integration::state(),
            shell_msg: (false, String::new()),
            tab: Tab::Main,
            has_default_pw: get_default_pw().is_some(),
            settings,
            new_default: String::new(),
            new_default2: String::new(),
            show_new: false,
            settings_msg: (false, String::new()),
            update_msg: None,
            update_rx: None,
            mode: Mode::Encrypt,
            files: vec![],
            out_dir: None,
            password: String::new(),
            confirm: String::new(),
            show_pw: false,
            log: vec![],
            progress: Arc::new(AtomicU64::new(0)),
            total: 0,
            rx: None,
        }
    }

    fn use_default(&self) -> bool {
        self.settings.use_default_pw && self.has_default_pw
    }

    fn add_files(&mut self, new: impl IntoIterator<Item = PathBuf>) {
        for p in new {
            let mut items = vec![];
            if p.is_dir() {
                if let Some(parent) = p.parent() {
                    walk(&p, parent, &mut items);
                }
            } else if p.is_file() {
                items.push(Item { path: p, rel: None });
            }
            for it in items {
                if !self.files.iter().any(|f| f.path == it.path) {
                    self.files.push(it);
                }
            }
        }
    }

    fn ask(title: &str, text: String) -> rfd::MessageDialogResult {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Warning)
            .set_title(title)
            .set_description(text)
            .set_buttons(rfd::MessageButtons::YesNoCancel)
            .show()
    }

    fn start(&mut self) {
        let files = self.files.clone();
        let mut delete_src = false;
        let mut overwrite = false;

        if self.mode == Mode::Encrypt && self.settings.delete_original {
            if self.settings.delete_no_ask {
                delete_src = true;
            } else {
                match Self::ask(
                    "刪除原始檔案？",
                    format!(
                        "加密成功後將永久刪除 {} 個原始檔案（不會進資源回收筒）。\n\n是：加密並刪除原檔\n否：只加密，保留原檔\n取消：中止",
                        files.len()
                    ),
                ) {
                    rfd::MessageDialogResult::Yes => delete_src = true,
                    rfd::MessageDialogResult::No => {}
                    _ => return,
                }
            }
        }
        if self.mode == Mode::Decrypt && self.settings.overwrite_output {
            if self.settings.overwrite_no_ask {
                overwrite = true;
            } else {
                let n = files
                    .iter()
                    .filter(|f| output_path(Mode::Decrypt, f, &self.out_dir).exists())
                    .count();
                if n == 0 {
                    overwrite = true;
                } else {
                    match Self::ask(
                        "覆蓋已存在的檔案？",
                        format!(
                            "有 {n} 個輸出檔已存在。\n\n是：覆蓋\n否：略過已存在的檔案\n取消：中止"
                        ),
                    ) {
                        rfd::MessageDialogResult::Yes => overwrite = true,
                        rfd::MessageDialogResult::No => {}
                        _ => return,
                    }
                }
            }
        }
        self.total = files
            .iter()
            .map(|f| std::fs::metadata(&f.path).map(|m| m.len()).unwrap_or(0))
            .sum();
        self.progress.store(0, Ordering::Relaxed);
        self.log.clear();
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let pw = if self.use_default() {
            match get_default_pw() {
                Some(p) => p.to_string(),
                None => {
                    self.rx = None;
                    self.log.push((true, "讀取預設密碼失敗，請到設定重新設定".into()));
                    return;
                }
            }
        } else {
            std::mem::take(&mut self.password)
        };
        self.confirm.clear();
        let (mode, out_dir, progress) = (self.mode, self.out_dir.clone(), self.progress.clone());
        std::thread::spawn(move || {
            for item in files {
                let label = item.rel.clone().unwrap_or_else(|| item.path.clone());
                let r = process_one(mode, &item, &out_dir, &pw, &progress, delete_src, overwrite);
                let _ = tx.send(Msg::One(label, r));
            }
            let _ = tx.send(Msg::Finished);
        });
    }
}

/// 處理單一檔案。回傳 (輸出路徑, 附註)。
fn process_one(
    mode: Mode,
    item: &Item,
    out_dir: &Option<PathBuf>,
    pw: &str,
    progress: &AtomicU64,
    delete_src: bool,
    overwrite: bool,
) -> Result<(PathBuf, String), String> {
    let src = &item.path;
    let dst = output_path(mode, item, out_dir);
    if &dst == src {
        return Err("輸出檔不能與來源檔相同".into());
    }
    if dst.exists() && !(mode == Mode::Decrypt && overwrite) {
        return Err("輸出檔已存在，已略過".into());
    }
    if let Some(Err(e)) = dst.parent().map(std::fs::create_dir_all) {
        return Err(format!("無法建立資料夾: {e}"));
    }
    // 先寫到暫存檔，成功才取代目標；失敗時不會弄壞原本已存在的檔案
    let mut tmp_name = dst.clone().into_os_string();
    tmp_name.push(".partial");
    let tmp = PathBuf::from(tmp_name);
    match mode {
        Mode::Encrypt => crypto::encrypt(src, &tmp, pw, progress),
        Mode::Decrypt => crypto::decrypt(src, &tmp, pw, progress),
    }?;
    std::fs::rename(&tmp, &dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("無法寫入輸出檔: {e}")
    })?;
    let mut note = String::new();
    if delete_src && mode == Mode::Encrypt {
        // 只有輸出檔確實存在且不是空的才刪除原檔
        if std::fs::metadata(&dst).map(|m| m.len() > 0).unwrap_or(false) {
            note = match std::fs::remove_file(src) {
                Ok(_) => "（已刪除原檔）".into(),
                Err(e) => format!("（原檔刪除失敗: {e}）"),
            };
        }
    }
    Ok((dst, note))
}

impl App {
    fn settings_ui(&mut self, ui: &mut egui::Ui) {
        ui.strong("預設密碼");
        ui.weak("儲存在系統鑰匙圈（Mac 鑰匙圈 / Windows 憑證管理員），不會寫成明文檔。初始為空，請自行設定。");
        ui.label(if self.has_default_pw { "狀態：已設定" } else { "狀態：未設定" });
        ui.horizontal(|ui| {
            ui.label("新密碼");
            ui.add(egui::TextEdit::singleline(&mut self.new_default).password(!self.show_new));
        });
        ui.horizontal(|ui| {
            ui.label("確認　");
            ui.add(egui::TextEdit::singleline(&mut self.new_default2).password(!self.show_new));
        });
        ui.checkbox(&mut self.show_new, "顯示密碼");
        ui.horizontal(|ui| {
            if ui.button("儲存預設密碼").clicked() {
                self.settings_msg = if self.new_default.is_empty() {
                    (true, "密碼不可為空".into())
                } else if self.new_default != self.new_default2 {
                    (true, "兩次密碼不一致".into())
                } else {
                    match entry().and_then(|e| e.set_password(&self.new_default).map_err(|e| e.to_string())) {
                        Ok(_) => {
                            self.has_default_pw = true;
                            self.settings.use_default_pw = true;
                            save_settings(&self.settings);
                            self.new_default.clear();
                            self.new_default2.clear();
                            (false, "已儲存預設密碼，主畫面已啟用快速模式".into())
                        }
                        Err(e) => (true, format!("儲存失敗: {e}")),
                    }
                };
            }
            if ui.add_enabled(self.has_default_pw, egui::Button::new("清除預設密碼")).clicked() {
                if let Ok(e) = entry() {
                    let _ = e.delete_credential();
                }
                self.has_default_pw = false;
                self.settings.use_default_pw = false;
                save_settings(&self.settings);
                self.settings_msg = (false, "已清除預設密碼".into());
            }
        });
        if !self.settings_msg.1.is_empty() {
            let c = if self.settings_msg.0 { egui::Color32::LIGHT_RED } else { egui::Color32::LIGHT_GREEN };
            ui.colored_label(c, &self.settings_msg.1);
        }
        ui.weak("注意：換掉預設密碼後，用舊密碼加密的檔案要輸入舊密碼才能解開。");

        ui.add_space(12.0);
        ui.separator();
        ui.strong("檔案處理");
        let mut changed = false;
        changed |= ui.checkbox(&mut self.settings.delete_original, "加密後刪除原始檔案").changed();
        ui.add_enabled_ui(self.settings.delete_original, |ui| {
            ui.indent("del", |ui| {
                changed |= ui.checkbox(&mut self.settings.delete_no_ask, "直接刪除，不再詢問").changed();
            });
        });
        if self.settings.delete_original && self.settings.delete_no_ask {
            ui.colored_label(egui::Color32::LIGHT_RED, "⚠ 原檔會被永久刪除（不進資源回收筒），忘記密碼就無法復原");
        }
        changed |= ui.checkbox(&mut self.settings.overwrite_output, "解密時覆蓋已存在的檔案").changed();
        ui.add_enabled_ui(self.settings.overwrite_output, |ui| {
            ui.indent("ovw", |ui| {
                changed |= ui.checkbox(&mut self.settings.overwrite_no_ask, "直接覆蓋，不再詢問").changed();
            });
        });
        if self.settings.overwrite_output && self.settings.overwrite_no_ask {
            ui.colored_label(egui::Color32::LIGHT_RED, "⚠ 已存在的同名檔案會被直接取代");
        }
        ui.weak("預設全部關閉。勾選後仍會先詢問，除非再勾「不再詢問」。");
        if changed {
            save_settings(&self.settings);
        }

        ui.add_space(12.0);
        ui.separator();
        ui.strong("右鍵選單整合");
        use shell_integration::State;
        ui.label(match self.shell_state {
            State::Installed => "狀態：已安裝",
            State::NotInstalled => "狀態：未安裝",
            State::Stale => "狀態：已安裝，但指向其他位置（程式被移動過），請重新安裝",
            State::Unsupported => "此系統不支援",
        });
        if self.shell_state != State::Unsupported {
            ui.horizontal(|ui| {
                let label = if self.shell_state == State::NotInstalled { "一鍵安裝右鍵選單" } else { "重新安裝" };
                if ui.button(label).clicked() {
                    self.shell_msg = match shell_integration::install() {
                        Ok(m) => (false, m),
                        Err(e) => (true, format!("安裝失敗: {e}")),
                    };
                    self.shell_state = shell_integration::state();
                }
                if ui
                    .add_enabled(self.shell_state != State::NotInstalled, egui::Button::new("移除"))
                    .clicked()
                {
                    self.shell_msg = match shell_integration::uninstall() {
                        Ok(m) => (false, m),
                        Err(e) => (true, format!("移除失敗: {e}")),
                    };
                    self.shell_state = shell_integration::state();
                }
                if cfg!(target_os = "macos") && ui.button("開啟系統延伸功能設定").clicked() {
                    shell_integration::open_system_settings();
                }
            });
            if !self.shell_msg.1.is_empty() {
                let c = if self.shell_msg.0 { egui::Color32::LIGHT_RED } else { egui::Color32::LIGHT_GREEN };
                ui.colored_label(c, &self.shell_msg.1);
            }
            ui.weak("選單會指向目前這個程式的位置；搬移程式後請重新安裝。");
        }

        ui.add_space(12.0);
        ui.separator();
        ui.strong("版本與更新");
        ui.label(format!("目前版本：{VERSION}"));
        ui.horizontal(|ui| {
            ui.label("更新來源網址");
            if ui.text_edit_singleline(&mut self.settings.update_url).lost_focus() {
                save_settings(&self.settings);
            }
        });
        ui.horizontal(|ui| {
            if ui.small_button("恢復內建預設").clicked() {
                self.settings.update_url = default_url();
                save_settings(&self.settings);
            }
            if DEFAULT_UPDATE_URL.is_empty() {
                ui.weak("（此版本尚未內建更新網址）");
            }
        });
        ui.weak("網址需回傳 JSON：{\"version\": \"1.2.0\", \"url\": \"下載頁網址\"}");
        let checking = self.update_rx.is_some();
        if ui
            .add_enabled(!checking && !self.settings.update_url.trim().is_empty(), egui::Button::new("檢查更新"))
            .clicked()
        {
            let url = self.settings.update_url.trim().to_string();
            let (tx, rx) = mpsc::channel();
            self.update_rx = Some(rx);
            self.update_msg = Some("檢查中…".into());
            std::thread::spawn(move || {
                let _ = tx.send(check_update(&url));
            });
        }
        if let Some(m) = &self.update_msg {
            ui.label(m);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let mut finished = false;
        if let Some(rx) = &self.rx {
            while let Ok(m) = rx.try_recv() {
                match m {
                    Msg::One(src, r) => {
                        let name = if src.is_relative() {
                            src.display().to_string()
                        } else {
                            src.file_name().unwrap_or_default().to_string_lossy().to_string()
                        };
                        match r {
                            Ok((_, note)) => self.log.push((false, format!("✔ {name}{note}"))),
                            Err(e) => self.log.push((true, format!("✘ {name}：{e}"))),
                        }
                    }
                    Msg::Finished => finished = true,
                }
            }
            ui.ctx().request_repaint();
        }
        if finished {
            self.rx = None;
            let ok = self.log.iter().filter(|l| !l.0).count();
            let bad = self.log.len() - ok;
            self.log.push((bad > 0, format!("完成：成功 {ok}，失敗 {bad}")));
        }
        let busy = self.rx.is_some();

        if !busy {
            let dropped: Vec<PathBuf> = ui.ctx().input(|i| {
                i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect()
            });
            self.add_files(dropped);
        }

        if let Some(rx) = &self.update_rx {
            if let Ok(r) = rx.try_recv() {
                self.update_msg = Some(r.unwrap_or_else(|e| e));
                self.update_rx = None;
            } else {
                ui.ctx().request_repaint();
            }
        }

        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("批量檔案加密工具");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Main, "加密 / 解密");
                ui.selectable_value(&mut self.tab, Tab::Settings, "設定");
            });
            ui.separator();
            if self.tab == Tab::Settings {
                self.settings_ui(ui);
                return;
            }
            ui.add_enabled_ui(!busy, |ui| {
                let prev_mode = self.mode;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.mode, Mode::Encrypt, "加密");
                    ui.selectable_value(&mut self.mode, Mode::Decrypt, "解密");
                });
                if self.mode != prev_mode {
                    self.log.clear(); // 切換模式時清掉上一輪的結果
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("加入檔案…").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_files() {
                            self.add_files(p);
                        }
                    }
                    if ui.button("加入資料夾…").clicked() {
                        if let Some(d) = rfd::FileDialog::new().pick_folder() {
                            self.add_files([d]);
                        }
                    }
                    if ui.button("清空清單").clicked() {
                        self.files.clear();
                    }
                    ui.weak("也可以直接把檔案拖曳進來");
                });
                egui::ScrollArea::vertical().max_height(140.0).id_salt("files").show(ui, |ui| {
                    let mut remove = None;
                    for (i, f) in self.files.iter().enumerate() {
                        ui.horizontal(|ui| {
                            if ui.small_button("✕").clicked() {
                                remove = Some(i);
                            }
                            ui.label(f.path.display().to_string());
                        });
                    }
                    if let Some(i) = remove {
                        self.files.remove(i);
                    }
                    if self.files.is_empty() {
                        ui.weak("尚未加入檔案");
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("輸出資料夾…").clicked() {
                        if let Some(d) = rfd::FileDialog::new().pick_folder() {
                            self.out_dir = Some(d);
                        }
                    }
                    match &self.out_dir {
                        Some(d) => {
                            ui.label(d.display().to_string());
                            if ui.small_button("改回原資料夾").clicked() {
                                self.out_dir = None;
                            }
                        }
                        None => {
                            ui.weak("與原檔案同一個資料夾");
                        }
                    }
                });
                ui.add_space(8.0);
                if self.has_default_pw {
                    if ui.checkbox(&mut self.settings.use_default_pw, "使用預設密碼（快速模式）").changed() {
                        save_settings(&self.settings);
                    }
                }
                let quick = self.use_default();
                ui.add_enabled_ui(!quick, |ui| {
                ui.horizontal(|ui| {
                    ui.label("密碼");
                    ui.add(egui::TextEdit::singleline(&mut self.password).password(!self.show_pw));
                });
                if self.mode == Mode::Encrypt {
                    ui.horizontal(|ui| {
                        ui.label("確認");
                        ui.add(egui::TextEdit::singleline(&mut self.confirm).password(!self.show_pw));
                    });
                }
                ui.checkbox(&mut self.show_pw, "顯示密碼");
                });
                ui.add_space(8.0);

                let problem = if self.files.is_empty() {
                    Some("請先加入檔案")
                } else if quick {
                    None
                } else if self.password.is_empty() {
                    Some("請輸入密碼")
                } else if self.mode == Mode::Encrypt && self.password != self.confirm {
                    Some("兩次密碼不一致")
                } else {
                    None
                };
                let label = if self.mode == Mode::Encrypt { "開始加密" } else { "開始解密" };
                if ui.add_enabled(problem.is_none(), egui::Button::new(label)).clicked() {
                    self.start();
                }
                if let Some(p) = problem {
                    ui.weak(p);
                }
            });
            if busy {
                let done = self.progress.load(Ordering::Relaxed) as f32;
                let frac = if self.total > 0 { done / self.total as f32 } else { 0.0 };
                ui.add(egui::ProgressBar::new(frac.min(1.0)).show_percentage());
            }
            ui.add_space(4.0);
            egui::ScrollArea::vertical().max_height(120.0).id_salt("log").show(ui, |ui| {
                for (bad, line) in &self.log {
                    let c = if *bad { egui::Color32::LIGHT_RED } else { egui::Color32::LIGHT_GREEN };
                    ui.colored_label(c, line);
                }
            });
            ui.add_space(4.0);
            ui.weak("忘記密碼將無法復原檔案。");
        });
    }
}

fn load_cjk_font(ctx: &egui::Context) {
    let candidates = [
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
        r"C:\Windows\Fonts\msjh.ttc",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\mingliu.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert("cjk".into(), Arc::new(egui::FontData::from_owned(bytes)));
            for fam in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts.families.entry(fam).or_default().push("cjk".into());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

fn main() -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([560.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native("批量檔案加密工具", opts, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_paths() {
        let d = std::env::temp_dir().join("cert_walk/proj");
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("a.txt"), "1").unwrap();
        std::fs::write(d.join("sub/b.txt"), "2").unwrap();
        let mut app_files = vec![];
        walk(&d, d.parent().unwrap(), &mut app_files);
        assert_eq!(app_files.len(), 2);
        let b = app_files.iter().find(|i| i.path.ends_with("sub/b.txt")).unwrap();
        let base = d.parent().unwrap();
        assert_eq!(output_path(Mode::Encrypt, b, &None), base.join("proj_encrypted/sub/b.txt.cert"));
        let out = Some(PathBuf::from("/o"));
        assert_eq!(output_path(Mode::Encrypt, b, &out), PathBuf::from("/o/proj/sub/b.txt.cert"));
        // 解密：proj_encrypted -> proj_decrypted（不是 proj_encrypted_decrypted）
        let enc = Item {
            path: base.join("proj_encrypted/sub/b.txt.cert"),
            rel: Some(PathBuf::from("proj_encrypted/sub/b.txt.cert")),
        };
        assert_eq!(output_path(Mode::Decrypt, &enc, &None), base.join("proj_decrypted/sub/b.txt"));
        let plain = Item { path: base.join("data/a.txt.cert"), rel: Some(PathBuf::from("data/a.txt.cert")) };
        assert_eq!(output_path(Mode::Decrypt, &plain, &None), base.join("data_decrypted/a.txt"));
        let a = app_files.iter().find(|i| i.path.ends_with("a.txt")).unwrap();
        assert_eq!(output_path(Mode::Encrypt, a, &None), base.join("proj_encrypted/a.txt.cert"));
    }
}

#[cfg(test)]
mod tests2 {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(parse_ver("1.2.0") > parse_ver("0.1.0"));
        assert!(parse_ver("v0.10.0") > parse_ver("0.9.9"));
        assert!(!(parse_ver("0.1.0") > parse_ver("0.1.0")));
    }

    #[test]
    fn keychain_roundtrip() {
        let e = keyring::Entry::new("cert-file-encryptor-test", "t").unwrap();
        e.set_password("abc").unwrap();
        assert_eq!(e.get_password().unwrap(), "abc");
        e.delete_credential().unwrap();
        assert!(e.get_password().is_err());
    }
}

#[cfg(test)]
mod tests3 {
    use super::*;

    fn setup(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cert_proc_{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn item(p: &Path) -> Item {
        Item { path: p.to_path_buf(), rel: None }
    }

    #[test]
    fn delete_original_only_when_enabled() {
        let d = setup("del");
        let f = d.join("a.txt");
        std::fs::write(&f, "secret").unwrap();
        let p = AtomicU64::new(0);
        process_one(Mode::Encrypt, &item(&f), &None, "pw", &p, false, false).unwrap();
        assert!(f.exists(), "未啟用時不可刪除原檔");
        std::fs::remove_file(d.join("a.txt.cert")).unwrap();
        let (_, note) = process_one(Mode::Encrypt, &item(&f), &None, "pw", &p, true, false).unwrap();
        assert!(!f.exists() && d.join("a.txt.cert").exists());
        assert!(note.contains("已刪除"));
    }

    #[test]
    fn failed_encrypt_keeps_original() {
        let d = setup("failenc");
        let f = d.join("a.txt");
        std::fs::write(&f, "x").unwrap();
        std::fs::write(d.join("a.txt.cert"), "old").unwrap(); // 目標已存在 → 略過
        let p = AtomicU64::new(0);
        assert!(process_one(Mode::Encrypt, &item(&f), &None, "pw", &p, true, false).is_err());
        assert!(f.exists(), "失敗時不可刪除原檔");
    }

    #[test]
    fn overwrite_and_wrong_password_safety() {
        let d = setup("ovw");
        let f = d.join("a.txt");
        std::fs::write(&f, "new content").unwrap();
        let p = AtomicU64::new(0);
        process_one(Mode::Encrypt, &item(&f), &None, "pw", &p, false, false).unwrap();
        let enc = d.join("a.txt.cert");
        std::fs::write(&f, "existing file").unwrap();
        // 未啟用覆蓋：略過，內容不變
        assert!(process_one(Mode::Decrypt, &item(&enc), &None, "pw", &p, false, false).is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "existing file");
        // 啟用覆蓋但密碼錯：失敗，原本的檔案必須完好、不留暫存檔
        assert!(process_one(Mode::Decrypt, &item(&enc), &None, "bad", &p, false, true).is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "existing file");
        assert!(!d.join("a.txt.partial").exists());
        // 啟用覆蓋且密碼對：被取代
        process_one(Mode::Decrypt, &item(&enc), &None, "pw", &p, false, true).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "new content");
    }
}
