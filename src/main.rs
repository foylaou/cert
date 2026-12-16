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
    /// 已看過（或處理過）首次開啟的右鍵選單提示
    #[serde(default)]
    shell_prompt_done: bool,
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
            shell_prompt_done: false,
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
    One(usize, PathBuf, Result<(PathBuf, String), String>),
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
    step: Step,
    size_cache: std::collections::HashMap<PathBuf, u64>,
    failed_idx: Vec<usize>,
    shell_enabled: Option<bool>,
    prompt: Option<Prompt>,
    was_focused: bool,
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
    // 沒指定輸出資料夾：一律就地輸出在來源檔旁邊（資料夾內的檔案也是），不另建新資料夾
    let Some(dir) = out_dir else {
        return src.with_file_name(new_name);
    };
    // 指定輸出資料夾：資料夾成員保留「資料夾名稱/子資料夾」的結構
    let Some(rel) = &item.rel else {
        return dir.join(new_name);
    };
    let mut comps = rel.components();
    let top = comps.next().map(|c| c.as_os_str().to_string_lossy().to_string()).unwrap_or_default();
    let sub: PathBuf = comps.collect();
    let sub_dir = sub.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    dir.join(&top).join(sub_dir).join(new_name)
}

impl App {
    fn new(cc: &eframe::CreationContext) -> Self {
        load_cjk_font(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx);
        let mut app = Self::blank();
        // 右鍵選單傳入的檔案或資料夾
        let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
        let had_args = !args.is_empty();
        app.add_files(args);
        if !had_args && !app.settings.shell_prompt_done && app.shell_state == shell_integration::State::NotInstalled {
            app.prompt = Some(Prompt::Install);
        }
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
            step: Step::Files,
            size_cache: Default::default(),
            failed_idx: vec![],
            shell_enabled: shell_integration::enabled(),
            prompt: None,
            was_focused: true,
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
                    let sz = std::fs::metadata(&it.path).map(|m| m.len()).unwrap_or(0);
                    self.size_cache.insert(it.path.clone(), sz);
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
        self.failed_idx.clear();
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
            for (idx, item) in files.into_iter().enumerate() {
                let label = item.rel.clone().unwrap_or_else(|| item.path.clone());
                let r = process_one(mode, &item, &out_dir, &pw, &progress, delete_src, overwrite);
                let _ = tx.send(Msg::One(idx, label, r));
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

// ───────────────────────── 介面（依 Figma 設計稿：精靈式流程）─────────────────────────

mod ui_theme {
    use eframe::egui::Color32;
    pub const BLUE: Color32 = Color32::from_rgb(0x22, 0x55, 0xBB);
    pub const BLUE_BORDER: Color32 = Color32::from_rgb(0x9D, 0xB8, 0xEB);
    pub const BLUE_SOFT: Color32 = Color32::from_rgb(0xE8, 0xF0, 0xFE);
    pub const INK: Color32 = Color32::from_rgb(0x1A, 0x2A, 0x44);
    pub const MUTED: Color32 = Color32::from_rgb(0x5B, 0x6B, 0x84);
    pub const LINE: Color32 = Color32::from_rgb(0xD5, 0xDC, 0xE8);
    pub const SIDEBAR: Color32 = Color32::from_rgb(0xF3, 0xF4, 0xF6);
    pub const FOOTER: Color32 = Color32::from_rgb(0xF3, 0xF6, 0xFB);
    pub const CARD: Color32 = Color32::from_rgb(0xF3, 0xF6, 0xFB);
    pub const PILL: Color32 = Color32::from_rgb(0xF0, 0xF4, 0xFA);
    pub const DISABLED_BG: Color32 = Color32::from_rgb(0xE1, 0xE8, 0xF2);
    pub const DISABLED_FG: Color32 = Color32::from_rgb(0x7A, 0x8B, 0xA6);
    pub const OK: Color32 = Color32::from_rgb(0x1B, 0x6B, 0x3A);
    pub const OK_BG: Color32 = Color32::from_rgb(0xE6, 0xF4, 0xEA);
    pub const OK_LINE: Color32 = Color32::from_rgb(0x2E, 0x9E, 0x4F);
    pub const WARN: Color32 = Color32::from_rgb(0x9A, 0x5B, 0x00);
    pub const WARN_BG: Color32 = Color32::from_rgb(0xFF, 0xF3, 0xD6);
    pub const WARN_LINE: Color32 = Color32::from_rgb(0xE3, 0xA8, 0x2B);
    pub const BAD: Color32 = Color32::from_rgb(0xB4, 0x23, 0x18);
    pub const BAD_BG: Color32 = Color32::from_rgb(0xFD, 0xEC, 0xEA);
    pub const BAD_LINE: Color32 = Color32::from_rgb(0xE0, 0x7A, 0x72);
}
use ui_theme as th;

use eframe::egui::{
    Align, Align2, Button, CornerRadius, FontId, Frame, Layout, Margin, Painter, Pos2, Rect, RichText, Sense, Shape,
    Stroke, StrokeKind, pos2, vec2,
};

#[derive(PartialEq, Clone, Copy)]
enum Step {
    Files,
    Password,
    Result,
}

#[derive(PartialEq)]
enum Action {
    None,
    Next,
    Back,
    Start,
    Finish,
    Retry,
}

fn fmt_size(n: u64) -> String {
    const K: f64 = 1024.0;
    let f = n as f64;
    if f < K {
        format!("{n} B")
    } else if f < K * K {
        format!("{:.0} KB", f / K)
    } else if f < K * K * K {
        format!("{:.1} MB", f / K / K)
    } else {
        format!("{:.1} GB", f / K / K / K)
    }
}

fn apply_theme(ctx: &eframe::egui::Context) {
    let mut v = eframe::egui::Visuals::light();
    v.panel_fill = egui::Color32::WHITE;
    v.window_fill = egui::Color32::WHITE;
    v.override_text_color = Some(th::INK);
    v.selection.bg_fill = th::BLUE_SOFT;
    v.selection.stroke = Stroke::new(1.5, th::BLUE);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, th::LINE);
    v.widgets.inactive.bg_fill = egui::Color32::WHITE;
    v.widgets.inactive.weak_bg_fill = egui::Color32::WHITE;
    v.widgets.hovered.weak_bg_fill = th::BLUE_SOFT;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, th::BLUE_BORDER);
    v.extreme_bg_color = egui::Color32::from_rgb(0xF7, 0xF9, 0xFC); // TextEdit 底色
    ctx.set_visuals(v);
    ctx.global_style_mut(|s| {
        s.spacing.item_spacing = vec2(8.0, 8.0);
        s.spacing.button_padding = vec2(14.0, 8.0);
    });
}

// 以下是用向量畫的小圖示（不依賴字型是否含 emoji）
fn icon_stroke(color: egui::Color32) -> Stroke {
    Stroke::new(1.7, color)
}

fn draw_lock(p: &Painter, c: Pos2, color: egui::Color32, open: bool) {
    let st = icon_stroke(color);
    let body = Rect::from_center_size(c + vec2(0.0, 4.0), vec2(16.0, 12.0));
    p.rect_stroke(body, CornerRadius::same(3), st, StrokeKind::Middle);
    // 鎖環：半圓；解鎖時右側抬高
    let cx = c.x + if open { 3.0 } else { 0.0 };
    let base_y = c.y - 2.0;
    let mut pts = vec![];
    if open {
        pts.push(pos2(cx + 5.0, base_y - 3.0));
    } else {
        pts.push(pos2(cx + 5.0, base_y));
    }
    for i in 0..=12 {
        let a = std::f32::consts::PI * i as f32 / 12.0;
        pts.push(pos2(cx + 5.0 * a.cos(), base_y - 5.0 * a.sin()));
    }
    pts.push(pos2(cx - 5.0, base_y));
    p.add(Shape::line(pts, st));
    p.circle_filled(c + vec2(0.0, 4.0), 1.6, color);
}

fn draw_gear(p: &Painter, c: Pos2, color: egui::Color32) {
    let st = icon_stroke(color);
    p.circle_stroke(c, 6.5, st);
    p.circle_stroke(c, 2.6, st);
    for i in 0..8 {
        let a = i as f32 * std::f32::consts::TAU / 8.0;
        let d = vec2(a.cos(), a.sin());
        p.line_segment([c + d * 6.5, c + d * 9.5], Stroke::new(2.6, color));
    }
}

fn draw_upload(p: &Painter, c: Pos2, color: egui::Color32, scale: f32) {
    let st = Stroke::new(2.2, color);
    let s = |x: f32, y: f32| c + vec2(x, y) * scale;
    p.add(Shape::line(vec![s(-13.0, 3.0), s(-13.0, 11.0), s(13.0, 11.0), s(13.0, 3.0)], st));
    p.line_segment([s(0.0, 7.0), s(0.0, -11.0)], st);
    p.add(Shape::line(vec![s(-6.0, -5.0), s(0.0, -11.0), s(6.0, -5.0)], st));
}

fn draw_eye(p: &Painter, c: Pos2, color: egui::Color32) {
    let st = icon_stroke(color);
    let mut up = vec![];
    let mut down = vec![];
    for i in 0..=16 {
        let x = -10.0 + 20.0 * i as f32 / 16.0;
        let k = 1.0 - (x / 10.0) * (x / 10.0);
        up.push(c + vec2(x, -7.0 * k));
        down.push(c + vec2(x, 7.0 * k));
    }
    p.add(Shape::line(up, st));
    p.add(Shape::line(down, st));
    p.circle_stroke(c, 3.0, st);
}

fn draw_check(p: &Painter, c: Pos2, color: egui::Color32) {
    p.add(Shape::line(
        vec![c + vec2(-5.0, 0.0), c + vec2(-1.5, 3.5), c + vec2(5.0, -4.0)],
        Stroke::new(1.8, color),
    ));
}

/// 輸入框外框（這版 egui 的 TextEdit 不自帶框線）：聚焦時為藍色
fn outline(ui: &egui::Ui, r: &egui::Response) {
    let c = if r.has_focus() { th::BLUE } else { th::LINE };
    let w = if r.has_focus() { 1.5 } else { 1.0 };
    ui.painter().rect_stroke(r.rect, CornerRadius::same(6), Stroke::new(w, c), StrokeKind::Inside);
}

/// 圓角矩形的閉合路徑（供虛線描邊用）
fn rounded_rect_path(r: Rect, radius: f32) -> Vec<Pos2> {
    let mut pts = vec![];
    let steps = 8;
    let corners = [
        (pos2(r.right() - radius, r.top() + radius), -std::f32::consts::FRAC_PI_2),
        (pos2(r.right() - radius, r.bottom() - radius), 0.0),
        (pos2(r.left() + radius, r.bottom() - radius), std::f32::consts::FRAC_PI_2),
        (pos2(r.left() + radius, r.top() + radius), std::f32::consts::PI),
    ];
    for (c, start) in corners {
        for i in 0..=steps {
            let a = start + std::f32::consts::FRAC_PI_2 * i as f32 / steps as f32;
            pts.push(pos2(c.x + radius * a.cos(), c.y + radius * a.sin()));
        }
    }
    pts.push(pts[0]);
    pts
}

fn primary_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> bool {
    let (fill, fg) = if enabled { (th::BLUE, egui::Color32::WHITE) } else { (th::DISABLED_BG, th::DISABLED_FG) };
    let b = Button::new(RichText::new(text).color(fg).size(15.0))
        .fill(fill)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(93.0, 38.0));
    let r = ui.add(b);
    if enabled && r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    enabled && r.clicked()
}

fn secondary_button(ui: &mut egui::Ui, text: &str) -> bool {
    let b = Button::new(RichText::new(text).color(th::INK).size(14.0))
        .fill(egui::Color32::WHITE)
        .stroke(Stroke::new(1.0, th::LINE))
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(93.0, 38.0));
    let r = ui.add(b);
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r.clicked()
}

fn card(fill: egui::Color32, line: egui::Color32) -> Frame {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, line))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(14, 12))
}

impl App {
    fn step_index(s: Step) -> usize {
        match s {
            Step::Files => 0,
            Step::Password => 1,
            Step::Result => 2,
        }
    }

    fn stepper(&self, ui: &mut egui::Ui, busy: bool) {
        let labels = ["檔案", "密碼", "結果"];
        let cur = Self::step_index(self.step);
        let gap = 8.0;
        let w = (ui.available_width() - gap * 2.0) / 3.0;
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::hover());
        let p = ui.painter();
        for (i, label) in labels.iter().enumerate() {
            let r = Rect::from_min_size(rect.min + vec2(i as f32 * (w + gap), 0.0), vec2(w, 30.0));
            let done = i < cur || (i == 2 && cur == 2 && !busy);
            let (fill, stroke, fg) = if i == cur && !done {
                (th::BLUE_SOFT, Stroke::new(1.0, th::BLUE_BORDER), th::BLUE)
            } else if done || i == cur {
                (th::BLUE_SOFT, Stroke::new(1.0, th::BLUE_SOFT), th::BLUE)
            } else {
                (th::PILL, Stroke::NONE, th::MUTED)
            };
            let cr = CornerRadius::same(5);
            p.rect_filled(r, cr, fill);
            if stroke != Stroke::NONE {
                p.rect_stroke(r, cr, stroke, StrokeKind::Inside);
            }
            if i == cur && cur == 2 && !busy {
                p.rect_stroke(r, cr, Stroke::new(1.0, th::BLUE_BORDER), StrokeKind::Inside);
            }
            let mut x = r.left() + 10.0;
            if done {
                draw_check(p, pos2(x + 6.0, r.center().y), th::BLUE);
                x += 18.0;
            } else {
                p.text(pos2(x, r.center().y), Align2::LEFT_CENTER, format!("0{}", i + 1), FontId::proportional(12.0), fg);
                x += 22.0;
            }
            p.text(pos2(x, r.center().y), Align2::LEFT_CENTER, *label, FontId::proportional(13.0), fg);
        }
    }

    fn heading(ui: &mut egui::Ui, title: &str, sub: &str) {
        ui.add_space(6.0);
        ui.label(RichText::new(title).size(24.0).color(th::INK));
        ui.label(RichText::new(sub).size(13.5).color(th::MUTED));
        ui.add_space(6.0);
    }

    fn nav_ui(&mut self, ui: &mut egui::Ui, busy: bool) {
        ui.add_space(14.0);
        ui.vertical_centered(|ui| {
        let items = [(Tab::Main, Some(Mode::Encrypt), "加密"), (Tab::Main, Some(Mode::Decrypt), "解密")];
        for (tab, mode, label) in items {
            let selected = self.tab == Tab::Main && self.mode == mode.unwrap();
            if Self::nav_item(ui, label, selected, mode == Some(Mode::Decrypt), false, busy) {
                self.tab = tab;
                if let Some(m) = mode {
                    if m != self.mode {
                        self.mode = m;
                        self.log.clear();
                        self.step = Step::Files;
                    }
                    if self.step == Step::Result && !busy {
                        self.step = Step::Files;
                        self.log.clear();
                    }
                }
            }
        }
        });
        ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
            ui.add_space(14.0);
            if Self::nav_item(ui, "設定", self.tab == Tab::Settings, false, true, false) {
                self.tab = Tab::Settings;
            }
        });
    }

    fn nav_item(ui: &mut egui::Ui, label: &str, selected: bool, open_lock: bool, gear: bool, disabled: bool) -> bool {
        let (rect, resp) = ui.allocate_exact_size(vec2(46.0, 52.0), Sense::click());
        let p = ui.painter();
        if selected {
            p.rect_filled(rect, CornerRadius::same(9), th::BLUE_SOFT);
        } else if resp.hovered() && !disabled {
            p.rect_filled(rect, CornerRadius::same(9), egui::Color32::from_rgb(0xE9, 0xEC, 0xF1));
        }
        let color = if selected { th::BLUE } else if disabled { th::DISABLED_FG } else { th::INK };
        let c = pos2(rect.center().x, rect.top() + 20.0);
        if gear {
            draw_gear(p, c, color);
        } else {
            draw_lock(p, c, color, open_lock);
        }
        p.text(pos2(rect.center().x, rect.bottom() - 8.0), Align2::CENTER_CENTER, label, FontId::proportional(11.0), color);
        if resp.hovered() && !disabled {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        !disabled && resp.clicked()
    }

    fn files_step(&mut self, ui: &mut egui::Ui) {
        let verb = if self.mode == Mode::Encrypt { "加密" } else { "解密" };
        Self::heading(ui, "選取檔案", &format!("加入要{verb}的檔案或資料夾，確認清單後按「下一步」。"));
        if self.files.is_empty() {
            self.drop_zone(ui);
            return;
        }
        // 清單卡片
        let mut clear = false;
        let mut remove = None;
        card(th::CARD, th::LINE).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("待{verb}檔案 ・ {}", self.files.len())).size(14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(Button::new(RichText::new("清空").color(th::MUTED)).frame(false)).clicked() {
                        clear = true;
                    }
                });
            });
            ui.separator();
            egui::ScrollArea::vertical().max_height((ui.available_height() - 70.0).max(90.0)).id_salt("files").show(
                ui,
                |ui| {
                    ui.set_width(ui.available_width());
                    for (i, f) in self.files.iter().enumerate() {
                        ui.horizontal(|ui| {
                            let name = match &f.rel {
                                Some(r) => r.display().to_string(),
                                None => f.path.file_name().unwrap_or_default().to_string_lossy().to_string(),
                            };
                            ui.label(RichText::new(name).size(14.0));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if Self::x_button(ui) {
                                    remove = Some(i);
                                }
                                let sz = self.size_cache.get(&f.path).copied().unwrap_or(0);
                                ui.label(RichText::new(fmt_size(sz)).size(12.5).color(th::MUTED));
                            });
                        });
                    }
                },
            );
        });
        if clear {
            self.files.clear();
        }
        if let Some(i) = remove {
            self.files.remove(i);
        }
        ui.horizontal(|ui| {
            if secondary_button(ui, "加入檔案") {
                if let Some(p) = rfd::FileDialog::new().pick_files() {
                    self.add_files(p);
                }
            }
            if secondary_button(ui, "加入資料夾") {
                if let Some(d) = rfd::FileDialog::new().pick_folder() {
                    self.add_files([d]);
                }
            }
        });
    }

    fn x_button(ui: &mut egui::Ui) -> bool {
        let (r, resp) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::click());
        let color = if resp.hovered() { th::BAD } else { th::MUTED };
        let c = r.center();
        let st = Stroke::new(1.6, color);
        ui.painter().line_segment([c + vec2(-4.5, -4.5), c + vec2(4.5, 4.5)], st);
        ui.painter().line_segment([c + vec2(-4.5, 4.5), c + vec2(4.5, -4.5)], st);
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        resp.clicked()
    }

    fn drop_zone(&mut self, ui: &mut egui::Ui) {
        ui.with_layout(Layout::top_down(Align::Center), |ui| {
            // 設計稿規格：308×226、圓角 10、1px 虛線（5 實 4 空）、上下內距 32、元素間距 16
            let (w, h) = (308.0, 226.0);
            // 在標題下方、底部操作列上方的剩餘空間裡垂直置中
            ui.add_space(((ui.available_height() - h) / 2.0).max(0.0));
            let (rect, _) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
            let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
            let p = ui.painter();
            if hovering {
                p.rect_filled(rect, CornerRadius::same(10), th::BLUE_SOFT);
            }
            p.extend(Shape::dashed_line(
                &rounded_rect_path(rect.shrink(0.5), 10.0),
                Stroke::new(1.0, th::BLUE_BORDER),
                5.0,
                4.0,
            ));
            let cx = rect.center().x;
            let top = rect.top() + 32.0;
            p.text(pos2(cx, top + 9.0), Align2::CENTER_CENTER, "將檔案拖放到這裡", FontId::proportional(15.0), th::INK);
            p.text(pos2(cx, top + 29.0), Align2::CENTER_CENTER, "或從本地加入檔案", FontId::proportional(13.0), th::MUTED);
            let icon = Rect::from_center_size(pos2(cx, top + 56.0 + 25.0), vec2(54.0, 50.0));
            p.rect_filled(icon, CornerRadius::same(8), th::BLUE_BORDER);
            draw_upload(p, icon.center(), egui::Color32::WHITE, 1.0);
            let mut ui2 = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(Rect::from_center_size(pos2(cx, top + 122.0 + 19.0), vec2(w - 20.0, 40.0)))
                    .layout(Layout::left_to_right(Align::Center)),
            );
            ui2.add_space(((w - 20.0) - 190.0).max(0.0) / 2.0);
            if secondary_button(&mut ui2, "加入檔案") {
                if let Some(p) = rfd::FileDialog::new().pick_files() {
                    self.add_files(p);
                }
            }
            if secondary_button(&mut ui2, "加入資料夾") {
                if let Some(d) = rfd::FileDialog::new().pick_folder() {
                    self.add_files([d]);
                }
            }
        });
    }

    fn password_field(ui: &mut egui::Ui, text: &mut String, show: &mut bool, hint: &str) {
        let r = ui.add(
            egui::TextEdit::singleline(text)
                .password(!*show)
                .hint_text(hint)
                .desired_width(f32::INFINITY)
                .margin(Margin { left: 12, right: 44, top: 10, bottom: 10 }),
        );
        outline(ui, &r);
        let eye = Rect::from_center_size(pos2(r.rect.right() - 24.0, r.rect.center().y), vec2(28.0, 28.0));
        let resp = ui.interact(eye, r.id.with("eye"), Sense::click());
        draw_eye(ui.painter(), eye.center(), if *show { th::BLUE } else { th::MUTED });
        if resp.clicked() {
            *show = !*show;
        }
    }

    fn password_step(&mut self, ui: &mut egui::Ui) {
        let enc = self.mode == Mode::Encrypt;
        Self::heading(
            ui,
            if enc { "設定加密密碼" } else { "輸入解密密碼" },
            if enc { "請設定並再次確認這批檔案的密碼。" } else { "請輸入這批檔案加密時使用的密碼。" },
        );
        if self.has_default_pw {
            if ui.checkbox(&mut self.settings.use_default_pw, "使用預設密碼（快速模式）").changed() {
                save_settings(&self.settings);
            }
        }
        if self.use_default() {
            card(th::BLUE_SOFT, th::BLUE_BORDER).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label("將使用設定中的預設密碼，不需要另外輸入。");
            });
        } else {
            ui.label(RichText::new("密碼").size(14.0));
            let mut show = self.show_pw;
            Self::password_field(ui, &mut self.password, &mut show, "");
            if enc {
                ui.label(RichText::new("再次輸入密碼").size(14.0));
                Self::password_field(ui, &mut self.confirm, &mut show, "");
            }
            ui.checkbox(&mut show, "顯示密碼");
            self.show_pw = show;
            if enc {
                ui.label(RichText::new("⚠ 忘記密碼將無法復原檔案，請妥善保存。").size(12.5).color(th::WARN));
            }
        }
        ui.add_space(4.0);
        ui.label(RichText::new("輸出位置").size(14.0));
        ui.horizontal(|ui| {
            if secondary_button(ui, "選擇資料夾…") {
                if let Some(d) = rfd::FileDialog::new().pick_folder() {
                    self.out_dir = Some(d);
                }
            }
            match &self.out_dir {
                Some(d) => {
                    ui.label(RichText::new(d.display().to_string()).size(13.0));
                    if ui.add(Button::new(RichText::new("改回原資料夾").color(th::BLUE)).frame(false)).clicked() {
                        self.out_dir = None;
                    }
                }
                None => {
                    ui.label(RichText::new("與原檔案同一個資料夾").size(13.0).color(th::MUTED));
                }
            }
        });
    }

    fn result_step(&mut self, ui: &mut egui::Ui, busy: bool) {
        let verb = if self.mode == Mode::Encrypt { "加密" } else { "解密" };
        let ok = self.log.iter().filter(|l| !l.0).count();
        let bad = self.log.len() - ok;
        if busy {
            Self::heading(ui, &format!("{verb}中"), "正在處理這批檔案，請稍候。");
            let done = self.progress.load(Ordering::Relaxed) as f32;
            let frac = if self.total > 0 { (done / self.total as f32).min(1.0) } else { 0.0 };
            card(th::CARD, th::LINE).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{:.0}%", frac * 100.0)).size(22.0));
                    ui.label(
                        RichText::new(format!("正在{verb}檔案（{}/{}）", (self.log.len() + 1).min(self.files.len()), self.files.len()))
                            .size(13.0)
                            .color(th::MUTED),
                    );
                });
                let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 8.0), Sense::hover());
                let p = ui.painter();
                p.rect_filled(r, CornerRadius::same(4), th::DISABLED_BG);
                p.rect_filled(
                    Rect::from_min_size(r.min, vec2(r.width() * frac, r.height())),
                    CornerRadius::same(4),
                    th::BLUE,
                );
                if let Some(f) = self.files.get(self.log.len()) {
                    let name = f.rel.clone().unwrap_or_else(|| f.path.file_name().map(PathBuf::from).unwrap_or_default());
                    ui.label(RichText::new(name.display().to_string()).size(12.0).color(th::MUTED));
                }
            });
            return;
        }
        let (title, sub) = if bad == 0 {
            (format!("{verb}完成"), format!("{ok} 個檔案已成功{verb}。"))
        } else if ok == 0 {
            (format!("{verb}失敗"), "所有檔案都沒有處理成功，請看下方原因。".to_string())
        } else {
            (format!("部分完成"), format!("成功 {ok} 個，失敗 {bad} 個。"))
        };
        Self::heading(ui, &title, &sub);
        egui::ScrollArea::vertical().id_salt("result").show(ui, |ui| {
            if ok > 0 {
                let names: Vec<&str> = self.log.iter().filter(|l| !l.0).map(|l| l.1.as_str()).collect();
                card(th::OK_BG, th::OK_LINE).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("已輸出 {ok} 個檔案")).size(19.0).color(th::OK));
                        ui.label(RichText::new(format!("{verb}完成")).size(12.5).color(th::MUTED));
                    });
                    ui.label(RichText::new(names.join("、")).size(12.0).color(th::MUTED));
                });
            }
            if bad > 0 {
                let (bg, line, fg) = if ok > 0 { (th::WARN_BG, th::WARN_LINE, th::WARN) } else { (th::BAD_BG, th::BAD_LINE, th::BAD) };
                card(bg, line).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("{bad} 個檔案處理失敗")).size(17.0).color(fg));
                    for (b, line) in &self.log {
                        if *b {
                            ui.label(RichText::new(line).size(12.5).color(th::INK));
                        }
                    }
                });
            }
        });
    }

    fn footer_ui(&mut self, ui: &mut egui::Ui, busy: bool) -> Action {
        let mut act = Action::None;
        let verb = if self.mode == Mode::Encrypt { "加密" } else { "解密" };
        let quick = self.use_default();
        let n = self.files.len();
        ui.horizontal_centered(|ui| match self.step {
            Step::Files => {
                ui.label(
                    RichText::new(if n == 0 { "請加入至少一個檔案。".to_string() } else { format!("已加入 {n} 個檔案。") })
                        .size(13.0)
                        .color(th::MUTED),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, "下一步", n > 0) {
                        act = Action::Next;
                    }
                });
            }
            Step::Password => {
                let problem = if quick {
                    None
                } else if self.password.is_empty() {
                    Some("請輸入密碼。")
                } else if self.mode == Mode::Encrypt && self.password != self.confirm {
                    Some("兩次輸入的密碼不一致。")
                } else {
                    None
                };
                if secondary_button(ui, "上一步") {
                    act = Action::Back;
                }
                ui.label(
                    RichText::new(problem.map(String::from).unwrap_or_else(|| format!("將{verb} {n} 個檔案。")))
                        .size(13.0)
                        .color(if problem.is_some() { th::MUTED } else { th::INK }),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, &format!("開始{verb}"), problem.is_none()) {
                        act = Action::Start;
                    }
                });
            }
            Step::Result => {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, "完成", !busy) {
                        act = Action::Finish;
                    }
                    if !busy && !self.failed_idx.is_empty() && secondary_button(ui, "重試失敗項目") {
                        act = Action::Retry;
                    }
                });
            }
        });
        act
    }
}

// ───────────────────────── 設定頁（卡片式）與首次開啟提示 ─────────────────────────

#[derive(Clone, Copy, PartialEq)]
enum Tone {
    Gray,
    Green,
    Amber,
}

#[derive(Clone, Copy, PartialEq)]
enum Prompt {
    Install,
    Enable,
}

#[derive(Clone, Copy, PartialEq)]
enum MenuState {
    NotInstalled,
    Pending,
    Enabled,
    Stale,
    Unsupported,
}

const SETTINGS_BG: egui::Color32 = egui::Color32::from_rgb(0xF5, 0xF7, 0xFB);

fn tone_colors(t: Tone) -> (egui::Color32, egui::Color32) {
    match t {
        Tone::Gray => (egui::Color32::from_rgb(0xEC, 0xEF, 0xF4), th::MUTED),
        Tone::Green => (th::OK_BG, th::OK),
        Tone::Amber => (egui::Color32::from_rgb(0xFF, 0xEE, 0xC8), th::WARN),
    }
}

fn badge(ui: &mut egui::Ui, text: &str, tone: Tone) {
    let (bg, fg) = tone_colors(tone);
    Frame::new().fill(bg).corner_radius(CornerRadius::same(11)).inner_margin(Margin::symmetric(10, 3)).show(ui, |ui| {
        ui.label(RichText::new(text).size(12.5).color(fg));
    });
}

fn notice(ui: &mut egui::Ui, text: &str, tone: Tone) {
    let (bg, fg) = match tone {
        Tone::Amber => (egui::Color32::from_rgb(0xFF, 0xF6, 0xE0), th::WARN),
        _ => (th::BLUE_SOFT, th::BLUE),
    };
    Frame::new().fill(bg).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(text).size(13.0).color(fg));
    });
}

fn section(
    ui: &mut egui::Ui,
    title: &str,
    badge_: Option<(&str, Tone)>,
    desc: Option<&str>,
    body: impl FnOnce(&mut egui::Ui),
) {
    Frame::new()
        .fill(egui::Color32::WHITE)
        .stroke(Stroke::new(1.0, th::LINE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(26, 20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).size(17.0));
                if let Some((t, tone)) = badge_ {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| badge(ui, t, tone));
                }
            });
            if let Some(d) = desc {
                ui.label(RichText::new(d).size(13.0).color(th::MUTED));
            }
            ui.add_space(2.0);
            body(ui);
        });
    ui.add_space(10.0);
}

fn field_row(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(96.0, 38.0), Sense::hover());
        ui.painter().text(r.left_center(), Align2::LEFT_CENTER, label, FontId::proportional(14.0), th::INK);
        add(ui);
    });
}

fn disabled_button(ui: &mut egui::Ui, text: &str) {
    let b = Button::new(RichText::new(text).color(th::DISABLED_FG).size(14.0))
        .fill(egui::Color32::from_rgb(0xEC, 0xEF, 0xF4))
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(0.0, 36.0))
        .sense(Sense::hover());
    ui.add(b);
}

fn small_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> bool {
    if !enabled {
        disabled_button(ui, text);
        return false;
    }
    let b = Button::new(RichText::new(text).color(th::INK).size(14.0))
        .fill(egui::Color32::WHITE)
        .stroke(Stroke::new(1.0, th::LINE))
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(0.0, 36.0));
    let r = ui.add(b);
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r.clicked()
}

fn solid_small_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> bool {
    if !enabled {
        disabled_button(ui, text);
        return false;
    }
    let b = Button::new(RichText::new(text).color(egui::Color32::WHITE).size(14.0))
        .fill(th::BLUE)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(0.0, 36.0));
    let r = ui.add(b);
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r.clicked()
}

impl App {
    fn refresh_shell(&mut self) {
        self.shell_state = shell_integration::state();
        self.shell_enabled = shell_integration::enabled();
    }

    fn menu_state(&self) -> MenuState {
        use shell_integration::State;
        match self.shell_state {
            State::NotInstalled => MenuState::NotInstalled,
            State::Stale => MenuState::Stale,
            State::Unsupported => MenuState::Unsupported,
            State::Installed => {
                if cfg!(target_os = "macos") && self.shell_enabled == Some(false) {
                    MenuState::Pending
                } else {
                    MenuState::Enabled
                }
            }
        }
    }

    fn do_install(&mut self) -> bool {
        let ok = match shell_integration::install() {
            Ok(m) => {
                self.shell_msg = (false, m);
                true
            }
            Err(e) => {
                self.shell_msg = (true, format!("安裝失敗: {e}"));
                false
            }
        };
        self.refresh_shell();
        ok
    }

    fn do_uninstall(&mut self) {
        self.shell_msg = match shell_integration::uninstall() {
            Ok(m) => (false, m),
            Err(e) => (true, format!("移除失敗: {e}")),
        };
        self.refresh_shell();
    }

    fn settings_ui(&mut self, ui: &mut egui::Ui) {
        // ── 預設密碼 ──
        let (b, tone) = if self.has_default_pw { ("已設定", Tone::Green) } else { ("未設定", Tone::Gray) };
        let mut save = false;
        let mut clear = false;
        section(
            ui,
            "預設密碼",
            Some((b, tone)),
            Some("儲存在系統鑰匙圈（Mac 鑰匙圈／Windows 憑證管理員），不會寫成明文檔。"),
            |ui| {
                let mut show = self.show_new;
                field_row(ui, "新密碼", |ui| Self::password_field(ui, &mut self.new_default, &mut show, "輸入密碼"));
                field_row(ui, "確認密碼", |ui| Self::password_field(ui, &mut self.new_default2, &mut show, "再輸入一次"));
                self.show_new = show;
                notice(ui, "換掉預設密碼後，用舊密碼加密的檔案，仍要輸入舊密碼才能解開。", Tone::Amber);
                ui.horizontal(|ui| {
                    let can_save = !self.new_default.is_empty() && !self.new_default2.is_empty();
                    save = solid_small_button(ui, "儲存預設密碼", can_save);
                    clear = small_button(ui, "清除預設密碼", self.has_default_pw);
                });
                if !self.settings_msg.1.is_empty() {
                    let c = if self.settings_msg.0 { th::BAD } else { th::OK };
                    ui.label(RichText::new(&self.settings_msg.1).size(13.0).color(c));
                }
            },
        );
        if save {
            self.settings_msg = if self.new_default != self.new_default2 {
                (true, "兩次密碼不一致".into())
            } else {
                match entry().and_then(|e| e.set_password(&self.new_default).map_err(|e| e.to_string())) {
                    Ok(_) => {
                        self.has_default_pw = true;
                        self.settings.use_default_pw = true;
                        save_settings(&self.settings);
                        self.new_default.clear();
                        self.new_default2.clear();
                        (false, "已儲存預設密碼，加密／解密時會自動使用".into())
                    }
                    Err(e) => (true, format!("儲存失敗: {e}")),
                }
            };
        }
        if clear {
            if let Ok(e) = entry() {
                let _ = e.delete_credential();
            }
            self.has_default_pw = false;
            self.settings.use_default_pw = false;
            save_settings(&self.settings);
            self.settings_msg = (false, "已清除預設密碼".into());
        }

        // ── 檔案處理 ──
        let mut changed = false;
        section(
            ui,
            "檔案處理",
            None,
            Some("預設全部關閉。勾選後仍會先詢問，除非再勾選「不再詢問」。"),
            |ui| {
                changed |= ui.checkbox(&mut self.settings.delete_original, "加密後刪除原始檔案").changed();
                ui.add_enabled_ui(self.settings.delete_original, |ui| {
                    ui.indent("del", |ui| {
                        changed |= ui.checkbox(&mut self.settings.delete_no_ask, "直接刪除，不再詢問").changed();
                    });
                });
                if self.settings.delete_original && self.settings.delete_no_ask {
                    ui.label(RichText::new("⚠ 原檔會被永久刪除（不進資源回收筒），忘記密碼就無法復原").size(12.5).color(th::BAD));
                }
                changed |= ui.checkbox(&mut self.settings.overwrite_output, "解密時覆蓋已存在的檔案").changed();
                ui.add_enabled_ui(self.settings.overwrite_output, |ui| {
                    ui.indent("ovw", |ui| {
                        changed |= ui.checkbox(&mut self.settings.overwrite_no_ask, "直接覆蓋，不再詢問").changed();
                    });
                });
                if self.settings.overwrite_output && self.settings.overwrite_no_ask {
                    ui.label(RichText::new("⚠ 已存在的同名檔案會被直接取代").size(12.5).color(th::BAD));
                }
            },
        );
        if changed {
            save_settings(&self.settings);
        }

        // ── 右鍵選單整合 ──
        let st = self.menu_state();
        if st != MenuState::Unsupported {
            let (bt, tone) = match st {
                MenuState::NotInstalled => ("未安裝", Tone::Gray),
                MenuState::Pending => ("待啟用", Tone::Amber),
                MenuState::Enabled => ("已啟用", Tone::Green),
                _ => ("需要重新安裝", Tone::Amber),
            };
            let mut act = 0; // 1 安裝/重新安裝 2 移除 3 開系統設定
            section(
                ui,
                "右鍵選單整合",
                Some((bt, tone)),
                Some("在 Finder 或檔案總管對檔案按右鍵，就能直接加密或解密。"),
                |ui| {
                    match st {
                        MenuState::Pending => {
                            notice(ui, "已安裝，但還沒在系統設定中開啟（macOS）。", Tone::Amber)
                        }
                        MenuState::Stale => {
                            notice(ui, "程式位置已變更，右鍵選單還指向舊的位置。請重新安裝。", Tone::Amber)
                        }
                        _ => {}
                    }
                    ui.horizontal(|ui| match st {
                        MenuState::NotInstalled => {
                            if small_button(ui, "安裝右鍵選單", true) {
                                act = 1;
                            }
                        }
                        MenuState::Pending => {
                            if small_button(ui, "開啟系統延伸功能設定", true) {
                                act = 3;
                            }
                            if small_button(ui, "移除", true) {
                                act = 2;
                            }
                        }
                        MenuState::Enabled => {
                            if small_button(ui, "移除", true) {
                                act = 2;
                            }
                        }
                        _ => {
                            if small_button(ui, "重新安裝", true) {
                                act = 1;
                            }
                            if small_button(ui, "移除", true) {
                                act = 2;
                            }
                        }
                    });
                    if !self.shell_msg.1.is_empty() {
                        let c = if self.shell_msg.0 { th::BAD } else { th::OK };
                        ui.label(RichText::new(&self.shell_msg.1).size(13.0).color(c));
                    }
                },
            );
            match act {
                1 => {
                    self.do_install();
                }
                2 => self.do_uninstall(),
                3 => shell_integration::open_system_settings(),
                _ => {}
            }
        }

        // ── 版本與更新 ──
        let mut check = false;
        section(ui, "版本與更新", None, None, |ui| {
            field_row(ui, "目前版本", |ui| {
                ui.label(RichText::new(VERSION).size(14.0));
            });
            field_row(ui, "更新來源網址", |ui| {
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.settings.update_url)
                        .hint_text("https://example.com/latest.json")
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(12, 10)),
                );
                outline(ui, &r);
                if r.lost_focus() {
                    save_settings(&self.settings);
                }
            });
            let mut hint = String::from("網址需回傳 JSON：{\"version\": \"1.2.0\", \"url\": \"下載頁網址\"}。");
            if DEFAULT_UPDATE_URL.is_empty() {
                hint.push_str("此版本尚未內建更新網址。");
            }
            ui.label(RichText::new(hint).size(12.5).color(th::MUTED));
            ui.horizontal(|ui| {
                let can = self.update_rx.is_none() && !self.settings.update_url.trim().is_empty();
                check = solid_small_button(ui, "檢查更新", can);
                if small_button(ui, "恢復內建預設", self.settings.update_url != default_url()) {
                    self.settings.update_url = default_url();
                    save_settings(&self.settings);
                }
            });
            if let Some(m) = &self.update_msg {
                ui.label(RichText::new(m).size(13.0));
            }
        });
        if check {
            let url = self.settings.update_url.trim().to_string();
            let (tx, rx) = mpsc::channel();
            self.update_rx = Some(rx);
            self.update_msg = Some("檢查中…".into());
            std::thread::spawn(move || {
                let _ = tx.send(check_update(&url));
            });
        }
    }

    /// 首次開啟的兩步提示（安裝 → 到系統設定開啟）
    fn prompt_ui(&mut self, ctx: &egui::Context) {
        let Some(p) = self.prompt else { return };
        let mut close = false;
        let mut next = None;
        egui::Modal::new(egui::Id::unique("shell_prompt"))
            .frame(
                Frame::new()
                    .fill(egui::Color32::WHITE)
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::symmetric(28, 24)),
            )
            .show(ctx, |ui| {
                ui.set_width(380.0);
                match p {
                    Prompt::Install => {
                        ui.label(RichText::new("啟用右鍵快速加密／解密").size(19.0));
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("啟用後，在 Finder 或檔案總管對檔案按右鍵，就能直接加密或解密，不用先打開這個工具。")
                                .size(13.5)
                                .color(th::MUTED),
                        );
                        ui.add_space(8.0);
                        for (n, t) in [
                            (1, "按「安裝右鍵選單」。"),
                            (2, "在 Mac 上，到系統設定開啟「Cert 加密解密」延伸功能。Windows 不需要這一步。"),
                        ] {
                            ui.horizontal_top(|ui| {
                                let (r, _) = ui.allocate_exact_size(vec2(24.0, 24.0), Sense::hover());
                                ui.painter().circle_filled(r.center(), 11.0, th::BLUE_SOFT);
                                ui.painter().text(r.center(), Align2::CENTER_CENTER, n.to_string(), FontId::proportional(12.5), th::BLUE);
                                ui.add(egui::Label::new(RichText::new(t).size(14.0)).wrap());
                            });
                        }
                        ui.add_space(4.0);
                        ui.label(RichText::new("之後也可以在「設定 → 右鍵選單整合」中安裝或移除。").size(12.5).color(th::MUTED));
                        if self.shell_msg.0 && !self.shell_msg.1.is_empty() {
                            ui.label(RichText::new(&self.shell_msg.1).size(13.0).color(th::BAD));
                        }
                        ui.add_space(8.0);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if solid_small_button(ui, "安裝右鍵選單", true) {
                                next = Some(1);
                            }
                            if small_button(ui, "以後再說", true) {
                                close = true;
                            }
                        });
                    }
                    Prompt::Enable => {
                        badge(ui, "右鍵選單已安裝", Tone::Green);
                        ui.add_space(6.0);
                        ui.label(RichText::new("最後一步：在系統設定中開啟").size(19.0));
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("macOS 需要你手動允許 Finder 延伸功能。按「開啟系統設定」後，找到「Cert 加密解密」並打開開關。")
                                .size(13.5)
                                .color(th::MUTED),
                        );
                        ui.label(RichText::new("開啟後回到這裡，設定頁的狀態會變成「已啟用」。").size(13.5).color(th::MUTED));
                        ui.add_space(8.0);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if solid_small_button(ui, "開啟系統設定", true) {
                                next = Some(3);
                            }
                            if small_button(ui, "稍後再設定", true) {
                                close = true;
                            }
                        });
                    }
                }
            });
        match next {
            Some(1) => {
                if self.do_install() {
                    if cfg!(target_os = "macos") && self.menu_state() == MenuState::Pending {
                        self.prompt = Some(Prompt::Enable);
                    } else {
                        close = true;
                    }
                }
            }
            Some(3) => {
                shell_integration::open_system_settings();
                close = true;
            }
            _ => {}
        }
        if close {
            self.prompt = None;
            self.settings.shell_prompt_done = true;
            save_settings(&self.settings);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let mut finished = false;
        if let Some(rx) = &self.rx {
            while let Ok(m) = rx.try_recv() {
                match m {
                    Msg::One(idx, src, r) => {
                        let name = if src.is_relative() {
                            src.display().to_string()
                        } else {
                            src.file_name().unwrap_or_default().to_string_lossy().to_string()
                        };
                        match r {
                            Ok((_, note)) => self.log.push((false, format!("{name}{note}"))),
                            Err(e) => {
                                self.failed_idx.push(idx);
                                self.log.push((true, format!("{name}：{e}")));
                            }
                        }
                    }
                    Msg::Finished => finished = true,
                }
            }
            ui.ctx().request_repaint();
        }
        if finished {
            self.rx = None;
        }
        let focused = ui.ctx().input(|i| i.viewport().focused.unwrap_or(true));
        if focused && !self.was_focused {
            self.refresh_shell(); // 從系統設定切回來時更新「待啟用／已啟用」
        }
        self.was_focused = focused;
        let busy = self.rx.is_some();

        if !busy && self.tab == Tab::Main && self.step == Step::Files {
            let dropped: Vec<PathBuf> =
                ui.ctx().input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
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

        egui::Panel::left("nav")
            .exact_size(64.0)
            .resizable(false)
            .frame(Frame::new().fill(th::SIDEBAR))
            .show(ui, |ui| self.nav_ui(ui, busy));

        if self.tab == Tab::Settings {
            egui::CentralPanel::default()
                .frame(Frame::new().fill(SETTINGS_BG).inner_margin(Margin::symmetric(20, 16)))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical().id_salt("settings").show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        self.settings_ui(ui);
                    });
                });
            self.prompt_ui(ui.ctx());
            return;
        }

        let mut act = Action::None;
        egui::Panel::bottom("footer")
            .exact_size(62.0)
            .resizable(false)
            .frame(Frame::new().fill(th::FOOTER).inner_margin(Margin::symmetric(24, 8)))
            .show(ui, |ui| act = self.footer_ui(ui, busy));

        egui::CentralPanel::default()
            .frame(Frame::new().fill(egui::Color32::WHITE).inner_margin(Margin::symmetric(24, 16)))
            .show(ui, |ui| {
                self.stepper(ui, busy);
                match self.step {
                    Step::Files => self.files_step(ui),
                    Step::Password => self.password_step(ui),
                    Step::Result => self.result_step(ui, busy),
                }
            });

        match act {
            Action::Next => self.step = Step::Password,
            Action::Back => self.step = Step::Files,
            Action::Start => {
                self.start();
                if self.rx.is_some() || !self.log.is_empty() {
                    self.step = Step::Result;
                }
            }
            Action::Finish => {
                self.step = Step::Files;
                self.files.clear();
                self.log.clear();
                self.failed_idx.clear();
            }
            Action::Retry => {
                let keep: Vec<Item> =
                    self.failed_idx.iter().filter_map(|&i| self.files.get(i).cloned()).collect();
                self.files = keep;
                self.log.clear();
                self.failed_idx.clear();
                self.step = Step::Password;
            }
            Action::None => {}
        }
        self.prompt_ui(ui.ctx());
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
        viewport: egui::ViewportBuilder::default().with_inner_size([680.0, 540.0]).with_min_inner_size([560.0, 460.0]),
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
        // 預設：就地輸出在來源檔旁邊
        assert_eq!(output_path(Mode::Encrypt, b, &None), d.join("sub/b.txt.cert"));
        let a = app_files.iter().find(|i| i.path.ends_with("a.txt")).unwrap();
        assert_eq!(output_path(Mode::Encrypt, a, &None), d.join("a.txt.cert"));
        let enc = Item { path: d.join("sub/b.txt.cert"), rel: Some(PathBuf::from("proj/sub/b.txt.cert")) };
        assert_eq!(output_path(Mode::Decrypt, &enc, &None), d.join("sub/b.txt"));
        // 指定輸出資料夾：保留「資料夾名稱/子資料夾」結構
        let out = Some(PathBuf::from("/o"));
        assert_eq!(output_path(Mode::Encrypt, b, &out), PathBuf::from("/o/proj/sub/b.txt.cert"));
        assert_eq!(output_path(Mode::Decrypt, &enc, &out), PathBuf::from("/o/proj/sub/b.txt"));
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
