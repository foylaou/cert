// 產生/輪替「應用憑證」。檔案格式：每行 `編號:64位十六進位`，編號最大者為目前使用中的憑證。
use std::{fs, io::Write, path::PathBuf};

fn random_hex() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("無法產生隨機數");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    println!("cargo:rerun-if-env-changed=CERT_ROTATE");
    println!("cargo:rerun-if-changed=credentials.keys");
    let path = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("credentials.keys");
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let max_id = existing
        .lines()
        .filter_map(|l| l.split(':').next()?.trim().parse::<u32>().ok())
        .max();
    let rotate = std::env::var("CERT_ROTATE").is_ok_and(|v| v == "1");
    let next = match (max_id, rotate) {
        (None, _) => Some(1),
        (Some(m), true) => Some(m + 1),
        _ => None,
    };
    if let Some(id) = next {
        assert!(id <= 255, "憑證編號上限 255");
        let mut f = fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
        if !existing.is_empty() && !existing.ends_with('\n') {
            writeln!(f).unwrap();
        }
        writeln!(f, "{id}:{}", random_hex()).unwrap();
        println!("cargo:warning=已新增應用憑證 #{id}，請備份 credentials.keys");
    }
}
