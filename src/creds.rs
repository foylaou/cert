//! 內嵌的應用憑證（編譯時由 credentials.keys 讀入）。沒有對應憑證的程式無法解密檔案。
const RAW: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/credentials.keys"));

fn parse() -> Vec<(u8, [u8; 32])> {
    let mut v = Vec::new();
    for line in RAW.lines() {
        let Some((id, hex)) = line.trim().split_once(':') else { continue };
        let (Ok(id), true) = (id.trim().parse::<u8>(), hex.trim().len() == 64) else { continue };
        let mut key = [0u8; 32];
        let ok = (0..32).all(|i| u8::from_str_radix(&hex.trim()[i * 2..i * 2 + 2], 16).map(|b| key[i] = b).is_ok());
        if ok {
            v.push((id, key));
        }
    }
    v
}

/// 目前使用中的憑證（編號最大者）
pub fn current() -> (u8, [u8; 32]) {
    parse().into_iter().max_by_key(|c| c.0).expect("credentials.keys 沒有有效的憑證")
}

pub fn get(id: u8) -> Option<[u8; 32]> {
    parse().into_iter().find(|c| c.0 == id).map(|c| c.1)
}
