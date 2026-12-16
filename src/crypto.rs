use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::stream::{DecryptorBE32, EncryptorBE32},
};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"CERT2";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;

fn derive_key(password: &str, salt: &[u8], cred: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut key = Zeroizing::new([0u8; 32]);
    // 應用憑證作為 Argon2 的 secret：沒有憑證就算有密碼也推不出金鑰
    Argon2::new_with_secret(cred, Algorithm::Argon2id, Version::V0x13, Params::default())
        .map_err(|e| format!("金鑰衍生失敗: {e}"))?
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| format!("金鑰衍生失敗: {e}"))?;
    Ok(key)
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let k = r.read(&mut buf[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    Ok(n)
}

pub fn encrypt(src: &Path, dst: &Path, password: &str, progress: &AtomicU64) -> Result<(), String> {
    let result = encrypt_inner(src, dst, password, progress);
    if result.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    result
}

fn encrypt_inner(src: &Path, dst: &Path, password: &str, progress: &AtomicU64) -> Result<(), String> {
    let (cred_id, cred) = crate::creds::current();
    encrypt_with(src, dst, password, progress, cred_id, &cred)
}

/// 指定憑證加密（正式流程用內嵌的現行憑證；測試可帶入測試用憑證）
fn encrypt_with(
    src: &Path,
    dst: &Path,
    password: &str,
    progress: &AtomicU64,
    cred_id: u8,
    cred: &[u8; 32],
) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 19];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let key = derive_key(password, &salt, cred)?;
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let mut enc = EncryptorBE32::from_aead(cipher, nonce.as_slice().into());

    let mut r = BufReader::new(File::open(src).map_err(io)?);
    let mut w = BufWriter::new(File::create(dst).map_err(io)?);
    w.write_all(MAGIC).map_err(io)?;
    w.write_all(&[cred_id]).map_err(io)?;
    w.write_all(&salt).map_err(io)?;
    w.write_all(&nonce).map_err(io)?;

    let mut cur = vec![0u8; CHUNK];
    let mut next = vec![0u8; CHUNK];
    let mut n = read_full(&mut r, &mut cur).map_err(io)?;
    loop {
        let m = read_full(&mut r, &mut next).map_err(io)?;
        if m == 0 {
            let ct = enc.encrypt_last(&cur[..n]).map_err(|e| e.to_string())?;
            w.write_all(&ct).map_err(io)?;
            break;
        }
        let ct = enc.encrypt_next(&cur[..n]).map_err(|e| e.to_string())?;
        w.write_all(&ct).map_err(io)?;
        progress.fetch_add(n as u64, Ordering::Relaxed);
        std::mem::swap(&mut cur, &mut next);
        n = m;
    }
    w.flush().map_err(io)?;
    Ok(())
}

pub fn decrypt(src: &Path, dst: &Path, password: &str, progress: &AtomicU64) -> Result<(), String> {
    let result = decrypt_inner(src, dst, password, progress);
    if result.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    result
}

fn decrypt_inner(src: &Path, dst: &Path, password: &str, progress: &AtomicU64) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    let mut r = BufReader::new(File::open(src).map_err(io)?);
    let mut head = [0u8; 5 + 1 + 16 + 19];
    r.read_exact(&mut head).map_err(|_| "不是有效的加密檔案".to_string())?;
    if &head[..5] != MAGIC {
        return Err("不是有效的加密檔案".into());
    }
    let cred_id = head[5];
    let cred = crate::creds::get(cred_id)
        .ok_or_else(|| format!("此檔案使用應用憑證 #{cred_id}，本程式沒有這把憑證，無法解密"))?;
    let key = derive_key(password, &head[6..22], &cred)?;
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let mut dec = DecryptorBE32::from_aead(cipher, head[22..].into());

    const BAD: &str = "密碼錯誤或檔案已損毀";
    let mut w = BufWriter::new(File::create(dst).map_err(io)?);
    let mut cur = vec![0u8; CHUNK + TAG];
    let mut next = vec![0u8; CHUNK + TAG];
    let mut n = read_full(&mut r, &mut cur).map_err(io)?;
    loop {
        let m = read_full(&mut r, &mut next).map_err(io)?;
        if m == 0 {
            let pt = dec.decrypt_last(&cur[..n]).map_err(|_| BAD.to_string())?;
            w.write_all(&pt).map_err(io)?;
            return w.flush().map_err(io);
        }
        let pt = dec.decrypt_next(&cur[..n]).map_err(|_| BAD.to_string())?;
        w.write_all(&pt).map_err(io)?;
        progress.fetch_add(n as u64, Ordering::Relaxed);
        std::mem::swap(&mut cur, &mut next);
        n = m;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_password() {
        let d = std::env::temp_dir().join("cert_test");
        std::fs::create_dir_all(&d).unwrap();
        for size in [0usize, 1, CHUNK, CHUNK + 1, CHUNK * 3 + 7] {
            let data: Vec<u8> = (0..size).map(|i| (i * 31) as u8).collect();
            let (a, b, c) = (d.join("a"), d.join("b"), d.join("c"));
            std::fs::write(&a, &data).unwrap();
            let p = AtomicU64::new(0);
            encrypt(&a, &b, "pw", &p).unwrap();
            decrypt(&b, &c, "pw", &p).unwrap();
            assert_eq!(std::fs::read(&c).unwrap(), data);
            assert!(decrypt(&b, &d.join("x"), "bad", &p).is_err());
            assert!(!d.join("x").exists());
        }
    }

    /// 產生網頁版（WASM）交叉驗證用的黃金測試檔。只在需要重新產生時手動執行：
    /// cargo test --release make_web_golden -- --ignored
    #[test]
    #[ignore]
    fn make_web_golden() {
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("web/wasm/tests/fixtures");
        std::fs::create_dir_all(&out).unwrap();
        let cred = [0x42u8; 32]; // 測試專用憑證，編號 9；不是正式憑證
        let tmp = std::env::temp_dir().join("cert_golden_plain");
        for size in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, CHUNK * 3, CHUNK * 3 + 7] {
            let data: Vec<u8> = (0..size).map(|i| (i.wrapping_mul(131) % 251) as u8).collect();
            std::fs::write(&tmp, &data).unwrap();
            let dst = out.join(format!("golden_{size}.cert"));
            encrypt_with(&tmp, &dst, "golden-password", &AtomicU64::new(0), 9, &cred).unwrap();
        }
    }
}
