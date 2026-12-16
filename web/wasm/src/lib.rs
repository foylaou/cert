//! CERT2 解密（瀏覽器用）。
//!
//! 檔案格式（與桌面版 src/crypto.rs 相同）：
//! magic "CERT2"(5) + 憑證編號(1) + salt(16) + nonce(19) + 分塊密文
//! 每塊明文 64 KiB，密文多 16 位元組 tag；最後一塊可較短。
//!
//! 這個模組只接收「呼叫端貼上的憑證」，本身不含任何憑證。

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::stream::DecryptorBE32};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"CERT2";
pub const HEADER_LEN: usize = 5 + 1 + 16 + 19;
pub const CHUNK: usize = 64 * 1024;
pub const TAG: usize = 16;

const BAD_FILE: &str = "不是有效的加密檔案";
const BAD_PW: &str = "密碼錯誤或檔案已損毀";

/// 檔頭長度（位元組）
#[wasm_bindgen]
pub fn header_len() -> usize {
    HEADER_LEN
}

/// 每個密文區塊的長度（位元組）；最後一塊可能較短
#[wasm_bindgen]
pub fn chunk_len() -> usize {
    CHUNK + TAG
}

fn check_header(head: &[u8]) -> Result<u8, String> {
    if head.len() < HEADER_LEN || &head[..5] != MAGIC {
        return Err(BAD_FILE.into());
    }
    Ok(head[5])
}

/// 檢查檔頭並回傳此檔案使用的應用憑證編號
#[wasm_bindgen]
pub fn header_cred_id(head: &[u8]) -> Result<u8, JsError> {
    check_header(head).map_err(|e| JsError::new(&e))
}

fn parse_hex32(hex: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.is_ascii() {
        return Err("憑證格式不正確（需要 64 個十六進位字元）".into());
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "憑證含有非十六進位字元".to_string())?;
    }
    Ok(out)
}

fn derive_key(password: &str, salt: &[u8], cred: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new_with_secret(cred, Algorithm::Argon2id, Version::V0x13, Params::default())
        .map_err(|e| format!("金鑰衍生失敗: {e}"))?
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| format!("金鑰衍生失敗: {e}"))?;
    Ok(key)
}

/// 串流解密器：先用檔頭建立，再依序餵入每個區塊。
#[wasm_bindgen]
pub struct Decryptor {
    dec: Option<DecryptorBE32<XChaCha20Poly1305>>,
}

impl Decryptor {
    fn build(head: &[u8], password: &str, cred_hex: &str) -> Result<Decryptor, String> {
        check_header(head)?;
        let cred = parse_hex32(cred_hex)?;
        let key = derive_key(password, &head[6..22], &cred)?;
        let cipher = XChaCha20Poly1305::new(key.as_slice().into());
        let dec = DecryptorBE32::from_aead(cipher, head[22..HEADER_LEN].into());
        Ok(Decryptor { dec: Some(dec) })
    }

    fn step_next(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        if chunk.len() != CHUNK + TAG {
            return Err(BAD_PW.into());
        }
        let dec = self.dec.as_mut().ok_or("解密器已結束")?;
        dec.decrypt_next(chunk).map_err(|_| BAD_PW.to_string())
    }

    fn step_last(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        let dec = self.dec.take().ok_or("解密器已結束")?;
        dec.decrypt_last(chunk).map_err(|_| BAD_PW.to_string())
    }
}

#[wasm_bindgen]
impl Decryptor {
    /// `head` 是檔案開頭的 `header_len()` 位元組；`cred_hex` 是 64 字元十六進位憑證。
    #[wasm_bindgen(constructor)]
    pub fn new(head: &[u8], password: &str, cred_hex: &str) -> Result<Decryptor, JsError> {
        Self::build(head, password, cred_hex).map_err(|e| JsError::new(&e))
    }

    /// 解開一個「非最後」的區塊（長度必須剛好是 `chunk_len()`）
    pub fn next(&mut self, chunk: &[u8]) -> Result<Vec<u8>, JsError> {
        self.step_next(chunk).map_err(|e| JsError::new(&e))
    }

    /// 解開最後一個區塊並結束；之後這個解密器不能再用
    pub fn last(&mut self, chunk: &[u8]) -> Result<Vec<u8>, JsError> {
        self.step_last(chunk).map_err(|e| JsError::new(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const CRED_HEX: &str = "4242424242424242424242424242424242424242424242424242424242424242";

    /// 用桌面版產生的黃金測試檔，驗證網頁版與桌面版格式一致
    fn decrypt_all(bytes: &[u8], password: &str, cred: &str) -> Result<Vec<u8>, String> {
        let head = &bytes[..HEADER_LEN];
        let mut d = Decryptor::build(head, password, cred)?;
        let body = &bytes[HEADER_LEN..];
        let n = chunk_len();
        let mut out = vec![];
        let mut i = 0;
        loop {
            let end = (i + n).min(body.len());
            if end == body.len() {
                out.extend(d.step_last(&body[i..end])?);
                return Ok(out);
            }
            out.extend(d.step_next(&body[i..end])?);
            i = end;
        }
    }

    fn expected(size: usize) -> Vec<u8> {
        (0..size).map(|i| (i.wrapping_mul(131) % 251) as u8).collect()
    }

    #[test]
    fn golden_files_from_desktop_decrypt_correctly() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut seen = 0;
        for size in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, CHUNK * 3, CHUNK * 3 + 7] {
            let bytes = std::fs::read(dir.join(format!("golden_{size}.cert"))).unwrap();
            assert_eq!(check_header(&bytes).unwrap(), 9);
            assert_eq!(decrypt_all(&bytes, "golden-password", CRED_HEX).unwrap(), expected(size), "size {size}");
            seen += 1;
        }
        assert_eq!(seen, 7);
    }

    #[test]
    fn wrong_password_wrong_credential_and_tamper_fail() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let bytes = std::fs::read(dir.join("golden_65537.cert")).unwrap();
        assert!(decrypt_all(&bytes, "nope", CRED_HEX).is_err());
        let other = "11".repeat(32);
        assert!(decrypt_all(&bytes, "golden-password", &other).is_err());
        let mut bad = bytes.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(decrypt_all(&bad, "golden-password", CRED_HEX).is_err());
        // 截斷（少了最後一塊）不可被當成完整檔案
        let cut = &bytes[..HEADER_LEN + chunk_len()];
        assert!(decrypt_all(cut, "golden-password", CRED_HEX).is_err());
    }

    #[test]
    fn rejects_non_cert_and_bad_credential_text() {
        assert!(check_header(b"hello world, definitely not a cert file......").is_err());
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let bytes = std::fs::read(dir.join("golden_1.cert")).unwrap();
        assert!(Decryptor::build(&bytes[..HEADER_LEN], "x", "zz").is_err());
        assert!(Decryptor::build(&bytes[..HEADER_LEN], "x", &"g".repeat(64)).is_err());
    }
}
