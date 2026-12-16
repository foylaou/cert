# 網頁解密（Vite + React + WebAssembly）

在瀏覽器裡直接解開桌面版產生的 `.cert`（CERT2）檔案。檔案、密碼、憑證都只在瀏覽器分頁內處理，不上傳。

## 開發

```bash
cd web
npm install
npm run dev        # 先用 wasm-pack 編譯 Rust，再啟動 Vite
npm test           # Rust 編譯成 WASM 後，用 vitest 解密桌面版產生的測試檔
npm run build      # 產出 dist/（含 CSP），可放到任何靜態空間
```

需要 Rust 的 `wasm32-unknown-unknown` 目標：`rustup target add wasm32-unknown-unknown`。

## 結構

- `wasm/`：Rust → WASM，只做解密（與桌面版 `src/crypto.rs` 同格式），**不含任何應用憑證**。
- `src/lib/`：憑證解析、串流解密（一次只讀一個 64 KiB 區塊）、輸出（Chrome/Edge 寫入資料夾；其他瀏覽器走記憶體下載）。
- `wasm/tests/fixtures/`：桌面版產生的黃金測試檔（測試專用憑證 #9、密碼 `golden-password`，不是正式憑證）。
  重新產生：`cargo test --release make_web_golden -- --ignored`（在專案根目錄）。

## 安全重點

- 應用憑證由使用者貼上，只存在分頁記憶體，關閉即清除；網站本身不含憑證。
- 正式建置會加上 CSP：只允許同源腳本、不允許連到其他網站，即使頁面被注入程式碼也無法把憑證或密碼傳出去。
- 解密失敗不會留下半成品；輸出到資料夾時同名檔案不會被覆蓋，會自動改名。
