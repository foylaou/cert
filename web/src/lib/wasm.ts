import init, { Decryptor, chunk_len, header_cred_id, header_len } from '../wasm-pkg/cert_wasm.js'
import wasmUrl from '../wasm-pkg/cert_wasm_bg.wasm?url'

let ready: Promise<unknown> | null = null

/** 載入 WASM（只做一次）。測試環境可傳入已讀好的位元組。 */
export function loadWasm(bytes?: BufferSource): Promise<unknown> {
  ready ??= init({ module_or_path: bytes ?? wasmUrl })
  return ready
}

export { Decryptor, chunk_len, header_cred_id, header_len }
