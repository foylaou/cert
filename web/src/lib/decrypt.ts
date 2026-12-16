import { type Credentials, candidatesFor } from './credentials'
import type { SinkFactory } from './sink'
import { Decryptor, chunk_len, header_cred_id, header_len } from './wasm'

export interface DecryptResult {
  /** 實際輸出的檔名 */
  name: string
  /** 記憶體輸出時才有 */
  blob?: Blob
}

/** 解密後的檔名：去掉 .cert；沒有 .cert 結尾就加 .decrypted（與桌面版一致） */
export function outputName(name: string): string {
  const n = name.endsWith('.cert') ? name.slice(0, -5) : ''
  return n || `${name}.decrypted`
}

async function readSlice(file: Blob, start: number, end: number): Promise<Uint8Array> {
  return new Uint8Array(await file.slice(start, end).arrayBuffer())
}

const NOT_CERT = '不是有效的加密檔案'

/**
 * 串流解密單一檔案：一次只讀一個區塊（64 KiB），不會把整個檔案載入記憶體。
 * 失敗時會呼叫 sink.abort()，不留下半成品。
 */
export async function decryptFile(
  file: Blob & { name?: string },
  password: string,
  creds: Credentials,
  sinks: SinkFactory,
  onProgress?: (done: number, total: number) => void,
): Promise<DecryptResult> {
  const hLen = header_len()
  const cLen = chunk_len()
  const total = file.size
  // 檔頭 + 至少一個區塊（空檔案加密後也有 16 位元組的驗證標籤）
  if (total < hLen + 16) throw new Error(NOT_CERT)

  const head = await readSlice(file, 0, hLen)
  let credId: number
  try {
    credId = header_cred_id(head)
  } catch {
    throw new Error(NOT_CERT)
  }
  const candidates = candidatesFor(creds, credId)
  if (candidates.length === 0) {
    throw new Error(`此檔案使用應用憑證 #${credId}，你貼上的憑證裡沒有這一把`)
  }

  // 憑證只有一個候選時直接用；多個（只貼了無編號憑證）時逐一嘗試第一個區塊
  const bodyLen = total - hLen
  const chunks = Math.ceil(bodyLen / cLen)
  const firstEnd = hLen + Math.min(cLen, bodyLen)
  const first = await readSlice(file, hLen, firstEnd)

  let dec: Decryptor | null = null
  let firstOut: Uint8Array | null = null
  let lastErr: unknown = null
  for (const cred of candidates) {
    const d = new Decryptor(head, password, cred)
    try {
      firstOut = chunks === 1 ? d.last(first) : d.next(first)
      dec = d
      break
    } catch (e) {
      lastErr = e
      d.free()
    }
  }
  if (!dec || !firstOut) throw lastErr instanceof Error ? lastErr : new Error('密碼錯誤或檔案已損毀')

  const sink = await sinks.create(outputName(file.name ?? 'file.cert'))
  try {
    await sink.write(firstOut)
    let done = first.length
    onProgress?.(done, bodyLen)
    for (let i = 1; i < chunks; i++) {
      const start = hLen + i * cLen
      const end = Math.min(start + cLen, total)
      const buf = await readSlice(file, start, end)
      const out = i === chunks - 1 ? dec.last(buf) : dec.next(buf)
      await sink.write(out)
      done += buf.length
      onProgress?.(done, bodyLen)
    }
    return await sink.close()
  } catch (e) {
    await sink.abort().catch(() => {})
    throw e
  } finally {
    dec.free()
  }
}
