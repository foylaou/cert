/** 解析使用者貼上的憑證。格式與桌面版 credentials.keys 相同：每行 `編號:64位十六進位`。 */
export interface Credentials {
  /** 編號 → 十六進位金鑰 */
  byId: Map<number, string>
  /** 只貼了一串 64 字元、沒有編號時，視為「不限編號」的憑證 */
  bare: string[]
  /** 無法辨識的行（用來提示使用者） */
  ignored: number
}

const HEX64 = /^[0-9a-fA-F]{64}$/

export function parseCredentials(text: string): Credentials {
  const out: Credentials = { byId: new Map(), bare: [], ignored: 0 }
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    const m = /^(\d{1,3})\s*:\s*([0-9a-fA-F]{64})$/.exec(line)
    if (m && Number(m[1]) <= 255) {
      out.byId.set(Number(m[1]), m[2].toLowerCase())
    } else if (HEX64.test(line)) {
      out.bare.push(line.toLowerCase())
    } else {
      out.ignored++
    }
  }
  return out
}

export function credentialCount(c: Credentials): number {
  return c.byId.size + c.bare.length
}

/** 依檔案檔頭的憑證編號挑出要用的憑證；找不到時回傳可嘗試的清單（可能為空） */
export function candidatesFor(c: Credentials, id: number): string[] {
  const exact = c.byId.get(id)
  return exact ? [exact] : c.bare
}
