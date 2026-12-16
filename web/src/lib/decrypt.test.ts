import { readFileSync } from 'node:fs'
import { beforeAll, describe, expect, it } from 'vitest'
import { parseCredentials } from './credentials'
import { decryptFile, outputName } from './decrypt'
import { memorySinkFactory } from './sink'
import { loadWasm } from './wasm'

// 桌面版（src/crypto.rs）產生的黃金測試檔；測試憑證編號 9、密碼 golden-password
const FIX = new URL('../../wasm/tests/fixtures/', import.meta.url)
const CRED = parseCredentials(`# 測試憑證\n9:${'42'.repeat(32)}\n`)
const PW = 'golden-password'
const CHUNK = 64 * 1024

const expected = (n: number) => Uint8Array.from({ length: n }, (_, i) => ((i * 131) >>> 0) % 251)

function fixture(size: number): File {
  return new File([readFileSync(new URL(`golden_${size}.cert`, FIX))], `golden_${size}.cert`)
}

async function run(file: File, pw = PW, creds = CRED) {
  const r = await decryptFile(file, pw, creds, memorySinkFactory())
  return new Uint8Array(await r.blob!.arrayBuffer())
}

describe('網頁版解密桌面版產生的檔案', () => {
  beforeAll(async () => {
    await loadWasm(readFileSync(new URL('../wasm-pkg/cert_wasm_bg.wasm', import.meta.url)))
  })

  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, CHUNK * 3, CHUNK * 3 + 7]) {
    it(`大小 ${size}`, async () => {
      expect(await run(fixture(size))).toEqual(expected(size))
    })
  }

  it('輸出檔名與桌面版一致', () => {
    expect(outputName('a.pdf.cert')).toBe('a.pdf')
    expect(outputName('a.txt')).toBe('a.txt.decrypted')
    expect(outputName('.cert')).toBe('.cert.decrypted')
  })

  it('密碼錯誤、憑證錯誤、沒有憑證都會失敗', async () => {
    await expect(run(fixture(CHUNK + 1), 'wrong')).rejects.toThrow('密碼錯誤或檔案已損毀')
    await expect(run(fixture(CHUNK + 1), PW, parseCredentials(`9:${'11'.repeat(32)}`))).rejects.toThrow()
    await expect(run(fixture(1), PW, parseCredentials(`1:${'42'.repeat(32)}`))).rejects.toThrow('#9')
  })

  it('只貼無編號的憑證也能解', async () => {
    expect(await run(fixture(CHUNK + 1), PW, parseCredentials('42'.repeat(32)))).toEqual(expected(CHUNK + 1))
  })

  it('非加密檔、被截斷或竄改的檔案會失敗，且不留下輸出', async () => {
    await expect(run(new File([new Uint8Array(200)], 'x.cert'))).rejects.toThrow('不是有效的加密檔案')
    await expect(run(new File([new Uint8Array(5)], 'x.cert'))).rejects.toThrow('不是有效的加密檔案')
    const bytes = readFileSync(new URL(`golden_${CHUNK * 3}.cert`, FIX))
    await expect(run(new File([bytes.subarray(0, 41 + 2 * (CHUNK + 16))], 'cut.cert'))).rejects.toThrow()
    const bad = Uint8Array.from(bytes)
    bad[bad.length - 1] ^= 1
    let aborted = 0
    const sinks = {
      async create() {
        return {
          async write() {},
          async close() {
            return { name: 'x' }
          },
          async abort() {
            aborted++
          },
        }
      },
    }
    await expect(decryptFile(new File([bad], 'bad.cert'), PW, CRED, sinks)).rejects.toThrow()
    expect(aborted).toBe(1)
  })
})
