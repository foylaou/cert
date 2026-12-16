/** 解密結果的輸出目的地。 */
export interface Sink {
  write(chunk: Uint8Array): Promise<void>
  /** 完成寫入。若是記憶體輸出，會回傳 blob 讓呼叫端觸發下載 */
  close(): Promise<{ name: string; blob?: Blob }>
  /** 失敗時呼叫：丟棄已寫入的內容，不留下半成品檔案 */
  abort(): Promise<void>
}

export interface SinkFactory {
  create(name: string): Promise<Sink>
}

/** 記憶體輸出（所有瀏覽器可用；大檔案會吃記憶體） */
export function memorySinkFactory(maxBytes = 2 * 1024 ** 3): SinkFactory {
  return {
    async create(name) {
      const parts: Uint8Array<ArrayBuffer>[] = []
      let size = 0
      return {
        async write(chunk) {
          size += chunk.length
          if (size > maxBytes) throw new Error('檔案太大，此瀏覽器無法處理。請改用 Chrome 或 Edge')
          parts.push(chunk.slice())
        },
        async close() {
          return { name, blob: new Blob(parts) }
        },
        async abort() {
          parts.length = 0
        },
      }
    },
  }
}

// File System Access API（Chrome / Edge）。型別尚未納入 TS 內建定義，這裡只宣告用到的部分。
interface FsWritable {
  write(data: Uint8Array): Promise<void>
  close(): Promise<void>
  abort(): Promise<void>
}
interface FsFileHandle {
  createWritable(): Promise<FsWritable>
}
interface FsDirHandle {
  getFileHandle(name: string, opts?: { create?: boolean }): Promise<FsFileHandle>
}

export function canPickDirectory(): boolean {
  return typeof (globalThis as { showDirectoryPicker?: unknown }).showDirectoryPicker === 'function'
}

/** 請使用者選一個輸出資料夾。必須在點擊事件裡直接呼叫（瀏覽器要求使用者手勢）。 */
export async function pickDirectory(): Promise<FsDirHandle> {
  const pick = (globalThis as unknown as { showDirectoryPicker: (o?: object) => Promise<FsDirHandle> })
    .showDirectoryPicker
  return pick({ mode: 'readwrite' })
}

/** 檔名已存在時改名成「名稱 (1).副檔名」，絕不覆蓋使用者原有的檔案 */
export async function uniqueName(dir: FsDirHandle, name: string): Promise<string> {
  const dot = name.lastIndexOf('.')
  const [base, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, '']
  for (let i = 0; i < 1000; i++) {
    const candidate = i === 0 ? name : `${base} (${i})${ext}`
    try {
      await dir.getFileHandle(candidate) // 存在就不丟錯
    } catch {
      return candidate // 不存在 → 可用
    }
  }
  throw new Error('找不到可用的檔名')
}

export function directorySinkFactory(dir: FsDirHandle): SinkFactory {
  return {
    async create(name) {
      const finalName = await uniqueName(dir, name)
      const handle = await dir.getFileHandle(finalName, { create: true })
      const w = await handle.createWritable() // 寫入暫存，close() 才會正式生效
      return {
        write: (chunk) => w.write(chunk),
        async close() {
          await w.close()
          return { name: finalName }
        },
        abort: () => w.abort(),
      }
    },
  }
}

export function downloadBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
