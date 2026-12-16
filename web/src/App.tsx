import { useMemo, useRef, useState } from 'react'
import { credentialCount, parseCredentials } from './lib/credentials'
import { decryptFile } from './lib/decrypt'
import {
  type SinkFactory,
  canPickDirectory,
  directorySinkFactory,
  downloadBlob,
  memorySinkFactory,
  pickDirectory,
} from './lib/sink'
import { loadWasm } from './lib/wasm'

type Status =
  | { kind: 'wait' }
  | { kind: 'run'; pct: number }
  | { kind: 'ok'; name: string }
  | { kind: 'err'; msg: string }

interface Row {
  id: number
  file: File
  status: Status
}

const fmtSize = (n: number) =>
  n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${(n / 1024).toFixed(0)} KB` : n < 1024 ** 3 ? `${(n / 1024 ** 2).toFixed(1)} MB` : `${(n / 1024 ** 3).toFixed(1)} GB`

let nextId = 1

export function App() {
  const [credText, setCredText] = useState('')
  const [rows, setRows] = useState<Row[]>([])
  const [password, setPassword] = useState('')
  const [showPw, setShowPw] = useState(false)
  const [busy, setBusy] = useState(false)
  const [hover, setHover] = useState(false)
  const [notice, setNotice] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const keyInput = useRef<HTMLInputElement>(null)

  const creds = useMemo(() => parseCredentials(credText), [credText])
  const nCreds = credentialCount(creds)
  const ids = [...creds.byId.keys()].sort((a, b) => a - b)
  // 瀏覽器不支援選資料夾，或使用者勾選「改用瀏覽器下載」，或網址帶 ?memory 時，走記憶體下載
  const canPick = canPickDirectory()
  const [forceDownload, setForceDownload] = useState(() => new URLSearchParams(location.search).has('memory'))
  const direct = canPick && !forceDownload
  const ready = nCreds > 0 && password.length > 0 && rows.some((r) => r.status.kind === 'wait' || r.status.kind === 'err')

  const addFiles = (files: FileList | File[]) => {
    const add = [...files].map((file) => ({ id: nextId++, file, status: { kind: 'wait' } as Status }))
    setRows((r) => [...r, ...add])
  }
  const patch = (id: number, status: Status) => setRows((r) => r.map((x) => (x.id === id ? { ...x, status } : x)))

  const start = async () => {
    setNotice('')
    // 必須在點擊事件裡先選輸出資料夾（瀏覽器要求使用者手勢），之後才能長時間處理
    let sinks: SinkFactory
    try {
      sinks = direct ? directorySinkFactory(await pickDirectory()) : memorySinkFactory()
    } catch (e) {
      // 使用者取消（AbortError）不用提示；其他錯誤要讓使用者知道
      if (!(e instanceof DOMException && e.name === 'AbortError')) {
        setNotice(`無法使用這個資料夾：${e instanceof Error ? e.message : String(e)}。請改選其他資料夾，或勾選「改用瀏覽器下載」。`)
      }
      return
    }
    setBusy(true)
    try {
      await loadWasm()
      for (const row of rows) {
        if (row.status.kind === 'ok') continue
        patch(row.id, { kind: 'run', pct: 0 })
        try {
          const r = await decryptFile(row.file, password, creds, sinks, (d, t) =>
            patch(row.id, { kind: 'run', pct: t ? Math.round((d / t) * 100) : 100 }),
          )
          if (r.blob) downloadBlob(r.blob, r.name)
          patch(row.id, { kind: 'ok', name: r.name })
        } catch (e) {
          patch(row.id, { kind: 'err', msg: e instanceof Error ? e.message : String(e) })
        }
      }
    } catch (e) {
      setNotice(`無法載入解密模組：${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <main>
      <header>
        <h1>批量檔案加密工具・網頁解密</h1>
        <p className="sub">在瀏覽器裡直接解開 <code>.cert</code> 檔案。檔案、密碼與憑證都只在這個分頁處理，不會上傳。</p>
      </header>

      <section className="card">
        <h2>1. 應用憑證</h2>
        <p className="muted">貼上桌面版的 <code>credentials.keys</code> 內容，或匯入該檔案。只存在這個分頁的記憶體，關閉分頁就清除。</p>
        <textarea
          value={credText}
          onChange={(e) => setCredText(e.target.value)}
          placeholder={'1:0123abcd…（64 個十六進位字元）'}
          spellCheck={false}
          autoComplete="off"
          rows={3}
        />
        <div className="row">
          <button className="btn" onClick={() => keyInput.current?.click()} disabled={busy}>匯入憑證檔</button>
          <input
            ref={keyInput}
            type="file"
            hidden
            onChange={async (e) => {
              const f = e.target.files?.[0]
              if (f) setCredText(await f.text())
              e.target.value = ''
            }}
          />
          {credText && (
            <button className="link" onClick={() => setCredText('')} disabled={busy}>清除</button>
          )}
          <span className={nCreds > 0 ? 'ok' : 'muted'}>
            {nCreds > 0
              ? `已載入 ${nCreds} 把憑證${ids.length ? `（編號 ${ids.join('、')}）` : ''}${creds.ignored ? `，忽略 ${creds.ignored} 行無法辨識` : ''}`
              : creds.ignored
                ? '格式不正確：每行需為「編號:64 位十六進位」'
                : '尚未載入'}
          </span>
        </div>
      </section>

      <section className="card">
        <h2>2. 選擇檔案</h2>
        <div
          className={`drop${hover ? ' hover' : ''}`}
          onDragOver={(e) => { e.preventDefault(); setHover(true) }}
          onDragLeave={() => setHover(false)}
          onDrop={(e) => { e.preventDefault(); setHover(false); if (!busy) addFiles(e.dataTransfer.files) }}
        >
          <p>將 <code>.cert</code> 檔案拖放到這裡</p>
          <button className="btn" onClick={() => input.current?.click()} disabled={busy}>加入檔案</button>
          <input ref={input} type="file" multiple hidden onChange={(e) => { if (e.target.files) addFiles(e.target.files); e.target.value = '' }} />
        </div>
        {rows.length > 0 && (
          <ul className="files">
            {rows.map((r) => (
              <li key={r.id}>
                <span className="name">{r.file.name}</span>
                <span className="muted size">{fmtSize(r.file.size)}</span>
                <span className="state">
                  {r.status.kind === 'wait' && <span className="muted">待解密</span>}
                  {r.status.kind === 'run' && <span>解密中 {r.status.pct}%</span>}
                  {r.status.kind === 'ok' && <span className="ok">✓ 已輸出 {r.status.name}</span>}
                  {r.status.kind === 'err' && <span className="bad">✗ {r.status.msg}</span>}
                </span>
                {!busy && r.status.kind !== 'run' && (
                  <button className="x" aria-label="移除" onClick={() => setRows((x) => x.filter((y) => y.id !== r.id))}>×</button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <h2>3. 密碼並解密</h2>
        <div className="pw">
          <input
            type={showPw ? 'text' : 'password'}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="輸入加密時使用的密碼"
            autoComplete="off"
            disabled={busy}
          />
          <label><input type="checkbox" checked={showPw} onChange={(e) => setShowPw(e.target.checked)} /> 顯示密碼</label>
        </div>
        {canPick && (
          <label className="opt">
            <input type="checkbox" checked={forceDownload} onChange={(e) => setForceDownload(e.target.checked)} disabled={busy} />{' '}
            不選資料夾，改用瀏覽器下載（適合少量小檔案）
          </label>
        )}
        <p className="muted">
          {direct
            ? '按下「開始解密」後，請選一個輸出資料夾；同名檔案不會被覆蓋，會自動改名。Chrome 不允許直接選「下載」「文件」「桌面」本身，請先建立一個新資料夾（例如「解密結果」）再選它。'
            : '解密結果會存在記憶體，再由瀏覽器下載；大檔案請改用 Chrome 或 Edge 的資料夾模式。'}
        </p>
        <button className="btn primary" disabled={!ready || busy} onClick={start}>{busy ? '解密中…' : '開始解密'}</button>
        {notice && <p className="bad">{notice}</p>}
        {rows.some((r) => r.status.kind === 'err') && !busy && (
          <p className="muted">失敗的檔案可修正後（例如改密碼或憑證）再按一次「開始解密」重試；成功的不會重做。</p>
        )}
      </section>

      <footer className="muted">忘記密碼或沒有對應憑證的檔案無法復原。此頁面不會連線到任何伺服器。</footer>
    </main>
  )
}
