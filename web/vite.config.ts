import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'

// 正式建置時加上內容安全政策（CSP）：只允許同源腳本，且不允許連到其他網站。
// 就算頁面被注入了惡意程式碼，也無法把使用者貼上的憑證或密碼傳出去。
// （GitHub Pages 不能自訂 HTTP 標頭，所以用 <meta> 方式。）
function csp(): Plugin {
  return {
    name: 'cert-csp',
    apply: 'build',
    transformIndexHtml(html) {
      const policy = [
        "default-src 'self'",
        "script-src 'self' 'wasm-unsafe-eval'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
      ].join('; ')
      return html.replace('<head>', `<head>\n    <meta http-equiv="Content-Security-Policy" content="${policy}" />`)
    },
  }
}

export default defineConfig({
  // 相對路徑：不管放在 xxx.github.io/ 還是 xxx.github.io/repo/ 都能用
  base: './',
  plugins: [react(), csp()],
})
