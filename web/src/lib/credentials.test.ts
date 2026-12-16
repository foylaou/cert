import { describe, expect, it } from 'vitest'
import { candidatesFor, credentialCount, parseCredentials } from './credentials'

const K = 'ab'.repeat(32)

describe('parseCredentials', () => {
  it('解析 credentials.keys 格式（含註解、空行、CRLF）', () => {
    const c = parseCredentials(`# 註解\r\n1:${K}\r\n\r\n 2 : ${K.toUpperCase()} \n`)
    expect(c.byId.size).toBe(2)
    expect(c.byId.get(2)).toBe(K)
    expect(c.ignored).toBe(0)
  })
  it('無編號、無法辨識、編號超出範圍', () => {
    const c = parseCredentials(`${K}\nhello\n300:${K}\n1:${K.slice(2)}`)
    expect(c.bare).toEqual([K])
    expect(c.byId.size).toBe(0)
    expect(c.ignored).toBe(3)
    expect(credentialCount(c)).toBe(1)
  })
  it('依編號挑憑證，沒有時退回無編號憑證', () => {
    const c = parseCredentials(`3:${K}\n${'cd'.repeat(32)}`)
    expect(candidatesFor(c, 3)).toEqual([K])
    expect(candidatesFor(c, 4)).toEqual(['cd'.repeat(32)])
  })
})
