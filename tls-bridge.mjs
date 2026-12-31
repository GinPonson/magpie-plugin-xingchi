// 星驰 TLS 指纹桥客户端。
//
// 星驰网关会校验 TLS ClientHello 指纹是否与官方客户端一致：官方 macOS Codex 用 Apple
// SecureTransport，而插件宿主（Bun）自带的 TLS 栈指纹对不上，会被 403
// client_tls_fingerprint_mismatch。这里把发往星驰 API 的请求改投到本机
// SecureTransport 桥（bridge/xingchi-tlsbridge），由它复刻官方客户端指纹转发上游。
//
// 桥按需启动：每次请求前探测桥端口，不在就拉起一个脱离父进程的桥进程；之后常驻复用。
// 这样不需要 launchd / 开机启动项，magpie 或插件宿主重启后下一次请求会自动重新拉起。

import { spawn } from "node:child_process"
import { existsSync, openSync } from "node:fs"
import { connect } from "node:net"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

const packageRoot = dirname(fileURLToPath(import.meta.url))

function parseHttpUrl(value) {
  try {
    const u = new URL(String(value))
    return { host: u.hostname, port: Number(u.port || (u.protocol === "https:" ? 443 : 80)) }
  } catch {
    return null
  }
}

function probe(host, port, timeoutMs) {
  return new Promise(resolve => {
    const socket = connect({ host, port })
    let settled = false
    const done = ok => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(ok)
    }
    socket.setTimeout(timeoutMs, () => done(false))
    socket.once("connect", () => done(true))
    socket.once("error", () => done(false))
  })
}

const wait = ms => new Promise(resolve => setTimeout(resolve, ms))

export class TlsBridge {
  constructor(baseUrl, options = {}) {
    this.base = String(baseUrl ?? "").trim().replace(/\/+$/, "")
    this.target = this.base ? parseHttpUrl(this.base) : null
    this.origin = options.origin
    this.binary = options.binary || process.env.XINGCHI_TLSBRIDGE_BIN || join(packageRoot, "bridge", "xingchi-tlsbridge")
    this.logPath = options.log || process.env.XINGCHI_TLSBRIDGE_LOG || join(homedir(), "Library", "Logs", "xingchi-tlsbridge.log")
    this.starting = null
  }

  get enabled() {
    return !!this.target
  }

  // 把发往星驰 API 的 URL 改写到本地桥；其它域名（或桥未配置时）原样返回
  urlFor(url) {
    if (!this.target) return url
    const raw = typeof url === "string" ? url : url?.url ?? String(url)
    try {
      const u = new URL(raw)
      if (this.origin && u.origin !== this.origin) return url
      return `${this.base}${u.pathname}${u.search}`
    } catch {
      return url
    }
  }

  // 确保本地桥在监听。并发调用共用同一个启动过程；桥挂了会被下一次请求重新拉起。
  async ensure() {
    if (!this.target) return
    if (this.starting) return this.starting
    this.starting = (async () => {
      if (await probe(this.target.host, this.target.port, 300)) return
      if (!existsSync(this.binary)) {
        throw new Error(`xingchi TLS bridge not found: ${this.binary}（请先运行 bridge/build.sh）`)
      }
      let logFd = "ignore"
      try { logFd = openSync(this.logPath, "a") } catch {}
      const child = spawn(this.binary, [], {
        detached: true,
        stdio: ["ignore", logFd, logFd],
        env: process.env,
      })
      child.unref()
      const deadline = Date.now() + 4000
      while (Date.now() < deadline) {
        await wait(60)
        if (await probe(this.target.host, this.target.port, 300)) return
      }
      throw new Error(`xingchi TLS bridge did not start on ${this.base}（日志：${this.logPath}）`)
    })().finally(() => { this.starting = null })
    return this.starting
  }
}
