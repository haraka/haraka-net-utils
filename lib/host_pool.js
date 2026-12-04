// Round-robin host pool with dead-host probing and backoff. Generic — no
// SMTP assumptions. Logger is injected via opts; absence is fine (silent).

import net from 'node:net'

import { parseSockaddr } from './endpoint.js'

// Fisher-Yates. Inlined to avoid pulling haraka-utils as a dependency.
/**
 * @template T
 * @param {T[]} array
 * @returns {T[]}
 */
function shuffle(array) {
  let m = array.length
  while (m) {
    const i = Math.floor(Math.random() * m--)
    ;[array[m], array[i]] = [array[i], array[m]]
  }
  return array
}

export default class HostPool {
  /**
   * @param {string} hostports_str — comma/space-separated list of host:port pairs
   *   (port defaults to 25 if omitted), e.g. "1.1.1.1:22, 3.3.3.3:44"
   * @param {number} [retry_secs=10] — how long to wait before re-probing a dead host
   * @param {{ logger?: { warn?: (msg: string) => void, info?: (msg: string) => void }, shuffle?: boolean }} [opts]
   */
  constructor(hostports_str, retry_secs, opts = {}) {
    /** @type {Array<{ host: string, port: number }>} */
    const hosts = (hostports_str || '')
      .trim()
      .split(/[\s,]+/)
      .map((hostport) => {
        try {
          const parsed = parseSockaddr(hostport, 25)
          // `|| 25` keeps the historical "treat literal :0 as missing" contract.
          return { host: parsed.host ?? '', port: parsed.port || 25 }
        } catch {
          return { host: hostport, port: 25 }
        }
      })
    this.hostports_str = hostports_str
    this.hosts = opts.shuffle === false ? hosts : shuffle(hosts)
    /** @type {Record<string, boolean>} hostport => true */
    this.dead_hosts = {}
    this.last_i = 0
    this.retry_secs = retry_secs || 10
    this.logger = opts.logger
  }

  /**
   * Mark a host as failed. After retry_secs we'll re-probe it; if still down
   * we re-arm the timer, otherwise we let it back into the rotation.
   * @param {string} host
   * @param {number | string} port
   */
  failed(host, port) {
    const key = `${host}:${port}`
    const retry_msecs = this.retry_secs * 1000
    this.dead_hosts[key] = true

    const probe_later = () => {
      setTimeout(async () => {
        let alive = false
        try {
          alive = await this.probe_dead_host(host, port)
        } catch {
          // already logged; a host we can't probe stays dead
        }
        if (alive) {
          this.logger?.info?.(`${host} ${key} is back! adding back into pool`)
          delete this.dead_hosts[key]
          return
        }
        this.logger?.warn?.(
          `${host} ${key} is still dead, will retry in ${this.retry_secs} secs`,
        )
        this.dead_hosts[key] = true
        probe_later()
      }, retry_msecs)
    }

    probe_later()
  }

  /**
   * @param {string} host
   * @param {number | string} port
   * @returns {Promise<boolean>} true if it accepts a connection, false if it times out or errors
   */
  probe_dead_host(host, port) {
    this.logger?.info?.(`probing dead host ${host}:${port}`)

    const connect_timeout_ms = 200
    return new Promise((resolve, reject) => {
      try {
        const s = this.get_socket()
        s.setTimeout(connect_timeout_ms, () => {
          s.destroy()
          resolve(false)
        })
        s.on('error', () => {
          s.destroy()
          resolve(false)
        })
        s.connect(port, host, () => {
          s.destroy()
          resolve(true)
        })
      } catch (e) {
        this.logger?.warn?.(`ERROR in probe_dead_host, got error ${e}`)
        reject(e)
      }
    })
  }

  // Overrideable for unit tests.
  /** @returns {import('node:net').Socket} */
  get_socket() {
    return new net.Socket()
  }

  /**
   * Returns the next live host. If every host is marked dead, returns the
   * next one anyway — protects against widespread transient failures making
   * us refuse traffic to a still-functional backend.
   * @returns {{ host: string, port: number }}
   */
  get_host() {
    let host
    let found

    let first_i = this.last_i + 1
    if (first_i >= this.hosts.length) first_i = 0

    for (let i = 0; i < this.hosts.length; ++i) {
      let j = i + first_i
      if (j >= this.hosts.length) j -= this.hosts.length
      host = this.hosts[j]
      const key = `${host.host}:${host.port}`
      if (this.dead_hosts[key]) continue
      this.last_i = j
      found = true
      break
    }

    if (found) return host

    this.logger?.warn?.(
      `no working hosts found, retrying a dead one, config is '${this.hostports_str}'`,
    )
    this.last_i = first_i
    return this.hosts[first_i]
  }
}
