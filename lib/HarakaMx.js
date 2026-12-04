import net from 'node:net'
import os from 'node:os'
import url from 'node:url'

import { config } from './config.js'

/**
 * A mail exchanger: from DNS, a host[:port] string, an smtp:// or lmtp:// URL, or an object.
 * @typedef {object} MxFields
 * @property {string} [exchange] hostname or IP
 * @property {string} [path] unix socket path
 * @property {number} [priority]
 * @property {number} [port]
 * @property {string} [bind] local IP to send from
 * @property {string} [bind_helo]
 * @property {boolean} [using_lmtp]
 * @property {string} [auth_user]
 * @property {string} [auth_pass]
 * @property {string} [auth_type]
 * @property {boolean | string | object} [tls] STARTTLS mode, such as 'required'
 * @property {string} [from_dns] the domain whose MX lookup found it
 */

/** @param {string} str a URL userinfo part */
function decode(str) {
  try {
    return decodeURIComponent(str)
  } catch {
    return str // a stray % that isn't an escape
  }
}

export default class HarakaMx {
  /**
   * @param {string | MxFields | HarakaMx} [obj]
   * @param {string} [domain] the domain it's an MX for
   */
  constructor(obj = {}, domain) {
    if (obj instanceof HarakaMx) return obj

    switch (typeof obj) {
      case 'string':
        ;/mtp:\/\//.test(obj) ? this.fromUrl(obj) : this.fromString(obj)
        break
      case 'object':
        this.fromObject(obj)
        break
    }

    if (this.priority === undefined) {
      /** @type {number} */
      this.priority = 0
    }

    if (domain && this.from_dns === undefined) {
      this.from_dns = domain.toLowerCase()
    }

    if (process.env.NODE_ENV !== 'test') {
      if (this.bind_helo === undefined) {
        this.bind_helo = /** @type {string} */ (config.get('me')) || os.hostname()
      }
    }
  }

  /** @param {MxFields} obj */
  fromObject(obj) {
    if (obj.exchange !== undefined) this.exchange = obj.exchange
    if (obj.path !== undefined) this.path = obj.path
    if (obj.priority !== undefined) this.priority = obj.priority
    if (obj.port !== undefined) this.port = obj.port
    if (obj.bind !== undefined) this.bind = obj.bind
    if (obj.bind_helo !== undefined) this.bind_helo = obj.bind_helo
    if (obj.using_lmtp !== undefined) this.using_lmtp = obj.using_lmtp
    if (obj.auth_user !== undefined) this.auth_user = obj.auth_user
    if (obj.auth_pass !== undefined) this.auth_pass = obj.auth_pass
    if (obj.auth_type !== undefined) this.auth_type = obj.auth_type
    if (obj.tls !== undefined) this.tls = obj.tls
    if (obj.from_dns !== undefined) this.from_dns = obj.from_dns
  }

  /** @param {string} str */
  fromString(str) {
    // Bracketed: [host] or [host]:port
    if (str.startsWith('[')) {
      const end = str.indexOf(']')
      if (end > 0) {
        this.exchange = str.slice(1, end).toLowerCase()
        if (str[end + 1] === ':') {
          const port = parseInt(str.slice(end + 2), 10)
          if (port >= 1 && port <= 65535) this.port = port
        }
        return
      }
    }

    // Unbracketed but a valid IPv6 literal: the whole string is the host
    if (net.isIPv6(str)) {
      this.exchange = str.toLowerCase()
      return
    }

    // Hostname or IPv4, optionally followed by :port
    const colon = str.lastIndexOf(':')
    if (colon > 0 && /^\d+$/.test(str.slice(colon + 1))) {
      const port = parseInt(str.slice(colon + 1), 10)
      if (port >= 1 && port <= 65535) {
        this.exchange = str.slice(0, colon).toLowerCase()
        this.port = port
        return
      }
    }

    this.exchange = str.toLowerCase()
  }

  /** @param {string} str */
  fromUrl(str) {
    const dest = new url.URL(str)

    switch (dest.protocol) {
      case 'smtp:':
        break
      case 'lmtp:':
        this.using_lmtp = true
        break
    }

    if (dest.hostname) this.exchange = dest.hostname.toLowerCase()
    if (dest.port) this.port = parseInt(dest.port)
    if (dest.username) this.auth_user = decode(dest.username)
    if (dest.password) this.auth_pass = decode(dest.password)
  }

  /** @returns {string} */
  toUrl() {
    const host = net.isIPv6(this.exchange) ? `[${this.exchange}]` : this.exchange
    if (this.path) {
      return new url.URL(`file://${host || 'localhost'}${this.path}`).href
    }
    const proto = this.using_lmtp ? 'lmtp://' : 'smtp://'
    const auth = this.auth_user ? `${encodeURIComponent(this.auth_user)}:****@` : ''
    const port = this.port ? `:${this.port}` : ''
    return new url.URL(`${proto}${auth}${host}${port}`).href
  }

  /** @returns {string} */
  toString() {
    const from_dns = this.from_dns ? ` (via DNS)` : ''
    return `MX ${this.priority} ${this.toUrl()}${from_dns}`
  }
}
