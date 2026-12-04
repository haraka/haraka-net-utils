import net from 'node:net'
import os from 'node:os'

import { split_hostname } from '@haraka/tld'
import ipaddr from 'ipaddr.js'

import { config } from './lib/config.js'
import { getDnsResolver } from './lib/dns_config.js'
import { get_public_ip } from './lib/get_public_ip.js'
import {
  is_private_ipv4,
  is_private_ipv6,
  is_local_ipv4,
  is_local_ipv6,
  is_private_ip,
} from './lib/ip.js'

export { config, set_config } from './lib/config.js'
export { getDnsResolver } from './lib/dns_config.js'
export { ready } from '@haraka/tld'
export { get_mx, get_implicit_mx, resolve_mx_hosts } from './lib/get_mx.js'
export { default as HarakaMx } from './lib/HarakaMx.js'
export { LineSocket, add_line_processor } from './lib/line_socket.js'
export { endpoint, Endpoint, parseSockaddr } from './lib/endpoint.js'
export { default as HostPool } from './lib/host_pool.js'
export {
  get_public_ip,
  is_private_ipv4,
  is_private_ipv6,
  is_local_ipv4,
  is_local_ipv6,
  is_private_ip,
  // backwards compatibility for non-public modules. Sunset: v3.0
  is_private_ip as is_rfc1918,
}

/** @type {string[]} */
const locallyBoundIPs = []

/**
 * @typedef {object} ProxyLine
 * @property {'haproxy'} type
 * @property {'TCP4' | 'TCP6'} proto
 * @property {string} src_ip
 * @property {string} src_port
 * @property {string} dst_ip
 * @property {string} dst_port
 */
/** @typedef {import('./lib/HarakaMx.js').MxFields} MxFields */
/** @typedef {import('./lib/endpoint.js').Sockaddr} Sockaddr */

/**
 * @param {number} n
 * @returns {string} dotted-quad IPv4
 */
export function long_to_ip(n) {
  let d = n % 256
  for (let i = 3; i > 0; i--) {
    n = Math.floor(n / 256)
    d = `${n % 256}.${d}`
  }
  return d
}

/**
 * @param {number} d
 * @returns {string}
 */
export function dec_to_hex(d) {
  return d.toString(16)
}

/**
 * @param {string} h
 * @returns {number}
 */
export function hex_to_dec(h) {
  return parseInt(h, 16)
}

/**
 * @param {string} ip
 * @returns {number | false} false if ip isn't IPv4
 */
export function ip_to_long(ip) {
  if (!net.isIPv4(ip)) return false

  const d = ip.split('.')
  return ((+d[0] * 256 + +d[1]) * 256 + +d[2]) * 256 + +d[3]
}

/**
 * @param {string} str
 * @param {string | number} oct1
 * @param {string | number} oct2
 * @returns {boolean} true if both appear in str, without overlapping
 */
export function octets_in_string(str, oct1, oct2) {
  oct1 = String(oct1)
  oct2 = String(oct2)
  let oct1_idx
  let oct2_idx

  // test the largest of the two octets first
  if (oct2.length >= oct1.length) {
    oct2_idx = str.lastIndexOf(oct2)
    if (oct2_idx === -1) return false

    oct1_idx = (
      str.substring(0, oct2_idx) + str.substring(oct2_idx + oct2.length)
    ).lastIndexOf(oct1)
    if (oct1_idx === -1) return false

    return true // both were found
  }

  oct1_idx = str.indexOf(oct1)
  if (oct1_idx === -1) return false

  oct2_idx = (
    str.substring(0, oct1_idx) + str.substring(oct1_idx + oct1.length)
  ).lastIndexOf(oct2)
  if (oct2_idx === -1) return false

  return true
}

/**
 * Whether an IPv4 address appears in a hostname's host part, as decimal octets or hex. Splitting off the domain needs the TLD lists: await ready first.
 * @param {string | null} [ip]
 * @param {string | null} [str] hostname, such as a PTR name
 * @returns {boolean}
 */
export function is_ip_in_str(ip, str) {
  if (!str) return false
  if (!ip) return false
  if (!net.isIPv4(ip)) return false // IPv4 only, for now

  const host_part = split_hostname(str, 1)[0].toString()
  const octets = ip.split('.')

  // See if the 3rd and 4th octets appear in the string
  if (octets_in_string(host_part, octets[2], octets[3])) {
    return true
  }
  // then the 1st and 2nd octets
  if (octets_in_string(host_part, octets[0], octets[1])) {
    return true
  }

  // Whole IP in hex
  let host_part_copy = host_part
  const ip_hex = dec_to_hex(ip_to_long(ip)).padStart(8, '0')
  for (let i = 0; i < 4; i++) {
    const part = host_part_copy.indexOf(ip_hex.substring(i * 2, i * 2 + 2))
    if (part === -1) break
    if (i === 3) return true
    host_part_copy =
      host_part_copy.substring(0, part) + host_part_copy.substring(part + 2)
  }
  return false
}

/**
 * @param {string} ip
 * @returns {boolean} true if ip is bound to an interface on this host
 */
export function on_local_interface(ip) {
  if (locallyBoundIPs.length === 0) {
    const ifList = os.networkInterfaces()
    for (const ifName of Object.keys(ifList)) {
      for (const addr of ifList[ifName]) {
        locallyBoundIPs.push(normalize_ip(addr.address) ?? addr.address)
      }
    }
  }

  // one spelling per address, as is_local_host passes normalized IPs
  return locallyBoundIPs.includes(normalize_ip(ip) ?? ip)
}

/**
 * Whether mail to dst_host would be delivered to this server.
 * @param {string} dst_host hostname or IP
 * @returns {Promise<boolean>} false on DNS errors
 */
export async function is_local_host(dst_host) {
  // Is the destination hostname/IP delivered to a hostname or IP
  // that's local to _this_ mail server?
  const local_ips = []
  const dest_ips = []

  try {
    const public_ip = await get_public_ip()
    if (public_ip) local_ips.push(public_ip)

    const local_hostname = get_primary_host_name()
    local_ips.push(...(await get_ips_by_host(local_hostname)))

    if (net.isIP(dst_host)) {
      dest_ips.push(dst_host)
    } else {
      if (dst_host === local_hostname) return true
      dest_ips.push(...(await get_ips_by_host(dst_host)))
    }
  } catch (ignore) {
    // console.error(ignore.message)
    return false
  }

  // a socket to ::ffff:a.b.c.d reaches the IPv4 host a.b.c.d
  const local = local_ips.map(normalize_ip)
  for (const ip of dest_ips.map(normalize_ip)) {
    if (is_local_ip(ip)) return true
    if (local.includes(ip)) return true
  }
  return false
}

/**
 * @param {string} ip
 * @returns {boolean} true for this host's interface addresses and loopback/link-local IPs
 */
export function is_local_ip(ip) {
  if (on_local_interface(ip)) return true

  if (net.isIPv4(ip)) return is_local_ipv4(ip)
  if (net.isIPv6(ip)) return is_local_ipv6(ip)

  // console.error(`invalid IP address: ${ip}`);
  return false
}

/**
 * @param {string} host
 * @returns {boolean} true for [IPv4] and [IPv6:...] address literals
 */
export function is_ip_literal(host) {
  return get_ipany_re('^\\[(IPv6:)?', '\\]$', '').test(host)
}

/**
 * @param {string} host
 * @returns {boolean} true for an [a.b.c.d] address literal
 */
export function is_ipv4_literal(host) {
  return /^\[(\d{1,3}\.){3}\d{1,3}\]$/.test(host)
}

/**
 * @param {string} ip
 * @param {string[] | null} [ipList]
 * @returns {boolean} true if ip shares a /24 with any IPv4 address in ipList
 */
export function same_ipv4_network(ip, ipList) {
  if (!ipList || !ipList.length) {
    console.error('same_ipv4_network, no ip list!')
    return false
  }
  if (!net.isIPv4(ip)) {
    console.error('same_ipv4_network, IP is not IPv4!')
    return false
  }

  const first3 = ip.split('.').slice(0, 3).join('.')

  for (const listIp of ipList) {
    if (!net.isIPv4(listIp)) {
      console.error('same_ipv4_network, IP in list is not IPv4!')
      continue
    }
    if (first3 === listIp.split('.').slice(0, 3).join('.')) return true
  }
  return false
}

/**
 * @param {string} [prefix]
 * @param {string} [suffix]
 * @param {string} [modifier] RegExp flags
 * @returns {RegExp} matches an IPv4 or IPv6 address, captured as $1
 */
export function get_ipany_re(prefix = '', suffix = '', modifier = 'mg') {
  return new RegExp(
    prefix +
      `(` + // capture group
      `(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))|(?:(?:(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):){6})(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):(?:(?:[0-9a-fA-F]{1,4})))|(?:(?:(?:(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9]))\\.){3}(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9])))))))|(?:(?:::(?:(?:(?:[0-9a-fA-F]{1,4})):){5})(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):(?:(?:[0-9a-fA-F]{1,4})))|(?:(?:(?:(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9]))\\.){3}(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9])))))))|(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})))?::(?:(?:(?:[0-9a-fA-F]{1,4})):){4})(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):(?:(?:[0-9a-fA-F]{1,4})))|(?:(?:(?:(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9]))\\.){3}(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9])))))))|(?:(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):){0,1}(?:(?:[0-9a-fA-F]{1,4})))?::(?:(?:(?:[0-9a-fA-F]{1,4})):){3})(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):(?:(?:[0-9a-fA-F]{1,4})))|(?:(?:(?:(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9]))\\.){3}(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9])))))))|(?:(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):){0,2}(?:(?:[0-9a-fA-F]{1,4})))?::(?:(?:(?:[0-9a-fA-F]{1,4})):){2})(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):(?:(?:[0-9a-fA-F]{1,4})))|(?:(?:(?:(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9]))\\.){3}(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9])))))))|(?:(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):){0,3}(?:(?:[0-9a-fA-F]{1,4})))?::(?:(?:[0-9a-fA-F]{1,4})):)(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):(?:(?:[0-9a-fA-F]{1,4})))|(?:(?:(?:(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9]))\\.){3}(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9])))))))|(?:(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):){0,4}(?:(?:[0-9a-fA-F]{1,4})))?::)(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):(?:(?:[0-9a-fA-F]{1,4})))|(?:(?:(?:(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9]))\\.){3}(?:(?:25[0-5]|(?:[1-9]|1[0-9]|2[0-4])?[0-9])))))))|(?:(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):){0,5}(?:(?:[0-9a-fA-F]{1,4})))?::)(?:(?:[0-9a-fA-F]{1,4})))|(?:(?:(?:(?:(?:(?:[0-9a-fA-F]{1,4})):){0,6}(?:(?:[0-9a-fA-F]{1,4})))?::))))` + // complex ipv4 + ipv6
      `)` + // end capture
      `${suffix}`,
    modifier,
  )
}

// Resolve a hostname to its A and AAAA addresses, reporting both the
// addresses found and any per-family lookup errors. Never throws, so callers
// can decide what a partial or empty result means
/**
 * @param {string} hostname
 * @returns {Promise<{ addrs: string[], errors: NodeJS.ErrnoException[] }>}
 */
export async function getHostIPs(hostname) {
  const addrs = []
  const errors = []

  // defer into a microtask so a synchronous throw (e.g. a non-string
  // hostname) becomes a rejection captured here rather than escaping
  const dns = getDnsResolver()
  const settled = await Promise.allSettled([
    Promise.resolve().then(() => dns.resolve6(hostname)),
    Promise.resolve().then(() => dns.resolve4(hostname)),
  ])
  for (const res of settled) {
    if (res.status === 'fulfilled') addrs.push(...res.value)
    else errors.push(res.reason)
  }

  return { addrs, errors }
}

/**
 * @param {string} hostname
 * @returns {Promise<string[]>} its IPv6 and IPv4 addresses, deduplicated; empty if lookups fail
 */
export async function get_ips_by_host(hostname) {
  const { addrs } = await getHostIPs(hostname)
  return [...new Set(addrs)]
}

/**
 * @param {string} ipv6
 * @returns {string} reversed nibbles, as in ip6.arpa names (without the suffix)
 * @throws on an invalid address
 */
export function ipv6_reverse(ipv6) {
  ipv6 = ipaddr.parse(ipv6)
  return ipv6
    .toNormalizedString()
    .split(':')
    .map((n) => parseInt(n, 16).toString(16).padStart(4, '0'))
    .join('')
    .split('')
    .reverse()
    .join('.')
}

/**
 * @param {string} ipv6
 * @returns {boolean} true unless it's a valid unicast address
 */
export function ipv6_bogus(ipv6) {
  try {
    return ipaddr.parse(ipv6).range() !== 'unicast'
  } catch (e) {
    // If we get an error from parsing, return true for bogus.
    console.error(`ipv6_bogus(${ipv6}): ${e.message}`)
    return true
  }
}

// `item` is a CIDR string like "10.0.0.0/8" or a bare IP. Returns true if
// the network described by `item` contains `ip`. Caller must ensure `ip` is
// a valid IPv4/IPv6 literal — non-IPs short-circuit before this is called.
function cidr_contains_ip(item, ip) {
  const [c_net, c_mask_str] = item.split('/')
  if (!net.isIP(c_net)) return false
  let network
  let addr
  try {
    // zone IDs such as %br-abc pass net.isIP but make ipaddr.js throw
    network = ipaddr.parse(c_net.split('%')[0])
    addr = ipaddr.parse(ip.split('%')[0])
  } catch {
    return false
  }
  const max = network.kind() === 'ipv4' ? 32 : 128
  // a missing or invalid mask leaves the single address
  const bits = /^\d{1,3}$/.test(c_mask_str ?? '') ? Number(c_mask_str) : max
  const c_mask = bits <= max ? bits : max

  // ::ffff:10.1.2.3 is the IPv4 host 10.1.2.3, so it matches either spelling.
  // Below /96 a mapped-form entry spans more than ::ffff:0:0/96, so it isn't an IPv4 range.
  if (addr.kind() === 'ipv6' && addr.isIPv4MappedAddress() && network.kind() === 'ipv4') {
    addr = addr.toIPv4Address()
  } else if (
    addr.kind() === 'ipv4' &&
    network.kind() === 'ipv6' &&
    network.isIPv4MappedAddress() &&
    c_mask >= 96
  ) {
    addr = addr.toIPv4MappedAddress()
  }
  // Family mismatch: 1.2.3.4 doesn't live in ::/0, and vice versa.
  if (addr.kind() !== network.kind()) return false
  return addr.match(network, c_mask)
}

/**
 * @param {string[] | Record<string, unknown> | undefined} list IPs and CIDR ranges, as an array or as object keys
 * @param {string} ip
 * @returns {boolean}
 */
export function ip_in_list(list, ip) {
  if (list === undefined) return false

  const isArray = Array.isArray(list)
  if (isArray && list.includes(ip)) return true
  if (!isArray && Object.hasOwn(list, ip)) return true

  // CIDR matching is only meaningful when the query is an IP.
  const isIp = net.isIP(ip)

  for (const item of isArray ? list : Object.keys(list)) {
    if (isIp && cidr_contains_ip(item, ip)) return true
  }
  return false
}

/**
 * @param {string} ip
 * @returns {string | null} canonical form, IPv4-mapped IPv6 as IPv4 and without a zone ID; null if ip isn't an IP
 */
export function normalize_ip(ip) {
  if (!net.isIP(ip)) return null
  // The RFC 4007 zone ID names a local interface and carries no meaning beyond
  // this host. ipaddr.js 2.5.0 throws on zone IDs containing - or . (br-abc, eth0.100).
  const [address] = ip.split('%')
  return ipaddr.process(address).toString()
}

/**
 * @returns {string} the me config, else the OS hostname
 */
export function get_primary_host_name() {
  return config.get('me') || os.hostname()
}

/**
 * Parse a PROXY protocol v1 header line.
 * @param {string | Buffer | null} [line]
 * @returns {ProxyLine | null} null unless it's a valid TCP4 or TCP6 line
 */
export function parse_proxy_line(line) {
  const proxyLine = line?.toString().replace(/\r?\n$/, '')
  const match = /^(?:PROXY )?(TCP4|TCP6|UNKNOWN) (\S+) (\S+) (\d+) (\d+)$/.exec(proxyLine)
  if (!match) return null

  const proto = match[1]
  const src_ip = match[2]
  const dst_ip = match[3]
  const src_port = match[4]
  const dst_port = match[5]

  // the spec allows only these forms; ipaddr.js also accepts 127.1 and 0x7f000001,
  // which Haraka would otherwise treat as non-IPs while ipaddr-based ACLs match them
  if (Number(src_port) > 65535 || Number(dst_port) > 65535) return null

  if (proto === 'TCP4' && net.isIPv4(src_ip) && net.isIPv4(dst_ip)) {
    return { type: 'haproxy', proto, src_ip, src_port, dst_ip, dst_port }
  }

  if (proto === 'TCP6' && net.isIPv6(src_ip) && net.isIPv6(dst_ip)) {
    return { type: 'haproxy', proto, src_ip, src_port, dst_ip, dst_port }
  }

  return null
}

/**
 * @param {string} ip
 * @returns {boolean} true if connection.ini [haproxy] is enabled and its hosts include ip
 */
export function is_haproxy_allowed(ip) {
  const haproxyConfig =
    config.get('connection.ini', {
      booleans: ['+haproxy.enabled'],
    })?.haproxy ?? {}
  const haproxyEnabled = haproxyConfig.enabled !== false
  const haproxy_hosts_ipv4 = []
  const haproxy_hosts_ipv6 = []

  if (!haproxyEnabled) return false

  const normalized_ip = normalize_ip(ip)
  if (!normalized_ip) return false

  for (const host of haproxyConfig.hosts ?? []) {
    if (!host) continue
    if (net.isIPv6(host.split('/')[0])) {
      haproxy_hosts_ipv6.push([
        ipaddr.IPv6.parse(host.split('/')[0]),
        parseInt(host.split('/')[1] || 64),
      ])
    } else {
      haproxy_hosts_ipv4.push([
        ipaddr.IPv4.parse(host.split('/')[0]),
        parseInt(host.split('/')[1] || 32),
      ])
    }
  }

  const ha_list = net.isIPv6(normalized_ip) ? haproxy_hosts_ipv6 : haproxy_hosts_ipv4
  return ha_list.some((element) =>
    ipaddr.parse(normalized_ip).match(element[0], element[1]),
  )
}
