'use strict'

const dns = require('./lib/dns_config').getDnsResolver()
const net = require('node:net')
const os = require('node:os')

// npm modules
const ipaddr = require('ipaddr.js')
const tlds = require('haraka-tld')

const locallyBoundIPs = []

// export config, so config base path can be overloaded by tests
exports.config = require('haraka-config')

exports.long_to_ip = function (n) {
  let d = n % 256
  for (let i = 3; i > 0; i--) {
    n = Math.floor(n / 256)
    d = `${n % 256}.${d}`
  }
  return d
}

exports.dec_to_hex = function (d) {
  return d.toString(16)
}

exports.hex_to_dec = function (h) {
  return parseInt(h, 16)
}

exports.ip_to_long = function (ip) {
  if (!net.isIPv4(ip)) return false

  const d = ip.split('.')
  return ((+d[0] * 256 + +d[1]) * 256 + +d[2]) * 256 + +d[3]
}

exports.octets_in_string = function (str, oct1, oct2) {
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

exports.is_ip_in_str = function (ip, str) {
  if (!str) return false
  if (!ip) return false
  if (!net.isIPv4(ip)) return false // IPv4 only, for now

  const host_part = tlds.split_hostname(str, 1)[0].toString()
  const octets = ip.split('.')

  // See if the 3rd and 4th octets appear in the string
  if (exports.octets_in_string(host_part, octets[2], octets[3])) {
    return true
  }
  // then the 1st and 2nd octets
  if (exports.octets_in_string(host_part, octets[0], octets[1])) {
    return true
  }

  // Whole IP in hex
  let host_part_copy = host_part
  const ip_hex = exports.dec_to_hex(exports.ip_to_long(ip))
  for (let i = 0; i < 4; i++) {
    const part = host_part_copy.indexOf(ip_hex.substring(i * 2, i * 2 + 2))
    if (part === -1) break
    if (i === 3) return true
    host_part_copy =
      host_part_copy.substring(0, part) + host_part_copy.substring(part + 2)
  }
  return false
}

const {
  is_private_ipv4,
  is_private_ipv6,
  is_local_ipv4,
  is_local_ipv6,
  is_private_ip,
} = require('./lib/ip')

exports.is_private_ipv4 = is_private_ipv4
exports.is_private_ipv6 = is_private_ipv6
exports.is_local_ipv4 = is_local_ipv4
exports.is_local_ipv6 = is_local_ipv6
exports.is_private_ip = is_private_ip

exports.on_local_interface = function (ip) {
  if (locallyBoundIPs.length === 0) {
    const ifList = os.networkInterfaces()
    for (const ifName of Object.keys(ifList)) {
      for (const addr of ifList[ifName]) {
        locallyBoundIPs.push(exports.normalize_ip(addr.address) ?? addr.address)
      }
    }
  }

  // one spelling per address, as is_local_host passes normalized IPs
  return locallyBoundIPs.includes(exports.normalize_ip(ip) ?? ip)
}

exports.is_local_host = async function (dst_host) {
  // Is the destination hostname/IP delivered to a hostname or IP
  // that's local to _this_ mail server?
  const local_ips = []
  const dest_ips = []

  try {
    const public_ip = await exports.get_public_ip()
    if (public_ip) local_ips.push(public_ip)

    const local_hostname = exports.get_primary_host_name()
    local_ips.push(...(await exports.get_ips_by_host(local_hostname)))

    if (net.isIP(dst_host)) {
      dest_ips.push(dst_host)
    } else {
      if (dst_host === local_hostname) return true
      dest_ips.push(...(await exports.get_ips_by_host(dst_host)))
    }
  } catch (ignore) {
    // console.error(ignore.message)
    return false
  }

  // a socket to ::ffff:a.b.c.d reaches the IPv4 host a.b.c.d
  const local = local_ips.map(exports.normalize_ip)
  for (const ip of dest_ips.map(exports.normalize_ip)) {
    if (exports.is_local_ip(ip)) return true
    if (local.includes(ip)) return true
  }
  return false
}

exports.is_local_ip = function (ip) {
  if (exports.on_local_interface(ip)) return true

  if (net.isIPv4(ip)) return is_local_ipv4(ip)
  if (net.isIPv6(ip)) return is_local_ipv6(ip)

  // console.error(`invalid IP address: ${ip}`);
  return false
}

// backwards compatibility for non-public modules. Sunset: v3.0
exports.is_rfc1918 = exports.is_private_ip

exports.is_ip_literal = function (host) {
  return exports.get_ipany_re('^\\[(IPv6:)?', '\\]$', '').test(host)
}

exports.is_ipv4_literal = function (host) {
  return /^\[(\d{1,3}\.){3}\d{1,3}\]$/.test(host)
}

exports.same_ipv4_network = function (ip, ipList) {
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

exports.get_ipany_re = function (prefix = '', suffix = '', modifier = 'mg') {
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
exports.getHostIPs = async function (hostname) {
  const addrs = []
  const errors = []

  // defer into a microtask so a synchronous throw (e.g. a non-string
  // hostname) becomes a rejection captured here rather than escaping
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

exports.get_ips_by_host = async function (hostname, done) {
  const { addrs, errors } = await exports.getHostIPs(hostname)
  const ips = [...new Set(addrs)]
  if (done) done(errors, ips) // callback form also surfaces the errors
  return ips
}

exports.ipv6_reverse = function (ipv6) {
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

exports.ipv6_bogus = function (ipv6) {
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
  // Family mismatch: 1.2.3.4 doesn't live in ::/0, and vice versa.
  if (net.isIPv4(ip) !== net.isIPv4(c_net)) return false
  const c_mask = parseInt(c_mask_str, 10) || (net.isIPv6(c_net) ? 128 : 32)
  return ipaddr.parse(ip).match(ipaddr.parse(c_net), c_mask)
}

exports.ip_in_list = function (list, ip) {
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

exports.normalize_ip = function (ip) {
  if (!net.isIP(ip)) return null
  // The RFC 4007 zone ID names a local interface and carries no meaning beyond
  // this host. ipaddr.js 2.5.0 throws on zone IDs containing - or . (br-abc, eth0.100).
  const [address] = ip.split('%')
  return ipaddr.process(address).toString()
}

exports.get_primary_host_name = function () {
  return exports.config.get('me') || os.hostname()
}

for (const l of ['get_mx', 'get_implicit_mx', 'resolve_mx_hosts']) {
  exports[l] = require('./lib/get_mx')[l]
}

exports.get_public_ip = require('./lib/get_public_ip').get_public_ip

exports.HarakaMx = require('./lib/HarakaMx')

const line_socket = require('./lib/line_socket')
exports.LineSocket = line_socket.LineSocket
exports.add_line_processor = line_socket.add_line_processor

const endpoint_mod = require('./lib/endpoint')
exports.endpoint = endpoint_mod.endpoint
exports.Endpoint = endpoint_mod.Endpoint
exports.parseSockaddr = endpoint_mod.parseSockaddr

exports.HostPool = require('./lib/host_pool')

exports.parse_proxy_line = function (line) {
  const proxyLine = line?.toString().replace(/\r?\n$/, '')
  const match = /^(?:PROXY )?(TCP4|TCP6|UNKNOWN) (\S+) (\S+) (\d+) (\d+)$/.exec(proxyLine)
  if (!match) return null

  const proto = match[1]
  const src_ip = match[2]
  const dst_ip = match[3]
  const src_port = match[4]
  const dst_port = match[5]

  if (proto === 'TCP4' && ipaddr.IPv4.isValid(src_ip) && ipaddr.IPv4.isValid(dst_ip)) {
    return { type: 'haproxy', proto, src_ip, src_port, dst_ip, dst_port }
  }

  if (proto === 'TCP6' && ipaddr.IPv6.isValid(src_ip) && ipaddr.IPv6.isValid(dst_ip)) {
    return { type: 'haproxy', proto, src_ip, src_port, dst_ip, dst_port }
  }

  return null
}

exports.is_haproxy_allowed = function (ip) {
  const haproxyConfig =
    exports.config.get('connection.ini', {
      booleans: ['+haproxy.enabled'],
    })?.haproxy ?? {}
  const haproxyEnabled = haproxyConfig.enabled !== false
  const haproxy_hosts_ipv4 = []
  const haproxy_hosts_ipv6 = []

  if (!haproxyEnabled) return false

  const normalized_ip = exports.normalize_ip(ip)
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
