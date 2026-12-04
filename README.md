[![CI][ci-img]][ci-url] [![Code Coverage][cov-img]][cov-url] [![Code Quality][qlty-img]][qlty-url]

# @haraka/net-utils

This module provides network utility functions.

## Usage

```js
import * as net_utils from '@haraka/net-utils'
```

### ready

A promise that settles once the TLD lists `is_ip_in_str` splits hostnames with are loaded. Await it before calling `is_ip_in_str`.

### set_config

Settings (`me`, `smtp.ini`, `connection.ini`, `net-utils.ini`) come from `@haraka/config`. To read them from another config tree, as tests do:

```js
net_utils.set_config(net_utils.config.module_config('/path/to/test'))
```

### getDnsResolver

The shared `node:dns` promises `Resolver` that every lookup here uses, built from `net-utils.ini` `[dns]`. Tests can point it at a test DNS server:

```js
net_utils.getDnsResolver().setServers(['127.0.0.1:5353'])
```

It is rebuilt when `net-utils.ini` or the config set by `set_config()` changes, which drops such changes.

### ip_to_long

```js
// Convert IPv4 to long
const long = net_utils.ip_to_long('11.22.33.44') // 185999660
```

### long_to_ip

```js
// Convert long to IPv4
const ip = net_utils.long_to_ip(185999660) // 11.22.33.44
```

### dec_to_hex

```js
// Convert decimal to hex
const hex = net_utils.dec_to_hex(20111104) // 132df00
```

### hex_to_dec

```js
// Convert hex to decimal
const dec = net_utils.hex_to_dec('132df00') // 20111104
```

### normalize_ip

Normalizes an IPv4 or IPv6 address to canonical form. Returns `null` for invalid input. IPv4-mapped IPv6 addresses are converted to IPv4.

```js
net_utils.normalize_ip('1.2.3.4') // '1.2.3.4'
net_utils.normalize_ip('0000:0000:0000:0000:0000:0000:0000:0001') // '::1'
net_utils.normalize_ip('::ffff:127.0.0.1') // '127.0.0.1'
net_utils.normalize_ip('not-an-ip') // null
```

### is_local_ipv4

```js
// Is IPv4 address loopback (this host)?
net_utils.is_local_ipv4('127.0.0.200') // true (localhost)
net_utils.is_local_ipv4('169.254.0.0') // false (link local: see is_private_ipv4)
net_utils.is_local_ipv4('226.0.0.1') // false
```

### is_private_ipv4

```js
// Is IPv4 address in RFC 1918 private or RFC 3927 link local space?
net_utils.is_private_ipv4('10.0.0.0') // true
net_utils.is_private_ipv4('192.168.0.0') // true
net_utils.is_private_ipv4('172.16.0.0') // true
net_utils.is_private_ipv4('169.254.0.0') // true (link local)
```

### is_local_ipv6

```js
// Is IPv6 addr loopback (this host)?
net_utils.is_local_ipv6('::1') // true (localhost)
net_utils.is_local_ipv6('fe80::') // false (link local: see is_private_ipv6)
```

### is_private_ipv6

```js
// Is IPv6 addr link local or unique local?
net_utils.is_private_ipv6('fe80::') // true (link local)
net_utils.is_private_ipv6('fc00::') // true (unique local)
net_utils.is_private_ipv6('fd00::') // true (unique local)
```

### is_private_ip

Determines if an IPv4 or IPv6 address is on a "private" network.
For IPv4, returns true if is_private_ipv4 or is_local_ipv4 are true
For IPv6, returns true if is_private_ipv6 or is_local_ipv6 are true

### is_local_host

Checks to see if a host name matches our server hostname or resolves to any local ip. Local IPs include those bound to a local network interface and public IPs discovered with STUN.

### is_local_ip

Checks to see if an IP is bound locally or an IPv4 or IPv6 localhost address.

### ip_in_list

```js
// searches for 'ip' as a hash key in the list object or array
// ip can be a host, an IP, or an IPv4 or IPv6 range
net_utils.ip_in_list(object, ip)
net_utils.ip_in_list(array, ip)
net_utils.ip_in_list(tls.no_tls_hosts, '127.0.0.5')
```

### getHostIPs

Returns an array of all the IPv4 and IPv6 addresses of the provided hostname. The returned promise resolves with arrays of addresses and errors.

```js
const { addrs, errors } = await net_utils.getHostIPs('host.example.com')
```

### get_ips_by_host

Returns an array of all the IPv4 and IPv6 addresses of the provided hostname. The returned promise resolves with a (possibly empty) array.

```js
const ips = await net_utils.get_ips_by_host(domain)
for (const ip of ips) {
  // do something with the IPs
}
```

For the lookup errors, use `getHostIPs`.

### parse_proxy_line

Parses an HAProxy PROXY protocol v1 line. Accepts the full line (`PROXY TCP4 …`) or the payload after the command word (`TCP4 …`, as Haraka passes to `cmd_proxy`). Strips a trailing newline if present. Returns `null` for invalid or unsupported lines (including `UNKNOWN`).

```js
net_utils.parse_proxy_line('PROXY TCP4 127.0.0.1 127.0.0.2 42310 465')
// {
//   type: 'haproxy',
//   proto: 'TCP4',
//   src_ip: '127.0.0.1',
//   src_port: '42310',
//   dst_ip: '127.0.0.2',
//   dst_port: '465',
// }

net_utils.parse_proxy_line('TCP6 ::1 ::1 2525 25') // same shape, proto: 'TCP6'
net_utils.parse_proxy_line('UNKNOWN 1.2.3.4 1.2.3.4 2525 25') // null
```

### is_haproxy_allowed

Returns whether a connecting IP is allowed to send the HAProxy PROXY command, based on `connection.ini` `[haproxy]` settings. The IP is normalized before matching. Hosts may be listed as exact addresses or CIDR ranges. Returns `false` when HAProxy is disabled, the IP is invalid, or no host entry matches (including an empty `hosts[]` list).

Configure in `config/connection.ini`:

```ini
[haproxy]
enabled = true
hosts[] = 10.0.0.1
hosts[] = 10.0.0.0/24
hosts[] = 2001:db8::1
```

```js
net_utils.is_haproxy_allowed('10.0.0.1') // true if listed or in a matching CIDR
net_utils.is_haproxy_allowed('8.8.8.8') // false
net_utils.is_haproxy_allowed('::ffff:10.0.0.1') // true when 10.0.0.1 is listed
```

### get_mx

```js
try {
  const mxList = await net_utils.get_mx(domain)
  for (const mx of mxList) {
    // do something with each mx
  }
} catch (err) {
  // handle any errors
}
```

### HarakaMx

An object class representing a MX. HarakaMx objects may contain the following properties:

```js
{
  exchange: '', // required: a FQDN or IP address
  path: '', // the file path to a socket
  priority: 0, // integer, a MX priority.
  port: 25, // integer: an alternate port
  bind: '', // an outbound IP address to bind to
  bind_helo: '', // an outbound helo hostname
  using_lmtp: false, // boolean, specify LMTP delivery
  auth_user: '', // an AUTH username (required if AUTH is desired)
  auth_pass: '', // an AUTH password (required if AUTH is desired)
  auth_type: '', // an AUTH type that should be used with the MX.
  tls: '', // STARTTLS mode: none, opportunistic, required, or verified
  from_dns: '', // the DNS name from which the MX was queried
}
```

Create a HarakaMx object in The Usual Way:

```js
import { HarakaMx } from '@haraka/net-utils'
const myMx = new HarakaMx(parameter)
```

The parameter can be one of:

- A string in any of the following formats:
  - hostname
  - hostname:port
  - IPv4
  - IPv4:port
  - [IPv6]
  - [IPv6]: port
- A [URL](https://nodejs.org/docs/latest-v20.x/api/url.html) string
  - smtp://mail.example.com:25
  - lmtp://int-mail.example.com:24
  - smtp://user:pass@host.example.com:587
- An object, containing at least an exchange, and any of the other properties listed at the top of this section.

An optional second parameter is an alias for from_dns.

### Endpoint

Parse, format, and bind socket addresses.

```js
import { Endpoint } from '@haraka/net-utils'

Endpoint.parse('[2001:db8::1]:25').toString() // '[2001:db8::1]:25'
Endpoint.parse('2001:db8::1:25', 587).port // 587, a bare IPv6 is all host
Endpoint.parse('mail.example.com', 25) // { host: 'mail.example.com', port: 25 }
Endpoint.parse('/var/run/haraka.sock:770') // { path, mode: '770' }
Endpoint.parse({ host: '::1' }, 25) // objects get defaultPort too

await Endpoint.parse('[::0]:25').bind(server, { backlog: 0 })
```

`Endpoint.parse(addr, defaultPort)` throws on invalid input: malformed
hosts or IPv4, ports outside 0-65535, and brackets around anything but IPv6.
Put an IPv6 address in brackets to give it a port. `endpoint(addr, defaultPort)`
does the same but returns the Error instead of throwing. Code running in a vm
context, such as Haraka plugins, should use `parse()` because `instanceof
Error` fails across realms.

`new Endpoint({ host, port })` never throws, so it is safe for formatting log
messages.

`bind()` replaces an existing unix socket at the path

[ci-img]: https://github.com/haraka/haraka-net-utils/actions/workflows/ci.yml/badge.svg
[ci-url]: https://github.com/haraka/haraka-net-utils/actions/workflows/ci.yml
[cov-img]: https://codecov.io/github/haraka/haraka-net-utils/coverage.svg
[cov-url]: https://codecov.io/github/haraka/haraka-net-utils
[qlty-img]: https://qlty.sh/gh/haraka/projects/haraka-net-utils/maintainability.svg
[qlty-url]: https://qlty.sh/gh/haraka/projects/haraka-net-utils
