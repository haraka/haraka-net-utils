# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/).

### Unreleased

### [2.1.1] - 2026-12-06

- fix(line_socket): keep split UTF-8 chars #119
- fix: get_mx throws on A/AAAA temp DNS errors

### [2.1.0] - 2026-12-04

- feat: export getDnsResolver

### [2.0.1] - 2026-12-04

- fix: PROXY: dotted-quad IPv4, ports ≤ 65535
- fix: ip_in_list: /0 matches all addresses
- fix: ip_in_list: IPv4-mapped IPv6 matches IPv4
- fix: is_ip_in_str: hex for 1st octet < 16
- fix: HarakaMx: decode URL user and password

### [2.0.0] - 2026-12-04

- change: publish as @haraka/net-utils
- change: convert to ESM, require Node 24+
- change: exports map; no deep imports
- change: get_mx, get_ips_by_host: drop callbacks
- change: get_public_ip: drop callback
- change: probe_dead_host returns a promise
- change: set_config() replaces assigning .config
- feat: export ready (TLD lists loaded)
- feat: .d.ts generated from JSDoc
- dep: @haraka/config 2, @haraka/tld 2

### [1.11.3] - 2026-12-01

- feat(HarakaMx): accept tls property

### [1.11.2] - 2026-12-01

- fix(normalize_ip): strip IPv6 zone ID

### [1.11.1] - 2026-12-01

- fix(is_local_host): match IPv4-mapped IPv6
- fix(on_local_interface): compare normalized addresses

### [1.11.0] - 2026-11-21

- BREAKING: `is_local_*`: link & unique local are private
- feat: add `is_private_ipv6`

### [1.10.0] - 2026-10-01

- feat(endpoint): add throwing Endpoint.parse()
- fix(endpoint): validate port range and IPv4
- fix(endpoint): accept FQDN with trailing dot
- fix(endpoint): accept bracketed scoped/mapped IPv6
- fix(endpoint): preserve IPv6 zone ID case
- fix(endpoint): trim whitespace, reject null/bool/NaN
- fix(endpoint): apply defaultPort to objects, no NaN
- fix(endpoint): strip brackets from object hosts
- fix(endpoint): bind() only removes unix sockets
- fix(endpoint): bind() closes server if chmod fails

### [1.9.4] - 2026-10-01

- fix(endpoint): prefer complete bare IPv6 hosts (#111)
- deps: bump versions

### [1.9.3] - 2026-08-13

- get_public_ip: quiet, accurate handling when stun is absent (#109)

### [1.9.2] - 2026-06-08

- revert fix(get_ips_by_host). 3 callers (fcrdns, helo.checks, internal)
  - each want incompatible things, replace with getHostIPs
- refactor(get_mx): use sanitize() for log output (#107)
- dep(openssl-wrapper): deleted, not used
- dep(punycode): removed, use url.domainToASCII

### [1.9.1] - 2026-05-31

- fix(get_ips_by_host): async now throws errors
- fix(HostPool): parse host:port via parseSockaddr (IPv6 safe)
- test: use table-drive to reduce boilerplate and boost coverage

### [1.9.0] - 2026-05-27

- feat(endpoint): import from Haraka.
- feat(LineSocket): import from Haraka
- feat(HostPool): import from Haraka.

### [1.8.3] - 2026-05-25

- fix(ip_in_list): use Object.hasOwn so inherited properties cannot match
- fix(is_local_ipv6): cover the full fe80::/10 link-local range
- fix(HarakaMx.fromString): parse hostname:port with any valid port
  - unbracketed IPv6 literal is the full host — use `[IPv6]:port` to set a port
- add proxy helpers #103

### [1.8.2] - 2026-05-11

- fix(get_public_ip): handle STUN errors by logging an error
- nuke get_public_ip_async, get_public_ip is now async
- consolidated both get_public_ip implementations into one

### [1.8.1] - 2026-04-09

- fix(add_line_processor): add MAX_LINE_LENGTH bounds
- fix(get_public_ip): assure STUN response is a valid IP
- fix(get_public_ip): add null guard to config.get
- test: convert runner to node:test
- dep(stun): update to 3.2.0 (#100)

### [1.8.0] - 2026-04-07

- index.js
  - replaced this.xxx with exports.xxx
    — eliminates implicit 'this' dependency that breaks when callers destructure exports
  - removed redundant ? true : false
  - same_ipv4_network: for (let i...) → for...of
  - get_ips_by_host: .map() → for...of with explicit branching
  - ipv6_reverse: function(n) callback → arrow function
  - ipv6_bogus: if (x) return true; return false → return x
  - ip_in_list: for...in → for...of over isArray ? list : Object.keys(list)
    - prevents iteration over inherited properties
- get_mx.js
  - this.get_implicit_mx → exports.get_implicit_mx
- get_public_ip.js
  - e.msg → e.message
  - return new Error(...) → console.error(...), now logs if STUN hangs
- dep(sprintf-js): removed
- deps(all): updated to latest
- remove unnecessary done callbacks, update deps (#95)

### [1.7.2] - 2025-01-31

- deps(all): bump to latest
- deps(eslint): upgrade to v9
- style(prettier): moved config into package.json

### [1.7.1] - 2024-11-13

- deps: bump several versions to latest
- test: fix stale IP, new err code

### [1.7.0] - 2024-04-29

- feat: added HarakaMx #89
- feat: add add_line_processor, aka line_socket.setup_line_processor
- fix(get_public_ip): set timeout in stun request, fixes #84
- test: added get_implicit_mx tests #89
- change: get_mx: don't filter implicit MX errors #89

### [1.6.0] - 2024-04-17

- feat: normalizeDomain, for punycode/IDN names

<!-- prettier-ignore -->
- feat: get*mx now \_also* returns implicit MX records
- feat: added get_implicit_mx
- feat: added resolve_mx_hosts
- doc(Changes): fixed broken tag version links
- doc(CONTRIBUTORS): added
- chore: populate [files] in package.json. Delete .npmignore
- chore(lint): remove duplicate / stale rules from .eslintrc
- dep(punycode): punycode -> punycode.js (avoid name collission)
- chore: refactored get_ips_by_host using Promise.allSettled

### [1.5.4] - 2024-04-02

- Add timeout to DNS Resolver (#83)

### [1.5.3] - 2023-12-15

- dep(punycode): override built-in with trailing /

### [1.5.2] - 2023-12-11

- dep(stun): use updated @msimerson/stun

### [1.5.1] - 2023-12-03

- feat(is_local_host): also match when
  - the mx dest is a hostname that matches our hostname
  - the mx dest matches our public IP (may not be locally bound)
- bump dep versions #78
- test update for node v20 #78
- ci: enable CI tests on PRs #77
- test: increase DNS timeouts from 3s to 5s #77

### [1.5.0] - 2022-12-20

- feat: add async support for get_public_ip #75
- dep: replace vs-stun with stun
- doc: use async/await syntax in examples #74

### [1.4.1] - 2022-07-22

- feat(get_mx): use async/await
- feat(get_mx): call w/o callback for promise API
- test(get_mx): expand and improve test coverage
- chore(ci): use more shared haraka/.github workflows

### [1.3.7] - 2022-06-03

- ci: fix the dependabot allow syntax

### [1.3.6] - 2022-06-01

- chore: replace .release with submodule
- chore(ci): populate test matrix with Node.js LTS versions
- chore(ci): limit dependabot updates to production deps

### [1.3.5] - 2022-05-27

- chore(ci): use shared GHA workflows
- style(es6): use dns.promises internally
- dep(async): replace async dependency with Promise.all
- doc(README): use code fences around examples (vs indention)

### [1.3.4] - 2022-01-05

- promisify get_ips_by_host (backwards compatible)

### [1.3.3] - 2020-01-05

- refactored is_local_host function to return a promise instead of using a callback #65

### [1.3.2] - 2021-12-20

- add is_local_host function #63

### [1.3.1] - 2021-10-13

- get_mx: wrap dns.resolveMx in a try haraka/Haraka#2985
- add .release scripts
- add GH workflow, publish release to NPM upon merge to master

### 1.3.0 - 2021-01-23

- Support passing an array to ip_in_list #60

### 1.2.4 - 2021-01-14

- add "any" IP to is_local_ip
- add TEST-NET-[1-3] to is_private_ip

### 1.2.3 - 2020-12-19

- fix: restore the tests wrapping the resolveMX iterable

### 1.2.2 - 2020-12-15

- get_mx: do not include implicit MX

### [1.2.1] - 2020-11-17

- bump ipaddr.js to 2.0.0 #56

### [1.2.0] - 2020-06-23

- added get_mx
- remove deprecated load_tls_ini
- remove deprecated tls_ini_section_with_defaults

### 1.1.5 - 2020-04-11

- ipv6_bogus: handle parsing broken ipv6 addresses #49
- update async to version 3.0.1 #43

### 1.1.4 - 2019-04-04

- stop is_private_ip from checking if the IP is bound to a local network interface

### 1.1.3 - 2019-03-01

- is_local_ip checks local network interfaces too

### 1.1.2 - 2018-11-03

- add is_local_ip

### 1.1.1 - 2018-07-19

- ip_in_list doesn't throw on empty list

### 1.1.0 - 2018-04-11

- add get_primary_host_name haraka/Haraka#2380

### 1.0.14 - 2018-01-25

- restore tls_ini_section_with_defaults function (deprecated since Haraka 2.0.17)

### 1.0.13 - 2018-01-19

- get_public_ip: assign timer before calling connect #29
  - avoid race where timeout isn't cleared because stun connect errors immediately
- remove TLS functions that have been subsumed into Haraka/tls_socket: tls_ini_section_with_defaults, parse_x509_names, parse_x509_expire, parse_x509, load_tls_dir
- convert concatenated strings to template literals #28
- eslint updates #25, #27
- improved x509 parser #22

### 1.0.10 - 2017-07-27

- added vs-stun as optional dep (from Haraka) #21

### 1.0.9 - 2017-06-16

- lint fixes for compat with eslint 4 #18

### 1.0.8 - 2017-03-08

- skip loading expired x509 (TLS) certs
- make TLS cert dir configurable
- rename certs -> cert (be consistent with haraka/plugins/tls)
- store cert/key as buffers (was strings)

### 1.0.7 - 2017-03-08

- handle undefined tls.ini section

### 1.0.6 - 2017-03-04

- add tls_ini_section_with_defaults()
- add load_tls_dir()
- add parse_x509_names()

### 1.0.5 - 2016-11-20

- add enableSNI TLS option

### 1.0.4 - 2016-10-25

- initialize TLS opts in (section != main) as booleans

### 1.0.3 - 2016-10-25

- added tls.ini loading

[1.2.0]: https://github.com/haraka/haraka-net-utils/releases/tag/1.2.0
[1.2.1]: https://github.com/haraka/haraka-net-utils/releases/tag/1.2.1
[1.3.1]: https://github.com/haraka/haraka-net-utils/releases/tag/1.3.1
[1.3.2]: https://github.com/haraka/haraka-net-utils/releases/tag/1.3.2
[1.3.3]: https://github.com/haraka/haraka-net-utils/releases/tag/1.3.3
[1.3.4]: https://github.com/haraka/haraka-net-utils/releases/tag/1.3.4
[1.3.5]: https://github.com/haraka/haraka-net-utils/releases/tag/1.3.5
[1.3.6]: https://github.com/haraka/haraka-net-utils/releases/tag/1.3.6
[1.3.7]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.3.7
[1.4.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.4.0
[1.4.1]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.4.1
[1.5.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.5.0
[1.5.1]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.5.1
[1.5.2]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.5.2
[1.5.3]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.5.3
[1.5.4]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.5.4
[1.6.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.6.0
[1.7.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.7.0
[1.7.1]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.7.1
[1.7.2]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.7.2
[1.8.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.8.0
[1.8.1]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.8.1
[1.8.2]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.8.2
[1.8.3]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.8.3
[1.9.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.9.0
[1.9.1]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.9.1
[1.9.2]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.9.2
[1.9.3]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.9.3
[1.9.4]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.9.4
[1.10.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.10.0
[1.11.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.11.0
[1.11.1]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.11.1
[1.11.2]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.11.2
[1.11.3]: https://github.com/haraka/haraka-net-utils/releases/tag/v1.11.3
[2.0.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v2.0.0
[2.0.1]: https://github.com/haraka/haraka-net-utils/releases/tag/v2.0.1
[2.1.0]: https://github.com/haraka/haraka-net-utils/releases/tag/v2.1.0
[2.1.1]: https://github.com/haraka/haraka-net-utils/releases/tag/v2.1.1
