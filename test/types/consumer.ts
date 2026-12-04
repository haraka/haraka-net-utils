import * as net_utils from '@haraka/net-utils'
import { HarakaMx, HostPool, Endpoint, LineSocket } from '@haraka/net-utils'
import type { ProxyLine, Sockaddr, MxFields } from '@haraka/net-utils'

const ready: Promise<void> = net_utils.ready
const local: Promise<boolean> = net_utils.is_local_host('mail.example.com')
const inStr: boolean = net_utils.is_ip_in_str('1.2.3.4', 'host-1-2-3-4.example.com')
const octets: boolean = net_utils.octets_in_string('c-24-18-98-14.example.net', 98, 14)
const asLong: number | false = net_utils.ip_to_long('1.2.3.4')
const ips: Promise<string[]> = net_utils.get_ips_by_host('example.com')
const host: Promise<{ addrs: string[]; errors: Error[] }> =
  net_utils.getHostIPs('example.com')
const norm: string | null = net_utils.normalize_ip('::ffff:1.2.3.4')
const servers: string[] = net_utils.getDnsResolver().getServers()
const listed: boolean = net_utils.ip_in_list(['10.0.0.0/8'], '10.1.2.3')
const proxy: ProxyLine | null = net_utils.parse_proxy_line(
  'PROXY TCP4 1.2.3.4 5.6.7.8 1 2',
)
const publicIp: Promise<string | null> = net_utils.get_public_ip()
const rfc1918: boolean = net_utils.is_rfc1918('10.0.0.1')

const mxes: Promise<HarakaMx[]> = net_utils.get_mx('example.com')
const fields: MxFields = { exchange: 'mx.example.com', priority: 10, tls: 'required' }
const mx = new HarakaMx(fields, 'example.com')
const url: string = mx.toUrl()
const byPriority = (a: HarakaMx, b: HarakaMx): number => a.priority - b.priority
const resolved: Promise<Array<HarakaMx | MxFields>> = net_utils.resolve_mx_hosts([mx])

const pool = new HostPool('1.1.1.1:25, 2.2.2.2', 10, { shuffle: false })
const next: { host: string; port: number } = pool.get_host()
const alive: Promise<boolean> = pool.probe_dead_host('1.1.1.1', 25)

const addr: Sockaddr = net_utils.parseSockaddr('[::1]:25')
const ep: Endpoint | Error = net_utils.endpoint('127.0.0.1:25')
const parsed: Endpoint = Endpoint.parse('/tmp/smtp.sock:660')
const sock = new LineSocket()
net_utils.add_line_processor(sock, { max_line_length: 1000 })

net_utils.set_config(net_utils.config.module_config('/etc/haraka'))

// @ts-expect-error get_mx takes no callback
net_utils.get_mx('example.com', () => {})

// @ts-expect-error get_ips_by_host takes no callback
net_utils.get_ips_by_host('example.com', () => {})

export {
  ready,
  local,
  inStr,
  octets,
  asLong,
  ips,
  host,
  norm,
  listed,
  proxy,
  publicIp,
  rfc1918,
}
export { mxes, url, byPriority, resolved, next, alive, addr, ep, parsed }
