import net from 'node:net'
import { domainToASCII } from 'node:url'

import { getDnsResolver } from './dns_config.js'
import HarakaMx from './HarakaMx.js'

/**
 * The domain's MX records, or its A and AAAA records when it has no MX.
 * @param {string} raw_domain a domain, or an email address
 * @returns {Promise<HarakaMx[]>}
 * @throws on DNS errors other than ENODATA and ENOTFOUND
 */
export async function get_mx(raw_domain) {
  const domain = normalizeDomain(raw_domain)

  try {
    const exchanges = await getDnsResolver().resolveMx(domain)
    if (exchanges?.length) return exchanges.map((e) => new HarakaMx(e, domain))
    // no MX record(s), fall through
  } catch (err) {
    if (fatal_mx_err(err)) throw err
    // non-terminal DNS failure, fall through
  }

  return get_implicit_mx(domain)
}

/**
 * @param {string} domain
 * @returns {Promise<HarakaMx[]>} one per A and AAAA address
 * @throws a DNS error other than ENODATA and ENOTFOUND when no address was found
 */
export async function get_implicit_mx(domain) {
  const dns = getDnsResolver()
  const r = await Promise.allSettled([dns.resolve6(domain), dns.resolve4(domain)])

  const exchanges = r
    .filter((a) => a.status === 'fulfilled')
    .flatMap((a) => a.value.map((ip) => new HarakaMx(ip, domain)))

  // RFC 5321 §5.1: a temporary error means queue and retry, not "no such host"
  const temp_err = r.find((a) => a.status === 'rejected' && fatal_mx_err(a.reason))
  if (!exchanges.length && temp_err) throw temp_err.reason

  return exchanges
}

/**
 * Replace each hostname exchange with one entry per address it resolves to.
 * @param {Array<HarakaMx | import('./HarakaMx.js').MxFields>} mxes
 * @returns {Promise<Array<HarakaMx | import('./HarakaMx.js').MxFields>>} resolved entries are plain objects, with from_dns set to the hostname
 */
export async function resolve_mx_hosts(mxes) {
  const dns = getDnsResolver()
  // for the given list of MX exchanges, resolve the hostnames to IPs
  const promises = []

  for (const mx of mxes) {
    if (!mx.exchange) {
      // console.error(`MX without an exchange. could be a socket`)
      promises.push(mx)
      continue
    }

    if (net.isIP(mx.exchange)) {
      promises.push(mx) // already resolved
      continue
    }

    // resolve AAAA and A since mx.exchange is a hostname
    promises.push(
      dns
        .resolve6(mx.exchange)
        .then((ips) => ips.map((ip) => ({ ...mx, exchange: ip, from_dns: mx.exchange }))),
    )

    promises.push(
      dns
        .resolve4(mx.exchange)
        .then((ips) => ips.map((ip) => ({ ...mx, exchange: ip, from_dns: mx.exchange }))),
    )
  }

  const settled = await Promise.allSettled(promises)

  return settled.filter((s) => s.status === 'fulfilled').flatMap((s) => s.value)
}

// duplicated from utils, to avoid circular dependency
function sanitize(str, { replacement = '' } = {}) {
  // eslint-disable-next-line no-control-regex
  return String(str ?? '').replace(/[\x00-\x1f\x7f]/g, replacement)
}

function normalizeDomain(raw_domain) {
  let domain = raw_domain

  if (/@/.test(domain)) {
    domain = domain.split('@').pop()
  }

  const ascii = domainToASCII(domain)
  if (/^xn--/.test(domain)) {
    // is punycode IDN with ACE, ASCII Compatible Encoding
  } else if (ascii && ascii !== domain) {
    domain = ascii
    console.log(`\tACE encoded '${sanitize(raw_domain)}' to '${domain}'`)
  }

  return domain
}

function fatal_mx_err(err) {
  switch (err.code) {
    case 'ENODATA':
    case 'ENOTFOUND':
      // likely a hostname with no MX record, drop through
      return false
    default:
      return true
  }
}
