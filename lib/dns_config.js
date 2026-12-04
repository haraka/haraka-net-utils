import { promises as dnsPromises } from 'node:dns'

import { config } from './config.js'

/** @type {import('node:dns').promises.Resolver | null} */
let dnsResolver = null

function createDnsResolver() {
  const cfg = config.get('net-utils.ini', 'ini') || {}
  return new dnsPromises.Resolver({
    timeout: cfg.dns?.timeout || 25000,
    tries: cfg.dns?.tries || 1,
  })
}

/**
 * The shared resolver, built from net-utils.ini [dns] and rebuilt when it changes.
 * @returns {import('node:dns').promises.Resolver}
 */
export function getDnsResolver() {
  if (!dnsResolver) {
    dnsResolver = createDnsResolver()
    config.get('net-utils.ini', 'ini', () => {
      dnsResolver = createDnsResolver()
    })
  }
  return dnsResolver
}
