import assert from 'node:assert'
import { promises as dnsPromises } from 'node:dns'
import { afterEach, beforeEach, describe, it } from 'node:test'

import { config, set_config } from '../lib/config.js'

const { Resolver } = dnsPromises

describe('dns_config', () => {
  const original = config
  let dnsConfig
  let reloads = 0

  beforeEach(async () => {
    dnsConfig = await import(`../lib/dns_config.js?${++reloads}`)
  })

  afterEach(() => set_config(original))

  function mockConfig(dnsSection) {
    set_config({
      get: (filename, type, cb) => {
        if (cb) cb()
        return dnsSection !== undefined ? { dns: dnsSection } : undefined
      },
    })
  }

  it('creates a Resolver with defaults when no config file exists', function () {
    mockConfig(undefined)
    assert.ok(dnsConfig.getDnsResolver() instanceof Resolver)
  })

  it('creates a Resolver with a custom timeout and tries', function () {
    mockConfig({ timeout: 5000, tries: 3 })
    assert.ok(dnsConfig.getDnsResolver() instanceof Resolver)
  })

  it('creates a Resolver when the dns section is absent', function () {
    set_config({ get: () => ({ other: {} }) })
    assert.ok(dnsConfig.getDnsResolver() instanceof Resolver)
  })

  it('returns the same instance on repeated calls (singleton)', function () {
    mockConfig({ timeout: 5000, tries: 2 })
    assert.strictEqual(dnsConfig.getDnsResolver(), dnsConfig.getDnsResolver())
  })

  it('rebuilds the resolver after set_config()', function () {
    mockConfig({ timeout: 5000, tries: 2 })
    const first = dnsConfig.getDnsResolver()
    mockConfig({ timeout: 1000, tries: 1 })
    assert.notStrictEqual(dnsConfig.getDnsResolver(), first)
  })

  it('registers a reload callback', function () {
    let callbackRegistered = false
    set_config({
      get: (filename, type, cb) => {
        if (cb) callbackRegistered = true
        return { dns: { timeout: 5000, tries: 1 } }
      },
    })
    dnsConfig.getDnsResolver()
    assert.ok(callbackRegistered)
  })
})
