import assert from 'node:assert'
import path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'node:test'

import * as nu from '../index.js'
import { config, set_config } from '../lib/config.js'

async function has_stun() {
  try {
    await import('@msimerson/stun')
  } catch (ignore) {
    console.log('stun skipped')
    return false
  }
  return true
}

const original = config
const with_public_ip = (ip) => ({ get: () => ({ main: { public_ip: ip } }) })

// a fresh module per test, so each starts with an empty cache
let gpi
let instances = 0

beforeEach(async () => {
  set_config(original.module_config(path.resolve('test')))
  gpi = await import(`../lib/get_public_ip.js?${++instances}`)
})

afterEach(() => set_config(original))

describe('get_public_ip', () => {
  it('is accessible via main nu', () => {
    assert.equal(typeof nu.get_public_ip, 'function')
  })

  it('caches the first answer', async () => {
    set_config(with_public_ip('1.1.1.1'))
    assert.equal(await gpi.get_public_ip(), '1.1.1.1')
    set_config(with_public_ip('2.2.2.2'))
    assert.equal(await gpi.get_public_ip(), '1.1.1.1')
  })

  it('normal', async () => {
    if (!(await has_stun())) return

    try {
      const ip = await gpi.get_public_ip()
      console.log(`stun success: ${ip}`)
      assert.ok(ip, ip)
    } catch (e) {
      console.error(e)
    }
  })

  it('honors smtp.ini main.public_ip override (skips STUN)', async () => {
    set_config(with_public_ip('203.0.113.42'))
    assert.equal(await gpi.get_public_ip(), '203.0.113.42')
  })
})
