import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the API', async () => {
    const nu = await import('@haraka/net-utils')
    assert.equal(nu.normalize_ip('::ffff:1.2.3.4'), '1.2.3.4')
    assert.equal(typeof nu.HarakaMx, 'function')
    assert.equal(typeof nu.HostPool, 'function')
  })

  it('require() returns the same module', async () => {
    const nu = require('@haraka/net-utils')
    const esm = await import('@haraka/net-utils')
    assert.equal(nu.get_mx, esm.get_mx)
    assert.equal(nu.HarakaMx, esm.HarakaMx)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('@haraka/net-utils/lib/get_mx.js'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
