import assert from 'node:assert'
import { afterEach, beforeEach, describe, it } from 'node:test'

import * as net_utils from '../index.js'

describe('get_mx', () => {
  const validCases = {
    'tnpi.net': 'mail.theartfarm.com',
    'matt@tnpi.net': 'mail.theartfarm.com',
    'matt.simerson@gmail.com': /google.com/,
    'example.com': '',
    'no-mx.haraka.tnpi.net': '192.0.99.5',
    'bad-mx.haraka.tnpi.net': /99/,
    'über.haraka.tnpi.net': 'no-mx.haraka.tnpi.net',
    'matt@über.haraka.tnpi.net': 'no-mx.haraka.tnpi.net',
    'xn--ber-goa.haraka.tnpi.net': 'no-mx.haraka.tnpi.net',
  }

  function checkValid(c, mxlist) {
    try {
      if ('string' === typeof c) {
        assert.equal(mxlist[0].exchange, c)
      } else {
        assert.ok(c.test(mxlist[0].exchange))
      }
    } catch (err) {
      console.error(err)
    }
  }

  for (const c in validCases) {
    it(`awaits MX records for ${c}`, { timeout: 12000 }, async () => {
      const mxlist = await net_utils.get_mx(c)
      checkValid(validCases[c], mxlist)
    })
  }

  // macOS: ENODATA, win: ENOTOUND, ubuntu: ESERVFAIL
  const invalidCases = {
    invalid: /queryMx (ENODATA|ENOTFOUND|ESERVFAIL) invalid/,
    'gmail.xn--com-0da': /(ENOTFOUND|ENOMEM|Cannot convert name to ASCII)/,
    'non-exist.haraka.tnpi.net': /ignore/,
    'haraka.non-exist': /ignore/,
  }

  function checkInvalid(expected, actual) {
    if ('string' === typeof expected) {
      assert.strictEqual(actual, expected)
    } else {
      assert.equal(expected.test(actual), true)
    }
  }

  for (const c in invalidCases) {
    it(`async does not crash on invalid name: ${c}`, async () => {
      try {
        const mxlist = await net_utils.get_mx(c)
        assert.equal(mxlist.length, 0)
      } catch (err) {
        checkInvalid(invalidCases[c], err.message)
      }
    })
  }

  describe('punycode normalization', () => {
    it(
      'normalizes UTF-8 IDN domains to ACE in from_dns',
      { timeout: 12000 },
      async () => {
        const mxlist = await net_utils.get_mx('über.haraka.tnpi.net')
        assert.equal(mxlist[0].exchange, 'no-mx.haraka.tnpi.net')
        assert.equal(mxlist[0].from_dns, 'xn--ber-goa.haraka.tnpi.net')
      },
    )

    it(
      'normalizes UTF-8 IDNs when supplied in an email address',
      { timeout: 12000 },
      async () => {
        const mxlist = await net_utils.get_mx('matt@über.haraka.tnpi.net')
        assert.equal(mxlist[0].exchange, 'no-mx.haraka.tnpi.net')
        assert.equal(mxlist[0].from_dns, 'xn--ber-goa.haraka.tnpi.net')
      },
    )

    it('keeps ACE domains unchanged', { timeout: 12000 }, async () => {
      const mxlist = await net_utils.get_mx('xn--ber-goa.haraka.tnpi.net')
      assert.equal(mxlist[0].exchange, 'no-mx.haraka.tnpi.net')
      assert.equal(mxlist[0].from_dns, 'xn--ber-goa.haraka.tnpi.net')
    })
  })

  describe('resolve_mx_hosts', () => {
    const expectedResolvedMx = [
      {
        exchange: '2605:ae00:329::6',
        priority: 10,
        from_dns: 'mail.theartfarm.com',
      },
      {
        exchange: '66.128.51.165',
        priority: 10,
        from_dns: 'mail.theartfarm.com',
      },
    ]

    it('resolves mx hosts to IPs, tnpi.net', { timeout: 12000 }, async () => {
      const r = await net_utils.resolve_mx_hosts([
        { exchange: 'mail.theartfarm.com', priority: 10, from_dns: 'tnpi.net' },
      ])
      assert.deepEqual(r, expectedResolvedMx)
    })

    it('resolves mx hosts to IPs, gmail.com', { timeout: 12000 }, async () => {
      const mxes = await net_utils.get_mx('gmail.com')
      assert.equal(mxes.length, 5)
      const r = await net_utils.resolve_mx_hosts(mxes)
      assert.equal(r.length, 10)
    })

    it('returns IPs as is', async () => {
      const r = await net_utils.resolve_mx_hosts(expectedResolvedMx)
      assert.deepEqual(r, expectedResolvedMx)
    })

    it('returns sockets as-is', async () => {
      const r = await net_utils.resolve_mx_hosts([{ path: '/var/run/sock' }])
      assert.deepEqual(r, [{ path: '/var/run/sock' }])
    })

    it('resolve_mx_hosts, gmail.com', { timeout: 12000 }, async () => {
      const mxes = await net_utils.get_mx('gmail.com')
      const r = await net_utils.resolve_mx_hosts(mxes)
      assert.equal(r.length, 10)
    })

    it('resolve_mx_hosts, yahoo.com', { timeout: 12000 }, async () => {
      const mxes = await net_utils.get_mx('yahoo.com')
      const r = await net_utils.resolve_mx_hosts([mxes[0]])
      assert.equal(r.length, 8)
    })
  })

  describe('get_implicit_mx', () => {
    it('harakamail.com', { timeout: 5000 }, async () => {
      const mf = await net_utils.get_implicit_mx('harakamail.com')
      assert.equal(mf.length, 1)
    })

    it('mx.theartfarm.com', { timeout: 5000 }, async () => {
      const mf = await net_utils.get_implicit_mx('mx.theartfarm.com')
      assert.equal(mf.length, 0)
    })

    it('resolve-fail-definitive.josef-froehle.de', { timeout: 5000 }, async () => {
      const mf = await net_utils.get_implicit_mx(
        'resolve-fail-definitive.josef-froehle.de',
      )
      assert.equal(mf.length, 0)
    })

    it('resolve-fail-a.josef-froehle.de', { timeout: 5000 }, async () => {
      const mf = await net_utils.get_implicit_mx('resolve-fail-a.josef-froehle.de')
      assert.equal(mf.length, 1)
    })

    it('resolve-fail-aaaa.josef-froehle.de', { timeout: 5000 }, async () => {
      const mf = await net_utils.get_implicit_mx('resolve-fail-aaaa.josef-froehle.de')
      assert.equal(mf.length, 0)
    })

    describe('a temporary DNS error (RFC 5321 §5.1)', () => {
      const resolver = net_utils.getDnsResolver()
      const saved = {}
      const dns_error = (code) => () =>
        Promise.reject(Object.assign(new Error(`query ${code} example.test`), { code }))

      beforeEach(() => {
        for (const f of ['resolveMx', 'resolve4', 'resolve6']) saved[f] = resolver[f]
      })
      afterEach(() => Object.assign(resolver, saved))

      it('is thrown when no address was found', async () => {
        resolver.resolve6 = dns_error('ENODATA')
        resolver.resolve4 = dns_error('ETIMEOUT')
        await assert.rejects(net_utils.get_implicit_mx('example.test'), {
          code: 'ETIMEOUT',
        })
      })

      it('reaches get_mx callers for a domain without MX', async () => {
        resolver.resolveMx = dns_error('ENODATA')
        resolver.resolve6 = dns_error('ESERVFAIL')
        resolver.resolve4 = dns_error('ESERVFAIL')
        await assert.rejects(net_utils.get_mx('example.test'), { code: 'ESERVFAIL' })
      })

      it('is ignored when the other family resolves', async () => {
        resolver.resolve6 = dns_error('ETIMEOUT')
        resolver.resolve4 = () => Promise.resolve(['192.0.2.1'])
        const mf = await net_utils.get_implicit_mx('example.test')
        assert.deepEqual(
          mf.map((mx) => mx.exchange),
          ['192.0.2.1'],
        )
      })
    })
  })
})
