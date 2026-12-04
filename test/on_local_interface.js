import assert from 'node:assert/strict'
import os from 'node:os'
import { describe, it, mock } from 'node:test'

// node --test runs each file in its own process, so this fixture fills the
// module's interface cache before any other lookup can.
mock.method(os, 'networkInterfaces', () => ({
  lo0: [{ address: '127.0.0.1' }, { address: '::1' }],
  en0: [
    { address: '192.168.1.10' },
    { address: '169.254.7.7' },
    { address: 'fe80::aaaa' },
    { address: 'fd00:abcd::5' },
    { address: '2001:db8:0:0:0:0:0:5' },
  ],
}))

// imported after the mock: index.js reads the interfaces on first use
const net_utils = await import('../index.js')

describe('is_local_ip with addresses bound on this host', () => {
  const cases = {
    '169.254.7.7': true,
    '169.254.8.8': false,
    'fe80::aaaa': true,
    'fe80::bbbb': false,
    'fd00:abcd::5': true,
    'fd00:abcd::6': false,
    '192.168.1.10': true,
    '192.168.1.11': false,
    '2001:db8::5': true,
    '2001:db8:0:0:0:0:0:5': true,
    '::ffff:192.168.1.10': true,
  }

  for (const [ip, expect] of Object.entries(cases)) {
    it(`${ip} is ${expect ? '' : 'not '}local`, () => {
      assert.equal(net_utils.is_local_ip(ip), expect)
    })
  }
})
