import net from 'node:net'

import { config } from './config.js'
import { is_private_ip } from './ip.js'

/** @type {string | null | undefined} undefined until the first lookup; null if it failed */
let public_ip

/**
 * This host's public IP: smtp.ini [main] public_ip, else a STUN lookup. The first answer is cached.
 * @returns {Promise<string | null>} null when it can't be determined
 */
export async function get_public_ip() {
  if (public_ip !== undefined) return public_ip

  // manual config override, for the cases where we can't figure it out
  const smtpIni = config.get('smtp.ini')?.main ?? {}
  if (smtpIni.public_ip) {
    public_ip = smtpIni.public_ip
    return public_ip
  }

  // Initialise cache value to null to prevent running
  // should we hit a timeout or the module isn't installed.
  public_ip = null

  let stun
  try {
    stun = (await import('@msimerson/stun')).default
  } catch (ignore) {
    // Optional dependency. Without it, skip public IP detection — same
    // contract as an unreachable STUN server below: cache null, never throw.
    console.info(
      'get_public_ip: optional dependency @msimerson/stun is not installed, skipping STUN detection. Install it in your app directory ("npm install @msimerson/stun") or declare public_ip in smtp.ini.',
    )
    return public_ip
  }

  const timeout = 10
  let timer
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('STUN timeout')), timeout * 1000)
  })

  try {
    const res = await Promise.race([
      stun.request(get_stun_server(), {
        maxTimeout: (timeout - 1) * 1000,
      }),
      timeoutPromise,
    ])
    const ip = res.getXorAddress().address
    if (net.isIP(ip) && !is_private_ip(ip)) {
      public_ip = ip
    } else {
      console.error(`STUN returned unusable IP: ${ip}`)
    }
  } catch (e) {
    // STUN unreachable (firewall, DNS, etc). Leave public_ip cached as null
    // so callers can decide what to do; never throw to them.
    console.error(`STUN lookup failed: ${e.message}`)
  } finally {
    clearTimeout(timer)
  }
  return public_ip
}

function get_stun_server() {
  const servers = [
    'stun.l.google.com:19302',
    'stun1.l.google.com:19302',
    'stun2.l.google.com:19302',
    'stun3.l.google.com:19302',
    'stun4.l.google.com:19302',
  ]
  return servers[Math.floor(Math.random() * servers.length)]
}
