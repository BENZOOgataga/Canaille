// Six-digit authenticator codes (TOTP, RFC 6238: SHA-1, 30 seconds, 6 digits),
// the kind any authenticator app on a phone produces.
//
// A rule marked "code": true needs one with every yes. Someone who can press
// the owner's Discord buttons, a program driving the owner's Discord client
// for instance, still lacks the phone.
import { createHmac, randomBytes } from 'node:crypto'

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const STEP = 30

export function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/[\s=-]/g, '')
  let bits = 0
  let value = 0
  const out = []
  for (const ch of clean) {
    const i = ALPHABET.indexOf(ch)
    if (i < 0) throw new Error('the secret is not base32')
    value = (value << 5) | i
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return Buffer.from(out)
}

export function base32Encode(bytes) {
  let bits = 0
  let value = 0
  let out = ''
  for (const b of bytes) {
    value = (value << 8) | b
    bits += 8
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31]
  return out
}

export const newSecret = () => base32Encode(randomBytes(20))

export function codeAt(key, step) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const mac = createHmac('sha1', key).update(counter).digest()
  const offset = mac[mac.length - 1] & 0xf
  const n = mac.readUInt32BE(offset) & 0x7fffffff
  return String(n % 1_000_000).padStart(6, '0')
}

// A checker for one secret. It accepts the code of the current 30 seconds and
// of the one before and after (phone clocks drift), and never the same code
// twice: a code seen once, on a screen or in a log, cannot be replayed.
export function createChecker(secret, now = Date.now) {
  const key = base32Decode(secret)
  if (key.length < 10) throw new Error('the secret is too short')
  let lastUsed = -1
  return code => {
    if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code.trim())) return false
    const typed = code.trim()
    const current = Math.floor(now() / 1000 / STEP)
    for (const step of [current - 1, current, current + 1]) {
      if (step > lastUsed && codeAt(key, step) === typed) {
        lastUsed = step
        return true
      }
    }
    return false
  }
}
