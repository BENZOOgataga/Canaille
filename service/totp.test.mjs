import test from 'node:test'
import assert from 'node:assert/strict'

import { base32Decode, base32Encode, codeAt, createChecker, newSecret } from './totp.mjs'

// RFC 6238 appendix B, SHA-1 key "12345678901234567890", last six digits.
const RFC_KEY = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'

test('codes match the RFC 6238 test vectors', () => {
  const key = base32Decode(RFC_KEY)
  assert.equal(key.toString('ascii'), '12345678901234567890')
  assert.equal(codeAt(key, Math.floor(59 / 30)), '287082')
  assert.equal(codeAt(key, Math.floor(1111111109 / 30)), '081804')
  assert.equal(codeAt(key, Math.floor(2000000000 / 30)), '279037')
})

test('base32 round trip, and a new secret is 32 characters', () => {
  const bytes = Buffer.from([0, 1, 2, 250, 251, 252, 253, 254, 255, 7])
  assert.deepEqual(base32Decode(base32Encode(bytes)), bytes)
  assert.match(newSecret(), /^[A-Z2-7]{32}$/)
})

test('the checker takes the current code once, and the neighbours for clock drift', () => {
  let clock = 1111111109 * 1000
  const check = createChecker(RFC_KEY, () => clock)
  assert.equal(check('000000'), false)
  assert.equal(check('81804'), false)
  assert.equal(check('abcdef'), false)
  assert.equal(check(undefined), false)
  assert.equal(check('081804'), true)
  assert.equal(check('081804'), false, 'a code is never accepted twice')
  clock += 30_000
  const key = base32Decode(RFC_KEY)
  const next = codeAt(key, Math.floor(clock / 30_000))
  const before = codeAt(key, Math.floor(clock / 30_000) - 1)
  assert.equal(before, '081804')
  assert.equal(check(next), true)
  clock += 5 * 60_000
  assert.equal(check(next), false, 'an old code is refused')
})

test('a short or broken secret is refused at start', () => {
  assert.throws(() => createChecker('ABC'))
  assert.throws(() => createChecker('not base32!'))
})
