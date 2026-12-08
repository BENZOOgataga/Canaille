import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { createService } from './canaille-service.mjs'
import { decide } from '../guard/canaille-guard.mjs'
import { keyNames } from '../guard/canaille-env-keys.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const repo = path.dirname(here)
const cwd = repo

const ev = (tool, input, session = 's1') => ({ tool_name: tool, tool_input: input, cwd, session_id: session })
const pick = (policy, e) => decide(policy, e, { onDisk: false })?.id ?? null

test('textMatches catches a pattern, exclusions live inside the pattern, case ignored', () => {
  const policy = { rules: [{ id: 'env', tools: ['Read', 'Bash'], textMatches: ['\\.env(?!\\.example)\\b'], unless: ['.'] }] }
  // "unless" is not a rule field any more: it must not exempt anything.
  assert.equal(pick(policy, ev('Bash', { command: 'cat app/.env .env.example' })), 'env')
  assert.equal(pick(policy, ev('Read', { file_path: 'C:\\app\\.ENV' })), 'env')
  assert.equal(pick(policy, ev('Bash', { command: 'cat app/.env' })), 'env')
  assert.equal(pick(policy, ev('Read', { file_path: 'C:\\app\\.env.example' })), null)
  assert.equal(pick(policy, ev('Read', { file_path: 'C:\\app\\envoy.txt' })), null)
})

test('unlessCommand must match the whole command, so nothing can be chained after it', () => {
  const policy = { rules: [{ id: 'env', tools: ['Bash'], textMatches: ['\\.env\\b'], unlessCommand: ['^canaille-env-keys [^;&|<>`$()\\n]+$'] }] }
  assert.equal(pick(policy, ev('Bash', { command: 'canaille-env-keys app/.env' })), null)
  assert.equal(pick(policy, ev('Bash', { command: 'canaille-env-keys app/.env; cat app/.env' })), 'env')
  assert.equal(pick(policy, ev('Bash', { command: 'canaille-env-keys $(cat app/.env)' })), 'env')
})

test('exceptSessions skips a rule for the named session only', () => {
  const policy = { rules: [{ id: 'self', tools: ['Edit'], textMatches: ['canaille'], exceptSessions: ['keeper'] }] }
  assert.equal(pick(policy, ev('Edit', { file_path: 'C:/canaille/policy.json' }, 'keeper')), null)
  assert.equal(pick(policy, ev('Edit', { file_path: 'C:/canaille/policy.json' }, 'other')), 'self')
  assert.equal(pick(policy, ev('Edit', { file_path: 'C:/canaille/policy.json' }, '')), 'self')
})

test('every pattern in the example policy compiles, so a typo cannot stop every call', () => {
  const policy = JSON.parse(readFileSync(path.join(repo, 'guard', 'policy.example.json'), 'utf8'))
  for (const rule of policy.rules) {
    for (const p of [...(rule.textMatches || []), ...(rule.unless || []), ...(rule.unlessCommand || [])]) {
      assert.doesNotThrow(() => new RegExp(p, 'i'), `${rule.id}: ${p}`)
    }
  }
})

function fresh(rules, extra = {}) {
  const dir = mkdtempSync(path.join(repo, '.work-test-'))
  const asked = []
  let clock = Date.parse('2026-01-01T00:00:00Z')
  const service = createService({
    ledgerFile: path.join(dir, 'ledger.jsonl'), policy: () => rules, notify: r => asked.push(r), now: () => clock, ...extra,
  })
  return { service, asked, tick: ms => { clock += ms } }
}

const marker = { session: 's1', tool: 'Bash', input: { command: 'echo MARKER_X' }, cwd }
const open = service => {
  const { id } = service.pending(marker)
  service.ask({ id, scope: 'once', reason: 'r' })
  return id
}

test('codeForEveryYes: a good code opens a 15 minute window for a yes with no code', () => {
  const codes = new Set(['111111'])
  const checkCode = c => codes.delete(c)
  const { service, tick } = fresh({ codeForEveryYes: true, rules: [{ id: 'm', tools: ['*'], textContains: ['MARKER_X'] }] }, { checkCode })
  assert.equal(service.decide(open(service), { allow: true, scope: 'once' }).retry, true)
  assert.equal(service.decide(open(service), { allow: true, scope: 'once', code: '111111' }).state, 'granted')
  tick(14 * 60_000)
  assert.equal(service.decide(open(service), { allow: true, scope: 'once' }).state, 'granted')
  tick(2 * 60_000)
  assert.equal(service.decide(open(service), { allow: true, scope: 'once' }).retry, true)
})

test('no and explain never need a code', () => {
  const { service } = fresh({ codeForEveryYes: true, rules: [{ id: 'm', tools: ['*'], textContains: ['MARKER_X'] }] }, { checkCode: () => false })
  assert.equal(service.decide(open(service), { allow: false }).state, 'refused')
})

test('a NEVER rule cannot be asked for', () => {
  const { service } = fresh({ rules: [{ id: 'm', class: 'NEVER', tools: ['*'], textContains: ['MARKER_X'] }] })
  assert.ok(service.pending(marker).error)
})

test('verify checks a code, grants nothing, and its lockout does not lock the approver', () => {
  const { service } = fresh({ codeForEveryYes: true, rules: [{ id: 'm', tools: ['*'], textContains: ['MARKER_X'] }] }, { checkCode: c => c === '123456' })
  assert.deepEqual(service.verify({ code: '123456' }), { ok: true })
  for (let i = 0; i < 5; i++) assert.equal(service.verify({ code: '000000' }).ok, false)
  assert.match(service.verify({ code: '123456' }).error, /locked/)
  assert.equal(service.decide(open(service), { allow: true, scope: 'once', code: '123456' }).state, 'granted')
})

test('a granted request carries the rule standing instruction', () => {
  const { service } = fresh({ rules: [{ id: 'm', tools: ['*'], textContains: ['MARKER_X'], onGrant: 'Print key names only.' }] })
  const id = open(service)
  service.decide(id, { allow: true, scope: 'once', reason: 'show the value of PORT' })
  const s = service.status(id)
  assert.equal(s.note, 'Print key names only.')
  assert.equal(s.answer, 'show the value of PORT')
})

test('env keys: names only, never any part of a value', () => {
  const text = '# comment\nAPI_KEY=abc123\nexport DB_URL = "postgres://u:p@h/db"\n  EMPTY=\nnot a line\nlower.case-key=1\n'
  assert.deepEqual(keyNames(text), ['API_KEY', 'DB_URL', 'EMPTY', 'lower.case-key'])
  assert.ok(!keyNames(text).join(' ').includes('abc'))
})
