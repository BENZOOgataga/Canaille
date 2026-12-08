import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, copyFileSync, existsSync } from 'node:fs'
import { spawn } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { createService } from './canaille-service.mjs'
import { readEvents, findGrant } from '../guard/ledger.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const repo = path.dirname(here)
const call = { session: 's1', tool: 'Bash', input: { command: 'echo MARKER_X' }, cwd: repo }
const policy = () => ({ rules: [
  { id: 'marker', class: 'TEST', tools: ['*'], textContains: ['MARKER_X'] },
  { id: 'prod', class: 'ASK', tools: ['*'], textContains: ['deploy --production'] },
] })

function fresh(extra = {}) {
  const dir = mkdtempSync(path.join(repo, '.work-test-'))
  const asked = []
  let clock = Date.parse('2026-01-01T00:00:00Z')
  const service = createService({ ledgerFile: path.join(dir, 'ledger.jsonl'), policy, notify: r => asked.push(r), now: () => clock, ...extra })
  return { dir, asked, service, ledger: path.join(dir, 'ledger.jsonl'), tick: ms => { clock += ms }, now: () => clock }
}

test('the owner sees the call the guard sent, and the reason apart from it', () => {
  const { service, asked } = fresh()
  const { id } = service.pending(call)
  assert.deepEqual(service.ask({ id, scope: 'once', reason: 'need it' }), { state: 'asked' })
  assert.equal(asked[0].text, JSON.stringify({ tool: 'Bash', input: { command: 'echo MARKER_X' } }))
  assert.equal(asked[0].reason, 'need it')
})

test('the session name and project are shown as plain one-line text', () => {
  const { service, asked } = fresh()
  const { id } = service.pending({ ...call, name: 'Alice\n**Agent:** Bob `x` <@1> [ok](https://evil.example)' })
  service.ask({ id, scope: 'once', reason: 'r' })
  assert.equal(asked[0].name, 'Alice Agent: Bob x 1 ok https://evil.example')
  assert.equal(asked[0].project, path.basename(repo))
  assert.equal(asked[0].tool, 'Bash')
  assert.ok(asked[0].host)
})

test('a forged request cannot name its own rule or show a call the policy allows', () => {
  const { service, asked } = fresh()
  assert.ok(service.pending({ ...call, rule: 'prod', input: { command: 'echo hello' } }).error)
  const { id } = service.pending({ ...call, rule: 'prod', class: 'X', message: 'forged' })
  service.ask({ id, scope: 'session', reason: 'r' })
  assert.equal(asked[0].rule, 'marker')
  assert.match(asked[0].covers.session, /every call that rule "marker" refuses/)
})

test('network and device paths are refused before anything touches the disk', () => {
  const { service } = fresh()
  const unc = String.fromCharCode(92, 92) + 'host' + String.fromCharCode(92) + 'share'
  for (const bad of [unc, '//host/share', String.fromCharCode(92, 92) + '?' + String.fromCharCode(92) + 'C:', 'relative', undefined, 7]) {
    assert.ok(service.pending({ ...call, cwd: bad }).error, String(bad))
  }
  assert.ok(service.pending({ ...call, tool: 'Read', input: { file_path: unc + '/MARKER_X' } }).error)
  assert.ok(service.pending({ ...call, tool: 'Read', input: { file_path: 'MARKER_X.txt' } }).id)
  // A path rule is matched as written: this folder does not exist and nothing looks for it.
  const closed = createService({ ledgerFile: 'unused', policy: () => ({ rules: [{ id: 'closed', tools: ['*'], pathUnder: ['Q:/vault'] }] }), notify: () => {} })
  assert.ok(closed.pending({ session: 's1', tool: 'Read', input: { file_path: 'q:/VAULT/sub/../k.txt' }, cwd: 'Q:/work' }).id)
  assert.ok(closed.pending({ session: 's1', tool: 'Read', input: { file_path: 'Q:/vault2/k.txt' }, cwd: 'Q:/work' }).error)
})

test('"explain more" grants nothing, refuses nothing, and lets the agent ask again with the same id', () => {
  const { service, asked, ledger, now } = fresh()
  const { id } = service.pending(call)
  service.ask({ id, scope: 'session', reason: 'r' })
  assert.deepEqual(service.decide(id, { clarify: true, reason: 'why this file?' }), { state: 'clarify' })
  assert.deepEqual(service.status(id), { state: 'clarify', scope: undefined, answer: 'why this file?' })
  const events = readEvents(ledger)
  assert.deepEqual(events.map(e => e.type), ['clarify'])
  assert.equal(findGrant(events, { rule: 'marker', digest: events[0].digest, session: 's1', now: now() }), null)
  assert.deepEqual(service.ask({ id, scope: 'once', reason: 'I need it to check the test fixture' }), { state: 'asked' })
  assert.equal(asked.length, 2)
  assert.equal(asked[1].reason, 'I need it to check the test fixture')
  assert.equal(service.decide(id, { allow: true, reason: 'ok' }).state, 'granted')
  assert.equal(service.status(id).scope, 'once')
})

test('a rule marked "code" grants only with a good code; a wrong code leaves the request open', () => {
  const coded = () => ({ rules: [{ id: 'apps', class: 'ASK', tools: ['*'], textContains: ['MARKER_X'], code: true }] })
  const codes = []
  const { service, asked, ledger } = fresh({ policy: coded, checkCode: c => { codes.push(c); return c === '123456' } })
  const { id } = service.pending(call)
  service.ask({ id, scope: 'once', reason: 'r' })
  assert.equal(asked[0].code, true)
  assert.deepEqual(service.decide(id, { allow: true, code: '999999' }).retry, true)
  assert.equal(service.decide(id, { allow: true }).retry, true)
  assert.deepEqual(readEvents(ledger).map(e => e.type), ['wrong-code', 'wrong-code'])
  assert.equal(service.decide(id, { allow: true, code: '123456' }).state, 'granted')
  assert.deepEqual(codes, ['999999', '', '123456'])
  const other = fresh({ policy: coded }).service
  const two = other.pending(call).id
  other.ask({ id: two, scope: 'once', reason: 'r' })
  assert.match(other.decide(two, { allow: true, code: '123456' }).error, /no authenticator/)
  assert.equal(other.decide(two, { allow: false, reason: 'no' }).state, 'refused', 'a no needs no code')
})

test('five wrong codes close the request and lock every code for fifteen minutes', () => {
  const coded = () => ({ rules: [{ id: 'apps', class: 'ASK', tools: ['*'], textContains: ['MARKER_X'], code: true }] })
  const { service, ledger, tick } = fresh({ policy: coded, checkCode: c => c === '123456' })
  const { id } = service.pending(call)
  service.ask({ id, scope: 'once', reason: 'r' })
  for (let i = 0; i < 4; i++) assert.equal(service.decide(id, { allow: true, code: '000000' }).retry, true)
  assert.match(service.decide(id, { allow: true, code: '000000' }).error, /too many wrong/)
  assert.equal(service.status(id).state, 'refused')
  const two = service.pending({ ...call, session: 's2' }).id
  service.ask({ id: two, scope: 'once', reason: 'r' })
  assert.match(service.decide(two, { allow: true, code: '123456' }).error, /locked/, 'even the right code waits')
  tick(16 * 60_000)
  const three = service.pending({ ...call, session: 's3' }).id
  service.ask({ id: three, scope: 'once', reason: 'r' })
  assert.equal(service.decide(three, { allow: true, code: '123456' }).state, 'granted')
  assert.equal(readEvents(ledger).filter(e => e.type === 'grant').length, 1)
})

test('revoke ends a grant, and refuses an id that is not a grant', () => {
  const { service, ledger, now } = fresh()
  const { id } = service.pending(call)
  service.ask({ id, scope: 'session', reason: 'r' })
  const { grant } = service.decide(id, { allow: true })
  assert.ok(findGrant(readEvents(ledger), { rule: 'marker', session: 's1', now: now() }))
  assert.ok(service.revoke('nothere1', 'x').error)
  assert.ok(service.revoke('../x', 'x').error)
  assert.deepEqual(service.revoke(grant, 'done'), { ok: true })
  assert.equal(findGrant(readEvents(ledger), { rule: 'marker', session: 's1', now: now() }), null)
})

test('a refusal writes a record and no grant, and the same call stays quiet for ten minutes', () => {
  const { service, asked, ledger, tick, now } = fresh()
  const { id } = service.pending(call)
  service.ask({ id, scope: 'once', reason: 'r' })
  service.decide(id, { allow: false, reason: 'not today' })
  const events = readEvents(ledger)
  assert.deepEqual(events.map(e => e.type), ['refuse'])
  assert.equal(events[0].reason, 'not today')
  assert.equal(findGrant(events, { rule: 'marker', digest: events[0].digest, session: 's1', now: now() }), null)
  const again = service.pending({ ...call, input: { command: 'echo MARKER_X  ' } }).id
  assert.equal(service.ask({ id: again, scope: 'once', reason: 'r' }).state, 'refused')
  assert.equal(asked.length, 1)
  tick(11 * 60_000)
  const later = service.pending(call).id
  assert.equal(service.ask({ id: later, scope: 'once', reason: 'r' }).state, 'asked')
  assert.equal(asked.length, 2)
})

test('once: one use, this call, this session', () => {
  const { service, ledger, now } = fresh()
  const { id } = service.pending(call)
  service.ask({ id, scope: 'once', reason: 'r' })
  const { grant } = service.decide(id, { allow: true, reason: 'ok' })
  const g = readEvents(ledger)[0]
  const at = { rule: 'marker', digest: g.digest, session: 's1', now: now() }
  assert.equal(findGrant(readEvents(ledger), at).id, grant)
  assert.equal(findGrant(readEvents(ledger), { ...at, session: 's2' }), null)
  assert.equal(findGrant(readEvents(ledger), { ...at, digest: 'other' }), null)
  assert.deepEqual(service.consume({ grant, nonce: 'n1' }), { ok: true })
  assert.deepEqual(service.consume({ grant, nonce: 'n2' }), { ok: false })
  assert.equal(findGrant(readEvents(ledger), at), null)
})

test('session and duration grants, expiry and revocation', () => {
  const { service, ledger, tick, now } = fresh()
  const a = service.pending(call).id
  service.ask({ id: a, scope: 'session', reason: 'r' })
  service.decide(a, { allow: true })
  const at = () => ({ rule: 'marker', digest: 'any', session: 's1', now: now() })
  assert.equal(findGrant(readEvents(ledger), at()).scope, 'session')
  assert.equal(findGrant(readEvents(ledger), { ...at(), session: 's2' }), null)
  assert.equal(findGrant(readEvents(ledger), { ...at(), rule: 'closed' }), null)
  tick(13 * 3600_000)
  assert.equal(findGrant(readEvents(ledger), at()), null)

  const b = service.pending(call).id
  service.ask({ id: b, scope: 'once', reason: 'r' })
  const { grant } = service.decide(b, { allow: true, scope: 'duration', minutes: 30 })
  assert.equal(findGrant(readEvents(ledger), { ...at(), session: 's9' }).id, grant)
  service.revoke(grant, 'done')
  assert.equal(findGrant(readEvents(ledger), at()), null)
})

test('what the local port cannot do', async () => {
  const { service, ledger } = fresh()
  await new Promise(resolve => service.server.listen(0, '127.0.0.1', resolve))
  const base = `http://127.0.0.1:${service.server.address().port}`
  const post = async (route, body) => (await fetch(base + route, { method: 'POST', body: JSON.stringify(body) })).json()
  const { id } = await post('/pending', call)
  assert.equal((await post('/ask', { id, scope: 'once', reason: 'r' })).state, 'asked')
  for (const route of ['/decide', '/grant', '/revoke']) {
    assert.equal((await fetch(base + route, { method: 'POST', body: JSON.stringify({ id, allow: true }) })).status, 404)
  }
  assert.equal((await post('/consume', { grant: 'made-up', nonce: 'n' })).ok, false)
  assert.equal((await fetch(base + '/pending', { method: 'POST', body: 'null' })).status, 400)
  assert.equal((await fetch(base + '/status?id=' + id)).status, 200)
  assert.ok((await post('/pending', { ...call, input: { command: 'x'.repeat(2000) } })).error)
  assert.equal(existsSync(ledger), false)
  service.server.close()
})

test('end to end: refused, asked, granted once, allowed once, refused again', async () => {
  // A real clock here: the guard is another process.
  const { service, dir, asked } = fresh({ now: Date.now })
  await new Promise(resolve => service.server.listen(0, '127.0.0.1', resolve))
  mkdirSync(path.join(dir, 'guard'))
  for (const name of ['canaille-guard.mjs', 'ledger.mjs']) copyFileSync(path.join(repo, 'guard', name), path.join(dir, 'guard', name))
  writeFileSync(path.join(dir, 'policy.json'), JSON.stringify({ rules: [{ id: 'marker', class: 'TEST', tools: ['*'], textContains: ['MARKER_X'] }] }))
  writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ ledger: path.join(dir, 'ledger.jsonl'), port: service.server.address().port, ask: 'ASK' }))
  const guard = event => new Promise(resolve => {
    const child = spawn(process.execPath, [path.join(dir, 'guard', 'canaille-guard.mjs')], { env: { ...process.env, LOCALAPPDATA: dir } })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.on('close', () => resolve(out))
    child.stdin.end(JSON.stringify(event))
  })
  const event = { tool_name: 'Bash', tool_input: { command: 'echo MARKER_X' }, cwd: dir, session_id: 's1' }

  const first = JSON.parse(await guard(event)).hookSpecificOutput.permissionDecisionReason
  const id = /run: ASK ([0-9a-f]{8}) once/.exec(first)[1]
  service.ask({ id, scope: 'once', reason: 'r' })
  assert.equal(asked.length, 1)
  service.decide(id, { allow: true, reason: 'ok' })

  const other = await guard({ ...event, session_id: 's2' })
  assert.match(other, /"deny"/, 'another session does not get the grant')
  assert.equal(await guard(event), '', 'the granted call goes through')
  assert.match(await guard(event), /"deny"/, 'a once grant works one time')
  assert.deepEqual(readEvents(path.join(dir, 'ledger.jsonl')).map(e => e.type), ['grant', 'consume'])

  // Service down: a session grant still works (the ledger decides), a new ask cannot be made.
  const more = /run: ASK ([0-9a-f]{8}) once/.exec(await guard(event))[1]
  service.ask({ id: more, scope: 'session', reason: 'r' })
  service.decide(more, { allow: true })
  await new Promise(resolve => service.server.close(resolve))
  assert.equal(await guard(event), '')
  assert.match(await guard({ ...event, session_id: 's3' }), /does not answer/)
})
