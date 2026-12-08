import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, copyFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { decide, reason, sessionName } from './canaille-guard.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const work = mkdtempSync(path.join(here, '..', '.work-test-'))
const secret = path.join(work, 'Secrets')
mkdirSync(secret)
writeFileSync(path.join(secret, 'k.txt'), 'fixture')

const policy = {
  denyHint: 'Ask.',
  rules: [
    { id: 'marker', class: 'TEST', tools: ['*'], textContains: ['MARKER_X'] },
    { id: 'closed', class: 'NEVER', tools: ['*'], pathUnder: [secret] },
    { id: 'shell-only', class: 'ASK', tools: ['Bash'], textContains: ['deploy --production'] },
  ],
}
const ev = (tool_name, tool_input) => ({ tool_name, tool_input, cwd: work, session_id: 's1' })
const id = r => (r ? r.id : null)

test('no rule matches: allowed', () => {
  assert.equal(decide(policy, ev('Bash', { command: 'echo hello' })), null)
  assert.equal(decide(policy, ev('Read', { file_path: path.join(work, 'other.txt') })), null)
})

test('marker text is refused in any tool, MCP included', () => {
  assert.equal(id(decide(policy, ev('Bash', { command: 'echo MARKER_X' }))), 'marker')
  assert.equal(id(decide(policy, ev('mcp__terminal__run', { text: 'x MARKER_X' }))), 'marker')
})

test('no tool is exempt by its name', () => {
  assert.equal(id(decide(policy, ev('mcp__canaille__request_permission', { reason: 'echo MARKER_X', scope: 'once' }))), 'marker')
  assert.equal(id(decide(policy, ev('mcp__other__request_permission', { action: 'echo MARKER_X' }))), 'marker')
})

test('a rule naming only tools covers every call of them; a prefix ending in * covers a whole server', () => {
  const apps = { rules: [{ id: 'apps', class: 'ASK', tools: ['mcp__computer-use__*', 'mcp__Browser__click'] }] }
  assert.equal(id(decide(apps, ev('mcp__computer-use__left_click', { x: 1, y: 2 }))), 'apps')
  assert.equal(id(decide(apps, ev('MCP__COMPUTER-USE__screenshot', {}))), 'apps')
  assert.equal(id(decide(apps, ev('mcp__browser__CLICK', {}))), 'apps')
  assert.equal(decide(apps, ev('mcp__computer-usefoo', {})), null)
  assert.equal(decide(apps, ev('mcp__browser__click_more', {})), null)
  assert.equal(decide(apps, ev('Bash', { command: 'echo hi' })), null)
})

test('the session name is the last one the transcript records, and an escaped copy does not count', () => {
  const t = path.join(work, 'transcript.jsonl')
  writeFileSync(t, [
    '{"type":"custom-title","customTitle":"First name","sessionId":"s1"}',
    '{"type":"user","message":"text with {\\"agentName\\":\\"Fake\\"} inside"}',
    '{"type":"agent-name","agentName":"Alice \\u2022 Security","sessionId":"s1"}',
    '{"type":"user","message":"more"}',
  ].join('\n'))
  assert.equal(sessionName(t), 'Alice • Security')
  assert.equal(sessionName(path.join(work, 'missing.jsonl')), '')
  assert.equal(sessionName('relative.jsonl'), '')
  assert.equal(sessionName(undefined), '')
})

test('text rules ignore case', () => {
  assert.equal(id(decide(policy, ev('Bash', { command: 'echo marker_x' }))), 'marker')
  assert.equal(id(decide(policy, ev('Bash', { command: 'app DEPLOY --Production' }))), 'shell-only')
})

test('a tool-scoped rule leaves other tools alone', () => {
  assert.equal(id(decide(policy, ev('Bash', { command: 'app deploy --production' }))), 'shell-only')
  assert.equal(decide(policy, ev('Write', { file_path: path.join(work, 'n.md'), content: 'deploy --production' })), null)
})

test('file tools: protected folder, with case, relative and dot-dot spellings', () => {
  assert.equal(id(decide(policy, ev('Read', { file_path: path.join(secret, 'k.txt') }))), 'closed')
  assert.equal(id(decide(policy, ev('Read', { file_path: path.join(secret, 'k.txt').toUpperCase() }))), 'closed')
  assert.equal(id(decide(policy, ev('Edit', { file_path: 'Secrets/k.txt' }))), 'closed')
  assert.equal(id(decide(policy, ev('Write', { file_path: path.join(work, 'a', '..', 'Secrets', 'new.txt') }))), 'closed')
  assert.equal(id(decide(policy, ev('Glob', { pattern: '*', path: secret }))), 'closed')
})

test('a sibling folder with the same prefix is not caught', () => {
  assert.equal(decide(policy, ev('Read', { file_path: path.join(work, 'Secrets2', 'k.txt') })), null)
})

test('shell command naming the protected path is refused (best effort)', () => {
  assert.equal(id(decide(policy, ev('Bash', { command: `cat "${secret.replace(/\\/g, '/')}/k.txt"` }))), 'closed')
  assert.equal(id(decide(policy, ev('PowerShell', { command: `Get-Content '${secret}\\k.txt'` }))), 'closed')
})

test('reason names the class, the rule and the hint', () => {
  assert.match(reason(policy, policy.rules[1]), /^canaille \[NEVER\/closed\]: .* Ask\. Do not try another route\.$/)
})

test('as a process: deny JSON on a match, silence otherwise, deny on a broken policy', () => {
  const dir = path.join(work, 'inst')
  mkdirSync(path.join(dir, 'guard'), { recursive: true })
  for (const name of ['canaille-guard.mjs', 'ledger.mjs']) copyFileSync(path.join(here, name), path.join(dir, 'guard', name))
  writeFileSync(path.join(dir, 'policy.json'), JSON.stringify(policy))
  const run = e => spawnSync(process.execPath, [path.join(dir, 'guard', 'canaille-guard.mjs')], {
    input: JSON.stringify(e), encoding: 'utf8', env: { ...process.env, LOCALAPPDATA: work },
  })
  const hit = run(ev('Bash', { command: 'echo MARKER_X' }))
  assert.equal(hit.status, 0)
  assert.equal(JSON.parse(hit.stdout).hookSpecificOutput.permissionDecision, 'deny')
  const log = readFileSync(path.join(work, 'Canaille', 'attempts.jsonl'), 'utf8')
  assert.match(log, /"rule":"marker"/)
  assert.doesNotMatch(log, /MARKER_X/)
  const miss = run(ev('Bash', { command: 'echo ok' }))
  assert.equal(miss.stdout, '')
  writeFileSync(path.join(dir, 'policy.json'), '{ broken')
  const broken = run(ev('Bash', { command: 'echo MARKER_X' }))
  assert.equal(broken.status, 0)
  assert.equal(JSON.parse(broken.stdout).hookSpecificOutput.permissionDecision, 'deny')
  assert.match(broken.stderr, /canaille guard error/)
})
