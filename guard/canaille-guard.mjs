#!/usr/bin/env node
// Canaille guard: a Claude Code PreToolUse hook.
//
// It reads one hook event on stdin and checks the tool call against the policy
// file. No rule matches: no output, the call goes on as usual. A rule matches:
// the call is refused, unless the ledger holds a grant from the owner for it.
//
// Installed copy: an admin-only folder, called from the machine's managed
// settings, so an agent running under the user's account cannot edit the
// script, the policy or the hook entry. policy.json and config.json sit in the
// folder above this script. Every path it trusts comes from there, never from
// an environment variable, and it allows a refused call only on what it reads
// in the ledger file, never on an answer from the local port.
//
// Zero dependencies. Node 20 or later.
import { randomUUID } from 'node:crypto'
import { readFileSync, appendFileSync, mkdirSync, realpathSync, openSync, fstatSync, readSync, closeSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { callText, digest, readEvents, findGrant, consumedBy } from './ledger.mjs'

// If the guard itself breaks (a policy or ledger it cannot read, bad input),
// the call is refused. The other choice does not hold: a program that can read
// a file can also hold it open so that nobody else reads it, and a guard that
// allowed the call then would be switched off that way. The cost: a broken
// policy file stops every tool call on the machine until an administrator
// repairs it.
const FAIL_CLOSED = true

const PATH_KEYS = ['file_path', 'path', 'notebook_path']

const norm = p => p.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()

// Resolve links and short names when the target exists; otherwise resolve the
// nearest existing parent, so a new file under a protected folder still matches.
export function canonical(p, cwd) {
  let abs = path.resolve(cwd || '.', p)
  const tail = []
  for (;;) {
    try {
      return norm(path.join(realpathSync.native(abs), ...tail))
    } catch {
      const parent = path.dirname(abs)
      if (parent === abs) return norm(path.join(abs, ...tail))
      tail.unshift(path.basename(abs))
      abs = parent
    }
  }
}

const isUnder = (child, root) => child === root || child.startsWith(root + '/')

// True when the text holds the path as a whole name: "secrets" must not catch
// "secrets2" or "secrets.bak".
function namesPath(text, root) {
  for (let i = text.indexOf(root); i !== -1; i = text.indexOf(root, i + 1)) {
    const after = text[i + root.length]
    if (after === undefined || !/[a-z0-9_.~-]/.test(after)) return true
  }
  return false
}

// A tool name as written, or a prefix ending in "*": "mcp__computer-use__*"
// covers every tool of that server. Case is ignored, so a server registered
// under another case is still covered.
// "toolsMatch": regular expressions over the tool name, for a set that a
// prefix cannot say (the write tools of one MCP server, not its reads).
const toolMatches = (rule, tool) => {
  if (rule.toolsMatch && !rule.toolsMatch.some(p => matchesPattern(p, String(tool)))) return false
  return !rule.tools || rule.tools.some(pattern => {
    const p = String(pattern).toLowerCase()
    const t = String(tool).toLowerCase()
    return p.endsWith('*') ? t.startsWith(p.slice(0, -1)) : t === p
  })
}

const patterns = new Map()
function matchesPattern(source, text) {
  let re = patterns.get(source)
  if (!re) patterns.set(source, re = new RegExp(source, 'i'))
  return re.test(text)
}

// onDisk false: paths are compared as written, with no disk access at all. The
// service uses it, because it must not follow a path a stranger sent. A call
// that is refused only through a link or a short name then finds no rule
// there: it stays refused and cannot be asked for.
export function decide(policy, event, { onDisk = true } = {}) {
  const place = onDisk ? canonical : (p, cwd) => norm(path.resolve(cwd || '.', p))
  const tool = event.tool_name || ''
  const input = event.tool_input || {}
  const text = JSON.stringify(input)
  const textLower = text.toLowerCase()
  const lowered = textLower.replace(/\\\\/g, '/')

  const session = String(event.session_id ?? '')
  const command = typeof input.command === 'string' ? input.command : null

  for (const rule of policy.rules || []) {
    if (!toolMatches(rule, tool)) continue
    // A session the owner named in the policy (the agent in charge of the
    // policy itself). The id comes from Claude Code, not from the agent.
    if (session && (rule.exceptSessions || []).includes(session)) continue
    // "unlessCommand": patterns the shell command must match whole, for a
    // trusted helper; anything chained after it no longer matches. There is no
    // exception over the whole call: adding the exempt text anywhere in a call
    // would take it out of the rule. Exclusions belong inside the pattern.
    if (command !== null && (rule.unlessCommand || []).some(p => new RegExp(p, 'i').test(command))) continue
    // A rule that names tools and nothing else covers every call of them.
    if (!rule.textContains && !rule.pathUnder && !rule.textMatches) return rule

    // Case is ignored: "Agent-Desktop" must not slip past "agent-desktop".
    for (const needle of rule.textContains || []) {
      if (textLower.includes(String(needle).toLowerCase())) return rule
    }
    // Regular expressions over the call as JSON, case ignored, with "\" in
    // paths turned to "/", so one pattern covers Windows and POSIX paths.
    for (const p of rule.textMatches || []) {
      if (matchesPattern(p, lowered)) return rule
    }

    for (const root of rule.pathUnder || []) {
      const rootC = place(root, event.cwd)
      for (const key of PATH_KEYS) {
        if (typeof input[key] === 'string' && isUnder(place(input[key], event.cwd), rootC)) return rule
      }
      // Best effort for every other tool (shells, MCP): the path as written.
      if (namesPath(lowered, norm(root))) return rule
    }
  }
  return null
}

export function reason(policy, rule, how) {
  const hint = how || policy.denyHint || 'Ask the owner.'
  return `canaille [${rule.class || 'DENY'}/${rule.id}]: ${rule.message || 'refused by policy.'} ${hint} Do not try another route.`
}

function logAttempt(event, rule) {
  try {
    const dir = path.join(process.env.LOCALAPPDATA || process.env.HOME || '.', 'Canaille')
    mkdirSync(dir, { recursive: true })
    // Never the tool input: it can hold a secret.
    const line = { at: new Date().toISOString(), session: event.session_id, tool: event.tool_name, rule: rule.id, class: rule.class }
    appendFileSync(path.join(dir, 'attempts.jsonl'), JSON.stringify(line) + '\n')
  } catch { /* a log that cannot be written must not change the answer */ }
}

function deny(text) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: text },
  }))
}

async function post(port, route, body) {
  const res = await fetch(`http://127.0.0.1:${port}${route}`, {
    method: 'POST',
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(1500),
  })
  return res.json()
}

// A rule matched. Returns { allow: true } when the owner granted this call,
// The session's name, as the app shows it, for the owner to recognise the
// agent. Claude Code writes it into the session transcript as "agentName" or
// "customTitle" lines. Only read when a call is refused, and only the last
// and first 512 KB. A display hint, never trusted: the agent can write there.
const NAME_WINDOW = 512 * 1024
export function sessionName(transcript) {
  if (typeof transcript !== 'string' || !/^[a-zA-Z]:[\\/]/.test(transcript)) return ''
  let fd
  try {
    fd = openSync(transcript, 'r')
    const size = fstatSync(fd).size
    const read = start => {
      const buf = Buffer.alloc(Math.min(NAME_WINDOW, size - start))
      readSync(fd, buf, 0, buf.length, start)
      return buf.toString('utf8')
    }
    const last = text => {
      let found = ''
      for (const m of text.matchAll(/"(?:agentName|customTitle)":"((?:[^"\\]|\\.){1,200})"/g)) {
        try { found = JSON.parse(`"${m[1]}"`) } catch { /* a torn line */ }
      }
      return found
    }
    return last(read(Math.max(0, size - NAME_WINDOW))) || (size > NAME_WINDOW ? last(read(0)) : '')
  } catch {
    return ''
  } finally {
    if (fd !== undefined) try { closeSync(fd) } catch { /* nothing to do */ }
  }
}

// else { allow: false, how } where how tells the agent the way to ask.
// config: { ledger, port, ask } or null when no approval service is installed.
export async function resolve(rule, event, config, send = post) {
  if (!config) return { allow: false, how: '' }
  const tool = event.tool_name || ''
  const wanted = { rule: rule.id, digest: digest(callText(tool, event.tool_input || {})), session: String(event.session_id ?? ''), now: Date.now() }
  const grant = findGrant(readEvents(config.ledger), wanted)
  if (grant && grant.scope !== 'once') return { allow: true, grant: grant.id }
  if (grant) {
    const nonce = randomUUID()
    try {
      await send(config.port, '/consume', { grant: grant.id, nonce })
    } catch { /* the ledger decides, below */ }
    if (consumedBy(readEvents(config.ledger), grant.id, nonce)) return { allow: true, grant: grant.id }
  }
  try {
    const made = await send(config.port, '/pending', {
      session: event.session_id, tool, input: event.tool_input || {}, cwd: event.cwd,
      name: sessionName(event.transcript_path),
    })
    // The answer comes from a port anyone can take: only a well-formed id is
    // passed on, never free text.
    if (typeof made.id === 'string' && /^[0-9a-f]{8}$/.test(made.id)) {
      return {
        allow: false,
        how: `To ask the owner, run: ${config.ask} ${made.id} once "why you need it, in one short sentence" (or session, or duration, in place of once). Do not repeat the refused call in the reason.`,
      }
    }
    return { allow: false, how: 'This call cannot be asked for (too long to show in full, or the service does not know the rule): tell the owner in your reply.' }
  } catch {
    return { allow: false, how: 'The approval service does not answer: tell the owner in your reply.' }
  }
}

function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    if (err.code === 'ENOENT') return null
    throw err
  }
}

async function main() {
  const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
  try {
    const policy = JSON.parse(readFileSync(path.join(root, 'policy.json'), 'utf8'))
    const event = JSON.parse(readFileSync(0, 'utf8'))
    const rule = decide(policy, event)
    if (!rule) return
    // NEVER: refused with no way to ask, whatever the ledger holds.
    const config = rule.class === 'NEVER' ? null : readJson(path.join(root, 'config.json'))
    const answer = rule.class === 'NEVER'
      ? { allow: false, how: rule.hint || 'This cannot be asked for.' }
      : await resolve(rule, event, config)
    if (answer.allow) return
    logAttempt(event, rule)
    deny(reason(policy, rule, answer.how))
  } catch (err) {
    process.stderr.write(`canaille guard error: ${err.message}\n`)
    if (FAIL_CLOSED) deny('canaille: the guard could not check this call, so it is refused. Try again in a moment. If it stays refused, tell the owner: the guard is broken.')
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main()
