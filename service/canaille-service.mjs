#!/usr/bin/env node
// Canaille service: holds pending requests, asks the owner, writes the ledger.
//
// It must run under an account that is not the user's, because it is the only
// writer of the ledger. Its local port takes requests from anyone on the
// machine and never takes a decision: a decision comes only from the approver
// channel (Discord, later), through decide().
//
// Zero dependencies. Node 22 or later.
import { appendFileSync, readFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { decide as refusedBy } from '../guard/canaille-guard.mjs'
import { callText, digest, readEvents, findGrant } from '../guard/ledger.mjs'
import { createDiscord } from './discord.mjs'
import { createChecker } from './totp.mjs'

const MAX_BODY = 64 * 1024
// A call that does not fit in one message cannot be shown in full, so it
// cannot be approved: the owner must see everything a grant covers.
const MAX_SHOWN = 1500
const MAX_REASON = 300
const PENDING_TTL = 15 * 60_000
const ONCE_TTL = 15 * 60_000
const SESSION_TTL = 12 * 3600_000
const QUIET_AFTER_NO = 10 * 60_000
const MAX_PENDING = 200
const MAX_WRONG_CODES = 5
const CODE_LOCK = 15 * 60_000
const CODE_WINDOW = 15 * 60_000
const SCOPES = ['once', 'session', 'duration']
const PATH_KEYS = ['file_path', 'path', 'notebook_path']
const LOCAL_DRIVE = /^[a-zA-Z]:[\\/]/
// Two leading slashes of either kind: a network share or a device path.
const NOT_LOCAL = /^[\\/]{2}/
const host = os.hostname()
// One line of plain text: no line breaks and no Discord formatting characters,
// so a name cannot fake a line of the request message.
const plain = (value, max) => (typeof value === 'string' ? value : '').replace(/[\r\n\t*_~`|>#\\<@[\]()]/g, ' ').replace(/ +/g, ' ').trim().slice(0, max)

// checkCode(code) -> true or false: the owner's authenticator code, for rules
// marked "code": true. Without it, such rules cannot be granted at all.
export function createService({ ledgerFile, policy, notify, checkCode = null, now = Date.now }) {
  const requests = new Map()
  // After a no, the same rule in the same session stays quiet for a while,
  // whatever the call: a small change to the call must not notify again.
  const refusedAt = new Map()
  const quietKey = r => `${r.rule}\n${r.session}`
  // When each recent wrong authenticator code was typed, for the lockout.
  const wrongCodes = []
  // When the last good code was typed in the approver channel, for the window.
  let codeOkAt = null
  // Wrong codes sent to /verify, apart from the approver channel's.
  const verifyWrong = []

  const append = event => appendFileSync(ledgerFile, JSON.stringify({ ...event, at: new Date(now()).toISOString() }) + '\n')
  const newId = () => randomBytes(4).toString('hex')

  function sweep() {
    for (const [id, r] of requests) if (now() - r.created > PENDING_TTL) requests.delete(id)
    while (requests.size > MAX_PENDING) requests.delete(requests.keys().next().value)
  }

  // From the guard, when it refuses a call.
  // The sender is not trusted: any program can post here. So the service
  // checks for itself, against the policy, that this call is refused and by
  // which rule. The rule, class and message come from the policy file.
  function pending({ session, tool, input, cwd, name }) {
    sweep()
    if (typeof tool !== 'string') return { error: 'bad request' }
    // This process must never open a path a stranger sent: a network path, or
    // a link to one, would make it connect out or wait. So paths are matched
    // as written, with no disk access, and only local drive letters are taken.
    const paths = [cwd, ...PATH_KEYS.map(key => input?.[key])].filter(p => p !== undefined && p !== null)
    if (paths.some(p => typeof p !== 'string' || NOT_LOCAL.test(p))) return { error: 'only paths on a local drive can be asked for' }
    if (typeof cwd !== 'string' || !LOCAL_DRIVE.test(cwd)) return { error: 'a working folder on a local drive is required' }
    const rule = refusedBy(policy(), { tool_name: tool, tool_input: input ?? {}, cwd, session_id: session }, { onDisk: false })
    if (!rule) return { error: 'the policy does not refuse this call' }
    if (rule.class === 'NEVER') return { error: 'this rule cannot be asked for' }
    const text = callText(tool, input ?? {})
    if (text.length > MAX_SHOWN) return { error: 'too long to show in full, so it cannot be approved' }
    const id = newId()
    requests.set(id, {
      id, session: String(session ?? ''), rule: rule.id, class: String(rule.class ?? ''), message: String(rule.message ?? ''),
      // "codeForEveryYes" in the policy: every yes needs the code, whatever the rule.
      text, digest: digest(text), state: 'pending', created: now(), code: rule.code === true || policy().codeForEveryYes === true,
      // Display hints, not trusted: the session's name and the project folder.
      // "onGrant": the rule's standing instruction, given to the agent with a yes.
      note: typeof rule.onGrant === 'string' ? rule.onGrant.slice(0, 300) : '',
      tool, name: plain(name, 80), project: plain(path.basename(cwd), 80), cwd: cwd.slice(0, 200), host,
    })
    return { id }
  }

  // What a grant of each scope would cover, in words, for the approver channel
  // to show beside the call: a session or duration grant is wider than the call.
  const covers = r => ({
    once: 'this exact call, one time, in this session',
    session: `every call that rule "${r.rule}" refuses, in this session, for up to 12 hours`,
    duration: `every call that rule "${r.rule}" refuses, in every session, for the time you pick`,
  })

  // From the agent: only an id, a scope and a reason. Never the call.
  function ask({ id, scope, reason }) {
    sweep()
    const r = requests.get(id)
    if (!r) return { state: 'unknown' }
    // "clarify": the owner asked the agent to explain; it may ask again once.
    if (r.state !== 'pending' && r.state !== 'clarify') return { state: r.state }
    if (!SCOPES.includes(scope)) return { state: 'pending', error: `scope must be one of ${SCOPES.join(', ')}` }
    if (typeof reason !== 'string' || !reason.trim()) return { state: 'pending', error: 'a reason is required' }
    const last = refusedAt.get(quietKey(r))
    if (last && now() - last < QUIET_AFTER_NO) {
      r.state = 'refused'
      r.answer = 'the owner refused a request for this rule in this session a few minutes ago'
      return { state: r.state, answer: r.answer }
    }
    if (!notify) return { state: 'pending', error: 'no approval channel is configured' }
    r.scope = scope
    r.reason = reason.trim().slice(0, MAX_REASON)
    r.state = 'asked'
    notify({ ...r, covers: covers(r) })
    return { state: r.state }
  }

  function status(id) {
    sweep()
    const r = requests.get(id)
    return r ? { state: r.state, scope: r.granted, answer: r.answer, ...(r.state === 'granted' && r.note ? { note: r.note } : {}) } : { state: 'unknown' }
  }

  // From the approver channel only. Never reachable from the local port.
  function decide(id, { allow, clarify, scope, minutes, reason, code }) {
    sweep()
    const r = requests.get(id)
    if (!r || r.state !== 'asked') return { error: 'no such open request' }
    // A good code opens a short window in which a yes needs no code, so a
    // burst of requests does not mean typing it for each one. A code typed
    // anyway is still checked.
    const inWindow = codeOkAt !== null && now() - codeOkAt < CODE_WINDOW
    if (allow && r.code && !(inWindow && !code)) {
      if (!checkCode) return { retry: true, error: 'no authenticator is set up, so this rule cannot be granted' }
      // Guessing is capped: a few wrong codes in a row lock every code out for
      // a while, and close the request with no grant.
      while (wrongCodes.length && now() - wrongCodes[0] > CODE_LOCK) wrongCodes.shift()
      if (wrongCodes.length >= MAX_WRONG_CODES) return { retry: true, error: 'too many wrong codes: codes are locked for 15 minutes' }
      if (!checkCode(String(code ?? ''))) {
        wrongCodes.push(now())
        r.wrongCodes = (r.wrongCodes || 0) + 1
        append({ type: 'wrong-code', request: id, rule: r.rule, session: r.session })
        if (r.wrongCodes >= MAX_WRONG_CODES) {
          r.state = 'refused'
          r.answer = 'too many wrong authenticator codes'
          return { error: r.answer }
        }
        return { retry: true, error: 'wrong or reused authenticator code' }
      }
      codeOkAt = now()
    }
    r.answer = String(reason ?? '').slice(0, MAX_REASON)
    // Neither yes nor no: the agent gets the owner's question and may ask
    // again with the same id. No grant, no quiet period. Kept as a record.
    if (clarify) {
      r.state = 'clarify'
      r.created = now()
      append({ type: 'clarify', request: id, rule: r.rule, digest: r.digest, session: r.session, reason: r.answer })
      return { state: r.state }
    }
    if (!allow) {
      r.state = 'refused'
      refusedAt.set(quietKey(r), now())
      append({ type: 'refuse', request: id, rule: r.rule, digest: r.digest, session: r.session, reason: r.answer })
      return { state: r.state }
    }
    const granted = SCOPES.includes(scope) ? scope : r.scope
    const ttl = granted === 'once' ? ONCE_TTL : granted === 'session' ? SESSION_TTL : Math.max(1, Number(minutes) || 60) * 60_000
    const grant = {
      type: 'grant', id: newId(), scope: granted, rule: r.rule, session: r.session,
      digest: granted === 'once' ? r.digest : undefined,
      expires: new Date(now() + ttl).toISOString(), request: id, reason: r.answer,
    }
    append(grant)
    r.state = 'granted'
    r.granted = granted
    return { state: r.state, grant: grant.id }
  }

  // From the guard, to use a "once" grant. The guard then reads the ledger
  // again and allows the call only if it finds its own nonce there.
  function consume({ grant, nonce }) {
    if (typeof grant !== 'string' || typeof nonce !== 'string') return { ok: false }
    const events = readEvents(ledgerFile)
    const g = events.find(e => e.type === 'grant' && e.id === grant)
    if (!g || g.scope !== 'once') return { ok: false }
    if (!findGrant(events, { rule: g.rule, digest: g.digest, session: g.session, now: now() })) return { ok: false }
    append({ type: 'consume', grant, nonce: nonce.slice(0, 64) })
    return { ok: true }
  }

  // From the approver channel only, like decide().
  function revoke(grant, reason) {
    if (typeof grant !== 'string' || !/^[0-9a-f]{8}$/.test(grant)) return { error: 'bad grant id' }
    if (!readEvents(ledgerFile).some(e => e.type === 'grant' && e.id === grant)) return { error: 'no such grant' }
    append({ type: 'revoke', grant, reason: String(reason ?? '').slice(0, MAX_REASON) })
    return { ok: true }
  }

  // From anyone on this machine: is this the owner's current code? It grants
  // nothing and opens no window. It lets the agent in charge of Canaille check,
  // in chat, that it is the owner speaking. It has its own lockout: anyone on
  // the machine can call it, and wrong codes sent here must not lock the owner
  // out of the approver channel.
  function verify({ code }) {
    if (!checkCode) return { ok: false, error: 'no authenticator is set up' }
    while (verifyWrong.length && now() - verifyWrong[0] > CODE_LOCK) verifyWrong.shift()
    if (verifyWrong.length >= MAX_WRONG_CODES) return { ok: false, error: 'too many wrong codes: codes are locked for 15 minutes' }
    if (typeof code === 'string' && /^\d{6}$/.test(code) && checkCode(code)) return { ok: true }
    verifyWrong.push(now())
    append({ type: 'wrong-code', request: 'verify' })
    return { ok: false, error: 'wrong or reused code' }
  }

  const routes = { 'POST /pending': pending, 'POST /ask': ask, 'POST /consume': consume, 'POST /verify': verify }

  const server = http.createServer((req, res) => {
    const send = (code, body) => {
      res.writeHead(code, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    // One bad request must not end the service: whoever took the free port next
    // would answer in its place.
    let url
    try {
      url = new URL(req.url, 'http://127.0.0.1')
    } catch {
      return send(400, { error: 'bad request' })
    }
    if (req.method === 'GET' && url.pathname === '/status') return send(200, status(url.searchParams.get('id')))
    const route = routes[`${req.method} ${url.pathname}`]
    if (!route) return send(404, { error: 'not found' })
    let size = 0
    const parts = []
    req.on('data', chunk => {
      size += chunk.length
      if (size > MAX_BODY) return req.destroy()
      parts.push(chunk)
    })
    req.on('end', () => {
      try {
        send(200, route(JSON.parse(Buffer.concat(parts).toString('utf8'))))
      } catch (err) {
        send(400, { error: err.message })
      }
    })
  })

  return { server, pending, ask, status, decide, consume, revoke, verify }
}

function main() {
  const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
  const config = JSON.parse(readFileSync(path.join(root, 'config.json'), 'utf8'))
  // A log beside the ledger. Never the token, never a call's text.
  const logFile = path.join(path.dirname(config.ledger), 'service.log')
  const log = text => {
    try {
      appendFileSync(logFile, `${new Date().toISOString()} ${text}\n`)
    } catch { /* a log that cannot be written must not stop the service */ }
  }
  const policy = () => JSON.parse(readFileSync(path.join(root, 'policy.json'), 'utf8'))
  // The bot's token and the owner's Discord id: one file in the secrets folder,
  // which only this service account and administrators can read. Without it
  // there is no approver channel and every ask answers so.
  let discord = null
  try {
    const { token, ownerId } = JSON.parse(readFileSync(path.join(config.secrets, 'discord.json'), 'utf8'))
    if (typeof token !== 'string' || !/^[0-9]{5,25}$/.test(String(ownerId))) throw new Error('discord.json needs "token" and a numeric "ownerId"')
    discord = createDiscord({
      token, ownerId: String(ownerId), log,
      decide: (id, answer) => service.decide(id, answer),
      revoke: (grant, reason) => service.revoke(grant, reason),
    })
  } catch (err) {
    log(`no approver channel: ${err.code === 'ENOENT' ? 'discord.json is not there' : err.message}`)
  }
  // The authenticator secret, same folder. Without it, rules marked "code"
  // cannot be granted.
  let checkCode = null
  try {
    checkCode = createChecker(JSON.parse(readFileSync(path.join(config.secrets, 'totp.json'), 'utf8')).secret)
  } catch (err) {
    log(`no authenticator: ${err.code === 'ENOENT' ? 'totp.json is not there' : err.message}`)
  }
  const service = createService({ ledgerFile: config.ledger, policy, notify: discord?.notify, checkCode })
  discord?.start()
  process.on('uncaughtException', err => log(`error: ${err.stack}`))
  log(`service started on port ${config.port}`)
  service.server.listen(config.port, '127.0.0.1')
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main()
