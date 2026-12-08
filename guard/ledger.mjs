// The permission ledger: one JSON event per line, append-only.
//
// The service writes it. The guard only reads it. The installed file sits in a
// folder the user's account can read and cannot write, so a grant the guard
// finds here was written by the service, after the owner said yes.
//
// Events:
//   grant   { id, scope, rule, digest, session, expires, at, reason }
//   consume { grant, nonce, at }      a "once" grant was used
//   revoke  { grant, at, reason }
//   refuse  { request, rule, digest, at, reason }   a record, never a rule
//   clarify { request, rule, digest, at, reason }   the owner asked the agent to explain; a record
//   wrong-code { request, rule, session, at }      a wrong authenticator code; a record
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

// The exact text the owner is shown and the exact text a "once" grant covers.
export const callText = (tool, input) => JSON.stringify({ tool, input })

export const digest = text => createHash('sha256').update(text).digest('hex')

export function readEvents(file) {
  let raw
  try {
    raw = readFileSync(file, 'utf8')
  } catch (err) {
    if (err.code === 'ENOENT') return []
    throw err
  }
  const events = []
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue
    try {
      events.push(JSON.parse(line))
    } catch { /* a torn line grants nothing */ }
  }
  return events
}

// The first grant that covers this call now, or null.
//   once:     this exact call, in the session that asked, used one time
//   session:  every call the rule refuses, in the session that asked
//   duration: every call the rule refuses, in every session, until it expires
export function findGrant(events, { rule, digest: wanted, session, now }) {
  const dead = new Set()
  for (const e of events) {
    if (e.type === 'consume' || e.type === 'revoke') dead.add(e.grant)
  }
  for (const e of events) {
    if (e.type !== 'grant' || dead.has(e.id) || e.rule !== rule) continue
    if (!(Date.parse(e.expires) > now)) continue
    if (e.scope === 'once' && e.digest === wanted && e.session === session) return e
    if (e.scope === 'session' && e.session === session) return e
    if (e.scope === 'duration') return e
  }
  return null
}

export const consumedBy = (events, grant, nonce) =>
  events.find(e => e.type === 'consume' && e.grant === grant)?.nonce === nonce
