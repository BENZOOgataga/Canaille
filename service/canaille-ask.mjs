#!/usr/bin/env node
// canaille-ask <request id> <once|session|duration> "<why, in one sentence>"
//
// What an agent runs after the guard refused a call. It sends the id, the
// scope and the reason, never the call: the service already holds the call,
// from the guard. Then it waits for the owner's answer.
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const WAIT_MS = 90_000
const STEP_MS = 2_000

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const { port } = JSON.parse(readFileSync(path.join(root, 'config.json'), 'utf8'))
const base = `http://127.0.0.1:${port}`

const [id, scope, ...words] = process.argv.slice(2)
const reason = words.join(' ')
if (!id || !scope || !reason) {
  console.log('usage: canaille-ask <request id> <once|session|duration> "<why, in one sentence>"')
  process.exit(2)
}

// Returns the line to print. No process.exit(): exiting right after fetch()
// trips a libuv assertion on Windows (exit code 9). Node exits by itself.
async function run() {
  try {
    const sent = await (await fetch(`${base}/ask`, {
      method: 'POST',
      body: JSON.stringify({ id, scope, reason }),
      signal: AbortSignal.timeout(5_000),
    })).json()
    if (sent.error) return `not sent: ${sent.error}. Tell the owner in your reply what you need and why.`
    if (sent.state === 'unknown') return 'this request id is unknown or too old. Make the call again to get a new id.'

    const until = Date.now() + WAIT_MS
    for (;;) {
      const now = await (await fetch(`${base}/status?id=${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(5_000) })).json()
      const why = now.answer ? ` The owner said: ${now.answer}` : ''
      // The rule's standing instruction, so the owner need not repeat it. When
      // the owner's own words say otherwise, the owner wins.
      const note = typeof now.note === 'string' && now.note
        ? ` Standing instruction for this rule: ${now.note}${now.answer ? ' If the owner\'s words above say otherwise, follow the owner.' : ''}`
        : ''
      if (now.state === 'granted') return `GRANTED (${now.scope}).${why}${note} Make the same call again now.`
      if (now.state === 'clarify') return `NOT DECIDED: the owner did not understand and asks: ${now.answer} Run this same command again with the same id and a reason that answers the owner: what you are trying to do, and why this call is needed for it. No grant yet.`
      if (now.state === 'refused') return `REFUSED.${why} Do not try another route. Carry on with the rest of your task.`
      if (now.state !== 'asked') return `the request is ${now.state}.`
      if (Date.now() > until) return 'no answer yet. No answer means no. Carry on with the rest of your task; run this same command later to check again.'
      await new Promise(resolve => setTimeout(resolve, STEP_MS))
    }
  } catch {
    return 'the approval service does not answer. Tell the owner in your reply what you need and why.'
  }
}

console.log(`canaille: ${await run()}`)
