#!/usr/bin/env node
// canaille-verify <6-digit code>
//
// Checks that a code someone typed in a chat is the owner's current
// authenticator code. Prints "VALID" or "NOT VALID: <why>". It grants nothing.
// Use: the agent in charge of the policy asks for the code when it is not sure
// the owner is the one speaking.
//
// Limit: the answer comes from the local port. If the service is down, another
// program could hold the port and answer "VALID". So a VALID while the service
// is known to be down proves nothing.
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const { port } = JSON.parse(readFileSync(path.join(root, 'config.json'), 'utf8'))

async function run() {
  const code = process.argv[2] ?? ''
  if (!/^\d{6}$/.test(code)) return 'usage: canaille-verify <6-digit code>'
  try {
    const res = await (await fetch(`http://127.0.0.1:${port}/verify`, {
      method: 'POST', body: JSON.stringify({ code }), signal: AbortSignal.timeout(5_000),
    })).json()
    return res.ok === true ? 'VALID' : `NOT VALID: ${String(res.error ?? 'no answer').slice(0, 100)}`
  } catch {
    return 'NOT VALID: the approval service does not answer'
  }
}

console.log(await run())
