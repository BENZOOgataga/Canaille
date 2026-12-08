import { atom, read, update } from 'claude-code'
import type { Register } from 'claude-code'

import type { CanailleEvent } from '../types'

// This mod enforces nothing. The guard does, from the machine's managed
// settings, and an agent cannot remove it. The mod only makes a refusal easier
// to live with: a tool to ask the owner, and a pane to see what happened.
// Disable the mod and the guard still refuses.

const PANE = 'canaille'
const REQUEST = 'request_permission'
const GUARD_MARK = 'canaille ['

const events = atom({ plugin: 'canaille', key: 'events' } as const, [], {
  shape: 'events-1',
})

const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s)

// The last call the guard refused, kept by the mod so the owner sees the real
// call and not the agent's account of it.
let lastRefused = ''

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    await $.tool.register({
      name: REQUEST,
      description:
        'Ask the owner for a permission after the Canaille guard refused a tool call ' +
        '(the refusal starts with "canaille ["). Call this instead of asking in chat ' +
        'and instead of trying another route. The refused call is attached for you: do ' +
        'not repeat or quote it, or this request is refused too. Say why you need it in ' +
        'one short, plain sentence a person can judge in five seconds.',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['reason', 'scope'],
        properties: {
          reason: { type: 'string', description: 'Why you need it, in one short sentence.' },
          scope: { type: 'string', enum: ['once', 'session', 'duration'], description: 'once: this single call. session: until this session ends. duration: for a set time the owner picks.' },
        },
      },
      isDeferred: false,
    })
    await $.command.register({ name: 'canaille', description: 'Show refusals and permission requests in a pane' })

    return next(e)
  })

  on('command.run', { command: 'canaille' }, async $ => {
    await $.ui.open({ id: PANE, title: 'Canaille' })

    return { text: 'Canaille pane opened.' }
  })

  // Watch every call for a refusal from the guard, to show it in the pane.
  on('tool.call', async ($, e, next) => {
    const ran = await next(e)
    const text = typeof ran.text === 'string' ? ran.text : typeof ran.deny === 'string' ? ran.deny : ''
    const at = text.indexOf(GUARD_MARK)
    if (at !== -1) {
      const { tool: _t, tool_use_id: _i, consent: _c, ...args } = e as Record<string, unknown>
      lastRefused = clip(`${e.tool} ${JSON.stringify(args)}`, 300)
      const one: CanailleEvent = { at: new Date().toISOString(), kind: 'refused', tool: e.tool, text: clip(text.slice(at), 200) }    
    await update($, events, list => [...list, one].slice(-200))
    }

    return ran
  })

  // Answering at tool.call serves the mod's own tool.
  on('tool.call', { tool: 'mcp__canaille__request_permission' }, async ($, e) => {
    const input = e as unknown as { reason?: string; scope?: string }
    // No approval service exists yet, so the honest answer is always "not granted".
    const answer = 'not granted: no approval channel exists yet'
    const one: CanailleEvent = {
      at: new Date().toISOString(),
      kind: 'request',
      tool: REQUEST,
      text: clip(`${lastRefused || 'no refused call seen'} (${input.reason ?? ''})`, 400),
      scope: input.scope,
      answer,
    }    
    await update($, events, list => [...list, one].slice(-200))

    return {
      result:
        'Request recorded and shown to the owner in the Canaille pane. It is NOT granted: ' +
        'no approval channel exists yet. Do not try another route. Carry on with the rest ' +
        'of your task, and tell the owner in your reply what you need and why.',
    }
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Text } = $.ui.resolve(e)
    const list = await read($, events)
    const room = Math.max(1, (e.viewport?.rows ?? 24) - 4)

    return (
      <Box flexDirection="column">
        {list.length === 0 && <Text dimColor>No refusal and no request in this session.</Text>}
        {list.slice(-room).map(one => (
          <Text dimColor={one.kind === 'refused'}>
            {one.at.slice(11, 19)} {one.kind === 'refused' ? 'REFUSED' : `ASKED (${one.scope})`} {one.tool}: {one.text}
            {one.answer ? ` -> ${one.answer}` : ''}
          </Text>
        ))}
      </Box>
    )
  })
}
