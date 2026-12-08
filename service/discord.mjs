// The approver channel: a very small Discord bot.
//
// It sends each request to the owner as a direct message with buttons, and
// turns the owner's answer into a decision. It listens on the Discord gateway
// (an outgoing connection), so nothing on the machine or the network has to
// accept incoming traffic. Only the owner's Discord user id is obeyed.
//
// Zero dependencies: the WebSocket and fetch built into Node 22 or later.
const API = 'https://discord.com/api/v10'
const GATEWAY = 'wss://gateway.discord.gg/?v=10&encoding=json'

const BUTTON = 2
const ROW = 1
const TEXT_INPUT = 4
const REPLY = 4
const UPDATE_MESSAGE = 7
const MODAL = 9
const EPHEMERAL = 64

// What the owner can answer. The label is the button text.
const CHOICES = {
  once: { label: 'Yes, once', style: 3, allow: true, scope: 'once' },
  session: { label: 'Yes, this session', style: 1, allow: true, scope: 'session' },
  duration: { label: 'Yes, for a time', style: 1, allow: true, scope: 'duration' },
  // Yes, then maybe, then no: the order reads from most to least allowed.
  explain: { label: 'Explain more', style: 2, allow: false, clarify: true },
  no: { label: 'No', style: 4, allow: false },
}

// The call is shown in a code block, whole. A run of three backticks would end
// the block early, so one is split from the others with an invisible space.
const block = text => '```json\n' + text.replaceAll('```', '`​``') + '\n```'

// Inline code cannot hold a backtick or a line break.
const inline = text => '`' + String(text ?? '').replace(/[`\r\n]/g, ' ') + '`'
// The agent's words on one line: a line break could fake a line of this message.
// Brackets and parentheses are escaped: a masked link could hide where it goes.
const oneLine = text => String(text ?? '').replace(/[\r\n]+/g, ' ').trim().replace(/([[\]()\\])/g, '\\$1')

export const AWAITING = 'Awaiting decision'

const footer = (id, state) => `Request: ${id} | ${state}`

// The message text holds the header and who asks (at most about 900
// characters, under Discord's 2000). The call, the reason and what a yes
// covers go in one embed, whose text may reach 4096: a call of up to 1500
// characters is always shown whole, never cut.
export function requestMessage(r) {
  const head = [
    '## Can I?',
    '-# Permission request | CANAILLE',
    '',
    `**Agent:** ${r.name || 'unnamed session'} (${inline(r.session || 'unknown')})`,
    `**Host:** ${r.host || 'unknown'}`,
    `**Project:** ${r.project || 'unknown'} (${inline(r.cwd || '')})`,
    `**Action:** ${inline(r.tool || 'unknown')}`,
    `**Risk:** ${r.class || 'DENY'}, rule ${inline(r.rule)}${r.message ? `: ${r.message}` : ''}`,
  ]
  const body = [
    '**Requested operation** (the refused call, in full)',
    block(r.text),
    '**Agent justification**',
    `> ${oneLine(r.reason)}`,
    '*The agent\'s own words and session name, not checked.*',
    '',
    '**Potential impact**',
    `It asks for: **${r.scope}**.`,
    `- Yes, once: ${r.covers.once}.`,
    `- Yes, this session: ${r.covers.session}.`,
    `- Yes, for a time: ${r.covers.duration}.`,
    ...(r.code ? ['A yes needs your authenticator code, unless you typed a good one in the last 15 minutes.'] : []),
  ]
  // ":c" marks a rule that needs the code, so the form can ask for it. The
  // service checks the code itself: this mark only shapes the form.
  const mark = r.code ? ':c' : ''
  return {
    content: head.join('\n'),
    embeds: [{ description: body.join('\n'), footer: { text: footer(r.id, AWAITING) } }],
    allowed_mentions: { parse: [] },
    components: [{
      type: ROW,
      components: Object.entries(CHOICES).map(([key, c]) => ({ type: BUTTON, style: c.style, label: c.label, custom_id: `ask:${r.id}:${key}${mark}` })),
    }],
  }
}

const input = (custom_id, label, more) => ({ type: ROW, components: [{ type: TEXT_INPUT, custom_id, label, style: 1, ...more }] })

function modalFor(id, key, needsCode) {
  const rows = [key === 'explain'
    ? input('reason', 'What is unclear? (sent to the agent)', { required: true, max_length: 300, style: 2 })
    : input('reason', 'Your reason (kept in the ledger)', { required: false, max_length: 300 })]
  if (key === 'duration') rows.push(input('minutes', 'For how many minutes?', { required: true, max_length: 5, value: '60' }))
  // Left blank, the service accepts the yes only within a few minutes of the
  // last good code; otherwise it answers "wrong code" and the buttons stay.
  if (needsCode && CHOICES[key].allow) rows.push(input('code', 'Code (blank if typed in the last 15 min)', { required: false, min_length: 6, max_length: 6 }))
  return { type: MODAL, data: { custom_id: `answer:${id}:${key}`, title: CHOICES[key].label, components: rows } }
}

const revokeRow = grant => [{ type: ROW, components: [{ type: BUTTON, style: 4, label: 'Revoke', custom_id: `revoke:${grant}` }] }]

const revokeModal = grant => ({
  type: MODAL,
  data: { custom_id: `revoked:${grant}`, title: 'Revoke this grant', components: [input('reason', 'Your reason (kept in the ledger)', { required: false, max_length: 300 })] },
})

const fields = interaction => Object.fromEntries(
  (interaction.data.components || []).flatMap(row => row.components || []).map(c => [c.custom_id, c.value]),
)

// decide(id, { allow, clarify, scope, minutes, reason, code }) and
// revoke(grant, reason) come from the service.
export function createDiscord({ token, ownerId, decide, revoke = null, fetch = globalThis.fetch, WebSocket = globalThis.WebSocket, log = () => {} }) {
  let socket
  let beat
  let seq = null
  let session = null
  let resumeUrl = null
  let dm = null
  let stopped = false
  let wait = 1000

  async function api(method, route, body, auth = true) {
    const res = await fetch(API + route, {
      method,
      headers: { 'content-type': 'application/json', ...(auth ? { authorization: `Bot ${token}` } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    })
    if (!res.ok) throw new Error(`discord ${method} ${route.split('/').slice(0, 3).join('/')}: ${res.status}`)
    return res.status === 204 ? null : res.json()
  }

  async function notify(request) {
    try {
      dm ??= (await api('POST', '/users/@me/channels', { recipient_id: ownerId })).id
      await api('POST', `/channels/${dm}/messages`, requestMessage(request))
    } catch (err) {
      log(`notify failed: ${err.message}`)
    }
  }

  // An interaction answer needs no bot token: the interaction carries its own.
  const answer = (interaction, body) =>
    api('POST', `/interactions/${interaction.id}/${interaction.token}/callback`, body, false)
      .catch(err => log(`answer failed: ${err.message}`))

  async function onInteraction(interaction) {
    const user = interaction.user?.id ?? interaction.member?.user?.id
    if (user !== ownerId) {
      return answer(interaction, { type: REPLY, data: { content: 'Only the owner can answer this.', flags: EPHEMERAL } })
    }
    const [kind, id, key, mark] = String(interaction.data?.custom_id ?? '').split(':')
    const before = interaction.message?.content ?? ''
    const typed = interaction.type === 5 ? fields(interaction) : {}
    const said = typed.reason ? ` Your reason: ${typed.reason}` : ''
    // The embed stays; only its footer moves from "Awaiting decision" to the answer.
    const embeds = state => (interaction.message?.embeds || []).map(e => (
      state ? { ...e, footer: { text: String(e.footer?.text ?? '').replace(/\| .*$/, `| ${state}`) } } : e))

    // Revoke: a button under a granted request, then a form for the reason.
    if (interaction.type === 3 && kind === 'revoke') return answer(interaction, revokeModal(id))
    if (interaction.type === 5 && kind === 'revoked') {
      const result = revoke ? revoke(id, typed.reason ?? '') : { error: 'revocation is not available' }
      const verdict = result.error ? `Not revoked: ${result.error}.` : 'REVOKED.'
      return answer(interaction, { type: UPDATE_MESSAGE, data: { content: `${before}\n**${verdict}**${said}`.slice(0, 2000), embeds: embeds(result.error ? null : 'Revoked'), components: result.error ? revokeRow(id) : [] } })
    }

    if (!CHOICES[key]) return
    // A button press: ask for the reason first. A modal must be the first answer.
    if (interaction.type === 3 && kind === 'ask') return answer(interaction, modalFor(id, key, mark === 'c'))
    if (interaction.type !== 5 || kind !== 'answer') return
    const choice = CHOICES[key]
    const result = decide(id, {
      allow: choice.allow, ...(choice.clarify ? { clarify: true } : {}), scope: choice.scope,
      minutes: Number(typed.minutes), reason: typed.reason ?? '', ...(typed.code ? { code: typed.code } : {}),
    })
    // A wrong code: say so to the owner only, and leave the buttons for another try.
    if (result.retry) return answer(interaction, { type: REPLY, data: { content: `Nothing was changed: ${result.error}. Press the button again.`, flags: EPHEMERAL } })
    const verdict = result.error
      ? 'This request is closed or too old. Nothing was changed.'
      : choice.clarify ? 'ASKED THE AGENT TO EXPLAIN. Nothing was granted or refused.'
      : choice.allow ? `GRANTED (${choice.scope}).` : 'REFUSED.'
    const components = result.grant ? revokeRow(result.grant) : []
    const state = result.error ? 'Closed' : choice.clarify ? 'Explanation asked' : choice.allow ? `Granted (${choice.scope})` : 'Refused'
    return answer(interaction, { type: UPDATE_MESSAGE, data: { content: `${before}\n**${verdict}**${said}`.slice(0, 2000), embeds: embeds(state), components } })
  }

  const send = payload => socket?.readyState === 1 && socket.send(JSON.stringify(payload))

  function connect() {
    if (stopped) return
    socket = new WebSocket(session && resumeUrl ? `${resumeUrl}/?v=10&encoding=json` : GATEWAY)
    socket.onmessage = event => {
      const { op, d, s, t } = JSON.parse(event.data)
      if (s !== null && s !== undefined) seq = s
      if (op === 10) {
        clearInterval(beat)
        beat = setInterval(() => send({ op: 1, d: seq }), d.heartbeat_interval)
        send(session
          ? { op: 6, d: { token, session_id: session, seq } }
          // Intents 0: interactions arrive without any.
          : { op: 2, d: { token, intents: 0, properties: { os: 'windows', browser: 'canaille', device: 'canaille' } } })
      } else if (op === 1) {
        send({ op: 1, d: seq })
      } else if (op === 7) {
        socket.close(4000)
      } else if (op === 9) {
        if (!d) { session = null; seq = null }
        socket.close(4000)
      } else if (op === 0 && t === 'READY') {
        session = d.session_id
        resumeUrl = d.resume_gateway_url
        wait = 1000
        log('discord: connected')
      } else if (op === 0 && t === 'INTERACTION_CREATE') {
        onInteraction(d).catch(err => log(`interaction failed: ${err.message}`))
      }
    }
    socket.onclose = event => {
      clearInterval(beat)
      // A refused token or bad intents: trying again would only repeat it.
      if ([4004, 4010, 4011, 4012, 4013, 4014].includes(event.code)) return log(`discord: closed for good, code ${event.code}`)
      if (stopped) return
      setTimeout(connect, wait)
      wait = Math.min(wait * 2, 60_000)
    }
    socket.onerror = () => {}
  }

  function stop() {
    stopped = true
    clearInterval(beat)
    socket?.close(1000)
  }

  return { start: connect, stop, notify, onInteraction }
}
