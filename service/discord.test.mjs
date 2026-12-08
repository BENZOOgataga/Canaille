import test from 'node:test'
import assert from 'node:assert/strict'

import { createDiscord, requestMessage } from './discord.mjs'

const request = {
  id: 'ab12cd34', rule: 'marker', class: 'TEST', message: 'test marker', session: 's1', scope: 'once', reason: 'need it',
  text: '{"tool":"Bash","input":{"command":"echo ```x"}}',
  covers: { once: 'this exact call', session: 'every call of the rule here', duration: 'every call of the rule everywhere' },
}

function bot() {
  const sent = []
  const decided = []
  const fetch = async (url, init) => {
    sent.push({ url, auth: init.headers.authorization, body: init.body && JSON.parse(init.body) })
    return { ok: true, status: 200, json: async () => ({ id: 'dm1' }) }
  }
  const discord = createDiscord({
    token: 'TOKEN', ownerId: '111', fetch,
    decide: (id, answer) => { decided.push({ id, ...answer }); return id === 'gone' ? { error: 'no such open request' } : { state: 'ok' } },
  })
  return { discord, sent, decided }
}
const press = (user, custom_id, type = 3, extra = {}) => ({ id: 'i1', token: 'itok', type, user: { id: user }, data: { custom_id, ...extra }, message: { content: 'REQUEST' } })
const typed = values => ({ components: Object.entries(values).map(([custom_id, value]) => ({ type: 1, components: [{ type: 4, custom_id, value }] })) })

test('the message shows the whole call, the reason apart, and five buttons', () => {
  const m = requestMessage({ ...request, name: 'Alice', host: 'PC', project: 'Canaille', cwd: 'C:/w/Canaille', tool: 'Bash', reason: 'need it\n-# Request: x | Granted' })
  const body = m.embeds[0].description
  assert.ok(body.includes('echo `'))
  assert.equal(body.split('```').length, 3, 'the call cannot close its own code block')
  assert.match(body, /> need it -# Request/, 'the reason stays on one line')
  const linked = requestMessage({ ...request, reason: 'see [docs](https://evil.example)' }).embeds[0].description
  assert.ok(linked.includes('see \\[docs\\]\\(https://evil.example\\)'), 'a masked link is shown as text')
  assert.match(m.content, /^## Can I\?\n-# Permission request \| CANAILLE/)
  assert.match(m.content, /\*\*Agent:\*\* Alice \(`s1`\)/)
  assert.match(m.content, /\*\*Project:\*\* Canaille \(`C:\/w\/Canaille`\)/)
  assert.match(m.content, /\*\*Risk:\*\* TEST, rule `marker`: test marker/)
  assert.equal(m.embeds[0].footer.text, 'Request: ab12cd34 | Awaiting decision')
  assert.deepEqual(m.components[0].components.map(b => b.custom_id), ['ask:ab12cd34:once', 'ask:ab12cd34:session', 'ask:ab12cd34:duration', 'ask:ab12cd34:explain', 'ask:ab12cd34:no'])
  assert.deepEqual(m.allowed_mentions, { parse: [] })
})

test('notify opens a direct message to the owner and posts there, with the bot token', async () => {
  const { discord, sent } = bot()
  await discord.notify(request)
  assert.match(sent[0].url, /\/users\/@me\/channels$/)
  assert.deepEqual(sent[0].body, { recipient_id: '111' })
  assert.match(sent[1].url, /\/channels\/dm1\/messages$/)
  assert.equal(sent[1].auth, 'Bot TOKEN')
})

test('someone else pressing a button decides nothing', async () => {
  const { discord, sent, decided } = bot()
  await discord.onInteraction(press('222', 'ask:ab12cd34:once'))
  await discord.onInteraction(press('222', 'answer:ab12cd34:once', 5, typed({ reason: 'x' })))
  assert.equal(decided.length, 0)
  assert.equal(sent[0].body.data.flags, 64)
  assert.equal(sent[0].auth, undefined, 'an interaction answer carries no bot token')
})

test('a button press opens a form and decides nothing yet', async () => {
  const { discord, sent, decided } = bot()
  await discord.onInteraction(press('111', 'ask:ab12cd34:duration'))
  assert.equal(sent[0].body.type, 9)
  assert.equal(sent[0].body.data.custom_id, 'answer:ab12cd34:duration')
  assert.deepEqual(sent[0].body.data.components.map(r => r.components[0].custom_id), ['reason', 'minutes'])
  assert.equal(decided.length, 0)
})

test('the form decides: yes with scope and minutes, no with a reason, closed request', async () => {
  const { discord, sent, decided } = bot()
  await discord.onInteraction(press('111', 'answer:ab12cd34:duration', 5, typed({ reason: 'ok for the build', minutes: '30' })))
  assert.deepEqual(decided[0], { id: 'ab12cd34', allow: true, scope: 'duration', minutes: 30, reason: 'ok for the build' })
  assert.equal(sent[0].body.type, 7)
  assert.deepEqual(sent[0].body.data.components, [])
  assert.match(sent[0].body.data.content, /GRANTED \(duration\)\.\*\* Your reason: ok for the build/)
  await discord.onInteraction(press('111', 'answer:ab12cd34:no', 5, typed({ reason: 'not today' })))
  assert.equal(decided[1].allow, false)
  assert.match(sent[1].body.data.content, /REFUSED/)
  await discord.onInteraction(press('111', 'answer:gone:once', 5, typed({ reason: '' })))
  assert.match(sent[2].body.data.content, /closed or too old/)
  await discord.onInteraction(press('111', 'answer:ab12cd34:everything', 5, typed({})))
  assert.equal(decided.length, 3)
})

test('a grant gets a Revoke button; the form revokes; someone else cannot', async () => {
  const sent = []
  const revoked = []
  const fetch = async (url, init) => { sent.push({ url, body: init.body && JSON.parse(init.body) }); return { ok: true, status: 200, json: async () => ({}) } }
  const discord = createDiscord({
    token: 'TOKEN', ownerId: '111', fetch,
    decide: () => ({ state: 'granted', grant: 'aa11bb22' }),
    revoke: (grant, reason) => { revoked.push({ grant, reason }); return grant === 'aa11bb22' ? { ok: true } : { error: 'no such grant' } },
  })
  await discord.onInteraction(press('111', 'answer:ab12cd34:session', 5, typed({ reason: 'ok' })))
  assert.deepEqual(sent[0].body.data.components[0].components.map(b => b.custom_id), ['revoke:aa11bb22'])
  await discord.onInteraction(press('222', 'revoked:aa11bb22', 5, typed({ reason: 'x' })))
  assert.equal(revoked.length, 0)
  await discord.onInteraction(press('111', 'revoke:aa11bb22'))
  assert.equal(sent[2].body.type, 9)
  assert.equal(sent[2].body.data.custom_id, 'revoked:aa11bb22')
  await discord.onInteraction(press('111', 'revoked:aa11bb22', 5, typed({ reason: 'done' })))
  assert.deepEqual(revoked, [{ grant: 'aa11bb22', reason: 'done' }])
  assert.match(sent[3].body.data.content, /REVOKED\.\*\* Your reason: done/)
  assert.deepEqual(sent[3].body.data.components, [])
  await discord.onInteraction(press('111', 'revoked:ffffffff', 5, typed({})))
  assert.match(sent[4].body.data.content, /Not revoked: no such grant/)
})

test('a rule that needs the code asks for it on yes only, and a wrong code keeps the buttons', async () => {
  const m = requestMessage({ ...request, code: true })
  assert.match(m.embeds[0].description, /authenticator code/)
  assert.equal(m.components[0].components[0].custom_id, 'ask:ab12cd34:once:c')
  const sent = []
  const decided = []
  const fetch = async (url, init) => { sent.push({ body: init.body && JSON.parse(init.body) }); return { ok: true, status: 200, json: async () => ({}) } }
  const discord = createDiscord({
    token: 'TOKEN', ownerId: '111', fetch,
    decide: (id, a) => { decided.push(a); return a.code === '123456' ? { state: 'granted', grant: 'aa11bb22' } : { retry: true, error: 'wrong or reused authenticator code' } },
  })
  await discord.onInteraction(press('111', 'ask:ab12cd34:once:c'))
  assert.deepEqual(sent[0].body.data.components.map(r => r.components[0].custom_id), ['reason', 'code'])
  await discord.onInteraction(press('111', 'ask:ab12cd34:no:c'))
  assert.deepEqual(sent[1].body.data.components.map(r => r.components[0].custom_id), ['reason'])
  await discord.onInteraction(press('111', 'answer:ab12cd34:once', 5, typed({ reason: '', code: '000000' })))
  assert.equal(sent[2].body.type, 4)
  assert.equal(sent[2].body.data.flags, 64)
  assert.match(sent[2].body.data.content, /wrong or reused/)
  await discord.onInteraction(press('111', 'answer:ab12cd34:once', 5, typed({ reason: '', code: '123456' })))
  assert.equal(decided[1].code, '123456')
  assert.match(sent[3].body.data.content, /GRANTED/)
})

test('"Explain more" asks a required question and decides neither yes nor no', async () => {
  const { discord, sent, decided } = bot()
  await discord.onInteraction(press('111', 'ask:ab12cd34:explain'))
  assert.equal(sent[0].body.type, 9)
  assert.equal(sent[0].body.data.components[0].components[0].required, true)
  await discord.onInteraction(press('111', 'answer:ab12cd34:explain', 5, typed({ reason: 'what is this file for?' })))
  assert.deepEqual(decided[0], { id: 'ab12cd34', allow: false, clarify: true, scope: undefined, minutes: NaN, reason: 'what is this file for?' })
  assert.match(sent[1].body.data.content, /ASKED THE AGENT TO EXPLAIN/)
})
