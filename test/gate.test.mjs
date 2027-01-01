import test from 'node:test'
import assert from 'node:assert/strict'
import { fixture, request } from './fixture.mjs'
import { fakeTelegram, origin } from './telegram.mjs'
import { createGate } from '../gate.mjs'

function cookie(response, key) {
  const prefix = '__Host-channel-' + key + '='
  const header = response.headers.getSetCookie().find(value => value.startsWith(prefix))
  if (!header) return
  const [pair, ...attributes] = header.split('; ')
  for (const required of ['Secure', 'HttpOnly', 'SameSite=Lax', 'Path=/']) {
    assert.ok(attributes.includes(required), 'Missing cookie attribute: ' + required)
  }
  assert.ok(!attributes.some(value => /^domain=/i.test(value)))
  return pair
}

test('rejects HTTP origins even on loopback', async () => {
  const { settings, transport } = await fakeTelegram()
  settings.origin = 'http://127.0.0.1:8787'
  await assert.rejects(createGate(settings, transport), /Invalid settings/)
})

const target = (r) => new URL(r.headers.get('location'))
async function authorize(role = 'member') {
  const first = await request('/', { 'X-Forwarded-User': 'member', 'X-Telegram-Id': '4100000001' })
  assert.equal(first.status, 303)
  const flow = cookie(first, 'flow')
  assert.ok(flow)
  const login = target(first)
  assert.ok(login.origin === origin && login.pathname === '/auth/choose')
  login.searchParams.set('as', role)
  const consent = await request(login)
  assert.equal(consent.status, 303)
  return { url: target(consent), headers: { cookie: flow } }
}
async function signin(role) {
  const { url, headers } = await authorize(role)
  return request(url, headers)
}

test('private channel and administrator are mandatory at startup', async () => {
  const { settings, model, transport } = await fakeTelegram()
  model.public = true
  await assert.rejects(createGate(settings, transport), /Private channel/)
  model.public = false
  model.admin = false
  await assert.rejects(createGate(settings, transport), /admin required/)
})

test('ForwardAuth behind real Traefik', async (t) => {
  const { close, restart, model, advance } = await fixture()
  t.after(close)
  await t.test(
    'anonymous, forged headers and direct file requests cannot reach the page',
    async () => {
      for (const path of ['/', '/index.html', '/check', '/healthz', '/auth/callback/other']) {
        const r = await request(path, {
          Cookie: '__Host-channel-access=made-up',
          'X-Forwarded-User': 'member',
        })
        assert.equal(r.status, 303)
        assert.equal(target(r).origin, origin)
      }
      assert.equal(model.hits, 0)
    },
  )
  await t.test('a signed-in non-member receives 403 without a session', async () => {
    const r = await signin('outsider')
    assert.equal(r.status, 403)
    assert.ok(!cookie(r, 'access'))
    assert.ok((await r.text()).includes('Members only'))
    assert.equal(model.hits, 0)
  })
  await t.test('callback is browser-bound, state-checked and single-use', async () => {
    const { url, headers } = await authorize()
    assert.equal((await request(url)).status, 400)
    const wrong = new URL(url)
    wrong.searchParams.set('state', 'incorrect')
    assert.equal((await request(wrong, headers)).status, 400)
    assert.equal((await request(url, headers)).status, 400)
    assert.equal(model.hits, 0)
  })
  await t.test(
    'invalid signature, issuer, audience, nonce, expiry or absent user ID fail closed',
    async () => {
      const checks = model.checks
      for (const fault of ['signature', 'iss', 'aud', 'nonce', 'expired', 'id']) {
        model.fault = fault
        const r = await signin()
        assert.equal(r.status, fault === 'id' ? 403 : 400, fault)
        assert.ok(!cookie(r, 'access'))
      }
      model.fault = null
      assert.equal(model.checks, checks)
      assert.equal(model.hits, 0)
    },
  )
  await t.test(
    'member receives upstream response without passing credentials to the site',
    async () => {
      const { url, headers } = await authorize()
      const r = await request(url, headers)
      assert.equal(r.status, 303)
      assert.equal((await request(url, headers)).status, 400)
      assert.equal(target(r).href, origin + '/')
      const access = cookie(r, 'access')
      assert.ok(access)
      const checks = model.checks
      const page = await request('/', { cookie: access, Authorization: 'Bearer dummy' })
      assert.equal(page.status, 200)
      assert.match(page.headers.get('cache-control'), /no-store/)
      assert.ok((await page.text()).includes('upstream'))
      assert.equal(model.hits, 1)
      assert.ok(!model.sawCredential)
      assert.equal(model.checks, checks)
      model.member = false
      advance(61000)
      assert.equal((await request('/', { cookie: access })).status, 403)
      assert.equal((await request('/', { cookie: access })).status, 303)
      model.member = true
      assert.equal(model.hits, 1)
    },
  )
  await t.test('Bot API failure does not extend a previous membership decision', async () => {
    const access = cookie(await signin(), 'access')
    assert.ok(access)
    advance(61000)
    model.available = false
    assert.equal((await request('/', { cookie: access })).status, 503)
    assert.equal(model.hits, 1)
    model.available = true
  })
  await t.test('sign out invalidates copied cookies and enforces origin', async () => {
    const access = cookie(await signin(), 'access')
    assert.ok(access)
    assert.equal((await request('/auth/logout', { cookie: access }, 'POST')).status, 403)
    assert.equal((await request('/auth/logout', { cookie: access, origin }, 'POST')).status, 204)
    assert.equal((await request('/', { cookie: access })).status, 303)
  })
  await t.test('making the channel public or removing bot admin rights blocks access', async () => {
    const access = cookie(await signin(), 'access')
    assert.ok(access)
    advance(61000)
    model.public = true
    assert.equal((await request('/', { cookie: access })).status, 503)
    model.public = false
    model.admin = false
    assert.equal((await request('/', { cookie: access })).status, 503)
    model.admin = true
  })
  await t.test('sessions survive restart and require a fresh membership check', async () => {
    const access = cookie(await signin(), 'access')
    const before = model.checks
    await restart()
    assert.equal((await request('/', { cookie: access })).status, 200)
    assert.equal(model.checks, before + 1)
    await request('/auth/logout', { cookie: access, origin }, 'POST')
    await restart()
    assert.equal((await request('/', { cookie: access })).status, 303)
  })
  await t.test('expired session requires sign-in', async () => {
    const access = cookie(await signin(), 'access')
    assert.ok(access)
    advance(3601000)
    assert.equal((await request('/', { cookie: access })).status, 303)
  })
  await t.test('pending sign-ins cannot exhaust session capacity', async () => {
    const access = cookie(await signin(), 'access')
    assert.ok(access)
    const first = await authorize()
    for (let i = 0; i < 512; i++) {
      const r = await request('/')
      assert.equal(r.status, 303)
      await r.body?.cancel()
    }
    assert.equal((await request(first.url, first.headers)).status, 400)
    assert.equal((await request('/', { cookie: access })).status, 200)
    assert.ok(cookie(await signin(), 'access'))
  })
})

test('discovery tolerates transport latency beyond five milliseconds', async () => {
  const { settings, transport } = await fakeTelegram()
  let delayed = false
  await createGate(settings, async (url, options) => {
    if (String(url).endsWith('/.well-known/openid-configuration')) {
      await new Promise((resolve) => setTimeout(resolve, 50))
      options.signal.throwIfAborted()
      delayed = true
    }
    return transport(url, options)
  })
  assert.ok(delayed)
})
