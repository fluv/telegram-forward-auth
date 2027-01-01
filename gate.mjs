import { randomBytes } from 'node:crypto'
import * as oidc from 'openid-client'

export const random = () => randomBytes(32).toString('base64url')
const issuer = 'https://oauth.telegram.org'
const api = 'https://api.telegram.org'
const flowTTL = 300, sessionTTL = 3600, checkTTL = 60

// No credentials or signed tokens are persisted. One process owns all sessions.
function records(now, { evictOldest = false } = {}) {
  const entries = new Map()
  return {
    add(value, seconds) {
      for (const [key, entry] of entries) {
        if (entry.expires <= now()) entries.delete(key)
      }
      if (entries.size >= 512) {
        if (!evictOldest) return null
        entries.delete(entries.keys().next().value)
      }
      const key = random()
      entries.set(key, { value, expires: now() + seconds * 1000 })
      return key
    },
    get(key, consume = false) {
      const entry = entries.get(key)
      if (consume || entry?.expires <= now()) entries.delete(key)
      return entry?.expires > now() ? entry.value : undefined
    }
  }
}

function end(res, status, text) {
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' })
  res.end(text)
}

function redirect(res, location, cookies) {
  res.writeHead(303, { Location: String(location), 'Set-Cookie': cookies })
  res.end()
}

function notice(res, signedOut = false) {
  const title = signedOut ? 'Signed out' : 'Members only'
  res.writeHead(signedOut ? 200 : 403, { 'Content-Type': 'text/html; charset=utf-8' })
  res.end(`<!doctype html><html lang="en"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title><p>${title}</p>
<a href="/">${signedOut ? 'Sign in again' : 'Try another account'}</a></html>`)
}

// Tests supply an in-process transport. The deployed entry point only uses HTTPS.
export async function createGate({ origin, channel, botToken, secret }, transport = fetch, now = Date.now) {
  const site = new URL(origin)
  const local = site.protocol === 'http:' && site.hostname === '127.0.0.1'
  if (site.origin !== origin || (!local && site.protocol !== 'https:') ||
      !/^-100[0-9]+$/.test(channel) || !/^\d+:[\w-]+$/.test(botToken) || !secret) {
    throw Error('Invalid settings')
  }
  const clientID = botToken.split(':')[0]
  const callback = origin + '/auth/callback'
  // Telegram documents base64(client_id:client_secret) without form-encoding
  // punctuation in the secret. openid-client's default Basic method escapes it.
  function telegramBasic(_issuer, _client, _body, headers) {
    headers.set('authorization', 'Basic ' + Buffer.from(clientID + ':' + secret).toString('base64'))
  }
  // openid-client v6 accepts seconds here. AbortSignal.timeout below takes milliseconds.
  const client = await oidc.discovery(new URL(issuer), clientID,
    { id_token_signed_response_alg: 'RS256' }, telegramBasic,
    { [oidc.customFetch]: transport, timeout: 5, execute: [oidc.enableNonRepudiationChecks] })
  // Only the loopback simulator has an HTTP account chooser.
  if (local && transport !== fetch) oidc.allowInsecureRequests(client)
  const sessions = records(now), pending = records(now, { evictOldest: true })
  const name = local ? 'demo-' : '__Host-channel-'
  const cookie = (key, value, age) =>
    name + key + '=' + value + '; HttpOnly; SameSite=Lax; Path=/; Max-Age=' + age + (local ? '' : '; Secure')
  function read(req, key) {
    const prefix = name + key + '='
    const matches = (req.headers.cookie || '').split(';').map(x => x.trim()).filter(x => x.startsWith(prefix))
    return matches.length === 1 ? matches[0].slice(prefix.length) : undefined
  }
  async function telegram(method, user) {
    try {
      return await requestTelegram(method, user)
    } catch {
      console.error(method === 'getChat' ? 'Telegram getChat failed' : 'Telegram getChatMember failed')
      throw Error('Telegram unavailable')
    }
  }
  async function requestTelegram(method, user) {
    const response = await transport(api + '/bot' + botToken + '/' + method, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(4500),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: channel, user_id: user })
    })
    if (!response.ok) throw Error('Telegram unavailable')
    const body = await response.json()
    if (body?.ok !== true || !body.result) throw Error('Invalid Telegram response')
    return body.result
  }
  async function status(id) {
    const member = await telegram('getChatMember', id)
    if (member.user?.id !== id) {
      console.error('Telegram getChatMember returned an unexpected account')
      throw Error('Unexpected account')
    }
    return member.status
  }
  async function verifyChannel() {
    const chat = await telegram('getChat')
    if (chat.type !== 'channel' || chat.username || chat.active_usernames?.length ||
        String(chat.id) !== channel) {
      console.error('Telegram getChat did not confirm a private channel')
      throw Error('Private channel required')
    }
    if (await status(Number(clientID)) !== 'administrator') {
      console.error('Telegram getChatMember did not confirm bot admin rights')
      throw Error('Bot admin required')
    }
  }
  await verifyChannel()
  async function isMember(id) {
    await verifyChannel()
    return ['creator', 'administrator', 'member'].includes(await status(id))
  }

  async function start(res) {
    const state = oidc.randomState(), nonce = oidc.randomNonce()
    const verifier = oidc.randomPKCECodeVerifier()
    const login = oidc.buildAuthorizationUrl(client, {
      scope: 'openid profile', redirect_uri: callback, state, nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256'
    })
    const key = pending.add({state, nonce, verifier}, flowTTL)
    redirect(res, login, [cookie('flow', key, flowTTL)])
  }

  async function finish(req, res, url) {
    const flow = pending.get(read(req, 'flow'), true)
    if (!flow) return end(res, 400, 'No pending sign-in. Return to the site and try again.')
    let claims
    try {
      const tokens = await oidc.authorizationCodeGrant(client, url, {
        expectedState: flow.state, expectedNonce: flow.nonce, pkceCodeVerifier: flow.verifier
      }, { client_id: clientID })
      claims = tokens.claims()
    } catch {
      console.error('OIDC token exchange or validation failed')
      return end(res, 400, 'Sign-in failed. Return to the site and try again.')
    }
    // Telegram OIDC sub and the Bot API numeric user ID are distinct.
    const id = claims?.id
    if (!Number.isSafeInteger(id) || id <= 0) return end(res, 403, 'Missing verified Telegram user ID.')
    if (!await isMember(id)) return notice(res)
    const key = sessions.add({ id, checked: now() }, sessionTTL)
    if (!key) return end(res, 503, 'Session capacity reached.')
    redirect(res, origin + '/', [cookie('flow', '', 0), cookie('access', key, sessionTTL)])
  }

  async function handle(req, res) {
    res.setHeader('Cache-Control', 'private, no-store')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
    const url = new URL(req.url, origin)
    if (url.origin !== origin) return end(res, 400, 'Invalid request.')
    if (req.method === 'GET' && url.pathname === '/healthz') return end(res, 200, 'ok')
    if (req.method === 'GET' && url.pathname === '/auth/callback') return finish(req, res, url)
    const key = read(req, 'access')
    if (req.method === 'POST' && url.pathname === '/auth/logout') {
      if (req.headers.origin !== origin) return end(res, 403, 'Invalid origin.')
      sessions.get(key, true)
      pending.get(read(req, 'flow'), true)
      res.setHeader('Set-Cookie', [cookie('access', '', 0), cookie('flow', '', 0)])
      return notice(res, true)
    }
    if (url.pathname !== '/check' || req.method !== 'GET') return end(res, 404, 'Not found.')
    const session = sessions.get(key)
    if (!session) return start(res)
    if (now() - session.checked >= checkTTL * 1000) {
      if (!await isMember(session.id)) {
        sessions.get(key, true)
        res.setHeader('Set-Cookie', cookie('access', '', 0))
        return notice(res)
      }
      session.checked = now()
    }
    res.writeHead(204).end()
  }

  return (req, res) => handle(req, res).catch(() => {
    // Bot API errors can contain the token in the URL. Never log raw errors.
    if (!res.headersSent) end(res, 503, 'Could not verify membership. Please try again.')
    else res.destroy()
  })
}
