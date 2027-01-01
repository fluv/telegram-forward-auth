import express from 'express'
import { openSessions } from './sessions.mjs'
import { randomBytes } from 'node:crypto'
import * as oidc from 'openid-client'

export function random() {
  return randomBytes(32).toString('base64url')
}
const issuer = 'https://oauth.telegram.org'
const api = 'https://api.telegram.org'
const loginSeconds = 300
const sessionSeconds = 3600
const membershipCacheMs = 60_000

// Only unfinished OIDC flows are ephemeral.
function pendingLogins(now) {
  const entries = new Map()
  return {
    add(flow) {
      if (entries.size >= 512) entries.delete(entries.keys().next().value)
      const key = random()
      entries.set(key, { flow, expires: now() + loginSeconds * 1000 })
      return key
    },
    take(key) {
      const entry = entries.get(key)
      entries.delete(key)
      if (!entry || entry.expires <= now()) return
      return entry.flow
    },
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

// Tests supply an in-process transport. The deployed entry point only uses HTTPS.
export async function createGate(
  { origin, channel, botToken, secret, database },
  transport = fetch,
  now = Date.now,
) {
  const site = new URL(origin)
  const local = site.protocol === 'http:' && site.hostname === '127.0.0.1'
  if (
    site.origin !== origin ||
    (!local && site.protocol !== 'https:') ||
    !/^-100[0-9]+$/.test(channel) ||
    !/^\d+:[\w-]+$/.test(botToken) ||
    !secret
  ) {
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
  const client = await oidc.discovery(
    new URL(issuer),
    clientID,
    { id_token_signed_response_alg: 'RS256' },
    telegramBasic,
    { [oidc.customFetch]: transport, timeout: 5, execute: [oidc.enableNonRepudiationChecks] },
  )
  // Only the loopback simulator has an HTTP account chooser.
  if (local && transport !== fetch) oidc.allowInsecureRequests(client)
  const pending = pendingLogins(now)
  const cookiePrefix = local ? 'demo-' : '__Host-channel-'

  function cookie(key, value, seconds) {
    const secure = local ? '' : '; Secure'
    return `${cookiePrefix}${key}=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${seconds}${secure}`
  }

  function readCookie(req, key) {
    const prefix = cookiePrefix + key + '='
    const cookies = req.headers.cookie || ''
    let value
    for (const part of cookies.split(';')) {
      const field = part.trim()
      if (!field.startsWith(prefix)) continue
      // Reject duplicate cookie names rather than choosing one.
      if (value !== undefined) return
      value = field.slice(prefix.length)
    }
    return value
  }

  async function telegram(method, user) {
    try {
      return await requestTelegram(method, user)
    } catch {
      console.error(
        method === 'getChat' ? 'Telegram getChat failed' : 'Telegram getChatMember failed',
      )
      throw Error('Telegram unavailable')
    }
  }
  async function requestTelegram(method, user) {
    const response = await transport(api + '/bot' + botToken + '/' + method, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(4500),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: channel, user_id: user }),
    })
    if (!response.ok) throw Error('Telegram unavailable')
    const body = await response.json()
    if (body?.ok !== true || !body.result) throw Error('Invalid Telegram response')
    return body.result
  }
  async function membershipStatus(id) {
    const member = await telegram('getChatMember', id)
    if (member.user?.id !== id) {
      console.error('Telegram getChatMember returned an unexpected account')
      throw Error('Unexpected account')
    }
    return member.status
  }
  async function verifyChannel() {
    const chat = await telegram('getChat')
    if (
      chat.type !== 'channel' ||
      chat.username ||
      chat.active_usernames?.length ||
      String(chat.id) !== channel
    ) {
      console.error('Telegram getChat did not confirm a private channel')
      throw Error('Private channel required')
    }
    if ((await membershipStatus(Number(clientID))) !== 'administrator') {
      console.error('Telegram getChatMember did not confirm bot admin rights')
      throw Error('Bot admin required')
    }
  }
  await verifyChannel()
  async function isMember(id) {
    await verifyChannel()
    return ['creator', 'administrator', 'member'].includes(await membershipStatus(id))
  }

  async function startLogin(res) {
    const state = oidc.randomState()
    const nonce = oidc.randomNonce()
    const verifier = oidc.randomPKCECodeVerifier()
    const login = oidc.buildAuthorizationUrl(client, {
      scope: 'openid profile',
      redirect_uri: callback,
      state,
      nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
    })
    const key = pending.add({ state, nonce, verifier })
    redirect(res, login, [cookie('flow', key, loginSeconds)])
  }

  async function finishLogin(req, res, url) {
    const flow = pending.take(readCookie(req, 'flow'))
    if (!flow) return end(res, 400, 'No pending sign-in. Return to the site and try again.')
    let claims
    try {
      const tokens = await oidc.authorizationCodeGrant(
        client,
        url,
        {
          expectedState: flow.state,
          expectedNonce: flow.nonce,
          pkceCodeVerifier: flow.verifier,
        },
        { client_id: clientID },
      )
      claims = tokens.claims()
    } catch {
      console.error('OIDC token exchange or validation failed')
      return end(res, 400, 'Sign-in failed. Return to the site and try again.')
    }
    // Telegram OIDC sub and the Bot API numeric user ID are distinct.
    const id = claims?.id
    if (!Number.isSafeInteger(id) || id <= 0)
      return end(res, 403, 'Missing verified Telegram user ID.')
    if (!(await isMember(id))) return end(res, 403, 'Members only')
    const key = sessions.issue(id)
    redirect(res, origin + '/', [cookie('flow', '', 0), cookie('access', key, sessionSeconds)])
  }

  const app = express()
  app.disable('x-powered-by')
  const sessions = openSessions(
    database,
    JSON.stringify([origin, channel, clientID]),
    now,
    sessionSeconds,
  )
  app.locals.close = sessions.close
  app.use((req, res, next) => {
    res.set('Cache-Control', 'private, no-store')
    res.set('Referrer-Policy', 'no-referrer')
    res.set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
    next()
  })

  app.get('/healthz', (req, res) => res.sendStatus(200))
  app.get('/auth/callback', (req, res) => {
    const url = new URL(req.originalUrl, origin)
    if (url.origin !== origin || url.pathname !== '/auth/callback') return res.sendStatus(400)
    return finishLogin(req, res, url)
  })
  app.post('/auth/logout', (req, res) => {
    if (req.headers.origin !== origin) return res.sendStatus(403)
    sessions.revoke(readCookie(req, 'access'))
    pending.take(readCookie(req, 'flow'))
    res.setHeader('Set-Cookie', [cookie('access', '', 0), cookie('flow', '', 0)])
    res.sendStatus(204)
  })
  app.get('/check', async (req, res) => {
    const key = readCookie(req, 'access')
    const session = sessions.get(key)
    if (!session) return startLogin(res)
    const needsCheck = session.checked === undefined || now() - session.checked >= membershipCacheMs
    if (needsCheck) {
      if (!(await isMember(session.id))) {
        sessions.revoke(key)
        res.setHeader('Set-Cookie', cookie('access', '', 0))
        return res.sendStatus(403)
      }
      // Logout or expiry may have occurred while waiting for Telegram.
      if (!sessions.get(key)) return res.sendStatus(403)
      sessions.confirm(key)
    }
    res.sendStatus(204)
  })
  app.use((err, req, res, next) => {
    // Raw exceptions can contain bot credentials.
    if (err?.code?.startsWith('ERR_SQLITE')) console.error('SQLite session operation failed')
    if (res.headersSent) return res.destroy()
    res.sendStatus(503)
  })
  return app
}
