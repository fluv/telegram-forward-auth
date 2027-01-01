// Offline issuer and Bot API. No network calls, keys on disk or real identities.
import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import { calculatePKCECodeChallenge } from 'openid-client'
import { random } from '../gate.mjs'

const issuer = 'https://oauth.telegram.org'
export const origin = 'https://127.0.0.1:8787'
const callback = origin + '/auth/callback'
const member = 4100000001
const bot = 2400000001
const choose = origin + '/auth/choose'

export async function fakeTelegram() {
  const settings = {
    database: ':memory:',
    origin,
    channel: '-1001234567890',
    botToken: bot + ':' + random(),
    secret: random() + '_-',
  }
  const signing = await generateKeyPair('RS256')
  const publicKey = { ...(await exportJWK(signing.publicKey)), kid: 'example', alg: 'RS256' }
  const codes = new Map()
  const model = {
    member: true,
    available: true,
    admin: true,
    public: false,
    checks: 0,
    fault: null,
  }
  const json = Response.json.bind(Response)
  function browser(req, res) {
    const query = new URL(req.url, origin).searchParams
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    )
    if (
      query.get('client_id') !== String(bot) ||
      query.get('redirect_uri') !== callback ||
      query.get('code_challenge_method') !== 'S256' ||
      !query.get('nonce') ||
      query.get('scope') !== 'openid profile' ||
      query.get('response_type') !== 'code'
    ) {
      return res.writeHead(400).end()
    }
    const role = query.get('as')
    if (!role) return res.writeHead(400).end()
    const code = random()
    if (codes.size >= 100) codes.delete(codes.keys().next().value)
    codes.set(code, { id: role === 'member' ? member : member + 1, query })
    const url = new URL(callback)
    url.searchParams.set('state', query.get('state'))
    url.searchParams.set('code', code)
    res.writeHead(303, { Location: url.href }).end()
  }

  async function transport(input, options = {}) {
    const url = String(input)
    if (url === issuer + '/.well-known/openid-configuration')
      return json({
        issuer,
        authorization_endpoint: choose,
        token_endpoint: issuer + '/token',
        jwks_uri: issuer + '/.well-known/jwks.json',
        id_token_signing_alg_values_supported: ['RS256'],
        code_challenge_methods_supported: ['S256'],
        response_types_supported: ['code'],
        token_endpoint_auth_methods_supported: ['client_secret_basic'],
        subject_types_supported: ['public'],
      })
    if (url === issuer + '/.well-known/jwks.json') return json({ keys: [publicKey] })
    if (url === issuer + '/token') {
      const body = new URLSearchParams(options.body)
      const item = codes.get(body.get('code'))
      codes.delete(body.get('code'))
      if (
        !item ||
        body.get('redirect_uri') !== callback ||
        body.get('grant_type') !== 'authorization_code' ||
        body.get('client_id') !== String(bot) ||
        new Headers(options.headers).get('authorization') !==
          'Basic ' + Buffer.from(bot + ':' + settings.secret).toString('base64') ||
        (await calculatePKCECodeChallenge(body.get('code_verifier'))) !==
          item.query.get('code_challenge')
      ) {
        return json({ error: 'invalid_grant' }, { status: 400 })
      }
      const claims = {
        iss: issuer,
        sub: 'different-subject-' + item.id,
        aud: String(bot),
        id: item.id,
        nonce: item.query.get('nonce'),
        iat: Math.floor(Date.now() / 1000),
      }
      claims.exp = claims.iat + 300
      if (model.fault === 'id') delete claims.id
      if (model.fault === 'expired') claims.exp -= 1000
      if (['nonce', 'aud', 'iss'].includes(model.fault)) claims[model.fault] = 'wrong'
      const signer = model.fault === 'signature' ? await generateKeyPair('RS256') : signing
      const id_token = await new SignJWT(claims)
        .setProtectedHeader({ alg: 'RS256', kid: publicKey.kid })
        .sign(signer.privateKey)
      return json({ access_token: random(), token_type: 'Bearer', id_token })
    }
    const prefix = 'https://api.telegram.org/bot' + settings.botToken + '/'
    if (!url.startsWith(prefix)) throw Error('No outside connections in demo')
    const { chat_id, user_id } = JSON.parse(options.body)
    if (chat_id !== settings.channel || !model.available)
      return json({ ok: false }, { status: 503 })
    if (url === prefix + 'getChat')
      return json({
        ok: true,
        result: {
          type: 'channel',
          id: Number(chat_id),
          username: model.public ? 'public' : undefined,
        },
      })
    if (url !== prefix + 'getChatMember') throw Error('Unexpected method')
    if (user_id !== bot) model.checks++
    const status =
      user_id === bot
        ? model.admin
          ? 'administrator'
          : 'member'
        : user_id === member && model.member
          ? 'member'
          : 'left'
    return json({ ok: true, result: { user: { id: user_id }, status } })
  }
  return { settings, transport, browser, model }
}
