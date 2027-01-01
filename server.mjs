import { once } from 'node:events'
import { createGate } from './gate.mjs'

const {
  PUBLIC_ORIGIN: origin,
  TELEGRAM_CHANNEL_ID: channel,
  TELEGRAM_BOT_TOKEN: botToken,
  TELEGRAM_CLIENT_SECRET: secret,
} = process.env
try {
  if (!origin?.startsWith('https://')) throw Error('HTTPS required')
  const database = process.env.SESSION_DB || '/data/sessions.sqlite'
  const gate = await createGate({ origin, channel, botToken, secret, database })
  const server = gate.listen(8080, '0.0.0.0')
  await once(server, 'listening')
} catch {
  console.error(
    'Startup failed. Check port 8080, session volume, HTTPS origin, Telegram settings, private channel, bot admin status and connectivity.',
  )
  process.exitCode = 1
}
