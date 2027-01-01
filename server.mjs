import {createServer} from 'node:http'
import {createGate} from './gate.mjs'

const { PUBLIC_ORIGIN: origin, TELEGRAM_CHANNEL_ID: channel,
  TELEGRAM_BOT_TOKEN: botToken, TELEGRAM_CLIENT_SECRET: secret } = process.env
try {
  if (!origin?.startsWith('https://')) throw Error('HTTPS required')
  const gate = await createGate({origin, channel, botToken, secret})
  createServer(gate).listen(8080, '0.0.0.0')
} catch {
  console.error('Startup failed. Verify HTTPS origin, Telegram settings, private channel, bot admin status and connectivity.')
  process.exitCode = 1
}
