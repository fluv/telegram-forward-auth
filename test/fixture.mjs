import { Pool } from 'undici'
import { createServer } from 'node:http'
import { spawn } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, rmdirSync } from 'node:fs'
import { once } from 'node:events'
import { fileURLToPath } from 'node:url'
import { setTimeout as sleep } from 'node:timers/promises'
import { createGate } from '../gate.mjs'
import { fakeTelegram, origin } from './telegram.mjs'

// Only this loopback pool accepts Traefik's self-signed test certificate.
const pool = new Pool(origin, { connect: { rejectUnauthorized: false } })

export function request(path, headers = {}, method = 'GET') {
  const url = new URL(path, origin)
  if (url.origin !== origin) throw Error('Unexpected test origin')
  return fetch(url, { dispatcher: pool, redirect: 'manual', headers, method })
}

export async function fixture() {
  const { settings, transport, browser, model } = await fakeTelegram()
  let offset = 0
  const dir = mkdtempSync(realpathSync('/tmp') + '/channel-test-')
  settings.database = dir + '/sessions.sqlite'
  function cleanup() {
    if (realpathSync(dir) !== dir) throw Error('Unexpected test directory')
    rmSync(settings.database, { force: true })
    rmdirSync(dir)
  }
  const open = () => createGate(settings, transport, () => Date.now() + offset)
  let gate = await open().catch((err) => {
    cleanup()
    throw err
  })
  async function restart() {
    gate.locals.close()
    gate = await open()
  }
  const auth = createServer((req, res) => {
    if (new URL(req.url, origin).pathname === '/auth/choose') return browser(req, res)
    return gate(req, res)
  })
  const site = createServer((req, res) => res.end('upstream'))
  site.on('request', (req) => {
    model.hits++
    if (req.headers.cookie || req.headers.authorization) model.sawCredential = true
  })
  model.hits = 0
  let proxy
  let closed = false
  function close() {
    if (closed) return
    closed = true
    void pool.destroy()
    proxy?.kill('SIGTERM')
    for (const srv of [auth, site]) {
      srv.close()
      srv.closeAllConnections()
    }
    gate.locals.close()
    cleanup()
  }
  try {
    for (const [server, port] of [
      [auth, 8788],
      [site, 8789],
    ]) {
      server.listen(port, '127.0.0.1')
      await once(server, 'listening')
    }
    proxy = spawn(
      process.env.TRAEFIK_BIN || 'traefik',
      [
        '--entrypoints.web.address=127.0.0.1:8787',
        '--entrypoints.web.http.tls=true',
        '--providers.file.filename=' + fileURLToPath(new URL('./traefik.yml', import.meta.url)),
        '--global.checknewversion=false',
        '--global.sendanonymoususage=false',
        '--log.level=ERROR',
      ],
      { stdio: 'inherit', env: { PATH: process.env.PATH } },
    )
    await once(proxy, 'spawn')
    proxy.once('exit', () => {
      if (auth.listening) close()
    })
    for (let i = 0; i < 80; i++) {
      if (proxy.exitCode !== null) throw Error('Traefik stopped. Check ports and configuration.')
      const r = await request('/auth/callback').catch(() => null)
      if (r?.status === 400)
        return {
          close,
          restart,
          model,
          advance: (ms) => {
            offset += ms
          },
        }
      await sleep(100)
    }
    throw Error('Traefik did not become ready')
  } catch (e) {
    close()
    throw e
  }
}
