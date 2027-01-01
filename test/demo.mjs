import {createServer} from 'node:http'
import {spawn} from 'node:child_process'
import {staticSite} from '../static.mjs'
import {once} from 'node:events'
import {fileURLToPath, pathToFileURL} from 'node:url'
import {setTimeout as sleep} from 'node:timers/promises'
import {createGate} from '../gate.mjs'
import {fakeTelegram, origin} from './telegram.mjs'

export async function demo() {
  const {settings, transport, browser, model} = await fakeTelegram()
  let offset = 0
  const gate = await createGate(settings, transport, () => Date.now() + offset)
  const auth = createServer((req, res) => {
    if (new URL(req.url, origin).pathname === '/auth/choose') return browser(req, res)
    return gate(req, res)
  })
  const site = await staticSite()
  site.on('request', req => {
    model.hits++
    if (req.headers.cookie || req.headers.authorization) model.sawCredential = true
  })
  model.hits = 0
  let proxy
  function close() {
    proxy?.kill('SIGTERM')
    for (const srv of [auth, site]) {
      srv.close()
      srv.closeAllConnections()
    }
  }
  try {
    for (const [server,port] of [[auth,8788], [site,8789]]) {
      server.listen(port, '127.0.0.1')
      await once(server,'listening')
    }
    proxy = spawn(process.env.TRAEFIK_BIN || 'traefik', [
      '--entrypoints.web.address=127.0.0.1:8787',
      '--providers.file.filename=' + fileURLToPath(new URL('./traefik.yml', import.meta.url)),
      '--global.checknewversion=false', '--global.sendanonymoususage=false', '--log.level=ERROR'
    ], {stdio:'inherit', env:{PATH:process.env.PATH}})
    await once(proxy,'spawn')
    proxy.once('exit', close)
    for (let i=0; i<80; i++) {
      if (proxy.exitCode !== null) throw Error('Traefik stopped. Check ports and configuration.')
      const r = await fetch(origin + '/auth/callback', {redirect:'manual'}).catch(() => null)
      if (r?.status === 400) return {close, model, advance: ms => {offset += ms}}
      await sleep(100)
    }
    throw Error('Traefik did not become ready')
  } catch (e) { close(); throw e }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const {close} = await demo()
  process.once('SIGINT', close)
  process.once('SIGTERM', close)
  console.log('Local test accounts only · ' + origin + '/')
}
