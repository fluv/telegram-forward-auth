import {createServer} from 'node:http'
import {readFile} from 'node:fs/promises'
import {pathToFileURL} from 'node:url'

export async function staticSite() {
  const page = await readFile(new URL('./index.html', import.meta.url))
  return createServer((req, res) => {
    if (!['GET','HEAD'].includes(req.method)) return res.writeHead(405).end()
    if (!['/','/index.html'].includes(req.url.split('?')[0])) return res.writeHead(404).end()
    res.writeHead(200, {'Content-Type':'text/html; charset=utf-8', 'Cache-Control':'private, no-store'}).end(page)
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const site = await staticSite()
  site.listen(8081, '0.0.0.0')
}
