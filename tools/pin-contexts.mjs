// Fetches the three public JSON-LD context documents that the recount needs, writes them to contexts/ and prints their sha256 next to the pins in lib.mjs.
// The recount itself never touches the network: it only reads these vendored copies and refuses a copy whose sha256 differs from its pin.
// Usage: node tools/pin-contexts.mjs            (shows what the sources serve now and whether it still matches the pins)
//        node tools/pin-contexts.mjs --write    (also overwrites the copies in contexts/; update the pins in lib.mjs by hand after reading the difference)
import fs from 'node:fs'
import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { CONTEXT_PINS } from '../lib.mjs'

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const write = process.argv.includes('--write')
let differs = 0
for (const [url, [file, pin]] of Object.entries(CONTEXT_PINS)) {
  const r = await fetch(url, { headers: { accept: 'application/ld+json, application/json' }, redirect: 'follow' })
  if (!r.ok) { console.log('FAILED', r.status, url); differs++; continue }
  const bytes = Buffer.from(await r.arrayBuffer())
  const sha = crypto.createHash('sha256').update(bytes).digest('hex')
  console.log(sha === pin ? 'same   ' : 'DIFFERS', sha, bytes.length, 'bytes', url, r.url !== url ? '-> ' + r.url : '')
  if (sha !== pin) differs++
  if (write) fs.writeFileSync(path.join(root, file), bytes)
}
process.exit(differs ? 1 : 0)
