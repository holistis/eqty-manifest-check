// Where the manifest comes from and how it is loaded. The source is pinned by commit and by sha256 of the file, so a recount is a recount of exactly these bytes.
import fs from 'node:fs'
import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = path.dirname(fileURLToPath(import.meta.url))
export const SOURCE = {
  repo: 'eqtylab/eqty-skills',
  commit: '50a293c76a67fc18f806586d4db87ab4d44c4185',
  path: 'examples/mode1/deepagent/research_agent/research_agent_manifest.json',
  sha256: '2e9baec6a101bd03a8d17517f7a0503ae5a35299711c2997fa13989ada248413',
  bytes: 750805,
}
export const DEFAULT_FILE = path.join(ROOT, 'data', 'research_agent_manifest.json')
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex')

// --manifest <file> reads a file as it is (and reports its sha256); --fetch downloads the pinned source once into data/ and refuses it if the hash differs.
export async function loadManifest(argv) {
  const at = (flag) => (argv.includes(flag) ? argv[argv.indexOf(flag) + 1] : null)
  let file = at('--manifest')
  if (!file && argv.includes('--fetch')) {
    file = DEFAULT_FILE
    if (!fs.existsSync(file) || sha256(fs.readFileSync(file)) !== SOURCE.sha256) {
      const url = `https://raw.githubusercontent.com/${SOURCE.repo}/${SOURCE.commit}/${SOURCE.path}`
      const r = await fetch(url)
      if (!r.ok) throw new Error(`could not fetch ${url}: HTTP ${r.status}`)
      const bytes = Buffer.from(await r.arrayBuffer())
      if (sha256(bytes) !== SOURCE.sha256) throw new Error('the file at the pinned commit does not have the pinned sha256')
      fs.mkdirSync(path.dirname(file), { recursive: true })
      fs.writeFileSync(file, bytes)
    }
  }
  if (!file) throw new Error('give --manifest <file> or --fetch')
  const bytes = fs.readFileSync(file)
  return { manifest: JSON.parse(bytes.toString('utf8')), sha256: sha256(bytes), bytes: bytes.length, pinned: sha256(bytes) === SOURCE.sha256 }
}
