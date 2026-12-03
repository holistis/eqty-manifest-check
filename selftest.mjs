// Test the tester. The recount must be green on the pinned manifest first (a zero measurement), and then each planted fault, made on a copy of that manifest, must be noticed:
// a changed byte, a changed field, a removed item, a swapped body, an encoding that decodes to the same bytes, a property the context does not define, a context taken away.
// Usage: node selftest.mjs --fetch      (needs the pinned manifest: it is downloaded once into data/ and checked against its sha256)
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { recount, checkBlobs, checkStatements, checkCredentials, checkCoverage, checkReferences, makeLoader, parseCid, ed25519KeyOfDidKey } from './lib.mjs'
import { loadManifest, SOURCE } from './source.mjs'

const ROOT = path.dirname(fileURLToPath(import.meta.url))
const { manifest: m, pinned } = await loadManifest(process.argv.slice(2))
if (!pinned) { console.log('the selftest needs the pinned manifest (use --fetch)'); process.exit(2) }
let proofs = 0, failed = 0
const check = (name, ok, detail = '') => { proofs++; if (!ok) { failed++; console.log('FAIL', name, detail) } else console.log('ok  ', name) }
const fresh = () => structuredClone(m)
const throws = (f) => { try { f(); return false } catch { return true } }
const A58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const didKeyOf = (seedByte) => {
  let n = BigInt('0x' + Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.alloc(32, seedByte)]).toString('hex'))
  let s = ''
  while (n > 0n) { s = A58[Number(n % 58n)] + s; n /= 58n }
  return 'did:key:z' + s
}
const B64U = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

// 0. the zero measurement
const base = await recount(m)
check('zero measurement: 163 of 163 blobs give their address', base.blobs.total === 163 && base.blobs.ok === 163)
check('zero measurement: 711 of 711 statements give their address', base.statements.total === 711 && base.statements.ok === 711)
check('zero measurement: 366 of 366 credentials verify and none is left unchecked', base.credentials.total === 366 && base.credentials.ok === 366 && base.credentials.unchecked.length === 0)
check('zero measurement: no CID is named that the manifest does not hold', base.references.missing.length === 0 && base.references.named === 509)

const kCred = Object.keys(m.statements).find((k) => m.statements[k].credential)
const kData = Object.keys(m.statements).find((k) => m.statements[k]['@type'] === 'DataRegistration')
const kBlob = Object.keys(m.blobs)[0]
const kBlob2 = Object.keys(m.blobs)[1]
const statementsText = JSON.stringify(m.statements)
const kBlobNamed = Object.keys(m.blobs).find((k) => statementsText.includes(k))

// 1. blobs
{
  const c = fresh(); const b = Buffer.from(c.blobs[kBlob], 'base64'); b[0] ^= 1; c.blobs[kBlob] = b.toString('base64')
  const r = checkBlobs(c, [kBlob]); check('a blob with one changed byte is noticed', r.bad.length === 1 && r.bad[0][1].includes('do not give the address'), JSON.stringify(r.bad))
}
{
  const c = fresh(); c.blobs[kBlob] += '\n'
  const r = checkBlobs(c, [kBlob]); check('a blob text that decodes to the same bytes but is not canonical base64 is noticed', r.bad.length === 1 && r.bad[0][1].includes('not canonical'), JSON.stringify(r.bad))
}
{
  const c = fresh(); [c.blobs[kBlob], c.blobs[kBlob2]] = [c.blobs[kBlob2], c.blobs[kBlob]]
  const r = checkBlobs(c, [kBlob, kBlob2]); check('two blobs stored under each other\'s address are both noticed', r.bad.length === 2, JSON.stringify(r.bad))
}
{
  const c = fresh(); delete c.blobs[kBlobNamed]
  const r = checkReferences(c); check('a blob that a statement names is removed: the missing reference is noticed', r.missing.length >= 1 && r.missing.includes(kBlobNamed), JSON.stringify(r.missing))
}
{
  const r = checkBlobs(fresh(), []); check('an empty selection checks nothing and passes nothing', r.total === 0 && r.ok === 0)
}

// 2. statements
{
  const c = fresh(); c.statements[kData].timestamp = String(c.statements[kData].timestamp).replace(/.$/, (x) => (x === '0' ? '1' : '0'))
  const r = await checkStatements(c, makeLoader(c), [kData]); check('a statement with one changed character is noticed', r.bad.length === 1 && r.bad[0][1].includes('canonical form'), JSON.stringify(r.bad))
}
{
  const c = fresh(); c.statements[kData]['@id'] = kCred
  const r = await checkStatements(c, makeLoader(c), [kData]); check('a statement that names another @id than its address is noticed', r.bad.length === 1 && r.bad[0][1].includes('@id'), JSON.stringify(r.bad))
}
{
  const c = fresh(); const a = c.statements[kCred], b = c.statements[kData]
  c.statements[kCred] = { ...b, '@id': kCred }; c.statements[kData] = { ...a, '@id': kData }
  const r = await checkStatements(c, makeLoader(c), [kCred, kData]); check('two statements with swapped bodies are both noticed', r.bad.length === 2, JSON.stringify(r.bad))
}
{
  const c = fresh(); c.statements[kData].extraNote = 'x'
  const r = await checkStatements(c, makeLoader(c), [kData]); check('a property that the context does not define is an error, not silently dropped', r.bad.length === 1, JSON.stringify(r.bad))
}
{
  const c = fresh(); const ctx = c.statements[kData]['@context']; c.contexts[ctx] = { '@context': {} }
  const r = await checkStatements(c, makeLoader(c), [kData]); check('a context emptied in the manifest is noticed', r.bad.length === 1, JSON.stringify(r.bad))
}
{
  const c = fresh(); c.statements[kData]['@context'] = 'https://example.org/not-pinned'
  const r = await checkStatements(c, makeLoader(c), [kData]); check('a context that is not pinned is never fetched, it is an error', r.bad.length === 1, JSON.stringify(r.bad))
}

// 3. credentials
const withCred = (f) => { const c = fresh(); f(c.statements[kCred].credential); return c }
const credOnly = async (c) => checkCredentials(c, makeLoader(c), [kCred])
{
  const r = await credOnly(fresh()); check('the unchanged credential verifies', r.total === 1 && r.ok === 1 && r.bad.length === 0 && r.unchecked.length === 0)
}
{
  const r = await credOnly(withCred((v) => { v.validFrom = v.validFrom.replace(/.$/, (x) => (x === 'Z' ? 'z' : 'Z')) }))
  check('a changed field of a signed credential is noticed', r.ok === 0 && r.bad.length === 1, JSON.stringify(r.bad))
}
{
  const r = await credOnly(withCred((v) => { const p = v.proof.jws.split('.'); const i = B64U.indexOf(p[2][0]); p[2] = B64U[(i + 7) % 64] + p[2].slice(1); v.proof.jws = p.join('.') }))
  check('a changed character in the signature is noticed', r.ok === 0 && r.bad.length === 1, JSON.stringify(r.bad))
}
{
  const r = await credOnly(withCred((v) => { const p = v.proof.jws.split('.'); const last = p[2][p[2].length - 1]; p[2] = p[2].slice(0, -1) + B64U[B64U.indexOf(last) ^ 1]; v.proof.jws = p.join('.') }))
  check('a signature text with other spare bits (the same bytes in another spelling) is noticed', r.ok === 0 && r.bad.length === 1 && r.bad[0][1].includes('canonical'), JSON.stringify(r.bad))
}
{
  const r = await credOnly(withCred((v) => { v.proof.jws += '=' }))
  check('padding added to the signature text is noticed', r.ok === 0 && r.bad.length === 1, JSON.stringify(r.bad))
}
{
  const r = await credOnly(withCred((v) => { v.issuer = didKeyOf(7) }))
  check('an issuer that does not own the verification method is noticed', r.ok === 0 && r.bad.length === 1 && r.bad[0][1].includes('does not belong'), JSON.stringify(r.bad))
}
{
  const r = await credOnly(withCred((v) => { const d = didKeyOf(7); v.issuer = d; v.proof.verificationMethod = d + '#' + d.slice('did:key:'.length) }))
  check('another key with a consistent verification method fails the signature', r.ok === 0 && r.bad.length === 1 && r.bad[0][1].includes('does not verify'), JSON.stringify(r.bad))
}
{
  const r = await credOnly(withCred((v) => { delete v.proof }))
  check('a credential without a proof is left unchecked, never counted as a pass', r.ok === 0 && r.unchecked.length === 1, JSON.stringify(r.unchecked))
}
{
  const r = await credOnly(withCred((v) => { v.proof.type = 'DataIntegrityProof' }))
  check('another proof type is left unchecked, never counted as a pass', r.ok === 0 && r.unchecked.length === 1, JSON.stringify(r.unchecked))
}
{
  const r = await credOnly(withCred((v) => { const d = 'did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme'; v.issuer = d; v.proof.verificationMethod = d + '#' + d.slice('did:key:'.length) }))
  check('a did:key of another key type is left unchecked, never counted as a pass', r.ok === 0 && r.unchecked.length === 1, JSON.stringify(r.unchecked))
}
{
  const r = await credOnly(withCred((v) => { const p = v.proof.jws.split('.'); v.proof.jws = p[0] + '.' + p[2] }))
  check('an attached JWS where a detached one is required is noticed', r.ok === 0 && r.bad.length === 1, JSON.stringify(r.bad))
}

{
  const r = await credOnly(withCred((v) => { v.proof.proofPurpose = 'authentication' }))
  check('a proof made for another purpose than assertionMethod is noticed', r.ok === 0 && r.bad.length === 1 && r.bad[0][1].includes('purpose'), JSON.stringify(r.bad))
}
{
  const r = await credOnly(withCred((v) => { v.proof.verificationMethod = '#' + v.proof.verificationMethod.split('#')[1] }))
  check('a relative verification method is left unchecked, never counted as a pass', r.ok === 0 && r.unchecked.length === 1, JSON.stringify(r.unchecked))
}
{
  const L = (1n << 252n) + 27742317777372353535851937790883648493n
  const sPlusL = (text) => { const b = Buffer.from(text, 'base64url'); let s = 0n; for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(b[32 + i]); s += L; for (let i = 0; i < 32; i++) { b[32 + i] = Number(s & 255n); s >>= 8n } return b.toString('base64url') }
  const r = await credOnly(withCred((v) => { const p = v.proof.jws.split('.'); p[2] = sPlusL(p[2]); v.proof.jws = p.join('.') }))
  check('the same signature with S plus the group order (a malleable form) is refused', r.ok === 0 && r.bad.length === 1, JSON.stringify(r.bad))
}

// 3b. coverage: a statement that no signature vouches for, a credential taken away, a statement registered by one DID and vouched for by another
const covOf = async (c) => checkCoverage(c, await checkCredentials(c, makeLoader(c)))
{
  const r = await covOf(fresh())
  check('zero measurement: 345 of 345 statements are vouched for by a verified credential of their own DID', r.total === 345 && r.covered === 345 && r.uncovered.length === 0 && r.otherSigner.length === 0 && r.subjectsOutside === 0, JSON.stringify(r).slice(0, 160))
}
{
  const c = fresh(); const id = 'urn:cid:bagb6qaq6eplantedplantedplantedplantedplantedplantedplante'
  c.statements[id] = { ...c.statements[kData], '@id': id }
  const r = await covOf(c); check('a statement that no credential vouches for is reported as uncovered', r.uncovered.includes(id), JSON.stringify(r.uncovered))
}
{
  const credBase = await checkCredentials(m, makeLoader(m))
  const count = new Map(); for (const [, s] of credBase.verified) count.set(s, (count.get(s) || 0) + 1)
  const solo = credBase.verified.find(([, s]) => count.get(s) === 1)
  const c = fresh(); delete c.statements[solo[0]]
  const r = await covOf(c); check('a credential taken away leaves its statement uncovered', r.uncovered.length === 1 && r.uncovered[0].endsWith(solo[1].replace(/^urn:cid:/, '')), JSON.stringify(r.uncovered))
}
{
  const c = fresh(); c.statements[kData].registeredBy = didKeyOf(9)
  const r = await covOf(c); check('a statement registered by one DID and vouched for by another is reported', r.otherSigner.includes(kData), JSON.stringify(r.otherSigner))
}

// 4. the small readers
check('a CID that is not base32 multibase is refused', throws(() => parseCid('QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG')))
check('a CID with its digest cut short is refused', throws(() => parseCid(kBlob.slice(0, -2))))
check('a good CID is read as version 1, BLAKE3', parseCid(kBlob).version === 1 && parseCid(kBlob).hashCode === 0x1e)
check('a did:key of an Ed25519 key gives a 32 byte key', ed25519KeyOfDidKey(didKeyOf(3)).key.length === 32)
check('a did:key of another key type is refused', throws(() => ed25519KeyOfDidKey('did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme')))
check('a did that is not a did:key is refused', throws(() => ed25519KeyOfDidKey('did:web:example.com')))

// 5. the documents say what the files say, and notice when they do not
const readmeProblems = (readme, result) => {
  const out = []
  const r = result.result
  for (const [needle, what] of [
    [`${r.blobs.ok} of ${r.blobs.total} blobs`, 'the blob count'], [`${r.statements.ok} of ${r.statements.total} statements`, 'the statement count'],
    [`${r.credentials.ok} of ${r.credentials.total} credentials`, 'the credential count'], [`${r.coverage.covered} of ${r.coverage.total} statements`, 'the coverage count'], [SOURCE.commit, 'the pinned commit'], [SOURCE.sha256, 'the pinned sha256'],
    ['Cite as: github.com/holistis/eqty-manifest-check', 'the cite line'],
  ]) if (!readme.includes(needle)) out.push('README is missing ' + what)
  if (/[\u2013\u2014]|\*\*/.test(readme)) out.push('README has a dash or double asterisks')
  if (JSON.stringify(r) !== JSON.stringify(base)) out.push('the result file is not what the recount gives now')
  return out
}
{
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8').replaceAll('\r\n', '\n')
  const result = JSON.parse(fs.readFileSync(path.join(ROOT, 'result-2026-12-03.json'), 'utf8'))
  check('README and result file agree with the recount', readmeProblems(readme, result).length === 0, readmeProblems(readme, result).join('; '))
  const planted = [
    ['a changed statement count in the README', readme.replace(/711 of 711 statements/, '710 of 711 statements'), result],
    ['a changed blob count in the README', readme.replace(/163 of 163 blobs/, '162 of 163 blobs'), result],
    ['a changed coverage count in the README', readme.replace(/345 of 345 statements/, '344 of 345 statements'), result],
    ['a removed commit pin', readme.replaceAll(SOURCE.commit, '0'.repeat(40)), result],
    ['a removed cite line', readme.replace('Cite as: github.com/holistis/eqty-manifest-check', 'Cite as: somewhere'), result],
    ['an em dash in the README', readme + '\nA dash \u2014 here.\n', result],
    ['a changed number in the result file', readme, (() => { const x = structuredClone(result); x.result.blobs.ok -= 1; return x })()],
  ]
  for (const [name, text, res] of planted) check('planted: ' + name + ' is noticed', readmeProblems(text, res).length > 0)
}

console.log(failed ? `${failed} of ${proofs} proofs FAILED` : `all ${proofs} proofs passed`)
process.exit(failed ? 1 : 0)
