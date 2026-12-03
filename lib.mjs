// A recount of an EQTY lineage manifest (format version 3) from public standards only: content addresses (multiformats CID, BLAKE3), JSON-LD canonicalization (RDFC-1.0),
// SHA-256 and EdDSA (RFC 8032), the key of a did:key. Nothing here uses EQTY's code, and nothing here touches the network: the three public context documents that the
// canonicalization needs are vendored in contexts/ and refused if their sha256 differs from the pin below.
import fs from 'node:fs'
import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import jsonld from 'jsonld'
import { blake3 } from '@noble/hashes/blake3.js'
import { ed25519 } from '@noble/curves/ed25519.js'

const ROOT = path.dirname(fileURLToPath(import.meta.url))
export const CONTEXT_PINS = {
  'https://www.w3.org/ns/credentials/v2': ['contexts/vc-v2.jsonld', '59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734'],
  'https://w3id.org/security/v2': ['contexts/security-v2.jsonld', '611bd81151d5efe53ec9aed78f5a813e577287bc9451ee26d6879b1b8b46bc3b'],
  'https://w3id.org/security/v1': ['contexts/security-v1.jsonld', 'abaf97e107d1925503c433dcaf3ffd2831697cacc1ed2a293e1bc8030d5bcb47'],
}
const hex = (u) => Buffer.from(u).toString('hex')
const sha256 = (data) => crypto.createHash('sha256').update(data).digest()
const B32 = 'abcdefghijklmnopqrstuvwxyz234567'
const A58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

function b32decode(s) {
  let bits = 0, val = 0
  const out = []
  for (const c of s) {
    const i = B32.indexOf(c)
    if (i < 0) throw new Error('not base32')
    val = ((val << 5) | i) & 0xffff
    bits += 5
    if (bits >= 8) { out.push((val >> (bits - 8)) & 255); bits -= 8 }
  }
  return Uint8Array.from(out)
}
function varint(b, o) {
  let x = 0, shift = 0, i = o
  for (;;) {
    if (i >= b.length || shift > 28) throw new Error('bad varint')
    const c = b[i++]
    x |= (c & 127) << shift
    if (!(c & 128)) return [x, i]
    shift += 7
  }
}
// A CID of the form used in the manifest: multibase base32 ("b"), version, codec, multihash code, digest length, digest.
export function parseCid(text) {
  const s = String(text).replace(/^urn:cid:/, '')
  if (s[0] !== 'b') throw new Error('not a base32 multibase CID')
  const b = b32decode(s.slice(1))
  const [version, o1] = varint(b, 0)
  const [codec, o2] = varint(b, o1)
  const [hashCode, o3] = varint(b, o2)
  const [length, o4] = varint(b, o3)
  const digest = b.slice(o4)
  if (version !== 1 || digest.length !== length) throw new Error('not a version 1 CID with a whole digest')
  return { version, codec, hashCode, digest }
}
function base58decode(s) {
  let n = 0n
  for (const c of s) {
    const i = A58.indexOf(c)
    if (i < 0) throw new Error('not base58')
    n = n * 58n + BigInt(i)
  }
  let h = n.toString(16)
  if (h.length % 2) h = '0' + h
  const zeros = s.length - s.replace(/^1+/, '').length
  return Buffer.concat([Buffer.alloc(zeros), Buffer.from(h, 'hex')])
}
// did:key with an Ed25519 key: multibase base58btc "z", multicodec 0xed 0x01, 32 bytes. Anything else is refused, never guessed.
export function ed25519KeyOfDidKey(did) {
  const m = /^did:key:z([1-9A-HJ-NP-Za-km-z]+)$/.exec(String(did))
  if (!m) throw new Error('not a did:key')
  const b = base58decode(m[1])
  if (b.length !== 34 || b[0] !== 0xed || b[1] !== 0x01) throw new Error('not an Ed25519 did:key')
  return { key: b.subarray(2), fragment: 'z' + m[1] }
}

// The only documents the canonicalization may read: the contexts that sit in the manifest by address, and the three pinned public ones.
export function makeLoader(manifest) {
  const vendored = new Map()
  return async (url) => {
    if (url.startsWith('urn:cid:')) {
      const doc = manifest.contexts?.[url]
      if (!doc) throw new Error('context not in the manifest: ' + url)
      return { contextUrl: null, documentUrl: url, document: doc }
    }
    const pin = CONTEXT_PINS[url]
    if (!pin) throw new Error('context not pinned, nothing is fetched: ' + url)
    if (!vendored.has(url)) {
      const bytes = fs.readFileSync(path.join(ROOT, pin[0]))
      if (hex(sha256(bytes)) !== pin[1]) throw new Error(`the copy ${pin[0]} does not match its pin`)
      vendored.set(url, JSON.parse(bytes.toString('utf8')))
    }
    return { contextUrl: null, documentUrl: url, document: vendored.get(url) }
  }
}
const canon = (doc, loader, algorithm) => jsonld.canonize(doc, { algorithm, format: 'application/n-quads', documentLoader: loader, safe: true })

// 1. A blob is stored under the BLAKE3 of its bytes. The text of the bytes must be the canonical base64 of those bytes (no spare bits, no padding games).
export function checkBlobs(m, only = null) {
  const bad = []
  let total = 0, ok = 0
  for (const [key, text] of Object.entries(m.blobs || {})) {
    if (only && !only.includes(key)) continue
    total++
    try {
      const c = parseCid(key)
      if (c.hashCode !== 0x1e) throw new Error('the address is not a BLAKE3 hash')
      const bytes = Buffer.from(text, 'base64')
      if (bytes.toString('base64') !== text) throw new Error('the base64 text is not canonical')
      if (hex(blake3(bytes)) !== hex(c.digest)) throw new Error('the bytes do not give the address')
      ok++
    } catch (e) { bad.push([key, String(e.message)]) }
  }
  return { total, ok, bad }
}

// 2. A statement is stored under the BLAKE3 of the RDFC-1.0 N-Quads of the statement without its own @id, and says that same @id. Safe mode: a property that the context
//    does not define would be dropped silently, so it would be covered by nothing; here that is an error.
export async function checkStatements(m, loader, only = null) {
  const bad = []
  const byType = {}
  let total = 0, ok = 0
  for (const [key, S] of Object.entries(m.statements || {})) {
    if (only && !only.includes(key)) continue
    total++
    const type = String(S?.['@type'])
    byType[type] ??= { total: 0, ok: 0 }
    byType[type].total++
    try {
      const c = parseCid(key)
      if (c.hashCode !== 0x1e) throw new Error('the address is not a BLAKE3 hash')
      if (S['@id'] !== key) throw new Error('the statement names another @id than the address it is stored under')
      const { ['@id']: _own, ...rest } = S
      const nquads = await canon(rest, loader, 'RDFC-1.0')
      if (hex(blake3(Buffer.from(nquads, 'utf8'))) !== hex(c.digest)) throw new Error('the canonical form does not give the address')
      ok++
      byType[type].ok++
    } catch (e) { bad.push([key, String(e.message).slice(0, 140)]) }
  }
  return { total, ok, bad, byType }
}

// 3. Every credential: an Ed25519Signature2018 proof with a detached JWS (b64 false). The signed bytes are SHA-256 of the canonical proof options followed by SHA-256 of the canonical
//    credential without its proof; the key is the one inside the issuer's did:key, and the verification method must belong to that issuer. What cannot be checked is "unchecked", never a pass.
const subjectOf = (vc) => (Array.isArray(vc.credentialSubject) ? vc.credentialSubject[0]?.id : vc.credentialSubject?.id)
export async function checkCredentials(m, loader, only = null) {
  const bad = [], unchecked = [], verified = []
  const issuers = new Set()
  let total = 0, ok = 0
  for (const [key, S] of Object.entries(m.statements || {})) {
    if (only && !only.includes(key)) continue
    const vc = S?.credential
    if (!vc || typeof vc !== 'object') continue
    total++
    try {
      const proof = vc.proof
      if (!proof || typeof proof !== 'object') { unchecked.push([key, 'no proof']); continue }
      if (proof.type !== 'Ed25519Signature2018' || typeof proof.jws !== 'string') { unchecked.push([key, `proof type ${proof.type} without a detached JWS is not handled`]); continue }
      const issuer = typeof vc.issuer === 'string' ? vc.issuer : vc.issuer?.id
      issuers.add(issuer)
      let pub
      try { pub = ed25519KeyOfDidKey(issuer) } catch (e) { unchecked.push([key, 'issuer: ' + e.message]); continue }
      if (typeof proof.verificationMethod === 'string' && proof.verificationMethod.startsWith('#')) { unchecked.push([key, 'a relative verification method is not resolved here']); continue }
      if (proof.verificationMethod !== `${issuer}#${pub.fragment}`) { bad.push([key, 'the verification method does not belong to the issuer']); continue }
      if (proof.proofPurpose !== 'assertionMethod') { bad.push([key, 'the proof purpose is not assertionMethod']); continue }
      const parts = proof.jws.split('.')
      if (parts.length !== 3 || parts[1] !== '') { bad.push([key, 'the JWS is not a detached JWS']); continue }
      const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'))
      if (header.alg !== 'EdDSA' || header.b64 !== false || JSON.stringify(header.crit) !== '["b64"]') { unchecked.push([key, 'unexpected JWS header ' + JSON.stringify(header)]); continue }
      const signature = Buffer.from(parts[2], 'base64url')
      if (signature.length !== 64 || signature.toString('base64url') !== parts[2]) { bad.push([key, 'the signature text is not a canonical 64 byte signature']); continue }
      const { jws: _jws, ...options } = proof
      const { proof: _proof, ...document } = vc
      const h1 = sha256(await canon({ '@context': vc['@context'], ...options }, loader, 'URDNA2015'))
      const h2 = sha256(await canon(document, loader, 'URDNA2015'))
      const signed = Buffer.concat([Buffer.from(parts[0] + '.', 'ascii'), h1, h2])
      if (ed25519.verify(signature, signed, pub.key, { zip215: false })) { ok++; verified.push([key, subjectOf(vc), issuer]) }
      else bad.push([key, 'the signature does not verify'])
    } catch (e) { bad.push([key, String(e.message).slice(0, 140)]) }
  }
  return { total, ok, bad, unchecked, issuers: [...issuers], verified }
}

// 3b. Coverage: every statement that is not itself a credential registration must be the subject of a credential that verified, signed by the DID that the statement says registered it.
//     A statement that nobody vouches for with a signature is reported as uncovered; so is a statement whose registeredBy is another DID than the signer of its credential.
export function checkCoverage(m, credentialResult, only = null) {
  const bare = (id) => String(id).replace(/^urn:cid:/, '')
  const signers = new Map()
  for (const [, subject, issuer] of credentialResult.verified) { const k = bare(subject); if (!signers.has(k)) signers.set(k, new Set()); signers.get(k).add(issuer) }
  const uncovered = [], otherSigner = []
  let total = 0, covered = 0
  for (const [key, S] of Object.entries(m.statements || {})) {
    if (S?.['@type'] === 'CredentialRegistration') continue
    if (only && !only.includes(key)) continue
    total++
    const by = signers.get(bare(key))
    if (!by) { uncovered.push(key); continue }
    const claimed = typeof S.registeredBy === 'string' ? S.registeredBy : S.registeredBy?.id
    if (!by.has(claimed)) { otherSigner.push(key); continue }
    covered++
  }
  const subjectsOutside = [...signers.keys()].filter((k) => !Object.keys(m.statements || {}).some((s) => bare(s) === k) && !Object.keys(m.blobs || {}).includes(k)).length
  return { total, covered, uncovered, otherSigner, subjectsOutside }
}

// 4. Every CID that a statement names must be a statement, a blob or a context of the manifest itself.
export function checkReferences(m, only = null) {
  const present = new Set([...Object.keys(m.statements || {}), ...Object.keys(m.blobs || {}), ...Object.keys(m.contexts || {})].map((k) => k.replace(/^urn:cid:/, '')))
  const named = new Set(), missing = new Set()
  for (const [key, S] of Object.entries(m.statements || {})) {
    if (only && !only.includes(key)) continue
    for (const x of JSON.stringify(S).matchAll(/\b(?:urn:cid:)?(ba[a-z2-7]{50,70})\b/g)) {
      if (x[1] === key.replace(/^urn:cid:/, '')) continue
      named.add(x[1])
      if (!present.has(x[1])) missing.add(x[1])
    }
  }
  return { named: named.size, missing: [...missing] }
}

// What the manifest says about itself, so that a reader sees what a pass does not cover.
export function facts(m) {
  const types = {}, credentialTypes = {}, proofTypes = {}
  const signers = new Set(), claimedTimes = [], signedTimes = [], offsets = {}
  for (const S of Object.values(m.statements || {})) {
    types[S['@type']] = (types[S['@type']] || 0) + 1
    if (S.registeredBy) signers.add(typeof S.registeredBy === 'string' ? S.registeredBy : S.registeredBy.id)
    if (S.timestamp) claimedTimes.push(String(S.timestamp))
    if (S.credential) {
      const t = [].concat(S.credential.type || []).join('+')
      credentialTypes[t] = (credentialTypes[t] || 0) + 1
      const p = S.credential.proof?.type || 'none'
      proofTypes[p] = (proofTypes[p] || 0) + 1
      if (S.credential.validFrom) {
        signedTimes.push(String(S.credential.validFrom))
        if (S.timestamp) { const d = Math.round((Date.parse(S.timestamp) - Date.parse(S.credential.validFrom)) / 60000); offsets[d] = (offsets[d] || 0) + 1 }
      }
    }
  }
  claimedTimes.sort()
  signedTimes.sort()
  return {
    version: m.version, statements: Object.keys(m.statements || {}).length, blobs: Object.keys(m.blobs || {}).length, contexts: Object.keys(m.contexts || {}).length,
    statementTypes: types, credentialTypes, proofTypes, registeredBy: [...signers],
    unsignedTimestampRange: claimedTimes.length ? [claimedTimes[0], claimedTimes[claimedTimes.length - 1]] : null,
    signedValidFromRange: signedTimes.length ? [signedTimes[0], signedTimes[signedTimes.length - 1]] : null,
    unsignedMinusSignedMinutes: offsets,
    hardwareEvidence: Object.values(credentialTypes).length && Object.keys(credentialTypes).every((t) => t === 'VerifiableCredential') ? 'none: every credential is a plain VerifiableCredential' : 'present or unclear: not checked by this recount',
  }
}

export async function recount(m) {
  const loader = makeLoader(m)
  const credentials = await checkCredentials(m, loader)
  const coverage = checkCoverage(m, credentials)
  delete credentials.verified
  return {
    blobs: checkBlobs(m),
    statements: await checkStatements(m, loader),
    credentials,
    coverage,
    references: checkReferences(m),
    notChecked: [
      'the bytes behind the addresses of the context documents: the manifest stores them as parsed JSON. A context that a statement uses is pinned indirectly, because changing it changes the canonical form of that statement and so its address',
      'what an address does not cover: it covers the RDF graph that the JSON expresses, not the JSON text, so the order of a list of inputs, an input listed twice, a one item array in place of a single value and duplicate JSON keys do not change it',
      'CIDs named inside the bytes of blobs: they are not followed',
      'that anything the manifest says happened did happen: the signatures show who vouches for a statement, not that it is true',
      'who holds the signing key: a did:key names a key and nothing else',
      'the times: the unsigned registration times and the times inside the signed credentials are claims of whoever wrote them, see facts',
      'the manifest as a whole: it is an unsigned set, and removing a statement together with the credential about it is not noticed',
      'hardware attestation: see facts.hardwareEvidence',
    ],
    facts: facts(m),
  }
}
