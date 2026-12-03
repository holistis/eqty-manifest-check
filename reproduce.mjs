#!/usr/bin/env node
// A recount of an EQTY lineage manifest from public standards only.
// Usage: node reproduce.mjs --fetch [--out result.json]          the pinned example (downloaded once into data/, checked against its sha256)
//        node reproduce.mjs --manifest <file> [--out result.json]  any other manifest of format version 3
// Exit code 0 when every blob, statement and credential checked out and no reference is missing, 1 otherwise. A check that could not be run is listed, never counted as a pass.
import fs from 'node:fs'
import { recount } from './lib.mjs'
import { loadManifest, SOURCE } from './source.mjs'

const argv = process.argv.slice(2)
const out = argv.includes('--out') ? argv[argv.indexOf('--out') + 1] : null
const { manifest, sha256, bytes, pinned } = await loadManifest(argv)
const r = await recount(manifest)
const line = (name, ok, total, extra = '') => console.log(`${String(ok).padStart(4)} of ${String(total).padEnd(4)} ${name}${extra}`)
line('blobs: the bytes give the address', r.blobs.ok, r.blobs.total)
line('statements: the canonical form gives the address', r.statements.ok, r.statements.total)
for (const [t, c] of Object.entries(r.statements.byType)) line('  ' + t, c.ok, c.total)
line('credentials: the signature verifies', r.credentials.ok, r.credentials.total, r.credentials.unchecked.length ? `, ${r.credentials.unchecked.length} could not be checked` : '')
line('statements that are not credential registrations: vouched for by a verified credential of the DID that registered them', r.coverage.covered, r.coverage.total)
console.log(`   ${r.references.named} CIDs named by statements, ${r.references.missing.length} not in the manifest`)
console.log(`   unsigned registration time minus signed validFrom, in minutes, per credential: ${JSON.stringify(r.facts.unsignedMinusSignedMinutes)}`)
console.log(`   signing DIDs of the credentials: ${r.credentials.issuers.length}; registeredBy: ${r.facts.registeredBy.length}; hardware evidence: ${r.facts.hardwareEvidence}`)
console.log('   not checked:')
for (const n of r.notChecked) console.log('     - ' + n)
const clean = r.blobs.bad.length + r.statements.bad.length + r.credentials.bad.length + r.credentials.unchecked.length + r.references.missing.length + r.coverage.uncovered.length + r.coverage.otherSigner.length + r.coverage.subjectsOutside === 0
const result = { tool: 'eqty-manifest-check 0.1.0', source: pinned ? SOURCE : { file: 'not the pinned source', sha256, bytes }, result: r }
if (out) fs.writeFileSync(out, JSON.stringify(result, null, 1) + '\n')
console.log(clean ? 'all checks passed' : 'some checks failed or could not be run')
process.exit(clean ? 0 : 1)
