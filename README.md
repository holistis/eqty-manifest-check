# eqty-manifest-check

A recount of an EQTY lineage manifest from public standards, plus one rule that no standard publishes and that we found by testing (how the address of a statement is computed, see below). It does not use EQTY's code. The recount reads only local files; the one use of the network is the one-time download of the pinned manifest with --fetch.

## What was recounted
One manifest: the example that EQTY ships with its agent skills (eqtylab/eqty-skills, commit 50a293c76a67fc18f806586d4db87ab4d44c4185, file examples/mode1/deepagent/research_agent/research_agent_manifest.json, 750805 bytes, sha256 2e9baec6a101bd03a8d17517f7a0503ae5a35299711c2997fa13989ada248413). It records a run of a research agent in format version 3: statements, blobs and contexts, each stored under a content address. The file is not copied here; the recount downloads it once from that commit and refuses it if the hash differs.

## Result (3 December 2026)
- 163 of 163 blobs: the BLAKE3 hash of the bytes is the address the blob is stored under, and the base64 text is the canonical text of those bytes.
- 711 of 711 statements: the BLAKE3 hash of the RDFC-1.0 canonical N-Quads of the statement, without its own @id, is the address it is stored under, and the statement names that same @id. By type: 366 CredentialRegistration, 120 DataRegistration, 173 MetadataRegistration, 52 ComputationRegistration. The canonicalization runs in safe mode, so a property that its context does not define would be an error and not silently dropped; there was none.
- 366 of 366 credentials: an Ed25519Signature2018 proof with a detached JWS (b64 false). The signed bytes are the SHA-256 of the canonical proof options followed by the SHA-256 of the canonical credential without its proof, the key is the one inside the issuer's did:key, the verification method belongs to that issuer, the proof purpose is assertionMethod, the signature text is the canonical text of a 64 byte signature, and the EdDSA check is the strict RFC 8032 one (noble curves with zip215 off).
- 345 of 345 statements that are not credential registrations (120 data, 173 metadata, 52 computation registrations) are the subject of a credential that verified, signed by the DID that the statement names as registeredBy. No credential is about something outside the manifest.
- 509 CIDs are named by statements and all 509 are in the manifest (a statement, a blob or a context of the manifest itself).

## What this does not show
Three groups, so that a pass is not read as more than it is.
- Anyone can recompute from the file and public standards: everything above.
- Comes from the record itself: one DID signs every credential and is the registeredBy of every statement, so one key vouches for each of the 345 statements above. The 366 credential registrations themselves are covered by their address but not by a signature: their registeredBy and timestamp fields are not signed. The manifest does not say who holds that key.
- Rests on the word of whoever made the manifest: that the run happened as recorded, who holds the key, and hardware attestation, of which there is none in this example (every credential is a plain VerifiableCredential). The times are claims too: the unsigned registration time of each credential registration is exactly 60 minutes after the signed validFrom of the credential it wraps, in all 366 cases (06:48 against 05:48 on 20 September 2026), which looks like a time zone written as Z; we raise it as a question and not as a finding.
- Not covered by an address: an address covers the RDF graph that the JSON expresses, not the JSON text. The order of a list of inputs, an input listed twice, a one item array in place of a single value and duplicate JSON keys do not change it. CIDs named inside the bytes of blobs are not followed. The manifest is an unsigned set: removing a statement together with the credential about it is not noticed.
- Context documents: the manifest stores the two it carries as parsed JSON, and the bytes that their address was computed from are not in it, so their own addresses are not recomputed. Both are used (one imports the other), and a change in a term that a statement uses changes the canonical form of that statement and so its address, which pins what the statements use indirectly.

## How it was written
From the public standards (multiformats CIDs, JSON-LD and RDFC-1.0, RFC 8032, did:key, the W3C credentials and security contexts), the JSON-LD library jsonld 9.0.0 and @noble/hashes and @noble/curves 2.4.0. We read EQTY's README files and its known-limitations document, and we did not open its verifier code while writing this. The construction of the statement address is not written in the documents we read: we tried five candidate constructions on three statements, one fit, and then it held for all 711. The three public context documents that the canonicalization needs are vendored in contexts/ with their sha256 pinned in lib.mjs, and the recount refuses a copy that differs.

## Run it
```
npm ci --ignore-scripts
node reproduce.mjs --fetch --out result.json      # the recount
node selftest.mjs --fetch                         # the proof that the recount notices planted faults
node tools/pin-contexts.mjs                       # shows whether the public context documents still match their pins
```
Needs Node 24.8 or newer. The recount exits 0 only when every check passed and no credential was left unchecked; the list of what it does not check is printed every time.

## How much to trust this
- selftest.mjs starts with a zero measurement on the pinned manifest, and then plants one fault at a time on a copy of it: a changed byte, a changed field, two swapped bodies, a removed blob, an emptied context, a context that is not pinned, a property that no context defines, a signature text with other spare bits, padding on a signature, an issuer that does not own its verification method, another key with a consistent method, a removed proof, another proof type, another key type, an attached instead of a detached JWS. Each must be noticed, and a check that cannot run must be reported as unchecked and never as a pass. The README and the result file are checked against the recount in the same way.
- A mistake of ours showed up on the way: our first strict check of the verification method rejected all 366 credentials, because our own code dropped the leading z of the did:key fragment. The zero measurement caught it, and it is fixed.
- This is the maker's own recount. Nobody outside has run it yet, and it is not an independent review of EQTY or of its product.

## Who made it
Made by holistis (github.com/holistis), who also runs tokenizen (api.tokenizen.nl), an x402 service, and publishes agent-receipt-verify, pq-receipt-vectors and x402-receipt-matrix. There is no relation to EQTY Lab, and nobody paid for this.

## Credit and licence
EQTY Lab published the example and a document of its own limitations, which made this recount possible. The W3C credentials v2 context and the security v1 and v2 contexts are copied in contexts/ from the addresses in tools/pin-contexts.mjs. This code is MIT licensed; the manifest stays under the licence of its own repository.

Corrections are welcome in an issue and are made in public, with the date. Cite as: github.com/holistis/eqty-manifest-check, 3 December 2026.
