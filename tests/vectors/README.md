# Known-answer vectors

`vectors.json` is produced by a program that does not share code with this crate (Python, with its own RFC 8032
Ed25519 and two independently written deterministic-CBOR encoders asserted equal on every object), from fixed seeds. It
is replayed by `tests/cap_vectors.rs`. Nothing in the tests computes an expected value from the code under test.

Sections, by commit of the 0.3.0 work that first needed them:

| Key | What it holds |
|---|---|
| `principals`, `resources` | identifier grammar, resource grammar (valid, invalid with the error class), `covers` pairs, the namespace/operation/consent table |
| `certs` | steward certificate and revocation bytes (valid, wrong domain for every other domain, other root, tampered, malformed keys), a serial fault pair, and one certificate body under two root signatures (not a fault) |
| `tokens`, `consent_tokens` | tokens with the recipe that rebuilds each one through the public API, byte for byte |
| `ledger` | list and head bytes, install scenarios with the expected error, persisted floor state, objects signed under other domains |
| `pop`, `acts` | a proof of possession and act digests |
| `cases` | verification cases: token, context (anchors, revocation policy, sessions, spent set), request, possession, and the expected outcome per step (one denial per `DenialReason`, single-field mutations, a cross-domain matrix) |

A case's `policy` may install its head at another clock (`install_now`; a head more than 30 s ahead of it is refused)
or restore the floor from saved bytes (`floor_state`; bytes that do not verify again leave the floor unestablished and
every check `StaleFloor`; a list or head whose certificate the context's anchors say is revoked is kept as one that
counts for nothing, and every check is `StaleFloor` until a list under a counting certificate and its head arrive).
`ledger.states` lists saved states with the expected outcome (a state whose list has been revoked since is
established, keeps the list's number, and takes the successor's list at that number or a higher one). A ledger
scenario's `final` may say whether the installed list's certificate still counts (`list_counts`), and whether the floor is
established (`established`): a floor that learned a 513th pending revocation or a 17th fault fails closed, holds nothing,
refuses every later operation with `Unestablished`, and saves the tag and the map `{"v": 2, "overflow": 1}`, which no
reader accepts.

A saved floor state is the tag `benixos.cap.v2.floor.2` + NUL and a canonical CBOR map `{"v": 2, "list"?, "head"?, "crev"?,
"cflt"?}` (`crev`: 1 to 512 learned revocations of 104 bytes, strictly ascending, one per `(revoked, successor)`, none that
the saved list carries; `cflt`: 1 to 16 pairs of 164-byte certificates of one serial with different signed bodies (the first 100 bytes), the smaller first,
ascending, one per serial). A `ledger.states` entry may carry `steps` (operations replayed after the restore), a `final`
(what the floor must look like then, including the `state` bytes it would save), `roundtrip` (saving the restored floor
gives the bytes back) and `resaved` (the bytes it saves instead). A scenario's `final.state` is the exact saved state.

A case's context may say when the in-memory spent set was built (`spent_started_at`, unix seconds) or that it is a
persisted one (`spent_persisted`). An in-memory set built at `S` refuses a single-use token whose first single-use
link has `nbf < S + 30` with `ConsentReplayed` (30 is the largest skew any verifier may use, whatever skew the verifier
that restarted uses: the earlier process may have used it), however long the token lives, and accepts one that starts
at or after `S + 30` at once. It also refuses a proof of possession with `ts < S + 30` with `PopInvalid` (a channel
binding is not held up); the single-use rule is checked first. A
persisted set has neither rule.

A case's `steps` may carry their own `token`: the steps then present different tokens (for example a family of
delegations of one single-use grant) against one spent set.

A principal named as the person acted for (`obo`) or as the audience (`aud`) of any element is revoked with the
principal (`RevokedPrincipal`).

In a case, the floor is built from the bare anchors (realm root and id) and holds its list and head before the
context's `cert_revocations` reach the verifier's anchors: a head that arrived first and a revocation after it.

`pop.channel_ids` lists TLS 1.3 exporter known answers for the channel id: an `exporter_master_secret` (the key-log
`EXPORTER_SECRET`), the hash of the suite, the label `EXPERIMENTAL-benixos.cap.v2.channel` with a zero-length context and
32 bytes, and the resulting `channel_id` (and, for live sessions, the value OpenSSL printed). The generator computes
them with its own HKDF and checks them against a second implementation. `rfc9266_label_value` is the same secret under
the standard label, which gives another value.

`v1_token.hex` is a version 1 token produced by the 0.2.0 code; it must stay malformed.

## Wire format

Deterministic CBOR (RFC 8949, section 4.2.1): definite lengths, shortest integers, map keys ordered by their encoded
bytes, no duplicate keys, no tags, floats or booleans; text map keys.

* Signature: `Ed25519(key, DOMAIN || CBOR(body))`, checked with `verify_strict`. The body travels as a byte string next
  to its signature: `{"body": bstr, "sig": bstr(64)}`. Domains are `benixos.cap.v2.{root,block,consent,revoked,head,pop,channel,act}`
  followed by a NUL byte.
* Token: `{"v": 2, "root": E, "blocks": [E, ...]}`. Root body: `v, kind, realm, nonce(16), cert, subject, holder, c`.
  Block body: `v, kind, parent(64), subject, holder, c`. Constraints `c`: `res, ops, loc, spend, nbf, exp, max_d, uses` and
  optionally `aud, bind(32), sess(16), presence, obo`. `chain_id = SHA-256(root body)`, block id = `SHA-256(block signature)`.
* Realm: a 32-byte **realm id**, chosen independently of every key, and the realm root public key. Every `realm` field
  below (and the hex prefix of a principal) is the realm id; the root key only signs certificates and revocations.
* Steward certificate (164 bytes): `realm id(32) || serial u32be || sign_pub(32) || seal_pub(32) || sig(64)`, signed by
  the root under `benixos-d1 v4 steward cert` + NUL. Revocation (104 bytes):
  `realm id(32) || revoked u32be || successor u32be || sig(64)` under `benixos-d1 v4 steward cert revoke` + NUL.
* List body: `v, realm, seq, issued_at, cert, principals, chains, blocks, d1, cert_revocations`, all arrays sorted
  strictly ascending (`d1` is the wire key of the storage epochs, `StorageEpoch`). Head body: `v, realm, seq, list_digest, issued_at, cert`, where `list_digest` is the SHA-256 of
  the list's wire bytes.
* Proof of possession body: `v, chain_id, aud, request_digest, nonce(16), ts`.
* Channel proof body (under `benixos.cap.v2.channel` + NUL, signed by the token's final holder): `v, chain_id, aud,
  channel_id(32)`. A case's `channel` possession carries that proof plus the channel id the enforcer saw the request
  arrive on; a `trusted_transport` possession (cases in group `trusted_transport`, run only with that feature) is a bare
  key.
* Act digest: `SHA-256(act-domain || u8 len(ns) || ns || act)`.
