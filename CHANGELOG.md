# Changelog

All notable changes to **identity-kit** will be documented in this file.

The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0](https://github.com/slash-builder/identity-kit/compare/v0.2.0...v0.3.0) - 2026-12-22

### Added

- *(cap)* [**breaking**] capability format 2: certificates, tokens, ledger, possession and the verifier
- *(cap)* [**breaking**] one identifier grammar, and typed resources, namespaces and operations
- *(cap)* [**breaking**] strict canonical CBOR and per-object signing domains
- *(client)* [**breaking**] build the OIDC client without oauth2 and chrono
- additive authz / cap / client feature split
- *(cap)* implement Wave 2B Track T1 attenuable capabilities and realm-scoped principals (LS-34)

### Fixed

- *(deps)* update url to 2.5.9 (RUSTSEC-2026-0592) ([#14](https://github.com/slash-builder/identity-kit/pull/14))

### Other

- README, changelog and version for 0.3.0
- *(cap)* behaviour tests and known-answer vectors from an independent generator
- *(deps)* bump ed25519-dalek to 3.0.0 and update serde/serde_json to clear cargo-deny advisories
- *(lock)* update Cargo.lock for ed25519-dalek and sha2
- *(deps)* bump pin-project-lite off the yanked 0.2.17 ([#20](https://github.com/slash-builder/identity-kit/pull/20))
- *(deps)* Bump slashbuilder-spec-kit from 0.1.0 to 0.1.1 ([#18](https://github.com/slash-builder/identity-kit/pull/18))
- *(deps)* Bump uuid from 1.26.1 to 1.29.3 ([#6](https://github.com/slash-builder/identity-kit/pull/6))
- forbid unsafe code ([#9](https://github.com/slash-builder/identity-kit/pull/9))
- raise the minimum supported Rust version to 1.89 ([#8](https://github.com/slash-builder/identity-kit/pull/8))
- *(deps)* Bump thiserror from 1.0.69 to 2.0.21 ([#5](https://github.com/slash-builder/identity-kit/pull/5))

Version 0.3.0. It is breaking throughout, and there is no compatibility mode:
version 1 tokens and lists do not decode (`MalformedToken`), so re-issue them.
See "Migration from 0.2" below.

### Added

- **Capability format version 2 (`cap`).** Every signed object is
  `Ed25519(key, DOMAIN || canonical CBOR)`, checked with `verify_strict`, under a
  domain of its own (`benixos.cap.v2.{root,block,consent,revoked,head,pop,channel,act}`),
  so a signature made for one kind of object does not verify as another. The
  CBOR codec accepts one encoding only (definite lengths, the shortest head,
  canonically ordered text keys without duplicates, no tags or floats), caps
  input at 64 KiB and nesting at 16 levels, and is not public API.
- **The realm and its steward certificates.** `TrustAnchors::own(realm_root,
  realm_id)` pins a realm by two independent values: the realm id (32 bytes
  chosen when the realm is created, named by every certificate, token,
  principal and ledger object) and the realm root key, which signs only steward
  certificates and their revocations. An id that is all zeros or equals the root
  key is refused. A `StewardCert` (164 bytes) certifies a signing key and a seal
  key under a serial, and a `StewardCertRevocation` (104 bytes) names a revoked
  serial and its successor; the layouts follow the storage track's
  specification and are provisional until that track freezes them
  (`tests/cap_interop.rs` checks them against certificates it produced). A
  certificate counts only if it names the pinned realm id, verifies under the
  pinned root and its serial is not revoked. A certificate is its signed body
  (the first 100 bytes): two certificates with one serial and different bodies
  are a serial fault and neither counts, and the same body under a second valid
  root signature is one certificate, of which the smaller signature is kept.
  Signing keys and seal keys must be canonical and not of small order, and a
  seal key is the canonical X25519 encoding (below 2^255 - 19, top bit clear).
- **Typed resources.** `Resource`, `Namespace`, `Op`, `ScopeId` and `Origin`
  parse a resource once, and compare by typed segment prefix, never by string
  prefix. Seventeen namespaces each fix the accepted segment shapes, a minimum
  depth (a shorter grant is refused as `BelowMinDepth`, not read as "everything
  below") and the operations that may be granted, with the subset that needs a
  consent receipt. `/kit/<origin>/<kit>` (the whole Kit) is accepted only in a
  `consent-issuer` or a `consent` element; a plain `grant` names `life` or a
  `doctor`, `op` or `config` entry. `/realm` and `/admin` allow no operation;
  `/local`, `/dev` and `/fork:<ns>` are opaque to this crate.
- **Tokens.** A token is a steward-signed root grant plus at most 16 blocks,
  each signed by the previous holder and narrowing its parent on every axis. A
  root lives at most 30 days and a delegated block at most 24 hours. A token has
  a kind: a `grant` is machine authority; a `consent-issuer` names a device that
  may attest human consent, and its only legal child is one `consent` block,
  signed by that device, always the tip, never delegable, at most 300 seconds
  long, carrying the enforcer (`aud`), the digest of the exact act (`bind`) and
  the presence class. Only the issuing device can present a consent. `Constraints`
  hold typed `res` and `ops`, a locality `loc`, `spend_micros`, a window `nbf` and
  `exp`, a depth `max_d`, and the optional `aud`, `bind`, `uses` (single use),
  `sess` (a session), `presence` and `obo` (the person acted for). Holder keys
  must be canonical and not of small order, so no token names a key nobody could
  present.
- **Single use.** A single-use grant is spent once however it is delegated: the
  entry belongs to the first element of the chain that carries `uses = once`
  (the root's chain id, or that block's id), and lasts until that element has
  expired. Delegating a single-use grant to its own holder, or to anyone else,
  does not multiply its uses, and a single-use block under a many-use root is
  its own family. A consent is always the first single-use element of its chain
  unless its issuer was single use.
- **The revocation ledger.** A `RevocationList` is cumulative and signed by the
  steward: revoked principals, chains and blocks (with `prune_after`), the
  storage epochs (`StorageEpoch`, carried under the wire key `d1`), and the
  certificate revocations the realm root has issued. A `LedgerHead` is the steward's signed statement that a list (by
  sequence number and digest) was current at a time. A `RevocationFloor`
  installs lists and heads under the pinned realm and moves only forward. A
  revoked principal revokes every token that carries it: as the subject of any
  element, as the person acted for (`obo`), as the audience (`aud`) or as the
  presenter (`RevokedPrincipal`).
- **The floor and certificates that stop counting.** A list that verifies teaches
  the floor the certificate revocations it carries before the floor judges it,
  and the floor keeps them whether or not it takes the list, so the outcome does
  not depend on whether a revocation or the list that carries it came first
  (`add_cert_revocation` hands the floor one directly). A head or a list signed
  under a revoked or faulted certificate, under what the floor has learned or
  under the verifier's own `TrustAnchors`, establishes nothing: the floor is
  behind and never fresh, it keeps the list's sequence number as its high-water
  mark, and it takes the successor steward's list at that number (an equal number
  is accepted only to replace such a list) or a higher one, which need not keep
  what the voided list named. A head dated more than 30 seconds ahead of the
  clock is refused (`FutureHead`), and a held head from the verifier's future is
  never fresh and is replaced by any valid head for the same or a newer list. A
  floor is fresh for 24 hours, or 7 days when the verifier is at home and the
  request is `Home` or narrower, and only under a head for exactly the installed
  list, when the certificates of the head and of the list both count.
  `RevocationFloor::new` is the operator's explicit fresh start and discards the
  high-water mark.
- **A steward's list carries every certificate revocation.** The rule for a
  realm: every list, including the one that replaces a voided list, carries every
  certificate revocation the realm root has issued. Then only the revocations
  issued since the installed list are pending, until the next list arrives, and
  the 512-revocation bound below is out of reach (the 16-fault bound is
  independent of the rule). A 64 KiB list holds at most about 614 revocations
  when it carries nothing else, fewer with principals, chains and blocks in it
  (about 578 with 50 principals), which is the limit of the rule. It is documented in the
  README and in the `cap::ledger` module and `RevocationList` documentation.
- **Saved floor state.** `RevocationFloor::to_state` returns a `Result` holding
  `FloorState`: the tag `benixos.cap.v2.floor.2` and a canonical CBOR map `{v: 2,
  list?, head?, crev?, cflt?}`, at most `MAX_FLOOR_STATE_BYTES` (128 KiB). `crev`
  holds the learned revocations that the saved list does not carry (104 bytes
  each, strictly ascending, one per `(revoked, successor)`, at most 512), and
  `cflt` the serial faults (at most 16, each as the two root-signed certificates
  with different bodies, the smaller first). `RevocationFloor::from_state` checks
  every entry under the pinned root and applies the revocations and faults
  before it installs the list and head, so a list that was void when saved is
  void when restored. State that is empty, truncated, corrupt, in another
  format, for another realm or that does not verify again gives an
  **unestablished** floor (`is_established`): never fresh (every check that needs
  a floor is `StaleFloor`), taking no list, head or revocation
  (`RevocationError::Unestablished`), and handing the lost state back unchanged;
  it is never read as an empty floor at sequence 0. A list or head whose
  certificate has been revoked since it was saved is not lost state: the list
  stays as the high-water mark and the head is dropped. Save the state after
  every change; restoring an older copy restores an older high-water mark.
- **The saved state has bounds, and the floor never drops a fact to stay inside
  them.** A 513th pending revocation or a 17th fault, learned from a list or
  handed in, returns `RevocationError::TooLarge` and the floor fails closed: it
  is unestablished and saves a state that no reader accepts, so a restart does
  not bring it back, and only `RevocationFloor::new` starts over. An operation
  that teaches the floor nothing new and would leave it holding more than can be
  saved is refused and leaves the floor unchanged.
- **What a restored floor remembers.** The certificates a floor has merely
  *seen* are not part of the saved state. After a restart a serial is faulted if
  the state says so, and otherwise a second certificate is compared with those of
  the list and head and with those in the `anchors` given to `from_state`. An
  enforcer that keeps the certificates it has seen passes them to
  `TrustAnchors::add_cert` before it restores the floor.
- **Possession.** A `PopProof` is the holder's signature over the chain id, the
  enforcer, the digest of one request, a nonce and a time. A `ChannelBinding` is
  the holder's signature (`ChannelProof`, under `benixos.cap.v2.channel`) over the
  chain id, the enforcer and one channel id; it covers every request on that
  channel, carries no nonce, and is for the enforcer's local bus and an
  in-process TLS 1.3 or Noise link, never for a request that arrives through a
  hub or any other relay (that carries a `PopProof`). The verifier builds the
  authenticated key itself from the holder's signature.
- **The channel id.** A `ChannelId` has no constructor from plain bytes; each
  constructor names the source its value must come from, which makes the
  requirement visible at the call and does not check it: code that holds a
  value it should not trust can still pass it to a constructor. The default
  build has `from_local_offer(LocalOffer)` (32 random bytes the enforcer minted
  for one local connection), `from_tls13_exporter(Tls13Exporter)` (the exporter
  output of an in-process TLS 1.3 session: label
  `EXPERIMENTAL-benixos.cap.v2.channel`, zero-length context, 32 bytes; TLS 1.3
  only, never 0-RTT data or the early exporter) and
  `from_noise_handshake_hash(NoiseHandshakeHash)` (the final hash, prologue
  `benixos.link.v1\0`); an all-zero value is refused. The id must be made on the
  enforcer's own end, never chosen by a peer, and never the id in the proof.
  The `trusted-transport` feature, off by default and adding no crate, adds a raw
  `ChannelId::from_adapter` and `AuthenticatedKey::from_authenticated_transport`
  for an adapter that has authenticated the peer of a transport itself; features
  are unified across a build, so a consumer that is not such an adapter should
  ban it with a `cargo-deny` `[[bans.features]]` entry (the README gives it).
- **The verifier.** `verify_audited` and `verify_wire` check a token fail-closed:
  narrowing is re-verified at every hop, and possession is proven by the token's
  final holder. `VerifyContext::new(&anchors, policy, now)` requires a revocation
  policy: `RevocationPolicy::Floor { floor, reach }` or `NoRevocation` (tokens of
  at most 300 seconds, over the whole chain). `Reach` has no default, and clock
  skew is at most 30 seconds. `VerifiedGrant` reports the kind, authenticated
  holder, consent issuer, `obo`, `bind`, `presence`, steward serial and floor
  sequence number. There are ten new `DenialReason` variants: `UnknownNamespace`,
  `BelowMinDepth`, `StaleFloor`, `RevocationRequired`, `ConsentRequired`,
  `ConsentReplayed`, `BindMismatch`, `SessionEnded`, `KindMismatch`, `PopInvalid`.
- **The spent set.** `SpentSet`, `MemorySpentSet` and `SessionState` make
  consents, single-use grants and proof nonces single use and end a
  session-bound token with its session. A set that forgets when its process ends
  says when it began remembering (`SpentSet::remembers_since`), and the verifier
  refuses, before it remembers anything, what an earlier process may have
  accepted: a single-use token whose first single-use link has `nbf < since + 30`
  (`ConsentReplayed`, however long it lives) and a proof of possession with
  `ts < since + 30` (`PopInvalid`). The earlier process may have used any skew up
  to `MAX_CLOCK_SKEW_SECS` (30 seconds), whatever skew the restarted verifier
  uses, so 30 is the horizon. Anything that starts at or after `since + 30` is
  accepted at once, and a channel binding is not held up. The rule assumes the
  wall clock does not move back by more than 30 seconds across a restart. A
  `SpentSet` that persists its tokens and nonces has no such rule.
- **Known-answer vectors and fuzzing.** `tests/vectors/` holds known answers from
  a generator that shares no code with this crate, replayed by
  `tests/cap_vectors.rs`; a `fuzz/` crate has four targets with seed corpora.

### Changed (breaking)

- **Default features are empty.** Name what you link: `authz`, `cap` or
  `client`. A dependency line that relied on the default needs `features`.
- **Every public enum is `#[non_exhaustive]`**, and so is `VerifiedGrant`.
  Downstream `match` needs a wildcard arm. `ActionRequest` is built with
  `ActionRequest::new`.
- **`client`: `oauth2` and `chrono` are gone.** PKCE (S256), the authorization
  URL and the code, refresh and client-credentials grants are implemented in
  `authn::oauth` over `reqwest` and `sha2`. `Membership::joined_at`,
  `MembershipRecord::joined_at`, `GuardianEdge::created_at` and the `created_at`
  argument of `GuardianEdge::new` are `u64` Unix seconds; on the wire they stay
  RFC 3339 text, read and written by an in-crate parser.
- **Principals.** Identifiers are `[a-z0-9][a-z0-9._-]{0,63}`; one with a
  leading `_` or `-` is not valid, a reverse-DNS application id is.
  `RealmPrincipal` is `<realm id>/<kind>:<id>` (the id, not the root key);
  `RealmPrincipal::new` takes the realm id, `realm_id()` replaces
  `realm_root_bytes()`, and `PrincipalError::BadRealmRoot` is `BadRealmId`.
  `PrincipalKind` gains `Guest` and `Peer`, and `PrincipalError` gains
  `Reserved`; `RealmPrincipal` refuses both kinds for now.
- **Tokens.** `CapabilityToken::mint_root` takes the steward key, the steward
  certificate, a kind and a nonce; `consent` is new. `Constraints` has typed `res`
  and `ops` (replacing `paths` and `ops` strings) and the fields `aud`, `bind`,
  `uses`, `sess`, `presence`, `obo`; `locality`, `max_spend_micros`, `not_before`,
  `expires_at` and `max_delegation_depth` are `loc`, `spend_micros`, `nbf`, `exp`
  and `max_d`. `CaveatBlock` is `Block`; the token's fields are private (use the
  accessors); `to_cbor` and `chain_id` no longer return `Result`.
  `AttenuationError` and `TokenDecodeError` have new variants, and
  `AttenuationError::BadHolderKey` refuses a holder key that is not canonical.
  The `DOMAIN_ROOT`, `DOMAIN_BLOCK` and `DOMAIN_REVOKED` constants are replaced
  by `cap::domains`.
- **Revocation.** `cap::revocation` is replaced by `cap::ledger`.
  `RevocationList` is signed by the steward, not the realm root.
  `RevocationFloor::new` takes `&TrustAnchors`; `install_head` takes the time;
  `from_state` does not return a `Result` (see the saved state above).
  `TrustAnchors::own` takes the realm id as well as the root key and returns a
  `Result`; `TrustAnchors::realm()` is `realm_id()` and `realm_root()`;
  `StewardCert::verify` and `StewardCertRevocation::verify` take both, and
  `Anchor::Own` carries both.
- **The verifier.** `verify_audited` and `verify_wire` are the only entry points
  (`verify_bytes` and `verify_token` are gone). They take a `Possession` and a
  `&mut dyn SpentSet`. `with_revocations` is gone, and `with_clock_skew` is
  clamped to 30 seconds. `ActionRequest` carries a typed `Resource` and `Op`, the
  enforcer's own `aud` (required), an optional `act` and a `request_digest`, and
  no longer carries a presenter public key. `DenialReason::PathDenied` is
  `ResourceDenied`.
- The `cap` closure ceiling in CI is 30 crates (it is 27 across all targets).
  `deny.toml` drops the `chrono` exception.

### Removed

- The `oauth2` and `chrono` dependencies, and with them the second copies of
  `sha2`, `thiserror`, `base64`, `rand` and `http` that they brought in.
- Version 1 compatibility, `cap::revocation`, `cap::cbor` as public API,
  `is_normalized_path`, `path_covers`, `verify_bytes`, `verify_token`.

### Migration from 0.2

1. Add `features = [...]` (`cap`, `client`, `authz`) to the dependency line.
2. Re-issue every token and revocation list: version 1 bytes are refused.
   Mint roots with a steward key and certificate (`mint_root`), and give each
   a fresh nonce.
3. Replace path strings with `Resource::parse(..)` and operation strings with
   `Op`. A resource must reach its namespace's minimum depth.
4. Build a `TrustAnchors` from the pinned realm root **and the realm id**
   (`TrustAnchors::own(root, id)`; principals carry the id), a `RevocationFloor`
   from it (install a list and a head, persist `to_state` after every change),
   and choose a `RevocationPolicy`. Measure `Reach` where you verify. After a
   restart, give the anchors every steward certificate you hold before
   `RevocationFloor::from_state`.
5. Pass a `Possession` and a `SpentSet` to `verify_audited`/`verify_wire`;
   build requests with `ActionRequest::new` and name your own service as `aud`.
   A channel binding is the holder's `ChannelProof` for one channel, not a key
   your transport vouches for. `MemorySpentSet::new` takes its start time: an
   enforcer that must accept single-use tokens that started before the set did
   persists its own `SpentSet`.
6. If you used `joined_at` or `created_at`, they are `u64` Unix seconds.

## 0.2.0

First public release, as `slashbuilder-identity-kit` 0.2.0 on crates.io.
The library is still imported as `identity_kit`. Earlier 0.1.x builds were
internal only and were never published to crates.io; this file records
their history so the 0.2.0 changes read in order.

### Changed

- **Package renamed to `slashbuilder-identity-kit`** (the plain
  `identity-kit` name on crates.io belongs to another crate). The library
  name is unchanged (`[lib] name = "identity_kit"`), so `use identity_kit::...`
  keeps working.
- The conformance test now resolves its harness from crates.io
  (`slashbuilder-spec-kit` 0.1, imported as `spec_kit`) instead of a private
  registry. The harness shape is the same.
- `sha2` (used only inside the `cap` module, not in the public API) moved
  from 0.10 to 0.11 with default features off. 0.11 is the line
  `ed25519-dalek` 3 already uses, so the `cap` closure carries one SHA-2
  stack instead of two.

### Security

- **Credentials never travel over plain `http`.** Every URL that carries a
  secret or token is refused unless it is `https`, or `http` to a loopback host
  (`localhost`, `127.0.0.1`, `::1`, for local tests): the Keycloak and service
  principal base URLs, the endpoints an identity provider advertises in its
  discovery document, and the Account and Family clients. A URL that embeds
  `user:password@` is refused. The check fails with
  `IdentityError::InsecureTransport`.
- A redirect is followed only to a target that passes the same check, so a
  redirect cannot downgrade a request to plain `http`. Token requests still
  refuse every redirect.
- All HTTP clients now have timeouts (30 s per request, 10 s to connect).
- The OAuth2 token calls (client credentials, authorization code, refresh) go
  through this crate's own `reqwest` 0.12 client, so the older HTTP and TLS
  stack that `oauth2` 4 bundles (with known advisories) is no longer built.
- `AuthN::auth0` and the deprecated `FamilyClient::fetch_members` now return
  `IdentityError::NotImplemented` instead of panicking.
- The unused `keyring` and `tracing` dependencies were removed.
- `cargo-deny` carries one dated exception: `chrono` is flagged unmaintained
  (RUSTSEC-2026-0543, a notice, no vulnerability); re-review by 2027-02-16.
- The minimum supported Rust version is now stated and tested: 1.88.

### Added

- **Cargo features `authz`, `cap` and `client`** (additive; the default is
  all three, so nothing changes for an existing `Cargo.toml`). A kernel or
  offline capability verifier can depend on
  `default-features = false, features = ["cap"]` and build 24 third-party
  crates (25 on Linux x86_64) instead of 138, with no `oauth2`, `reqwest`,
  `jsonwebtoken`, `tokio`, `chrono`, `url` or `uuid`. `authz` alone is 7.
  The UUID-keyed `PrincipalId` / `ServicePrincipal` and `IdentityError`
  stay with `client`. See "Feature flags" in the README. CI now lints and
  tests each feature set on its own and fails if the IdP-client crates leak
  into the `cap` closure or it grows past 32 crates.
- **Account self-service client.** `account::AccountClient` is a stateless,
  token-scoped client against Keycloak's Account REST API: profile
  read/update, session/device listing and revocation. `change_password`
  returns `IdentityError::NotImplemented`, because Keycloak's Account REST
  API has no password endpoint (self-service password change is a
  `kc_action=UPDATE_PASSWORD` browser redirect).
- **Service-principal AuthN.** `AuthN::service_principal_keycloak` performs
  the OAuth2 Client Credentials grant for a non-interactive caller and maps
  the token's client roles into a `ServicePrincipal`'s `Capabilities`
  (`KeycloakServicePrincipalConfig`). This is not the Resource Owner
  Password Credentials grant, which remains unsupported.
- `authz::ServicePrincipal` and `PrincipalId`, exported at the crate root,
  plus a conformance test that pins the capability and principal invariants
  (`tests/conformance.rs` in the repository).
- **Person-rooted account model.**
  - `Account` gained `pub origin: AccountOrigin` (`Standalone` |
    `CreatedInHousehold`). It still carries no scalar household id.
  - New types: `AccountOrigin`, `Household`, `Membership` (person x
    household, with `role`, `joined_at` and `state`), `MembershipState`
    (`#[non_exhaustive]`: `Active` and `Pending`) and `GuardianEdge` (child
    to guardian, only constructible through `GuardianEdge::new` for a
    `CreatedInHousehold` child).
  - New `IdentityError` variants: `LastOwner`, `InvalidGuardianEdge`,
    `NotYetSupported(String)` (an identity-service route that exists but
    answers `501`) and `InsecureTransport`.
  - `family::FamilyClient` is rooted on the person and implemented for real
    over `reqwest`: `list_memberships`, `invite`, `accept_invite`, `leave`,
    `create_child` and `emancipate`. `FamilyClient::new(base_url,
    access_token)` forwards the caller's own access token as
    `Authorization: Bearer` on every call. `create_child` and `emancipate`
    surface the server's `501` as `IdentityError::NotYetSupported`.
  - `MembershipRecord` mirrors the identity service's member wire shape and
    carries `household_id` and `household_display_name`.
  - `family::guard_last_owner_leave`: the client-expressible half of the
    "a household keeps at least one `Owner`" invariant, usable as a local
    pre-flight check.
  - New dependency: `chrono` (with `serde`), for `joined_at` and
    `created_at`.
- **Keycloak AuthN.** `AuthN::keycloak` performs real OIDC discovery
  (`{base_url}/realms/{realm}/.well-known/openid-configuration`) and drives
  Authorization Code + PKCE (`S256`) via `oauth2` v4 and `reqwest`, with
  silent refresh through the standard `refresh_token` grant. Nothing
  hardcodes a realm name or endpoint path. Sessions persist through the
  `TokenCache` trait seam. New public types:
  `authn::keycloak::{KeycloakConfig, PendingAuthorization, Session}`, plus
  `AuthN::{begin_sign_in, complete_sign_in, refresh, sign_out}`. It does not
  implement Resource Owner Password Credentials or any other
  credential-collecting flow.
- Initial scaffold: the public module surface (`account`, `authn`, `authz`,
  `family`, `token`, `error`), the `Account`, `Device`, `DeviceKind`,
  `FamilyMember` and `FamilyRole` data model, the `AuthN` handle with
  `Auth0Config` / `KeycloakConfig`, `Scope` and `Capabilities`, the
  `TokenCache` trait and `IdentityError`.

### Changed (breaking)

- Any external struct-literal construction of `Account` needs the new
  `origin` field, or the new `Account::new(id, display_name, email, origin)`
  constructor. This is why the version moved from 0.1 to 0.2.0.
- `AuthN::keycloak` takes a second argument, `token_cache: Arc<dyn
  TokenCache>`. (It was `unimplemented!()` before.)
- `KeycloakConfig` gained `client_secret: Option<String>`, `redirect_url:
  String` and `scopes: Vec<String>`. Use `KeycloakConfig::new(base_url,
  realm, client_id, redirect_url)` for the usual public-client shape.
- `FamilyClient` follows the identity service's real routes: path-carried
  ids are no longer repeated in request bodies, `leave(household, person)`
  takes no body, and `list_memberships` returns `MembershipRecord`s.
- Joining a household is invite-then-accept: `FamilyClient::join` and
  `JoinHouseholdRequest` are replaced by `FamilyClient::invite` /
  `InviteMemberRequest` (creates a `pending` row) and
  `FamilyClient::accept_invite(household, person)`.
- `CreateChildRequest` and `CreateChildResponse` are removed. A
  client-supplied child account id let a household adult capture an existing
  identity; `FamilyClient::create_child(household)` now takes no request.
  The `409 invalid_guardian_edge` mapping is dropped from
  `family::error_from_parts`.

### Deprecated

- `FamilyMember` and `FamilyClient::fetch_members` (since 0.2.0): a role is
  per-membership, not per-account. Both still compile, and
  `fetch_members` is still `unimplemented!()`. Use `Membership` and
  `FamilyClient::list_memberships`.

### Security

- `FamilyClient::new` refuses a non-`https` `base_url`, so a bearer token
  can never cross the network in the clear. `http` is allowed only for
  `localhost`, `127.0.0.1` and `::1`. Failure is `IdentityError::InsecureTransport`.
- `Session`'s `Debug` output redacts the access and refresh tokens, and the
  same holds for `KeycloakServicePrincipalConfig`'s client secret.

### Notes

- The authorization *engine* is intentionally not included; Identity Kit is
  the client side only.
- `AuthN::auth0` is a stub (`unimplemented!()`); the identity-provider
  decision landed on Keycloak.

[Unreleased]: https://github.com/slash-builder/identity-kit/commits/main
