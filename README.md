# Identity Kit

> Rust client library for OIDC sign-in, household / family-graph identity,
> and capability-based authorization.

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange.svg)

Identity Kit is the *client* side of identity for Rust applications. It
talks to an OIDC provider (Keycloak today), exposes an
account / device / household-membership data model, provides a
stateless client for Keycloak's self-service Account REST API, and
provides the capability primitives that authorization checks consume.
Tokens are persisted through a small `TokenCache` trait that you
implement (an OS-keychain default is planned, not shipped).

It does **not** ship an identity service of its own — it's a client
library that integrates with whatever IdP you bring.

## Status

Pre-1.0: the API can change in any minor release; changes are listed in
[`CHANGELOG.md`](CHANGELOG.md). The data model and trait surfaces are in
place. **Keycloak AuthN is implemented** — real OIDC discovery +
Authorization Code + PKCE, silent refresh, the Client Credentials grant
for non-interactive service principals, all wired to the `TokenCache`
seam. Auth0 (`AuthN::auth0`) is a stub that panics with
`unimplemented!()`. `FamilyClient` is a real HTTP client for an identity
service's household/membership REST routes, but those routes belong to a
server that is not part of this crate. The deprecated
`FamilyClient::fetch_members` is also still a stub.

## Install

```toml
[dependencies]
slashbuilder-identity-kit = { version = "0.3", features = ["client"] }
```

The package is named `slashbuilder-identity-kit` (the plain `identity-kit`
name on crates.io belongs to an unrelated crate), but the library is
still imported as **`identity_kit`**, so `use identity_kit::...` is what
you write. If you prefer the short name in `Cargo.toml` as well:

```toml
identity-kit = { package = "slashbuilder-identity-kit", version = "0.3", features = ["client"] }
```

## Feature flags

There are no default features: name what you link. A kernel, an offline
capability verifier, or anything else that does not talk to an IdP never
builds the client and its HTTP, async, JWT and UUID stack:

```toml
# offline capability verification only
slashbuilder-identity-kit = { version = "0.3", features = ["cap"] }
# the IdP client (also enables the `authz` data types)
slashbuilder-identity-kit = { version = "0.3", features = ["client"] }
```

| Feature | What it enables | Third-party crates it adds |
|---|---|---|
| `authz` | `authz::Scope`, `authz::Capabilities` | `serde` |
| `cap` | `authz` + the `cap` module: attenuable capability tokens, revocation floor, offline verifier | `thiserror`, `ed25519-dalek`, `sha2` |
| `trusted-transport` | `cap` + `Possession::TrustedTransport`, for an adapter that has itself authenticated the peer of a transport (not for general use) | nothing more |
| `client` | `authz` + `authn`, `account`, `family`, `token`, `IdentityError`, and the UUID-keyed `authz::PrincipalId` / `authz::ServicePrincipal` | `serde_json`, `thiserror`, `reqwest`, `jsonwebtoken`, `tokio`, `uuid`, `url`, `sha2` |
| *default* | nothing | none |

With no features at all, the crate exposes only `VERSION`.

Measured third-party crate counts, transitive and deduplicated by name and
version (`cargo tree -e normal --prefix none -f '{p}'`, unique lines, minus
this crate), against the committed `Cargo.lock`:

| Features | macOS arm64 | Linux x86_64 | Every target |
|---|---|---|---|
| `--no-default-features --features authz` | 7 | 7 | 7 |
| `--no-default-features --features cap` | 24 | 25 | 27 |
| `--all-features` | 116 | 118 | 141 |

None of `oauth2`, `reqwest`, `jsonwebtoken`, `tokio`, `chrono`, `url` or
`uuid` is in the `cap` closure. CI enforces that, and a 30-crate ceiling,
on every pull request.

## Capabilities (`cap`)

`cap` is an offline verifier for attenuable capabilities. The realm is pinned in a `TrustAnchors` by two independent
values: its id (32 bytes chosen when the realm is created, named by every certificate, token, principal and ledger
object) and its root key, which signs only steward certificates; a steward key signs root grants, revocation lists and ledger heads; each holder narrows a
grant for the next, and a consent is a single-use receipt signed by the device that asked the person.

A verification takes four things besides the token:

* a `VerifyContext` built with a **required** `RevocationPolicy`: a `RevocationFloor` held under the anchors and kept
  fresh by signed heads (a floor older than its bound, one whose head or list is signed under a revoked certificate, one
  whose head is dated in the future, or one restored from state that no longer verifies, fails closed), or `NoRevocation` for tokens minted for at most
  five minutes;
* an `ActionRequest` that names the resource, the operation, the reach, the spend and the enforcing service itself;
* a `Possession`: a signed `PopProof` for this request, or a `ChannelBinding` (the holder's signature over one transport
  channel and this enforcer, with a `ChannelId` made on the enforcer's own end of the connection; see below);
* a `SpentSet`, which makes consents, single-use grants and proofs single use. The in-memory one cannot know what an
  earlier process spent, so it refuses a single-use token whose first single-use link starts before the set was built
  plus 30 seconds (`nbf < start + 30`, the largest clock skew a verifier may use), however long the token lives; a
  token that starts later is accepted at once. It forgets its proof nonces too, so a proof of possession made before
  `start + 30` is refused. This holds while the clock does: a wall clock stepped back by more than 30 seconds across
  a restart reopens the gap. Persist your own set (tokens and nonces) to accept older ones after a restart.

**What a steward's list must carry.** A floor saves the certificate revocations it learns, and at most 512 of them
that its installed list does not carry; past that it fails closed (it becomes unestablished, is never fresh again and
saves a state that no reader accepts, and only `RevocationFloor::new` starts over). So every `RevocationList` a steward
issues, including the one that replaces a voided list, should carry **every** certificate revocation the realm root has
issued: then only the revocations issued since the installed list are pending, until the next list arrives, and the
512-revocation bound is out of reach. (The 16-fault bound is independent of this rule: it needs conflicting
certificates signed by the realm root.) A 64 KiB list carries at most about 614 revocations when it carries nothing
else, and fewer with principals, chains and blocks in it (about 578 with 50 principals); that is the limit of the rule.

**The channel id.** The verifier compares the channel id in a `ChannelProof` with the `ChannelId` the enforcer
supplies, and cannot check where the enforcer got it, so the requirement is the enforcer's. A `ChannelId` has no
constructor from plain bytes; each names the source its value must come from, which makes the requirement visible at
the call and does not check it (code that holds a value it should not trust can still pass it to a constructor, the id
in the proof included). `ChannelId::from_local_offer` takes the 32 random bytes the enforcer minted for one local
connection, `ChannelId::from_tls13_exporter` takes the exporter output of an in-process TLS 1.3 session (label
`EXPERIMENTAL-benixos.cap.v2.channel`, zero-length context, 32 bytes; TLS 1.3 only, never 0-RTT data or the early
exporter), and `ChannelId::from_noise_handshake_hash` takes the final hash of a Noise handshake with the prologue
`benixos.link.v1\0`. The id must be made on the enforcer's own end and never chosen by a peer, and it is not the id in
the proof (the presenter's own statement). A channel binding is for the local bus and for an in-process TLS 1.3 link
only: **a request that arrives through a hub or any other relay carries a `PopProof` per request, never a channel
binding**.

**The `trusted-transport` feature.** It is for an adapter that has authenticated the peer of a transport itself.
Cargo features are unified across a build, so when any crate in an enforcer's dependency graph enables it, the
constructor is available to every crate in that build. A consumer that is not such an adapter should ban it with
`cargo-deny`:

```toml
[[bans.features]]
crate = "slashbuilder-identity-kit"
deny = ["trusted-transport"]
```

Only the issuing device can present a consent: its subject and holder are the device's own, so the proof of
possession must be the device's and the presenter must be the device's principal. A service that relays an approval
cannot present it.

The wire error is opaque; `verify_audited` also returns the exact reason for a local log. The byte formats are
documented, with known-answer vectors from an independent generator, in
[`tests/vectors/README.md`](tests/vectors/README.md).

`PrincipalId` and `ServicePrincipal` stay with `client` because they
are keyed by `uuid::Uuid` in their public API. `IdentityError` stays with
`client` because two of its variants carry a `Uuid`. Moving it out by
compiling those two variants in and out by feature would change the enum's
shape depending on which features *another* crate in the build enabled,
and break an exhaustive `match` somewhere else. The `cap` module has its
own error types and needs none of these.

## Quick start

```rust
use std::sync::Arc;
use identity_kit::authn::{AuthN, KeycloakConfig};

let config = KeycloakConfig::new(
    "https://id.example.com",   // your Keycloak instance
    "my-realm",                 // the realm is a per-product knob, never hardcoded
    "my-desktop-app",           // client id
    "myapp://auth/callback",    // redirect URL
);
let client = AuthN::keycloak(config, token_cache).await?; // Arc<dyn TokenCache>

// 1. Open `pending.authorize_url` in a real browser/webview.
let pending = client.begin_sign_in();

// 2. After the IdP redirects back with `code` + `state`:
let session = client.complete_sign_in(pending, code, state).await?;
let me = session.account().clone();

// Later, silently:
let session = client.refresh().await?;
```

This flow never collects a password inside the library — only
Authorization Code + PKCE via the IdP's own hosted login page. The
Resource Owner Password Credentials grant is deliberately not
implemented.

Self-service account maintenance is a separate, stateless,
token-scoped client — not part of `AuthN`, since it has no session to own:

```rust
use identity_kit::account::AccountClient;

let account = AccountClient::new("https://id.example.com", "my-realm")?;
let profile = account.get_profile(bearer_token).await?; // caller-supplied, per call
let devices = account.list_sessions(bearer_token).await?;
account.revoke_other_sessions(bearer_token).await?;
```

See the header comment of `src/account/keycloak.rs` for why it's a
separate type from `AuthN`, and for a real Keycloak API-shape finding:
`change_password` returns `IdentityError::NotImplemented` because
Keycloak's Account REST API has never shipped a
`/account/credentials/password` endpoint (verified from source across
every tagged release through Keycloak `26.0.0`) — self-service password
change on that version is a `kc_action=UPDATE_PASSWORD` browser
redirect, not a REST call.

## Data model

A small, deliberately conservative shape:

- **`Account`** — a person (id, display name, optional email) with an
  `AccountOrigin` (`Standalone` or `CreatedInHousehold`). It carries no
  household id.
- **`Household`** and **`Membership`** — a person × household record with
  a `FamilyRole` (`Owner` / `Adult` / `Child` / `Guest`) and a
  `MembershipState`. A person may hold several memberships.
- **`GuardianEdge`** — child → guardian, only constructible for a
  `CreatedInHousehold` child.
- **`Device`** — a device claimed by an account, tagged with a
  `DeviceKind`.
- **`Scope`**, **`Capabilities`** and **`ServicePrincipal`** — opaque
  scope strings, a bag that authorization checks evaluate against, and a
  grant-holding subject that other Kits embody rather than redefine.

`FamilyMember` is deprecated since 0.2.0 (a role is per-membership, not
per-account); use `Membership`.

## Scope

**In scope.** Account, device, and household-membership types. OIDC
sign-in against Keycloak (Authorization Code + PKCE, refresh, and the
Client Credentials grant for service principals). A token-cache seam.
Capability evaluation primitives. A stateless client for Keycloak's
Account REST API.

**Out of scope.** The IdP itself (Keycloak is deployed separately; Auth0
is a stub). The identity service that stores households and memberships.
The authorization *engine* — Identity Kit is the client; the engine
decides grants and is intentionally not in this crate. Federation IN
(accepting an upstream SSO) — that's a service-side concern.

## How it fits

Identity Kit is consumed by other Kits in the SlashBuilder Kit ecosystem
(for example the substrate and fabric Kits use its `ServicePrincipal`).
Outside that ecosystem it's a serviceable OIDC client library with an
opinionated household account model layered on top.

## Building from source

```bash
git clone https://github.com/slash-builder/identity-kit.git
cd identity-kit
cargo test --all-features
```

Requires Rust 1.89 or newer (the minimum supported Rust version, checked
in CI) and no system libraries. The tests are hermetic: they run against
a local mock server and never touch a real IdP or keychain. One
`#[ignore]`d test talks to a live Keycloak realm you point it at; see its
doc comment in `src/authn/keycloak.rs`.

## Contributing

Contributions welcome under Apache-2.0; see
[`CONTRIBUTING.md`](CONTRIBUTING.md). Sign your commits with
`git commit -s` to attest under the Developer Certificate of Origin.

Auth code lives at a particularly load-bearing seam — changes to the
public API surface should start as an issue, since downstream Kits
inherit the shape. To report a vulnerability, see
[`SECURITY.md`](SECURITY.md).

## License

Apache-2.0 — see [LICENSE](LICENSE).

## About

Identity Kit is part of the **SlashBuilder Kit ecosystem** — a set of
reusable Rust and Dart libraries built around the BeOS-style "Kit"
pattern. Each Kit owns a self-contained domain (storage, messaging,
identity, fabric, devices, app store, design); products are composed
from Kits.

Maintained by [SlashBuilder](https://slashbuilder.com) / Douglas Lockamy.
