//! # Identity Kit
//!
//! Account, family-graph, AuthN/AuthZ primitives for the SlashBuilder
//! Kit ecosystem. The *client* side of identity — talks to an IdP and an
//! AuthZ engine; doesn't implement either.
//!
//! ## Feature flags
//!
//! There are no default features: a consumer names what it links. Pick the
//! authorization data model, the offline capability verifier, or the IdP
//! client with its HTTP / async / JWT stack:
//!
//! | Feature  | Enables | Adds |
//! |----------|---------|------|
//! | `authz`  | `authz::Scope`, `authz::Capabilities` | serde |
//! | `cap`    | `authz` + the `cap` module (attenuable capabilities, offline verifier) | thiserror, ed25519-dalek, sha2 |
//! | `trusted-transport` | `cap` + `Possession::TrustedTransport` for adapters that authenticate the peer themselves (not for general use) | nothing more |
//! | `client` | `authz` + `authn`, `account`, `family`, `token`, `error`, and the UUID-keyed `PrincipalId` / `ServicePrincipal` | serde_json, thiserror, reqwest, jsonwebtoken, tokio, uuid, url, sha2 |
//!
//! With no features at all the crate exposes only [`VERSION`].

#![forbid(unsafe_code)]

#[cfg(feature = "client")]
pub mod account;
#[cfg(feature = "client")]
pub mod authn;
#[cfg(feature = "authz")]
pub mod authz;
#[cfg(feature = "cap")]
pub mod cap;
#[cfg(feature = "client")]
pub mod error;
#[cfg(feature = "client")]
pub mod family;
#[cfg(feature = "client")]
mod time;
#[cfg(feature = "client")]
pub mod token;
#[cfg(feature = "client")]
mod transport;

#[cfg(feature = "client")]
#[allow(deprecated)]
pub use account::FamilyMember;
#[cfg(feature = "client")]
pub use account::{
    Account, AccountClient, AccountOrigin, Device, DeviceKind, FamilyRole, GuardianEdge, Household,
    Membership, MembershipState,
};
#[cfg(feature = "client")]
pub use authn::AuthN;
#[cfg(feature = "authz")]
pub use authz::{Capabilities, Scope};
#[cfg(feature = "client")]
pub use authz::{PrincipalId, ServicePrincipal};
#[cfg(feature = "client")]
pub use error::IdentityError;
#[cfg(feature = "client")]
pub use token::TokenCache;

/// Crate version, sourced from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert!(!VERSION.is_empty());
    }
}
