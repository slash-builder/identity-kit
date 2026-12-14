//! Attenuable capability delegation and realm-scoped principals (LS-34).
//!
//! * [`principal`] — `<realm_root>/<type>:<id>` identities.
//! * [`cbor`] — strict deterministic CBOR (64 KiB / depth caps).
//! * [`token`] — root grants, caveat blocks, offline attenuation.
//! * [`revocation`] — monotonic root-signed revocation floor.
//! * [`verify`] — fail-closed offline verifier (opaque wire errors, audited reasons).

pub mod cbor;
pub mod principal;
pub mod revocation;
pub mod token;
pub mod verify;

pub use principal::{PrincipalError, PrincipalKind, RealmPrincipal};
pub use revocation::{RevocationError, RevocationFloor, RevocationList};
pub use token::{
    AttenuationError, CapabilityToken, CaveatBlock, Constraints, Locality, RootGrant,
    TokenDecodeError, MAX_CHAIN_DEPTH, MAX_DELEGATED_TTL_SECS,
};
pub use verify::{
    verify_audited, verify_bytes, verify_token, verify_wire, ActionRequest, AuditOutcome,
    DenialReason, VerifiedGrant, VerifyContext, WireCapError, DEFAULT_CLOCK_SKEW_SECS,
};
