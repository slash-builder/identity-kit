//! Attenuable capability delegation and realm-scoped principals (LS-34).
//!
//! * [`anchor`] — the pinned realm (id and root key), steward certificates and their revocation.
//! * [`domains`] — signature domain separators.
//! * [`possession`] — proof of possession, holder-signed channel binding, the authenticated key.
//! * [`spent`] — the single-use set and session state.
//! * [`principal`] — `<realm_id>/<type>:<id>` identities.
//! * [`token`] — root grants, caveat blocks, offline attenuation.
//! * [`resource`] — typed resources, namespaces and operations.
//! * [`ledger`] — steward-signed revocation lists, ledger heads and the persisted floor.
//! * [`verify`] — fail-closed offline verifier (opaque wire errors, audited reasons).
//!
//! # What a verifier knows
//!
//! A steward certificate has no validity window: it counts until the realm root revokes it, and it counts for as
//! long as it is not known to be revoked. A verifier only knows a certificate was revoked once the revocation
//! reaches it, through a ledger list, [`TrustAnchors::add_cert_revocation`] or
//! [`RevocationFloor::add_cert_revocation`]. Until then a head signed under that certificate still keeps the floor
//! fresh, for at most its `max_age`; from then on it keeps nothing fresh, and every check that needs a floor is
//! denied until a head signed under a certificate that counts arrives. The same goes for the installed list: one
//! signed under a revoked certificate counts for nothing, and the floor keeps its sequence number until the
//! successor steward's list takes its place. Closing the gap before the revocation arrives needs a second delivery
//! path for the root's revocations, which this crate leaves to the deployment. Once a floor has learned a revocation
//! it keeps it, and its saved state carries it (see [`ledger`]).

pub mod anchor;
pub(crate) mod cbor;
pub mod domains;
pub mod ledger;
pub mod possession;
pub mod principal;
pub mod resource;
pub mod spent;
pub mod token;
pub mod verify;

#[cfg(test)]
mod tests;

pub use anchor::{Anchor, AnchorError, StewardCert, StewardCertRevocation, TrustAnchors};
pub use ledger::{
    FloorState, LedgerHead, RevocationError, RevocationFloor, RevocationList, StorageEpoch,
    MAX_FLOOR_STATE_BYTES,
};
pub use possession::{
    AuthenticatedKey, ChannelBinding, ChannelId, ChannelIdError, ChannelProof, LocalOffer,
    NoiseHandshakeHash, PopProof, Possession, Tls13Exporter,
};
pub use principal::{PrincipalError, PrincipalKind, RealmPrincipal};
pub use resource::{Namespace, Op, Origin, Resource, ResourceError, ScopeId};
pub use spent::{MemorySpentSet, SessionState, SpentKey, SpentSet, SpentSetError};
pub use token::{
    ActDigest, AttenuationError, Block, CapabilityToken, Constraints, Locality, Presence,
    RootGrant, SessionId, TokenDecodeError, TokenKind, Uses, MAX_CHAIN_DEPTH, MAX_CONSENT_TTL_SECS,
    MAX_DELEGATED_TTL_SECS, MAX_ROOT_TTL_SECS,
};
pub use verify::{
    verify_audited, verify_wire, ActionRequest, AuditOutcome, DenialReason, NoRevocation, Reach,
    RevocationPolicy, VerifiedGrant, VerifyContext, WireCapError, DEFAULT_CLOCK_SKEW_SECS,
    MAX_AGE_AWAY_SECS, MAX_AGE_HOME_SECS, MAX_CLOCK_SKEW_SECS, MAX_NO_REVOCATION_SECS,
};
