//! Signature domain separators.
//!
//! Every signature in this crate covers `DOMAIN ‖ canonical bytes`, and every signed object type has its own
//! domain, so a signature made for one purpose can never verify as another. Each domain ends in a NUL byte.

/// Root grant (steward-signed).
pub const ROOT_V2: &[u8] = b"benixos.cap.v2.root\0";
/// Delegation block (signed by the previous holder).
pub const BLOCK_V2: &[u8] = b"benixos.cap.v2.block\0";
/// Consent block (signed by the consent-issuing device).
pub const CONSENT_V2: &[u8] = b"benixos.cap.v2.consent\0";
/// Revocation list (steward-signed).
pub const REVOKED_V2: &[u8] = b"benixos.cap.v2.revoked\0";
/// Ledger head (steward-signed).
pub const HEAD_V2: &[u8] = b"benixos.cap.v2.head\0";
/// Proof of possession (signed by the token's holder).
pub const POP_V2: &[u8] = b"benixos.cap.v2.pop\0";
/// Channel binding (signed by the token's holder for one transport channel).
pub const CHANNEL_V2: &[u8] = b"benixos.cap.v2.channel\0";
/// Act digest (a hash domain, not a signature domain).
pub const ACT_V2: &[u8] = b"benixos.cap.v2.act\0";

/// Version 1 root grant. Version 1 tokens no longer decode; the constant stays so tests can sign under it.
pub const V1_ROOT: &[u8] = b"benixos.cap.v1.root\0";
/// Version 1 caveat block (see [`V1_ROOT`]).
pub const V1_BLOCK: &[u8] = b"benixos.cap.v1.block\0";
/// Version 1 revocation list (see [`V1_ROOT`]).
pub const V1_REVOKED: &[u8] = b"benixos.cap.v1.revoked\0";
