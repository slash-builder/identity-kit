//! Fail-closed offline verifier.
//!
//! Rulings: 3A (±30s skew), 4A (revocation floor: principal + chain), 5A
//! (opaque wire error, structured local audit reason), 6A (`max_d` defaults
//! to 0). Monotonic narrowing is re-verified at **every** hop; the issuer is
//! never trusted to have done it.
//!
//! Proof of possession is the caller's job: `ActionRequest::presenter_pubkey`
//! must be a key the caller has authenticated (e.g. via a signed challenge).
//! The verifier binds it to the token's final holder key.

use ed25519_dalek::Signature;
use thiserror::Error;

use super::cbor::MAX_TOKEN_BYTES;
use super::principal::RealmPrincipal;
use super::revocation::RevocationFloor;
use super::token::{
    check_narrowing, is_normalized_path, path_covers, verifying_key, AttenuationError,
    CapabilityToken, Constraints, Locality, Pubkey, TokenDecodeError, MAX_CHAIN_DEPTH,
};

/// Default clock-skew window (ruling 3A).
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;

/// The only error that crosses a wire boundary (ruling 5A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WireCapError {
    #[error("invalid capability")]
    InvalidCapability,
}

/// Exact reason for a denial. For local operator audit logs only — never
/// send this across a trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenialReason {
    BadRootSignature,
    BadBlockSignature,
    UntrustedRealm,
    InvalidNarrowing,
    ChainTooDeep,
    DelegationForbidden,
    Expired,
    NotYetValid,
    RevokedPrincipal,
    RevokedChain,
    SubjectMismatch,
    AudienceMismatch,
    PathDenied,
    OpDenied,
    LocalityDenied,
    BudgetExceeded,
    MalformedToken,
}

/// Structured outcome for the local audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditOutcome {
    Allowed { chain_id: [u8; 32] },
    Denied(DenialReason),
}

pub struct VerifyContext<'a> {
    /// Realm root key this verifier trusts.
    pub trusted_realm_root: Pubkey,
    pub now_unix: u64,
    /// Default [`DEFAULT_CLOCK_SKEW_SECS`].
    pub clock_skew_secs: u64,
    pub revocations: Option<&'a RevocationFloor>,
}

impl<'a> VerifyContext<'a> {
    pub fn new(trusted_realm_root: Pubkey, now_unix: u64) -> Self {
        Self {
            trusted_realm_root,
            now_unix,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            revocations: None,
        }
    }

    pub fn with_revocations(mut self, floor: &'a RevocationFloor) -> Self {
        self.revocations = Some(floor);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRequest {
    pub presenter: RealmPrincipal,
    pub presenter_pubkey: Pubkey,
    pub path: String,
    pub op: String,
    pub locality: Locality,
    pub spend_micros: u64,
    pub audience: Option<RealmPrincipal>,
}

/// What a successful verification established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGrant {
    pub chain_id: [u8; 32],
    pub subject: RealmPrincipal,
    /// Effective (tip) constraints.
    pub constraints: Constraints,
    pub depth: usize,
}

/// Verify wire bytes. Any failure is the opaque [`WireCapError`].
pub fn verify_wire(
    ctx: &VerifyContext<'_>,
    token_bytes: &[u8],
    req: &ActionRequest,
) -> Result<VerifiedGrant, WireCapError> {
    verify_audited(ctx, token_bytes, req).0
}

/// Verify wire bytes, returning the opaque result **and** the exact outcome
/// for local audit logging.
pub fn verify_audited(
    ctx: &VerifyContext<'_>,
    token_bytes: &[u8],
    req: &ActionRequest,
) -> (Result<VerifiedGrant, WireCapError>, AuditOutcome) {
    let r = verify_bytes(ctx, token_bytes, req);
    let audit = match &r {
        Ok(g) => AuditOutcome::Allowed {
            chain_id: g.chain_id,
        },
        Err(reason) => AuditOutcome::Denied(*reason),
    };
    (r.map_err(|_| WireCapError::InvalidCapability), audit)
}

/// Decode then verify, with the exact [`DenialReason`].
pub fn verify_bytes(
    ctx: &VerifyContext<'_>,
    token_bytes: &[u8],
    req: &ActionRequest,
) -> Result<VerifiedGrant, DenialReason> {
    if token_bytes.len() > MAX_TOKEN_BYTES {
        return Err(DenialReason::MalformedToken);
    }
    let token = CapabilityToken::from_cbor(token_bytes).map_err(|e| match e {
        TokenDecodeError::TooManyBlocks => DenialReason::ChainTooDeep,
        _ => DenialReason::MalformedToken,
    })?;
    verify_token(ctx, &token, req)
}

fn sig_ok(pk: &Pubkey, msg: Result<Vec<u8>, impl Sized>, sig: &[u8; 64]) -> bool {
    match (verifying_key(pk), msg) {
        (Some(vk), Ok(m)) => vk.verify_strict(&m, &Signature::from_bytes(sig)).is_ok(),
        _ => false,
    }
}

/// Verify an already-decoded token (structure may be hand-built, so shape is re-checked).
pub fn verify_token(
    ctx: &VerifyContext<'_>,
    token: &CapabilityToken,
    req: &ActionRequest,
) -> Result<VerifiedGrant, DenialReason> {
    use DenialReason as D;
    let root = &token.root_grant;

    // 1. Trust anchor.
    if root.realm_root != ctx.trusted_realm_root {
        return Err(D::UntrustedRealm);
    }
    if let Some(f) = ctx.revocations {
        if f.realm_root() != &ctx.trusted_realm_root {
            return Err(D::UntrustedRealm);
        }
    }
    if token.chain.len() > MAX_CHAIN_DEPTH {
        return Err(D::ChainTooDeep);
    }
    let realm = &ctx.trusted_realm_root;
    if !root.subject.belongs_to_realm(realm)
        || token
            .chain
            .iter()
            .any(|b| !b.new_subject.belongs_to_realm(realm))
    {
        return Err(D::UntrustedRealm);
    }
    if root.constraints.validate_shape().is_err()
        || token
            .chain
            .iter()
            .any(|b| b.attenuated.validate_shape().is_err())
    {
        return Err(D::MalformedToken);
    }

    // 2. Root signature.
    if !sig_ok(realm, root.signing_bytes(), &root.signature) {
        return Err(D::BadRootSignature);
    }

    // 3. Chain walk: signature, linkage, and narrowing at every hop.
    let mut holder = &root.holder_pubkey;
    let mut parent_sig = &root.signature;
    let mut parent = &root.constraints;
    for block in &token.chain {
        if &block.parent_sig != parent_sig
            || !sig_ok(holder, block.signing_bytes(), &block.signature)
        {
            return Err(D::BadBlockSignature);
        }
        check_narrowing(parent, &block.attenuated).map_err(|e| match e {
            AttenuationError::DelegationForbidden => D::DelegationForbidden,
            _ => D::InvalidNarrowing,
        })?;
        holder = &block.new_holder_pubkey;
        parent_sig = &block.signature;
        parent = &block.attenuated;
    }
    let tip = token.tip();
    let chain_id = token.chain_id().map_err(|_| D::MalformedToken)?;

    // 4. Revocation (4A): chain id, then every principal that ever held it.
    if let Some(f) = ctx.revocations {
        if f.is_chain_revoked(&chain_id) {
            return Err(D::RevokedChain);
        }
        let held = std::iter::once(&root.subject)
            .chain(token.chain.iter().map(|b| &b.new_subject))
            .chain(std::iter::once(&req.presenter));
        if held.into_iter().any(|p| f.is_principal_revoked(p)) {
            return Err(D::RevokedPrincipal);
        }
    }

    // 5. Presenter must be the final holder.
    if &req.presenter != tip.subject || &req.presenter_pubkey != tip.holder_pubkey {
        return Err(D::SubjectMismatch);
    }

    // 6. Request vs. effective constraints.
    let c = tip.constraints;
    if let Some(aud) = &c.audience {
        if req.audience.as_ref() != Some(aud) {
            return Err(D::AudienceMismatch);
        }
    }
    // Skew: valid while now < exp + skew and now + skew > nbf (symmetric, strict).
    if ctx.now_unix >= c.expires_at.saturating_add(ctx.clock_skew_secs) {
        return Err(D::Expired);
    }
    if ctx.now_unix.saturating_add(ctx.clock_skew_secs) <= c.not_before {
        return Err(D::NotYetValid);
    }
    if !is_normalized_path(&req.path) || !c.paths.iter().any(|p| path_covers(p, &req.path)) {
        return Err(D::PathDenied);
    }
    if !c.ops.contains(&req.op) {
        return Err(D::OpDenied);
    }
    if req.locality > c.locality {
        return Err(D::LocalityDenied);
    }
    if req.spend_micros > c.max_spend_micros {
        return Err(D::BudgetExceeded);
    }

    Ok(VerifiedGrant {
        chain_id,
        subject: tip.subject.clone(),
        constraints: c.clone(),
        depth: token.chain.len(),
    })
}
