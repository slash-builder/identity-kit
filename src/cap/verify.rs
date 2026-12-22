//! Fail-closed offline verifier.
//!
//! Monotonic narrowing is re-verified at **every** hop; the issuer is never trusted to have done it. The wire error
//! is opaque; the exact reason goes to the local audit log only.
//!
//! Possession is proven by the token's final holder with its own signature, never by a key the caller names: a
//! [`PopProof`](super::possession::PopProof) for the request, or a
//! [`ChannelBinding`](super::possession::ChannelBinding) for the channel it arrived on. The verifier checks the
//! signature against the final holder key and builds the authenticated key itself.

use thiserror::Error;

use super::anchor::{StewardCert, TrustAnchors};
use super::cbor::MAX_TOKEN_BYTES;
use super::domains::ROOT_V2;
use super::ledger::RevocationFloor;
use super::possession::{AuthenticatedKey, Possession};
use super::principal::RealmPrincipal;
use super::resource::{Op, Resource};
use super::spent::{SessionState, SpentKey, SpentSet};
use super::token::{
    check_narrowing, sig_ok, ActDigest, AttenuationError, Constraints, Locality, Presence,
    RawToken, TokenDecodeError, TokenKind, Uses, MAX_CHAIN_DEPTH,
};

/// Default clock-skew window.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;

/// How old the newest ledger head may be when the verifier cannot reach the steward node, or the request comes from
/// beyond the household network: 24 hours.
pub const MAX_AGE_AWAY_SECS: u64 = 86_400;
/// How old the newest ledger head may be when the verifier reaches the steward node directly on the household
/// network and the request is no wider than `Home`: 7 days.
pub const MAX_AGE_HOME_SECS: u64 = 604_800;
/// The longest life a chain element may have when no ledger is consulted.
pub const MAX_NO_REVOCATION_SECS: u64 = 300;

/// The most clock skew a verifier may be told to accept.
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;

/// The only error that crosses a wire boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum WireCapError {
    #[error("invalid capability")]
    InvalidCapability,
}

/// Exact reason for a denial. For local operator audit logs only: never send this across a trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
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
    ResourceDenied,
    OpDenied,
    LocalityDenied,
    BudgetExceeded,
    MalformedToken,
    UnknownNamespace,
    BelowMinDepth,
    StaleFloor,
    RevocationRequired,
    ConsentRequired,
    ConsentReplayed,
    BindMismatch,
    SessionEnded,
    KindMismatch,
    PopInvalid,
}

/// Structured outcome for the local audit log.
///
/// Public enums are `#[non_exhaustive]`: a downstream `match` needs a wildcard arm, so adding a variant later is
/// not a breaking change.
///
/// ```compile_fail,E0004
/// use identity_kit::cap::AuditOutcome;
/// fn kind(o: &AuditOutcome) -> u8 {
///     match o {
///         AuditOutcome::Allowed { .. } => 1,
///         AuditOutcome::Denied(_) => 2,
///     }
/// }
/// ```
///
/// ```
/// use identity_kit::cap::AuditOutcome;
/// fn kind(o: &AuditOutcome) -> u8 {
///     match o {
///         AuditOutcome::Allowed { .. } => 1,
///         AuditOutcome::Denied(_) => 2,
///         _ => 0,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditOutcome {
    Allowed { chain_id: [u8; 32] },
    Denied(DenialReason),
}

/// Whether the **verifying** node reaches the steward node directly on the household network, measured by the
/// caller at the moment of use. There is no default: it decides how stale a floor may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reach {
    Away,
    AtHome,
}

/// Permission to verify without a ledger, for tokens minted short at the root (kernel session tokens). It exists
/// only for a lifetime of at most [`MAX_NO_REVOCATION_SECS`], and the verifier then insists that **every** root and
/// block in the chain is that short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoRevocation {
    max_lifetime_secs: u64,
}

impl NoRevocation {
    /// `None` if `max_lifetime_secs` is zero or above 300.
    pub fn new(max_lifetime_secs: u64) -> Option<Self> {
        (1..=MAX_NO_REVOCATION_SECS)
            .contains(&max_lifetime_secs)
            .then_some(Self { max_lifetime_secs })
    }

    pub fn max_lifetime_secs(&self) -> u64 {
        self.max_lifetime_secs
    }
}

/// How the verifier answers "has this been revoked?". It is a required argument: there is no way to build a
/// context that silently skips revocation.
///
/// With a floor, the verifier needs a head for exactly the installed list and `now <= head.issued_at + max_age`,
/// where `max_age` is 7 days only if the verifier is `AtHome` **and** the request is `Home` or narrower, and 24
/// hours otherwise. The certificate that signed the head must still count, both under the revocations the floor has
/// learned and under those the verifier's own [`TrustAnchors`] hold: a head signed under a revoked or faulted
/// certificate keeps nothing fresh. Anything else is `StaleFloor`, for reads and writes alike.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum RevocationPolicy<'a> {
    Floor {
        floor: &'a RevocationFloor,
        reach: Reach,
    },
    NoRevocation(NoRevocation),
}

/// What a verifier needs besides the token and the request. The revocation policy is a required argument:
///
/// ```compile_fail,E0061
/// use identity_kit::cap::{TrustAnchors, VerifyContext};
/// let anchors = TrustAnchors::own([0; 32], [1; 32]).unwrap();
/// let _ctx = VerifyContext::new(&anchors, 0);
/// ```
pub struct VerifyContext<'a> {
    anchors: &'a TrustAnchors,
    policy: RevocationPolicy<'a>,
    now_unix: u64,
    clock_skew_secs: u64,
    sessions: Option<&'a dyn SessionState>,
}

impl<'a> VerifyContext<'a> {
    pub fn new(anchors: &'a TrustAnchors, policy: RevocationPolicy<'a>, now_unix: u64) -> Self {
        Self {
            anchors,
            policy,
            now_unix,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            sessions: None,
        }
    }

    /// Tell the verifier which sessions are live. Without it, a token bound to a session is `SessionEnded`.
    pub fn with_sessions(mut self, sessions: &'a dyn SessionState) -> Self {
        self.sessions = Some(sessions);
        self
    }

    fn floor(&self) -> Option<&'a RevocationFloor> {
        match self.policy {
            RevocationPolicy::Floor { floor, .. } => Some(floor),
            _ => None,
        }
    }

    /// Accept this much clock skew, at most [`MAX_CLOCK_SKEW_SECS`]: a larger value is clamped.
    pub fn with_clock_skew(mut self, secs: u64) -> Self {
        self.clock_skew_secs = secs.min(MAX_CLOCK_SKEW_SECS);
        self
    }
}

/// One request, as the enforcer sees it. Build it with [`ActionRequest::new`]; the fields stay public so a caller
/// can adjust one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionRequest {
    pub presenter: RealmPrincipal,
    pub resource: Resource,
    pub op: Op,
    pub loc: Locality,
    pub spend_micros: u64,
    /// The service that is enforcing this request: itself, always.
    pub aud: RealmPrincipal,
    /// The digest of the act, as the enforcer recomputes it from its own state. Needed for a consent.
    pub act: Option<ActDigest>,
    /// The enforcer's digest of this request, which a proof of possession must commit to.
    pub request_digest: [u8; 32],
}

impl ActionRequest {
    pub fn new(
        presenter: RealmPrincipal,
        resource: Resource,
        op: Op,
        loc: Locality,
        spend_micros: u64,
        aud: RealmPrincipal,
        request_digest: [u8; 32],
    ) -> Self {
        Self {
            presenter,
            resource,
            op,
            loc,
            spend_micros,
            aud,
            act: None,
            request_digest,
        }
    }

    /// Attach the digest of the act this request performs.
    pub fn with_act(mut self, act: ActDigest) -> Self {
        self.act = Some(act);
        self
    }
}

/// What a successful verification established.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedGrant {
    pub chain_id: [u8; 32],
    pub block_ids: Vec<[u8; 32]>,
    pub kind: TokenKind,
    pub subject: RealmPrincipal,
    /// The tip holder's key, authenticated by the holder's own signature (proof of possession or channel binding).
    pub holder: AuthenticatedKey,
    /// Effective (tip) constraints.
    pub constraints: Constraints,
    pub depth: usize,
    /// For a consent, the device that issued it.
    pub consent_issuer: Option<RealmPrincipal>,
    pub obo: Option<RealmPrincipal>,
    pub bind: Option<ActDigest>,
    pub presence: Option<Presence>,
    pub steward_serial: u64,
    pub floor_seq: Option<u64>,
}

/// Verify wire bytes. Any failure is the opaque [`WireCapError`].
pub fn verify_wire(
    ctx: &VerifyContext<'_>,
    token_bytes: &[u8],
    req: &ActionRequest,
    proof: Possession<'_>,
    spent: &mut dyn SpentSet,
) -> Result<VerifiedGrant, WireCapError> {
    verify_audited(ctx, token_bytes, req, proof, spent).0
}

/// Verify wire bytes, returning the opaque result **and** the exact outcome for local audit logging.
pub fn verify_audited(
    ctx: &VerifyContext<'_>,
    token_bytes: &[u8],
    req: &ActionRequest,
    proof: Possession<'_>,
    spent: &mut dyn SpentSet,
) -> (Result<VerifiedGrant, WireCapError>, AuditOutcome) {
    let r = verify(ctx, token_bytes, req, proof, spent);
    let audit = match &r {
        Ok(g) => AuditOutcome::Allowed {
            chain_id: g.chain_id,
        },
        Err(reason) => AuditOutcome::Denied(*reason),
    };
    (r.map_err(|_| WireCapError::InvalidCapability), audit)
}

fn verify(
    ctx: &VerifyContext<'_>,
    token_bytes: &[u8],
    req: &ActionRequest,
    proof: Possession<'_>,
    spent: &mut dyn SpentSet,
) -> Result<VerifiedGrant, DenialReason> {
    use DenialReason as D;
    // 1. Size and decode.
    if token_bytes.len() > MAX_TOKEN_BYTES {
        return Err(D::MalformedToken);
    }
    let raw = RawToken::decode(token_bytes).map_err(|e| match e {
        TokenDecodeError::TooManyBlocks => D::ChainTooDeep,
        _ => D::MalformedToken,
    })?;

    // 2. Anchors and realm.
    let realm = ctx.anchors.realm_id();
    if &raw.root.realm != realm {
        return Err(D::UntrustedRealm);
    }
    let cert = StewardCert::from_bytes(&raw.root.cert).map_err(|e| match e {
        super::anchor::AnchorError::Malformed => D::MalformedToken,
        _ => D::UntrustedRealm,
    })?;
    ctx.anchors
        .check_cert(&cert)
        .map_err(|_| D::UntrustedRealm)?;
    if let Some(f) = ctx.floor() {
        if f.realm() != realm {
            return Err(D::UntrustedRealm);
        }
        f.check_cert(&cert).map_err(|_| D::UntrustedRealm)?;
    }
    let principals_in_realm = std::iter::once((&raw.root.subject, &raw.root.c))
        .chain(raw.blocks.iter().map(|b| (&b.subject, &b.c)))
        .all(|(s, c)| {
            s.belongs_to_realm(realm)
                && c.aud().is_none_or(|a| a.belongs_to_realm(realm))
                && c.obo().is_none_or(|o| o.belongs_to_realm(realm))
        });
    if !principals_in_realm {
        return Err(D::UntrustedRealm);
    }

    // 3. Resources and shape, element by element.
    let root_c = raw
        .root
        .c
        .typed(raw.root.kind, true)
        .map_err(|e| e.reason())?;
    let block_cs = raw
        .blocks
        .iter()
        .map(|b| b.c.typed(b.kind, false).map_err(|e| e.reason()))
        .collect::<Result<Vec<_>, _>>()?;

    // 4. Root signature, by the steward key in the certificate.
    if !sig_ok(
        cert.signing_key(),
        ROOT_V2,
        &raw.root.body,
        &raw.root.signature,
    ) {
        return Err(D::BadRootSignature);
    }

    // 5. Chain walk: signature, linkage, kind transition and narrowing at every hop.
    let mut holder = &raw.root.holder;
    let mut parent_sig = &raw.root.signature;
    let mut parent_kind = raw.root.kind;
    let mut parent_c = &root_c;
    for (block, c) in raw.blocks.iter().zip(&block_cs) {
        if &block.parent != parent_sig
            || !sig_ok(
                holder,
                block.kind.domain_for_block(),
                &block.body,
                &block.signature,
            )
        {
            return Err(D::BadBlockSignature);
        }
        let legal = matches!(
            (parent_kind, block.kind),
            (TokenKind::Grant, TokenKind::Grant) | (TokenKind::ConsentIssuer, TokenKind::Consent)
        );
        if !legal {
            return Err(D::KindMismatch);
        }
        check_narrowing(parent_c, c).map_err(|e| match e {
            AttenuationError::DelegationForbidden => D::DelegationForbidden,
            _ => D::InvalidNarrowing,
        })?;
        holder = &block.holder;
        parent_sig = &block.signature;
        parent_kind = block.kind;
        parent_c = c;
    }
    let tip_kind = parent_kind;
    let tip_subject = raw.blocks.last().map_or(&raw.root.subject, |b| &b.subject);
    let tip_c = parent_c;
    let chain_id = {
        use sha2::{Digest, Sha256};
        let id: [u8; 32] = Sha256::digest(&raw.root.body).into();
        id
    };
    let block_ids: Vec<[u8; 32]> = {
        use sha2::{Digest, Sha256};
        raw.blocks
            .iter()
            .map(|b| Sha256::digest(b.signature).into())
            .collect()
    };
    debug_assert!(block_ids.len() <= MAX_CHAIN_DEPTH);

    // The first chain element that is single use, as (key, nbf, exp). `uses` never widens, so an element is single use
    // exactly when the tip is.
    let first_single_use: Option<([u8; 32], u64, u64)> = if root_c.uses == Uses::Once {
        Some((chain_id, root_c.nbf, root_c.exp))
    } else {
        block_cs
            .iter()
            .zip(&block_ids)
            .find(|(c, _)| c.uses == Uses::Once)
            .map(|(c, id)| (*id, c.nbf, c.exp))
    };

    // 6. Revocation policy: a required argument. A floor must be fresh; without one, every element must be short.
    match ctx.policy {
        RevocationPolicy::NoRevocation(n) => {
            let long = std::iter::once(&root_c)
                .chain(&block_cs)
                .any(|c| c.exp.saturating_sub(c.nbf) > n.max_lifetime_secs);
            if long {
                return Err(D::RevocationRequired);
            }
        }
        RevocationPolicy::Floor { floor, reach } => {
            let max_age = if reach == Reach::AtHome && req.loc <= Locality::Home {
                MAX_AGE_HOME_SECS
            } else {
                MAX_AGE_AWAY_SECS
            };
            if !floor.is_fresh(ctx.anchors, ctx.now_unix, max_age, ctx.clock_skew_secs) {
                return Err(D::StaleFloor);
            }
            if floor.is_chain_revoked(&chain_id)
                || block_ids.iter().any(|b| floor.is_block_revoked(b))
            {
                return Err(D::RevokedChain);
            }
            // Every principal the token carries: the subject of each element, the person acted for (`obo`) and the
            // audience (`aud`) of each element, and the presenter.
            let carried = std::iter::once(&root_c)
                .chain(&block_cs)
                .flat_map(|c| c.obo.iter().chain(c.aud.iter()));
            let held = std::iter::once(&raw.root.subject)
                .chain(raw.blocks.iter().map(|b| &b.subject))
                .chain(carried)
                .chain(std::iter::once(&req.presenter));
            if held.into_iter().any(|p| floor.is_principal_revoked(p)) {
                return Err(D::RevokedPrincipal);
            }
        }
    }

    // 7. Possession of the final key, then the presenter must be the final subject.
    let holder_key = match proof {
        Possession::Pop(p) => {
            let in_window = ctx.now_unix.abs_diff(p.ts) <= ctx.clock_skew_secs;
            let ok = p.chain_id == chain_id
                && p.aud == req.aud
                && p.request_digest == req.request_digest
                && in_window
                && p.signed_by(holder);
            if !ok {
                return Err(D::PopInvalid);
            }
            AuthenticatedKey::new(*holder)
        }
        Possession::Channel(c) => {
            if !c.holds(holder, &chain_id, &req.aud) {
                return Err(D::PopInvalid);
            }
            AuthenticatedKey::new(*holder)
        }
        #[cfg(feature = "trusted-transport")]
        Possession::TrustedTransport(k) => {
            if k.as_bytes() != holder {
                return Err(D::PopInvalid);
            }
            AuthenticatedKey::new(*holder)
        }
    };
    if &req.presenter != tip_subject {
        return Err(D::SubjectMismatch);
    }

    // 8. The request against the tip.
    if let Some(aud) = &tip_c.aud {
        if &req.aud != aud {
            return Err(D::AudienceMismatch);
        }
    }
    // Valid while now < exp + skew and now + skew > nbf (symmetric, strict).
    if ctx.now_unix >= tip_c.exp.saturating_add(ctx.clock_skew_secs) {
        return Err(D::Expired);
    }
    if ctx.now_unix.saturating_add(ctx.clock_skew_secs) <= tip_c.nbf {
        return Err(D::NotYetValid);
    }
    if !tip_c.res.iter().any(|r| r.covers(&req.resource)) {
        return Err(D::ResourceDenied);
    }
    if !tip_c.ops.contains(&req.op) {
        return Err(D::OpDenied);
    }
    if req.loc > tip_c.loc || req.loc > req.resource.locality_ceiling() {
        return Err(D::LocalityDenied);
    }
    if req.spend_micros > tip_c.spend_micros {
        return Err(D::BudgetExceeded);
    }

    // 9. Consent and session. An operation the namespace marks consent-required accepts only a consent tip, and a
    // consent tip accepts only such an operation. The consent is for one exact act, and a session-bound token
    // is only good while its session is live.
    let consent_op = req.resource.namespace().consent_required(req.op);
    match (tip_kind, consent_op) {
        (TokenKind::Consent, true) => {}
        (TokenKind::Consent, false) => return Err(D::KindMismatch),
        (_, true) => return Err(D::ConsentRequired),
        (TokenKind::Grant, false) => {}
        (_, false) => return Err(D::KindMismatch),
    }
    if tip_c.bind.is_some() && tip_c.bind != req.act {
        return Err(D::BindMismatch);
    }
    if let Some(sess) = &tip_c.sess {
        if !ctx.sessions.is_some_and(|s| s.is_live(sess)) {
            return Err(D::SessionEnded);
        }
    }

    // 10. Single use, last, so that a failed attempt never uses anything up. A spent set that cannot vouch for what an
    // earlier process spent refuses, before it remembers anything, whatever could have been presented before the set
    // began. The earlier process may have run with any skew up to the largest one, whatever this one uses, and it
    // accepted a token or a proof that long before it started: so that is a single-use token whose first single-use
    // link has `nbf < since + MAX_CLOCK_SKEW_SECS`, and a proof of possession with `ts < since + MAX_CLOCK_SKEW_SECS`.
    if let Some(since) = spent.remembers_since() {
        let horizon = since.saturating_add(MAX_CLOCK_SKEW_SECS);
        if first_single_use.is_some_and(|(_, nbf, _)| nbf < horizon) {
            return Err(D::ConsentReplayed);
        }
        if matches!(proof, Possession::Pop(p) if p.ts < horizon) {
            return Err(D::PopInvalid);
        }
    }
    if let Possession::Pop(p) = proof {
        let until = p.ts.saturating_add(ctx.clock_skew_secs);
        let key = SpentKey::Pop {
            chain_id,
            nonce: p.nonce,
        };
        match spent.insert_if_absent(key, until) {
            Ok(true) => {}
            _ => return Err(D::PopInvalid),
        }
    }
    // A single-use token (a consent always is) is spent once, however it was delegated: the entry belongs to the
    // first element of the chain that carries `uses = once` (the root's chain id, or that block's id), so every
    // descendant of that element shares one use. It is kept until that element, the longest-lived of them, has
    // expired.
    if let Some((block_id, _, exp)) = first_single_use {
        let until = exp.saturating_add(ctx.clock_skew_secs);
        match spent.insert_if_absent(SpentKey::Consent { block_id }, until) {
            Ok(true) => {}
            _ => return Err(D::ConsentReplayed),
        }
    }

    Ok(VerifiedGrant {
        chain_id,
        block_ids,
        kind: tip_kind,
        subject: tip_subject.clone(),
        holder: holder_key,
        constraints: tip_c.clone(),
        depth: raw.blocks.len(),
        // A consent can only follow the consent-issuer root, so that root's subject is the issuing device.
        consent_issuer: (tip_kind == TokenKind::Consent).then(|| raw.root.subject.clone()),
        obo: tip_c.obo.clone(),
        bind: tip_c.bind,
        presence: tip_c.presence,
        steward_serial: cert.serial(),
        floor_seq: ctx.floor().map(RevocationFloor::seq),
    })
}
