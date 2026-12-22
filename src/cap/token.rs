//! Capability tokens (format version 2): a steward-signed [`RootGrant`] plus a chain of [`Block`]s, each signed by
//! the previous holder and each narrowing its parent on every axis.
//!
//! A token has a `kind`. A `grant` is machine authority and may be attenuated into further grants. A
//! `consent-issuer` names a device that may attest human consent; its only legal child is one `consent` block,
//! signed by that device under its own domain, which is always the tip, never delegates, lives at most five minutes
//! and carries the audience, the digest of the exact act and the presence class.
//!
//! **Only the issuing device can present a consent.** A consent block's subject and holder are the issuing
//! device's own, so the proof of possession (or channel proof) that goes with it must be signed by that device's key
//! and the request's presenter must be that device's principal. A service that merely relays a person's approval
//! cannot present it.
//!
//! Every signature covers `DOMAIN ‖ canonical CBOR of the body` and is checked with `verify_strict`.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::anchor::{sign_key_ok, StewardCert};
use super::cbor::{self, CborError, Fields, Value};
use super::domains::{ACT_V2, BLOCK_V2, CONSENT_V2, ROOT_V2};
use super::principal::RealmPrincipal;
use super::resource::{Namespace, Op, Resource, ResourceError, ScopeId};
use super::verify::DenialReason;

/// Maximum number of blocks in a chain.
pub const MAX_CHAIN_DEPTH: usize = 16;
/// Longest life of a delegated block: 24 hours.
pub const MAX_DELEGATED_TTL_SECS: u64 = 86_400;
/// Longest life of a root grant: 30 days.
pub const MAX_ROOT_TTL_SECS: u64 = 2_592_000;
/// Longest life of a consent block: five minutes.
pub const MAX_CONSENT_TTL_SECS: u64 = 300;
/// Most resources one element may name.
const MAX_RESOURCES: usize = 64;

pub type Sig = [u8; 64];
pub type Pubkey = [u8; 32];

/// What a token (or one block of it) is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenKind {
    /// Machine authority, delegable while `max_d > 0`.
    Grant,
    /// Names a device that may attest human consent.
    ConsentIssuer,
    /// The human consent receipt: single use, never delegable.
    Consent,
}

impl TokenKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenKind::Grant => "grant",
            TokenKind::ConsentIssuer => "consent-issuer",
            TokenKind::Consent => "consent",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "grant" => Some(TokenKind::Grant),
            "consent-issuer" => Some(TokenKind::ConsentIssuer),
            "consent" => Some(TokenKind::Consent),
            _ => None,
        }
    }

    fn block_domain(self) -> &'static [u8] {
        match self {
            TokenKind::Consent => CONSENT_V2,
            _ => BLOCK_V2,
        }
    }
}

/// How often a token may be presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Uses {
    Many = 0,
    /// Single use: a spent set remembers it.
    Once = 1,
}

/// How a person gave consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Presence {
    /// On the device's own secure display.
    SecureUi = 0,
    /// At the node's own console.
    LocalConsole = 1,
}

/// Reach of a request. Ordered `Device < Home < Remote < Peer`; a constraint of `Home` permits `Device` and `Home`
/// requests. `Peer` (a foreign realm) is reserved: no token may carry it yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Locality {
    Device = 0,
    Home = 1,
    Remote = 2,
    Peer = 3,
}

impl Locality {
    fn from_u64(n: u64) -> Result<Self, String> {
        match n {
            0 => Ok(Self::Device),
            1 => Ok(Self::Home),
            2 => Ok(Self::Remote),
            _ => Err("unknown locality".into()),
        }
    }
}

/// The digest of the exact act a consent is for: `SHA-256(act-domain ‖ len(ns) ‖ ns ‖ act)`. The namespace is part
/// of the input, so the same act bytes in two namespaces give two digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ActDigest(pub [u8; 32]);

impl ActDigest {
    /// `act` is the canonical encoding of the act tuple the enforcer builds from its own state.
    pub fn compute(ns: Namespace, act: &[u8]) -> Self {
        let name = ns.name().as_bytes();
        let mut h = Sha256::new();
        h.update(ACT_V2);
        h.update([name.len() as u8]);
        h.update(name);
        h.update(act);
        ActDigest(h.finalize().into())
    }
}

/// A session a token is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 16]);

/// The caveats carried by a grant or block. `Default` is deny-all and non-delegable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraints {
    /// What the token covers. Never empty; never shorter than a namespace's minimum depth.
    pub res: Vec<Resource>,
    /// What may be done to it. Every op must be allowed in every resource's namespace.
    pub ops: BTreeSet<Op>,
    pub loc: Locality,
    /// Exact integer micro-USD.
    pub spend_micros: u64,
    pub nbf: u64,
    pub exp: u64,
    /// Remaining re-delegation steps.
    pub max_d: u8,
    /// The service that must be the enforcer. Required on a consent.
    pub aud: Option<RealmPrincipal>,
    /// Digest of the exact act. Required on a consent; once set it is copied unchanged.
    pub bind: Option<ActDigest>,
    pub uses: Uses,
    /// Session binding; once set it is copied unchanged.
    pub sess: Option<SessionId>,
    /// Consent only.
    pub presence: Option<Presence>,
    /// The person on whose behalf; once set it is copied unchanged.
    pub obo: Option<RealmPrincipal>,
}

impl Default for Constraints {
    fn default() -> Self {
        Self {
            res: Vec::new(),
            ops: BTreeSet::new(),
            loc: Locality::Device,
            spend_micros: 0,
            nbf: 0,
            exp: 0,
            max_d: 0,
            aud: None,
            bind: None,
            uses: Uses::Many,
            sess: None,
            presence: None,
            obo: None,
        }
    }
}

// ------------------------------------------------------------------------------------------------ errors

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AttenuationError {
    #[error("constraints invalid: {0}")]
    InvalidConstraints(String),
    #[error("resource set widened")]
    WidenedResources,
    #[error("operation added")]
    AddedOps,
    #[error("locality raised")]
    RaisedLocality,
    #[error("spend cap raised")]
    RaisedSpend,
    #[error("expiry extended")]
    ExtendedExpiry,
    #[error("not_before moved earlier")]
    EarlierNotBefore,
    #[error("audience widened or changed")]
    WidenedAudience,
    #[error("act digest, session or on-behalf-of changed or dropped")]
    ChangedBinding,
    #[error("single use widened back to many")]
    WidenedUses,
    #[error("delegated lifetime exceeds 86400s")]
    TtlTooLong,
    #[error("parent does not permit further delegation")]
    DelegationForbidden,
    #[error("max_d must be strictly below the parent's")]
    DepthNotDecreased,
    #[error("chain would exceed 16 blocks")]
    ChainTooDeep,
    #[error("signing key is not the current holder")]
    NotHolder,
    #[error("signing key is not the certificate's steward key")]
    NotSteward,
    #[error("holder key is not a canonical, non-small-order Ed25519 public key")]
    BadHolderKey,
    #[error("subject is outside the token's realm")]
    SubjectRealmMismatch,
    #[error("this token kind cannot take that step")]
    KindMismatch,
    #[error("encoded token would exceed 65536 bytes")]
    TooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TokenDecodeError {
    #[error("cbor: {0}")]
    Cbor(String),
    #[error("token has more than 16 blocks")]
    TooManyBlocks,
    #[error("malformed token: {0}")]
    Malformed(String),
}

impl From<CborError> for TokenDecodeError {
    fn from(e: CborError) -> Self {
        TokenDecodeError::Cbor(e.to_string())
    }
}

// ------------------------------------------------------------------------------------------------ shape

/// Resource-parse failures keep their identity; every other shape failure is `Malformed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShapeError {
    UnknownNamespace,
    BelowMinDepth,
    Malformed(String),
}

impl ShapeError {
    pub(crate) fn reason(&self) -> DenialReason {
        match self {
            ShapeError::UnknownNamespace => DenialReason::UnknownNamespace,
            ShapeError::BelowMinDepth => DenialReason::BelowMinDepth,
            ShapeError::Malformed(_) => DenialReason::MalformedToken,
        }
    }
}

fn bad<T>(m: &str) -> Result<T, ShapeError> {
    Err(ShapeError::Malformed(m.to_owned()))
}

impl From<ResourceError> for ShapeError {
    fn from(e: ResourceError) -> Self {
        match e {
            ResourceError::UnknownNamespace => ShapeError::UnknownNamespace,
            ResourceError::BelowMinDepth => ShapeError::BelowMinDepth,
            _ => ShapeError::Malformed("resource is not canonical".into()),
        }
    }
}

/// Everything a verifier denies on shape, applied identically when minting and when decoding. `kind` is the kind of
/// the element carrying `c`; `is_root` says whether it is the root grant.
pub(crate) fn check_shape(
    kind: TokenKind,
    is_root: bool,
    c: &Constraints,
) -> Result<(), ShapeError> {
    if c.res.is_empty() || c.res.len() > MAX_RESOURCES {
        return bad("between 1 and 64 resources are required");
    }
    if !c.res.windows(2).all(|w| w[0].as_str() < w[1].as_str()) {
        return bad("resources must be sorted and unique");
    }
    if c.ops.is_empty() {
        return bad("at least one operation is required");
    }
    for r in &c.res {
        if r.depth() < r.min_depth_for(kind) {
            return Err(ShapeError::BelowMinDepth);
        }
        if c.ops.iter().any(|op| !r.namespace().allows(*op)) {
            return bad("an operation is outside a resource's namespace");
        }
        if let (Some(obo), Some(ScopeId::Person(pid))) = (&c.obo, r.scope()) {
            if r.namespace() == Namespace::Store
                && (obo.kind() != super::principal::PrincipalKind::User || obo.id() != pid)
            {
                return bad("on-behalf-of must be user:<pid> for a person: scope");
            }
        }
    }
    if c.loc > Locality::Remote {
        return bad("peer locality is reserved");
    }
    if c.exp < c.nbf {
        return bad("exp precedes nbf");
    }
    let ttl = c.exp - c.nbf;
    match kind {
        TokenKind::Consent => {
            if is_root {
                return bad("a consent cannot be a root grant");
            }
            if c.max_d != 0 || c.uses != Uses::Once {
                return bad("a consent is single use and never delegates");
            }
            if ttl > MAX_CONSENT_TTL_SECS {
                return bad("a consent lives at most 300 seconds");
            }
            if c.aud.is_none() || c.bind.is_none() || c.presence.is_none() {
                return bad("a consent needs aud, bind and presence");
            }
        }
        _ => {
            if c.presence.is_some() {
                return bad("presence belongs to a consent");
            }
            if is_root && ttl > MAX_ROOT_TTL_SECS {
                return bad("a root grant lives at most 30 days");
            }
        }
    }
    Ok(())
}

/// Does the locality fit under every resource's ceiling? (Minting refuses; the verifier denies the request.)
fn ceiling_ok(c: &Constraints) -> bool {
    c.res.iter().all(|r| c.loc <= r.locality_ceiling())
}

/// Monotonic narrowing: is `child` no broader than `parent` on every axis? Shared by `attenuate()` (before signing)
/// and the verifier (every hop). Kind transitions are checked by the caller.
pub fn check_narrowing(parent: &Constraints, child: &Constraints) -> Result<(), AttenuationError> {
    use AttenuationError as E;
    if parent.max_d == 0 {
        return Err(E::DelegationForbidden);
    }
    if !child
        .res
        .iter()
        .all(|c| parent.res.iter().any(|p| p.covers(c)))
    {
        return Err(E::WidenedResources);
    }
    if !child.ops.is_subset(&parent.ops) {
        return Err(E::AddedOps);
    }
    if child.loc > parent.loc {
        return Err(E::RaisedLocality);
    }
    if child.spend_micros > parent.spend_micros {
        return Err(E::RaisedSpend);
    }
    if child.exp > parent.exp {
        return Err(E::ExtendedExpiry);
    }
    if child.nbf < parent.nbf {
        return Err(E::EarlierNotBefore);
    }
    if parent.aud.is_some() && child.aud != parent.aud {
        return Err(E::WidenedAudience);
    }
    if (parent.bind.is_some() && child.bind != parent.bind)
        || (parent.sess.is_some() && child.sess != parent.sess)
        || (parent.obo.is_some() && child.obo != parent.obo)
    {
        return Err(E::ChangedBinding);
    }
    if parent.uses == Uses::Once && child.uses != Uses::Once {
        return Err(E::WidenedUses);
    }
    if child.max_d >= parent.max_d {
        return Err(E::DepthNotDecreased);
    }
    if child.exp.saturating_sub(child.nbf) > MAX_DELEGATED_TTL_SECS {
        return Err(E::TtlTooLong);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------ wire

impl Constraints {
    fn to_value(&self) -> Value {
        let texts = |it: Vec<String>| Value::Array(it.into_iter().map(Value::Text).collect());
        let mut ops: Vec<&str> = self.ops.iter().map(|o| o.as_str()).collect();
        ops.sort_unstable();
        let mut m = vec![
            (
                "res".to_owned(),
                texts(self.res.iter().map(|r| r.as_str().to_owned()).collect()),
            ),
            (
                "ops".to_owned(),
                texts(ops.into_iter().map(str::to_owned).collect()),
            ),
            ("loc".to_owned(), Value::Uint(self.loc as u64)),
            ("spend".to_owned(), Value::Uint(self.spend_micros)),
            ("nbf".to_owned(), Value::Uint(self.nbf)),
            ("exp".to_owned(), Value::Uint(self.exp)),
            ("max_d".to_owned(), Value::Uint(u64::from(self.max_d))),
            ("uses".to_owned(), Value::Uint(self.uses as u64)),
        ];
        if let Some(a) = &self.aud {
            m.push(("aud".to_owned(), Value::Text(a.to_string())));
        }
        if let Some(b) = &self.bind {
            m.push(("bind".to_owned(), Value::Bytes(b.0.to_vec())));
        }
        if let Some(s) = &self.sess {
            m.push(("sess".to_owned(), Value::Bytes(s.0.to_vec())));
        }
        if let Some(p) = self.presence {
            m.push(("presence".to_owned(), Value::Uint(p as u64)));
        }
        if let Some(o) = &self.obo {
            m.push(("obo".to_owned(), Value::Text(o.to_string())));
        }
        Value::Map(m)
    }
}

/// Constraints as they come off the wire: everything parsed except the resource strings, which stay text until the
/// verifier reaches the step that parses them (so its denial reasons stay distinct).
#[derive(Debug, Clone)]
pub(crate) struct RawConstraints {
    res: Vec<String>,
    c: Constraints,
}

impl RawConstraints {
    fn from_value(v: Value) -> Result<Self, String> {
        let mut f = Fields::new(v)?;
        let texts = |v: Value| -> Result<Vec<String>, String> {
            v.into_array()?.into_iter().map(Value::into_text).collect()
        };
        let res = texts(f.req("res")?)?;
        if res.len() > MAX_RESOURCES || !res.windows(2).all(|w| w[0] < w[1]) {
            return Err("resources must be at most 64, sorted and unique".into());
        }
        let op_names = texts(f.req("ops")?)?;
        if !op_names.windows(2).all(|w| w[0] < w[1]) {
            return Err("operations must be sorted and unique".into());
        }
        let ops = op_names
            .iter()
            .map(|n| {
                n.parse::<Op>()
                    .map_err(|_| format!("unknown operation {n:?}"))
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        let loc = Locality::from_u64(f.req("loc")?.into_uint()?)?;
        let spend_micros = f.req("spend")?.into_uint()?;
        let nbf = f.req("nbf")?.into_uint()?;
        let exp = f.req("exp")?.into_uint()?;
        let max_d = u8::try_from(f.req("max_d")?.into_uint()?)
            .map_err(|_| "max_d out of range".to_owned())?;
        let uses = match f.req("uses")?.into_uint()? {
            0 => Uses::Many,
            1 => Uses::Once,
            _ => return Err("unknown uses".into()),
        };
        let principal = |v: Value| -> Result<RealmPrincipal, String> {
            RealmPrincipal::parse(&v.into_text()?).map_err(|e| e.to_string())
        };
        let aud = f.opt("aud").map(principal).transpose()?;
        let obo = f.opt("obo").map(principal).transpose()?;
        let bind = f
            .opt("bind")
            .map(|v| v.into_bytes_n::<32>().map(ActDigest))
            .transpose()?;
        let sess = f
            .opt("sess")
            .map(|v| v.into_bytes_n::<16>().map(SessionId))
            .transpose()?;
        let presence = match f.opt("presence").map(Value::into_uint).transpose()? {
            None => None,
            Some(0) => Some(Presence::SecureUi),
            Some(1) => Some(Presence::LocalConsole),
            Some(_) => return Err("unknown presence".into()),
        };
        f.finish()?;
        Ok(Self {
            res,
            c: Constraints {
                res: Vec::new(),
                ops,
                loc,
                spend_micros,
                nbf,
                exp,
                max_d,
                aud,
                bind,
                uses,
                sess,
                presence,
                obo,
            },
        })
    }

    /// Parse the resources and run the shape rules for an element of `kind`.
    pub(crate) fn typed(&self, kind: TokenKind, is_root: bool) -> Result<Constraints, ShapeError> {
        let mut c = self.c.clone();
        c.res = self
            .res
            .iter()
            .map(|s| Resource::parse(s))
            .collect::<Result<Vec<_>, _>>()?;
        check_shape(kind, is_root, &c)?;
        Ok(c)
    }

    pub(crate) fn aud(&self) -> Option<&RealmPrincipal> {
        self.c.aud.as_ref()
    }

    pub(crate) fn obo(&self) -> Option<&RealmPrincipal> {
        self.c.obo.as_ref()
    }
}

pub(crate) struct RawRoot {
    pub(crate) body: Vec<u8>,
    pub(crate) signature: Sig,
    pub(crate) kind: TokenKind,
    pub(crate) realm: Pubkey,
    pub(crate) nonce: [u8; 16],
    pub(crate) cert: Vec<u8>,
    pub(crate) subject: RealmPrincipal,
    pub(crate) holder: Pubkey,
    pub(crate) c: RawConstraints,
}

pub(crate) struct RawBlock {
    pub(crate) body: Vec<u8>,
    pub(crate) signature: Sig,
    pub(crate) kind: TokenKind,
    pub(crate) parent: Sig,
    pub(crate) subject: RealmPrincipal,
    pub(crate) holder: Pubkey,
    pub(crate) c: RawConstraints,
}

/// A token decoded as far as the wire format goes: structure, types and ranges are checked, signatures and
/// resource meaning are not.
pub(crate) struct RawToken {
    pub(crate) root: RawRoot,
    pub(crate) blocks: Vec<RawBlock>,
}

fn principal_of(v: Value) -> Result<RealmPrincipal, String> {
    RealmPrincipal::parse(&v.into_text()?).map_err(|e| e.to_string())
}

fn signed_pair(v: Value) -> Result<(Vec<u8>, Sig), String> {
    let mut f = Fields::new(v)?;
    let body = f.req("body")?.into_bytes()?;
    let sig = f.req("sig")?.into_bytes_n::<64>()?;
    f.finish()?;
    Ok((body, sig))
}

fn version_2(f: &mut Fields) -> Result<(), String> {
    match f.req("v")?.into_uint()? {
        2 => Ok(()),
        _ => Err("unsupported token version".into()),
    }
}

impl RawToken {
    /// Strict decode. A chain of more than 16 blocks is reported as such before any block is parsed.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, TokenDecodeError> {
        let mal = TokenDecodeError::Malformed;
        let mut f = Fields::new(cbor::decode(bytes)?).map_err(mal)?;
        version_2(&mut f).map_err(TokenDecodeError::Malformed)?;
        let root_pair = f.req("root").map_err(TokenDecodeError::Malformed)?;
        let blocks = f
            .req("blocks")
            .and_then(Value::into_array)
            .map_err(TokenDecodeError::Malformed)?;
        f.finish().map_err(TokenDecodeError::Malformed)?;
        if blocks.len() > MAX_CHAIN_DEPTH {
            return Err(TokenDecodeError::TooManyBlocks);
        }
        let root = Self::root(root_pair).map_err(TokenDecodeError::Malformed)?;
        let blocks = blocks
            .into_iter()
            .map(|b| Self::block(b).map_err(TokenDecodeError::Malformed))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { root, blocks })
    }

    fn root(v: Value) -> Result<RawRoot, String> {
        let (body, signature) = signed_pair(v)?;
        let mut f = Fields::new(cbor::decode(&body).map_err(|e| e.to_string())?)?;
        version_2(&mut f)?;
        let kind = TokenKind::parse(&f.req("kind")?.into_text()?).ok_or("unknown kind")?;
        if kind == TokenKind::Consent {
            return Err("a consent cannot be a root grant".into());
        }
        let root = RawRoot {
            kind,
            realm: f.req("realm")?.into_bytes_n()?,
            nonce: f.req("nonce")?.into_bytes_n()?,
            cert: f.req("cert")?.into_bytes()?,
            subject: principal_of(f.req("subject")?)?,
            holder: f.req("holder")?.into_bytes_n()?,
            c: RawConstraints::from_value(f.req("c")?)?,
            body: Vec::new(),
            signature,
        };
        f.finish()?;
        Ok(RawRoot { body, ..root })
    }

    fn block(v: Value) -> Result<RawBlock, String> {
        let (body, signature) = signed_pair(v)?;
        let mut f = Fields::new(cbor::decode(&body).map_err(|e| e.to_string())?)?;
        version_2(&mut f)?;
        let block = RawBlock {
            kind: TokenKind::parse(&f.req("kind")?.into_text()?).ok_or("unknown kind")?,
            parent: f.req("parent")?.into_bytes_n()?,
            subject: principal_of(f.req("subject")?)?,
            holder: f.req("holder")?.into_bytes_n()?,
            c: RawConstraints::from_value(f.req("c")?)?,
            body: Vec::new(),
            signature,
        };
        f.finish()?;
        Ok(RawBlock { body, ..block })
    }
}

// ------------------------------------------------------------------------------------------------ tokens

/// The initial grant, signed by the steward key named in its certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGrant {
    realm: Pubkey,
    kind: TokenKind,
    nonce: [u8; 16],
    cert: StewardCert,
    subject: RealmPrincipal,
    holder: Pubkey,
    constraints: Constraints,
    signature: Sig,
}

impl RootGrant {
    /// The realm id this grant is for.
    pub fn realm(&self) -> &Pubkey {
        &self.realm
    }
    pub fn kind(&self) -> TokenKind {
        self.kind
    }
    pub fn nonce(&self) -> &[u8; 16] {
        &self.nonce
    }
    pub fn cert(&self) -> &StewardCert {
        &self.cert
    }
    pub fn subject(&self) -> &RealmPrincipal {
        &self.subject
    }
    /// The key that signs the next block.
    pub fn holder(&self) -> &Pubkey {
        &self.holder
    }
    pub fn constraints(&self) -> &Constraints {
        &self.constraints
    }
    pub fn signature(&self) -> &Sig {
        &self.signature
    }

    fn body_value(&self) -> Value {
        Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("kind".into(), Value::Text(self.kind.as_str().into())),
            ("realm".into(), Value::Bytes(self.realm.to_vec())),
            ("nonce".into(), Value::Bytes(self.nonce.to_vec())),
            ("cert".into(), Value::Bytes(self.cert.to_bytes())),
            ("subject".into(), Value::Text(self.subject.to_string())),
            ("holder".into(), Value::Bytes(self.holder.to_vec())),
            ("c".into(), self.constraints.to_value()),
        ])
    }

    fn body_bytes(&self) -> Vec<u8> {
        cbor::encode(&self.body_value()).expect("a constructed root grant fits the size limit")
    }

    fn try_value(&self) -> Result<Value, CborError> {
        Ok(Value::Map(vec![
            (
                "body".into(),
                Value::Bytes(cbor::encode(&self.body_value())?),
            ),
            ("sig".into(), Value::Bytes(self.signature.to_vec())),
        ]))
    }

    fn to_value(&self) -> Value {
        self.try_value()
            .expect("a constructed root grant fits the size limit")
    }
}

/// One attenuation step, signed by the previous holder (a consent block by the consent-issuing device).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    kind: TokenKind,
    parent: Sig,
    subject: RealmPrincipal,
    holder: Pubkey,
    constraints: Constraints,
    signature: Sig,
}

impl Block {
    pub fn kind(&self) -> TokenKind {
        self.kind
    }
    /// Signature of the previous element.
    pub fn parent(&self) -> &Sig {
        &self.parent
    }
    pub fn subject(&self) -> &RealmPrincipal {
        &self.subject
    }
    pub fn holder(&self) -> &Pubkey {
        &self.holder
    }
    pub fn constraints(&self) -> &Constraints {
        &self.constraints
    }
    pub fn signature(&self) -> &Sig {
        &self.signature
    }

    fn try_body(&self) -> Result<Vec<u8>, CborError> {
        cbor::encode(&Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("kind".into(), Value::Text(self.kind.as_str().into())),
            ("parent".into(), Value::Bytes(self.parent.to_vec())),
            ("subject".into(), Value::Text(self.subject.to_string())),
            ("holder".into(), Value::Bytes(self.holder.to_vec())),
            ("c".into(), self.constraints.to_value()),
        ]))
    }

    fn body_bytes(&self) -> Vec<u8> {
        self.try_body()
            .expect("a constructed block fits the size limit")
    }

    fn try_value(&self) -> Result<Value, CborError> {
        Ok(Value::Map(vec![
            ("body".into(), Value::Bytes(self.try_body()?)),
            ("sig".into(), Value::Bytes(self.signature.to_vec())),
        ]))
    }

    fn to_value(&self) -> Value {
        self.try_value()
            .expect("a constructed block fits the size limit")
    }

    fn sign(
        signer: &SigningKey,
        kind: TokenKind,
        parent: Sig,
        subject: RealmPrincipal,
        holder: Pubkey,
        constraints: Constraints,
    ) -> Self {
        Self::sign_under(
            signer,
            kind.block_domain(),
            kind,
            parent,
            subject,
            holder,
            constraints,
        )
    }

    fn sign_under(
        signer: &SigningKey,
        domain: &[u8],
        kind: TokenKind,
        parent: Sig,
        subject: RealmPrincipal,
        holder: Pubkey,
        constraints: Constraints,
    ) -> Self {
        let mut b = Self {
            kind,
            parent,
            subject,
            holder,
            constraints,
            signature: [0; 64],
        };
        b.signature = signer
            .sign(&signed_message(domain, &b.body_bytes()))
            .to_bytes();
        b
    }
}

fn signed_message(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + body.len());
    m.extend_from_slice(domain);
    m.extend_from_slice(body);
    m
}

/// Current tip of a chain.
pub struct Tip<'a> {
    pub kind: TokenKind,
    pub subject: &'a RealmPrincipal,
    pub holder: &'a Pubkey,
    pub constraints: &'a Constraints,
    pub signature: &'a Sig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityToken {
    root_grant: RootGrant,
    chain: Vec<Block>,
}

impl CapabilityToken {
    /// Mint a root grant signed by the steward key of `cert`.
    ///
    /// Refuses everything the verifier would deny on shape: a root over 30 days, a resource below its namespace's
    /// minimum depth (not constructible), an operation outside a namespace, a locality above a resource's ceiling,
    /// an on-behalf-of that does not match a `person:` scope, a reserved principal kind (not constructible).
    /// `nonce` comes from the caller (this crate has no random source); reusing one gives a colliding chain id.
    pub fn mint_root(
        steward: &SigningKey,
        cert: &StewardCert,
        kind: TokenKind,
        nonce: [u8; 16],
        subject: RealmPrincipal,
        holder: Pubkey,
        mut constraints: Constraints,
    ) -> Result<Self, AttenuationError> {
        use AttenuationError as E;
        if kind == TokenKind::Consent {
            return Err(E::KindMismatch);
        }
        if steward.verifying_key().to_bytes() != *cert.signing_key() {
            return Err(E::NotSteward);
        }
        if !sign_key_ok(&holder) {
            return Err(E::BadHolderKey);
        }
        let realm = *cert.realm();
        realm_check(&realm, &subject, &constraints)?;
        constraints.res.sort();
        constraints.res.dedup();
        check_shape(kind, true, &constraints).map_err(|e| E::InvalidConstraints(shape_text(e)))?;
        if !ceiling_ok(&constraints) {
            return Err(E::InvalidConstraints(
                "locality exceeds a resource's ceiling".into(),
            ));
        }
        let mut g = RootGrant {
            realm,
            kind,
            nonce,
            cert: cert.clone(),
            subject,
            holder,
            constraints,
            signature: [0; 64],
        };
        let body = cbor::encode(&g.body_value()).map_err(|_| E::TooLarge)?;
        g.signature = steward.sign(&signed_message(ROOT_V2, &body)).to_bytes();
        let t = Self {
            root_grant: g,
            chain: Vec::new(),
        };
        t.fit()
    }

    /// Derive a strictly narrower grant for `subject`/`new_holder`. Narrowing is checked **before** signing.
    /// Only a `grant` can be attenuated; a `consent-issuer` takes [`CapabilityToken::consent`].
    pub fn attenuate(
        &self,
        holder: &SigningKey,
        subject: RealmPrincipal,
        new_holder: Pubkey,
        mut constraints: Constraints,
    ) -> Result<Self, AttenuationError> {
        use AttenuationError as E;
        if self.chain.len() >= MAX_CHAIN_DEPTH {
            return Err(E::ChainTooDeep);
        }
        let tip = self.tip();
        if tip.kind != TokenKind::Grant {
            return Err(E::KindMismatch);
        }
        if holder.verifying_key().to_bytes() != *tip.holder {
            return Err(E::NotHolder);
        }
        if !sign_key_ok(&new_holder) {
            return Err(E::BadHolderKey);
        }
        realm_check(&self.root_grant.realm, &subject, &constraints)?;
        constraints.res.sort();
        constraints.res.dedup();
        check_shape(TokenKind::Grant, false, &constraints)
            .map_err(|e| E::InvalidConstraints(shape_text(e)))?;
        if !ceiling_ok(&constraints) {
            return Err(E::InvalidConstraints(
                "locality exceeds a resource's ceiling".into(),
            ));
        }
        check_narrowing(tip.constraints, &constraints)?;
        let block = Block::sign(
            holder,
            TokenKind::Grant,
            *tip.signature,
            subject,
            new_holder,
            constraints,
        );
        let mut next = self.clone();
        next.chain.push(block);
        next.fit()
    }

    /// The consent receipt: the device holding this `consent-issuer` attests that a person consented to the act
    /// whose digest is `bind`, for the enforcer `aud`, on a `presence` surface, within `nbf..exp` (at most 300
    /// seconds). The block keeps the issuer's resources, operations, locality, spend and bindings, is single use,
    /// never delegates, and is signed under the consent domain.
    pub fn consent(
        &self,
        device: &SigningKey,
        aud: RealmPrincipal,
        bind: ActDigest,
        presence: Presence,
        nbf: u64,
        exp: u64,
    ) -> Result<Self, AttenuationError> {
        use AttenuationError as E;
        if self.chain.len() >= MAX_CHAIN_DEPTH {
            return Err(E::ChainTooDeep);
        }
        let tip = self.tip();
        if tip.kind != TokenKind::ConsentIssuer {
            return Err(E::KindMismatch);
        }
        if device.verifying_key().to_bytes() != *tip.holder {
            return Err(E::NotHolder);
        }
        let constraints = Constraints {
            nbf,
            exp,
            max_d: 0,
            uses: Uses::Once,
            aud: Some(aud),
            bind: Some(bind),
            presence: Some(presence),
            ..tip.constraints.clone()
        };
        realm_check(&self.root_grant.realm, tip.subject, &constraints)?;
        check_shape(TokenKind::Consent, false, &constraints)
            .map_err(|e| E::InvalidConstraints(shape_text(e)))?;
        check_narrowing(tip.constraints, &constraints)?;
        let block = Block::sign(
            device,
            TokenKind::Consent,
            *tip.signature,
            tip.subject.clone(),
            *tip.holder,
            constraints,
        );
        let mut next = self.clone();
        next.chain.push(block);
        next.fit()
    }

    fn fit(self) -> Result<Self, AttenuationError> {
        self.try_cbor().map_err(|_| AttenuationError::TooLarge)?;
        Ok(self)
    }

    fn try_cbor(&self) -> Result<Vec<u8>, CborError> {
        cbor::encode(&Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("root".into(), self.root_grant.try_value()?),
            (
                "blocks".into(),
                Value::Array(
                    self.chain
                        .iter()
                        .map(Block::try_value)
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            ),
        ]))
    }

    pub fn root_grant(&self) -> &RootGrant {
        &self.root_grant
    }

    pub fn chain(&self) -> &[Block] {
        &self.chain
    }

    pub fn tip(&self) -> Tip<'_> {
        match self.chain.last() {
            Some(b) => Tip {
                kind: b.kind,
                subject: &b.subject,
                holder: &b.holder,
                constraints: &b.constraints,
                signature: &b.signature,
            },
            None => Tip {
                kind: self.root_grant.kind,
                subject: &self.root_grant.subject,
                holder: &self.root_grant.holder,
                constraints: &self.root_grant.constraints,
                signature: &self.root_grant.signature,
            },
        }
    }

    /// `SHA-256` of the canonical root body (which carries the nonce and the certificate): it identifies the whole
    /// delegation tree for chain revocation.
    pub fn chain_id(&self) -> [u8; 32] {
        Sha256::digest(self.root_grant.body_bytes()).into()
    }

    /// `SHA-256` of each block's signature, in chain order, for revoking one sub-branch.
    pub fn block_ids(&self) -> Vec<[u8; 32]> {
        self.chain
            .iter()
            .map(|b| Sha256::digest(b.signature).into())
            .collect()
    }

    /// Canonical wire encoding.
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("root".into(), self.root_grant.to_value()),
            (
                "blocks".into(),
                Value::Array(self.chain.iter().map(Block::to_value).collect()),
            ),
        ]))
        .expect("a constructed token fits the size limit")
    }

    /// Strict decode of the canonical encoding, including the shape rules. It does not check any signature or
    /// certificate: that is the verifier's job.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, TokenDecodeError> {
        let raw = RawToken::decode(bytes)?;
        let mal = |e: ShapeError| TokenDecodeError::Malformed(shape_text(e));
        let cert = StewardCert::from_bytes(&raw.root.cert)
            .map_err(|e| TokenDecodeError::Malformed(e.to_string()))?;
        let root_grant = RootGrant {
            realm: raw.root.realm,
            kind: raw.root.kind,
            nonce: raw.root.nonce,
            cert,
            subject: raw.root.subject,
            holder: raw.root.holder,
            constraints: raw.root.c.typed(raw.root.kind, true).map_err(mal)?,
            signature: raw.root.signature,
        };
        let chain = raw
            .blocks
            .into_iter()
            .map(|b| {
                Ok(Block {
                    kind: b.kind,
                    parent: b.parent,
                    subject: b.subject,
                    holder: b.holder,
                    constraints: b.c.typed(b.kind, false).map_err(mal)?,
                    signature: b.signature,
                })
            })
            .collect::<Result<Vec<_>, TokenDecodeError>>()?;
        let t = Self { root_grant, chain };
        if t.to_cbor() != bytes {
            return Err(TokenDecodeError::Malformed("not in canonical form".into()));
        }
        Ok(t)
    }
}

fn shape_text(e: ShapeError) -> String {
    match e {
        ShapeError::UnknownNamespace => "unknown resource namespace".into(),
        ShapeError::BelowMinDepth => "resource below its minimum depth".into(),
        ShapeError::Malformed(m) => m,
    }
}

/// Every principal a new element names must belong to the token's realm.
fn realm_check(
    realm: &Pubkey,
    subject: &RealmPrincipal,
    c: &Constraints,
) -> Result<(), AttenuationError> {
    let ok = subject.belongs_to_realm(realm)
        && c.aud.as_ref().is_none_or(|a| a.belongs_to_realm(realm))
        && c.obo.as_ref().is_none_or(|o| o.belongs_to_realm(realm));
    if ok {
        Ok(())
    } else {
        Err(AttenuationError::SubjectRealmMismatch)
    }
}

pub(crate) fn verifying_key(pk: &Pubkey) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(pk).ok()
}

/// Check `sig` over `domain ‖ body` with `verify_strict`.
pub(crate) fn sig_ok(pk: &Pubkey, domain: &[u8], body: &[u8], sig: &Sig) -> bool {
    match verifying_key(pk) {
        Some(vk) => vk
            .verify_strict(&signed_message(domain, body), &Signature::from_bytes(sig))
            .is_ok(),
        None => false,
    }
}

impl TokenKind {
    pub(crate) fn domain_for_block(self) -> &'static [u8] {
        self.block_domain()
    }
}

#[cfg(test)]
impl CapabilityToken {
    /// Append a block signed by `signer` without any of `attenuate`'s checks.
    pub(crate) fn push_unchecked(
        &mut self,
        signer: &SigningKey,
        kind: TokenKind,
        subject: RealmPrincipal,
        holder: Pubkey,
        c: Constraints,
    ) {
        let parent = *self.tip().signature;
        self.chain
            .push(Block::sign(signer, kind, parent, subject, holder, c));
    }

    /// Append a block signed under `domain`, whatever its kind says.
    pub(crate) fn push_unchecked_under(
        &mut self,
        signer: &SigningKey,
        domain: &[u8],
        kind: TokenKind,
        subject: RealmPrincipal,
        holder: Pubkey,
        c: Constraints,
    ) {
        let parent = *self.tip().signature;
        self.chain.push(Block::sign_under(
            signer, domain, kind, parent, subject, holder, c,
        ));
    }

    pub(crate) fn root_mut(&mut self) -> &mut RootGrant {
        &mut self.root_grant
    }

    pub(crate) fn chain_mut(&mut self) -> &mut Vec<Block> {
        &mut self.chain
    }

    /// Append a block that points at `parent` instead of the tip's signature.
    pub(crate) fn push_unchecked_with_parent(
        &mut self,
        signer: &SigningKey,
        kind: TokenKind,
        parent: Sig,
        subject: RealmPrincipal,
        holder: Pubkey,
        c: Constraints,
    ) {
        self.chain
            .push(Block::sign(signer, kind, parent, subject, holder, c));
    }
}

#[cfg(test)]
impl RootGrant {
    pub(crate) fn constraints_mut(&mut self) -> &mut Constraints {
        &mut self.constraints
    }
    pub(crate) fn set_realm(&mut self, realm: Pubkey) {
        self.realm = realm;
    }
    pub(crate) fn set_subject(&mut self, subject: RealmPrincipal) {
        self.subject = subject;
    }
    /// Sign the (possibly edited) body again with `steward`.
    pub(crate) fn resign(&mut self, steward: &SigningKey) {
        self.signature = steward
            .sign(&signed_message(ROOT_V2, &self.body_bytes()))
            .to_bytes();
    }
}

#[cfg(test)]
impl Block {
    pub(crate) fn constraints_mut(&mut self) -> &mut Constraints {
        &mut self.constraints
    }
    pub(crate) fn set_parent(&mut self, parent: Sig) {
        self.parent = parent;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::anchor::{test_issue, test_realm_id};
    use crate::cap::domains::{BLOCK_V2, CONSENT_V2};
    use crate::cap::principal::PrincipalKind;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn a_consent_block_verifies_under_the_consent_domain_and_no_other() {
        let (realm, steward, device) = (key(1), key(2), key(3));
        let pk = |k: &SigningKey| k.verifying_key().to_bytes();
        let cert = test_issue(&realm, 1, pk(&steward));
        let who = RealmPrincipal::new(test_realm_id(&realm), PrincipalKind::Device, "d").unwrap();
        let svc = RealmPrincipal::new(test_realm_id(&realm), PrincipalKind::Service, "s").unwrap();
        let c = Constraints {
            res: vec![Resource::parse("/kit/benixos/inference").unwrap()],
            ops: [Op::Fix].into_iter().collect(),
            max_d: 1,
            nbf: 10,
            exp: 1000,
            ..Constraints::default()
        };
        let issuer = CapabilityToken::mint_root(
            &steward,
            &cert,
            TokenKind::ConsentIssuer,
            [1; 16],
            who,
            pk(&device),
            c,
        )
        .unwrap();
        let t = issuer
            .consent(&device, svc, ActDigest([1; 32]), Presence::SecureUi, 20, 30)
            .unwrap();
        let b = &t.chain()[0];
        let body = b.body_bytes();
        assert!(sig_ok(&pk(&device), CONSENT_V2, &body, b.signature()));
        assert!(!sig_ok(&pk(&device), BLOCK_V2, &body, b.signature()));
        assert!(!sig_ok(&pk(&steward), CONSENT_V2, &body, b.signature()));
        // And a grant block is the other way round.
        let g = CapabilityToken::mint_root(
            &steward,
            &cert,
            TokenKind::Grant,
            [2; 16],
            RealmPrincipal::new(test_realm_id(&realm), PrincipalKind::Device, "d").unwrap(),
            pk(&device),
            Constraints {
                res: vec![Resource::parse("/app/x").unwrap()],
                ops: [Op::View].into_iter().collect(),
                max_d: 1,
                nbf: 10,
                exp: 1000,
                ..Constraints::default()
            },
        )
        .unwrap();
        let g = g
            .attenuate(
                &device,
                RealmPrincipal::new(test_realm_id(&realm), PrincipalKind::Agent, "a").unwrap(),
                pk(&device),
                Constraints {
                    res: vec![Resource::parse("/app/x").unwrap()],
                    ops: [Op::View].into_iter().collect(),
                    nbf: 10,
                    exp: 1000,
                    ..Constraints::default()
                },
            )
            .unwrap();
        let b = &g.chain()[0];
        assert!(sig_ok(
            &pk(&device),
            BLOCK_V2,
            &b.body_bytes(),
            b.signature()
        ));
        assert!(!sig_ok(
            &pk(&device),
            CONSENT_V2,
            &b.body_bytes(),
            b.signature()
        ));
    }
}
