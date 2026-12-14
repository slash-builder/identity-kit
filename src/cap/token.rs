//! Capability tokens: a realm-root-signed [`RootGrant`] plus a chain of
//! [`CaveatBlock`]s, each signed by the previous holder and each strictly
//! narrowing its parent.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::cbor::{self, CborError, Fields, Value};
use super::principal::RealmPrincipal;

/// Domain-separation context for root grant signatures.
pub const DOMAIN_ROOT: &[u8] = b"benixos.cap.v1.root\0";
/// Domain-separation context for caveat block signatures.
pub const DOMAIN_BLOCK: &[u8] = b"benixos.cap.v1.block\0";
/// Maximum number of caveat blocks in a chain.
pub const MAX_CHAIN_DEPTH: usize = 16;
/// Maximum lifetime (`expires_at - not_before`) of a delegated block (ruling 4A).
pub const MAX_DELEGATED_TTL_SECS: u64 = 86_400;
const MAX_PATH_LEN: usize = 1024;
const MAX_LIST_LEN: usize = 64;

pub type Sig = [u8; 64];
pub type Pubkey = [u8; 32];

/// Reach of a request. Ordered `Device < Home < Remote`; a constraint of
/// `Home` permits `Device` and `Home` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Locality {
    Device = 0,
    Home = 1,
    Remote = 2,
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

/// The caveats carried by a grant or block. `Default` is deny-all and
/// non-delegable (`max_delegation_depth = 0`, ruling 6A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraints {
    /// Normalized `/`-rooted prefixes or exact paths.
    pub paths: Vec<String>,
    /// Lowercase operation names.
    pub ops: Vec<String>,
    pub locality: Locality,
    /// Exact integer micro-USD.
    pub max_spend_micros: u64,
    pub not_before: u64,
    pub expires_at: u64,
    /// Remaining re-delegation steps. Default `0`.
    pub max_delegation_depth: u8,
    pub audience: Option<RealmPrincipal>,
}

impl Default for Constraints {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            ops: Vec::new(),
            locality: Locality::Device,
            max_spend_micros: 0,
            not_before: 0,
            expires_at: 0,
            max_delegation_depth: 0,
            audience: None,
        }
    }
}

/// Is `path` a normalized `/`-rooted path (printable ASCII, no spaces, no
/// empty/`.`/`..` segments, no trailing slash except the root)?
pub fn is_normalized_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > MAX_PATH_LEN {
        return false;
    }
    if !path.bytes().all(|c| {
        matches!(
            c,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'_' | b'-' | b':' | b'~'
        )
    }) {
        return false;
    }
    if path == "/" {
        return true;
    }
    path[1..]
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn is_valid_op(op: &str) -> bool {
    (1..=32).contains(&op.len())
        && op
            .bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// Does grant path `parent` cover `child` (equal, or `child` is beneath it)?
pub fn path_covers(parent: &str, child: &str) -> bool {
    parent == "/"
        || child == parent
        || (child.len() > parent.len()
            && child.starts_with(parent)
            && child.as_bytes()[parent.len()] == b'/')
}

fn strictly_sorted(v: &[String]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

impl Constraints {
    /// Sort and de-duplicate `paths` and `ops` into canonical form.
    pub fn normalize(&mut self) {
        self.paths.sort();
        self.paths.dedup();
        self.ops.sort();
        self.ops.dedup();
    }

    /// Structural validity (grammar + canonical ordering + sane window).
    pub fn validate_shape(&self) -> Result<(), AttenuationError> {
        let bad = |m: &str| Err(AttenuationError::InvalidConstraints(m.to_owned()));
        if self.paths.len() > MAX_LIST_LEN || self.ops.len() > MAX_LIST_LEN {
            return bad("too many paths or ops");
        }
        if !self.paths.iter().all(|p| is_normalized_path(p)) {
            return bad("path is not a normalized /-rooted path");
        }
        if !self.ops.iter().all(|o| is_valid_op(o)) {
            return bad("op must match [a-z0-9._-]{1,32}");
        }
        if !strictly_sorted(&self.paths) || !strictly_sorted(&self.ops) {
            return bad("paths/ops must be sorted and unique");
        }
        if self.expires_at < self.not_before {
            return bad("expires_at precedes not_before");
        }
        Ok(())
    }

    fn to_value(&self) -> Value {
        let texts = |v: &[String]| Value::Array(v.iter().cloned().map(Value::Text).collect());
        let mut m = vec![
            ("paths".to_owned(), texts(&self.paths)),
            ("ops".to_owned(), texts(&self.ops)),
            ("loc".to_owned(), Value::Uint(self.locality as u64)),
            ("spend".to_owned(), Value::Uint(self.max_spend_micros)),
            ("nbf".to_owned(), Value::Uint(self.not_before)),
            ("exp".to_owned(), Value::Uint(self.expires_at)),
            (
                "max_d".to_owned(),
                Value::Uint(u64::from(self.max_delegation_depth)),
            ),
        ];
        if let Some(a) = &self.audience {
            m.push(("aud".to_owned(), Value::Text(a.to_string())));
        }
        Value::Map(m)
    }

    fn from_value(v: Value) -> Result<Self, String> {
        let mut f = Fields::new(v)?;
        let texts = |v: Value| -> Result<Vec<String>, String> {
            v.into_array()?.into_iter().map(Value::into_text).collect()
        };
        let c = Self {
            paths: texts(f.req("paths")?)?,
            ops: texts(f.req("ops")?)?,
            locality: Locality::from_u64(f.req("loc")?.into_uint()?)?,
            max_spend_micros: f.req("spend")?.into_uint()?,
            not_before: f.req("nbf")?.into_uint()?,
            expires_at: f.req("exp")?.into_uint()?,
            max_delegation_depth: u8::try_from(f.req("max_d")?.into_uint()?)
                .map_err(|_| "max_d out of range".to_owned())?,
            audience: match f.opt("aud") {
                Some(a) => Some(RealmPrincipal::parse(&a.into_text()?).map_err(|e| e.to_string())?),
                None => None,
            },
        };
        f.finish()?;
        Ok(c)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttenuationError {
    #[error("constraints invalid: {0}")]
    InvalidConstraints(String),
    #[error("path set widened")]
    WidenedPaths,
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
    #[error("delegated lifetime exceeds 86400s")]
    TtlTooLong,
    #[error("parent does not permit further delegation")]
    DelegationForbidden,
    #[error("max_delegation_depth must be strictly below the parent's")]
    DepthNotDecreased,
    #[error("chain would exceed 16 blocks")]
    ChainTooDeep,
    #[error("signing key is not the current holder")]
    NotHolder,
    #[error("subject is outside the token's realm")]
    SubjectRealmMismatch,
}

/// Monotonic narrowing: is `child` no broader than `parent` on every axis?
/// Shared by `attenuate()` (before signing) and the verifier (every hop).
pub fn check_narrowing(parent: &Constraints, child: &Constraints) -> Result<(), AttenuationError> {
    use AttenuationError as E;
    if parent.max_delegation_depth == 0 {
        return Err(E::DelegationForbidden);
    }
    if !child
        .paths
        .iter()
        .all(|c| parent.paths.iter().any(|p| path_covers(p, c)))
    {
        return Err(E::WidenedPaths);
    }
    if !child.ops.iter().all(|o| parent.ops.contains(o)) {
        return Err(E::AddedOps);
    }
    if child.locality > parent.locality {
        return Err(E::RaisedLocality);
    }
    if child.max_spend_micros > parent.max_spend_micros {
        return Err(E::RaisedSpend);
    }
    if child.expires_at > parent.expires_at {
        return Err(E::ExtendedExpiry);
    }
    if child.not_before < parent.not_before {
        return Err(E::EarlierNotBefore);
    }
    if parent.audience.is_some() && child.audience != parent.audience {
        return Err(E::WidenedAudience);
    }
    if child.max_delegation_depth >= parent.max_delegation_depth {
        return Err(E::DepthNotDecreased);
    }
    if child.expires_at.saturating_sub(child.not_before) > MAX_DELEGATED_TTL_SECS {
        return Err(E::TtlTooLong);
    }
    Ok(())
}

/// The initial grant, signed by the realm root key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGrant {
    /// Realm root public key (the issuer).
    pub realm_root: Pubkey,
    pub subject: RealmPrincipal,
    /// Public key of the subject, who signs the first caveat block.
    pub holder_pubkey: Pubkey,
    pub constraints: Constraints,
    pub signature: Sig,
}

impl RootGrant {
    fn body_value(&self) -> Value {
        Value::Map(vec![
            ("realm".into(), Value::Bytes(self.realm_root.to_vec())),
            ("subject".into(), Value::Text(self.subject.to_string())),
            ("holder".into(), Value::Bytes(self.holder_pubkey.to_vec())),
            ("constraints".into(), self.constraints.to_value()),
        ])
    }

    /// Exact bytes the realm root signs: domain context + canonical CBOR body.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut b = DOMAIN_ROOT.to_vec();
        b.extend(cbor::encode(&self.body_value())?);
        Ok(b)
    }

    fn to_value(&self) -> Value {
        let Value::Map(mut m) = self.body_value() else {
            unreachable!()
        };
        m.push(("sig".into(), Value::Bytes(self.signature.to_vec())));
        Value::Map(m)
    }

    fn from_value(v: Value) -> Result<Self, String> {
        let mut f = Fields::new(v)?;
        let g = Self {
            realm_root: f.req("realm")?.into_bytes_n()?,
            subject: RealmPrincipal::parse(&f.req("subject")?.into_text()?)
                .map_err(|e| e.to_string())?,
            holder_pubkey: f.req("holder")?.into_bytes_n()?,
            constraints: Constraints::from_value(f.req("constraints")?)?,
            signature: f.req("sig")?.into_bytes_n()?,
        };
        f.finish()?;
        Ok(g)
    }
}

/// One attenuation step, signed by the previous holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaveatBlock {
    /// Signature of the previous block (or of the [`RootGrant`]).
    pub parent_sig: Sig,
    pub new_subject: RealmPrincipal,
    /// Public key of the next holder (binds the chain cryptographically at each hop).
    pub new_holder_pubkey: Pubkey,
    pub attenuated: Constraints,
    pub signature: Sig,
}

impl CaveatBlock {
    fn body_value(&self) -> Value {
        Value::Map(vec![
            ("parent".into(), Value::Bytes(self.parent_sig.to_vec())),
            ("subject".into(), Value::Text(self.new_subject.to_string())),
            (
                "holder".into(),
                Value::Bytes(self.new_holder_pubkey.to_vec()),
            ),
            ("attenuated".into(), self.attenuated.to_value()),
        ])
    }

    /// Exact bytes the previous holder signs.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut b = DOMAIN_BLOCK.to_vec();
        b.extend(cbor::encode(&self.body_value())?);
        Ok(b)
    }

    /// Low-level: sign a block **without** any narrowing check. Verifiers
    /// re-check every hop, so a block built this way is only as good as its
    /// contents; prefer [`CapabilityToken::attenuate`].
    pub fn sign(
        holder_key: &SigningKey,
        parent_sig: Sig,
        new_subject: RealmPrincipal,
        new_holder_pubkey: Pubkey,
        attenuated: Constraints,
    ) -> Result<Self, CborError> {
        let mut b = Self {
            parent_sig,
            new_subject,
            new_holder_pubkey,
            attenuated,
            signature: [0; 64],
        };
        let sig: Signature = holder_key.sign(&b.signing_bytes()?);
        b.signature = sig.to_bytes();
        Ok(b)
    }

    fn to_value(&self) -> Value {
        let Value::Map(mut m) = self.body_value() else {
            unreachable!()
        };
        m.push(("sig".into(), Value::Bytes(self.signature.to_vec())));
        Value::Map(m)
    }

    fn from_value(v: Value) -> Result<Self, String> {
        let mut f = Fields::new(v)?;
        let b = Self {
            parent_sig: f.req("parent")?.into_bytes_n()?,
            new_subject: RealmPrincipal::parse(&f.req("subject")?.into_text()?)
                .map_err(|e| e.to_string())?,
            new_holder_pubkey: f.req("holder")?.into_bytes_n()?,
            attenuated: Constraints::from_value(f.req("attenuated")?)?,
            signature: f.req("sig")?.into_bytes_n()?,
        };
        f.finish()?;
        Ok(b)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TokenDecodeError {
    #[error(transparent)]
    Cbor(#[from] CborError),
    #[error("token has more than 16 caveat blocks")]
    TooManyBlocks,
    #[error("malformed token: {0}")]
    Malformed(String),
    #[error("token is not in canonical form")]
    NonCanonical,
}

/// Current tip of a chain: who holds it and under which constraints.
pub struct Tip<'a> {
    pub subject: &'a RealmPrincipal,
    pub holder_pubkey: &'a Pubkey,
    pub constraints: &'a Constraints,
    pub signature: &'a Sig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityToken {
    pub root_grant: RootGrant,
    pub chain: Vec<CaveatBlock>,
}

impl CapabilityToken {
    /// Mint a root grant signed by the realm root key. The realm root public
    /// key is derived from `realm_key`.
    pub fn mint_root(
        realm_key: &SigningKey,
        subject: RealmPrincipal,
        holder_pubkey: Pubkey,
        mut constraints: Constraints,
    ) -> Result<Self, AttenuationError> {
        let realm_root = realm_key.verifying_key().to_bytes();
        if !subject.belongs_to_realm(&realm_root) {
            return Err(AttenuationError::SubjectRealmMismatch);
        }
        constraints.normalize();
        constraints.validate_shape()?;
        let mut g = RootGrant {
            realm_root,
            subject,
            holder_pubkey,
            constraints,
            signature: [0; 64],
        };
        let bytes = g
            .signing_bytes()
            .map_err(|e| AttenuationError::InvalidConstraints(e.to_string()))?;
        g.signature = realm_key.sign(&bytes).to_bytes();
        Ok(Self {
            root_grant: g,
            chain: Vec::new(),
        })
    }

    /// Derive a strictly narrower token for `new_subject`/`new_holder_pubkey`.
    /// Monotonic narrowing is checked **before** signing.
    pub fn attenuate(
        &self,
        holder_key: &SigningKey,
        new_subject: RealmPrincipal,
        new_holder_pubkey: Pubkey,
        mut attenuated: Constraints,
    ) -> Result<Self, AttenuationError> {
        use AttenuationError as E;
        if self.chain.len() >= MAX_CHAIN_DEPTH {
            return Err(E::ChainTooDeep);
        }
        let tip = self.tip();
        if holder_key.verifying_key().to_bytes() != *tip.holder_pubkey {
            return Err(E::NotHolder);
        }
        if !new_subject.belongs_to_realm(&self.root_grant.realm_root) {
            return Err(E::SubjectRealmMismatch);
        }
        attenuated.normalize();
        attenuated.validate_shape()?;
        check_narrowing(tip.constraints, &attenuated)?;
        let block = CaveatBlock::sign(
            holder_key,
            *tip.signature,
            new_subject,
            new_holder_pubkey,
            attenuated,
        )
        .map_err(|e| E::InvalidConstraints(e.to_string()))?;
        let mut next = self.clone();
        next.chain.push(block);
        Ok(next)
    }

    pub fn tip(&self) -> Tip<'_> {
        match self.chain.last() {
            Some(b) => Tip {
                subject: &b.new_subject,
                holder_pubkey: &b.new_holder_pubkey,
                constraints: &b.attenuated,
                signature: &b.signature,
            },
            None => Tip {
                subject: &self.root_grant.subject,
                holder_pubkey: &self.root_grant.holder_pubkey,
                constraints: &self.root_grant.constraints,
                signature: &self.root_grant.signature,
            },
        }
    }

    /// `SHA-256` of the canonical signed root grant; identifies the whole
    /// delegation tree for chain revocation.
    pub fn chain_id(&self) -> Result<[u8; 32], CborError> {
        let bytes = cbor::encode(&self.root_grant.to_value())?;
        Ok(Sha256::digest(bytes).into())
    }

    /// Canonical wire encoding.
    pub fn to_cbor(&self) -> Result<Vec<u8>, CborError> {
        cbor::encode(&Value::Map(vec![
            ("root".into(), self.root_grant.to_value()),
            (
                "chain".into(),
                Value::Array(self.chain.iter().map(CaveatBlock::to_value).collect()),
            ),
        ]))
    }

    /// Strict decode; accepts only canonical bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, TokenDecodeError> {
        let mut f = Fields::new(cbor::decode(bytes)?).map_err(TokenDecodeError::Malformed)?;
        let m = TokenDecodeError::Malformed;
        let root_grant = RootGrant::from_value(f.req("root").map_err(m)?)
            .map_err(TokenDecodeError::Malformed)?;
        let blocks = f
            .req("chain")
            .and_then(Value::into_array)
            .map_err(TokenDecodeError::Malformed)?;
        f.finish().map_err(TokenDecodeError::Malformed)?;
        if blocks.len() > MAX_CHAIN_DEPTH {
            return Err(TokenDecodeError::TooManyBlocks);
        }
        let chain = blocks
            .into_iter()
            .map(|b| CaveatBlock::from_value(b).map_err(TokenDecodeError::Malformed))
            .collect::<Result<Vec<_>, _>>()?;
        let t = Self { root_grant, chain };
        // Belt and braces: anything that doesn't re-encode identically is rejected.
        if t.to_cbor()? != bytes {
            return Err(TokenDecodeError::NonCanonical);
        }
        Ok(t)
    }
}

pub(crate) fn verifying_key(pk: &Pubkey) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(pk).ok()
}
