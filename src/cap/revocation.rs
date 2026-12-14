//! Monotonic, realm-root-signed revocation list (ruling 4A): revoke a
//! principal (kills a compromised device/app) or a `chain_id` (kills one
//! delegated grant tree). A [`RevocationFloor`] only ever moves forward.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey};
use thiserror::Error;

use super::cbor::{self, CborError, Fields, Value};
use super::principal::RealmPrincipal;
use super::token::{verifying_key, Pubkey, Sig};

/// Domain-separation context for revocation list signatures.
pub const DOMAIN_REVOKED: &[u8] = b"benixos.cap.v1.revoked\0";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RevocationError {
    #[error("revocation list is for a different realm")]
    WrongRealm,
    #[error("revocation list signature invalid")]
    BadSignature,
    #[error("revocation list seq {offered} is not newer than installed seq {installed}")]
    Stale { installed: u64, offered: u64 },
    #[error("malformed revocation list: {0}")]
    Malformed(String),
    #[error(transparent)]
    Cbor(#[from] CborError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationList {
    pub realm_root: Pubkey,
    pub seq: u64,
    pub revoked_principals: BTreeSet<RealmPrincipal>,
    pub revoked_chains: BTreeSet<[u8; 32]>,
    pub signature: Sig,
}

impl RevocationList {
    fn body_value(&self) -> Value {
        Value::Map(vec![
            ("realm".into(), Value::Bytes(self.realm_root.to_vec())),
            ("seq".into(), Value::Uint(self.seq)),
            (
                "principals".into(),
                Value::Array(
                    self.revoked_principals
                        .iter()
                        .map(|p| Value::Text(p.to_string()))
                        .collect(),
                ),
            ),
            (
                "chains".into(),
                Value::Array(
                    self.revoked_chains
                        .iter()
                        .map(|c| Value::Bytes(c.to_vec()))
                        .collect(),
                ),
            ),
        ])
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut b = DOMAIN_REVOKED.to_vec();
        b.extend(cbor::encode(&self.body_value())?);
        Ok(b)
    }

    /// Issue a list signed by the realm root key.
    pub fn sign(
        realm_key: &SigningKey,
        seq: u64,
        revoked_principals: BTreeSet<RealmPrincipal>,
        revoked_chains: BTreeSet<[u8; 32]>,
    ) -> Result<Self, RevocationError> {
        let mut l = Self {
            realm_root: realm_key.verifying_key().to_bytes(),
            seq,
            revoked_principals,
            revoked_chains,
            signature: [0; 64],
        };
        let sig: Signature = realm_key.sign(&l.signing_bytes()?);
        l.signature = sig.to_bytes();
        Ok(l)
    }

    /// Check the signature against the list's own `realm_root`.
    pub fn verify_signature(&self) -> Result<(), RevocationError> {
        let vk = verifying_key(&self.realm_root).ok_or(RevocationError::BadSignature)?;
        vk.verify_strict(
            &self.signing_bytes()?,
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| RevocationError::BadSignature)
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, CborError> {
        let Value::Map(mut m) = self.body_value() else {
            unreachable!()
        };
        m.push(("sig".into(), Value::Bytes(self.signature.to_vec())));
        cbor::encode(&Value::Map(m))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, RevocationError> {
        let mal = RevocationError::Malformed;
        let mut f = Fields::new(cbor::decode(bytes)?).map_err(mal)?;
        let mal = RevocationError::Malformed;
        let realm_root = f.req("realm").and_then(Value::into_bytes_n).map_err(mal)?;
        let seq = f.req("seq").and_then(Value::into_uint).map_err(mal)?;
        let principals = f
            .req("principals")
            .and_then(Value::into_array)
            .map_err(mal)?;
        let chains = f.req("chains").and_then(Value::into_array).map_err(mal)?;
        let signature = f.req("sig").and_then(Value::into_bytes_n).map_err(mal)?;
        f.finish().map_err(mal)?;
        let revoked_principals = principals
            .into_iter()
            .map(|v| {
                v.into_text()
                    .and_then(|s| RealmPrincipal::parse(&s).map_err(|e| e.to_string()))
            })
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(mal)?;
        let revoked_chains = chains
            .into_iter()
            .map(Value::into_bytes_n::<32>)
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(mal)?;
        let l = Self {
            realm_root,
            seq,
            revoked_principals,
            revoked_chains,
            signature,
        };
        if l.to_cbor()? != bytes {
            return Err(RevocationError::Malformed("not canonical".into()));
        }
        Ok(l)
    }
}

/// Installed revocation state for one realm. Rejects downgrade/replay.
#[derive(Debug, Clone)]
pub struct RevocationFloor {
    realm_root: Pubkey,
    seq: u64,
    principals: BTreeSet<RealmPrincipal>,
    chains: BTreeSet<[u8; 32]>,
}

impl RevocationFloor {
    /// Empty floor (`seq == 0`) for `realm_root`.
    pub fn new(realm_root: Pubkey) -> Self {
        Self {
            realm_root,
            seq: 0,
            principals: BTreeSet::new(),
            chains: BTreeSet::new(),
        }
    }

    pub fn realm_root(&self) -> &Pubkey {
        &self.realm_root
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Install a newer list. Rejects a wrong realm, a bad signature, and any
    /// `seq <= installed`. State is untouched on error.
    pub fn install(&mut self, list: RevocationList) -> Result<(), RevocationError> {
        if list.realm_root != self.realm_root {
            return Err(RevocationError::WrongRealm);
        }
        list.verify_signature()?;
        if list.seq <= self.seq {
            return Err(RevocationError::Stale {
                installed: self.seq,
                offered: list.seq,
            });
        }
        self.seq = list.seq;
        self.principals = list.revoked_principals;
        self.chains = list.revoked_chains;
        Ok(())
    }

    pub fn is_principal_revoked(&self, p: &RealmPrincipal) -> bool {
        self.principals.contains(p)
    }

    pub fn is_chain_revoked(&self, chain_id: &[u8; 32]) -> bool {
        self.chains.contains(chain_id)
    }
}
