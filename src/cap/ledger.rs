//! The revocation ledger: steward-signed lists, hourly heads, and the floor a verifier keeps.
//!
//! A [`RevocationList`] is cumulative: it names every revoked principal, chain and block, the storage track's
//! epochs, and the certificate revocations the realm root has issued. A [`LedgerHead`] is the steward's signed
//! statement that a particular list (by sequence number and digest) was current at a given time; the steward signs
//! one every hour and with every ledger step. A [`RevocationFloor`] installs lists and heads under the pinned realm,
//! refuses anything older or not cumulative, and can be persisted and restored without trusting what was
//! stored.
//!
//! A head, and the installed list, only keep a floor fresh while the certificate that signed them still counts: the
//! floor checks it against the revocations it has learned itself (from lists, and from
//! [`RevocationFloor::add_cert_revocation`]) and the verifier checks it against the revocations its own
//! [`TrustAnchors`] hold. A verifier only knows a certificate was revoked once the revocation reaches it, by either
//! path.
//!
//! A list whose certificate stops counting counts for nothing: the floor is behind and never fresh, but it keeps the
//! list's sequence number as its high-water mark. The steward that replaces the revoked one re-issues the list at
//! that same number (or any higher one), and the floor takes it; nothing lower is taken. Only
//! [`RevocationFloor::new`] gives the high-water mark up.
//!
//! # What a floor keeps, and what it saves
//!
//! A floor never forgets a certificate revocation it has learned, nor a serial it has seen two certificates with
//! different signed bodies under (the same body under a second root signature is one certificate, not a fault).
//! [`RevocationFloor::to_state`] writes down the list, the head that still counts, every learned revocation the list
//! does not itself carry (at most 512), and every fault (at most 16, each as the two certificates, so that it is
//! checked again on load). [`RevocationFloor::from_state`] checks and applies those
//! first and installs the list and head afterwards, so a list that was void when saved is void when restored,
//! whatever the verifier's [`TrustAnchors`] hold. A list that verifies teaches the floor the revocations it carries
//! before the floor judges it, so the outcome does not depend on whether a revocation or the list that carries it
//! came first. An enforcer may still hand the floor further revocations
//! ([`RevocationFloor::add_cert_revocation`]): they are kept, never dropped. Save the state after every change to the
//! floor (an install, a head, a revocation); state saved earlier knows only what the floor knew then.
//!
//! The floor's record of the certificates it has *seen* (what detects a second certificate under a serial) is not
//! saved. After a restart a serial is faulted if the saved state says so, and a new certificate under a serial is
//! compared with the certificates of the installed list and head and with every certificate in the `anchors` given
//! to [`RevocationFloor::from_state`]; a certificate that was seen once, before the restart, and is held by neither,
//! is forgotten. An enforcer that keeps the certificates it has seen (a storage replica's certificate store does)
//! hands them to the verifier's [`TrustAnchors`] with [`TrustAnchors::add_cert`] **before** it restores the floor from
//! those anchors, and the floor starts from them.
//!
//! The saved form has bounds (512 revocations that no list carries, 16 faults). A floor never drops a fact to stay
//! inside them: an operation that would leave it holding more fails closed. The floor becomes *unestablished*, is
//! never fresh again, takes nothing more, and saves a state that no reader accepts, so a restart does not bring it
//! back. Only [`RevocationFloor::new`] starts over. Reaching a bound means the realm root has signed far more
//! revocations or conflicting certificates than a realm should ever need.
//!
//! **What a steward's list must carry.** A floor learns the certificate revocations of every authentic list it is
//! shown, and a revocation that the *installed* list does not carry is *pending*: it is saved separately, and at most
//! 512 can be. A list that replaces a voided one need not keep what the voided list named, so a steward that issues a
//! list with fewer revocations than the realm root has signed leaves the rest pending for any floor that learns them
//! from an older list. The rule for a steward is therefore: **every list carries every certificate revocation the
//! realm root has issued.** Then only the revocations issued since the installed list are pending, until the next
//! list arrives, and the 512-revocation bound is out of reach (the 16-fault bound is independent of this rule: it
//! needs conflicting certificates signed by the realm root). The ceiling of that rule is the size of a list: at the
//! 64 KiB object limit a list carries at most about 614 revocations when it carries nothing else, and fewer with
//! principals, chains and blocks in it (about 578 with 50 principals), and a realm that needs more has outgrown this
//! format. A floor that does reach the bound fails closed (see above) and an operator starts it over
//! with [`RevocationFloor::new`] under a list that carries them all.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::anchor::{cert_body, AnchorError, StewardCert, StewardCertRevocation, TrustAnchors};
use super::cbor::{self, Fields, Value};
use super::domains::{HEAD_V2, REVOKED_V2};
use super::principal::RealmPrincipal;
use super::token::{sig_ok, Pubkey, Sig};
use super::verify::MAX_CLOCK_SKEW_SECS;

/// The most bytes a saved floor state may have: a 64 KiB list, a head, 512 revocations and 16 faults fit.
pub const MAX_FLOOR_STATE_BYTES: usize = 128 * 1024;
/// The type tag every saved floor state starts with (it is not a signing domain: nothing is signed under it). The
/// `.2` is the format number, and equals the `v` of the map that follows.
const FLOOR_STATE_TAG: &[u8] = b"benixos.cap.v2.floor.2\0";
/// The format number of the saved-state map, a namespace of its own (the ledger objects are version 2).
const FLOOR_STATE_VERSION: u64 = 2;
// The worst case fits with room to spare: a list at the 64 KiB object limit, a head under 1 KiB, 512 revocations of 104
// bytes (and a 2-byte header each), 16 faults of two 164-byte certificates, and the tag, keys and headers.
const _: () = assert!(65_536 + 1_024 + 512 * 106 + 16 * 335 + 1_024 < MAX_FLOOR_STATE_BYTES);
/// At most this many learned revocations (beyond those the saved list carries) are saved.
const MAX_SAVED_REVOCATIONS: usize = 512;
/// At most this many faulted serials are saved.
const MAX_SAVED_FAULTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RevocationError {
    #[error("ledger object is for a different realm")]
    WrongRealm,
    #[error("signature invalid")]
    BadSignature,
    #[error("the steward certificate does not count (not verified, or revoked)")]
    UntrustedCert,
    #[error("two certificates with different signed bodies carry one serial")]
    CertFault,
    #[error("seq {offered} is not newer than installed seq {installed}")]
    NotNewer { installed: u64, offered: u64 },
    #[error("the list drops something it may not drop yet")]
    NotCumulative,
    #[error("malformed ledger object: {0}")]
    Malformed(String),
    #[error("the encoded object, or the floor's saved state, would be too large")]
    TooLarge,
    #[error("the head is dated beyond the clock skew in the future")]
    FutureHead,
    #[error("the floor could not be restored from its saved state and is not established")]
    Unestablished,
}

fn mal(e: impl ToString) -> RevocationError {
    RevocationError::Malformed(e.to_string())
}

/// The storage track's current epoch for one partition tag. On the wire a list carries these under the key `d1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageEpoch {
    pub tag: [u8; 16],
    pub epoch: u64,
}

fn signed_pair(v: Value) -> Result<(Vec<u8>, Sig), String> {
    let mut f = Fields::new(v)?;
    let body = f.req("body")?.into_bytes()?;
    let sig = f.req("sig")?.into_bytes_n::<64>()?;
    f.finish()?;
    Ok((body, sig))
}

fn wrap(body: &[u8], sig: &Sig) -> Result<Vec<u8>, RevocationError> {
    cbor::encode(&Value::Map(vec![
        ("body".into(), Value::Bytes(body.to_vec())),
        ("sig".into(), Value::Bytes(sig.to_vec())),
    ]))
    .map_err(|_| RevocationError::TooLarge)
}

fn sign_body(key: &SigningKey, domain: &[u8], body: &[u8]) -> Sig {
    let mut m = domain.to_vec();
    m.extend_from_slice(body);
    key.sign(&m).to_bytes()
}

fn check_version(f: &mut Fields) -> Result<(), String> {
    match f.req("v")?.into_uint()? {
        2 => Ok(()),
        _ => Err("unsupported ledger version".into()),
    }
}

fn pairs(v: Value, key_len: usize) -> Result<Vec<(Vec<u8>, u64)>, String> {
    v.into_array()?
        .into_iter()
        .map(|p| {
            let mut it = p.into_array()?.into_iter();
            let (Some(k), Some(n), None) = (it.next(), it.next(), it.next()) else {
                return Err("expected a [key, number] pair".to_owned());
            };
            let k = k.into_bytes()?;
            if k.len() != key_len {
                return Err(format!("expected a {key_len}-byte key"));
            }
            Ok((k, n.into_uint()?))
        })
        .collect()
}

fn strictly_ascending<T: Ord>(v: &[T]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

/// A steward-signed, cumulative revocation list.
///
/// `cert_revocations` should carry **every** certificate revocation the realm root has issued, in every list: a floor
/// can save only 512 revocations that its installed list does not carry, and fails closed past that (see the module
/// documentation). A list of 64 KiB holds at most about 614 revocations when it carries nothing else, and fewer with
/// principals, chains and blocks in it (about 578 with 50 principals).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RevocationList {
    pub realm: Pubkey,
    pub seq: u64,
    pub issued_at: u64,
    pub cert: StewardCert,
    /// Never dropped.
    pub principals: BTreeSet<RealmPrincipal>,
    /// Chain id to `prune_after`: the entry may be dropped only once a list is issued after that time.
    pub chains: BTreeMap<[u8; 32], u64>,
    pub blocks: BTreeMap<[u8; 32], u64>,
    /// The storage track's epochs; never lowered, never dropped.
    pub storage_epochs: Vec<StorageEpoch>,
    /// Root-signed certificate revocations, as bytes; never dropped.
    pub cert_revocations: Vec<Vec<u8>>,
    pub signature: Sig,
}

impl RevocationList {
    fn body_value(&self) -> Value {
        let pair32 = |m: &BTreeMap<[u8; 32], u64>| {
            Value::Array(
                m.iter()
                    .map(|(k, n)| Value::Array(vec![Value::Bytes(k.to_vec()), Value::Uint(*n)]))
                    .collect(),
            )
        };
        let mut principals: Vec<String> = self.principals.iter().map(ToString::to_string).collect();
        principals.sort();
        let mut epochs = self.storage_epochs.clone();
        epochs.sort();
        let mut crev = self.cert_revocations.clone();
        crev.sort();
        Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("realm".into(), Value::Bytes(self.realm.to_vec())),
            ("seq".into(), Value::Uint(self.seq)),
            ("issued_at".into(), Value::Uint(self.issued_at)),
            ("cert".into(), Value::Bytes(self.cert.to_bytes())),
            (
                "principals".into(),
                Value::Array(principals.into_iter().map(Value::Text).collect()),
            ),
            ("chains".into(), pair32(&self.chains)),
            ("blocks".into(), pair32(&self.blocks)),
            (
                "d1".into(),
                Value::Array(
                    epochs
                        .iter()
                        .map(|e| {
                            Value::Array(vec![Value::Bytes(e.tag.to_vec()), Value::Uint(e.epoch)])
                        })
                        .collect(),
                ),
            ),
            (
                "cert_revocations".into(),
                Value::Array(crev.into_iter().map(Value::Bytes).collect()),
            ),
        ])
    }

    /// Sign a list with the steward key of `cert`. `storage_epochs` and `cert_revocations` are put in canonical order; a
    /// repeated storage tag is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        steward: &SigningKey,
        cert: &StewardCert,
        seq: u64,
        issued_at: u64,
        principals: BTreeSet<RealmPrincipal>,
        chains: BTreeMap<[u8; 32], u64>,
        blocks: BTreeMap<[u8; 32], u64>,
        mut storage_epochs: Vec<StorageEpoch>,
        mut cert_revocations: Vec<Vec<u8>>,
    ) -> Result<Self, RevocationError> {
        if steward.verifying_key().to_bytes() != *cert.signing_key() {
            return Err(RevocationError::UntrustedCert);
        }
        storage_epochs.sort();
        cert_revocations.sort();
        let tags: Vec<_> = storage_epochs.iter().map(|e| e.tag).collect();
        if !strictly_ascending(&tags) || !strictly_ascending(&cert_revocations) {
            return Err(mal("repeated storage tag or certificate revocation"));
        }
        let mut l = Self {
            realm: *cert.realm(),
            seq,
            issued_at,
            cert: cert.clone(),
            principals,
            chains,
            blocks,
            storage_epochs,
            cert_revocations,
            signature: [0; 64],
        };
        let body = cbor::encode(&l.body_value()).map_err(|_| RevocationError::TooLarge)?;
        l.signature = sign_body(steward, REVOKED_V2, &body);
        wrap(&body, &l.signature)?;
        Ok(l)
    }

    fn body_bytes(&self) -> Vec<u8> {
        cbor::encode(&self.body_value()).expect("a signed list fits the size limit")
    }

    /// Canonical wire encoding.
    pub fn to_cbor(&self) -> Vec<u8> {
        wrap(&self.body_bytes(), &self.signature).expect("a signed list fits the size limit")
    }

    /// `SHA-256` of the wire encoding: what a [`LedgerHead`] commits to.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.to_cbor()).into()
    }

    /// Strict decode. This checks structure and canonical order, not any signature.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, RevocationError> {
        let (body, signature) = signed_pair(cbor::decode(bytes).map_err(mal)?).map_err(mal)?;
        let mut f = Fields::new(cbor::decode(&body).map_err(mal)?).map_err(mal)?;
        check_version(&mut f).map_err(mal)?;
        let realm = f.req("realm").and_then(Value::into_bytes_n).map_err(mal)?;
        let seq = f.req("seq").and_then(Value::into_uint).map_err(mal)?;
        let issued_at = f.req("issued_at").and_then(Value::into_uint).map_err(mal)?;
        let cert_bytes = f.req("cert").and_then(Value::into_bytes).map_err(mal)?;
        let cert = StewardCert::from_bytes(&cert_bytes).map_err(mal)?;
        let texts = f
            .req("principals")
            .and_then(Value::into_array)
            .and_then(|a| {
                a.into_iter()
                    .map(Value::into_text)
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(mal)?;
        if !strictly_ascending(&texts) {
            return Err(mal("principals must be sorted and unique"));
        }
        let principals = texts
            .iter()
            .map(|s| RealmPrincipal::parse(s).map_err(mal))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let map32 = |v: Value| -> Result<BTreeMap<[u8; 32], u64>, RevocationError> {
            let p = pairs(v, 32).map_err(mal)?;
            if !strictly_ascending(&p.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>()) {
                return Err(mal("entries must be sorted and unique"));
            }
            Ok(p.into_iter()
                .map(|(k, n)| (k.try_into().expect("length checked"), n))
                .collect())
        };
        let chains = map32(f.req("chains").map_err(mal)?)?;
        let blocks = map32(f.req("blocks").map_err(mal)?)?;
        let d1p = pairs(f.req("d1").map_err(mal)?, 16).map_err(mal)?;
        if !strictly_ascending(&d1p.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>()) {
            return Err(mal("storage epochs must be sorted and unique"));
        }
        let storage_epochs = d1p
            .into_iter()
            .map(|(t, e)| StorageEpoch {
                tag: t.try_into().expect("length checked"),
                epoch: e,
            })
            .collect();
        let cert_revocations = f
            .req("cert_revocations")
            .and_then(Value::into_array)
            .and_then(|a| {
                a.into_iter()
                    .map(Value::into_bytes)
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(mal)?;
        if !strictly_ascending(&cert_revocations) {
            return Err(mal("certificate revocations must be sorted and unique"));
        }
        f.finish().map_err(mal)?;
        let l = Self {
            realm,
            seq,
            issued_at,
            cert,
            principals,
            chains,
            blocks,
            storage_epochs,
            cert_revocations,
            signature,
        };
        if l.to_cbor() != bytes {
            return Err(mal("not in canonical form"));
        }
        Ok(l)
    }
}

/// The steward's signed statement that list number `seq` (with this digest) was current at `issued_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LedgerHead {
    pub realm: Pubkey,
    pub seq: u64,
    pub list_digest: [u8; 32],
    pub issued_at: u64,
    pub cert: StewardCert,
    pub signature: Sig,
}

impl LedgerHead {
    fn body_bytes(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("realm".into(), Value::Bytes(self.realm.to_vec())),
            ("seq".into(), Value::Uint(self.seq)),
            (
                "list_digest".into(),
                Value::Bytes(self.list_digest.to_vec()),
            ),
            ("issued_at".into(), Value::Uint(self.issued_at)),
            ("cert".into(), Value::Bytes(self.cert.to_bytes())),
        ]))
        .expect("a head fits the size limit")
    }

    /// Sign a head for `list` with the steward key of `cert`.
    pub fn sign(
        steward: &SigningKey,
        cert: &StewardCert,
        list: &RevocationList,
        issued_at: u64,
    ) -> Result<Self, RevocationError> {
        Self::sign_for(steward, cert, list.seq, list.digest(), issued_at)
    }

    /// Sign a head for a list given by sequence number and digest.
    pub fn sign_for(
        steward: &SigningKey,
        cert: &StewardCert,
        seq: u64,
        list_digest: [u8; 32],
        issued_at: u64,
    ) -> Result<Self, RevocationError> {
        if steward.verifying_key().to_bytes() != *cert.signing_key() {
            return Err(RevocationError::UntrustedCert);
        }
        let mut h = Self {
            realm: *cert.realm(),
            seq,
            list_digest,
            issued_at,
            cert: cert.clone(),
            signature: [0; 64],
        };
        h.signature = sign_body(steward, HEAD_V2, &h.body_bytes());
        Ok(h)
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        wrap(&self.body_bytes(), &self.signature).expect("a head fits the size limit")
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, RevocationError> {
        let (body, signature) = signed_pair(cbor::decode(bytes).map_err(mal)?).map_err(mal)?;
        let mut f = Fields::new(cbor::decode(&body).map_err(mal)?).map_err(mal)?;
        check_version(&mut f).map_err(mal)?;
        let h = Self {
            realm: f.req("realm").and_then(Value::into_bytes_n).map_err(mal)?,
            seq: f.req("seq").and_then(Value::into_uint).map_err(mal)?,
            list_digest: f
                .req("list_digest")
                .and_then(Value::into_bytes_n)
                .map_err(mal)?,
            issued_at: f.req("issued_at").and_then(Value::into_uint).map_err(mal)?,
            cert: StewardCert::from_bytes(&f.req("cert").and_then(Value::into_bytes).map_err(mal)?)
                .map_err(mal)?,
            signature,
        };
        f.finish().map_err(mal)?;
        if h.to_cbor() != bytes {
            return Err(mal("not in canonical form"));
        }
        Ok(h)
    }
}

/// A persisted floor: opaque bytes the caller stores and hands back to [`RevocationFloor::from_state`], which
/// re-verifies everything in them. State that does not verify again is never read as an empty floor: the restored
/// floor is *unestablished* and every check that needs a floor is denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorState {
    bytes: Vec<u8>,
}

impl FloorState {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// What a verifier holds: the installed list and the newest head, under the pinned root. It only moves forward.
#[derive(Debug, Clone)]
pub struct RevocationFloor {
    anchors: TrustAnchors,
    list: Option<RevocationList>,
    head: Option<LedgerHead>,
    /// Every certificate revocation this floor has learned (from lists and from `add_cert_revocation`), as wire
    /// bytes by `(revoked, successor)`. Of two valid signatures on one pair the smaller is kept.
    learned: BTreeMap<(u32, u32), Vec<u8>>,
    /// Every serial this floor has seen two certificates with different signed bodies under: the two certificates,
    /// the one with the smaller body first.
    faults: BTreeMap<u32, FaultPair>,
    /// Set when saved state could not be restored: the saved bytes, kept as they were. Such a floor is dead.
    unestablished: Option<Vec<u8>>,
}

/// Two root-signed certificates of one serial with different signed bodies, the one with the smaller body first.
type FaultPair = (Vec<u8>, Vec<u8>);

/// The `(revoked, successor)` pair of a wire revocation that has been checked to be 104 bytes.
fn revocation_pair(b: &[u8]) -> Option<(u32, u32)> {
    let r = StewardCertRevocation::from_bytes(b).ok()?;
    Some((r.revoked_raw(), r.successor_raw()))
}

/// What a floor saves after it failed closed: the tag and a map with a key the format does not have, so that no
/// reader takes it for a floor.
fn overflow_state() -> Vec<u8> {
    let map = Value::Map(vec![
        ("v".to_owned(), Value::Uint(FLOOR_STATE_VERSION)),
        ("overflow".to_owned(), Value::Uint(1)),
    ]);
    let body = cbor::encode(&map).expect("a two-entry map fits");
    [FLOOR_STATE_TAG, &body].concat()
}

fn revocation_verify_error(e: AnchorError) -> RevocationError {
    match e {
        AnchorError::WrongRealm => RevocationError::WrongRealm,
        _ => RevocationError::BadSignature,
    }
}

fn cert_error(e: AnchorError) -> RevocationError {
    match e {
        AnchorError::SerialFault => RevocationError::CertFault,
        _ => RevocationError::UntrustedCert,
    }
}

impl RevocationFloor {
    /// An empty floor (`seq == 0`, no head) under `anchors`. The floor keeps its own copy of the anchors and adds
    /// what lists teach it (certificate revocations, certificates seen).
    ///
    /// This is a deliberate fresh start: **it discards the high-water mark**, so it accepts any validly signed list,
    /// including one older than any the previous floor held. Use [`RevocationFloor::from_state`] to carry the mark
    /// across a restart.
    pub fn new(anchors: &TrustAnchors) -> Self {
        Self {
            anchors: anchors.clone(),
            list: None,
            head: None,
            learned: BTreeMap::new(),
            faults: BTreeMap::new(),
            unestablished: None,
        }
    }

    /// Was this floor built (by [`RevocationFloor::new`] or a successful [`RevocationFloor::from_state`]) rather
    /// than left unestablished by state that did not verify again, or by a fact it could not keep (see the module
    /// documentation)? An unestablished floor is never fresh, takes no list, head or revocation, and reports nothing
    /// as revoked; only [`RevocationFloor::new`] starts over, which is the operator's decision to give up the
    /// high-water mark the lost state held. (A list or head whose
    /// certificate has been revoked since it was saved does not leave a floor unestablished: see
    /// [`RevocationFloor::from_state`].)
    pub fn is_established(&self) -> bool {
        self.unestablished.is_none()
    }

    fn ensure_established(&self) -> Result<(), RevocationError> {
        if self.unestablished.is_some() {
            return Err(RevocationError::Unestablished);
        }
        Ok(())
    }

    /// The realm id this floor is pinned to.
    pub fn realm(&self) -> &Pubkey {
        self.anchors.realm_id()
    }

    /// Sequence number of the installed list; `0` before the first. This is the high-water mark: a list whose
    /// certificate no longer counts keeps its number here.
    pub fn seq(&self) -> u64 {
        self.list.as_ref().map_or(0, |l| l.seq)
    }

    /// The held head, if the certificate that signed it still counts under everything this floor has learned. A head
    /// signed under a revoked or faulted certificate establishes nothing, so it is as good as not held.
    fn counted_head(&self) -> Option<&LedgerHead> {
        self.head
            .as_ref()
            .filter(|h| self.check_cert(&h.cert).is_ok())
    }

    /// When the newest head held was issued; `None` if there is none, or if the certificate that signed it no longer
    /// counts (see [`RevocationFloor::head_cert_counts`]).
    pub fn head_issued_at(&self) -> Option<u64> {
        self.counted_head().map(|h| h.issued_at)
    }

    /// Is the certificate that signed the installed list revoked or faulted, given everything this floor has
    /// learned? Then the list counts for nothing.
    fn list_is_voided(&self) -> bool {
        self.list
            .as_ref()
            .is_some_and(|l| self.check_cert(&l.cert).is_err())
    }

    /// Does the certificate that signed the installed list still count, given everything this floor has learned?
    /// `false` when no list is held. A list whose certificate does not count establishes nothing: the floor is never
    /// fresh while it is the installed list, and it is [behind](RevocationFloor::is_behind).
    pub fn list_cert_counts(&self) -> bool {
        self.list
            .as_ref()
            .is_some_and(|l| self.check_cert(&l.cert).is_ok())
    }

    /// Is this floor behind? Yes when a held head names a list newer than the installed one, and when the installed
    /// list was signed under a certificate that no longer counts (the successor's list is awaited).
    pub fn is_behind(&self) -> bool {
        self.list_is_voided() || self.counted_head().is_some_and(|h| h.seq > self.seq())
    }

    /// The storage track's epochs from the installed list.
    pub fn storage_epochs(&self) -> impl Iterator<Item = &StorageEpoch> {
        self.list.iter().flat_map(|l| l.storage_epochs.iter())
    }

    /// Is `p` named by the installed list? A list that no longer counts still answers (it can only deny more), but
    /// the floor is not fresh while it is installed, so no verification relies on the answer.
    pub fn is_principal_revoked(&self, p: &RealmPrincipal) -> bool {
        self.list.as_ref().is_some_and(|l| l.principals.contains(p))
    }

    pub fn is_chain_revoked(&self, chain_id: &[u8; 32]) -> bool {
        self.list
            .as_ref()
            .is_some_and(|l| l.chains.contains_key(chain_id))
    }

    pub fn is_block_revoked(&self, block_id: &[u8; 32]) -> bool {
        self.list
            .as_ref()
            .is_some_and(|l| l.blocks.contains_key(block_id))
    }

    /// Is the floor current at `now`? A head for exactly the installed list (same sequence number and digest) must be
    /// held, `now <= head.issued_at + max_age`, and the certificates that signed the head **and the list** must still
    /// count: under everything this floor has learned **and** under `anchors`, the revocations the verifier itself
    /// holds. A head or a list signed under a revoked (or faulted) certificate establishes nothing.
    pub(crate) fn is_fresh(
        &self,
        anchors: &TrustAnchors,
        now: u64,
        max_age: u64,
        skew: u64,
    ) -> bool {
        match (&self.list, self.counted_head()) {
            (Some(l), Some(h)) => {
                h.seq == l.seq
                    && h.list_digest == l.digest()
                    && h.issued_at <= now.saturating_add(skew)
                    && now <= h.issued_at.saturating_add(max_age)
                    && anchors.check_cert(&h.cert).is_ok()
                    && self.check_cert(&l.cert).is_ok()
                    && anchors.check_cert(&l.cert).is_ok()
            }
            _ => false,
        }
    }

    /// Does the certificate that signed the held head still count, given everything this floor has learned? `false`
    /// when no head is held. (The verifier additionally checks it against its own anchors.)
    pub fn head_cert_counts(&self) -> bool {
        self.counted_head().is_some()
    }

    /// Learn that the realm root revoked a certificate: the bytes must verify under the pinned root and realm id.
    /// A head or the installed list signed under that certificate stops counting at once (the list keeps its
    /// sequence number, and the successor's list is taken at that number or a higher one), and no list or head under
    /// it is installed afterwards.
    ///
    /// The floor keeps the revocation for good and [`RevocationFloor::to_state`] saves it, so it need not be handed
    /// back after a restore (the verifier's own [`TrustAnchors`] are a separate matter). At most 512 revocations that
    /// no list carries can be saved: a 513th returns [`RevocationError::TooLarge`] and the floor fails closed (it is
    /// unestablished, see [`RevocationFloor::is_established`]) rather than go on without it.
    pub fn add_cert_revocation(&mut self, bytes: &[u8]) -> Result<(), RevocationError> {
        self.ensure_established()?;
        let r = StewardCertRevocation::from_bytes(bytes).map_err(mal)?;
        r.verify(self.anchors.realm_id(), self.anchors.realm_root())
            .map_err(revocation_verify_error)?;
        let mut next = self.clone();
        next.learn(&r);
        self.commit(next, Ok(()))
    }

    /// Keep a verified revocation: its serial stops counting, and the signed bytes are saved. Of two valid
    /// signatures on one `(revoked, successor)` pair the smaller is kept, so the saved bytes do not depend on which
    /// arrived first.
    fn learn(&mut self, r: &StewardCertRevocation) {
        let held = self
            .learned
            .entry((r.revoked_raw(), r.successor_raw()))
            .or_insert_with(|| r.to_bytes());
        *held = r.to_bytes().min(std::mem::take(held));
        self.anchors.merge_revocations([r.revoked_raw()]);
    }

    /// Keep a fault found in `cert`: the serial it carries was seen under a certificate with another signed body. `e`
    /// is what checking `cert` returned; only a serial fault is kept, and only from an object that verified. A 17th
    /// fault cannot be saved, so [`Self::commit`] fails closed.
    fn record_fault(&mut self, e: AnchorError, cert: &StewardCert) {
        let serial = cert.serial_raw();
        if e != AnchorError::SerialFault || self.faults.contains_key(&serial) {
            return;
        }
        let new = cert.to_bytes();
        let Some(prev) = self
            .anchors
            .known_cert(serial)
            .filter(|p| cert_body(p) != cert_body(&new))
            .map(<[u8]>::to_vec)
        else {
            return;
        };
        let mut both = [prev, new];
        both.sort();
        let [lo, hi] = both;
        self.faults.insert(serial, (lo, hi));
        self.anchors.mark_faulted(serial);
    }

    /// Take `next`, a copy of this floor with an operation applied to it, in place of this floor. `outcome` is what
    /// the operation returned. A refused operation leaves the floor as it was, except for the revocations and faults
    /// it taught the floor, which are kept: the floor never forgets one. Whatever is kept must be saveable
    /// (see [`RevocationFloor::to_state`]). If an operation that succeeded would leave more than can be saved, it is
    /// refused (`TooLarge`) and the floor is unchanged. If it taught the floor a revocation or a fault that cannot be
    /// saved, the floor fails closed (`TooLarge`, and the floor is unestablished): the fact is never dropped.
    fn commit(
        &mut self,
        next: Self,
        outcome: Result<(), RevocationError>,
    ) -> Result<(), RevocationError> {
        self.commit_within(next, outcome, MAX_FLOOR_STATE_BYTES)
    }

    /// [`Self::commit`] with the saved form capped at `limit` bytes.
    fn commit_within(
        &mut self,
        next: Self,
        outcome: Result<(), RevocationError>,
        limit: usize,
    ) -> Result<(), RevocationError> {
        let taught = next.learned != self.learned || next.faults != self.faults;
        if outcome.is_ok() || taught {
            if let Err(e) = next.encode_state_within(limit) {
                if taught {
                    self.fail_closed();
                }
                return Err(e);
            }
            *self = next;
        }
        outcome
    }

    /// The floor learned something it cannot keep, and carrying on without it would count a revoked or faulted
    /// certificate again. It keeps nothing, takes nothing, and saves a state that no reader accepts.
    fn fail_closed(&mut self) {
        self.list = None;
        self.head = None;
        self.learned.clear();
        self.faults.clear();
        self.unestablished = Some(overflow_state());
    }

    /// Does `cert` count, given everything this floor has learned?
    pub(crate) fn check_cert(&self, cert: &StewardCert) -> Result<(), AnchorError> {
        self.anchors.check_cert(cert)
    }

    /// Check a certificate carried by a ledger object against the pinned root and what this floor has learned, and
    /// note it. Returns the anchors to keep if the object is taken. The floor is not changed.
    fn admit(&self, cert: &StewardCert) -> Result<TrustAnchors, AnchorError> {
        let mut a = self.anchors.clone();
        a.check_cert(cert)?;
        a.note_cert(cert)?;
        Ok(a)
    }

    /// Install a newer list. Refuses a wrong realm, a certificate that does not count (including one the list or
    /// the floor revokes), a bad signature, a sequence number that is not above the installed one, and a list that
    /// drops anything it may not drop yet.
    ///
    /// A list whose signature and certificate verify teaches the floor the certificate revocations it carries
    /// **before** it is judged, and the floor keeps them whether or not the list is taken: the result does not
    /// depend on whether a revocation or the list that carries it arrived first. Apart from what it learned, the
    /// floor is unchanged on error.
    ///
    /// One exception to "above": when the installed list's certificate no longer counts (the floor has learned it
    /// was revoked, from `add_cert_revocation` or from this very list), the successor's list may carry the **same**
    /// sequence number, and need not keep what the voided list named, which counts for nothing. A lower number is
    /// still refused, and a list under a certificate that does not count is still refused.
    pub fn install(&mut self, list: RevocationList) -> Result<(), RevocationError> {
        self.ensure_established()?;
        self.install_list(list, false)
    }

    /// `restoring` is true only for saved state: a list whose certificate has been revoked or faulted since it was
    /// saved is then held as one that counts for nothing, so that its sequence number is not lost.
    fn install_list(
        &mut self,
        list: RevocationList,
        restoring: bool,
    ) -> Result<(), RevocationError> {
        let realm = *self.anchors.realm_id();
        if list.realm != realm || list.cert.realm() != &realm {
            return Err(RevocationError::WrongRealm);
        }
        let carried = list
            .cert_revocations
            .iter()
            .map(|b| {
                let r = StewardCertRevocation::from_bytes(b).map_err(mal)?;
                r.verify(&realm, self.anchors.realm_root())
                    .map_err(revocation_verify_error)?;
                Ok(r)
            })
            .collect::<Result<Vec<_>, RevocationError>>()?;
        let mut next = self.clone();
        let outcome = next.evaluate_list(list, &carried, restoring);
        self.commit(next, outcome)
    }

    fn evaluate_list(
        &mut self,
        list: RevocationList,
        carried: &[StewardCertRevocation],
        restoring: bool,
    ) -> Result<(), RevocationError> {
        let sig_valid = sig_ok(
            list.cert.signing_key(),
            REVOKED_V2,
            &list.body_bytes(),
            &list.signature,
        );
        let authentic = sig_valid
            && list
                .cert
                .verify(self.anchors.realm_id(), self.anchors.realm_root())
                .is_ok();
        // What a list that verifies carries is root-signed, and each entry has been checked under the root: the floor
        // learns it before it judges the list, and keeps it whether or not the list is taken. So the outcome does not
        // depend on whether a revocation or the list that carries it arrived first.
        if authentic {
            for r in carried {
                self.learn(r);
            }
        }
        let anchors = match self.admit(&list.cert) {
            Ok(a) => Some(a),
            Err(AnchorError::Revoked | AnchorError::SerialFault) if restoring => None,
            Err(e) => {
                if authentic {
                    self.record_fault(e, &list.cert);
                }
                return Err(cert_error(e));
            }
        };
        if !sig_valid {
            return Err(RevocationError::BadSignature);
        }
        let replaces_voided = self.list_is_voided();
        if list.seq < self.seq() || (list.seq == self.seq() && !replaces_voided) {
            return Err(RevocationError::NotNewer {
                installed: self.seq(),
                offered: list.seq,
            });
        }
        if let (Some(old), false) = (&self.list, replaces_voided) {
            if !is_cumulative(old, &list) {
                return Err(RevocationError::NotCumulative);
            }
        }
        if let Some(anchors) = anchors {
            self.anchors = anchors;
        }
        self.list = Some(list);
        Ok(())
    }

    /// Hold `head` if it is newer, by `(seq, issued_at)`, than the one held. An equal head is a no-op; an older
    /// one is refused. A head dated more than the largest clock skew (30 seconds) after `now_unix` is refused
    /// ([`RevocationError::FutureHead`]): it would otherwise outrank every correctly dated head for its list. A held
    /// head that is itself dated in the future of `now_unix` (the clock has moved back) is replaced by any valid head
    /// for the same or a newer list.
    pub fn install_head(&mut self, head: LedgerHead, now_unix: u64) -> Result<(), RevocationError> {
        self.install_head_at(head, Some(now_unix))
    }

    /// `now` is `None` only when restoring saved state: a clock that is wrong at start-up must not make a good
    /// state unreadable (the freshness check refuses a head from the future all the same).
    fn install_head_at(
        &mut self,
        head: LedgerHead,
        now: Option<u64>,
    ) -> Result<(), RevocationError> {
        self.ensure_established()?;
        let realm = *self.anchors.realm_id();
        if head.realm != realm || head.cert.realm() != &realm {
            return Err(RevocationError::WrongRealm);
        }
        let mut next = self.clone();
        let outcome = next.evaluate_head(head, now);
        self.commit(next, outcome)
    }

    fn evaluate_head(&mut self, head: LedgerHead, now: Option<u64>) -> Result<(), RevocationError> {
        let sig_valid = sig_ok(
            head.cert.signing_key(),
            HEAD_V2,
            &head.body_bytes(),
            &head.signature,
        );
        let authentic = sig_valid
            && head
                .cert
                .verify(self.anchors.realm_id(), self.anchors.realm_root())
                .is_ok();
        // `now` is `None` only when restoring saved state: a head whose certificate has been revoked or faulted since
        // it was saved is then dropped (it would count for nothing), not a reason to lose the state.
        let anchors = match self.admit(&head.cert) {
            Ok(a) => Some(a),
            Err(AnchorError::Revoked | AnchorError::SerialFault) if now.is_none() => None,
            Err(e) => {
                if authentic {
                    self.record_fault(e, &head.cert);
                }
                return Err(cert_error(e));
            }
        };
        if !sig_valid {
            return Err(RevocationError::BadSignature);
        }
        let Some(anchors) = anchors else {
            return Ok(());
        };
        let in_future =
            |issued_at: u64| now.is_some_and(|n| issued_at > n.saturating_add(MAX_CLOCK_SKEW_SECS));
        if in_future(head.issued_at) {
            return Err(RevocationError::FutureHead);
        }
        // A held head whose certificate no longer counts is as good as none: anything valid replaces it.
        if let Some(held) = self.counted_head() {
            let (h, n) = ((held.seq, held.issued_at), (head.seq, head.issued_at));
            if in_future(held.issued_at) {
                if head.seq < held.seq {
                    return Err(RevocationError::NotNewer {
                        installed: held.seq,
                        offered: head.seq,
                    });
                }
            } else {
                if n < h {
                    return Err(RevocationError::NotNewer {
                        installed: held.seq,
                        offered: head.seq,
                    });
                }
                if n == h {
                    return Ok(());
                }
            }
        }
        self.anchors = anchors;
        self.head = Some(head);
        Ok(())
    }

    /// The state to persist: see the module documentation for what it holds.
    ///
    /// This is [`RevocationError::TooLarge`] only if the floor holds more than the saved form allows
    /// ([`MAX_FLOOR_STATE_BYTES`], at most 512 pending revocations, at most 16 faults). A floor that is only changed
    /// through its own methods never does: an operation that would leave it holding more is refused and leaves it
    /// unchanged, or, when it taught the floor a revocation or a fault that cannot be saved, makes the floor
    /// unestablished (see the module documentation), and its state is then one that no reader accepts.
    pub fn to_state(&self) -> Result<FloorState, RevocationError> {
        if let Some(saved) = &self.unestablished {
            // Hand back what was lost, untouched, rather than overwrite it with an empty floor.
            return Ok(FloorState {
                bytes: saved.clone(),
            });
        }
        self.encode_state().map(|bytes| FloorState { bytes })
    }

    /// The saved form of this floor, or `TooLarge` if it would hold more than the format allows.
    fn encode_state(&self) -> Result<Vec<u8>, RevocationError> {
        self.encode_state_within(MAX_FLOOR_STATE_BYTES)
    }

    /// [`Self::encode_state`] with the whole state capped at `limit` bytes.
    fn encode_state_within(&self, limit: usize) -> Result<Vec<u8>, RevocationError> {
        let carried: BTreeSet<(u32, u32)> = self
            .list
            .iter()
            .flat_map(|l| l.cert_revocations.iter())
            .filter_map(|b| revocation_pair(b))
            .collect();
        let crev: Vec<Value> = self
            .learned
            .iter()
            .filter(|(pair, _)| !carried.contains(pair))
            .map(|(_, b)| Value::Bytes(b.clone()))
            .collect();
        if crev.len() > MAX_SAVED_REVOCATIONS || self.faults.len() > MAX_SAVED_FAULTS {
            return Err(RevocationError::TooLarge);
        }
        let mut m = vec![("v".to_owned(), Value::Uint(FLOOR_STATE_VERSION))];
        if let Some(l) = &self.list {
            m.push(("list".into(), Value::Bytes(l.to_cbor())));
        }
        // A head whose certificate no longer counts keeps nothing fresh, so it is not kept. (A list whose certificate
        // no longer counts is kept: its number is the high-water mark.)
        if let Some(h) = self.counted_head() {
            m.push(("head".into(), Value::Bytes(h.to_cbor())));
        }
        if !crev.is_empty() {
            m.push(("crev".into(), Value::Array(crev)));
        }
        if !self.faults.is_empty() {
            let cflt = self
                .faults
                .values()
                .map(|(a, b)| Value::Array(vec![Value::Bytes(a.clone()), Value::Bytes(b.clone())]));
            m.push(("cflt".into(), Value::Array(cflt.collect())));
        }
        let body =
            cbor::encode_limited(&Value::Map(m), limit.saturating_sub(FLOOR_STATE_TAG.len()))
                .map_err(|_| RevocationError::TooLarge)?;
        Ok([FLOOR_STATE_TAG, &body].concat())
    }

    /// Restore a floor from stored state, verifying every signature again under `anchors`. State that is empty,
    /// truncated, corrupt, for another realm, in any other format, or that no longer verifies is never read as an
    /// empty floor at sequence 0: the result is an *unestablished* floor ([`RevocationFloor::is_established`]),
    /// which is never fresh, so every check that needs a floor is denied. Any entry that is wrong, out of order,
    /// repeated or over a bound makes the whole state unestablished; none is skipped.
    ///
    /// The revocations and faults in the state are checked and applied **before** the list and head are installed,
    /// so a list that was void when saved comes back void, and a serial that was faulted stays faulted, whatever
    /// `anchors` hold. A list or head that verifies but whose certificate is revoked or faulted (by the state, or by
    /// `anchors`) is not corrupt: it counts for nothing. The list stays installed as the high-water mark (so the
    /// floor is established, behind, and takes the successor's list at that number or a higher one), and the head is
    /// not held. Restoring a head does not look at the clock; freshness does.
    ///
    /// The floor starts from a copy of `anchors`, certificates seen included: the certificates the floor itself had
    /// seen before it was saved are not part of the saved state (see the module documentation), so hand `anchors`
    /// every steward certificate the enforcer holds ([`TrustAnchors::add_cert`]) first.
    ///
    /// The state is only as new as the last [`RevocationFloor::to_state`]: restoring an older copy restores an older
    /// high-water mark and fewer revocations, so keep the state where only the enforcer can write it.
    pub fn from_state(state: &FloorState, anchors: &TrustAnchors) -> Self {
        Self::restore(state, anchors).unwrap_or_else(|_| Self {
            anchors: anchors.clone(),
            list: None,
            head: None,
            learned: BTreeMap::new(),
            faults: BTreeMap::new(),
            unestablished: Some(state.bytes.clone()),
        })
    }

    fn restore(state: &FloorState, anchors: &TrustAnchors) -> Result<Self, RevocationError> {
        let body = state
            .bytes
            .strip_prefix(FLOOR_STATE_TAG)
            .ok_or_else(|| mal("not saved floor state"))?;
        // The cap is on the whole state, tag included.
        let body = cbor::decode_limited(body, MAX_FLOOR_STATE_BYTES - FLOOR_STATE_TAG.len())
            .map_err(mal)?;
        let mut f = Fields::new(body).map_err(mal)?;
        if f.req("v").and_then(Value::into_uint).map_err(mal)? != FLOOR_STATE_VERSION {
            return Err(mal("unsupported floor state version"));
        }
        let bytes_of = |v: Option<Value>| v.map(Value::into_bytes).transpose().map_err(mal);
        let list = bytes_of(f.opt("list"))?;
        let head = bytes_of(f.opt("head"))?;
        let crev = f.opt("crev").map(saved_revocations).transpose()?;
        let cflt = f.opt("cflt").map(saved_faults).transpose()?;
        f.finish().map_err(mal)?;
        let (realm, root) = (*anchors.realm_id(), *anchors.realm_root());
        let mut floor = Self::new(anchors);
        for (a, b) in cflt.into_iter().flatten() {
            let serial = verified_fault(&a, &b, &realm, &root)?;
            floor.anchors.mark_faulted(serial);
            if floor.faults.insert(serial, (a, b)).is_some() {
                return Err(mal("one saved fault per serial"));
            }
        }
        for b in crev.iter().flatten() {
            let r = StewardCertRevocation::from_bytes(b).map_err(mal)?;
            r.verify(&realm, &root).map_err(revocation_verify_error)?;
            floor.learn(&r);
        }
        if let Some(l) = list {
            let l = RevocationList::from_cbor(&l)?;
            let saved: BTreeSet<(u32, u32)> = crev
                .iter()
                .flatten()
                .filter_map(|b| revocation_pair(b))
                .collect();
            let overlaps = l
                .cert_revocations
                .iter()
                .filter_map(|b| revocation_pair(b))
                .any(|pair| saved.contains(&pair));
            if overlaps {
                return Err(mal("a revocation is saved twice"));
            }
            floor.install_list(l, true)?;
        }
        if let Some(h) = head {
            floor.install_head_at(LedgerHead::from_cbor(&h)?, None)?;
        }
        Ok(floor)
    }
}

/// The `crev` array of a saved state: 1 to 512 entries of 104 bytes, strictly ascending, one per
/// `(revoked, successor)`. Signatures are checked by the caller.
fn saved_revocations(v: Value) -> Result<Vec<Vec<u8>>, RevocationError> {
    let entries = v
        .into_array()
        .and_then(|a| {
            a.into_iter()
                .map(Value::into_bytes)
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(mal)?;
    if entries.is_empty() || entries.len() > MAX_SAVED_REVOCATIONS {
        return Err(mal("a saved revocation list holds 1 to 512 entries"));
    }
    if !strictly_ascending(&entries) {
        return Err(mal("saved revocations must be sorted and unique"));
    }
    let mut pairs = BTreeSet::new();
    for b in &entries {
        let pair = revocation_pair(b).ok_or_else(|| mal("a saved revocation is 104 bytes"))?;
        if !pairs.insert(pair) {
            return Err(mal("one saved revocation per (revoked, successor)"));
        }
    }
    Ok(entries)
}

/// The `cflt` array of a saved state: 1 to 16 pairs of certificates, strictly ascending, one per serial.
fn saved_faults(v: Value) -> Result<Vec<FaultPair>, RevocationError> {
    let entries = v
        .into_array()
        .and_then(|a| {
            a.into_iter()
                .map(|p| {
                    let mut it = p.into_array()?.into_iter();
                    let (Some(a), Some(b), None) = (it.next(), it.next(), it.next()) else {
                        return Err("expected a pair of certificates".to_owned());
                    };
                    Ok((a.into_bytes()?, b.into_bytes()?))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(mal)?;
    if entries.is_empty() || entries.len() > MAX_SAVED_FAULTS {
        return Err(mal("a saved fault list holds 1 to 16 entries"));
    }
    if !strictly_ascending(&entries) {
        return Err(mal("saved faults must be sorted and unique"));
    }
    Ok(entries)
}

/// Check that `a` and `b` are two certificates of one serial that the root signed, with different signed bodies, `a`
/// the smaller (so the one with the smaller body); that is the whole of a fault. Returns the serial.
fn verified_fault(
    a: &[u8],
    b: &[u8],
    realm: &[u8; 32],
    root: &[u8; 32],
) -> Result<u32, RevocationError> {
    let (ca, cb) = (
        StewardCert::from_bytes(a).map_err(mal)?,
        StewardCert::from_bytes(b).map_err(mal)?,
    );
    for c in [&ca, &cb] {
        c.verify(realm, root)
            .map_err(|_| RevocationError::UntrustedCert)?;
    }
    if ca.serial_raw() != cb.serial_raw() || cert_body(a) == cert_body(b) || a >= b {
        return Err(mal(
            "a fault is two certificates of one serial with different bodies, smaller first",
        ));
    }
    Ok(ca.serial_raw())
}

/// May `new` follow `old`? Principals, certificate revocations and storage tags never drop; an epoch never
/// falls; a chain or block entry drops only once `new` was issued after the entry's `prune_after`.
fn is_cumulative(old: &RevocationList, new: &RevocationList) -> bool {
    let keeps = |o: &BTreeMap<[u8; 32], u64>, n: &BTreeMap<[u8; 32], u64>| {
        o.iter().all(|(id, prune_after)| match n.get(id) {
            Some(p) => p >= prune_after,
            None => new.issued_at > *prune_after,
        })
    };
    old.principals.is_subset(&new.principals)
        && keeps(&old.chains, &new.chains)
        && keeps(&old.blocks, &new.blocks)
        && old.storage_epochs.iter().all(|o| {
            new.storage_epochs
                .iter()
                .any(|n| n.tag == o.tag && n.epoch >= o.epoch)
        })
        && old
            .cert_revocations
            .iter()
            .all(|o| new.cert_revocations.contains(o))
}

#[cfg(test)]
mod tests {
    use super::super::anchor::{test_issue, test_realm_id};
    use super::*;

    fn floor_with_a_list() -> RevocationFloor {
        let realm = SigningKey::from_bytes(&[1; 32]);
        let steward = SigningKey::from_bytes(&[2; 32]);
        let anchors =
            TrustAnchors::own(realm.verifying_key().to_bytes(), test_realm_id(&realm)).unwrap();
        let cert = test_issue(&realm, 1, steward.verifying_key().to_bytes());
        let list = RevocationList::sign(
            &steward,
            &cert,
            5,
            1_000,
            BTreeSet::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            vec![],
            vec![],
        )
        .unwrap();
        let mut floor = RevocationFloor::new(&anchors);
        floor.install(list).unwrap();
        floor
    }

    #[test]
    fn a_state_that_does_not_fit_is_an_error_and_a_refused_commit_leaves_the_floor_alone() {
        let mut floor = floor_with_a_list();
        let size = floor.encode_state().unwrap().len();
        // The cap is on the whole state, exactly.
        assert_eq!(floor.encode_state_within(size).unwrap().len(), size);
        assert_eq!(
            floor.encode_state_within(size - 1),
            Err(RevocationError::TooLarge)
        );
        assert_eq!(floor.encode_state_within(0), Err(RevocationError::TooLarge));
        // A change that would leave the floor too big to save is not made, whatever the operation said...
        let before = floor.to_state().unwrap();
        let mut next = floor.clone();
        next.list = None;
        assert_eq!(
            floor.commit_within(next, Ok(()), 1),
            Err(RevocationError::TooLarge)
        );
        assert_eq!(floor.to_state().unwrap(), before);
        // ...and a refused operation that taught the floor something that cannot be saved is not dropped: the floor
        // fails closed.
        let mut next = floor.clone();
        next.learned.insert((7, 8), vec![0; 104]);
        let refused = Err(RevocationError::NotNewer {
            installed: 5,
            offered: 5,
        });
        let mut dead = floor.clone();
        assert_eq!(
            dead.commit_within(next.clone(), refused.clone(), 1),
            Err(RevocationError::TooLarge)
        );
        assert!(!dead.is_established());
        assert_eq!(dead.to_state().unwrap().as_bytes(), &overflow_state()[..]);
        assert_eq!(floor.to_state().unwrap(), before);
        // With room, the lesson is kept and the refusal is still what the caller hears.
        assert_eq!(
            floor.commit_within(next, refused.clone(), size + 1_000),
            refused
        );
        assert_ne!(floor.to_state().unwrap(), before);
        // An operation that taught nothing and was refused changes nothing, even when the cap is 1.
        let same = floor.clone();
        let kept = floor.to_state().unwrap();
        assert_eq!(floor.commit_within(same, refused.clone(), 1), refused);
        assert_eq!(floor.to_state().unwrap(), kept);
    }
}
