//! Trust anchors: the realm a verifier pins, and the steward certificates it admits under it.
//!
//! A realm is pinned by two independent values: the **realm id** (32 bytes chosen when the realm is created, and
//! unrelated to any key) and the **realm root** (the Ed25519 public key whose private half stays offline). The id
//! names the realm in every certificate, token, principal and ledger object; the root only signs steward
//! certificates and their revocations. A realm that is re-keyed under a new id therefore shares no valid object with
//! the realm it replaces, even if the new realm keeps the old root key.
//!
//! A steward key, certified by the root, signs root grants, ledger lists and ledger heads. A certificate is
//! identified by `(realm id, serial)`: the root never reuses a serial, and no hash of a certificate is carried
//! anywhere.
//!
//! A certificate counts only if it names the pinned realm id, verifies under the pinned root, and its serial is not
//! revoked. A certificate is its signed body (the first 100 bytes: realm id, serial, both keys). Two certificates with
//! the same serial and different bodies are a serial fault: neither counts. The same body under a second valid root
//! signature is the same certificate, as in the storage track; the smaller signature is the one kept.
//!
//! The certificate and revocation byte layouts are the storage track's (section "Steward certificate" of its
//! head-rule specification), and `tests/cap_interop.rs` checks them against certificates that track produced.
//! Everything that depends on those bytes lives in the private `layout` module of this file, so a change there
//! stays in one place. They are provisional until that track freezes them.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, VerifyingKey};
use thiserror::Error;

use super::resource::Resource;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AnchorError {
    #[error("certificate or revocation has the wrong length")]
    Malformed,
    #[error("a public key in the certificate is not a valid, canonical, non-small-order key")]
    BadKey,
    #[error("signature does not verify under the pinned realm root")]
    BadSignature,
    #[error("signed for a different realm")]
    WrongRealm,
    #[error("the realm id must be 32 bytes that are neither all zero nor the realm root key")]
    BadRealmId,
    #[error("certificate serial is revoked")]
    Revoked,
    #[error("two certificates with different signed bodies carry this serial")]
    SerialFault,
}

// ---------------------------------------------------------------------------------------------------------------
// PROVISIONAL: byte layouts owned by the storage track.
// ---------------------------------------------------------------------------------------------------------------
mod layout {
    /// Signing domain of a steward certificate.
    pub(super) const CERT_DOMAIN: &[u8] = b"benixos-d1 v4 steward cert\0";
    /// Signing domain of a steward certificate revocation.
    pub(super) const REVOKE_DOMAIN: &[u8] = b"benixos-d1 v4 steward cert revoke\0";

    /// `realm id(32) ‖ serial u32be ‖ sign_pub(32) ‖ seal_pub(32) ‖ sig(64)`.
    pub(super) const CERT_LEN: usize = 32 + 4 + 32 + 32 + 64;
    pub(super) const CERT_BODY_LEN: usize = CERT_LEN - 64;
    /// `realm id(32) ‖ revoked u32be ‖ successor u32be ‖ sig(64)`.
    pub(super) const REVOKE_LEN: usize = 32 + 4 + 4 + 64;
    pub(super) const REVOKE_BODY_LEN: usize = REVOKE_LEN - 64;
}

/// Known small-order X25519 public values (little-endian), after clearing the top bit.
const X25519_SMALL_ORDER: [[u8; 32]; 7] = {
    const fn with_tail(first: u8, mid: u8, last: u8) -> [u8; 32] {
        let mut b = [mid; 32];
        b[0] = first;
        b[31] = last;
        b
    }
    let mut zero = [0u8; 32];
    zero[0] = 0;
    let mut one = [0u8; 32];
    one[0] = 1;
    [
        zero,
        one,
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        // p - 1, p and p + 1, where p = 2^255 - 19.
        with_tail(0xec, 0xff, 0x7f),
        with_tail(0xed, 0xff, 0x7f),
        with_tail(0xee, 0xff, 0x7f),
    ]
};

/// Is `k` a canonical Ed25519 public key that is not a small-order point? Nothing signed under another key can be
/// checked against it, so no certificate and no token may name one.
pub(crate) fn sign_key_ok(k: &[u8; 32]) -> bool {
    match VerifyingKey::from_bytes(k) {
        // Canonical: re-compressing the decoded point gives back exactly these bytes. Not small order.
        Ok(vk) => !vk.is_weak() && vk.to_edwards().compress().to_bytes() == *k,
        Err(_) => false,
    }
}

/// Is `k` the one canonical encoding of an X25519 public key it can be, and not a small-order point? X25519 reads
/// `u` and `u + p` (and a set top bit) as the same key, so a key is accepted only if its top bit is clear and its
/// little-endian value is below `p = 2^255 - 19`; two verifiers of one certificate must agree on that.
fn seal_key_ok(k: &[u8; 32]) -> bool {
    k[31] & 0x80 == 0 && below_field_prime(k) && !X25519_SMALL_ORDER.contains(k)
}

/// Is the value of `k`, read as a little-endian integer with the top bit cleared, below `p = 2^255 - 19`? It is `p`
/// or more exactly when the top byte is `0x7f`, bytes 1 to 30 are all `0xff`, and byte 0 is at least `0xed`.
fn below_field_prime(k: &[u8; 32]) -> bool {
    let at_or_above_p = k[31] & 0x7f == 0x7f && k[1..31].iter().all(|b| *b == 0xff) && k[0] >= 0xed;
    !at_or_above_p
}

/// The signed body of a 164-byte certificate: everything but the root's signature. Two certificates are the same
/// certificate exactly when their bodies are equal.
pub(crate) fn cert_body(cert: &[u8]) -> &[u8] {
    &cert[..layout::CERT_BODY_LEN]
}

fn root_key(root: &[u8; 32]) -> Result<VerifyingKey, AnchorError> {
    VerifyingKey::from_bytes(root).map_err(|_| AnchorError::BadSignature)
}

fn verify_signed(
    root: &[u8; 32],
    domain: &[u8],
    body: &[u8],
    sig: &[u8; 64],
) -> Result<(), AnchorError> {
    let mut msg = Vec::with_capacity(domain.len() + body.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(body);
    root_key(root)?
        .verify_strict(&msg, &Signature::from_bytes(sig))
        .map_err(|_| AnchorError::BadSignature)
}

/// A steward certificate: the realm root's statement that `signing_key` may act as the realm's steward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StewardCert {
    realm: [u8; 32],
    serial: u32,
    signing_key: [u8; 32],
    seal_key: [u8; 32],
    signature: [u8; 64],
}

impl StewardCert {
    /// Parse the certificate bytes and check that both public keys are valid, canonical and not of small order.
    /// This does **not** check the signature: use [`StewardCert::verify`] or [`TrustAnchors::check_cert`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, AnchorError> {
        let b: &[u8; layout::CERT_LEN] = b.try_into().map_err(|_| AnchorError::Malformed)?;
        let arr = |r: std::ops::Range<usize>| -> [u8; 32] { b[r].try_into().expect("fixed range") };
        let cert = Self {
            realm: arr(0..32),
            serial: u32::from_be_bytes(b[32..36].try_into().expect("fixed range")),
            signing_key: arr(36..68),
            seal_key: arr(68..100),
            signature: b[100..164].try_into().expect("fixed range"),
        };
        if !sign_key_ok(&cert.signing_key) || !seal_key_ok(&cert.seal_key) {
            return Err(AnchorError::BadKey);
        }
        Ok(cert)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(layout::CERT_LEN);
        v.extend_from_slice(&self.realm);
        v.extend_from_slice(&self.serial.to_be_bytes());
        v.extend_from_slice(&self.signing_key);
        v.extend_from_slice(&self.seal_key);
        v.extend_from_slice(&self.signature);
        v
    }

    /// The realm this certificate is for: the realm id.
    pub fn realm(&self) -> &[u8; 32] {
        &self.realm
    }

    /// The certificate's serial. The realm root assigns serials in strictly increasing order and never reuses one.
    pub fn serial(&self) -> u64 {
        u64::from(self.serial)
    }

    pub(crate) fn serial_raw(&self) -> u32 {
        self.serial
    }

    /// The key that signs grants, lists and heads under this certificate.
    pub fn signing_key(&self) -> &[u8; 32] {
        &self.signing_key
    }

    /// The key a registration is sealed to (carried for the storage track; unused by this crate).
    pub fn seal_key(&self) -> &[u8; 32] {
        &self.seal_key
    }

    /// Check the realm id and the root's signature. `realm_id` and `realm_root` are the pinned pair.
    pub fn verify(&self, realm_id: &[u8; 32], realm_root: &[u8; 32]) -> Result<(), AnchorError> {
        if &self.realm != realm_id {
            return Err(AnchorError::WrongRealm);
        }
        verify_signed(
            realm_root,
            layout::CERT_DOMAIN,
            &self.to_bytes()[..layout::CERT_BODY_LEN],
            &self.signature,
        )
    }
}

/// The realm root's statement that a steward certificate no longer counts. It names the revoked serial and the
/// serial of its successor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StewardCertRevocation {
    realm: [u8; 32],
    revoked: u32,
    successor: u32,
    signature: [u8; 64],
}

impl StewardCertRevocation {
    pub fn from_bytes(b: &[u8]) -> Result<Self, AnchorError> {
        let b: &[u8; layout::REVOKE_LEN] = b.try_into().map_err(|_| AnchorError::Malformed)?;
        Ok(Self {
            realm: b[0..32].try_into().expect("fixed range"),
            revoked: u32::from_be_bytes(b[32..36].try_into().expect("fixed range")),
            successor: u32::from_be_bytes(b[36..40].try_into().expect("fixed range")),
            signature: b[40..104].try_into().expect("fixed range"),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(layout::REVOKE_LEN);
        v.extend_from_slice(&self.realm);
        v.extend_from_slice(&self.revoked.to_be_bytes());
        v.extend_from_slice(&self.successor.to_be_bytes());
        v.extend_from_slice(&self.signature);
        v
    }

    /// The realm this revocation is for: the realm id.
    pub fn realm(&self) -> &[u8; 32] {
        &self.realm
    }

    pub fn revoked_serial(&self) -> u64 {
        u64::from(self.revoked)
    }

    pub(crate) fn revoked_raw(&self) -> u32 {
        self.revoked
    }

    pub(crate) fn successor_raw(&self) -> u32 {
        self.successor
    }

    pub fn successor_serial(&self) -> u64 {
        u64::from(self.successor)
    }

    /// Check the realm id and the root's signature. `realm_id` and `realm_root` are the pinned pair.
    pub fn verify(&self, realm_id: &[u8; 32], realm_root: &[u8; 32]) -> Result<(), AnchorError> {
        if &self.realm != realm_id {
            return Err(AnchorError::WrongRealm);
        }
        verify_signed(
            realm_root,
            layout::REVOKE_DOMAIN,
            &self.to_bytes()[..layout::REVOKE_BODY_LEN],
            &self.signature,
        )
    }
}

/// A root a verifier trusts.
///
/// `Peer` (a foreign realm, limited to a scope) is reserved: it cannot be built outside this crate.
///
/// ```compile_fail,E0639
/// use identity_kit::cap::{Anchor, Resource};
/// let _ = Anchor::Peer { realm_root: [0; 32], scope: Resource::parse("/app/x").unwrap() };
/// ```
///
/// ```
/// use identity_kit::cap::Anchor;
/// let _own = Anchor::Own { realm_root: [7; 32], realm_id: [8; 32] };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Anchor {
    /// The household's own realm: its root key and its id.
    Own {
        realm_root: [u8; 32],
        realm_id: [u8; 32],
    },
    /// Reserved for a later release.
    #[non_exhaustive]
    Peer {
        realm_root: [u8; 32],
        realm_id: [u8; 32],
        scope: Resource,
    },
}

/// The pinned realm (root key and id) and what is known about its steward certificates.
#[derive(Debug, Clone)]
pub struct TrustAnchors {
    anchors: Vec<Anchor>,
    realm_root: [u8; 32],
    realm_id: [u8; 32],
    revoked: BTreeSet<u32>,
    known: BTreeMap<u32, Vec<u8>>,
    faulted: BTreeSet<u32>,
}

impl TrustAnchors {
    /// Trust the realm with this root key and this id, and nothing else. The id is chosen independently of every
    /// key when the realm is created; one that is all zeros or equal to the root key is refused
    /// ([`AnchorError::BadRealmId`]).
    ///
    /// ```
    /// use identity_kit::cap::{AnchorError, TrustAnchors};
    /// let root = [7u8; 32];
    /// assert!(TrustAnchors::own(root, [8; 32]).is_ok());
    /// assert_eq!(TrustAnchors::own(root, root).unwrap_err(), AnchorError::BadRealmId);
    /// assert_eq!(TrustAnchors::own(root, [0; 32]).unwrap_err(), AnchorError::BadRealmId);
    /// ```
    pub fn own(realm_root: [u8; 32], realm_id: [u8; 32]) -> Result<Self, AnchorError> {
        if realm_id == [0; 32] || realm_id == realm_root {
            return Err(AnchorError::BadRealmId);
        }
        Ok(Self {
            anchors: vec![Anchor::Own {
                realm_root,
                realm_id,
            }],
            realm_root,
            realm_id,
            revoked: BTreeSet::new(),
            known: BTreeMap::new(),
            faulted: BTreeSet::new(),
        })
    }

    /// The pinned realm id: what every certificate, token, principal and ledger object of the realm names.
    pub fn realm_id(&self) -> &[u8; 32] {
        &self.realm_id
    }

    /// The pinned realm root key: what verifies certificates and their revocations.
    pub fn realm_root(&self) -> &[u8; 32] {
        &self.realm_root
    }

    pub fn anchors(&self) -> &[Anchor] {
        &self.anchors
    }

    /// Learn that the root revoked a certificate. The revocation must verify under the pinned root.
    pub fn add_cert_revocation(&mut self, bytes: &[u8]) -> Result<(), AnchorError> {
        let r = StewardCertRevocation::from_bytes(bytes)?;
        r.verify(&self.realm_id, &self.realm_root)?;
        self.revoked.insert(r.revoked_raw());
        Ok(())
    }

    /// Record a certificate the verifier has seen. An enforcer calls this for every certificate it holds when it
    /// starts: a [`RevocationFloor`](super::RevocationFloor) does not save the certificates it has seen. If a
    /// certificate with a different signed body and the same serial was seen before, the serial is faulted: neither
    /// counts, now or later. The same body under another root signature is the same certificate: nothing is
    /// faulted, and the smaller signature is the one kept.
    pub fn add_cert(&mut self, bytes: &[u8]) -> Result<(), AnchorError> {
        let cert = StewardCert::from_bytes(bytes)?;
        cert.verify(&self.realm_id, &self.realm_root)?;
        self.note_cert(&cert)
    }

    /// Record an already verified certificate; see [`TrustAnchors::add_cert`].
    pub(crate) fn note_cert(&mut self, cert: &StewardCert) -> Result<(), AnchorError> {
        let serial = cert.serial_raw();
        let bytes = cert.to_bytes();
        match self.known.get_mut(&serial) {
            Some(prev) if cert_body(prev) != cert_body(&bytes) => {
                self.faulted.insert(serial);
                Err(AnchorError::SerialFault)
            }
            Some(prev) => {
                // The same body, so the bytes differ only in the signature: keep the smaller one.
                if bytes < *prev {
                    *prev = bytes;
                }
                Ok(())
            }
            None => {
                self.known.insert(serial, bytes);
                Ok(())
            }
        }
    }

    /// The certificate this verifier has seen under `serial`, if any.
    pub(crate) fn known_cert(&self, serial: u32) -> Option<&[u8]> {
        self.known.get(&serial).map(Vec::as_slice)
    }

    /// Mark a serial as faulted: two certificates with different bodies under it, both verified by the caller.
    pub(crate) fn mark_faulted(&mut self, serial: u32) {
        self.faulted.insert(serial);
    }

    /// Learn that these serials are revoked (already verified by the caller).
    pub(crate) fn merge_revocations(&mut self, serials: impl IntoIterator<Item = u32>) {
        self.revoked.extend(serials);
    }

    /// Does `cert` count? It must verify under the pinned root, its serial must not be revoked, and no certificate
    /// with a different signed body may share its serial.
    pub fn check_cert(&self, cert: &StewardCert) -> Result<(), AnchorError> {
        cert.verify(&self.realm_id, &self.realm_root)?;
        let serial = cert.serial_raw();
        if self.revoked.contains(&serial) {
            return Err(AnchorError::Revoked);
        }
        if self.faulted.contains(&serial) {
            return Err(AnchorError::SerialFault);
        }
        match self.known.get(&serial) {
            Some(prev) if cert_body(prev) != cert_body(&cert.to_bytes()) => {
                Err(AnchorError::SerialFault)
            }
            _ => Ok(()),
        }
    }
}

/// Test helper: the realm id the unit tests give the realm whose root key is `realm_key`'s: never equal to it.
#[cfg(test)]
pub(crate) fn test_realm_id(realm_key: &ed25519_dalek::SigningKey) -> [u8; 32] {
    let mut id = realm_key.verifying_key().to_bytes();
    id.iter_mut().for_each(|b| *b ^= 0xa5);
    id
}

/// Test helper: a certificate for `steward_pub` signed by `realm_key`.
#[cfg(test)]
pub(crate) fn test_issue(
    realm_key: &ed25519_dalek::SigningKey,
    serial: u32,
    steward_pub: [u8; 32],
) -> StewardCert {
    use ed25519_dalek::Signer;
    let mut body = Vec::with_capacity(layout::CERT_BODY_LEN);
    body.extend_from_slice(&test_realm_id(realm_key));
    body.extend_from_slice(&serial.to_be_bytes());
    body.extend_from_slice(&steward_pub);
    body.extend_from_slice(&[9u8; 32]);
    let mut msg = layout::CERT_DOMAIN.to_vec();
    msg.extend_from_slice(&body);
    body.extend_from_slice(&realm_key.sign(&msg).to_bytes());
    StewardCert::from_bytes(&body).expect("test certificate")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_order_x25519_values_are_refused_with_or_without_the_top_bit() {
        for k in X25519_SMALL_ORDER {
            assert!(!seal_key_ok(&k));
            let mut hi = k;
            hi[31] |= 0x80;
            assert!(!seal_key_ok(&hi));
        }
        let mut ok = [9u8; 32];
        assert!(seal_key_ok(&ok));
        ok[31] = 0x80 | 9;
        assert!(!seal_key_ok(&ok), "top bit set is not canonical");
    }

    /// `p = 2^255 - 19`, little-endian, plus `n` (at most 18, which is `2^255 - 1`).
    fn p_plus(n: u8) -> [u8; 32] {
        assert!(n <= 18);
        let mut k = [0xff; 32];
        k[31] = 0x7f;
        k[0] = 0xed + n;
        k
    }

    #[test]
    fn non_canonical_seal_keys_from_p_up_to_2_255_minus_1_are_refused() {
        // p - 2 is the largest canonical value that is not a small-order point; p - 1 is small order.
        let mut p_minus_2 = p_plus(0);
        p_minus_2[0] = 0xeb;
        assert!(seal_key_ok(&p_minus_2));
        // p, p + 1, p + 2, ... 2^255 - 1 (that is p + 18): every one is a second spelling of a key.
        for n in 0..=18u8 {
            assert!(!seal_key_ok(&p_plus(n)), "p + {n}");
        }
        assert_eq!(p_plus(18), {
            let mut m = [0xff; 32];
            m[31] = 0x7f;
            m
        });
        // The same low bytes with anything lower in any middle byte are different, ordinary (canonical) keys.
        for i in 1..=30 {
            let mut below = p_plus(2);
            below[i] = 0xfe;
            assert!(seal_key_ok(&below), "byte {i}");
        }
        // Nor does a lower top byte make a key non-canonical: only the value 2^255 - 19 and above does.
        let mut lower_top = p_plus(2);
        lower_top[31] = 0x7e;
        assert!(seal_key_ok(&lower_top));
        lower_top[31] = 0x00;
        assert!(seal_key_ok(&lower_top));
        // 0xec in the low byte is p - 1 (small order); 0xed is already p.
        let mut low = p_plus(0);
        low[0] = 0xec;
        assert!(!seal_key_ok(&low));
        assert!(seal_key_ok(
            &[0xff; 32].map(|b| b & 0x7f).map(|b| b.min(0x40))
        ));
    }

    #[test]
    fn small_order_list_has_the_expected_members() {
        assert_eq!(X25519_SMALL_ORDER[0], [0u8; 32]);
        assert_eq!(X25519_SMALL_ORDER[1][0], 1);
        assert_eq!(X25519_SMALL_ORDER[4][0], 0xec);
        assert_eq!(X25519_SMALL_ORDER[5][0], 0xed);
        assert_eq!(X25519_SMALL_ORDER[6][0], 0xee);
        for k in &X25519_SMALL_ORDER[4..] {
            assert_eq!((k[1], k[30], k[31]), (0xff, 0xff, 0x7f));
        }
    }

    #[test]
    fn identity_and_non_canonical_signing_keys_are_refused() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(!sign_key_ok(&identity));
        let mut non_canonical = [0xffu8; 32];
        non_canonical[0] = 0xee;
        non_canonical[31] = 0x7f;
        assert!(!sign_key_ok(&non_canonical));
        assert!(!sign_key_ok(&[0u8; 32]));
    }
}
