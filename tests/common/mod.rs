//! Helpers shared by the capability tests.
#![allow(dead_code)]

use std::collections::BTreeSet;

use ed25519_dalek::{Signer, SigningKey};
use identity_kit::cap::*;

pub const NOW: u64 = 1_800_000_000;
pub const NOTES: &str = "/store/person:dj/apps/org.example.notes/docs";

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn pk(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}

/// The realm id the tests give the realm whose root key is `realm`'s: 32 bytes that are not the key.
pub fn rid(realm: &SigningKey) -> [u8; 32] {
    let mut id = pk(realm);
    id.iter_mut().for_each(|b| *b ^= 0xa5);
    id
}

/// The anchors of the test realm rooted at `realm`.
pub fn anchors_for(realm: &SigningKey) -> TrustAnchors {
    TrustAnchors::own(pk(realm), rid(realm)).unwrap()
}

pub fn p(realm: &SigningKey, kind: PrincipalKind, id: &str) -> RealmPrincipal {
    RealmPrincipal::new(rid(realm), kind, id).unwrap()
}

pub fn res(s: &str) -> Resource {
    Resource::parse(s).unwrap()
}

pub fn ops(v: &[Op]) -> BTreeSet<Op> {
    v.iter().copied().collect()
}

/// A steward certificate for `steward`, signed by `realm`: realm, `u32` serial, keys, signature.
pub fn cert(realm: &SigningKey, serial: u32, steward: &SigningKey) -> StewardCert {
    let mut body = Vec::new();
    body.extend_from_slice(&rid(realm));
    body.extend_from_slice(&serial.to_be_bytes());
    body.extend_from_slice(&pk(steward));
    body.extend_from_slice(&[9u8; 32]);
    let mut msg = b"benixos-d1 v4 steward cert\0".to_vec();
    msg.extend_from_slice(&body);
    body.extend_from_slice(&realm.sign(&msg).to_bytes());
    StewardCert::from_bytes(&body).unwrap()
}

/// Certificate 1 of [`world`] (realm key 1, steward key 2) under a second valid root signature over the same 100-byte
/// body: the signature is a known answer made by independent code (RFC 8032 with another nonce, checked with Go's
/// `crypto/ed25519`), not by this crate. It is bytewise smaller than the signature `cert` makes. The signer of a
/// second signature is the root; nothing here needs more than the bytes.
pub fn cert1_under_a_second_signature() -> StewardCert {
    let first = cert(&key(1), 1, &key(2)).to_bytes();
    let mut bytes = first[..100].to_vec();
    bytes.extend_from_slice(&[
        0x25, 0xed, 0x44, 0x02, 0x80, 0x7a, 0xd7, 0xee, 0x2d, 0x1f, 0x5b, 0x7e, 0x0e, 0x86, 0x96,
        0x73, 0xc9, 0x51, 0xe4, 0xcf, 0xe3, 0x6f, 0x03, 0xdc, 0x04, 0xd6, 0x7d, 0x6b, 0x0b, 0xde,
        0x41, 0x51, 0xd6, 0x3a, 0x9f, 0x4b, 0x3c, 0x9d, 0xe6, 0xe1, 0x32, 0x30, 0xd8, 0xe3, 0xfc,
        0x43, 0xa3, 0xa2, 0x56, 0x7c, 0xb7, 0xbf, 0x6b, 0xe9, 0xd7, 0xbd, 0xdc, 0xc4, 0x59, 0x3b,
        0xc1, 0xa7, 0x99, 0x09,
    ]);
    StewardCert::from_bytes(&bytes).unwrap()
}

/// The realm root's revocation of certificate `revoked`, naming `successor`.
pub fn cert_revocation(realm: &SigningKey, revoked: u32, successor: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&rid(realm));
    body.extend_from_slice(&revoked.to_be_bytes());
    body.extend_from_slice(&successor.to_be_bytes());
    let mut msg = b"benixos-d1 v4 steward cert revoke\0".to_vec();
    msg.extend_from_slice(&body);
    body.extend_from_slice(&realm.sign(&msg).to_bytes());
    body
}

/// The id of an imagined in-process TLS 1.3 connection whose exporter gave `output`.
pub fn channel(output: [u8; 32]) -> ChannelId {
    ChannelId::from_tls13_exporter(Tls13Exporter::from_session(output).unwrap())
}

pub fn base() -> Constraints {
    Constraints {
        res: vec![res(NOTES)],
        ops: ops(&[Op::Read]),
        loc: Locality::Home,
        spend_micros: 1_000_000,
        nbf: NOW - 100,
        exp: NOW + 3_600,
        max_d: 1,
        ..Constraints::default()
    }
}

/// A floor holding a list (seq 1) and a head issued `age` seconds before `NOW`, all signed by `steward`.
pub fn floor_with_head(
    anchors: &TrustAnchors,
    steward: &SigningKey,
    cert: &StewardCert,
    age: u64,
) -> RevocationFloor {
    let list = RevocationList::sign(
        steward,
        cert,
        1,
        NOW - 1000,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap();
    let head = LedgerHead::sign(steward, cert, &list, NOW - age).unwrap();
    let mut f = RevocationFloor::new(anchors);
    f.install(list).unwrap();
    f.install_head(head, NOW).unwrap();
    f
}

pub fn enforcer(realm: &SigningKey) -> RealmPrincipal {
    p(realm, PrincipalKind::Service, "enforcer")
}

pub struct World {
    pub realm: SigningKey,
    pub steward: SigningKey,
    pub os: SigningKey,
    pub agent: SigningKey,
    pub cert: StewardCert,
    pub anchors: TrustAnchors,
    pub floor: RevocationFloor,
    pub token: CapabilityToken,
}

/// A root grant to the AI OS with `max_d = 1`.
pub fn world() -> World {
    let (realm, steward, os, agent) = (key(1), key(2), key(3), key(4));
    let cert = cert(&realm, 1, &steward);
    let token = CapabilityToken::mint_root(
        &steward,
        &cert,
        TokenKind::Grant,
        [7; 16],
        p(&realm, PrincipalKind::Service, "ai-os"),
        pk(&os),
        base(),
    )
    .unwrap();
    let anchors = anchors_for(&realm);
    World {
        floor: floor_with_head(&anchors, &steward, &cert, 30),
        anchors,
        realm,
        steward,
        os,
        agent,
        cert,
        token,
    }
}

impl World {
    /// The verifier's view: a fresh floor, and the verifier at home.
    pub fn ctx(&self) -> VerifyContext<'_> {
        VerifyContext::new(
            &self.anchors,
            RevocationPolicy::Floor {
                floor: &self.floor,
                reach: Reach::AtHome,
            },
            NOW,
        )
    }

    pub fn mint(
        &self,
        nonce: u8,
        kind: TokenKind,
        holder: &SigningKey,
        c: Constraints,
    ) -> Result<CapabilityToken, AttenuationError> {
        CapabilityToken::mint_root(
            &self.steward,
            &self.cert,
            kind,
            [nonce; 16],
            p(&self.realm, PrincipalKind::Service, "ai-os"),
            pk(holder),
            c,
        )
    }
}
