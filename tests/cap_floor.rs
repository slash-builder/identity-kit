//! The floor and the certificate of its installed list.
//!
//! A list counts only while the certificate that signed it counts, exactly as a head does. A list whose certificate
//! was revoked (or faulted) counts for nothing: the floor is behind and never fresh, and it keeps the list's sequence
//! number as its high-water mark. The steward that replaces the revoked one re-issues the list at that number (or a
//! higher one) and the floor takes it, so a node that restarts in between needs no operator reset.
#![cfg(feature = "cap")]

mod common;

use std::collections::BTreeSet;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use identity_kit::cap::*;

fn list(
    steward: &SigningKey,
    cert: &StewardCert,
    seq: u64,
    at: u64,
    principals: &[RealmPrincipal],
    revocations: Vec<Vec<u8>>,
) -> RevocationList {
    RevocationList::sign(
        steward,
        cert,
        seq,
        at,
        principals.iter().cloned().collect::<BTreeSet<_>>(),
        Default::default(),
        Default::default(),
        vec![],
        revocations,
    )
    .unwrap()
}

/// The realm, the first steward (certificate 1, in `w`) and the second (certificate 2).
struct Rotation {
    w: World,
    steward2: SigningKey,
    cert2: StewardCert,
    revocation: Vec<u8>,
}

fn rotation() -> Rotation {
    let w = world();
    let steward2 = key(30);
    let cert2 = cert(&w.realm, 2, &steward2);
    let revocation = cert_revocation(&w.realm, 1, 2);
    Rotation {
        w,
        steward2,
        cert2,
        revocation,
    }
}

impl Rotation {
    /// Anchors that have learned the revocation of certificate 1.
    fn learned(&self) -> TrustAnchors {
        let mut a = self.w.anchors.clone();
        a.add_cert_revocation(&self.revocation).unwrap();
        a
    }

    /// A floor holding list 5 and a head for it, both under certificate 1.
    fn floor_under_cert1(&self) -> (RevocationFloor, RevocationList) {
        let l5 = list(&self.w.steward, &self.w.cert, 5, NOW - 500, &[], vec![]);
        let mut f = RevocationFloor::new(&self.w.anchors);
        f.install(l5.clone()).unwrap();
        f.install_head(
            LedgerHead::sign(&self.w.steward, &self.w.cert, &l5, NOW - 400).unwrap(),
            NOW,
        )
        .unwrap();
        (f, l5)
    }

    /// The second steward's list number `seq`.
    fn successor(&self, seq: u64, principals: &[RealmPrincipal]) -> RevocationList {
        list(
            &self.steward2,
            &self.cert2,
            seq,
            NOW - 10,
            principals,
            vec![self.revocation.clone()],
        )
    }

    fn head2(&self, l: &RevocationList) -> LedgerHead {
        LedgerHead::sign(&self.steward2, &self.cert2, l, NOW - 5).unwrap()
    }

    /// A root grant signed under certificate 2.
    fn token2(&self) -> CapabilityToken {
        CapabilityToken::mint_root(
            &self.steward2,
            &self.cert2,
            TokenKind::Grant,
            [31; 16],
            p(&self.w.realm, PrincipalKind::Service, "ai-os"),
            pk(&self.w.os),
            base(),
        )
        .unwrap()
    }

    fn verdict(
        &self,
        t: &CapabilityToken,
        floor: &RevocationFloor,
        anchors: &TrustAnchors,
    ) -> AuditOutcome {
        let r = ActionRequest::new(
            t.tip().subject.clone(),
            res(NOTES),
            Op::Read,
            Locality::Device,
            0,
            enforcer(&self.w.realm),
            [5; 32],
        );
        let proof = PopProof::sign(
            &self.w.os,
            t.chain_id(),
            r.aud.clone(),
            r.request_digest,
            [1; 16],
            NOW,
        );
        let policy = RevocationPolicy::Floor {
            floor,
            reach: Reach::AtHome,
        };
        verify_audited(
            &VerifyContext::new(anchors, policy, NOW),
            &t.to_cbor(),
            &r,
            Possession::Pop(&proof),
            &mut MemorySpentSet::new(8, 0),
        )
        .1
    }
}

fn stale() -> AuditOutcome {
    AuditOutcome::Denied(DenialReason::StaleFloor)
}

fn allowed(o: &AuditOutcome) -> bool {
    matches!(o, AuditOutcome::Allowed { .. })
}

#[test]
fn a_node_that_restarts_after_a_rotation_takes_the_successors_list_without_a_reset() {
    let r = rotation();
    let (mut f, _) = r.floor_under_cert1();
    // The root's revocation of certificate 1 reaches the node out of band, and the node saves its state.
    let anchors = r.learned();
    f.add_cert_revocation(&r.revocation).unwrap();
    let saved = f.to_state().unwrap();
    // It restarts before the second steward's list arrives.
    let mut g = RevocationFloor::from_state(&saved, &anchors);
    assert!(g.is_established(), "the saved list is not lost state");
    assert_eq!(g.seq(), 5, "the high-water mark is kept");
    assert!(g.is_behind() && !g.list_cert_counts());
    assert_eq!(g.head_issued_at(), None);
    let t = r.token2();
    assert_eq!(r.verdict(&t, &g, &anchors), stale());
    // The successor's list, at the same number, and then its head: fresh again, with no operator reset.
    let l5 = r.successor(5, &[]);
    g.install(l5.clone()).unwrap();
    assert!(!g.is_behind() && g.list_cert_counts());
    g.install_head(r.head2(&l5), NOW).unwrap();
    assert!(allowed(&r.verdict(&t, &g, &anchors)));
    // A node that did not restart takes the same list.
    let (mut f2, _) = r.floor_under_cert1();
    f2.add_cert_revocation(&r.revocation).unwrap();
    f2.install(r.successor(6, &[])).unwrap();
}

#[test]
fn state_saved_before_the_revocation_arrived_restores_to_the_same_place() {
    let r = rotation();
    let (f, _) = r.floor_under_cert1();
    // Saved while certificate 1 still counted: list and head are both in it. The revocation arrives afterwards, with
    // the verifier's anchors, and the node restarts.
    let saved = f.to_state().unwrap();
    let anchors = r.learned();
    let mut g = RevocationFloor::from_state(&saved, &anchors);
    assert!(g.is_established());
    assert_eq!((g.seq(), g.head_issued_at()), (5, None));
    assert!(g.is_behind());
    assert_eq!(
        g.install(r.successor(4, &[])),
        Err(RevocationError::NotNewer {
            installed: 5,
            offered: 4
        })
    );
    g.install(r.successor(5, &[])).unwrap();
}

#[test]
fn a_voided_list_keeps_its_number_and_nothing_lower_is_taken() {
    let r = rotation();
    let anchors = r.learned();
    let (mut f, _) = r.floor_under_cert1();
    f.add_cert_revocation(&r.revocation).unwrap();
    let saved = f.to_state().unwrap();
    for mut floor in [f, RevocationFloor::from_state(&saved, &anchors)] {
        // Nothing lower is taken, from the second steward or the first, whatever its head says.
        assert_eq!(
            floor.install(r.successor(4, &[])),
            Err(RevocationError::NotNewer {
                installed: 5,
                offered: 4
            })
        );
        assert_eq!(
            floor.install(list(&r.w.steward, &r.w.cert, 6, NOW, &[], vec![])),
            Err(RevocationError::UntrustedCert),
            "a list under the revoked certificate is refused, at any number"
        );
        assert_eq!(
            floor.install(list(&r.w.steward, &r.w.cert, 5, NOW, &[], vec![])),
            Err(RevocationError::UntrustedCert)
        );
        assert_eq!(floor.seq(), 5);
        assert!(floor.is_behind());
        // The same number or a higher one is.
        floor.install(r.successor(5, &[])).unwrap();
        assert_eq!(floor.seq(), 5);
    }
}

#[test]
fn an_equal_sequence_number_replaces_only_a_voided_list() {
    let r = rotation();
    let (mut f, _) = r.floor_under_cert1();
    // While the list counts, the same number is not newer, whoever signed it, unless the list itself says that the
    // installed list's certificate is revoked.
    let plain = list(&r.steward2, &r.cert2, 5, NOW - 10, &[], vec![]);
    assert_eq!(
        f.install(plain.clone()),
        Err(RevocationError::NotNewer {
            installed: 5,
            offered: 5
        })
    );
    assert!(f.list_cert_counts() && !f.is_behind());
    // Once the floor has learned the revocation (from anywhere) it takes the plain list, once.
    let mut g = f.clone();
    g.add_cert_revocation(&r.revocation).unwrap();
    g.install(plain).unwrap();
    assert_eq!(
        g.install(r.successor(5, &[])),
        Err(RevocationError::NotNewer {
            installed: 5,
            offered: 5
        })
    );
    // A list that carries the revocation teaches it first, and so is taken at the same number at once.
    f.install(r.successor(5, &[])).unwrap();
    assert!(f.list_cert_counts() && !f.is_behind());
}

#[test]
fn a_list_with_a_high_number_under_a_revoked_certificate_does_not_freeze_the_floor() {
    let r = rotation();
    let named = p(&r.w.realm, PrincipalKind::User, "dj");
    let mut f = RevocationFloor::new(&r.w.anchors);
    let high = list(
        &r.w.steward,
        &r.w.cert,
        1_000,
        NOW - 100,
        std::slice::from_ref(&named),
        vec![],
    );
    f.install(high.clone()).unwrap();
    f.install_head(
        LedgerHead::sign(&r.w.steward, &r.w.cert, &high, NOW - 50).unwrap(),
        NOW,
    )
    .unwrap();
    f.add_cert_revocation(&r.revocation).unwrap();
    assert_eq!(f.seq(), 1_000);
    assert!(
        f.is_principal_revoked(&named),
        "a list that no longer counts can only deny more"
    );
    // Not fresh while it is installed, and a lower number is not taken.
    let anchors = r.learned();
    assert_eq!(r.verdict(&r.token2(), &f, &anchors), stale());
    assert!(matches!(
        f.install(r.successor(10, &[])),
        Err(RevocationError::NotNewer { .. })
    ));
    // The real steward's list at the same number replaces it, and does not have to keep what the voided list named.
    let good = r.successor(1_000, &[]);
    f.install(good.clone()).unwrap();
    assert!(!f.is_principal_revoked(&named));
    f.install_head(r.head2(&good), NOW).unwrap();
    assert!(allowed(&r.verdict(&r.token2(), &f, &anchors)));
    // Lists that follow are cumulative again.
    let next = r.successor(1_001, std::slice::from_ref(&named));
    f.install(next).unwrap();
    assert_eq!(
        f.install(r.successor(1_002, &[])),
        Err(RevocationError::NotCumulative)
    );
}

#[test]
fn a_deliberate_fresh_start_gives_the_high_water_mark_up() {
    let r = rotation();
    let (f, l5) = r.floor_under_cert1();
    let saved = f.to_state().unwrap();
    // A restored floor holds the mark.
    let mut kept = RevocationFloor::from_state(&saved, &r.w.anchors);
    assert!(matches!(
        kept.install(list(&r.w.steward, &r.w.cert, 3, NOW - 9_000, &[], vec![])),
        Err(RevocationError::NotNewer { .. })
    ));
    // `RevocationFloor::new` starts over: any validly signed list is taken, including an older one.
    let mut fresh = RevocationFloor::new(&r.w.anchors);
    assert_eq!(fresh.seq(), 0);
    fresh
        .install(list(&r.w.steward, &r.w.cert, 3, NOW - 9_000, &[], vec![]))
        .unwrap();
    assert_eq!(fresh.seq(), 3);
    assert!(l5.seq > fresh.seq());
}

#[test]
fn the_verifiers_own_revocations_void_the_list_for_freshness() {
    let r = rotation();
    let t = r.token2();
    // A list under certificate 1, a head for it under certificate 2: the head counts, the list is what is in doubt.
    let l5 = list(&r.w.steward, &r.w.cert, 5, NOW - 500, &[], vec![]);
    let mut f = RevocationFloor::new(&r.w.anchors);
    f.install(l5.clone()).unwrap();
    f.install_head(r.head2(&l5), NOW).unwrap();
    assert!(allowed(&r.verdict(&t, &f, &r.w.anchors)));
    // The verifier's anchors learn the revocation; the floor has not been told.
    assert!(f.list_cert_counts());
    assert_eq!(r.verdict(&t, &f, &r.learned()), stale());
    // The floor learns it, and the verifier's anchors have not.
    f.add_cert_revocation(&r.revocation).unwrap();
    assert!(!f.list_cert_counts() && f.head_cert_counts());
    assert_eq!(r.verdict(&t, &f, &r.w.anchors), stale());
}

#[test]
fn the_verifiers_own_revocation_of_the_heads_certificate_keeps_the_floor_from_being_fresh() {
    let r = rotation();
    let t = r.token2();
    // The list is under certificate 2, which counts; the head for it is under certificate 3.
    let (steward3, cert3) = (key(32), cert(&r.w.realm, 3, &key(32)));
    let l6 = list(&r.steward2, &r.cert2, 6, NOW - 10, &[], vec![]);
    let mut f = RevocationFloor::new(&r.w.anchors);
    f.install(l6.clone()).unwrap();
    f.install_head(
        LedgerHead::sign(&steward3, &cert3, &l6, NOW - 5).unwrap(),
        NOW,
    )
    .unwrap();
    assert!(f.list_cert_counts() && f.head_cert_counts() && !f.is_behind());
    assert!(allowed(&r.verdict(&t, &f, &r.w.anchors)));
    // Only the verifier's anchors learn that certificate 3 is revoked: the floor has not been told, and the head's
    // certificate still counts for it, but not for the verifier.
    let revocation = cert_revocation(&r.w.realm, 3, 4);
    let mut learned = r.w.anchors.clone();
    learned.add_cert_revocation(&revocation).unwrap();
    assert!(f.list_cert_counts() && f.head_cert_counts());
    assert_eq!(r.verdict(&t, &f, &learned), stale());
    // The same from the other side: only the floor learns it, and the verifier's anchors have not.
    f.add_cert_revocation(&revocation).unwrap();
    assert!(f.list_cert_counts() && !f.head_cert_counts());
    assert_eq!(r.verdict(&t, &f, &r.w.anchors), stale());
}

#[test]
fn a_list_whose_certificate_serial_is_faulted_counts_for_nothing_too() {
    let r = rotation();
    let (f, _) = r.floor_under_cert1();
    let saved = f.to_state().unwrap();
    // The verifier's anchors have seen a different certificate under serial 1: neither counts.
    let mut anchors = r.w.anchors.clone();
    anchors.add_cert(&r.w.cert.to_bytes()).unwrap();
    let other = cert(&r.w.realm, 1, &r.steward2);
    assert_eq!(
        anchors.add_cert(&other.to_bytes()),
        Err(AnchorError::SerialFault)
    );
    let mut g = RevocationFloor::from_state(&saved, &anchors);
    assert!(g.is_established());
    assert_eq!((g.seq(), g.head_issued_at()), (5, None));
    assert!(g.is_behind() && !g.list_cert_counts());
    // The second steward's list (certificate 2, which counts) takes its place at the same number.
    g.install(list(&r.steward2, &r.cert2, 5, NOW - 10, &[], vec![]))
        .unwrap();
    assert!(g.list_cert_counts());
}

#[test]
fn a_head_whose_certificate_was_revoked_after_it_was_saved_is_dropped_not_lost() {
    let r = rotation();
    // List under certificate 2, head under certificate 1: only the head's certificate is revoked.
    let l6 = list(&r.steward2, &r.cert2, 6, NOW - 10, &[], vec![]);
    let mut f = RevocationFloor::new(&r.w.anchors);
    f.install(l6.clone()).unwrap();
    f.install_head(
        LedgerHead::sign(&r.w.steward, &r.w.cert, &l6, NOW - 5).unwrap(),
        NOW,
    )
    .unwrap();
    let saved = f.to_state().unwrap();
    let g = RevocationFloor::from_state(&saved, &r.learned());
    assert!(g.is_established());
    assert_eq!((g.seq(), g.head_issued_at()), (6, None));
    assert!(g.list_cert_counts() && !g.is_behind());
}

// ---- a small CBOR writer, so that a saved state can be built (and broken) byte by byte

fn cbor_head(major: u8, n: usize) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => vec![m | 25, (n >> 8) as u8, n as u8],
        _ => [&[m | 26][..], &(n as u32).to_be_bytes()].concat(),
    }
}

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    [cbor_head(2, b.len()), b.to_vec()].concat()
}

fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    [cbor_head(4, items.len()), items.concat()].concat()
}

/// The floor's tag, then a map made of `entries` (key, already encoded value), keys in canonical order.
fn state_map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut e: Vec<(Vec<u8>, &Vec<u8>)> = entries
        .iter()
        .map(|(k, v)| ([cbor_head(3, k.len()), k.as_bytes().to_vec()].concat(), v))
        .collect();
    e.sort();
    let mut out = FLOOR_TAG.to_vec();
    out.extend(cbor_head(5, e.len()));
    for (k, v) in e {
        out.extend(k);
        out.extend(v);
    }
    out
}

/// The type tag a saved floor state starts with: format 2.
const FLOOR_TAG: &[u8] = b"benixos.cap.v2.floor.2\0";

fn version() -> (&'static str, Vec<u8>) {
    ("v", vec![2])
}

/// Saved state in the floor's own encoding, with the revocations and faults given.
fn state_with(
    list: Option<&[u8]>,
    head: Option<&[u8]>,
    crev: &[Vec<u8>],
    cflt: &[(Vec<u8>, Vec<u8>)],
) -> FloorState {
    let mut m = vec![version()];
    if let Some(l) = list {
        m.push(("list", cbor_bytes(l)));
    }
    if let Some(h) = head {
        m.push(("head", cbor_bytes(h)));
    }
    if !crev.is_empty() {
        let items: Vec<_> = crev.iter().map(|c| cbor_bytes(c)).collect();
        m.push(("crev", cbor_array(&items)));
    }
    if !cflt.is_empty() {
        let items: Vec<_> = cflt
            .iter()
            .map(|(a, b)| cbor_array(&[cbor_bytes(a), cbor_bytes(b)]))
            .collect();
        m.push(("cflt", cbor_array(&items)));
    }
    FloorState::from_bytes(&state_map(&m))
}

fn state_of(list: Option<&[u8]>, head: Option<&[u8]>) -> FloorState {
    state_with(list, head, &[], &[])
}

/// A bare map `{v: 2, head?, list?}` with no type tag.
fn bare_map_state(list: &[u8], head: Option<&[u8]>) -> FloorState {
    let mut m = vec![0xa0 | (2 + u8::from(head.is_some())), 0x61, b'v', 0x02];
    if let Some(h) = head {
        m.extend([&[0x64][..], b"head"].concat());
        m.extend(cbor_bytes(h));
    }
    m.extend([&[0x64][..], b"list"].concat());
    m.extend(cbor_bytes(list));
    FloorState::from_bytes(&m)
}

/// A certificate for serial 1 and the first steward's key that the realm root never signed.
fn cert_not_signed_by_the_root(w: &World) -> StewardCert {
    let mut body = Vec::new();
    body.extend_from_slice(&rid(&w.realm));
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&pk(&w.steward));
    body.extend_from_slice(&[9u8; 32]);
    let mut msg = b"benixos-d1 v4 steward cert\0".to_vec();
    msg.extend_from_slice(&body);
    body.extend_from_slice(&key(77).sign(&msg).to_bytes());
    StewardCert::from_bytes(&body).unwrap()
}

#[test]
fn saved_state_that_does_not_verify_is_still_lost_whatever_its_certificate() {
    let r = rotation();
    let anchors = r.learned();
    let (f, l5) = r.floor_under_cert1();
    let good = state_of(Some(&l5.to_cbor()), None);
    assert_eq!(good, {
        let mut only_list = RevocationFloor::new(&r.w.anchors);
        only_list.install(l5.clone()).unwrap();
        only_list.to_state().unwrap()
    });
    // A list with a bad signature, whose certificate is revoked: not a list that was once good.
    let mut bad = l5.to_cbor();
    let n = bad.len();
    bad[n - 3] ^= 1;
    let g = RevocationFloor::from_state(&state_of(Some(&bad), None), &anchors);
    assert!(!g.is_established());
    // A list under a certificate the root never signed.
    let unsigned = cert_not_signed_by_the_root(&r.w);
    let l = list(&r.w.steward, &unsigned, 5, NOW - 500, &[], vec![]);
    let g = RevocationFloor::from_state(&state_of(Some(&l.to_cbor()), None), &anchors);
    assert!(!g.is_established());
    // A head under a certificate the root never signed is lost state too, not a head that merely does not count.
    let l6 = list(&r.steward2, &r.cert2, 6, NOW - 10, &[], vec![]);
    let head_under_unsigned_cert = LedgerHead::sign(&r.w.steward, &unsigned, &l6, NOW - 5).unwrap();
    let g = RevocationFloor::from_state(
        &state_of(
            Some(&l6.to_cbor()),
            Some(&head_under_unsigned_cert.to_cbor()),
        ),
        &anchors,
    );
    assert!(!g.is_established());
    // A head with a bad signature, under a certificate that is revoked, is lost state as well.
    let mut bad_head = LedgerHead::sign(&r.w.steward, &r.w.cert, &l6, NOW - 5)
        .unwrap()
        .to_cbor();
    let n = bad_head.len();
    bad_head[n - 3] ^= 1;
    let g = RevocationFloor::from_state(&state_of(Some(&l6.to_cbor()), Some(&bad_head)), &anchors);
    assert!(!g.is_established());
    // Whereas a head that verifies and merely does not count (certificate 1, revoked) is dropped, not lost.
    let head1 = LedgerHead::sign(&r.w.steward, &r.w.cert, &l6, NOW - 5).unwrap();
    let g = RevocationFloor::from_state(
        &state_of(Some(&l6.to_cbor()), Some(&head1.to_cbor())),
        &anchors,
    );
    assert!(g.is_established());
    assert_eq!((g.seq(), g.head_issued_at()), (6, None));
    // The good state, restored under the same anchors, is established and voided.
    let ok = RevocationFloor::from_state(&f.to_state().unwrap(), &anchors);
    assert!(ok.is_established() && !ok.list_cert_counts());
}

#[test]
fn a_voided_floor_round_trips_through_its_state() {
    let r = rotation();
    let anchors = r.learned();
    let (mut f, _) = r.floor_under_cert1();
    f.add_cert_revocation(&r.revocation).unwrap();
    let saved = f.to_state().unwrap();
    let g = RevocationFloor::from_state(&saved, &anchors);
    assert_eq!(
        g.to_state().unwrap(),
        saved,
        "the voided list is part of the state"
    );
    // Restored under anchors that have not learned the revocation, the list is void all the same: the floor kept it.
    let h = RevocationFloor::from_state(&saved, &r.w.anchors);
    assert!(h.is_established() && !h.list_cert_counts() && h.is_behind());
    assert_eq!((h.seq(), h.head_issued_at()), (5, None));
    assert_eq!(h.to_state().unwrap(), saved);
}

#[test]
fn a_floor_without_a_list_has_no_list_certificate() {
    let r = rotation();
    let f = RevocationFloor::new(&r.w.anchors);
    assert!(!f.list_cert_counts());
    assert!(!f.is_behind());
}

// ---------------------------------------------------------------- what a floor keeps across a restart

impl Rotation {
    /// The head the first steward signed for list 5 before the revocation, as a feed would serve it again.
    fn old_head(&self, l5: &RevocationList) -> LedgerHead {
        LedgerHead::sign(&self.w.steward, &self.w.cert, l5, NOW - 400).unwrap()
    }

    /// A head from the holder of the first steward's key, made now.
    fn head_from_the_old_key(&self, l5: &RevocationList) -> LedgerHead {
        LedgerHead::sign(&self.w.steward, &self.w.cert, l5, NOW - 1).unwrap()
    }
}

/// A restart in which the verifier's anchors have not been handed any revocation.
fn restart(saved: &FloorState, r: &Rotation) -> RevocationFloor {
    RevocationFloor::from_state(saved, &r.w.anchors)
}

/// Is a floor that holds a void list closed to everything the revoked certificate could still sign?
fn assert_void_and_closed(g: &RevocationFloor, r: &Rotation, l5: &RevocationList) {
    assert!(g.is_established());
    assert!(g.is_behind() && !g.list_cert_counts());
    assert_eq!(g.head_issued_at(), None);
    for head in [r.old_head(l5), r.head_from_the_old_key(l5)] {
        let mut h = g.clone();
        assert_eq!(
            h.install_head(head, NOW),
            Err(RevocationError::UntrustedCert)
        );
        assert!(!h.head_cert_counts());
        assert!(
            !allowed(&r.verdict(&r.w.token, &h, &r.w.anchors)),
            "a grant under certificate 1"
        );
        assert_eq!(r.verdict(&r.token2(), &h, &r.w.anchors), stale());
    }
}

#[test]
fn a_restart_keeps_a_voided_list_void_whatever_the_anchors_hold() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    f.add_cert_revocation(&r.revocation).unwrap();
    let saved = f.to_state().unwrap();
    // The anchors of the restarted verifier have not been fed the revocation.
    let mut g = restart(&saved, &r);
    assert_void_and_closed(&g, &r, &l5);
    assert_eq!(g.seq(), 5);
    // The successor's list at the same number, then its head: fresh, and certificate 1 stays closed.
    let n = r.successor(5, &[]);
    g.install(n.clone()).unwrap();
    g.install_head(r.head2(&n), NOW).unwrap();
    assert!(allowed(&r.verdict(&r.token2(), &g, &r.w.anchors)));
    assert!(!allowed(&r.verdict(&r.w.token, &g, &r.w.anchors)));
}

#[test]
fn a_voided_list_survives_any_number_of_save_and_restore_cycles() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    f.add_cert_revocation(&r.revocation).unwrap();
    let saved = f.to_state().unwrap();
    let mut g = restart(&saved, &r);
    for _ in 0..4 {
        assert_eq!(g.to_state().unwrap(), saved);
        g = restart(&g.to_state().unwrap(), &r);
        assert_void_and_closed(&g, &r, &l5);
    }
}

#[test]
fn a_list_with_a_high_number_under_a_revoked_certificate_is_replaced_after_a_restart() {
    let r = rotation();
    let mut f = RevocationFloor::new(&r.w.anchors);
    let high = list(&r.w.steward, &r.w.cert, 1_000, NOW - 100, &[], vec![]);
    f.install(high).unwrap();
    f.add_cert_revocation(&r.revocation).unwrap();
    let mut g = restart(&f.to_state().unwrap(), &r);
    assert!(g.is_behind() && g.is_established());
    assert!(matches!(
        g.install(r.successor(10, &[])),
        Err(RevocationError::NotNewer {
            installed: 1_000,
            ..
        })
    ));
    g.install(r.successor(1_000, &[])).unwrap();
    assert!(!g.is_behind());
}

#[test]
fn a_fresh_start_and_an_older_saved_state_both_give_the_high_water_mark_up() {
    let r = rotation();
    let (mut f, _) = r.floor_under_cert1();
    let at_5 = f.to_state().unwrap();
    f.install(list(&r.w.steward, &r.w.cert, 6, NOW - 10, &[], vec![]))
        .unwrap();
    assert_eq!(f.seq(), 6);
    // Restoring a copy saved earlier restores the mark it held (state is only as new as its last save)...
    assert_eq!(restart(&at_5, &r).seq(), 5);
    // ...and a deliberate fresh start holds none, whatever was saved.
    let mut fresh = RevocationFloor::new(&r.w.anchors);
    assert_eq!(fresh.seq(), 0);
    fresh
        .install(list(&r.w.steward, &r.w.cert, 3, NOW - 900, &[], vec![]))
        .unwrap();
    assert_eq!(fresh.seq(), 3);
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Learn,
    Restart,
    Successor,
}

#[test]
fn restart_after_a_revocation_in_every_order() {
    use Event::*;
    let orders = [
        [Learn, Restart, Successor],
        [Learn, Successor, Restart],
        [Restart, Learn, Successor],
        [Restart, Successor, Learn],
        [Successor, Learn, Restart],
        [Successor, Restart, Learn],
    ];
    for order in orders {
        let r = rotation();
        let (mut f, l5) = r.floor_under_cert1();
        let n = r.successor(5, &[]);
        let head = r.head2(&n);
        let (mut learned, mut taken) = (false, false);
        for ev in order {
            match ev {
                Learn => {
                    f.add_cert_revocation(&r.revocation).unwrap();
                    learned = true;
                }
                Restart => f = restart(&f.to_state().unwrap(), &r),
                Successor => {
                    f.install(n.clone()).unwrap();
                    f.install_head(head.clone(), NOW).unwrap();
                    learned = true; // the list carries the revocation, so the floor knows it now
                    taken = true;
                }
            }
            if learned && !taken {
                assert_void_and_closed(&f, &r, &l5);
            }
            if !learned {
                assert!(
                    f.list_cert_counts(),
                    "{order:?}: nothing is void before the revocation"
                );
            }
        }
        assert!(taken && learned);
        // Every order ends in the same place: the successor's list and head, certificate 1 closed.
        assert_eq!(f.seq(), 5, "{order:?}");
        assert!(
            allowed(&r.verdict(&r.token2(), &f, &r.w.anchors)),
            "{order:?}"
        );
        assert!(
            !allowed(&r.verdict(&r.w.token, &f, &r.w.anchors)),
            "{order:?}"
        );
        let end = state_of(Some(&n.to_cbor()), Some(&head.to_cbor()));
        assert_eq!(f.to_state().unwrap(), end, "{order:?}");
        assert_eq!(restart(&end, &r).to_state().unwrap(), end, "{order:?}");
    }
}

#[test]
fn a_revocation_the_list_does_not_carry_is_saved_with_it_and_one_it_carries_is_not() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    assert_eq!(
        f.to_state().unwrap(),
        state_of(Some(&l5.to_cbor()), Some(&r.old_head(&l5).to_cbor()))
    );
    // Certificate 7 is unrelated to the list: its revocation is saved beside the list and head.
    let (steward7, r7) = (key(70), cert_revocation(&r.w.realm, 7, 8));
    f.add_cert_revocation(&r7).unwrap();
    let want = state_with(
        Some(&l5.to_cbor()),
        Some(&r.old_head(&l5).to_cbor()),
        std::slice::from_ref(&r7),
        &[],
    );
    assert_eq!(f.to_state().unwrap(), want);
    let mut g = restart(&want, &r);
    assert!(g.is_established() && g.list_cert_counts() && g.head_cert_counts());
    let under7 = list(
        &steward7,
        &cert(&r.w.realm, 7, &steward7),
        6,
        NOW - 10,
        &[],
        vec![],
    );
    assert_eq!(g.install(under7), Err(RevocationError::UntrustedCert));
    // Learning the same revocation again changes nothing.
    f.add_cert_revocation(&r7).unwrap();
    assert_eq!(f.to_state().unwrap(), want);
    // A list that carries a revocation takes it over: it is saved once, inside the list.
    let carrying = list(&r.w.steward, &r.w.cert, 6, NOW - 5, &[], vec![r7.clone()]);
    f.install(carrying.clone()).unwrap();
    assert_eq!(
        f.to_state().unwrap(),
        state_with(
            Some(&carrying.to_cbor()),
            Some(&r.old_head(&l5).to_cbor()),
            &[],
            &[]
        )
    );
}

#[test]
fn a_voided_list_that_is_restored_still_teaches_the_revocations_it_carries() {
    let r = rotation();
    let mut f = RevocationFloor::new(&r.w.anchors);
    // List 6 under certificate 2 carries the revocation of certificate 1.
    f.install(r.successor(6, &[])).unwrap();
    let saved = f.to_state().unwrap();
    // The verifier has since learned that certificate 2 is revoked too.
    let mut anchors = r.w.anchors.clone();
    anchors
        .add_cert_revocation(&cert_revocation(&r.w.realm, 2, 3))
        .unwrap();
    let mut g = RevocationFloor::from_state(&saved, &anchors);
    assert!(g.is_established() && !g.list_cert_counts() && g.is_behind());
    assert_eq!(
        g.install(list(&r.w.steward, &r.w.cert, 7, NOW, &[], vec![])),
        Err(RevocationError::UntrustedCert),
        "the void list still says certificate 1 is revoked"
    );
}

#[test]
fn a_fault_is_kept_saved_and_still_a_fault_after_a_restart() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    // The root signed a second certificate under serial 1 (the second steward's key), and it reaches the floor.
    let other = cert(&r.w.realm, 1, &r.steward2);
    let head_b = LedgerHead::sign(&r.steward2, &other, &l5, NOW - 50).unwrap();
    assert_eq!(
        f.install_head(head_b.clone(), NOW),
        Err(RevocationError::CertFault)
    );
    assert!(
        !f.list_cert_counts() && f.is_behind(),
        "neither certificate counts any more"
    );
    let (a, b) = {
        let (a, b) = (r.w.cert.to_bytes(), other.to_bytes());
        if a < b {
            (a, b)
        } else {
            (b, a)
        }
    };
    let saved = f.to_state().unwrap();
    assert_eq!(saved, state_with(Some(&l5.to_cbor()), None, &[], &[(a, b)]));
    // Restarted with anchors that have never seen either certificate, the serial is still faulted.
    let mut g = restart(&saved, &r);
    assert!(g.is_established() && g.is_behind() && !g.list_cert_counts());
    assert_eq!(g.to_state().unwrap(), saved);
    for head in [r.old_head(&l5), head_b] {
        assert_eq!(g.install_head(head, NOW), Err(RevocationError::CertFault));
    }
    assert_eq!(
        g.install(list(&r.w.steward, &r.w.cert, 6, NOW, &[], vec![])),
        Err(RevocationError::CertFault)
    );
    assert!(!allowed(&r.verdict(&r.w.token, &g, &r.w.anchors)));
    // A certificate under another serial takes the list's place at the same number.
    g.install(list(&r.steward2, &r.cert2, 5, NOW - 10, &[], vec![]))
        .unwrap();
    assert!(g.list_cert_counts() && !g.is_behind());
}

/// Certificate 1 of the test world and the same certificate body under a second root signature.
fn both_copies_of_certificate_1(r: &Rotation) -> (StewardCert, StewardCert) {
    let copy = cert1_under_a_second_signature();
    let own = r.w.cert.clone();
    assert_ne!(copy.to_bytes(), own.to_bytes(), "two signatures");
    assert_eq!(copy.to_bytes()[..100], own.to_bytes()[..100], "one body");
    assert!(
        copy.to_bytes() < own.to_bytes(),
        "the copy's signature is the smaller"
    );
    for c in [&copy, &own] {
        c.verify(r.w.anchors.realm_id(), r.w.anchors.realm_root())
            .expect("both signatures verify under the root");
    }
    (own, copy)
}

#[test]
fn one_certificate_body_under_two_root_signatures_is_one_certificate() {
    let r = rotation();
    let (own, copy) = both_copies_of_certificate_1(&r);
    for order in [[&own, &copy], [&copy, &own]] {
        let mut anchors = r.w.anchors.clone();
        for c in order {
            anchors.add_cert(&c.to_bytes()).unwrap();
        }
        for c in [&own, &copy] {
            assert_eq!(anchors.check_cert(c), Ok(()));
        }
        // A certificate with another body under the same serial is the fault, whichever copy was seen.
        let other = cert(&r.w.realm, 1, &r.steward2);
        assert_eq!(
            anchors.add_cert(&other.to_bytes()),
            Err(AnchorError::SerialFault)
        );
        for c in [&own, &copy, &other] {
            assert_eq!(anchors.check_cert(c), Err(AnchorError::SerialFault));
        }
    }
}

#[test]
fn a_head_carrying_the_other_copy_of_the_stewards_certificate_is_taken_and_faults_nothing() {
    let r = rotation();
    let (own, copy) = both_copies_of_certificate_1(&r);
    let l5 = list(&r.w.steward, &own, 5, NOW - 500, &[], vec![]);
    let head_under = |c: &StewardCert, at: u64| LedgerHead::sign(&r.w.steward, c, &l5, at).unwrap();
    let mut f = RevocationFloor::new(&r.w.anchors);
    f.install(l5.clone()).unwrap();
    f.install_head(head_under(&own, NOW - 400), NOW).unwrap();
    // The steward's own newer head, made under the other copy, and a replay of the old one under it.
    f.install_head(head_under(&copy, NOW - 50), NOW).unwrap();
    assert_eq!(
        f.install_head(head_under(&copy, NOW - 450), NOW),
        Err(RevocationError::NotNewer {
            installed: 5,
            offered: 5
        })
    );
    // A list under the other copy is the steward's next list.
    let l6 = list(&r.w.steward, &copy, 6, NOW - 20, &[], vec![]);
    f.install(l6.clone()).unwrap();
    f.install_head(
        LedgerHead::sign(&r.w.steward, &own, &l6, NOW - 10).unwrap(),
        NOW,
    )
    .unwrap();
    assert!(f.list_cert_counts() && f.head_cert_counts() && !f.is_behind());
    assert!(allowed(&r.verdict(&r.w.token, &f, &r.w.anchors)));
    // Nothing was faulted, so nothing was saved as a fault, and a restart keeps the steward.
    let saved = f.to_state().unwrap();
    assert!(!saved.as_bytes().windows(4).any(|w| w == b"cflt"));
    let g = restart(&saved, &r);
    assert!(g.is_established() && g.list_cert_counts() && g.head_cert_counts());
    assert!(allowed(&r.verdict(&r.w.token, &g, &r.w.anchors)));
}

#[test]
fn a_fault_keeps_the_smaller_signature_of_the_certificate_it_saw_twice() {
    let r = rotation();
    let (own, copy) = both_copies_of_certificate_1(&r);
    let other = cert(&r.w.realm, 1, &r.steward2);
    let mut states = vec![];
    for order in [[&own, &copy], [&copy, &own]] {
        let l5 = list(&r.w.steward, order[0], 5, NOW - 500, &[], vec![]);
        let mut f = RevocationFloor::new(&r.w.anchors);
        f.install(l5.clone()).unwrap();
        f.install_head(
            LedgerHead::sign(&r.w.steward, order[1], &l5, NOW - 400).unwrap(),
            NOW,
        )
        .unwrap();
        let head = LedgerHead::sign(&r.steward2, &other, &l5, NOW - 50).unwrap();
        assert_eq!(f.install_head(head, NOW), Err(RevocationError::CertFault));
        states.push((f.to_state().unwrap(), l5));
    }
    // The pair that is saved holds the smaller signature, whichever copy was seen first.
    let pair = {
        let (a, b) = (copy.to_bytes(), other.to_bytes());
        if a < b {
            (a, b)
        } else {
            (b, a)
        }
    };
    for (state, l5) in &states {
        assert_eq!(
            *state,
            state_with(Some(&l5.to_cbor()), None, &[], std::slice::from_ref(&pair))
        );
        assert!(restart(state, &r).is_established());
    }
}

/// A certificate under serial 9 that the floor sees, and another certificate under serial 9 that a token carries.
#[test]
fn a_certificate_seen_only_before_a_restart_is_remembered_if_the_anchors_are_handed_it() {
    let r = rotation();
    let (k9a, k9b) = (key(60), key(61));
    let (c9a, c9b) = (cert(&r.w.realm, 9, &k9a), cert(&r.w.realm, 9, &k9b));
    let token9b = CapabilityToken::mint_root(
        &k9b,
        &c9b,
        TokenKind::Grant,
        [33; 16],
        p(&r.w.realm, PrincipalKind::Service, "ai-os"),
        pk(&r.w.os),
        base(),
    )
    .unwrap();
    // The floor sees certificate 9a in a head, and then a newer head under certificate 1 replaces it.
    let l5 = list(&r.w.steward, &r.w.cert, 5, NOW - 500, &[], vec![]);
    let mut f = RevocationFloor::new(&r.w.anchors);
    f.install(l5.clone()).unwrap();
    f.install_head(LedgerHead::sign(&k9a, &c9a, &l5, NOW - 400).unwrap(), NOW)
        .unwrap();
    f.install_head(
        LedgerHead::sign(&r.w.steward, &r.w.cert, &l5, NOW - 300).unwrap(),
        NOW,
    )
    .unwrap();
    // While it lives, the floor knows serial 9 belongs to certificate 9a.
    assert_eq!(
        r.verdict(&token9b, &f, &r.w.anchors),
        AuditOutcome::Denied(DenialReason::UntrustedRealm)
    );
    let saved = f.to_state().unwrap();
    // Restored from anchors that have not been handed certificate 9a, it does not remember it: the saved state holds
    // the list and the head, and neither carries it. This is the limit the documentation states.
    let g = RevocationFloor::from_state(&saved, &r.w.anchors);
    assert!(g.is_established());
    assert!(allowed(&r.verdict(&token9b, &g, &r.w.anchors)));
    // Handed the certificate first, the restored floor refuses the other one, and so does the verifier.
    let mut anchors = r.w.anchors.clone();
    anchors.add_cert(&c9a.to_bytes()).unwrap();
    let h = RevocationFloor::from_state(&saved, &anchors);
    assert_eq!(
        r.verdict(&token9b, &h, &anchors),
        AuditOutcome::Denied(DenialReason::UntrustedRealm)
    );
}

#[test]
fn a_floor_built_from_anchors_that_faulted_a_serial_saves_state_it_can_read_again() {
    let r = rotation();
    let (own, copy) = both_copies_of_certificate_1(&r);
    // The verifier's anchors saw the first certificate and then another one under serial 1.
    let mut anchors = r.w.anchors.clone();
    anchors.add_cert(&own.to_bytes()).unwrap();
    let other = cert(&r.w.realm, 1, &r.steward2);
    assert_eq!(
        anchors.add_cert(&other.to_bytes()),
        Err(AnchorError::SerialFault)
    );
    let l5 = list(&r.steward2, &r.cert2, 5, NOW - 500, &[], vec![]);
    let mut f = RevocationFloor::new(&anchors);
    f.install(l5.clone()).unwrap();
    // The other copy of the first certificate is not a second certificate: nothing is written down for it.
    let head = LedgerHead::sign(&r.w.steward, &copy, &l5, NOW - 50).unwrap();
    assert_eq!(f.install_head(head, NOW), Err(RevocationError::CertFault));
    let saved = f.to_state().unwrap();
    assert!(!saved.as_bytes().windows(4).any(|w| w == b"cflt"));
    assert!(restart(&saved, &r).is_established());
}

#[test]
fn sixteen_faults_are_kept_and_the_seventeenth_fails_the_floor_closed() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    let (ka, kb) = (key(40), key(41));
    let mut saved = f.to_state().unwrap();
    for (i, serial) in (20u32..=36).enumerate() {
        let (a, b) = (cert(&r.w.realm, serial, &ka), cert(&r.w.realm, serial, &kb));
        let at = NOW - 300 + 2 * i as u64;
        f.install_head(LedgerHead::sign(&ka, &a, &l5, at).unwrap(), NOW)
            .unwrap();
        saved = f.to_state().unwrap();
        let got = f.install_head(LedgerHead::sign(&kb, &b, &l5, at + 1).unwrap(), NOW);
        if serial < 36 {
            assert_eq!(got, Err(RevocationError::CertFault), "serial {serial}");
        } else {
            assert_eq!(got, Err(RevocationError::TooLarge));
        }
    }
    // The 17th fault could not be kept, so the floor is not carried on without it: it holds nothing, is never fresh,
    // takes nothing, and saves a state that is not read back as a floor.
    assert!(!f.is_established());
    assert!(!allowed(&r.verdict(&r.w.token, &f, &r.w.anchors)));
    assert_eq!(
        f.install(r.successor(6, &[])),
        Err(RevocationError::Unestablished)
    );
    let dead = f.to_state().unwrap();
    assert_ne!(dead, saved);
    assert!(!restart(&dead, &r).is_established());
    // The state saved before it is a floor with sixteen faults.
    let g = restart(&saved, &r);
    assert!(g.is_established());
    assert_eq!(g.to_state().unwrap(), saved);
}

#[test]
fn five_hundred_and_twelve_revocations_are_kept_and_the_five_hundred_and_thirteenth_fails_the_floor_closed(
) {
    let r = rotation();
    let (mut f, _) = r.floor_under_cert1();
    let revs: Vec<Vec<u8>> = (0..512)
        .map(|i| cert_revocation(&r.w.realm, 100 + i, 1_000))
        .collect();
    for rev in &revs {
        f.add_cert_revocation(rev).unwrap();
    }
    let saved = f.to_state().unwrap();
    let extra = cert_revocation(&r.w.realm, 612, 1_000);
    // The 513th cannot be kept, and is not dropped: the floor holds nothing, is never fresh, and saves a state that
    // is not read back as a floor.
    let mut dead = f.clone();
    assert_eq!(
        dead.add_cert_revocation(&extra),
        Err(RevocationError::TooLarge)
    );
    assert!(!dead.is_established());
    assert!(!allowed(&r.verdict(&r.w.token, &dead, &r.w.anchors)));
    assert_eq!(
        dead.add_cert_revocation(&revs[0]),
        Err(RevocationError::Unestablished)
    );
    assert!(!restart(&dead.to_state().unwrap(), &r).is_established());
    f.add_cert_revocation(&revs[0]).unwrap();
    assert_eq!(
        f.to_state().unwrap(),
        saved,
        "a known revocation is not new"
    );
    let g = restart(&saved, &r);
    assert!(g.is_established());
    assert_eq!(g.to_state().unwrap(), saved);
    // A list that carries them takes them over, and room is free again.
    let mut carried = revs.clone();
    carried.sort();
    f.install(list(&r.w.steward, &r.w.cert, 6, NOW - 5, &[], carried))
        .unwrap();
    f.add_cert_revocation(&extra).unwrap();
}

#[test]
fn a_list_that_would_leave_more_than_512_revocations_unsaved_is_refused() {
    let r = rotation();
    let revs: Vec<Vec<u8>> = (0..513)
        .map(|i| cert_revocation(&r.w.realm, 100 + i, 1_000))
        .collect();
    let mut f = RevocationFloor::new(&r.w.anchors);
    f.install(list(&r.w.steward, &r.w.cert, 5, NOW - 100, &[], revs))
        .unwrap();
    f.add_cert_revocation(&r.revocation).unwrap();
    let before = f.to_state().unwrap();
    // The successor re-issues the voided list at the same number and drops what it carried: they would all be pending.
    assert_eq!(
        f.install(r.successor(5, &[])),
        Err(RevocationError::TooLarge)
    );
    assert_eq!(f.to_state().unwrap(), before);
    assert!(f.is_behind());
}

#[test]
fn state_that_was_not_written_by_this_format_is_not_established() {
    let r = rotation();
    let (f, l5) = r.floor_under_cert1();
    let head = r.old_head(&l5);
    // A bare map has no tag, so it is not floor state.
    let old = bare_map_state(&l5.to_cbor(), Some(&head.to_cbor()));
    let g = restart(&old, &r);
    assert!(!g.is_established());
    assert_eq!(
        g.to_state().unwrap(),
        old,
        "lost state is handed back untouched"
    );
    // A new floor starts over (and is the only way out).
    let mut fresh = RevocationFloor::new(&r.w.anchors);
    fresh.install(l5.clone()).unwrap();
    // The good state is read.
    assert!(restart(&f.to_state().unwrap(), &r).is_established());
    // The tag and the version are exact.
    let good = f.to_state().unwrap().as_bytes().to_vec();
    let tag = FLOOR_TAG.len();
    for (what, bytes) in [
        ("no tag", good[tag..].to_vec()),
        (
            "tag without its NUL",
            [&good[..tag - 1], &good[tag..]].concat(),
        ),
        ("tag twice", [&good[..tag], &good].concat()),
        (
            "other tag",
            [&b"benixos.cap.v2.revoked\0"[..], &good[tag..]].concat(),
        ),
    ] {
        assert!(
            !restart(&FloorState::from_bytes(&bytes), &r).is_established(),
            "{what}"
        );
    }
    for other in [0u8, 1, 3] {
        let mut changed = good.clone();
        changed[tag + 2] = other; // the value of "v"
        assert!(
            !restart(&FloorState::from_bytes(&changed), &r).is_established(),
            "version {other}"
        );
    }
    // The tag of the previous format is another tag.
    let old_tag = [&b"benixos.cap.v2.floor\0"[..], &good[tag..]].concat();
    assert!(!restart(&FloorState::from_bytes(&old_tag), &r).is_established());
}

#[test]
fn saved_state_with_a_wrong_entry_is_not_established_and_none_is_skipped() {
    let r = rotation();
    let (_, l5) = r.floor_under_cert1();
    let (steward3, steward4) = (key(50), key(51));
    let rev = |a: u32, b: u32| cert_revocation(&r.w.realm, a, b);
    let (r12, r78, r910) = (rev(1, 2), rev(7, 8), rev(9, 10));
    let mut bad_sig = r78.clone();
    bad_sig[50] ^= 1;
    let other_realm = cert_revocation(&key(9), 7, 8);
    let l = l5.to_cbor();
    let successor = r.successor(5, &[]).to_cbor();
    let (ca, cb) = (
        cert(&r.w.realm, 3, &steward3),
        cert(&r.w.realm, 3, &steward4),
    );
    let (ca, cb) = (ca.to_bytes(), cb.to_bytes());
    let (lo, hi) = if ca < cb {
        (ca.clone(), cb.clone())
    } else {
        (cb.clone(), ca.clone())
    };
    let other_serial = cert(&r.w.realm, 4, &steward4).to_bytes();
    let many: Vec<Vec<u8>> = (0..513).map(|i| rev(100 + i, 1_000)).collect();
    let mut over_bound = many.clone();
    over_bound.sort();
    let mut under_bound = over_bound.clone();
    under_bound.pop();
    let faults: Vec<(Vec<u8>, Vec<u8>)> = (0..17u32)
        .map(|i| {
            let (a, b) = (
                cert(&r.w.realm, 200 + i, &steward3),
                cert(&r.w.realm, 200 + i, &steward4),
            );
            let (a, b) = (a.to_bytes(), b.to_bytes());
            if a < b {
                (a, b)
            } else {
                (b, a)
            }
        })
        .collect();
    let with =
        |crev: &[Vec<u8>], cflt: &[(Vec<u8>, Vec<u8>)]| state_with(Some(&l), None, crev, cflt);
    // The controls: these are read.
    for (what, ok) in [
        ("one revocation", with(std::slice::from_ref(&r78), &[])),
        ("two in order", with(&[r78.clone(), r910.clone()], &[])),
        ("512 revocations", with(&under_bound, &[])),
        ("one fault", with(&[], &[(lo.clone(), hi.clone())])),
        ("16 faults", with(&[], &faults[..16])),
        (
            "512 revocations and no list",
            state_with(None, None, &under_bound, &[]),
        ),
        (
            "16 faults and no list",
            state_with(None, None, &[], &faults[..16]),
        ),
    ] {
        assert!(restart(&ok, &r).is_established(), "{what}");
    }
    let mut cases: Vec<(&str, FloorState)> = vec![
        (
            "revocations out of order",
            with(&[r910.clone(), r78.clone()], &[]),
        ),
        ("a revocation twice", with(&[r78.clone(), r78.clone()], &[])),
        (
            "a revocation the list carries",
            state_with(Some(&successor), None, std::slice::from_ref(&r12), &[]),
        ),
        ("513 revocations", with(&over_bound, &[])),
        ("a bad signature", with(&[bad_sig], &[])),
        ("another realm's revocation", with(&[other_realm], &[])),
        ("103 bytes", with(&[r78[..103].to_vec()], &[])),
        ("105 bytes", with(&[[&r78[..], &[0][..]].concat()], &[])),
        (
            "a good one beside a bad one",
            with(&[r78.clone(), r78[..103].to_vec()], &[]),
        ),
        ("17 faults", with(&[], &faults)),
        (
            "a fault with its certificates swapped",
            with(&[], &[(hi.clone(), lo.clone())]),
        ),
        (
            "a fault of one certificate",
            with(&[], &[(lo.clone(), lo.clone())]),
        ),
        (
            "a fault of one certificate body under two signatures",
            with(
                &[],
                &[(
                    cert1_under_a_second_signature().to_bytes(),
                    r.w.cert.to_bytes(),
                )],
            ),
        ),
        (
            "a fault of two serials",
            with(&[], &[(lo.clone(), other_serial)]),
        ),
        (
            "a serial faulted twice",
            with(&[], &[(lo.clone(), hi.clone()), (lo.clone(), hi.clone())]),
        ),
        (
            "faults out of order",
            with(&[], &[faults[1].clone(), faults[0].clone()]),
        ),
    ];
    // Empty arrays are not written, so they are not read.
    let empty = |key: &'static str| {
        FloorState::from_bytes(&state_map(&[
            version(),
            ("list", cbor_bytes(&l)),
            (key, cbor_array(&[])),
        ]))
    };
    // The bounds hold with no list to install, too.
    let alone = |crev: &[Vec<u8>], cflt: &[(Vec<u8>, Vec<u8>)]| state_with(None, None, crev, cflt);
    cases.push(("513 revocations and no list", alone(&over_bound, &[])));
    cases.push(("17 faults and no list", alone(&[], &faults)));
    cases.push(("an empty crev", empty("crev")));
    cases.push(("an empty cflt", empty("cflt")));
    cases.push((
        "an unknown key",
        FloorState::from_bytes(&state_map(&[
            version(),
            ("list", cbor_bytes(&l)),
            ("zz", vec![1]),
        ])),
    ));
    for (what, state) in cases {
        let g = restart(&state, &r);
        assert!(!g.is_established(), "{what}");
        assert_eq!(
            g.to_state().unwrap(),
            state,
            "{what}: handed back untouched"
        );
    }
}

fn truncations_and_changes_never_produce_an_open_floor(
    state: &FloorState,
    r: &Rotation,
    l5: &RevocationList,
) {
    let bytes = state.as_bytes().to_vec();
    let closed = |b: &[u8]| {
        let g = restart(&FloorState::from_bytes(b), r);
        if g.is_established() {
            // Whatever it read must still keep the revoked certificate out.
            let mut h = g.clone();
            assert!(!h.list_cert_counts(), "an established floor must be voided");
            assert!(h.install_head(r.head_from_the_old_key(l5), NOW).is_err());
            assert!(!allowed(&r.verdict(&r.w.token, &h, &r.w.anchors)));
            return true;
        }
        assert_eq!(g.to_state().unwrap().as_bytes(), b);
        false
    };
    for n in 0..bytes.len() {
        assert!(!closed(&bytes[..n]), "truncated to {n} bytes");
    }
    for i in 0..bytes.len() {
        for flip in [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xff] {
            let mut b = bytes.clone();
            b[i] ^= flip;
            assert!(!closed(&b), "byte {i} changed by {flip:#x}");
        }
    }
}

#[test]
fn no_truncation_or_single_byte_change_of_saved_state_opens_a_revoked_certificate() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    f.add_cert_revocation(&r.revocation).unwrap();
    f.add_cert_revocation(&cert_revocation(&r.w.realm, 7, 8))
        .unwrap();
    let state = f.to_state().unwrap();
    assert!(restart(&state, &r).is_established());
    truncations_and_changes_never_produce_an_open_floor(&state, &r, &l5);
}

#[test]
fn no_truncation_or_single_byte_change_of_state_with_a_fault_opens_it() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    let other = cert(&r.w.realm, 1, &r.steward2);
    let _ = f.install_head(
        LedgerHead::sign(&r.steward2, &other, &l5, NOW - 50).unwrap(),
        NOW,
    );
    let state = f.to_state().unwrap();
    assert!(restart(&state, &r).is_established());
    truncations_and_changes_never_produce_an_open_floor(&state, &r, &l5);
}

// ---------------------------------------------------------------- a list teaches what it carries before it is judged

#[test]
fn a_same_number_list_that_carries_the_revocation_gives_the_same_floor_whichever_came_first() {
    let r = rotation();
    let n = r.successor(5, &[]);
    let head = r.head2(&n);
    // The list first: it carries the revocation, so it is taken.
    let (mut a, _) = r.floor_under_cert1();
    a.install(n.clone()).unwrap();
    a.install_head(head.clone(), NOW).unwrap();
    // The revocation first, then the list.
    let (mut b, _) = r.floor_under_cert1();
    b.add_cert_revocation(&r.revocation).unwrap();
    b.install(n.clone()).unwrap();
    b.install_head(head.clone(), NOW).unwrap();
    assert_eq!(a.to_state().unwrap(), b.to_state().unwrap());
    for f in [&a, &b] {
        assert_eq!((f.seq(), f.head_issued_at()), (5, Some(NOW - 5)));
        assert!(!f.is_behind() && f.list_cert_counts() && f.head_cert_counts());
        assert!(allowed(&r.verdict(&r.token2(), f, &r.w.anchors)));
        assert!(!allowed(&r.verdict(&r.w.token, f, &r.w.anchors)));
    }
    // Neither takes the same list twice.
    for f in [&mut a, &mut b] {
        assert_eq!(
            f.install(n.clone()),
            Err(RevocationError::NotNewer {
                installed: 5,
                offered: 5
            })
        );
    }
}

#[test]
fn a_list_teaches_the_revocations_it_carries_even_when_it_is_refused() {
    let r = rotation();
    let r78 = cert_revocation(&r.w.realm, 7, 8);
    let steward7 = key(70);
    let under7 = list(
        &steward7,
        &cert(&r.w.realm, 7, &steward7),
        6,
        NOW - 10,
        &[],
        vec![],
    );
    // Same number, nothing void: refused, but the revocation it carries (of certificate 7) is kept.
    let (mut f, l5) = r.floor_under_cert1();
    let same = list(&r.steward2, &r.cert2, 5, NOW - 10, &[], vec![r78.clone()]);
    assert!(matches!(
        f.install(same),
        Err(RevocationError::NotNewer { .. })
    ));
    assert!(f.list_cert_counts());
    assert_eq!(f.install(under7), Err(RevocationError::UntrustedCert));
    assert_eq!(
        f.to_state().unwrap(),
        state_with(
            Some(&l5.to_cbor()),
            Some(&r.old_head(&l5).to_cbor()),
            std::slice::from_ref(&r78),
            &[]
        )
    );
    // An older list carrying the revocation of certificate 1: refused, and the installed list is void.
    let (mut g, l5) = r.floor_under_cert1();
    let older = list(
        &r.steward2,
        &r.cert2,
        4,
        NOW - 800,
        &[],
        vec![r.revocation.clone()],
    );
    assert!(matches!(
        g.install(older),
        Err(RevocationError::NotNewer { .. })
    ));
    assert_void_and_closed(&g, &r, &l5);
    // A list under the certificate it revokes: refused, and the revocation is kept.
    let mut h = RevocationFloor::new(&r.w.anchors);
    let own = list(
        &r.w.steward,
        &r.w.cert,
        6,
        NOW,
        &[],
        vec![r.revocation.clone()],
    );
    assert_eq!(h.install(own), Err(RevocationError::UntrustedCert));
    assert_eq!(
        h.install(list(&r.w.steward, &r.w.cert, 7, NOW, &[], vec![])),
        Err(RevocationError::UntrustedCert)
    );
    assert_eq!(
        h.to_state().unwrap(),
        state_with(None, None, std::slice::from_ref(&r.revocation), &[])
    );
}

#[test]
fn a_list_that_does_not_verify_teaches_nothing() {
    let r = rotation();
    let carrying = |steward: &SigningKey, c: &StewardCert| {
        list(steward, c, 6, NOW - 10, &[], vec![r.revocation.clone()])
    };
    let (f, _) = r.floor_under_cert1();
    let before = f.to_state().unwrap();
    // A bad signature.
    let mut bad = carrying(&r.steward2, &r.cert2).to_cbor();
    let n = bad.len();
    bad[n - 3] ^= 1;
    // A certificate the root never signed.
    let unsigned = cert_not_signed_by_the_root(&r.w);
    // A revocation that does not verify, beside one that does.
    let mut bad_rev = cert_revocation(&r.w.realm, 7, 8);
    bad_rev[50] ^= 1;
    let mixed = list(
        &r.steward2,
        &r.cert2,
        6,
        NOW - 10,
        &[],
        vec![r.revocation.clone(), bad_rev],
    );
    // Another realm's revocation of certificate 1.
    let other_realm = list(
        &r.steward2,
        &r.cert2,
        6,
        NOW - 10,
        &[],
        vec![cert_revocation(&key(9), 1, 2)],
    );
    for (what, bytes, want) in [
        ("a bad signature", bad, RevocationError::BadSignature),
        (
            "an unsigned certificate",
            carrying(&r.w.steward, &unsigned).to_cbor(),
            RevocationError::UntrustedCert,
        ),
        (
            "a bad revocation",
            mixed.to_cbor(),
            RevocationError::BadSignature,
        ),
        (
            "another realm's",
            other_realm.to_cbor(),
            RevocationError::WrongRealm,
        ),
    ] {
        let mut g = f.clone();
        let got = g.install(RevocationList::from_cbor(&bytes).unwrap());
        assert_eq!(got, Err(want), "{what}");
        assert_eq!(g.to_state().unwrap(), before, "{what}: nothing was learned");
        assert!(g.list_cert_counts(), "{what}");
    }
}

#[test]
fn what_a_list_taught_but_could_not_be_saved_fails_the_floor_closed() {
    let r = rotation();
    let (mut f, _) = r.floor_under_cert1();
    for i in 0..512 {
        f.add_cert_revocation(&cert_revocation(&r.w.realm, 100 + i, 1_000))
            .unwrap();
    }
    let extra = cert_revocation(&r.w.realm, 612, 1_000);
    // A refused list (same number) that would leave a 513th revocation unsaved still taught it: it is not dropped.
    let same = list(&r.steward2, &r.cert2, 5, NOW - 10, &[], vec![extra.clone()]);
    let mut dead = f.clone();
    assert_eq!(dead.install(same), Err(RevocationError::TooLarge));
    assert!(!dead.is_established());
    assert!(!restart(&dead.to_state().unwrap(), &r).is_established());
    // A list that is taken carries it, so there is nothing left unsaved.
    let newer = list(&r.w.steward, &r.w.cert, 6, NOW - 10, &[], vec![extra]);
    f.install(newer).unwrap();
    assert_eq!(f.seq(), 6);
}

// ---------------------------------------------------------------- the size of saved state

/// A list signed by `steward` whose wire form is exactly `target` bytes (principals with identifiers of 46 characters,
/// a few of them one character longer), or the error `sign` gives when it does not fit.
fn list_of_len(r: &Rotation, seq: u64, target: usize) -> Result<RevocationList, RevocationError> {
    let build = |n: usize, extra: usize| {
        let ps: Vec<RealmPrincipal> = (0..n)
            .map(|i| {
                let pad = "x".repeat(40 + usize::from(i < extra));
                p(&r.w.realm, PrincipalKind::Agent, &format!("b{i:05}{pad}"))
            })
            .collect();
        RevocationList::sign(
            &r.w.steward,
            &r.w.cert,
            seq,
            NOW - 100,
            ps.into_iter().collect(),
            Default::default(),
            Default::default(),
            vec![],
            vec![],
        )
    };
    let mut n = target / 117 + 2;
    while build(n, 0).map_or(true, |l| l.to_cbor().len() > target) {
        n -= 1;
    }
    let extra = target - build(n, 0)?.to_cbor().len();
    assert!(extra < n);
    build(n, extra)
}

#[test]
fn a_list_near_the_object_limit_and_a_head_save_and_restore() {
    let r = rotation();
    // A list this size, plus a head, is more than the 64 KiB an object may be, and is still one saved state.
    let big = list_of_len(&r, 5, 65_221).unwrap();
    assert_eq!(big.to_cbor().len(), 65_221);
    let mut f = RevocationFloor::new(&r.w.anchors);
    f.install(big.clone()).unwrap();
    f.install_head(
        LedgerHead::sign(&r.w.steward, &r.w.cert, &big, NOW - 10).unwrap(),
        NOW,
    )
    .unwrap();
    let saved = f.to_state().unwrap();
    assert!(saved.as_bytes().len() > 65_536 && saved.as_bytes().len() <= MAX_FLOOR_STATE_BYTES);
    let g = restart(&saved, &r);
    assert!(g.is_established() && g.head_cert_counts());
    assert_eq!(g.to_state().unwrap(), saved);
}

#[test]
fn the_largest_list_an_object_may_be_is_the_largest_there_is() {
    let r = rotation();
    assert_eq!(list_of_len(&r, 5, 65_536).unwrap().to_cbor().len(), 65_536);
    assert_eq!(list_of_len(&r, 5, 65_537), Err(RevocationError::TooLarge));
}

#[test]
fn the_largest_saved_state_fits_and_is_read_back() {
    let r = rotation();
    // A list of exactly 64 KiB, its head, 512 revocations that the list does not carry, and 16 faults.
    let big = list_of_len(&r, 5, 65_536).unwrap();
    let mut f = RevocationFloor::new(&r.w.anchors);
    f.install(big.clone()).unwrap();
    let (ka, kb) = (key(40), key(41));
    for (i, serial) in (20u32..36).enumerate() {
        let (a, b) = (cert(&r.w.realm, serial, &ka), cert(&r.w.realm, serial, &kb));
        let at = NOW - 300 + 2 * i as u64;
        f.install_head(LedgerHead::sign(&ka, &a, &big, at).unwrap(), NOW)
            .unwrap();
        assert_eq!(
            f.install_head(LedgerHead::sign(&kb, &b, &big, at + 1).unwrap(), NOW),
            Err(RevocationError::CertFault)
        );
    }
    f.install_head(
        LedgerHead::sign(&r.w.steward, &r.w.cert, &big, NOW - 10).unwrap(),
        NOW,
    )
    .unwrap();
    for i in 0..512 {
        f.add_cert_revocation(&cert_revocation(&r.w.realm, 100 + i, 1_000))
            .unwrap();
    }
    let saved = f.to_state().unwrap();
    let len = saved.as_bytes().len();
    assert!(len <= MAX_FLOOR_STATE_BYTES, "{len}");
    assert!(
        MAX_FLOOR_STATE_BYTES - len >= 4_096,
        "room to spare: {len} of {MAX_FLOOR_STATE_BYTES}"
    );
    let g = restart(&saved, &r);
    assert!(g.is_established() && g.list_cert_counts() && g.head_cert_counts());
    assert_eq!(g.to_state().unwrap(), saved);
    // One more of either fails the floor closed.
    let mut h = f.clone();
    assert_eq!(
        h.add_cert_revocation(&cert_revocation(&r.w.realm, 612, 1_000)),
        Err(RevocationError::TooLarge)
    );
    assert!(!h.is_established());
    let mut h = f.clone();
    let (a, b) = (cert(&r.w.realm, 36, &ka), cert(&r.w.realm, 36, &kb));
    h.install_head(LedgerHead::sign(&ka, &a, &big, NOW - 5).unwrap(), NOW)
        .unwrap();
    assert!(h.is_established());
    assert_eq!(
        h.install_head(LedgerHead::sign(&kb, &b, &big, NOW - 4).unwrap(), NOW),
        Err(RevocationError::TooLarge)
    );
    assert!(!h.is_established());
}

#[test]
fn state_over_the_cap_is_not_read() {
    let r = rotation();
    let (f, _) = r.floor_under_cert1();
    let mut bytes = f.to_state().unwrap().as_bytes().to_vec();
    bytes.resize(MAX_FLOOR_STATE_BYTES + 1, 0);
    let g = restart(&FloorState::from_bytes(&bytes), &r);
    assert!(!g.is_established());
    assert_eq!(g.to_state().unwrap().as_bytes(), &bytes[..]);
    // Nor is a state at the cap that is not valid state: the bound is on the bytes, not a promise about them.
    bytes.truncate(MAX_FLOOR_STATE_BYTES);
    assert!(!restart(&FloorState::from_bytes(&bytes), &r).is_established());
}

// ---------------------------------------------------------------- what is learned from, and what is not

#[test]
fn an_object_that_does_not_verify_teaches_no_fault() {
    let r = rotation();
    let (f, l5) = r.floor_under_cert1();
    let before = f.to_state().unwrap();
    // A second certificate under serial 1 is root-signed, but the head and the list that carry it have bad signatures.
    let other = cert(&r.w.realm, 1, &r.steward2);
    // (The wire form is `{"sig": bstr(64), "body": bstr}`: byte 7 starts the signature.)
    let mut head = LedgerHead::sign(&r.steward2, &other, &l5, NOW - 50)
        .unwrap()
        .to_cbor();
    head[10] ^= 1;
    let mut lst = list(&r.steward2, &other, 6, NOW - 10, &[], vec![]).to_cbor();
    lst[10] ^= 1;
    let mut g = f.clone();
    assert_eq!(
        g.install_head(LedgerHead::from_cbor(&head).unwrap(), NOW),
        Err(RevocationError::CertFault)
    );
    assert_eq!(
        g.install(RevocationList::from_cbor(&lst).unwrap()),
        Err(RevocationError::CertFault)
    );
    assert_eq!(g.to_state().unwrap(), before, "no fault was kept");
    assert!(g.list_cert_counts() && g.head_cert_counts());
}

#[test]
fn a_second_certificate_under_a_revoked_serial_is_no_fault() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    f.add_cert_revocation(&r.revocation).unwrap();
    let other = cert(&r.w.realm, 1, &r.steward2);
    let head = LedgerHead::sign(&r.steward2, &other, &l5, NOW - 50).unwrap();
    assert_eq!(
        f.install_head(head, NOW),
        Err(RevocationError::UntrustedCert)
    );
    assert_eq!(
        f.to_state().unwrap(),
        state_with(
            Some(&l5.to_cbor()),
            None,
            std::slice::from_ref(&r.revocation),
            &[]
        ),
        "the serial is revoked: that is all the state says about it"
    );
}

#[test]
fn a_held_head_ahead_of_a_clock_that_moved_back_is_replaced_by_a_head_for_the_same_list_only() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    // A head dated 20 s ahead is taken (the skew allows 30 s).
    let ahead = LedgerHead::sign(&r.w.steward, &r.w.cert, &l5, NOW + 20).unwrap();
    f.install_head(ahead, NOW).unwrap();
    assert_eq!(f.head_issued_at(), Some(NOW + 20));
    // The clock has moved back 100 s: the held head is now in the future, so a head for the same list replaces it...
    let back = NOW - 100;
    let older_list = LedgerHead::sign_for(&r.w.steward, &r.w.cert, 4, [0; 32], NOW - 100).unwrap();
    assert_eq!(
        f.install_head(older_list, back),
        Err(RevocationError::NotNewer {
            installed: 5,
            offered: 4
        })
    );
    assert_eq!(f.head_issued_at(), Some(NOW + 20));
    // ...though it is older than the held one,
    let same_list = LedgerHead::sign(&r.w.steward, &r.w.cert, &l5, NOW - 120).unwrap();
    f.install_head(same_list, back).unwrap();
    assert_eq!(f.head_issued_at(), Some(NOW - 120));
}

#[test]
fn a_list_is_not_signed_with_a_repeated_storage_tag_or_a_repeated_revocation() {
    let r = rotation();
    let sign = |epochs: Vec<StorageEpoch>, crev: Vec<Vec<u8>>| {
        RevocationList::sign(
            &r.w.steward,
            &r.w.cert,
            5,
            NOW,
            BTreeSet::new(),
            Default::default(),
            Default::default(),
            epochs,
            crev,
        )
    };
    let tag = |epoch| StorageEpoch {
        tag: [1; 16],
        epoch,
    };
    assert!(matches!(
        sign(vec![tag(1), tag(2)], vec![]),
        Err(RevocationError::Malformed(_))
    ));
    assert!(matches!(
        sign(vec![], vec![r.revocation.clone(), r.revocation.clone()]),
        Err(RevocationError::Malformed(_))
    ));
    assert!(sign(vec![tag(1)], vec![r.revocation.clone()]).is_ok());
}

#[test]
fn a_third_certificate_under_a_faulted_serial_changes_nothing() {
    let r = rotation();
    let (mut f, l5) = r.floor_under_cert1();
    let other = cert(&r.w.realm, 1, &r.steward2);
    let head_b = LedgerHead::sign(&r.steward2, &other, &l5, NOW - 50).unwrap();
    assert_eq!(f.install_head(head_b, NOW), Err(RevocationError::CertFault));
    let before = f.to_state().unwrap();
    // The root signed a third certificate under serial 1: the serial is faulted, and the first pair stays the record.
    let steward3 = key(60);
    let third = cert(&r.w.realm, 1, &steward3);
    assert_eq!(
        f.install(list(&steward3, &third, 6, NOW - 10, &[], vec![])),
        Err(RevocationError::CertFault)
    );
    assert_eq!(f.to_state().unwrap(), before);
}
