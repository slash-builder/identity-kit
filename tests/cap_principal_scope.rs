//! Which principals a revocation reaches, and which holder keys a token may name.
//!
//! Revoking a principal revokes every token that carries it: as the subject of any element, as the person acted for
//! (`obo`), as the audience (`aud`), and as the presenter. A token can only name a holder key that is a canonical,
//! non-small-order Ed25519 public key, so none is minted that nobody could ever present.
#![cfg(feature = "cap")]

mod common;

use std::collections::BTreeSet;

use common::*;
use identity_kit::cap::*;

fn floor_revoking(w: &World, who: &[RealmPrincipal]) -> RevocationFloor {
    let list = RevocationList::sign(
        &w.steward,
        &w.cert,
        2,
        NOW - 100,
        who.iter().cloned().collect::<BTreeSet<_>>(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap();
    let mut f = RevocationFloor::new(&w.anchors);
    f.install(list.clone()).unwrap();
    f.install_head(
        LedgerHead::sign(&w.steward, &w.cert, &list, NOW - 50).unwrap(),
        NOW,
    )
    .unwrap();
    f
}

fn verdict(w: &World, t: &CapabilityToken, floor: &RevocationFloor) -> AuditOutcome {
    let r = ActionRequest::new(
        t.tip().subject.clone(),
        res(NOTES),
        Op::Read,
        Locality::Device,
        0,
        enforcer(&w.realm),
        [5; 32],
    );
    let proof = PopProof::sign(
        &w.os,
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
        &VerifyContext::new(&w.anchors, policy, NOW),
        &t.to_cbor(),
        &r,
        Possession::Pop(&proof),
        &mut MemorySpentSet::new(8, 0),
    )
    .1
}

fn revoked() -> AuditOutcome {
    AuditOutcome::Denied(DenialReason::RevokedPrincipal)
}

fn allowed(o: &AuditOutcome) -> bool {
    matches!(o, AuditOutcome::Allowed { .. })
}

#[test]
fn revoking_a_person_revokes_the_tokens_acting_for_them() {
    let w = world();
    let dj = p(&w.realm, PrincipalKind::User, "dj");
    let other = p(&w.realm, PrincipalKind::User, "kid");
    let t = w
        .mint(
            8,
            TokenKind::Grant,
            &w.os,
            Constraints {
                obo: Some(dj.clone()),
                ..base()
            },
        )
        .unwrap();
    assert!(allowed(&verdict(&w, &t, &w.floor)));
    assert_eq!(
        verdict(&w, &t, &floor_revoking(&w, std::slice::from_ref(&dj))),
        revoked()
    );
    // Someone else's revocation does not reach it.
    assert!(allowed(&verdict(&w, &t, &floor_revoking(&w, &[other]))));
}

#[test]
fn the_person_acted_for_is_found_at_whichever_element_names_it() {
    let w = world();
    let dj = p(&w.realm, PrincipalKind::User, "dj");
    let f = floor_revoking(&w, std::slice::from_ref(&dj));
    // Named by the root, and carried by the block that follows.
    let at_root = w
        .mint(
            9,
            TokenKind::Grant,
            &w.os,
            Constraints {
                obo: Some(dj.clone()),
                max_d: 1,
                ..base()
            },
        )
        .unwrap();
    let me = at_root.tip().subject.clone();
    let child = at_root
        .attenuate(
            &w.os,
            me.clone(),
            pk(&w.os),
            Constraints {
                obo: Some(dj.clone()),
                max_d: 0,
                ..base()
            },
        )
        .unwrap();
    assert_eq!(verdict(&w, &at_root, &f), revoked());
    assert_eq!(verdict(&w, &child, &f), revoked());
    // Named only by a later block.
    let plain = w
        .mint(
            10,
            TokenKind::Grant,
            &w.os,
            Constraints { max_d: 1, ..base() },
        )
        .unwrap();
    let later = plain
        .attenuate(
            &w.os,
            me,
            pk(&w.os),
            Constraints {
                obo: Some(dj),
                max_d: 0,
                ..base()
            },
        )
        .unwrap();
    assert_eq!(verdict(&w, &later, &f), revoked());
    assert!(allowed(&verdict(&w, &plain, &f)));
}

#[test]
fn revoking_a_service_revokes_the_tokens_that_name_it_as_their_audience() {
    let w = world();
    let svc = enforcer(&w.realm);
    let t = w
        .mint(
            11,
            TokenKind::Grant,
            &w.os,
            Constraints {
                aud: Some(svc.clone()),
                max_d: 1,
                ..base()
            },
        )
        .unwrap();
    assert!(allowed(&verdict(&w, &t, &w.floor)));
    assert_eq!(verdict(&w, &t, &floor_revoking(&w, &[svc])), revoked());
    let elsewhere = p(&w.realm, PrincipalKind::Service, "elsewhere");
    assert!(allowed(&verdict(&w, &t, &floor_revoking(&w, &[elsewhere]))));
    // An audience named only by a later block counts the same.
    let plain = w
        .mint(
            12,
            TokenKind::Grant,
            &w.os,
            Constraints { max_d: 1, ..base() },
        )
        .unwrap();
    let narrowed = plain
        .attenuate(
            &w.os,
            plain.tip().subject.clone(),
            pk(&w.os),
            Constraints {
                aud: Some(enforcer(&w.realm)),
                max_d: 0,
                ..base()
            },
        )
        .unwrap();
    assert_eq!(
        verdict(&w, &narrowed, &floor_revoking(&w, &[enforcer(&w.realm)])),
        revoked()
    );
}

fn small_order_and_non_canonical_keys() -> Vec<(&'static str, [u8; 32])> {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    // y = p - 1: the point of order 2.
    let mut order2 = [0xffu8; 32];
    order2[0] = 0xec;
    order2[31] = 0x7f;
    // y = p + 1 spells the identity point a second way: not canonical.
    let mut non_canonical = [0xffu8; 32];
    non_canonical[0] = 0xee;
    non_canonical[31] = 0x7f;
    vec![
        ("the identity point", identity),
        ("the point of order 2", order2),
        ("all zero bytes", [0u8; 32]),
        ("a non-canonical spelling", non_canonical),
    ]
}

#[test]
fn a_root_grant_is_not_minted_for_a_holder_key_nobody_can_present() {
    let w = world();
    for (what, key) in small_order_and_non_canonical_keys() {
        let t = CapabilityToken::mint_root(
            &w.steward,
            &w.cert,
            TokenKind::Grant,
            [9; 16],
            p(&w.realm, PrincipalKind::Service, "ai-os"),
            key,
            base(),
        );
        assert_eq!(t, Err(AttenuationError::BadHolderKey), "{what}");
    }
    // An ordinary key is.
    assert!(w.mint(9, TokenKind::Grant, &w.agent, base()).is_ok());
    // And the consent-issuer kind takes the same rule.
    let (_, key) = small_order_and_non_canonical_keys().remove(0);
    assert_eq!(
        CapabilityToken::mint_root(
            &w.steward,
            &w.cert,
            TokenKind::ConsentIssuer,
            [9; 16],
            p(&w.realm, PrincipalKind::Device, "device-a"),
            key,
            Constraints {
                res: vec![res("/kit/benixos/inference")],
                ops: ops(&[Op::Fix]),
                ..base()
            },
        ),
        Err(AttenuationError::BadHolderKey)
    );
}

#[test]
fn a_delegation_is_not_made_to_a_holder_key_nobody_can_present() {
    let w = world();
    let root = w.token.clone();
    let me = root.tip().subject.clone();
    for (what, key) in small_order_and_non_canonical_keys() {
        let got = root.attenuate(&w.os, me.clone(), key, Constraints { max_d: 0, ..base() });
        assert_eq!(got, Err(AttenuationError::BadHolderKey), "{what}");
    }
    assert!(root
        .attenuate(&w.os, me, pk(&w.agent), Constraints { max_d: 0, ..base() })
        .is_ok());
}
