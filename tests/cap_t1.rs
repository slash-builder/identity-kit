//! Wave 2B Track T1 — attenuable capability delegation (LS-34).

use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use identity_kit::cap::cbor::{self, Value, MAX_TOKEN_BYTES};
use identity_kit::cap::token::{CaveatBlock, DOMAIN_ROOT};
use identity_kit::cap::*;

const NOW: u64 = 1_800_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}
fn p(realm: &SigningKey, kind: PrincipalKind, id: &str) -> RealmPrincipal {
    RealmPrincipal::new(pk(realm), kind, id).unwrap()
}
fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn base() -> Constraints {
    Constraints {
        paths: s(&["/repo"]),
        ops: s(&["read"]),
        locality: Locality::Home,
        max_spend_micros: 1_000_000,
        not_before: NOW - 100,
        expires_at: NOW + 3_600,
        max_delegation_depth: 1,
        audience: None,
    }
}

struct World {
    realm: SigningKey,
    os: SigningKey,
    agent: SigningKey,
    token: CapabilityToken,
}

/// Root grant to the AI OS (`max_d = 1`).
fn world() -> World {
    let (realm, os, agent) = (key(1), key(2), key(3));
    let token = CapabilityToken::mint_root(
        &realm,
        p(&realm, PrincipalKind::Service, "ai-os"),
        pk(&os),
        base(),
    )
    .unwrap();
    World {
        realm,
        os,
        agent,
        token,
    }
}

fn req(w: &World, who: &RealmPrincipal, who_key: &SigningKey) -> ActionRequest {
    let _ = w;
    ActionRequest {
        presenter: who.clone(),
        presenter_pubkey: pk(who_key),
        path: "/repo/docs/a.md".into(),
        op: "read".into(),
        locality: Locality::Device,
        spend_micros: 0,
        audience: None,
    }
}

fn ctx<'a>(w: &World) -> VerifyContext<'a> {
    VerifyContext::new(pk(&w.realm), NOW)
}

fn sub_agent(w: &World) -> (CapabilityToken, RealmPrincipal) {
    let who = p(&w.realm, PrincipalKind::Agent, "sub-1");
    let c = Constraints {
        paths: s(&["/repo/docs"]),
        locality: Locality::Device,
        max_spend_micros: 0,
        max_delegation_depth: 0,
        ..base()
    };
    (
        w.token
            .attenuate(&w.os, who.clone(), pk(&w.agent), c)
            .unwrap(),
        who,
    )
}

// ---------------------------------------------------------------- CBOR

#[test]
fn token_cbor_roundtrip_is_canonical() {
    let w = world();
    let (t, _) = sub_agent(&w);
    let bytes = t.to_cbor().unwrap();
    let back = CapabilityToken::from_cbor(&bytes).unwrap();
    assert_eq!(back, t);
    assert_eq!(back.to_cbor().unwrap(), bytes);
}

#[test]
fn non_canonical_encodings_rejected() {
    // trailing bytes
    let mut b = world().token.to_cbor().unwrap();
    b.push(0);
    assert!(CapabilityToken::from_cbor(&b).is_err());
    // unsorted keys / non-shortest ints / indefinite
    assert!(cbor::decode(&[0xa2, 0x61, b'b', 1, 0x61, b'a', 2]).is_err());
    assert!(cbor::decode(&[0x18, 0x01]).is_err());
    assert!(cbor::decode(&[0x9f, 0xff]).is_err());
    // oversized
    assert!(CapabilityToken::from_cbor(&vec![0u8; MAX_TOKEN_BYTES + 1]).is_err());
    assert!(cbor::encode(&Value::Bytes(vec![0; MAX_TOKEN_BYTES])).is_err());
}

// ---------------------------------------------------------------- happy paths

#[test]
fn root_grant_verifies() {
    let w = world();
    let g = verify_token(
        &ctx(&w),
        &w.token,
        &req(&w, &w.token.root_grant.subject, &w.os),
    )
    .unwrap();
    assert_eq!(g.depth, 0);
}

#[test]
fn ai_os_v02_sub_agent_one_hop() {
    let w = world();
    let (t, who) = sub_agent(&w);
    let tip = &t.chain[0].attenuated;
    assert_eq!(
        (
            tip.paths.clone(),
            tip.locality,
            tip.max_spend_micros,
            tip.max_delegation_depth
        ),
        (s(&["/repo/docs"]), Locality::Device, 0, 0)
    );
    let bytes = t.to_cbor().unwrap();
    let g = verify_wire(&ctx(&w), &bytes, &req(&w, &who, &w.agent)).unwrap();
    assert_eq!(g.depth, 1);
    // chain_id is stable across the whole tree
    assert_eq!(g.chain_id, w.token.chain_id().unwrap());
}

#[test]
fn two_hop_delegation() {
    let (realm, os, mid, leaf) = (key(1), key(2), key(4), key(5));
    let mut c = base();
    c.max_delegation_depth = 2;
    let root = CapabilityToken::mint_root(
        &realm,
        p(&realm, PrincipalKind::Service, "ai-os"),
        pk(&os),
        c.clone(),
    )
    .unwrap();
    let m = p(&realm, PrincipalKind::Agent, "mid");
    let l = p(&realm, PrincipalKind::Agent, "leaf");
    c.max_delegation_depth = 1;
    c.paths = s(&["/repo/docs"]);
    let t1 = root.attenuate(&os, m, pk(&mid), c.clone()).unwrap();
    c.max_delegation_depth = 0;
    c.paths = s(&["/repo/docs/a.md"]);
    let t2 = t1.attenuate(&mid, l.clone(), pk(&leaf), c).unwrap();
    let w = World {
        realm,
        os,
        agent: leaf,
        token: root,
    };
    let g = verify_wire(&ctx(&w), &t2.to_cbor().unwrap(), &req(&w, &l, &w.agent)).unwrap();
    assert_eq!(g.depth, 2);
}

// ---------------------------------------------------------------- attenuate() refuses to widen

#[test]
fn attenuate_refuses_every_widening() {
    let w = world();
    let who = || p(&w.realm, PrincipalKind::Agent, "x");
    let root2 = CapabilityToken::mint_root(
        &w.realm,
        p(&w.realm, PrincipalKind::Service, "os"),
        pk(&w.os),
        Constraints {
            max_delegation_depth: 2,
            ..base()
        },
    )
    .unwrap();
    let narrow = Constraints {
        paths: s(&["/repo/docs"]),
        locality: Locality::Device,
        max_delegation_depth: 0,
        ..base()
    };
    let t = root2
        .attenuate(
            &w.os,
            who(),
            pk(&w.agent),
            Constraints {
                max_delegation_depth: 1,
                ..narrow.clone()
            },
        )
        .unwrap();
    let go = |c: Constraints| t.attenuate(&w.agent, who(), pk(&w.agent), c);
    let ok = Constraints {
        max_delegation_depth: 0,
        ..narrow.clone()
    };
    assert!(go(ok.clone()).is_ok());
    assert_eq!(
        go(Constraints {
            paths: s(&["/repo"]),
            ..ok.clone()
        }),
        Err(AttenuationError::WidenedPaths)
    );
    assert_eq!(
        go(Constraints {
            paths: s(&["/repo/docs-evil"]),
            ..ok.clone()
        }),
        Err(AttenuationError::WidenedPaths)
    );
    assert_eq!(
        go(Constraints {
            ops: s(&["read", "write"]),
            ..ok.clone()
        }),
        Err(AttenuationError::AddedOps)
    );
    assert_eq!(
        go(Constraints {
            locality: Locality::Home,
            ..ok.clone()
        }),
        Err(AttenuationError::RaisedLocality)
    );
    assert_eq!(
        go(Constraints {
            max_spend_micros: 1_000_001,
            ..ok.clone()
        }),
        Err(AttenuationError::RaisedSpend)
    );
    assert_eq!(
        go(Constraints {
            expires_at: ok.expires_at + 1,
            ..ok.clone()
        }),
        Err(AttenuationError::ExtendedExpiry)
    );
    assert_eq!(
        go(Constraints {
            max_delegation_depth: 1,
            ..ok.clone()
        }),
        Err(AttenuationError::DepthNotDecreased)
    );
    assert_eq!(
        go(Constraints {
            not_before: ok.not_before - 1,
            ..ok.clone()
        }),
        Err(AttenuationError::EarlierNotBefore)
    );
    // wrong key is not the holder
    assert_eq!(
        t.attenuate(&w.os, who(), pk(&w.agent), ok),
        Err(AttenuationError::NotHolder)
    );
}

#[test]
fn attenuate_refuses_redelegation_at_max_d_zero() {
    let w = world();
    let (t, who) = sub_agent(&w);
    let c = Constraints {
        paths: s(&["/repo/docs"]),
        locality: Locality::Device,
        max_spend_micros: 0,
        max_delegation_depth: 0,
        ..base()
    };
    assert_eq!(
        t.attenuate(&w.agent, who, pk(&w.agent), c),
        Err(AttenuationError::DelegationForbidden)
    );
}

#[test]
fn default_constraints_are_non_delegable() {
    assert_eq!(Constraints::default().max_delegation_depth, 0);
}

#[test]
fn delegated_ttl_capped_at_24h() {
    let w = world();
    let mut root_c = base();
    root_c.expires_at = NOW + 200_000;
    let root = CapabilityToken::mint_root(
        &w.realm,
        p(&w.realm, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        root_c,
    )
    .unwrap();
    let c = Constraints {
        expires_at: NOW + 100_000,
        max_delegation_depth: 0,
        ..base()
    };
    assert_eq!(
        root.attenuate(
            &w.os,
            p(&w.realm, PrincipalKind::Agent, "x"),
            pk(&w.agent),
            c
        ),
        Err(AttenuationError::TtlTooLong)
    );
}

#[test]
fn attenuate_stops_at_16_blocks() {
    let w = world();
    let mut c = base();
    c.max_delegation_depth = 255;
    let mut t = CapabilityToken::mint_root(
        &w.realm,
        p(&w.realm, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        c.clone(),
    )
    .unwrap();
    let who = p(&w.realm, PrincipalKind::Agent, "x");
    for i in 0..MAX_CHAIN_DEPTH {
        c.max_delegation_depth = 254 - i as u8;
        t = t
            .attenuate(&w.os, who.clone(), pk(&w.os), c.clone())
            .unwrap();
    }
    assert_eq!(t.chain.len(), 16);
    c.max_delegation_depth = 0;
    assert_eq!(
        t.attenuate(&w.os, who, pk(&w.os), c),
        Err(AttenuationError::ChainTooDeep)
    );
}

// ---------------------------------------------------------------- verifier re-checks (forged blocks)

/// Forge a block bypassing `attenuate()`, signed by `signer` over `t`'s tip.
fn forge(
    t: &CapabilityToken,
    signer: &SigningKey,
    subject: RealmPrincipal,
    holder: &SigningKey,
    c: Constraints,
) -> CapabilityToken {
    let mut f = t.clone();
    f.chain
        .push(CaveatBlock::sign(signer, *t.tip().signature, subject, pk(holder), c).unwrap());
    f
}

fn denied(w: &World, t: &CapabilityToken, r: &ActionRequest) -> DenialReason {
    verify_token(&ctx(w), t, r).unwrap_err()
}

#[test]
fn verifier_rejects_forged_widening_at_every_axis() {
    let w = world();
    let who = p(&w.realm, PrincipalKind::Agent, "evil");
    let r = req(&w, &who, &w.agent);
    let ok = Constraints {
        max_delegation_depth: 0,
        ..base()
    };
    // sanity: an un-widened forged block passes
    assert!(verify_token(
        &ctx(&w),
        &forge(&w.token, &w.os, who.clone(), &w.agent, ok.clone()),
        &r
    )
    .is_ok());
    let cases = [
        Constraints {
            paths: s(&["/"]),
            ..ok.clone()
        },
        Constraints {
            ops: s(&["read", "write"]),
            ..ok.clone()
        },
        Constraints {
            locality: Locality::Remote,
            ..ok.clone()
        },
        Constraints {
            max_spend_micros: 2_000_000,
            ..ok.clone()
        },
        Constraints {
            expires_at: ok.expires_at + 10,
            ..ok.clone()
        },
        Constraints {
            max_delegation_depth: 5,
            ..ok.clone()
        },
    ];
    for c in cases {
        let t = forge(&w.token, &w.os, who.clone(), &w.agent, c.clone());
        assert_eq!(denied(&w, &t, &r), DenialReason::InvalidNarrowing, "{c:?}");
    }
}

#[test]
fn verifier_rejects_redelegation_when_max_d_zero() {
    let w = world();
    let (t, _) = sub_agent(&w);
    let who2 = p(&w.realm, PrincipalKind::Agent, "sub-2");
    let c = Constraints {
        paths: s(&["/repo/docs"]),
        locality: Locality::Device,
        max_spend_micros: 0,
        max_delegation_depth: 0,
        ..base()
    };
    let f = forge(&t, &w.agent, who2.clone(), &w.os, c);
    assert_eq!(
        denied(&w, &f, &req(&w, &who2, &w.os)),
        DenialReason::DelegationForbidden
    );
}

#[test]
fn verifier_rejects_tampered_parent_block() {
    let w = world();
    // 2-hop, then tamper with hop 1's constraints.
    let mut c = base();
    c.max_delegation_depth = 2;
    let root = CapabilityToken::mint_root(
        &w.realm,
        p(&w.realm, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        c.clone(),
    )
    .unwrap();
    let mid = key(4);
    c.max_delegation_depth = 1;
    let t1 = root
        .attenuate(
            &w.os,
            p(&w.realm, PrincipalKind::Agent, "mid"),
            pk(&mid),
            c.clone(),
        )
        .unwrap();
    c.max_delegation_depth = 0;
    let who = p(&w.realm, PrincipalKind::Agent, "leaf");
    let mut t2 = t1.attenuate(&mid, who.clone(), pk(&w.agent), c).unwrap();
    assert!(verify_token(&ctx(&w), &t2, &req(&w, &who, &w.agent)).is_ok());
    t2.chain[0].attenuated.max_spend_micros += 1;
    assert_eq!(
        denied(&w, &t2, &req(&w, &who, &w.agent)),
        DenialReason::BadBlockSignature
    );
    // tampering with the root grant
    let (mut t, who) = sub_agent(&w);
    t.root_grant.constraints.max_spend_micros += 1;
    assert_eq!(
        denied(&w, &t, &req(&w, &who, &w.agent)),
        DenialReason::BadRootSignature
    );
}

#[test]
fn verifier_rejects_wrong_realm_key_and_cross_realm() {
    let w = world();
    // forged by an attacker key that *claims* our realm root
    let evil = key(9);
    let mut t = CapabilityToken::mint_root(
        &evil,
        p(&evil, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        base(),
    )
    .unwrap();
    t.root_grant.realm_root = pk(&w.realm);
    t.root_grant.subject = p(&w.realm, PrincipalKind::Service, "ai-os");
    assert_eq!(
        denied(&w, &t, &req(&w, &t.root_grant.subject, &w.os)),
        DenialReason::BadRootSignature
    );
    // an honest token from another realm presented to us
    let other = World {
        realm: evil,
        ..world()
    };
    let t = CapabilityToken::mint_root(
        &other.realm,
        p(&other.realm, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        base(),
    )
    .unwrap();
    assert_eq!(
        denied(&w, &t, &req(&w, &t.root_grant.subject, &w.os)),
        DenialReason::UntrustedRealm
    );
    // block that swaps in a foreign-realm subject
    let foreign = p(&other.realm, PrincipalKind::Agent, "x");
    let f = forge(
        &w.token,
        &w.os,
        foreign.clone(),
        &w.agent,
        Constraints {
            max_delegation_depth: 0,
            ..base()
        },
    );
    assert_eq!(
        denied(&w, &f, &req(&w, &foreign, &w.agent)),
        DenialReason::UntrustedRealm
    );
}

#[test]
fn verifier_rejects_chain_over_16() {
    let w = world();
    let mut t = w.token.clone();
    let who = p(&w.realm, PrincipalKind::Agent, "x");
    let c = Constraints {
        max_delegation_depth: 0,
        ..base()
    };
    for _ in 0..=MAX_CHAIN_DEPTH {
        t = forge(&t, &w.os, who.clone(), &w.os, c.clone());
    }
    assert_eq!(t.chain.len(), 17);
    assert_eq!(
        denied(&w, &t, &req(&w, &who, &w.os)),
        DenialReason::ChainTooDeep
    );
    // and over the wire the decoder refuses it too
    // (encoding a 17-block token is possible; decoding maps to ChainTooDeep)
    let bytes = t.to_cbor().unwrap();
    assert_eq!(
        verify_bytes(&ctx(&w), &bytes, &req(&w, &who, &w.os)),
        Err(DenialReason::ChainTooDeep)
    );
}

#[test]
fn subject_and_key_must_match_final_holder() {
    let w = world();
    let (t, who) = sub_agent(&w);
    let other = p(&w.realm, PrincipalKind::Agent, "someone-else");
    assert_eq!(
        denied(&w, &t, &req(&w, &other, &w.agent)),
        DenialReason::SubjectMismatch
    );
    assert_eq!(
        denied(&w, &t, &req(&w, &who, &w.os)),
        DenialReason::SubjectMismatch
    );
}

// ---------------------------------------------------------------- request checks

#[test]
fn request_checks() {
    let w = world();
    let (t, who) = sub_agent(&w);
    let base_r = req(&w, &who, &w.agent);
    let d = |r: ActionRequest| denied(&w, &t, &r);
    assert_eq!(
        d(ActionRequest {
            path: "/repo/src/x".into(),
            ..base_r.clone()
        }),
        DenialReason::PathDenied
    );
    assert_eq!(
        d(ActionRequest {
            path: "/repo/docs/../src".into(),
            ..base_r.clone()
        }),
        DenialReason::PathDenied
    );
    assert_eq!(
        d(ActionRequest {
            path: "/repo/docs-evil".into(),
            ..base_r.clone()
        }),
        DenialReason::PathDenied
    );
    assert_eq!(
        d(ActionRequest {
            op: "write".into(),
            ..base_r.clone()
        }),
        DenialReason::OpDenied
    );
    assert_eq!(
        d(ActionRequest {
            locality: Locality::Home,
            ..base_r.clone()
        }),
        DenialReason::LocalityDenied
    );
    assert_eq!(
        d(ActionRequest {
            spend_micros: 1,
            ..base_r.clone()
        }),
        DenialReason::BudgetExceeded
    );
    assert!(verify_token(
        &ctx(&w),
        &t,
        &ActionRequest {
            path: "/repo/docs".into(),
            ..base_r
        }
    )
    .is_ok());
}

#[test]
fn audience_is_enforced() {
    let w = world();
    let aud = p(&w.realm, PrincipalKind::App, "ai-studio");
    let who = p(&w.realm, PrincipalKind::Agent, "a");
    let c = Constraints {
        audience: Some(aud.clone()),
        max_delegation_depth: 0,
        ..base()
    };
    let t = w
        .token
        .attenuate(&w.os, who.clone(), pk(&w.agent), c)
        .unwrap();
    let r = req(&w, &who, &w.agent);
    assert_eq!(denied(&w, &t, &r), DenialReason::AudienceMismatch);
    assert!(verify_token(
        &ctx(&w),
        &t,
        &ActionRequest {
            audience: Some(aud),
            ..r
        }
    )
    .is_ok());
}

// ---------------------------------------------------------------- clock skew (3A)

#[test]
fn clock_skew_boundaries() {
    let w = world();
    let (t, who) = sub_agent(&w);
    let r = req(&w, &who, &w.agent);
    let at = |now: u64| verify_token(&VerifyContext::new(pk(&w.realm), now), &t, &r);
    let exp = t.tip().constraints.expires_at;
    let nbf = t.tip().constraints.not_before;
    assert!(at(exp + 29).is_ok());
    assert_eq!(at(exp + 31).unwrap_err(), DenialReason::Expired);
    assert!(at(nbf - 29).is_ok());
    assert_eq!(at(nbf - 31).unwrap_err(), DenialReason::NotYetValid);
}

// ---------------------------------------------------------------- revocation (4A)

fn list(w: &World, seq: u64, ps: &[&RealmPrincipal], cs: &[[u8; 32]]) -> RevocationList {
    RevocationList::sign(
        &w.realm,
        seq,
        ps.iter().map(|x| (*x).clone()).collect::<BTreeSet<_>>(),
        cs.iter().copied().collect(),
    )
    .unwrap()
}

#[test]
fn revocation_by_principal() {
    let w = world();
    let (t, who) = sub_agent(&w);
    let r = req(&w, &who, &w.agent);
    let mut floor = RevocationFloor::new(pk(&w.realm));
    floor.install(list(&w, 1, &[&who], &[])).unwrap();
    let c = ctx(&w).with_revocations(&floor);
    assert_eq!(
        verify_token(&c, &t, &r),
        Err(DenialReason::RevokedPrincipal)
    );
    // revoking the intermediate (root subject) kills the whole subtree too
    let mut floor = RevocationFloor::new(pk(&w.realm));
    floor
        .install(list(&w, 1, &[&w.token.root_grant.subject], &[]))
        .unwrap();
    assert_eq!(
        verify_token(&ctx(&w).with_revocations(&floor), &t, &r),
        Err(DenialReason::RevokedPrincipal)
    );
}

#[test]
fn revocation_by_chain_id() {
    let w = world();
    let (t, who) = sub_agent(&w);
    let r = req(&w, &who, &w.agent);
    let mut floor = RevocationFloor::new(pk(&w.realm));
    floor
        .install(list(&w, 1, &[], &[t.chain_id().unwrap()]))
        .unwrap();
    assert_eq!(
        verify_token(&ctx(&w).with_revocations(&floor), &t, &r),
        Err(DenialReason::RevokedChain)
    );
    // unrelated chain unaffected
    let mut floor = RevocationFloor::new(pk(&w.realm));
    floor.install(list(&w, 1, &[], &[[7; 32]])).unwrap();
    assert!(verify_token(&ctx(&w).with_revocations(&floor), &t, &r).is_ok());
}

#[test]
fn revocation_floor_is_monotonic() {
    let w = world();
    let who = p(&w.realm, PrincipalKind::Agent, "x");
    let mut floor = RevocationFloor::new(pk(&w.realm));
    floor.install(list(&w, 5, &[&who], &[])).unwrap();
    // rollback / replay
    assert_eq!(
        floor.install(list(&w, 4, &[], &[])),
        Err(RevocationError::Stale {
            installed: 5,
            offered: 4
        })
    );
    assert_eq!(
        floor.install(list(&w, 5, &[], &[])),
        Err(RevocationError::Stale {
            installed: 5,
            offered: 5
        })
    );
    assert!(floor.is_principal_revoked(&who));
    // wrong realm
    let other = World {
        realm: key(9),
        ..world()
    };
    assert_eq!(
        floor.install(list(&other, 6, &[], &[])),
        Err(RevocationError::WrongRealm)
    );
    // bad signature
    let mut bad = list(&w, 6, &[], &[]);
    bad.seq = 7;
    assert_eq!(floor.install(bad), Err(RevocationError::BadSignature));
    assert_eq!(floor.seq(), 5);
    // forward progress works
    floor.install(list(&w, 6, &[], &[])).unwrap();
    assert!(!floor.is_principal_revoked(&who));
}

#[test]
fn revocation_list_cbor_roundtrip() {
    let w = world();
    let who = p(&w.realm, PrincipalKind::Agent, "x");
    let l = list(&w, 3, &[&who], &[[1; 32], [2; 32]]);
    let b = l.to_cbor().unwrap();
    assert_eq!(RevocationList::from_cbor(&b).unwrap(), l);
    let mut t = b.clone();
    t.push(0);
    assert!(RevocationList::from_cbor(&t).is_err());
}

// ---------------------------------------------------------------- 5A: opaque wire, audited reason

#[test]
fn wire_is_opaque_audit_is_exact() {
    let w = world();
    let (t, who) = sub_agent(&w);
    let bytes = t.to_cbor().unwrap();
    let c = ctx(&w);

    let bad = ActionRequest {
        op: "write".into(),
        ..req(&w, &who, &w.agent)
    };
    let (wire, audit) = verify_audited(&c, &bytes, &bad);
    assert_eq!(wire, Err(WireCapError::InvalidCapability));
    assert_eq!(audit, AuditOutcome::Denied(DenialReason::OpDenied));

    let (wire, audit) = verify_audited(
        &c,
        &bytes,
        &ActionRequest {
            path: "/etc".into(),
            ..bad.clone()
        },
    );
    assert_eq!(wire, Err(WireCapError::InvalidCapability));
    assert_eq!(audit, AuditOutcome::Denied(DenialReason::PathDenied));

    let (wire, audit) = verify_audited(&c, b"garbage", &bad);
    assert_eq!(wire, Err(WireCapError::InvalidCapability));
    assert_eq!(audit, AuditOutcome::Denied(DenialReason::MalformedToken));

    // the wire error carries no detail at all
    assert_eq!(
        WireCapError::InvalidCapability.to_string(),
        "invalid capability"
    );
    assert_eq!(
        verify_wire(&c, &bytes, &bad),
        Err(WireCapError::InvalidCapability)
    );

    let (wire, audit) = verify_audited(&c, &bytes, &req(&w, &who, &w.agent));
    assert!(wire.is_ok());
    assert_eq!(
        audit,
        AuditOutcome::Allowed {
            chain_id: t.chain_id().unwrap()
        }
    );
}

#[test]
fn domain_separation_constants() {
    assert_eq!(DOMAIN_ROOT, b"benixos.cap.v1.root\0");
    assert_eq!(token::DOMAIN_BLOCK, b"benixos.cap.v1.block\0");
    assert_eq!(revocation::DOMAIN_REVOKED, b"benixos.cap.v1.revoked\0");
}
