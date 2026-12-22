//! Attenuable capability delegation (LS-34), format version 2: public-API behaviour.

mod common;

use std::collections::BTreeSet;

use common::*;
use identity_kit::cap::*;
// `verify_audited` and `verify_wire` below are this file's helpers (a proof of possession and a fresh spent set).
#[allow(unused_imports)]
use identity_kit::cap::{verify_audited as _, verify_wire as _};

fn who(w: &World, id: &str) -> RealmPrincipal {
    p(&w.realm, PrincipalKind::Agent, id)
}

fn sub_agent(w: &World) -> (CapabilityToken, RealmPrincipal) {
    let me = who(w, "sub-1");
    let c = Constraints {
        res: vec![res(&format!("{NOTES}/inbox"))],
        loc: Locality::Device,
        spend_micros: 0,
        max_d: 0,
        ..base()
    };
    (
        w.token
            .attenuate(&w.os, me.clone(), pk(&w.agent), c)
            .unwrap(),
        me,
    )
}

thread_local! {
    /// Which key each test principal signs proofs of possession with (filled in by `req`).
    static HOLDERS: std::cell::RefCell<std::collections::BTreeMap<RealmPrincipal, ed25519_dalek::SigningKey>> =
        Default::default();
}

/// A request from `who`, remembering the key `who` proves possession with.
fn req(w: &World, who: &RealmPrincipal, who_key: &ed25519_dalek::SigningKey) -> ActionRequest {
    HOLDERS.with(|h| h.borrow_mut().insert(who.clone(), who_key.clone()));
    ActionRequest::new(
        who.clone(),
        res(&format!("{NOTES}/inbox/a.md")),
        Op::Read,
        Locality::Device,
        0,
        enforcer(&w.realm),
        [5; 32],
    )
}

fn tweak(r: &ActionRequest, f: impl FnOnce(&mut ActionRequest)) -> ActionRequest {
    let mut x = r.clone();
    f(&mut x);
    x
}

/// Verify with a fresh spent set and a proof of possession signed by the presenter's key, at time `now`.
fn verify_audited_at(
    ctx: &VerifyContext<'_>,
    bytes: &[u8],
    r: &ActionRequest,
    now: u64,
) -> (Result<VerifiedGrant, WireCapError>, AuditOutcome) {
    let key = HOLDERS
        .with(|h| h.borrow().get(&r.presenter).cloned())
        .unwrap_or_else(|| key(77));
    let chain_id = CapabilityToken::from_cbor(bytes)
        .map(|t| t.chain_id())
        .unwrap_or([0; 32]);
    let proof = PopProof::sign(
        &key,
        chain_id,
        r.aud.clone(),
        r.request_digest,
        [3; 16],
        now,
    );
    identity_kit::cap::verify_audited(
        ctx,
        bytes,
        r,
        Possession::Pop(&proof),
        &mut MemorySpentSet::new(16, 0),
    )
}

fn verify_audited(
    ctx: &VerifyContext<'_>,
    bytes: &[u8],
    r: &ActionRequest,
) -> (Result<VerifiedGrant, WireCapError>, AuditOutcome) {
    verify_audited_at(ctx, bytes, r, NOW)
}

fn verify_wire(
    ctx: &VerifyContext<'_>,
    bytes: &[u8],
    r: &ActionRequest,
) -> Result<VerifiedGrant, WireCapError> {
    verify_audited(ctx, bytes, r).0
}

fn ctx(w: &World) -> VerifyContext<'_> {
    w.ctx()
}

// ---------------------------------------------------------------- wire

#[test]
fn token_cbor_roundtrip_is_canonical() {
    let w = world();
    let (t, _) = sub_agent(&w);
    let bytes = t.to_cbor();
    let back = CapabilityToken::from_cbor(&bytes).unwrap();
    assert_eq!(back, t);
    assert_eq!(back.to_cbor(), bytes);
}

#[test]
fn non_canonical_and_foreign_encodings_are_refused() {
    let w = world();
    let good = w.token.to_cbor();
    let mut b = good.clone();
    b.push(0);
    assert!(CapabilityToken::from_cbor(&b).is_err());
    assert!(CapabilityToken::from_cbor(&good[..good.len() - 1]).is_err());
    assert!(CapabilityToken::from_cbor(&[]).is_err());
    assert!(CapabilityToken::from_cbor(&vec![0u8; 70_000]).is_err());
}

/// A version 1 token, produced by the 0.2.0 code with the keys seeded `[1;32]` (realm), `[2;32]`, `[3;32]`.
const V1_TOKEN: &str = include_str!("vectors/v1_token.hex");
const V1_REALM: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_version_1_token_is_malformed_not_verified() {
    let bytes = unhex(V1_TOKEN.trim());
    assert!(bytes.len() > 300);
    assert!(CapabilityToken::from_cbor(&bytes).is_err());
    let realm: [u8; 32] = unhex(V1_REALM).try_into().unwrap();
    let anchors = TrustAnchors::own(realm, [9; 32]).unwrap();
    let me = RealmPrincipal::new([9; 32], PrincipalKind::Agent, "sub-1").unwrap();
    let r = ActionRequest::new(
        me,
        res(NOTES),
        Op::Read,
        Locality::Device,
        0,
        RealmPrincipal::new([9; 32], PrincipalKind::Service, "enforcer").unwrap(),
        [5; 32],
    );
    let short = NoRevocation::new(300).unwrap();
    let ctx = VerifyContext::new(&anchors, RevocationPolicy::NoRevocation(short), NOW);
    let (wire, audit) = verify_audited(&ctx, &bytes, &r);
    assert_eq!(wire, Err(WireCapError::InvalidCapability));
    assert_eq!(audit, AuditOutcome::Denied(DenialReason::MalformedToken));
}

// ---------------------------------------------------------------- happy paths

#[test]
fn root_grant_verifies() {
    let w = world();
    let g = verify_wire(
        &ctx(&w),
        &w.token.to_cbor(),
        &req(&w, w.token.root_grant().subject(), &w.os),
    )
    .unwrap();
    assert_eq!(g.depth, 0);
    assert_eq!(g.kind, TokenKind::Grant);
    assert_eq!(g.steward_serial, 1);
    assert_eq!(g.chain_id, w.token.chain_id());
    assert!(g.block_ids.is_empty());
}

#[test]
fn ai_os_v02_sub_agent_one_hop() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let tip = t.tip();
    assert_eq!(
        (
            tip.constraints.loc,
            tip.constraints.spend_micros,
            tip.constraints.max_d
        ),
        (Locality::Device, 0, 0)
    );
    let g = verify_wire(&ctx(&w), &t.to_cbor(), &req(&w, &me, &w.agent)).unwrap();
    assert_eq!(g.depth, 1);
    assert_eq!(
        g.chain_id,
        w.token.chain_id(),
        "the chain id is stable across the whole tree"
    );
    assert_eq!(g.block_ids, t.block_ids());
    assert_eq!(g.block_ids.len(), 1);
}

#[test]
fn two_hop_delegation() {
    let w = world();
    let root = w
        .mint(
            1,
            TokenKind::Grant,
            &w.os,
            Constraints { max_d: 2, ..base() },
        )
        .unwrap();
    let (mid, leaf) = (key(5), key(6));
    let (m, l) = (who(&w, "mid"), who(&w, "leaf"));
    let t1 = root
        .attenuate(&w.os, m, pk(&mid), Constraints { max_d: 1, ..base() })
        .unwrap();
    let t2 = t1
        .attenuate(
            &mid,
            l.clone(),
            pk(&leaf),
            Constraints { max_d: 0, ..base() },
        )
        .unwrap();
    let g = verify_wire(&ctx(&w), &t2.to_cbor(), &req(&w, &l, &leaf)).unwrap_or_else(|_| panic!());
    assert_eq!(g.depth, 2);
    assert_eq!(g.block_ids.len(), 2);
    assert_ne!(g.block_ids[0], g.block_ids[1]);
}

// ---------------------------------------------------------------- attenuate() refuses to widen

#[test]
fn attenuate_refuses_every_widening() {
    use AttenuationError as E;
    let w = world();
    let me = || who(&w, "x");
    let root2 = w
        .mint(
            2,
            TokenKind::Grant,
            &w.os,
            Constraints {
                max_d: 2,
                obo: Some(p(&w.realm, PrincipalKind::User, "dj")),
                sess: Some(SessionId([1; 16])),
                bind: Some(ActDigest([2; 32])),
                aud: Some(p(&w.realm, PrincipalKind::App, "x")),
                uses: Uses::Once,
                ..base()
            },
        )
        .unwrap();
    let ok = Constraints {
        max_d: 0,
        loc: Locality::Device,
        ..root2.tip().constraints.clone()
    };
    let t = root2
        .attenuate(
            &w.os,
            me(),
            pk(&w.agent),
            Constraints {
                max_d: 1,
                ..ok.clone()
            },
        )
        .unwrap();
    let go = |c: Constraints| t.attenuate(&w.agent, me(), pk(&w.agent), c);
    assert!(go(ok.clone()).is_ok());
    let other = res("/store/person:dj/apps/org.example.notes/other");
    let cases: Vec<(Constraints, AttenuationError)> = vec![
        (
            Constraints {
                res: vec![other],
                ..ok.clone()
            },
            E::WidenedResources,
        ),
        (
            Constraints {
                res: vec![res(&format!("{NOTES}x"))],
                ..ok.clone()
            },
            E::WidenedResources,
        ),
        (
            Constraints {
                ops: ops(&[Op::Read, Op::Write]),
                ..ok.clone()
            },
            E::AddedOps,
        ),
        (
            Constraints {
                loc: Locality::Home,
                ..ok.clone()
            },
            E::RaisedLocality,
        ),
        (
            Constraints {
                spend_micros: 1_000_001,
                ..ok.clone()
            },
            E::RaisedSpend,
        ),
        (
            Constraints {
                exp: ok.exp + 1,
                ..ok.clone()
            },
            E::ExtendedExpiry,
        ),
        (
            Constraints {
                nbf: ok.nbf - 1,
                ..ok.clone()
            },
            E::EarlierNotBefore,
        ),
        (
            Constraints {
                max_d: 1,
                ..ok.clone()
            },
            E::DepthNotDecreased,
        ),
        (
            Constraints {
                aud: None,
                ..ok.clone()
            },
            E::WidenedAudience,
        ),
        (
            Constraints {
                aud: Some(p(&w.realm, PrincipalKind::App, "y")),
                ..ok.clone()
            },
            E::WidenedAudience,
        ),
        (
            Constraints {
                bind: None,
                ..ok.clone()
            },
            E::ChangedBinding,
        ),
        (
            Constraints {
                bind: Some(ActDigest([3; 32])),
                ..ok.clone()
            },
            E::ChangedBinding,
        ),
        (
            Constraints {
                sess: None,
                ..ok.clone()
            },
            E::ChangedBinding,
        ),
        (
            Constraints {
                obo: None,
                ..ok.clone()
            },
            E::ChangedBinding,
        ),
        (
            Constraints {
                uses: Uses::Many,
                ..ok.clone()
            },
            E::WidenedUses,
        ),
    ];
    for (c, e) in cases {
        assert_eq!(go(c.clone()), Err(e.clone()), "{c:?}");
    }
    // the wrong key is not the holder
    assert_eq!(
        t.attenuate(&w.os, me(), pk(&w.agent), ok),
        Err(E::NotHolder)
    );
}

#[test]
fn attenuate_refuses_redelegation_at_max_d_zero() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let c = Constraints {
        res: vec![res(&format!("{NOTES}/inbox"))],
        loc: Locality::Device,
        max_d: 0,
        ..base()
    };
    assert_eq!(
        t.attenuate(&w.agent, me, pk(&w.agent), c),
        Err(AttenuationError::DelegationForbidden)
    );
}

#[test]
fn default_constraints_are_non_delegable() {
    assert_eq!(Constraints::default().max_d, 0);
}

#[test]
fn lifetime_bounds_hold_at_plus_or_minus_one_second() {
    use AttenuationError as E;
    let w = world();
    // Root: at most 30 days.
    let root = |ttl: u64| {
        w.mint(
            3,
            TokenKind::Grant,
            &w.os,
            Constraints {
                nbf: NOW,
                exp: NOW + ttl,
                ..base()
            },
        )
    };
    assert!(root(MAX_ROOT_TTL_SECS).is_ok());
    assert!(matches!(
        root(MAX_ROOT_TTL_SECS + 1),
        Err(E::InvalidConstraints(_))
    ));
    assert!(
        root(0).is_ok(),
        "an empty window is legal; it is simply never valid for long"
    );
    // Block: at most 24 hours.
    let long = w
        .mint(
            4,
            TokenKind::Grant,
            &w.os,
            Constraints {
                nbf: NOW,
                exp: NOW + 200_000,
                ..base()
            },
        )
        .unwrap();
    let blk = |ttl: u64| {
        long.attenuate(
            &w.os,
            who(&w, "x"),
            pk(&w.agent),
            Constraints {
                nbf: NOW,
                exp: NOW + ttl,
                max_d: 0,
                ..base()
            },
        )
    };
    assert!(blk(MAX_DELEGATED_TTL_SECS).is_ok());
    assert_eq!(blk(MAX_DELEGATED_TTL_SECS + 1), Err(E::TtlTooLong));
    assert_eq!(MAX_CONSENT_TTL_SECS, 300);
}

#[test]
fn attenuate_stops_at_16_blocks() {
    let w = world();
    let c = Constraints {
        max_d: 255,
        ..base()
    };
    let mut t = w.mint(5, TokenKind::Grant, &w.os, c.clone()).unwrap();
    let me = who(&w, "x");
    for i in 0..MAX_CHAIN_DEPTH {
        t = t
            .attenuate(
                &w.os,
                me.clone(),
                pk(&w.os),
                Constraints {
                    max_d: 254 - i as u8,
                    ..c.clone()
                },
            )
            .unwrap();
    }
    assert_eq!(t.chain().len(), 16);
    assert_eq!(
        t.attenuate(&w.os, me, pk(&w.os), Constraints { max_d: 0, ..c }),
        Err(AttenuationError::ChainTooDeep)
    );
}

// ---------------------------------------------------------------- minting refuses what the verifier would deny

#[test]
fn mint_refuses_bad_shapes() {
    use AttenuationError as E;
    let w = world();
    let bad = |c: Constraints| {
        matches!(
            w.mint(6, TokenKind::Grant, &w.os, c),
            Err(E::InvalidConstraints(_))
        )
    };
    assert!(
        bad(Constraints {
            res: vec![],
            ..base()
        }),
        "no resources"
    );
    assert!(
        bad(Constraints {
            ops: BTreeSet::new(),
            ..base()
        }),
        "no operations"
    );
    assert!(
        bad(Constraints {
            ops: ops(&[Op::Fetch]),
            ..base()
        }),
        "operation outside the namespace"
    );
    assert!(
        bad(Constraints {
            res: vec![res(NOTES), res("/app/org.example.notes")],
            ops: ops(&[Op::Read]),
            ..base()
        }),
        "an operation must be legal in every resource's namespace"
    );
    assert!(
        bad(Constraints {
            res: vec![res("/realm/ab")],
            ..base()
        }),
        "/realm allows no operation"
    );
    assert!(
        bad(Constraints {
            loc: Locality::Peer,
            ..base()
        }),
        "peer locality is reserved"
    );
    assert!(
        bad(Constraints {
            nbf: NOW + 10,
            exp: NOW,
            ..base()
        }),
        "exp before nbf"
    );
    assert!(
        bad(Constraints {
            presence: Some(Presence::SecureUi),
            ..base()
        }),
        "presence is for a consent"
    );
    // host-scoped state has a device ceiling
    let host = res("/store/host:n1/sys/log");
    let c = Constraints {
        res: vec![host],
        ..base()
    };
    assert!(bad(c.clone()), "home locality on a host: scope");
    assert!(w
        .mint(
            6,
            TokenKind::Grant,
            &w.os,
            Constraints {
                loc: Locality::Device,
                ..c
            }
        )
        .is_ok());
    // on-behalf-of must match a person: scope
    let kid = Some(p(&w.realm, PrincipalKind::User, "kid1"));
    assert!(bad(Constraints {
        obo: kid.clone(),
        ..base()
    }));
    let dj = Some(p(&w.realm, PrincipalKind::User, "dj"));
    assert!(w
        .mint(
            6,
            TokenKind::Grant,
            &w.os,
            Constraints { obo: dj, ..base() }
        )
        .is_ok());
    assert!(bad(Constraints {
        obo: Some(p(&w.realm, PrincipalKind::Agent, "dj")),
        ..base()
    }));
    // on a non-person scope any obo is fine
    let jobs = Constraints {
        res: vec![res("/aios/jobs")],
        ops: ops(&[Op::Read]),
        obo: kid,
        ..base()
    };
    assert!(w.mint(6, TokenKind::Grant, &w.os, jobs).is_ok());
}

#[test]
fn mint_refuses_wrong_signers_and_foreign_principals() {
    use AttenuationError as E;
    let w = world();
    let sub = p(&w.realm, PrincipalKind::Service, "x");
    let mint = |signer: &ed25519_dalek::SigningKey, kind, subject, c: Constraints| {
        CapabilityToken::mint_root(signer, &w.cert, kind, [1; 16], subject, pk(&w.os), c)
    };
    assert_eq!(
        mint(&key(9), TokenKind::Grant, sub.clone(), base()),
        Err(E::NotSteward)
    );
    assert_eq!(
        mint(&w.realm, TokenKind::Grant, sub.clone(), base()),
        Err(E::NotSteward),
        "the realm root is not the steward"
    );
    let foreign = p(&key(9), PrincipalKind::Service, "x");
    assert_eq!(
        mint(&w.steward, TokenKind::Grant, foreign.clone(), base()),
        Err(E::SubjectRealmMismatch)
    );
    assert_eq!(
        mint(
            &w.steward,
            TokenKind::Grant,
            sub.clone(),
            Constraints {
                aud: Some(foreign.clone()),
                ..base()
            }
        ),
        Err(E::SubjectRealmMismatch)
    );
    assert_eq!(
        mint(
            &w.steward,
            TokenKind::Grant,
            sub.clone(),
            Constraints {
                obo: Some(foreign),
                ..base()
            }
        ),
        Err(E::SubjectRealmMismatch)
    );
    assert_eq!(
        mint(&w.steward, TokenKind::Consent, sub, base()),
        Err(E::KindMismatch)
    );
}

// ---------------------------------------------------------------- the kind matrix

fn issuer(w: &World, max_d: u8) -> CapabilityToken {
    let who = p(&w.realm, PrincipalKind::Device, "device-a");
    CapabilityToken::mint_root(
        &w.steward,
        &w.cert,
        TokenKind::ConsentIssuer,
        [8; 16],
        who,
        pk(&w.os),
        Constraints {
            res: vec![res("/kit/benixos/inference")],
            ops: ops(&[Op::Fix]),
            max_d,
            ..base()
        },
    )
    .unwrap()
}

fn svc(w: &World) -> RealmPrincipal {
    p(&w.realm, PrincipalKind::Service, "kernel-a")
}

#[test]
fn consent_block_has_the_shape_the_verifier_requires() {
    let w = world();
    let i = issuer(&w, 1);
    let t = i
        .consent(
            &w.os,
            svc(&w),
            ActDigest([4; 32]),
            Presence::SecureUi,
            NOW - 60,
            NOW + 60,
        )
        .unwrap();
    let tip = t.tip();
    assert_eq!(tip.kind, TokenKind::Consent);
    let c = tip.constraints;
    assert_eq!(
        (c.max_d, c.uses, c.presence),
        (0, Uses::Once, Some(Presence::SecureUi))
    );
    assert_eq!(
        (c.aud.as_ref(), c.bind),
        (Some(&svc(&w)), Some(ActDigest([4; 32])))
    );
    assert_eq!(c.res, i.tip().constraints.res);
    assert_eq!(c.ops, i.tip().constraints.ops);
    assert_eq!(tip.subject, i.tip().subject);
    assert_eq!(t.chain().len(), 1);
    assert_eq!(CapabilityToken::from_cbor(&t.to_cbor()).unwrap(), t);
}

#[test]
fn kind_matrix_refuses_every_wrong_step() {
    use AttenuationError as E;
    let w = world();
    let i = issuer(&w, 1);
    let consent = |t: &CapabilityToken| {
        t.consent(
            &w.os,
            svc(&w),
            ActDigest([4; 32]),
            Presence::SecureUi,
            NOW - 60,
            NOW + 60,
        )
    };
    let c = Constraints {
        max_d: 0,
        ..i.tip().constraints.clone()
    };
    let me = || who(&w, "x");
    // a consent-issuer is not attenuated; a grant takes no consent
    assert_eq!(
        i.attenuate(&w.os, me(), pk(&w.agent), c.clone()),
        Err(E::KindMismatch)
    );
    assert_eq!(consent(&w.token).unwrap_err(), E::KindMismatch);
    // nothing follows a consent
    let t = consent(&i).unwrap();
    assert_eq!(
        t.attenuate(&w.os, me(), pk(&w.agent), c).unwrap_err(),
        E::KindMismatch
    );
    assert_eq!(consent(&t).unwrap_err(), E::KindMismatch);
    // the issuer must allow delegation, and only its holder may consent
    assert_eq!(consent(&issuer(&w, 0)).unwrap_err(), E::DelegationForbidden);
    assert_eq!(
        i.consent(
            &w.agent,
            svc(&w),
            ActDigest([4; 32]),
            Presence::SecureUi,
            NOW - 60,
            NOW + 60
        )
        .unwrap_err(),
        E::NotHolder
    );
    // an audience from another realm is refused
    let foreign = p(&key(9), PrincipalKind::Service, "s");
    assert_eq!(
        i.consent(
            &w.os,
            foreign,
            ActDigest([4; 32]),
            Presence::SecureUi,
            NOW - 60,
            NOW + 60
        )
        .unwrap_err(),
        E::SubjectRealmMismatch
    );
}

#[test]
fn consent_lifetime_is_at_most_300_seconds_and_inside_the_issuers() {
    use AttenuationError as E;
    let w = world();
    let i = issuer(&w, 1);
    let at = |nbf, exp| {
        i.consent(
            &w.os,
            svc(&w),
            ActDigest([4; 32]),
            Presence::LocalConsole,
            nbf,
            exp,
        )
    };
    assert!(at(NOW, NOW + 300).is_ok());
    assert!(matches!(at(NOW, NOW + 301), Err(E::InvalidConstraints(_))));
    assert!(matches!(at(NOW + 5, NOW), Err(E::InvalidConstraints(_))));
    let (nbf, exp) = (i.tip().constraints.nbf, i.tip().constraints.exp);
    assert_eq!(at(nbf - 1, nbf + 10).unwrap_err(), E::EarlierNotBefore);
    assert_eq!(at(exp - 10, exp + 1).unwrap_err(), E::ExtendedExpiry);
    assert!(at(exp - 10, exp).is_ok());
}

// ---------------------------------------------------------------- identifiers

#[test]
fn chain_and_block_ids() {
    let w = world();
    let again = w.mint(7, TokenKind::Grant, &w.os, base()).unwrap();
    assert_eq!(
        again.chain_id(),
        w.token.chain_id(),
        "same nonce, same body: a colliding chain id"
    );
    let fresh = w.mint(8, TokenKind::Grant, &w.os, base()).unwrap();
    assert_ne!(fresh.chain_id(), w.token.chain_id());
    let (t, me) = sub_agent(&w);
    let t2 = t.attenuate(
        &w.agent,
        me,
        pk(&w.agent),
        Constraints {
            max_d: 0,
            ..t.tip().constraints.clone()
        },
    );
    assert_eq!(t2, Err(AttenuationError::DelegationForbidden));
}

// ---------------------------------------------------------------- request checks

#[test]
fn request_checks() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let b = req(&w, &me, &w.agent);
    let verdict = |r: ActionRequest| verify_audited(&ctx(&w), &t.to_cbor(), &r).1;
    let deny = |d| AuditOutcome::Denied(d);
    assert_eq!(
        verdict(tweak(&b.clone(), |r| {
            r.resource = res(&format!("{NOTES}/outbox/x"));
        })),
        deny(DenialReason::ResourceDenied)
    );
    assert_eq!(
        verdict(tweak(&b.clone(), |r| {
            r.resource = res(&format!("{NOTES}/inboxes"));
        })),
        deny(DenialReason::ResourceDenied)
    );
    assert_eq!(
        verdict(tweak(&b.clone(), |r| {
            r.resource = res("/app/org.example.notes");
        })),
        deny(DenialReason::ResourceDenied)
    );
    assert_eq!(
        verdict(tweak(&b.clone(), |r| {
            r.op = Op::Write;
        })),
        deny(DenialReason::OpDenied)
    );
    assert_eq!(
        verdict(tweak(&b.clone(), |r| {
            r.op = Op::Fetch;
        })),
        deny(DenialReason::OpDenied)
    );
    assert_eq!(
        verdict(tweak(&b.clone(), |r| {
            r.loc = Locality::Home;
        })),
        deny(DenialReason::LocalityDenied)
    );
    assert_eq!(
        verdict(tweak(&b.clone(), |r| {
            r.loc = Locality::Peer;
        })),
        deny(DenialReason::LocalityDenied)
    );
    assert_eq!(
        verdict(tweak(&b.clone(), |r| {
            r.spend_micros = 1;
        })),
        deny(DenialReason::BudgetExceeded)
    );
    assert!(matches!(
        verdict(tweak(&b, |r| {
            r.resource = res(&format!("{NOTES}/inbox"));
        })),
        AuditOutcome::Allowed { .. }
    ));
}

#[test]
fn host_scoped_state_is_denied_beyond_the_device() {
    let w = world();
    let c = Constraints {
        res: vec![res("/store/host:n1/sys/log")],
        loc: Locality::Device,
        ..base()
    };
    let t = w.mint(9, TokenKind::Grant, &w.os, c).unwrap();
    let mut r = tweak(&req(&w, w.token.root_grant().subject(), &w.os), |r| {
        r.resource = res("/store/host:n1/sys/log/a");
    });
    assert!(verify_wire(&ctx(&w), &t.to_cbor(), &r).is_ok());
    r.loc = Locality::Home;
    assert_eq!(
        verify_audited(&ctx(&w), &t.to_cbor(), &r).1,
        AuditOutcome::Denied(DenialReason::LocalityDenied)
    );
}

#[test]
fn subject_and_key_must_match_final_holder() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let other = who(&w, "someone-else");
    let v = |r: &ActionRequest| verify_audited(&ctx(&w), &t.to_cbor(), r).1;
    assert_eq!(
        v(&req(&w, &other, &w.agent)),
        AuditOutcome::Denied(DenialReason::SubjectMismatch)
    );
    // The right name with the wrong key is not possession of the token's key.
    assert_eq!(
        v(&req(&w, &me, &w.os)),
        AuditOutcome::Denied(DenialReason::PopInvalid)
    );
}

#[test]
fn audience_is_enforced() {
    let w = world();
    let aud = p(&w.realm, PrincipalKind::App, "ai-studio");
    let me = who(&w, "a");
    let t = w
        .token
        .attenuate(
            &w.os,
            me.clone(),
            pk(&w.agent),
            Constraints {
                aud: Some(aud.clone()),
                max_d: 0,
                ..base()
            },
        )
        .unwrap();
    let r = tweak(&req(&w, &me, &w.agent), |r| {
        r.resource = res(&format!("{NOTES}/a"));
    });
    assert_eq!(
        verify_audited(&ctx(&w), &t.to_cbor(), &r).1,
        AuditOutcome::Denied(DenialReason::AudienceMismatch)
    );
    assert!(verify_wire(
        &ctx(&w),
        &t.to_cbor(),
        &tweak(&r, |r| {
            r.aud = aud;
        })
    )
    .is_ok());
}

// ---------------------------------------------------------------- clock skew (strict at the boundary)

#[test]
fn clock_skew_boundaries() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&w, &me, &w.agent);
    let bytes = t.to_cbor();
    // A head issued well before the earliest time probed (a head from the verifier's future would not count).
    let floor = floor_with_head(&w.anchors, &w.steward, &w.cert, 500);
    let at = |now: u64, skew: Option<u64>| {
        let policy = RevocationPolicy::Floor {
            floor: &floor,
            reach: Reach::AtHome,
        };
        let mut c = VerifyContext::new(&w.anchors, policy, now);
        if let Some(s) = skew {
            c = c.with_clock_skew(s);
        }
        verify_audited_at(&c, &bytes, &r, now).1
    };
    let (exp, nbf) = (t.tip().constraints.exp, t.tip().constraints.nbf);
    let ok = |o: AuditOutcome| matches!(o, AuditOutcome::Allowed { .. });
    assert!(ok(at(exp + 29, None)));
    assert_eq!(
        at(exp + 30, None),
        AuditOutcome::Denied(DenialReason::Expired)
    );
    assert!(ok(at(nbf - 29, None)));
    assert_eq!(
        at(nbf - 30, None),
        AuditOutcome::Denied(DenialReason::NotYetValid)
    );
    // a smaller skew is honoured, a larger one is clamped to 30
    assert_eq!(
        at(exp, Some(0)),
        AuditOutcome::Denied(DenialReason::Expired)
    );
    assert!(ok(at(exp - 1, Some(0))));
    assert_eq!(
        at(exp + 30, Some(100_000)),
        AuditOutcome::Denied(DenialReason::Expired)
    );
    assert!(ok(at(exp + 29, Some(100_000))));
    assert_eq!(MAX_CLOCK_SKEW_SECS, 30);
}

// ---------------------------------------------------------------- opaque wire, exact audit

#[test]
fn wire_is_opaque_audit_is_exact() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let bytes = t.to_cbor();
    let c = ctx(&w);
    let bad = tweak(&req(&w, &me, &w.agent), |r| {
        r.op = Op::Write;
    });
    let (wire, audit) = verify_audited(&c, &bytes, &bad);
    assert_eq!(wire, Err(WireCapError::InvalidCapability));
    assert_eq!(audit, AuditOutcome::Denied(DenialReason::OpDenied));
    let (wire, audit) = verify_audited(&c, b"garbage", &bad);
    assert_eq!(wire, Err(WireCapError::InvalidCapability));
    assert_eq!(audit, AuditOutcome::Denied(DenialReason::MalformedToken));
    assert_eq!(
        WireCapError::InvalidCapability.to_string(),
        "invalid capability"
    );
    let (wire, audit) = verify_audited(&c, &bytes, &req(&w, &me, &w.agent));
    assert!(wire.is_ok());
    assert_eq!(
        audit,
        AuditOutcome::Allowed {
            chain_id: t.chain_id()
        }
    );
}

#[test]
fn domain_separation_constants() {
    use identity_kit::cap::domains::*;
    for (d, name) in [
        (ROOT_V2, "root"),
        (BLOCK_V2, "block"),
        (CONSENT_V2, "consent"),
        (REVOKED_V2, "revoked"),
        (HEAD_V2, "head"),
        (POP_V2, "pop"),
        (ACT_V2, "act"),
    ] {
        assert_eq!(d, format!("benixos.cap.v2.{name}\0").as_bytes());
    }
    assert_eq!(V1_ROOT, b"benixos.cap.v1.root\0");
    assert_eq!(V1_BLOCK, b"benixos.cap.v1.block\0");
    assert_eq!(V1_REVOKED, b"benixos.cap.v1.revoked\0");
}

// ---------------------------------------------------------------- property: attenuation is monotone on every axis

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn attenuation_is_monotone_on_every_axis_for_random_chains_up_to_16() {
    use AttenuationError as E;
    let w = world();
    let all_ops = [Op::Read, Op::List, Op::Write, Op::Delete];
    let mut rng = Rng(0xA5A5_1234_9E37_79B9);
    let (mut steps_ok, mut steps_refused) = (0u32, 0u32);
    for chain in 0..120 {
        let root_c = Constraints {
            res: vec![res(NOTES)],
            ops: all_ops.into_iter().collect(),
            loc: Locality::Remote,
            spend_micros: 1_000_000_000,
            nbf: NOW - 10_000,
            exp: NOW + 80_000,
            max_d: 16,
            ..Constraints::default()
        };
        let mut t = w
            .mint(chain as u8, TokenKind::Grant, &key(100), root_c)
            .unwrap();
        let mut holder = key(100);
        let len = 1 + rng.below(16);
        for i in 0..len {
            let cur = t.tip().constraints.clone();
            let next_key = key(101 + i as u8);
            let me = who(&w, &format!("n{i}"));
            // Fully narrowed child: every axis no wider than the parent's, max_d strictly lower.
            let r0 = &cur.res[0];
            let res_child = match rng.below(2) {
                0 => r0.clone(),
                _ => res(&format!("{}/s{}", r0.as_str(), rng.below(3))),
            };
            let ops_child: BTreeSet<Op> = {
                let kept: BTreeSet<Op> = cur
                    .ops
                    .iter()
                    .copied()
                    .filter(|_| rng.below(3) != 0)
                    .collect();
                if kept.is_empty() {
                    cur.ops.iter().copied().take(1).collect()
                } else {
                    kept
                }
            };
            let exp = NOW + 1 + rng.below(cur.exp - NOW);
            let lo = cur.nbf.max(exp.saturating_sub(MAX_DELEGATED_TTL_SECS));
            let nbf = lo + rng.below(NOW - lo + 1);
            let narrow = Constraints {
                res: vec![res_child],
                ops: ops_child,
                loc: [Locality::Device, Locality::Home, Locality::Remote][rng.below(3) as usize]
                    .min(cur.loc),
                spend_micros: rng.below(cur.spend_micros + 1),
                nbf,
                exp,
                max_d: cur
                    .max_d
                    .saturating_sub(1 + rng.below(2) as u8)
                    .min(cur.max_d.saturating_sub(1)),
                ..cur.clone()
            };
            // One widened axis at a time must be refused with that axis's error.
            let widened: Vec<(Constraints, AttenuationError)> = {
                let mut v = vec![
                    (
                        Constraints {
                            res: vec![res(&format!("{NOTES}-other"))],
                            ..narrow.clone()
                        },
                        E::WidenedResources,
                    ),
                    (
                        Constraints {
                            spend_micros: cur.spend_micros + 1,
                            ..narrow.clone()
                        },
                        E::RaisedSpend,
                    ),
                    (
                        Constraints {
                            exp: cur.exp + 1,
                            ..narrow.clone()
                        },
                        E::ExtendedExpiry,
                    ),
                    (
                        Constraints {
                            nbf: cur.nbf - 1,
                            ..narrow.clone()
                        },
                        E::EarlierNotBefore,
                    ),
                    (
                        Constraints {
                            max_d: cur.max_d,
                            ..narrow.clone()
                        },
                        E::DepthNotDecreased,
                    ),
                ];
                if cur.ops.len() < all_ops.len() {
                    let extra = all_ops.into_iter().find(|o| !cur.ops.contains(o)).unwrap();
                    let mut o = narrow.ops.clone();
                    o.insert(extra);
                    v.push((
                        Constraints {
                            ops: o,
                            ..narrow.clone()
                        },
                        E::AddedOps,
                    ));
                }
                if cur.loc < Locality::Remote {
                    let up = if cur.loc == Locality::Device {
                        Locality::Home
                    } else {
                        Locality::Remote
                    };
                    v.push((
                        Constraints {
                            loc: up,
                            ..narrow.clone()
                        },
                        E::RaisedLocality,
                    ));
                }
                v
            };
            if cur.max_d == 0 {
                assert_eq!(
                    t.attenuate(&holder, me, pk(&next_key), narrow),
                    Err(E::DelegationForbidden)
                );
                break;
            }
            for (c, e) in widened {
                assert_eq!(
                    t.attenuate(&holder, me.clone(), pk(&next_key), c.clone()),
                    Err(e),
                    "chain {chain} step {i}: {c:?}"
                );
                steps_refused += 1;
            }
            let child = t
                .attenuate(&holder, me.clone(), pk(&next_key), narrow.clone())
                .unwrap_or_else(|e| panic!("chain {chain} step {i}: {e}: {narrow:?}"));
            steps_ok += 1;
            // Monotone: the new tip is no wider than the old one on any axis.
            let tip = child.tip().constraints;
            assert!(tip.res.iter().all(|c| cur.res.iter().any(|p| p.covers(c))));
            assert!(tip.ops.is_subset(&cur.ops));
            assert!(tip.loc <= cur.loc && tip.spend_micros <= cur.spend_micros);
            assert!(tip.nbf >= cur.nbf && tip.exp <= cur.exp && tip.max_d < cur.max_d);
            // And the whole chain verifies for the new holder.
            let mut r = req(&w, &me, &next_key);
            r.resource = tip.res[0].clone();
            r.op = *tip.ops.iter().next().unwrap();
            assert!(
                verify_wire(&ctx(&w), &child.to_cbor(), &r).is_ok(),
                "chain {chain} step {i}"
            );
            t = child;
            holder = next_key;
        }
    }
    assert!(
        steps_ok > 300 && steps_refused > 1000,
        "{steps_ok} {steps_refused}"
    );
}

// ---------------------------------------------------------------- the revocation policy is required and fail-closed

const DAY: u64 = 86_400;

/// A verifier in `reach`, with a floor whose head was issued `age` seconds ago, judging a request at `loc`.
fn stale_or_fresh(w: &World, reach: Reach, loc: Locality, age: u64) -> AuditOutcome {
    let floor = floor_with_head(&w.anchors, &w.steward, &w.cert, age);
    let t = w
        .mint(
            40,
            TokenKind::Grant,
            &w.os,
            Constraints {
                loc: Locality::Remote,
                ..base()
            },
        )
        .unwrap();
    let r = tweak(&req(w, t.root_grant().subject(), &w.os), |r| {
        r.loc = loc;
    });
    let ctx = VerifyContext::new(
        &w.anchors,
        RevocationPolicy::Floor {
            floor: &floor,
            reach,
        },
        NOW,
    );
    verify_audited(&ctx, &t.to_cbor(), &r).1
}

#[test]
fn the_freshness_table() {
    let w = world();
    let stale = AuditOutcome::Denied(DenialReason::StaleFloor);
    let fresh = |o: &AuditOutcome| matches!(o, AuditOutcome::Allowed { .. });
    use Locality::*;
    use Reach::*;
    // (reach, request locality, age of the newest head in seconds, fresh?)
    let rows = [
        (Away, Device, 3_600, true),
        (Away, Device, DAY, true),
        (Away, Device, DAY + 1, false),
        (Away, Home, DAY, true),
        (Away, Home, DAY + 1, false),
        (Away, Remote, DAY, true),
        (Away, Remote, DAY + 1, false),
        (AtHome, Device, 7 * DAY, true),
        (AtHome, Device, 7 * DAY + 1, false),
        (AtHome, Home, 0, true),
        (AtHome, Home, DAY + 1, true),
        (AtHome, Home, 7 * DAY, true),
        (AtHome, Home, 7 * DAY + 1, false),
        // At home, but the request itself comes from beyond the household network: the shorter bound applies.
        (AtHome, Remote, DAY, true),
        (AtHome, Remote, DAY + 1, false),
    ];
    for (reach, loc, age, ok) in rows {
        let got = stale_or_fresh(&w, reach, loc, age);
        assert_eq!(fresh(&got), ok, "{reach:?} {loc:?} age {age}: {got:?}");
        if !ok {
            assert_eq!(got, stale, "{reach:?} {loc:?} age {age}");
        }
    }
    assert_eq!((MAX_AGE_AWAY_SECS, MAX_AGE_HOME_SECS), (DAY, 7 * DAY));
}

#[test]
fn a_floor_needs_a_head_for_exactly_its_list() {
    let w = world();
    let t = w
        .mint(
            41,
            TokenKind::Grant,
            &w.os,
            Constraints {
                loc: Locality::Device,
                ..base()
            },
        )
        .unwrap();
    let r = req(&w, t.root_grant().subject(), &w.os);
    let verdict = |floor: &RevocationFloor| {
        let ctx = VerifyContext::new(
            &w.anchors,
            RevocationPolicy::Floor {
                floor,
                reach: Reach::AtHome,
            },
            NOW,
        );
        verify_audited(&ctx, &t.to_cbor(), &r).1
    };
    let stale = AuditOutcome::Denied(DenialReason::StaleFloor);
    let list = |seq| {
        RevocationList::sign(
            &w.steward,
            &w.cert,
            seq,
            NOW - 100,
            BTreeSet::new(),
            Default::default(),
            Default::default(),
            vec![],
            vec![],
        )
        .unwrap()
    };
    let head =
        |seq, digest, at| LedgerHead::sign_for(&w.steward, &w.cert, seq, digest, at).unwrap();
    // nothing held, a list but no head
    assert_eq!(verdict(&RevocationFloor::new(&w.anchors)), stale);
    let mut f = RevocationFloor::new(&w.anchors);
    f.install(list(1)).unwrap();
    assert_eq!(verdict(&f), stale);
    // a head for another digest, for another seq, from the future
    f.install_head(head(1, [0; 32], NOW - 1), NOW).unwrap();
    assert_eq!(verdict(&f), stale);
    let mut f = RevocationFloor::new(&w.anchors);
    f.install(list(2)).unwrap();
    f.install_head(head(1, list(1).digest(), NOW - 1), NOW)
        .unwrap();
    assert_eq!(
        verdict(&f),
        stale,
        "a head for an older list does not vouch for this one"
    );
    let mut f = RevocationFloor::new(&w.anchors);
    f.install(list(1)).unwrap();
    f.install_head(head(2, list(2).digest(), NOW - 1), NOW)
        .unwrap();
    assert_eq!(
        verdict(&f),
        stale,
        "a head above the installed list: the floor is behind"
    );
    assert!(f.is_behind());
    // a head whose sequence number disagrees with the digest it carries does not vouch for the list either
    let mut f = RevocationFloor::new(&w.anchors);
    f.install(list(1)).unwrap();
    f.install_head(head(2, list(1).digest(), NOW - 1), NOW)
        .unwrap();
    assert_eq!(verdict(&f), stale);
    // the right head makes it fresh, even one dated a little ahead of the clock (within the skew); one dated
    // further ahead is refused outright
    assert_eq!(
        f.install_head(head(1, list(1).digest(), NOW + 500), NOW),
        Err(RevocationError::FutureHead)
    );
    let mut g = RevocationFloor::new(&w.anchors);
    g.install(list(1)).unwrap();
    g.install_head(head(1, list(1).digest(), NOW + 30), NOW)
        .unwrap();
    assert!(matches!(verdict(&g), AuditOutcome::Allowed { .. }));
    // installing a newer list makes the old head stale until a new head arrives
    g.install(list(2)).unwrap();
    assert_eq!(verdict(&g), stale);
    g.install_head(head(2, list(2).digest(), NOW), NOW).unwrap();
    assert!(matches!(verdict(&g), AuditOutcome::Allowed { .. }));
}

#[test]
fn no_revocation_is_legal_only_for_very_short_lifetimes() {
    assert!(NoRevocation::new(0).is_none());
    assert!(NoRevocation::new(1).is_some());
    assert_eq!(NoRevocation::new(300).unwrap().max_lifetime_secs(), 300);
    assert!(NoRevocation::new(301).is_none());
    assert_eq!(MAX_NO_REVOCATION_SECS, 300);
}

#[test]
fn without_a_ledger_every_chain_element_must_be_short() {
    let w = world();
    let policy = |secs| RevocationPolicy::NoRevocation(NoRevocation::new(secs).unwrap());
    let verdict = |t: &CapabilityToken, r: &ActionRequest, secs: u64| {
        let ctx = VerifyContext::new(&w.anchors, policy(secs), NOW);
        verify_audited(&ctx, &t.to_cbor(), r)
    };
    let short = |ttl: u64| Constraints {
        nbf: NOW - 50,
        exp: NOW - 50 + ttl,
        max_d: 1,
        ..base()
    };
    let t = w.mint(42, TokenKind::Grant, &w.os, short(300)).unwrap();
    let r = req(&w, t.root_grant().subject(), &w.os);
    let (res300, audit300) = verdict(&t, &r, 300);
    assert!(res300.is_ok(), "{audit300:?}");
    assert_eq!(res300.unwrap().floor_seq, None);
    assert_eq!(
        verdict(&t, &r, 299).1,
        AuditOutcome::Denied(DenialReason::RevocationRequired)
    );
    let long = w.mint(43, TokenKind::Grant, &w.os, short(301)).unwrap();
    assert_eq!(
        verdict(&long, &r, 300).1,
        AuditOutcome::Denied(DenialReason::RevocationRequired)
    );
    // The tip is short but the root is not: the whole chain counts, not just the tip.
    let long_root = w
        .mint(
            44,
            TokenKind::Grant,
            &w.os,
            Constraints {
                nbf: NOW - 50,
                exp: NOW + 3_000,
                max_d: 1,
                ..base()
            },
        )
        .unwrap();
    let me = who(&w, "x");
    let t2 = long_root
        .attenuate(
            &w.os,
            me.clone(),
            pk(&w.agent),
            Constraints {
                nbf: NOW - 50,
                exp: NOW + 100,
                max_d: 0,
                ..base()
            },
        )
        .unwrap();
    assert_eq!(
        verdict(&t2, &req(&w, &me, &w.agent), 300).1,
        AuditOutcome::Denied(DenialReason::RevocationRequired)
    );
    // A short root with a short block is fine, and the same block under a floor needs no such bound.
    let root = w.mint(45, TokenKind::Grant, &w.os, short(300)).unwrap();
    let t3 = root
        .attenuate(
            &w.os,
            me.clone(),
            pk(&w.agent),
            Constraints {
                max_d: 0,
                ..short(200)
            },
        )
        .unwrap();
    assert!(verdict(&t3, &req(&w, &me, &w.agent), 300).0.is_ok());
    assert!(verify_wire(
        &ctx(&w),
        &long_root.to_cbor(),
        &req(&w, long_root.root_grant().subject(), &w.os)
    )
    .is_ok());
}

#[test]
fn a_floor_policy_reports_the_floor_seq() {
    let w = world();
    let g = verify_wire(
        &ctx(&w),
        &w.token.to_cbor(),
        &req(&w, w.token.root_grant().subject(), &w.os),
    )
    .unwrap();
    assert_eq!(g.floor_seq, Some(1));
}

// ---------------------------------------------------------------- proof of possession and the spent set

struct Pop {
    w: World,
    t: CapabilityToken,
    r: ActionRequest,
    key: ed25519_dalek::SigningKey,
}

fn pop_world() -> Pop {
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&w, &me, &w.agent);
    let key = w.agent.clone();
    Pop { w, t, r, key }
}

impl Pop {
    fn proof(&self, nonce: u8, ts: u64) -> PopProof {
        PopProof::sign(
            &self.key,
            self.t.chain_id(),
            self.r.aud.clone(),
            self.r.request_digest,
            [nonce; 16],
            ts,
        )
    }

    fn run(
        &self,
        proof: &PopProof,
        spent: &mut dyn SpentSet,
        now: u64,
        skew: Option<u64>,
    ) -> (Result<VerifiedGrant, WireCapError>, AuditOutcome) {
        let policy = RevocationPolicy::Floor {
            floor: &self.w.floor,
            reach: Reach::AtHome,
        };
        let mut ctx = VerifyContext::new(&self.w.anchors, policy, now);
        if let Some(s) = skew {
            ctx = ctx.with_clock_skew(s);
        }
        identity_kit::cap::verify_audited(
            &ctx,
            &self.t.to_cbor(),
            &self.r,
            Possession::Pop(proof),
            spent,
        )
    }
}

const PI: AuditOutcome = AuditOutcome::Denied(DenialReason::PopInvalid);

#[test]
fn a_proof_of_possession_is_accepted_once_and_names_the_authenticated_key() {
    let p = pop_world();
    let mut spent = MemorySpentSet::new(8, 0);
    let (res, audit) = p.run(&p.proof(1, NOW), &mut spent, NOW, None);
    assert!(matches!(audit, AuditOutcome::Allowed { .. }), "{audit:?}");
    assert_eq!(res.unwrap().holder.as_bytes(), &pk(&p.key));
    assert_eq!(spent.len(), 1);
}

#[test]
fn every_field_of_the_proof_is_bound() {
    let p = pop_world();
    let good = p.proof(1, NOW);
    let mutations: Vec<(&str, PopProof)> = vec![
        (
            "chain_id",
            PopProof {
                chain_id: [9; 32],
                ..good.clone()
            },
        ),
        (
            "aud",
            PopProof {
                aud: who(&p.w, "someone-else"),
                ..good.clone()
            },
        ),
        (
            "request_digest",
            PopProof {
                request_digest: [6; 32],
                ..good.clone()
            },
        ),
        (
            "nonce",
            PopProof {
                nonce: [2; 16],
                ..good.clone()
            },
        ),
        (
            "ts",
            PopProof {
                ts: NOW + 1,
                ..good.clone()
            },
        ),
        (
            "sig",
            PopProof {
                sig: {
                    let mut s = good.sig;
                    s[10] ^= 1;
                    s
                },
                ..good.clone()
            },
        ),
        (
            "signed by another key",
            PopProof::sign(
                &key(99),
                good.chain_id,
                good.aud.clone(),
                good.request_digest,
                good.nonce,
                NOW,
            ),
        ),
        (
            "signed by the parent holder",
            PopProof::sign(
                &p.w.os,
                good.chain_id,
                good.aud.clone(),
                good.request_digest,
                good.nonce,
                NOW,
            ),
        ),
    ];
    for (name, m) in mutations {
        let (res, audit) = p.run(&m, &mut MemorySpentSet::new(8, 0), NOW, None);
        assert_eq!((res.is_err(), audit), (true, PI), "{name}");
    }
    // Properly signed, but for another chain, audience or request: the signature is fine, the binding is not.
    let sound = |chain, aud: RealmPrincipal, digest| {
        PopProof::sign(&p.key, chain, aud, digest, [1; 16], NOW)
    };
    for (name, m) in [
        (
            "signed for another chain",
            sound([9; 32], good.aud.clone(), good.request_digest),
        ),
        (
            "signed for another audience",
            sound(good.chain_id, who(&p.w, "x"), good.request_digest),
        ),
        (
            "signed for another request",
            sound(good.chain_id, good.aud.clone(), [6; 32]),
        ),
    ] {
        let (res, audit) = p.run(&m, &mut MemorySpentSet::new(8, 0), NOW, None);
        assert_eq!((res.is_err(), audit), (true, PI), "{name}");
    }
    // A mismatch between the proof and the request is `PopInvalid` even when the proof is otherwise sound.
    let other_aud = who(&p.w, "x");
    let p2 = PopProof::sign(
        &p.key,
        p.t.chain_id(),
        other_aud,
        p.r.request_digest,
        [1; 16],
        NOW,
    );
    assert_eq!(p.run(&p2, &mut MemorySpentSet::new(8, 0), NOW, None).1, PI);
}

#[test]
fn the_proof_must_be_fresh_within_the_skew() {
    let p = pop_world();
    let at = |ts: u64, now: u64, skew: Option<u64>| {
        p.run(&p.proof(1, ts), &mut MemorySpentSet::new(8, 0), now, skew)
            .1
    };
    let allowed = |o: &AuditOutcome| matches!(o, AuditOutcome::Allowed { .. });
    assert!(allowed(&at(NOW, NOW, None)));
    assert!(
        allowed(&at(NOW + 30, NOW, None)),
        "ahead by exactly the skew"
    );
    assert!(
        allowed(&at(NOW - 30, NOW, None)),
        "behind by exactly the skew"
    );
    assert_eq!(at(NOW + 31, NOW, None), PI);
    assert_eq!(at(NOW - 31, NOW, None), PI);
    // a smaller skew is honoured; a larger one is clamped to 30
    assert!(allowed(&at(NOW - 5, NOW, Some(5))));
    assert_eq!(at(NOW - 6, NOW, Some(5)), PI);
    assert_eq!(at(NOW - 31, NOW, Some(1_000)), PI);
}

#[test]
fn a_proof_cannot_be_replayed_and_a_denial_does_not_use_it_up() {
    let p = pop_world();
    let proof = p.proof(1, NOW);
    let mut spent = MemorySpentSet::new(8, 0);
    assert!(matches!(
        p.run(&proof, &mut spent, NOW, None).1,
        AuditOutcome::Allowed { .. }
    ));
    assert_eq!(
        p.run(&proof, &mut spent, NOW, None).1,
        PI,
        "the same proof twice"
    );
    // The same nonce in another chain is a different proof.
    let other = w_other_chain(&p);
    assert!(matches!(
        other.run(&other.proof(1, NOW), &mut spent, NOW, None).1,
        AuditOutcome::Allowed { .. }
    ));
    // A request denied before the end does not burn the nonce.
    let mut spent = MemorySpentSet::new(8, 0);
    let mut denied_req = p.r.clone();
    denied_req.op = Op::Write;
    let policy = RevocationPolicy::Floor {
        floor: &p.w.floor,
        reach: Reach::AtHome,
    };
    let ctx = VerifyContext::new(&p.w.anchors, policy, NOW);
    let bytes = p.t.to_cbor();
    let (_, audit) = identity_kit::cap::verify_audited(
        &ctx,
        &bytes,
        &denied_req,
        Possession::Pop(&proof),
        &mut spent,
    );
    assert_eq!(audit, AuditOutcome::Denied(DenialReason::OpDenied));
    assert!(spent.is_empty());
    assert!(matches!(
        p.run(&proof, &mut spent, NOW, None).1,
        AuditOutcome::Allowed { .. }
    ));
}

fn w_other_chain(p: &Pop) -> Pop {
    let w = world();
    let me = who(&w, "sub-9");
    let root = w.mint(77, TokenKind::Grant, &w.os, base()).unwrap();
    let t = root
        .attenuate(
            &w.os,
            me.clone(),
            pk(&w.agent),
            Constraints {
                res: vec![res(&format!("{NOTES}/inbox"))],
                loc: Locality::Device,
                spend_micros: 0,
                max_d: 0,
                ..base()
            },
        )
        .unwrap();
    assert_ne!(t.chain_id(), p.t.chain_id());
    let r = req(&w, &me, &w.agent);
    Pop {
        key: w.agent.clone(),
        w,
        t,
        r,
    }
}

#[test]
fn a_full_spent_set_denies_rather_than_forgets() {
    let p = pop_world();
    let mut full = MemorySpentSet::new(0, 0);
    assert_eq!(p.run(&p.proof(1, NOW), &mut full, NOW, None).1, PI);
    let mut one = MemorySpentSet::new(1, 0);
    assert!(matches!(
        p.run(&p.proof(1, NOW), &mut one, NOW, None).1,
        AuditOutcome::Allowed { .. }
    ));
    assert_eq!(
        p.run(&p.proof(2, NOW), &mut one, NOW, None).1,
        PI,
        "a second proof does not fit"
    );
    one.prune(NOW + 31);
    assert!(
        one.is_empty(),
        "entries expire once the proof could no longer be presented"
    );
}

#[test]
fn a_spent_set_remembers_until_the_given_time() {
    let mut s = MemorySpentSet::new(4, 0);
    let k = SpentKey::Consent { block_id: [1; 32] };
    assert_eq!(s.insert_if_absent(k, 100), Ok(true));
    assert_eq!(s.insert_if_absent(k, 200), Ok(false));
    s.prune(100);
    assert_eq!(s.len(), 1, "still needed at its own deadline");
    s.prune(101);
    assert!(s.is_empty());
    assert_eq!(s.insert_if_absent(k, 100), Ok(true));
    let full = MemorySpentSet::new(0, 0);
    let mut full = full;
    assert_eq!(full.insert_if_absent(k, 1), Err(SpentSetError::Full));
}

#[test]
fn a_channel_binding_is_the_holders_signature_over_this_chain_this_enforcer_and_this_channel() {
    let p = pop_world();
    let bytes = p.t.to_cbor();
    let chan = [8u8; 32];
    let sign = |k: &ed25519_dalek::SigningKey,
                chain: [u8; 32],
                aud: &RealmPrincipal,
                c: [u8; 32]| { ChannelProof::sign(k, chain, aud.clone(), c) };
    let proof = sign(&p.key, p.t.chain_id(), &p.r.aud, chan);
    let good = ChannelBinding::new(proof.clone(), channel(chan));
    let run = |b: &ChannelBinding, spent: &mut MemorySpentSet| {
        identity_kit::cap::verify_audited(&ctx(&p.w), &bytes, &p.r, Possession::Channel(b), spent)
    };
    let mut spent = MemorySpentSet::new(1, 0);
    for _ in 0..3 {
        let (res, audit) = run(&good, &mut spent);
        assert!(matches!(audit, AuditOutcome::Allowed { .. }));
        assert_eq!(res.unwrap().holder.as_bytes(), &pk(&p.key));
    }
    assert!(
        spent.is_empty(),
        "the enforcer owns replay protection within a channel"
    );
    assert_eq!((good.channel_id(), good.proof()), (&channel(chan), &proof));
    // Anything but the holder's own signature over exactly this chain, enforcer and channel is refused.
    let other_aud = p_other_service(&p.w);
    let mut flipped = proof.clone();
    flipped.sig[0] ^= 1;
    let mut popish = proof.clone();
    popish.sig = p.proof(1, NOW).sig;
    let refused = [
        (
            "signed by another key",
            ChannelBinding::new(sign(&p.w.os, p.t.chain_id(), &p.r.aud, chan), channel(chan)),
        ),
        (
            "signed by an unrelated key",
            ChannelBinding::new(
                sign(&key(98), p.t.chain_id(), &p.r.aud, chan),
                channel(chan),
            ),
        ),
        (
            "another chain",
            ChannelBinding::new(sign(&p.key, [0; 32], &p.r.aud, chan), channel(chan)),
        ),
        (
            "another enforcer",
            ChannelBinding::new(
                sign(&p.key, p.t.chain_id(), &other_aud, chan),
                channel(chan),
            ),
        ),
        (
            "made for another channel",
            ChannelBinding::new(
                sign(&p.key, p.t.chain_id(), &p.r.aud, [9; 32]),
                channel(chan),
            ),
        ),
        (
            "presented on another channel",
            ChannelBinding::new(proof.clone(), channel([9; 32])),
        ),
        (
            "a flipped signature bit",
            ChannelBinding::new(flipped, channel(chan)),
        ),
        (
            "a request signature is not a channel signature",
            ChannelBinding::new(popish, channel(chan)),
        ),
    ];
    for (what, b) in &refused {
        let (res, audit) = run(b, &mut spent);
        assert_eq!(audit, PI, "{what}");
        assert!(res.is_err(), "{what}");
    }
}

fn p_other_service(w: &World) -> RealmPrincipal {
    p(&w.realm, PrincipalKind::Service, "someone-else")
}

#[test]
fn a_bearer_copy_of_a_token_cannot_be_presented_without_the_holders_key() {
    // The token's bytes name the chain, the holder's public key and the enforcer. Having them is not holding the key:
    // whatever else is presented, only the holder's own signature makes the verifier believe it is.
    let p = pop_world();
    let bytes = p.t.to_cbor();
    let copy = CapabilityToken::from_cbor(&bytes).unwrap();
    assert_eq!(copy.tip().holder, &pk(&p.key));
    let outsider = key(99);
    let chan = [4u8; 32];
    let by_outsider = ChannelProof::sign(&outsider, copy.chain_id(), p.r.aud.clone(), chan);
    let mut unsigned = by_outsider.clone();
    unsigned.sig = [0; 64];
    for (what, binding) in [
        (
            "a proof made with the a key that is not the holder's",
            ChannelBinding::new(by_outsider, channel(chan)),
        ),
        (
            "a proof with no signature",
            ChannelBinding::new(unsigned, channel(chan)),
        ),
    ] {
        let (res, audit) = identity_kit::cap::verify_audited(
            &ctx(&p.w),
            &bytes,
            &p.r,
            Possession::Channel(&binding),
            &mut MemorySpentSet::new(4, 0),
        );
        assert_eq!(audit, PI, "{what}");
        assert!(res.is_err(), "{what}");
    }
    let by_outsider = PopProof::sign(
        &outsider,
        copy.chain_id(),
        p.r.aud.clone(),
        p.r.request_digest,
        [1; 16],
        NOW,
    );
    let (_, audit) = p.run(&by_outsider, &mut MemorySpentSet::new(4, 0), NOW, None);
    assert_eq!(audit, PI);
}

#[cfg(feature = "trusted-transport")]
#[test]
fn an_adapter_that_authenticated_the_peer_may_hand_the_verifier_the_holders_key() {
    let p = pop_world();
    let bytes = p.t.to_cbor();
    let run = |k: [u8; 32]| {
        let key = AuthenticatedKey::from_authenticated_transport(k);
        identity_kit::cap::verify_audited(
            &ctx(&p.w),
            &bytes,
            &p.r,
            Possession::TrustedTransport(&key),
            &mut MemorySpentSet::new(1, 0),
        )
    };
    let (res, audit) = run(pk(&p.key));
    assert!(matches!(audit, AuditOutcome::Allowed { .. }));
    assert_eq!(res.unwrap().holder.as_bytes(), &pk(&p.key));
    // The verifier still insists that the key is the token's final holder.
    for wrong in [pk(&p.w.os), pk(&key(98)), [0; 32]] {
        assert_eq!(run(wrong).1, PI);
    }
}

#[test]
fn proof_comes_before_the_presenters_name() {
    let p = pop_world();
    let wrong_name = tweak(&p.r, |r| r.presenter = who(&p.w, "someone-else"));
    let policy = RevocationPolicy::Floor {
        floor: &p.w.floor,
        reach: Reach::AtHome,
    };
    let ctx = VerifyContext::new(&p.w.anchors, policy, NOW);
    let bytes = p.t.to_cbor();
    let run = |proof: &PopProof| {
        identity_kit::cap::verify_audited(
            &ctx,
            &bytes,
            &wrong_name,
            Possession::Pop(proof),
            &mut MemorySpentSet::new(4, 0),
        )
        .1
    };
    assert_eq!(
        run(&p.proof(1, NOW)),
        AuditOutcome::Denied(DenialReason::SubjectMismatch)
    );
    let edited = PopProof::sign(
        &key(99),
        p.t.chain_id(),
        p.r.aud.clone(),
        p.r.request_digest,
        [1; 16],
        NOW,
    );
    assert_eq!(run(&edited), PI);
}

/// A spent set that records what it was asked to remember.
#[derive(Default)]
struct Recorder(Vec<(SpentKey, u64)>);

impl SpentSet for Recorder {
    fn insert_if_absent(&mut self, key: SpentKey, until_unix: u64) -> Result<bool, SpentSetError> {
        if self.0.iter().any(|(k, _)| *k == key) {
            return Ok(false);
        }
        self.0.push((key, until_unix));
        Ok(true)
    }
}

#[test]
fn a_proof_is_remembered_for_as_long_as_it_could_be_presented() {
    let p = pop_world();
    let mut rec = Recorder::default();
    let proof = p.proof(7, NOW + 10);
    assert!(matches!(
        p.run(&proof, &mut rec, NOW, None).1,
        AuditOutcome::Allowed { .. }
    ));
    assert_eq!(
        rec.0,
        vec![(
            SpentKey::Pop {
                chain_id: p.t.chain_id(),
                nonce: [7; 16]
            },
            NOW + 10 + 30
        )]
    );
    let mut rec = Recorder::default();
    let _ = p.run(&p.proof(8, NOW), &mut rec, NOW, Some(5));
    assert_eq!(rec.0[0].1, NOW + 5, "the skew in force, not the default");
}

#[test]
fn different_nonces_on_one_chain_are_different_proofs() {
    let p = pop_world();
    let mut spent = MemorySpentSet::new(8, 0);
    for n in 1..=3 {
        assert!(
            matches!(
                p.run(&p.proof(n, NOW), &mut spent, NOW, None).1,
                AuditOutcome::Allowed { .. }
            ),
            "nonce {n}"
        );
    }
    assert_eq!(spent.len(), 3);
}

// ---------------------------------------------------------------- consent, single use, sessions

struct Live(Vec<SessionId>);

impl SessionState for Live {
    fn is_live(&self, s: &SessionId) -> bool {
        self.0.contains(s)
    }
}

struct Consent {
    w: World,
    device: RealmPrincipal,
    token: CapabilityToken,
    act: ActDigest,
}

fn consent_world(ops_: &[Op], ttl: u64) -> Consent {
    let w = world();
    let device = p(&w.realm, PrincipalKind::Device, "device-a");
    let act = ActDigest::compute(Namespace::Kit, b"gpu-visible on inference");
    let issuer = CapabilityToken::mint_root(
        &w.steward,
        &w.cert,
        TokenKind::ConsentIssuer,
        [60; 16],
        device.clone(),
        pk(&w.os),
        Constraints {
            res: vec![res("/kit/benixos/inference")],
            ops: ops(ops_),
            max_d: 1,
            ..base()
        },
    )
    .unwrap();
    let token = issuer
        .consent(
            &w.os,
            enforcer(&w.realm),
            act,
            Presence::SecureUi,
            NOW - 10,
            NOW - 10 + ttl,
        )
        .unwrap();
    Consent {
        w,
        device,
        token,
        act,
    }
}

impl Consent {
    fn req(&self, op: Op, act: Option<ActDigest>) -> ActionRequest {
        let mut r = req(&self.w, &self.device, &self.w.os);
        r.resource = res("/kit/benixos/inference/doctor/gpu-visible");
        r.op = op;
        r.act = act;
        r
    }

    fn run(
        &self,
        ctx: &VerifyContext<'_>,
        r: &ActionRequest,
        spent: &mut dyn SpentSet,
        nonce: u8,
        now: u64,
    ) -> (Result<VerifiedGrant, WireCapError>, AuditOutcome) {
        let proof = PopProof::sign(
            &self.w.os,
            self.token.chain_id(),
            r.aud.clone(),
            r.request_digest,
            [nonce; 16],
            now,
        );
        identity_kit::cap::verify_audited(
            ctx,
            &self.token.to_cbor(),
            r,
            Possession::Pop(&proof),
            spent,
        )
    }
}

fn denied_with(o: DenialReason) -> AuditOutcome {
    AuditOutcome::Denied(o)
}

#[test]
fn a_consent_verifies_for_the_exact_act_and_reports_who_issued_it() {
    let c = consent_world(&[Op::Fix], 120);
    let (res_, audit) = c.run(
        &c.w.ctx(),
        &c.req(Op::Fix, Some(c.act)),
        &mut MemorySpentSet::new(8, 0),
        1,
        NOW,
    );
    let g = res_.unwrap_or_else(|_| panic!("{audit:?}"));
    assert_eq!(g.kind, TokenKind::Consent);
    assert_eq!(
        g.consent_issuer.as_ref(),
        Some(&c.device),
        "the enforcer applies its two-device rule to this"
    );
    assert_eq!(
        (g.bind, g.presence),
        (Some(c.act), Some(Presence::SecureUi))
    );
    assert_eq!(g.block_ids.len(), 1);
}

#[test]
fn a_consent_is_for_one_act_and_one_enforcer() {
    let c = consent_world(&[Op::Fix], 120);
    let run = |r: &ActionRequest| {
        c.run(&c.w.ctx(), r, &mut MemorySpentSet::new(8, 0), 1, NOW)
            .1
    };
    let mut off_by_one = c.act;
    off_by_one.0[31] ^= 1;
    assert_eq!(
        run(&c.req(Op::Fix, Some(off_by_one))),
        denied_with(DenialReason::BindMismatch)
    );
    let other_act = ActDigest::compute(Namespace::Kit, b"a different check");
    assert_eq!(
        run(&c.req(Op::Fix, Some(other_act))),
        denied_with(DenialReason::BindMismatch)
    );
    let same_bytes_other_namespace =
        ActDigest::compute(Namespace::Aios, b"gpu-visible on inference");
    assert_eq!(
        run(&c.req(Op::Fix, Some(same_bytes_other_namespace))),
        denied_with(DenialReason::BindMismatch)
    );
    assert_eq!(
        run(&c.req(Op::Fix, None)),
        denied_with(DenialReason::BindMismatch)
    );
    let mut elsewhere = c.req(Op::Fix, Some(c.act));
    elsewhere.aud = p(&c.w.realm, PrincipalKind::Service, "someone-else");
    assert_eq!(run(&elsewhere), denied_with(DenialReason::AudienceMismatch));
}

#[test]
fn a_consent_is_single_use_but_a_refused_attempt_does_not_spend_it() {
    let c = consent_world(&[Op::Fix], 120);
    let ctx = c.w.ctx();
    let mut spent = MemorySpentSet::new(8, 0);
    let wrong = c.req(Op::Fix, None);
    assert_eq!(
        c.run(&ctx, &wrong, &mut spent, 1, NOW).1,
        denied_with(DenialReason::BindMismatch)
    );
    assert!(spent.is_empty(), "a refused attempt remembers nothing");
    let right = c.req(Op::Fix, Some(c.act));
    assert!(matches!(
        c.run(&ctx, &right, &mut spent, 2, NOW).1,
        AuditOutcome::Allowed { .. }
    ));
    assert_eq!(
        c.run(&ctx, &right, &mut spent, 3, NOW).1,
        denied_with(DenialReason::ConsentReplayed),
        "second use"
    );
    assert_eq!(
        spent.len(),
        3,
        "a proof nonce for each of the two attempts that got that far, and the consent"
    );
}

#[test]
fn a_spent_set_that_cannot_remember_denies_the_consent() {
    let c = consent_world(&[Op::Fix], 120);
    let ctx = c.w.ctx();
    let r = c.req(Op::Fix, Some(c.act));
    // With a channel binding there is no proof nonce, so the consent is what the set cannot hold.
    let binding = ChannelBinding::new(
        ChannelProof::sign(&c.w.os, c.token.chain_id(), r.aud.clone(), [1; 32]),
        channel([1; 32]),
    );
    let bytes = c.token.to_cbor();
    let go = |spent: &mut dyn SpentSet| {
        identity_kit::cap::verify_audited(&ctx, &bytes, &r, Possession::Channel(&binding), spent).1
    };
    assert_eq!(
        go(&mut MemorySpentSet::new(0, 0)),
        denied_with(DenialReason::ConsentReplayed)
    );
    let mut one = MemorySpentSet::new(1, 0);
    assert!(matches!(go(&mut one), AuditOutcome::Allowed { .. }));
    assert_eq!(go(&mut one), denied_with(DenialReason::ConsentReplayed));
    // A consent already marked spent in a set the caller restored is refused.
    let mut restored = MemorySpentSet::new(4, 0);
    restored
        .insert_if_absent(
            SpentKey::Consent {
                block_id: c.token.block_ids()[0],
            },
            NOW + 1_000,
        )
        .unwrap();
    assert_eq!(
        go(&mut restored),
        denied_with(DenialReason::ConsentReplayed)
    );
}

#[test]
fn a_consent_is_remembered_until_it_has_expired() {
    let c = consent_world(&[Op::Fix], 120);
    let r = c.req(Op::Fix, Some(c.act));
    let mut rec = Recorder::default();
    assert!(matches!(
        c.run(&c.w.ctx(), &r, &mut rec, 1, NOW).1,
        AuditOutcome::Allowed { .. }
    ));
    let exp = c.token.tip().constraints.exp;
    assert!(rec.0.contains(&(
        SpentKey::Consent {
            block_id: c.token.block_ids()[0]
        },
        exp + 30
    )));
}

#[test]
fn a_consent_expires_with_its_window_and_the_skew() {
    let c = consent_world(&[Op::Fix], 120);
    let exp = c.token.tip().constraints.exp;
    let policy = || RevocationPolicy::Floor {
        floor: &c.w.floor,
        reach: Reach::AtHome,
    };
    let at = |now: u64| {
        let ctx = VerifyContext::new(&c.w.anchors, policy(), now);
        c.run(
            &ctx,
            &c.req(Op::Fix, Some(c.act)),
            &mut MemorySpentSet::new(4, 0),
            1,
            now,
        )
        .1
    };
    assert!(matches!(at(exp + 29), AuditOutcome::Allowed { .. }));
    for late in [exp + 30, exp + 31] {
        assert_eq!(
            at(late),
            denied_with(DenialReason::Expired),
            "now = exp + {}",
            late - exp
        );
    }
}

#[test]
fn a_consent_only_operation_needs_a_consent_and_a_consent_only_acts_on_one() {
    let w = world();
    // Each consent-required operation, granted plainly, is refused until it comes through a consent. (A plain grant
    // names the entry itself: it cannot name a whole Kit.)
    for (resource, grant, op) in [
        (
            "/kit/benixos/inference/doctor/a",
            "/kit/benixos/inference/doctor/a",
            Op::Fix,
        ),
        (
            "/kit/benixos/inference/config/k",
            "/kit/benixos/inference/config/k",
            Op::Set,
        ),
        (
            "/kit/benixos/inference/life",
            "/kit/benixos/inference/life",
            Op::Shutdown,
        ),
        ("/aios/job/j1", "/aios/jobs", Op::Approve),
        ("/seat/seat0/shell", "/seat/seat0/shell", Op::Admit),
        (
            "/input/6f1c0a52-aaaa-4bbb-8ccc-0123456789ab",
            "/input/6f1c0a52-aaaa-4bbb-8ccc-0123456789ab",
            Op::ForwardKeys,
        ),
        (
            "/input/6f1c0a52-aaaa-4bbb-8ccc-0123456789ab",
            "/input/6f1c0a52-aaaa-4bbb-8ccc-0123456789ab",
            Op::ForwardPointer,
        ),
        ("/seat/seat0/input", "/seat/seat0/input", Op::GrabPad),
        ("/grant/store", "/grant/store", Op::Issue),
    ] {
        let t = w
            .mint(
                61,
                TokenKind::Grant,
                &w.os,
                Constraints {
                    res: vec![res(grant)],
                    ops: ops(&[op]),
                    ..base()
                },
            )
            .unwrap();
        let mut r = req(&w, w.token.root_grant().subject(), &w.os);
        r.resource = res(resource);
        r.op = op;
        assert_eq!(
            verify_audited(&ctx(&w), &t.to_cbor(), &r).1,
            denied_with(DenialReason::ConsentRequired),
            "{op}"
        );
    }
    // A consent-issuer is not a consent either way: refused for a consent-only op, and for any other.
    let c = consent_world(&[Op::Fix, Op::Call], 120);
    // A consent presented for an operation that does not need one is a mismatch of kinds.
    let r = c.req(Op::Call, Some(c.act));
    assert_eq!(
        c.run(&c.w.ctx(), &r, &mut MemorySpentSet::new(4, 0), 1, NOW)
            .1,
        denied_with(DenialReason::KindMismatch)
    );
    let issuer = CapabilityToken::mint_root(
        &c.w.steward,
        &c.w.cert,
        TokenKind::ConsentIssuer,
        [62; 16],
        c.device.clone(),
        pk(&c.w.os),
        Constraints {
            res: vec![res("/kit/benixos/inference")],
            ops: ops(&[Op::Fix, Op::Call]),
            ..base()
        },
    )
    .unwrap();
    let ctx_ = c.w.ctx();
    for (op, want) in [
        (Op::Fix, DenialReason::ConsentRequired),
        (Op::Call, DenialReason::KindMismatch),
    ] {
        let mut r = c.req(op, None);
        r.resource = res("/kit/benixos/inference/op/x");
        let proof = PopProof::sign(
            &c.w.os,
            issuer.chain_id(),
            r.aud.clone(),
            r.request_digest,
            [1; 16],
            NOW,
        );
        let got = identity_kit::cap::verify_audited(
            &ctx_,
            &issuer.to_cbor(),
            &r,
            Possession::Pop(&proof),
            &mut MemorySpentSet::new(4, 0),
        )
        .1;
        assert_eq!(got, denied_with(want), "{op}");
    }
}

#[test]
fn a_session_bound_token_is_good_only_while_its_session_is_live() {
    let w = world();
    let sess = SessionId([9; 16]);
    let other = SessionId([8; 16]);
    let t = w
        .mint(
            63,
            TokenKind::Grant,
            &w.os,
            Constraints {
                sess: Some(sess),
                ..base()
            },
        )
        .unwrap();
    let r = req(&w, w.token.root_grant().subject(), &w.os);
    let go = |ctx: &VerifyContext<'_>| verify_audited(ctx, &t.to_cbor(), &r).1;
    let live = Live(vec![sess]);
    assert!(matches!(
        go(&w.ctx().with_sessions(&live)),
        AuditOutcome::Allowed { .. }
    ));
    assert_eq!(
        go(&w.ctx().with_sessions(&Live(vec![]))),
        denied_with(DenialReason::SessionEnded)
    );
    assert_eq!(
        go(&w.ctx().with_sessions(&Live(vec![other]))),
        denied_with(DenialReason::SessionEnded)
    );
    assert_eq!(
        go(&w.ctx()),
        denied_with(DenialReason::SessionEnded),
        "no session state supplied"
    );
    // A token with no session never asks.
    assert!(matches!(
        verify_audited(
            &w.ctx().with_sessions(&Live(vec![])),
            &w.token.to_cbor(),
            &r
        )
        .1,
        AuditOutcome::Allowed { .. }
    ));
    // A consent carries its issuer's session: when the session ends, so does it.
    let device = p(&w.realm, PrincipalKind::Device, "kbd");
    let issuer = CapabilityToken::mint_root(
        &w.steward,
        &w.cert,
        TokenKind::ConsentIssuer,
        [64; 16],
        device.clone(),
        pk(&w.os),
        Constraints {
            res: vec![res("/input/6f1c0a52-aaaa-4bbb-8ccc-0123456789ab")],
            ops: ops(&[Op::ForwardKeys]),
            sess: Some(sess),
            max_d: 1,
            ..base()
        },
    )
    .unwrap();
    let act = ActDigest::compute(Namespace::Input, b"seat0 session1");
    let c = issuer
        .consent(
            &w.os,
            enforcer(&w.realm),
            act,
            Presence::SecureUi,
            NOW - 5,
            NOW + 60,
        )
        .unwrap();
    assert_eq!(c.tip().constraints.sess, Some(sess));
    let mut cr = req(&w, &device, &w.os);
    cr.resource = res("/input/6f1c0a52-aaaa-4bbb-8ccc-0123456789ab");
    cr.op = Op::ForwardKeys;
    cr.act = Some(act);
    let run = |ctx: &VerifyContext<'_>| {
        let proof = PopProof::sign(
            &w.os,
            c.chain_id(),
            cr.aud.clone(),
            cr.request_digest,
            [4; 16],
            NOW,
        );
        identity_kit::cap::verify_audited(
            ctx,
            &c.to_cbor(),
            &cr,
            Possession::Pop(&proof),
            &mut MemorySpentSet::new(4, 0),
        )
        .1
    };
    assert!(matches!(
        run(&w.ctx().with_sessions(&live)),
        AuditOutcome::Allowed { .. }
    ));
    assert_eq!(
        run(&w.ctx().with_sessions(&Live(vec![]))),
        denied_with(DenialReason::SessionEnded)
    );
}

#[test]
fn a_single_use_grant_is_spent_by_its_chain() {
    let w = world();
    let t = w
        .mint(
            65,
            TokenKind::Grant,
            &w.os,
            Constraints {
                uses: Uses::Once,
                ..base()
            },
        )
        .unwrap();
    let r = req(&w, w.token.root_grant().subject(), &w.os);
    let mut spent = MemorySpentSet::new(8, 0);
    let go = |spent: &mut dyn SpentSet, nonce: u8| {
        let proof = PopProof::sign(
            &w.os,
            t.chain_id(),
            r.aud.clone(),
            r.request_digest,
            [nonce; 16],
            NOW,
        );
        identity_kit::cap::verify_audited(
            &w.ctx(),
            &t.to_cbor(),
            &r,
            Possession::Pop(&proof),
            spent,
        )
        .1
    };
    assert!(matches!(go(&mut spent, 1), AuditOutcome::Allowed { .. }));
    assert_eq!(
        go(&mut spent, 2),
        denied_with(DenialReason::ConsentReplayed)
    );
}

/// Present `t` (its tip's subject, proof signed by `holder`) at time `now` against `spent`.
fn present_once(
    w: &World,
    t: &CapabilityToken,
    holder: &ed25519_dalek::SigningKey,
    spent: &mut MemorySpentSet,
    nonce: u8,
    now: u64,
) -> AuditOutcome {
    let who_ = t.tip().subject.clone();
    let r = req(w, &who_, holder);
    let proof = PopProof::sign(
        holder,
        t.chain_id(),
        r.aud.clone(),
        r.request_digest,
        [nonce; 16],
        now,
    );
    let policy = RevocationPolicy::Floor {
        floor: &w.floor,
        reach: Reach::AtHome,
    };
    let ctx = VerifyContext::new(&w.anchors, policy, now);
    identity_kit::cap::verify_audited(&ctx, &t.to_cbor(), &r, Possession::Pop(&proof), spent).1
}

#[test]
fn a_single_use_grant_is_spent_once_however_it_is_delegated() {
    let w = world();
    let root = w
        .mint(
            66,
            TokenKind::Grant,
            &w.os,
            Constraints {
                uses: Uses::Once,
                max_d: 3,
                ..base()
            },
        )
        .unwrap();
    // The holder delegates to itself, with a different expiry each time, and again from each of those.
    let child = |parent: &CapabilityToken, i: u64, max_d: u8| {
        parent
            .attenuate(
                &w.os,
                parent.tip().subject.clone(),
                pk(&w.os),
                Constraints {
                    uses: Uses::Once,
                    max_d,
                    exp: base().exp - i,
                    ..base()
                },
            )
            .unwrap()
    };
    let kids: Vec<_> = (1..=5).map(|i| child(&root, i, 2)).collect();
    let grandchild = child(&kids[0], 10, 1);
    let all: Vec<&CapabilityToken> = std::iter::once(&root)
        .chain(kids.iter())
        .chain(std::iter::once(&grandchild))
        .collect();
    // Seven distinct tokens, one use between them, whichever is presented first.
    for first in 0..all.len() {
        let mut spent = MemorySpentSet::new(64, 0);
        let mut granted = 0;
        for (n, t) in std::iter::once(all[first])
            .chain(
                all.iter()
                    .enumerate()
                    .filter(|(i, _)| *i != first)
                    .map(|(_, t)| *t),
            )
            .enumerate()
        {
            let outcome = present_once(&w, t, &w.os, &mut spent, n as u8 + 1, NOW);
            if matches!(outcome, AuditOutcome::Allowed { .. }) {
                granted += 1;
            } else {
                assert_eq!(outcome, denied_with(DenialReason::ConsentReplayed));
            }
        }
        assert_eq!(granted, 1, "first presented: {first}");
    }
}

#[test]
fn a_single_use_block_under_a_many_use_root_keys_its_own_family() {
    let w = world();
    let root = w
        .mint(
            67,
            TokenKind::Grant,
            &w.os,
            Constraints { max_d: 3, ..base() },
        )
        .unwrap();
    let block = |parent: &CapabilityToken, i: u64, uses: Uses, max_d: u8| {
        parent
            .attenuate(
                &w.os,
                parent.tip().subject.clone(),
                pk(&w.os),
                Constraints {
                    uses,
                    max_d,
                    exp: base().exp - i,
                    ..base()
                },
            )
            .unwrap()
    };
    let many = block(&root, 1, Uses::Many, 2);
    let a = block(&many, 2, Uses::Once, 1);
    let a_child = block(&a, 3, Uses::Once, 0);
    let b = block(&many, 4, Uses::Once, 1);
    let mut spent = MemorySpentSet::new(64, 0);
    let go = |t: &CapabilityToken, n: u8, spent: &mut MemorySpentSet| {
        present_once(&w, t, &w.os, spent, n, NOW)
    };
    let ok = |o: AuditOutcome| matches!(o, AuditOutcome::Allowed { .. });
    // Many-use tokens are never spent.
    assert!(ok(go(&root, 1, &mut spent)));
    assert!(ok(go(&root, 2, &mut spent)));
    assert!(ok(go(&many, 3, &mut spent)));
    // The first single-use block and its descendants share one use ...
    assert!(ok(go(&a, 4, &mut spent)));
    assert_eq!(
        go(&a_child, 5, &mut spent),
        denied_with(DenialReason::ConsentReplayed)
    );
    assert_eq!(
        go(&a, 6, &mut spent),
        denied_with(DenialReason::ConsentReplayed)
    );
    // ... a sibling single-use block is another grant with its own use ...
    assert!(ok(go(&b, 7, &mut spent)));
    assert_eq!(
        go(&b, 8, &mut spent),
        denied_with(DenialReason::ConsentReplayed)
    );
    // ... and the many-use ancestors still work.
    assert!(ok(go(&many, 9, &mut spent)));
}

#[test]
fn a_spent_single_use_grant_stays_spent_as_long_as_any_of_its_descendants_could_be_presented() {
    let w = world();
    let root = w
        .mint(
            68,
            TokenKind::Grant,
            &w.os,
            Constraints {
                uses: Uses::Once,
                max_d: 1,
                ..base()
            },
        )
        .unwrap();
    // A short-lived self-delegation, used first.
    let short = root
        .attenuate(
            &w.os,
            root.tip().subject.clone(),
            pk(&w.os),
            Constraints {
                uses: Uses::Once,
                max_d: 0,
                exp: NOW + 100,
                ..base()
            },
        )
        .unwrap();
    let mut spent = MemorySpentSet::new(8, 0);
    assert!(matches!(
        present_once(&w, &short, &w.os, &mut spent, 1, NOW),
        AuditOutcome::Allowed { .. }
    ));
    // Long after the short token has expired, entries that can no longer matter are forgotten ...
    let later = NOW + 1_000;
    spent.prune(later);
    // ... but the root is still presentable, so its use must not have been forgotten.
    assert_eq!(
        present_once(&w, &root, &w.os, &mut spent, 2, later),
        denied_with(DenialReason::ConsentReplayed)
    );
}

#[test]
fn a_spent_single_use_block_stays_spent_as_long_as_the_block_itself_could_be_presented() {
    let w = world();
    let root = w
        .mint(
            69,
            TokenKind::Grant,
            &w.os,
            Constraints { max_d: 2, ..base() },
        )
        .unwrap();
    let delegate = |parent: &CapabilityToken, uses: Uses, max_d: u8, exp: u64| {
        parent
            .attenuate(
                &w.os,
                parent.tip().subject.clone(),
                pk(&w.os),
                Constraints {
                    uses,
                    max_d,
                    exp,
                    ..base()
                },
            )
            .unwrap()
    };
    // A long-lived single-use block under a many-use root, and a short-lived descendant of it.
    let long = delegate(&root, Uses::Once, 1, NOW + 3_000);
    let short = delegate(&long, Uses::Once, 0, NOW + 100);
    let mut spent = MemorySpentSet::new(8, 0);
    assert!(matches!(
        present_once(&w, &short, &w.os, &mut spent, 1, NOW),
        AuditOutcome::Allowed { .. }
    ));
    let later = NOW + 1_000;
    spent.prune(later);
    assert_eq!(
        present_once(&w, &long, &w.os, &mut spent, 2, later),
        denied_with(DenialReason::ConsentReplayed)
    );
}

#[test]
fn only_a_consent_issuer_may_name_a_whole_kit() {
    let w = world();
    let kit = res("/kit/benixos/inference");
    assert_eq!((kit.depth(), kit.min_depth()), (2, 2));
    assert_eq!(kit.min_depth_for(TokenKind::Grant), 3);
    assert_eq!(kit.min_depth_for(TokenKind::ConsentIssuer), 2);
    assert_eq!(kit.min_depth_for(TokenKind::Consent), 2);
    // Every other form needs its own depth whatever the kind.
    for s in [
        "/kit/benixos/inference/life",
        "/kit/benixos/inference/op/x",
        "/app/a",
        "/store/person:dj/sys/a",
    ] {
        let r = res(s);
        for kind in [
            TokenKind::Grant,
            TokenKind::ConsentIssuer,
            TokenKind::Consent,
        ] {
            assert_eq!(r.min_depth_for(kind), r.min_depth(), "{s} {kind:?}");
        }
    }
    let whole_kit = |ops_: &[Op]| Constraints {
        res: vec![kit.clone()],
        ops: ops(ops_),
        ..base()
    };
    // A plain grant is refused, at the root and as a delegated block ...
    assert!(matches!(
        w.mint(70, TokenKind::Grant, &w.os, whole_kit(&[Op::Call])),
        Err(AttenuationError::InvalidConstraints(m)) if m.contains("minimum depth")
    ));
    let narrow = w
        .mint(
            71,
            TokenKind::Grant,
            &w.os,
            Constraints {
                res: vec![res("/kit/benixos/inference/op/x")],
                ops: ops(&[Op::Call]),
                ..base()
            },
        )
        .unwrap();
    let delegated = narrow.attenuate(
        &w.os,
        who(&w, "x"),
        pk(&w.agent),
        Constraints {
            max_d: 0,
            ..whole_kit(&[Op::Call])
        },
    );
    assert!(matches!(
        delegated,
        Err(AttenuationError::InvalidConstraints(_))
    ));
    // ... a consent issuer may name it, and so may the consent that follows ...
    let issuer = w
        .mint(72, TokenKind::ConsentIssuer, &w.os, whole_kit(&[Op::Fix]))
        .unwrap();
    let consent = issuer
        .consent(
            &w.os,
            enforcer(&w.realm),
            ActDigest::compute(Namespace::Kit, b"x"),
            Presence::SecureUi,
            NOW - 10,
            NOW + 100,
        )
        .unwrap();
    assert_eq!(consent.tip().constraints.res, vec![kit.clone()]);
    // ... and its bytes still decode.
    assert!(CapabilityToken::from_cbor(&consent.to_cbor()).is_ok());
    // The Kit's own origin is not enough for anybody.
    assert_eq!(
        Resource::parse("/kit/benixos"),
        Err(ResourceError::BelowMinDepth)
    );
}

#[test]
fn a_list_with_a_repeated_storage_tag_or_certificate_revocation_is_not_signed() {
    let w = world();
    let sign = |epochs: Vec<StorageEpoch>, crevs: Vec<Vec<u8>>| {
        RevocationList::sign(
            &w.steward,
            &w.cert,
            1,
            NOW,
            BTreeSet::new(),
            Default::default(),
            Default::default(),
            epochs,
            crevs,
        )
    };
    let tag = |n: u8, epoch: u64| StorageEpoch {
        tag: [n; 16],
        epoch,
    };
    let (r1, r2) = (
        cert_revocation(&w.realm, 1, 2),
        cert_revocation(&w.realm, 2, 3),
    );
    // Each kind of repeat is refused on its own, while the other list is perfectly in order.
    assert!(matches!(
        sign(vec![tag(1, 1), tag(1, 2)], vec![r1.clone(), r2.clone()]),
        Err(RevocationError::Malformed(_))
    ));
    assert!(matches!(
        sign(vec![tag(1, 1), tag(2, 1)], vec![r1.clone(), r1.clone()]),
        Err(RevocationError::Malformed(_))
    ));
    assert!(matches!(
        sign(vec![tag(1, 1), tag(1, 1)], vec![r1.clone(), r1.clone()]),
        Err(RevocationError::Malformed(_))
    ));
    // Out-of-order input is put in order, and distinct entries are signed.
    let l = sign(vec![tag(2, 1), tag(1, 1)], vec![r2, r1]).unwrap();
    assert_eq!(
        (l.storage_epochs[0].tag[0], l.storage_epochs[1].tag[0]),
        (1, 2)
    );
    assert!(l.cert_revocations[0] < l.cert_revocations[1]);
    assert_eq!(RevocationList::from_cbor(&l.to_cbor()).unwrap(), l);
}

#[test]
fn only_the_issuing_device_can_present_a_consent() {
    let c = consent_world(&[Op::Fix], 120);
    let ctx = c.w.ctx();
    let bytes = c.token.to_cbor();
    let r = c.req(Op::Fix, Some(c.act));
    let run = |r: &ActionRequest, signer: &ed25519_dalek::SigningKey, nonce: u8| {
        let proof = PopProof::sign(
            signer,
            c.token.chain_id(),
            r.aud.clone(),
            r.request_digest,
            [nonce; 16],
            NOW,
        );
        identity_kit::cap::verify_audited(
            &ctx,
            &bytes,
            r,
            Possession::Pop(&proof),
            &mut MemorySpentSet::new(8, 0),
        )
        .1
    };
    // The consent's subject and holder are the device's own: a service that relays the approval, naming itself as
    // the presenter, cannot prove possession with its own key ...
    let relay = p(&c.w.realm, PrincipalKind::Service, "relay");
    let as_relay = tweak(&r, |r| r.presenter = relay.clone());
    assert_eq!(run(&as_relay, &key(55), 1), PI);
    // ... and with the device's key the presenter must still be the device.
    assert_eq!(
        run(&as_relay, &c.w.os, 2),
        denied_with(DenialReason::SubjectMismatch)
    );
    // The same holds for a channel binding: only the device's own signature binds a channel to the consent.
    let chan = [3u8; 32];
    let by_relay = ChannelBinding::new(
        ChannelProof::sign(&key(55), c.token.chain_id(), r.aud.clone(), chan),
        channel(chan),
    );
    let (_, audit) = identity_kit::cap::verify_audited(
        &ctx,
        &bytes,
        &r,
        Possession::Channel(&by_relay),
        &mut MemorySpentSet::new(8, 0),
    );
    assert_eq!(audit, PI);
    // The device itself, as the device, can.
    assert!(matches!(run(&r, &c.w.os, 3), AuditOutcome::Allowed { .. }));
}

#[test]
fn a_spent_set_reports_what_it_holds() {
    let mut s = MemorySpentSet::new(2, 0);
    assert!((s.len(), s.is_empty()) == (0, true));
    assert_eq!(
        s.insert_if_absent(SpentKey::Consent { block_id: [1; 32] }, 10),
        Ok(true)
    );
    assert!((s.len(), s.is_empty()) == (1, false));
}

#[test]
fn root_and_block_accessors_report_what_was_signed() {
    let w = world();
    let nonce = 91u8;
    let root = w
        .mint(
            nonce,
            TokenKind::Grant,
            &w.os,
            Constraints { max_d: 2, ..base() },
        )
        .unwrap();
    let g = root.root_grant();
    assert_eq!(g.realm(), &rid(&w.realm));
    assert_eq!(g.nonce(), &[nonce; 16]);
    assert_eq!(g.holder(), &pk(&w.os));
    assert_eq!(g.kind(), TokenKind::Grant);
    assert_eq!(g.cert(), &w.cert);
    assert_eq!(g.constraints().max_d, 2);
    assert_eq!(g.constraints().exp, base().exp);
    let child = root
        .attenuate(
            &w.os,
            who(&w, "kid"),
            pk(&w.agent),
            Constraints { max_d: 1, ..base() },
        )
        .unwrap();
    let b = &child.chain()[0];
    assert_eq!(b.holder(), &pk(&w.agent));
    assert_eq!(b.parent(), g.signature());
    assert_eq!(child.tip().holder, &pk(&w.agent));
}

// ---------------------------------------------------------------- the floor's own robustness

fn plain_list(w: &World, seq: u64) -> RevocationList {
    RevocationList::sign(
        &w.steward,
        &w.cert,
        seq,
        NOW - 100,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap()
}

#[test]
fn a_head_dated_beyond_the_skew_in_the_future_is_refused_not_held() {
    let w = world();
    let list = plain_list(&w, 1);
    let at = |t: u64| LedgerHead::sign(&w.steward, &w.cert, &list, t).unwrap();
    let mut floor = RevocationFloor::new(&w.anchors);
    floor.install(list.clone()).unwrap();
    assert_eq!(
        floor.install_head(at(NOW + 31), NOW),
        Err(RevocationError::FutureHead)
    );
    assert_eq!(
        floor.install_head(at(NOW + 30 * 86_400), NOW),
        Err(RevocationError::FutureHead)
    );
    assert_eq!(floor.head_issued_at(), None, "nothing was held");
    // Exactly the skew ahead is still accepted, and a correctly dated head is not blocked by what was refused.
    floor.install_head(at(NOW + 30), NOW).unwrap();
    assert_eq!(floor.head_issued_at(), Some(NOW + 30));
    // A head that a clock error once let in does not block the correct one afterwards.
    floor.install_head(at(NOW), NOW).unwrap_err();
    floor.install_head(at(NOW + 100), NOW + 100).unwrap();
    floor.install_head(at(NOW), NOW + 200).unwrap_err();
    floor.install_head(at(NOW + 400), NOW + 400).unwrap();
    // The clock has moved back: the held head is now ahead of it, and any valid head for the list replaces it.
    floor.install_head(at(NOW + 10), NOW + 10).unwrap();
    assert_eq!(floor.head_issued_at(), Some(NOW + 10));
    // ... but not one for an older list.
    let mut g = RevocationFloor::new(&w.anchors);
    g.install(plain_list(&w, 2)).unwrap();
    let ahead = LedgerHead::sign_for(
        &w.steward,
        &w.cert,
        2,
        plain_list(&w, 2).digest(),
        NOW + 500,
    )
    .unwrap();
    g.install_head(ahead, NOW + 500).unwrap();
    let older = LedgerHead::sign_for(&w.steward, &w.cert, 1, [1; 32], NOW).unwrap();
    assert!(matches!(
        g.install_head(older, NOW),
        Err(RevocationError::NotNewer { .. })
    ));
}

#[test]
fn a_held_head_from_the_verifiers_future_keeps_nothing_fresh() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&w, &me, &w.agent);
    let list = plain_list(&w, 1);
    let verdict = |issued_at: u64, installed_at: u64, skew: Option<u64>| {
        let mut floor = RevocationFloor::new(&w.anchors);
        floor.install(list.clone()).unwrap();
        let head = LedgerHead::sign(&w.steward, &w.cert, &list, issued_at).unwrap();
        floor.install_head(head, installed_at).unwrap();
        let policy = RevocationPolicy::Floor {
            floor: &floor,
            reach: Reach::AtHome,
        };
        let mut ctx = VerifyContext::new(&w.anchors, policy, NOW);
        if let Some(s) = skew {
            ctx = ctx.with_clock_skew(s);
        }
        verify_audited(&ctx, &t.to_cbor(), &r).1
    };
    let stale = denied_with(DenialReason::StaleFloor);
    // (head issued, clock when it was installed, skew, fresh?)
    for (issued, installed, skew, ok) in [
        (NOW, NOW, None, true),
        (NOW + 30, NOW, None, true),
        (NOW + 31, NOW + 31, None, false),
        (NOW + 100, NOW + 100, None, false),
        (NOW + 1, NOW + 1, Some(0), false),
        (NOW, NOW, Some(0), true),
        (NOW + 31, NOW + 31, Some(1_000), false),
    ] {
        let got = verdict(issued, installed, skew);
        assert_eq!(
            matches!(got, AuditOutcome::Allowed { .. }),
            ok,
            "{issued} {skew:?}: {got:?}"
        );
        if !ok {
            assert_eq!(got, stale);
        }
    }
}

#[test]
fn a_floor_restored_from_state_that_does_not_verify_is_unestablished_and_denies_everything() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&w, &me, &w.agent);
    let good = w.floor.to_state().unwrap();
    let verdict = |floor: &RevocationFloor, anchors: &TrustAnchors| {
        let policy = RevocationPolicy::Floor {
            floor,
            reach: Reach::AtHome,
        };
        verify_audited(&VerifyContext::new(anchors, policy, NOW), &t.to_cbor(), &r).1
    };
    let restored = RevocationFloor::from_state(&good, &w.anchors);
    assert!(restored.is_established());
    assert!(matches!(
        verdict(&restored, &w.anchors),
        AuditOutcome::Allowed { .. }
    ));
    // Truncated at every length, or with any one byte changed.
    let bytes = good.as_bytes().to_vec();
    let mut broken: Vec<Vec<u8>> = (0..bytes.len()).map(|n| bytes[..n].to_vec()).collect();
    for i in 0..bytes.len() {
        let mut b = bytes.clone();
        b[i] ^= 0x01;
        broken.push(b);
    }
    broken.push([bytes.clone(), vec![0]].concat());
    for b in &broken {
        let f = RevocationFloor::from_state(&FloorState::from_bytes(b), &w.anchors);
        assert!(!f.is_established(), "{} bytes", b.len());
        assert_eq!(
            verdict(&f, &w.anchors),
            denied_with(DenialReason::StaleFloor)
        );
        assert_eq!(
            f.to_state().unwrap().as_bytes(),
            &b[..],
            "the lost state is kept as it was"
        );
    }
    // State that verifies but whose certificate has been revoked since is not lost: the list counts for nothing and
    // the floor is behind, yet it keeps the list's number (see the floor-recovery tests).
    let mut learned = w.anchors.clone();
    learned
        .add_cert_revocation(&cert_revocation(&w.realm, 1, 2))
        .unwrap();
    let revoked = RevocationFloor::from_state(&good, &learned);
    assert!(revoked.is_established());
    assert_eq!((revoked.seq(), revoked.is_behind()), (1, true));
    assert!(!revoked.list_cert_counts());
    // An unestablished floor takes nothing in, and says nothing is revoked or behind.
    let mut dead = RevocationFloor::from_state(&FloorState::from_bytes(b""), &w.anchors);
    let list = plain_list(&w, 9);
    let head = LedgerHead::sign(&w.steward, &w.cert, &list, NOW).unwrap();
    assert_eq!(
        dead.install(list.clone()),
        Err(RevocationError::Unestablished)
    );
    assert_eq!(
        dead.install_head(head, NOW),
        Err(RevocationError::Unestablished)
    );
    assert_eq!(
        dead.add_cert_revocation(&cert_revocation(&w.realm, 1, 2)),
        Err(RevocationError::Unestablished)
    );
    assert!((dead.seq(), dead.head_issued_at(), dead.is_behind()) == (0, None, false));
    // Starting over is the operator's explicit decision, and works as for a new realm.
    let mut fresh = RevocationFloor::new(&w.anchors);
    assert!(fresh.is_established());
    fresh.install(list).unwrap();
    assert_eq!(fresh.seq(), 9);
    // Nothing persisted at all is a valid, empty, established floor (it is stale until a head arrives).
    let empty = RevocationFloor::from_state(
        &RevocationFloor::new(&w.anchors).to_state().unwrap(),
        &w.anchors,
    );
    assert!(empty.is_established());
    assert_eq!(
        verdict(&empty, &w.anchors),
        denied_with(DenialReason::StaleFloor)
    );
}

// ---------------------------------------------------------------- certificates and the floor

/// A second steward (certificate serial 2) of the world's realm, and a root grant it signed to the same holder.
fn second_steward(w: &World) -> (ed25519_dalek::SigningKey, StewardCert, CapabilityToken) {
    let steward2 = key(5);
    let cert2 = cert(&w.realm, 2, &steward2);
    let t = CapabilityToken::mint_root(
        &steward2,
        &cert2,
        TokenKind::Grant,
        [60; 16],
        p(&w.realm, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        base(),
    )
    .unwrap();
    (steward2, cert2, t)
}

/// The verdict for `t` presented by its own subject, with `floor` and the verifier's `anchors`.
fn floor_verdict(
    w: &World,
    anchors: &TrustAnchors,
    floor: &RevocationFloor,
    reach: Reach,
    t: &CapabilityToken,
) -> AuditOutcome {
    let r = req(w, t.root_grant().subject(), &w.os);
    let ctx = VerifyContext::new(anchors, RevocationPolicy::Floor { floor, reach }, NOW);
    verify_audited(&ctx, &t.to_cbor(), &r).1
}

fn allowed(o: &AuditOutcome) -> bool {
    matches!(o, AuditOutcome::Allowed { .. })
}

#[test]
fn a_head_signed_under_a_certificate_the_verifier_learns_is_revoked_keeps_nothing_fresh() {
    let w = world();
    let (_steward2, _cert2, t2) = second_steward(&w);
    let revocation = cert_revocation(&w.realm, 1, 2);
    // The floor holds a list and a head signed under certificate 1; a token under certificate 2 is judged by it.
    for reach in [Reach::AtHome, Reach::Away] {
        let before = floor_verdict(&w, &w.anchors, &w.floor, reach, &t2);
        assert!(allowed(&before), "{reach:?}: {before:?}");
        // The revocation reaches the verifier's anchors, not the floor (the head arrived first).
        let mut learned = w.anchors.clone();
        learned.add_cert_revocation(&revocation).unwrap();
        assert_eq!(
            floor_verdict(&w, &learned, &w.floor, reach, &t2),
            denied_with(DenialReason::StaleFloor),
            "{reach:?}"
        );
    }
    // A head issued a moment ago is no better: the age does not matter, the certificate does.
    let fresh = floor_with_head(&w.anchors, &w.steward, &w.cert, 0);
    let mut learned = w.anchors.clone();
    learned.add_cert_revocation(&revocation).unwrap();
    assert_eq!(
        floor_verdict(&w, &learned, &fresh, Reach::AtHome, &t2),
        denied_with(DenialReason::StaleFloor)
    );
}

#[test]
fn a_revocation_that_arrives_first_keeps_the_old_certificates_head_out_of_the_floor() {
    let w = world();
    let (steward2, cert2, t2) = second_steward(&w);
    let mut learned = w.anchors.clone();
    learned
        .add_cert_revocation(&cert_revocation(&w.realm, 1, 2))
        .unwrap();
    // A floor built after the revocation reached the anchors refuses everything signed under certificate 1 ...
    let mut floor = RevocationFloor::new(&learned);
    let old_list = RevocationList::sign(
        &w.steward,
        &w.cert,
        1,
        NOW - 100,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap();
    let old_head = LedgerHead::sign(&w.steward, &w.cert, &old_list, NOW - 10).unwrap();
    assert_eq!(floor.install(old_list), Err(RevocationError::UntrustedCert));
    assert_eq!(
        floor.install_head(old_head, NOW),
        Err(RevocationError::UntrustedCert)
    );
    assert_eq!(
        floor_verdict(&w, &learned, &floor, Reach::AtHome, &t2),
        denied_with(DenialReason::StaleFloor),
        "nothing is held"
    );
    // ... and is fresh again as soon as a list and a head under certificate 2 arrive.
    let good = floor_with_head(&learned, &steward2, &cert2, 30);
    assert!(allowed(&floor_verdict(
        &w,
        &learned,
        &good,
        Reach::AtHome,
        &t2
    )));
}

#[test]
fn a_floor_that_learns_a_revocation_after_it_holds_a_head_stops_counting_that_head() {
    let w = world();
    let (_steward2, _cert2, t2) = second_steward(&w);
    let mut floor = w.floor.clone();
    assert!(floor.head_cert_counts());
    assert!(allowed(&floor_verdict(
        &w,
        &w.anchors,
        &floor,
        Reach::AtHome,
        &t2
    )));
    let revocation = cert_revocation(&w.realm, 1, 2);
    floor.add_cert_revocation(&revocation).unwrap();
    assert!(!floor.head_cert_counts());
    assert_eq!(
        floor_verdict(&w, &w.anchors, &floor, Reach::AtHome, &t2),
        denied_with(DenialReason::StaleFloor),
        "the verifier's anchors had not heard of the revocation; the floor had"
    );
    // The revocation is permanent and idempotent.
    floor.add_cert_revocation(&revocation).unwrap();
    assert!(!floor.head_cert_counts());
    // The head under certificate 1 can no longer be installed again; one under certificate 2 can.
    let list = RevocationList::sign(
        &w.steward,
        &w.cert,
        2,
        NOW - 50,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap();
    assert_eq!(floor.install(list), Err(RevocationError::UntrustedCert));
}

#[test]
fn a_revocation_a_floor_is_told_must_verify_under_the_pinned_root() {
    let w = world();
    let mut floor = w.floor.clone();
    let good = cert_revocation(&w.realm, 1, 2);
    let mut tampered = good.clone();
    tampered[45] ^= 1;
    assert_eq!(
        floor.add_cert_revocation(&tampered),
        Err(RevocationError::BadSignature)
    );
    let elsewhere = cert_revocation(&key(42), 1, 2);
    assert_eq!(
        floor.add_cert_revocation(&elsewhere),
        Err(RevocationError::WrongRealm)
    );
    assert!(matches!(
        floor.add_cert_revocation(&good[..good.len() - 1]),
        Err(RevocationError::Malformed(_))
    ));
    assert!(matches!(
        floor.add_cert_revocation(&[]),
        Err(RevocationError::Malformed(_))
    ));
    assert!(floor.head_cert_counts(), "none of those revoked anything");
    assert_eq!(floor.add_cert_revocation(&good), Ok(()));
    assert!(!floor.head_cert_counts());
}

#[test]
fn a_head_under_a_different_certificate_is_not_affected_by_a_revocation_of_another() {
    let w = world();
    let (steward2, cert2, t2) = second_steward(&w);
    let floor2 = floor_with_head(&w.anchors, &steward2, &cert2, 30);
    let mut learned = w.anchors.clone();
    learned
        .add_cert_revocation(&cert_revocation(&w.realm, 1, 2))
        .unwrap();
    for reach in [Reach::AtHome, Reach::Away] {
        assert!(
            allowed(&floor_verdict(&w, &learned, &floor2, reach, &t2)),
            "{reach:?}"
        );
    }
    // Revoking certificate 2 itself is what ends it.
    learned
        .add_cert_revocation(&cert_revocation(&w.realm, 2, 3))
        .unwrap();
    assert_eq!(
        floor_verdict(&w, &learned, &floor2, Reach::AtHome, &t2),
        denied_with(DenialReason::UntrustedRealm),
        "the token's own certificate no longer counts"
    );
}

#[test]
fn a_head_under_a_certificate_whose_serial_is_faulted_keeps_nothing_fresh() {
    let w = world();
    let (_steward2, _cert2, t2) = second_steward(&w);
    // The verifier has seen two different certificates carrying serial 1.
    let impostor = cert(&w.realm, 1, &key(6));
    let mut learned = w.anchors.clone();
    learned.add_cert(&w.cert.to_bytes()).unwrap();
    assert_eq!(
        learned.add_cert(&impostor.to_bytes()),
        Err(AnchorError::SerialFault)
    );
    assert_eq!(
        floor_verdict(&w, &learned, &w.floor, Reach::AtHome, &t2),
        denied_with(DenialReason::StaleFloor)
    );
    assert!(allowed(&floor_verdict(
        &w,
        &w.anchors,
        &w.floor,
        Reach::AtHome,
        &t2
    )));
}

#[test]
fn a_head_whose_certificate_stopped_counting_is_not_kept_and_any_valid_head_replaces_it() {
    let w = world();
    let (steward2, cert2, _) = second_steward(&w);
    let list = RevocationList::sign(
        &steward2,
        &cert2,
        1,
        NOW - 100,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap();
    // The head for that list was signed by the first steward, a moment ago.
    let old_head = LedgerHead::sign(&w.steward, &w.cert, &list, NOW - 5).unwrap();
    let mut floor = RevocationFloor::new(&w.anchors);
    floor.install(list.clone()).unwrap();
    floor.install_head(old_head, NOW).unwrap();
    assert_eq!(floor.head_issued_at(), Some(NOW - 5));
    let revocation = cert_revocation(&w.realm, 1, 2);
    floor.add_cert_revocation(&revocation).unwrap();
    // The head no longer counts: it reports no time, does not make the floor look behind, and is not persisted.
    assert_eq!(floor.head_issued_at(), None);
    assert!(!floor.is_behind());
    let mut learned = w.anchors.clone();
    learned.add_cert_revocation(&revocation).unwrap();
    let back = RevocationFloor::from_state(&floor.to_state().unwrap(), &learned);
    assert!(back.is_established());
    assert_eq!((back.seq(), back.head_issued_at()), (1, None));
    // A valid head replaces it, even one that looks older.
    let new_head = LedgerHead::sign(&steward2, &cert2, &list, NOW - 3_600).unwrap();
    floor.install_head(new_head, NOW).unwrap();
    assert_eq!(floor.head_issued_at(), Some(NOW - 3_600));
    assert!(floor.head_cert_counts());
}

#[test]
fn a_head_naming_a_newer_list_makes_the_floor_behind_only_while_its_certificate_counts() {
    let w = world();
    let (steward2, cert2, _) = second_steward(&w);
    // List 1 is signed under certificate 2, so it keeps counting when certificate 1 is revoked.
    let list = RevocationList::sign(
        &steward2,
        &cert2,
        1,
        NOW - 100,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap();
    let mut floor = RevocationFloor::new(&w.anchors);
    floor.install(list).unwrap();
    assert!(!floor.is_behind());
    // A head for list 2, signed under certificate 1, while only list 1 is installed.
    let ahead = LedgerHead::sign_for(&w.steward, &w.cert, 2, [3; 32], NOW - 5).unwrap();
    floor.install_head(ahead, NOW).unwrap();
    assert!(floor.is_behind());
    floor
        .add_cert_revocation(&cert_revocation(&w.realm, 1, 2))
        .unwrap();
    assert!(
        !floor.is_behind(),
        "a head under a revoked certificate says nothing about newer lists"
    );
}
