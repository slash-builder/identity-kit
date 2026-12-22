//! Verifier tests that need tokens the public API refuses to build.

use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;

use super::anchor::{test_issue, test_realm_id, TrustAnchors};
use super::*;

const NOW: u64 = 1_800_000_000;
const NOTES: &str = "/store/person:dj/apps/org.example.notes/docs";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}
fn res(s: &str) -> Resource {
    Resource::parse(s).unwrap()
}
fn ops(v: &[Op]) -> BTreeSet<Op> {
    v.iter().copied().collect()
}
fn p(realm: &SigningKey, kind: PrincipalKind, id: &str) -> RealmPrincipal {
    RealmPrincipal::new(test_realm_id(realm), kind, id).unwrap()
}

fn base() -> Constraints {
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

struct World {
    realm: SigningKey,
    steward: SigningKey,
    os: SigningKey,
    agent: SigningKey,
    anchors: TrustAnchors,
    floor: RevocationFloor,
    token: CapabilityToken,
}

fn fresh_floor(
    anchors: &TrustAnchors,
    steward: &SigningKey,
    realm: &SigningKey,
) -> RevocationFloor {
    let cert = test_issue(realm, 1, pk(steward));
    let l = RevocationList::sign(
        steward,
        &cert,
        1,
        NOW - 100,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap();
    let h = LedgerHead::sign(steward, &cert, &l, NOW - 10).unwrap();
    let mut f = RevocationFloor::new(anchors);
    f.install(l).unwrap();
    f.install_head(h, NOW).unwrap();
    f
}

fn world() -> World {
    let (realm, steward, os, agent) = (key(1), key(2), key(3), key(4));
    let cert = test_issue(&realm, 1, pk(&steward));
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
    let anchors = TrustAnchors::own(pk(&realm), test_realm_id(&realm)).unwrap();
    World {
        floor: fresh_floor(&anchors, &steward, &realm),
        anchors,
        realm,
        steward,
        os,
        agent,
        token,
    }
}

thread_local! {
    /// Which key each test principal proves possession with (filled in by `req`).
    static HOLDERS: std::cell::RefCell<std::collections::BTreeMap<RealmPrincipal, SigningKey>> = Default::default();
}

fn req(who: &RealmPrincipal, who_key: &SigningKey) -> ActionRequest {
    HOLDERS.with(|h| h.borrow_mut().insert(who.clone(), who_key.clone()));
    ActionRequest::new(
        who.clone(),
        res(&format!("{NOTES}/a.md")),
        Op::Read,
        Locality::Device,
        0,
        RealmPrincipal::new(who.realm_id(), PrincipalKind::Service, "enforcer").unwrap(),
        [5; 32],
    )
}

/// Verify with a fresh spent set and a proof of possession signed by the presenter's registered key.
fn verify_audited(
    ctx: &VerifyContext<'_>,
    bytes: &[u8],
    r: &ActionRequest,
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
        NOW,
    );
    super::verify_audited(
        ctx,
        bytes,
        r,
        Possession::Pop(&proof),
        &mut MemorySpentSet::new(16, 0),
    )
}

fn verify_wire(
    ctx: &VerifyContext<'_>,
    bytes: &[u8],
    r: &ActionRequest,
) -> Result<VerifiedGrant, WireCapError> {
    verify_audited(ctx, bytes, r).0
}

impl World {
    fn ctx<'a>(&'a self, floor: &'a RevocationFloor) -> VerifyContext<'a> {
        VerifyContext::new(
            &self.anchors,
            RevocationPolicy::Floor {
                floor,
                reach: Reach::AtHome,
            },
            NOW,
        )
    }

    /// Install `l` and a head for it issued ten seconds ago.
    fn install(&self, floor: &mut RevocationFloor, l: RevocationList) {
        let cert = test_issue(&self.realm, 1, pk(&self.steward));
        let head = LedgerHead::sign(&self.steward, &cert, &l, NOW - 10).unwrap();
        floor.install(l).unwrap();
        floor.install_head(head, NOW).unwrap();
    }

    fn mint(
        &self,
        nonce: u8,
        kind: TokenKind,
        holder: &SigningKey,
        c: Constraints,
    ) -> Result<CapabilityToken, AttenuationError> {
        let cert = test_issue(&self.realm, 1, pk(&self.steward));
        CapabilityToken::mint_root(
            &self.steward,
            &cert,
            kind,
            [nonce; 16],
            p(&self.realm, PrincipalKind::Service, "ai-os"),
            pk(holder),
            c,
        )
    }
}

/// The sessions a test says are live.
struct Live(Vec<SessionId>);

impl SessionState for Live {
    fn is_live(&self, s: &SessionId) -> bool {
        self.0.contains(s)
    }
}

fn denied(w: &World, t: &CapabilityToken, r: &ActionRequest) -> DenialReason {
    let ctx = w.ctx(&w.floor);
    match verify_audited(&ctx, &t.to_cbor(), r) {
        (Err(WireCapError::InvalidCapability), AuditOutcome::Denied(d)) => d,
        other => panic!("expected a denial, got {other:?}"),
    }
}

fn allowed(w: &World, t: &CapabilityToken, r: &ActionRequest) -> VerifiedGrant {
    let ctx = w.ctx(&w.floor);
    verify_wire(&ctx, &t.to_cbor(), r).expect("should verify")
}

fn extend_unchecked(
    w: &World,
    t: &CapabilityToken,
    signer: &SigningKey,
    subject: RealmPrincipal,
    holder: &SigningKey,
    c: Constraints,
) -> CapabilityToken {
    let _ = w;
    let mut f = t.clone();
    f.push_unchecked(signer, TokenKind::Grant, subject, pk(holder), c);
    f
}

#[test]
fn verifier_rechecks_every_axis_for_a_hand_built_block() {
    let w = world();
    let who = p(&w.realm, PrincipalKind::Agent, "other");
    let r = req(&who, &w.agent);
    let ok = Constraints { max_d: 0, ..base() };
    allowed(
        &w,
        &extend_unchecked(&w, &w.token, &w.os, who.clone(), &w.agent, ok.clone()),
        &r,
    );
    let other = res("/store/person:dj/apps/org.example.notes/other");
    let cases = [
        Constraints {
            res: vec![other],
            ..ok.clone()
        },
        Constraints {
            ops: ops(&[Op::Read, Op::Write]),
            ..ok.clone()
        },
        Constraints {
            loc: Locality::Remote,
            ..ok.clone()
        },
        Constraints {
            spend_micros: 2_000_000,
            ..ok.clone()
        },
        Constraints {
            exp: ok.exp + 10,
            ..ok.clone()
        },
        Constraints {
            nbf: ok.nbf - 10,
            ..ok.clone()
        },
        Constraints {
            max_d: 5,
            ..ok.clone()
        },
        Constraints {
            max_d: 1,
            ..ok.clone()
        },
        Constraints {
            aud: Some(p(&w.realm, PrincipalKind::App, "x")),
            ..ok.clone()
        },
    ];
    // `aud` may be added where the parent has none, so that last case is a legal narrowing.
    for c in &cases[..cases.len() - 1] {
        let t = extend_unchecked(&w, &w.token, &w.os, who.clone(), &w.agent, c.clone());
        assert_eq!(denied(&w, &t, &r), DenialReason::InvalidNarrowing, "{c:?}");
    }
}

#[test]
fn verifier_rejects_a_block_that_drops_a_copied_binding() {
    let w = world();
    let who = p(&w.realm, PrincipalKind::Agent, "a");
    let cert = test_issue(&w.realm, 1, pk(&w.steward));
    let sticky = Constraints {
        max_d: 2,
        obo: Some(p(&w.realm, PrincipalKind::User, "dj")),
        sess: Some(SessionId([5; 16])),
        bind: Some(ActDigest([6; 32])),
        aud: Some(p(&w.realm, PrincipalKind::App, "x")),
        uses: Uses::Once,
        ..base()
    };
    let root = CapabilityToken::mint_root(
        &w.steward,
        &cert,
        TokenKind::Grant,
        [1; 16],
        p(&w.realm, PrincipalKind::Service, "s"),
        pk(&w.os),
        sticky.clone(),
    )
    .unwrap();
    let child = Constraints {
        max_d: 0,
        ..sticky.clone()
    };
    let r = ActionRequest {
        aud: sticky.aud.clone().unwrap(),
        act: Some(ActDigest([6; 32])),
        ..req(&who, &w.agent)
    };
    let live = Live(vec![SessionId([5; 16])]);
    let ok = extend_unchecked(&w, &root, &w.os, who.clone(), &w.agent, child.clone());
    let ctx = w.ctx(&w.floor).with_sessions(&live);
    assert!(
        verify_wire(&ctx, &ok.to_cbor(), &r).is_ok(),
        "the sticky fields copied unchanged verify"
    );
    for c in [
        Constraints {
            obo: None,
            ..child.clone()
        },
        Constraints {
            sess: None,
            ..child.clone()
        },
        Constraints {
            bind: None,
            ..child.clone()
        },
        Constraints {
            bind: Some(ActDigest([7; 32])),
            ..child.clone()
        },
        Constraints {
            aud: None,
            ..child.clone()
        },
        Constraints {
            uses: Uses::Many,
            ..child.clone()
        },
    ] {
        let t = extend_unchecked(&w, &root, &w.os, who.clone(), &w.agent, c.clone());
        assert_eq!(denied(&w, &t, &r), DenialReason::InvalidNarrowing, "{c:?}");
    }
}

#[test]
fn verifier_rejects_redelegation_when_max_d_zero() {
    let w = world();
    let who = p(&w.realm, PrincipalKind::Agent, "sub-1");
    let t = w
        .token
        .attenuate(
            &w.os,
            who.clone(),
            pk(&w.agent),
            Constraints { max_d: 0, ..base() },
        )
        .unwrap();
    let who2 = p(&w.realm, PrincipalKind::Agent, "sub-2");
    let f = extend_unchecked(
        &w,
        &t,
        &w.agent,
        who2.clone(),
        &w.os,
        Constraints { max_d: 0, ..base() },
    );
    assert_eq!(
        denied(&w, &f, &req(&who2, &w.os)),
        DenialReason::DelegationForbidden
    );
}

#[test]
fn verifier_rejects_tampered_blocks_and_roots() {
    let w = world();
    let mid = key(5);
    let root2 = CapabilityToken::mint_root(
        &w.steward,
        &test_issue(&w.realm, 1, pk(&w.steward)),
        TokenKind::Grant,
        [2; 16],
        p(&w.realm, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        Constraints { max_d: 2, ..base() },
    )
    .unwrap();
    let t1 = root2
        .attenuate(
            &w.os,
            p(&w.realm, PrincipalKind::Agent, "mid"),
            pk(&mid),
            Constraints { max_d: 1, ..base() },
        )
        .unwrap();
    let who = p(&w.realm, PrincipalKind::Agent, "leaf");
    let t2 = t1
        .attenuate(
            &mid,
            who.clone(),
            pk(&w.agent),
            Constraints { max_d: 0, ..base() },
        )
        .unwrap();
    let r = req(&who, &w.agent);
    allowed(&w, &t2, &r);
    let mut a = t2.clone();
    a.chain_mut()[0].constraints_mut().spend_micros += 1;
    assert_eq!(denied(&w, &a, &r), DenialReason::BadBlockSignature);
    let mut b = t2.clone();
    b.root_mut().constraints_mut().spend_micros += 1;
    assert_eq!(denied(&w, &b, &r), DenialReason::BadRootSignature);
}

#[test]
fn verifier_rejects_wrong_realm_key_and_cross_realm() {
    let w = world();
    let outsider = key(9);
    // A root signed under another realm's certificate that names our realm.
    let outsider_cert = test_issue(&outsider, 1, pk(&outsider));
    let mut t = CapabilityToken::mint_root(
        &outsider,
        &outsider_cert,
        TokenKind::Grant,
        [3; 16],
        p(&outsider, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        base(),
    )
    .unwrap();
    t.root_mut().set_realm(test_realm_id(&w.realm));
    t.root_mut()
        .set_subject(p(&w.realm, PrincipalKind::Service, "ai-os"));
    let r = req(t.root_grant().subject(), &w.os);
    assert_eq!(
        denied(&w, &t, &r),
        DenialReason::UntrustedRealm,
        "its certificate does not chain to our root"
    );
    // An honest token from another realm.
    let t = CapabilityToken::mint_root(
        &outsider,
        &outsider_cert,
        TokenKind::Grant,
        [3; 16],
        p(&outsider, PrincipalKind::Service, "ai-os"),
        pk(&w.os),
        base(),
    )
    .unwrap();
    assert_eq!(
        denied(&w, &t, &req(t.root_grant().subject(), &w.os)),
        DenialReason::UntrustedRealm
    );
    // A block that swaps in a foreign-realm subject.
    let foreign = p(&outsider, PrincipalKind::Agent, "x");
    let f = extend_unchecked(
        &w,
        &w.token,
        &w.os,
        foreign.clone(),
        &w.agent,
        Constraints { max_d: 0, ..base() },
    );
    assert_eq!(
        denied(&w, &f, &req(&foreign, &w.agent)),
        DenialReason::UntrustedRealm
    );
}

#[test]
fn verifier_rejects_chain_over_16() {
    let w = world();
    let mut t = w.token.clone();
    let who = p(&w.realm, PrincipalKind::Agent, "x");
    let c = Constraints { max_d: 0, ..base() };
    for _ in 0..=MAX_CHAIN_DEPTH {
        t = extend_unchecked(&w, &t, &w.os, who.clone(), &w.os, c.clone());
    }
    assert_eq!(t.chain().len(), 17);
    assert_eq!(
        denied(&w, &t, &req(&who, &w.os)),
        DenialReason::ChainTooDeep
    );
}

#[test]
fn only_a_grant_acts_and_never_on_a_consent_only_operation() {
    let w = world();
    let cert = test_issue(&w.realm, 1, pk(&w.steward));
    let kit = res("/kit/benixos/inference");
    let who = p(&w.realm, PrincipalKind::Device, "device-a");
    let fix = Constraints {
        res: vec![kit.clone()],
        ops: ops(&[Op::Fix]),
        ..base()
    };
    // A plain grant cannot name the whole Kit; it names the check.
    let g = CapabilityToken::mint_root(
        &w.steward,
        &cert,
        TokenKind::Grant,
        [1; 16],
        who.clone(),
        pk(&w.os),
        Constraints {
            res: vec![res("/kit/benixos/inference/doctor/c")],
            ..fix.clone()
        },
    )
    .unwrap();
    let r = ActionRequest {
        resource: res("/kit/benixos/inference/doctor/c"),
        op: Op::Fix,
        ..req(&who, &w.os)
    };
    assert_eq!(denied(&w, &g, &r), DenialReason::ConsentRequired);
    let issuer = CapabilityToken::mint_root(
        &w.steward,
        &cert,
        TokenKind::ConsentIssuer,
        [2; 16],
        who.clone(),
        pk(&w.os),
        fix,
    )
    .unwrap();
    assert_eq!(
        denied(&w, &issuer, &r),
        DenialReason::ConsentRequired,
        "a consent-issuer is not a consent"
    );
}

// ---------------------------------------------------------------- revocation

fn list(
    w: &World,
    seq: u64,
    ps: &[&RealmPrincipal],
    cs: &[[u8; 32]],
    bs: &[[u8; 32]],
) -> RevocationList {
    RevocationList::sign(
        &w.steward,
        &test_issue(&w.realm, 1, pk(&w.steward)),
        seq,
        NOW - 1000,
        ps.iter().map(|x| (*x).clone()).collect::<BTreeSet<_>>(),
        cs.iter().map(|c| (*c, NOW + 5)).collect(),
        bs.iter().map(|c| (*c, NOW + 5)).collect(),
        vec![],
        vec![],
    )
    .unwrap()
}

fn sub_agent(w: &World) -> (CapabilityToken, RealmPrincipal) {
    let me = p(&w.realm, PrincipalKind::Agent, "sub-1");
    let c = Constraints { max_d: 0, ..base() };
    (
        w.token
            .attenuate(&w.os, me.clone(), pk(&w.agent), c)
            .unwrap(),
        me,
    )
}

fn verdict(
    w: &World,
    floor: &RevocationFloor,
    t: &CapabilityToken,
    r: &ActionRequest,
) -> Result<(), DenialReason> {
    let ctx = w.ctx(floor);
    match verify_audited(&ctx, &t.to_cbor(), r) {
        (Ok(_), _) => Ok(()),
        (_, AuditOutcome::Denied(d)) => Err(d),
        other => panic!("{other:?}"),
    }
}

#[test]
fn revocation_by_principal() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&me, &w.agent);
    let mut floor = RevocationFloor::new(&w.anchors);
    w.install(&mut floor, list(&w, 1, &[&me], &[], &[]));
    assert_eq!(
        verdict(&w, &floor, &t, &r),
        Err(DenialReason::RevokedPrincipal)
    );
    // revoking the intermediate (root subject) kills the whole subtree too
    let mut floor = RevocationFloor::new(&w.anchors);
    w.install(
        &mut floor,
        list(&w, 1, &[w.token.root_grant().subject()], &[], &[]),
    );
    assert_eq!(
        verdict(&w, &floor, &t, &r),
        Err(DenialReason::RevokedPrincipal)
    );
    // an unrelated principal's revocation changes nothing
    let mut floor = RevocationFloor::new(&w.anchors);
    let stranger = p(&w.realm, PrincipalKind::Agent, "stranger");
    w.install(&mut floor, list(&w, 1, &[&stranger], &[], &[]));
    assert_eq!(verdict(&w, &floor, &t, &r), Ok(()));
    // ...but a revoked presenter is refused as revoked, even though it is not the chain's holder
    let r2 = ActionRequest {
        presenter: stranger,
        ..r.clone()
    };
    assert_eq!(
        verdict(&w, &floor, &t, &r2),
        Err(DenialReason::RevokedPrincipal)
    );
    // and a revoked principal in the middle of a chain voids everything below it
    let mid = key(5);
    let root2 = w
        .mint(
            9,
            TokenKind::Grant,
            &w.os,
            Constraints { max_d: 2, ..base() },
        )
        .unwrap();
    let mid_p = p(&w.realm, PrincipalKind::Agent, "mid");
    let t1 = root2
        .attenuate(
            &w.os,
            mid_p.clone(),
            pk(&mid),
            Constraints { max_d: 1, ..base() },
        )
        .unwrap();
    let leaf = p(&w.realm, PrincipalKind::Agent, "leaf");
    let t2 = t1
        .attenuate(
            &mid,
            leaf.clone(),
            pk(&w.agent),
            Constraints { max_d: 0, ..base() },
        )
        .unwrap();
    let lr = req(&leaf, &w.agent);
    assert_eq!(verdict(&w, &w.floor, &t2, &lr), Ok(()));
    let mut floor = RevocationFloor::new(&w.anchors);
    w.install(&mut floor, list(&w, 1, &[&mid_p], &[], &[]));
    assert_eq!(
        verdict(&w, &floor, &t2, &lr),
        Err(DenialReason::RevokedPrincipal)
    );
}

#[test]
fn revocation_by_chain_id_and_by_block_id() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&me, &w.agent);
    let mut floor = RevocationFloor::new(&w.anchors);
    w.install(&mut floor, list(&w, 1, &[], &[t.chain_id()], &[]));
    assert_eq!(verdict(&w, &floor, &t, &r), Err(DenialReason::RevokedChain));
    // one sub-branch can be revoked without touching its siblings
    let mut floor = RevocationFloor::new(&w.anchors);
    w.install(&mut floor, list(&w, 1, &[], &[], &[t.block_ids()[0]]));
    assert_eq!(verdict(&w, &floor, &t, &r), Err(DenialReason::RevokedChain));
    let sibling = w
        .token
        .attenuate(
            &w.os,
            p(&w.realm, PrincipalKind::Agent, "sub-2"),
            pk(&w.agent),
            Constraints {
                max_d: 0,
                nbf: base().nbf + 1,
                ..base()
            },
        )
        .unwrap();
    let sr = req(sibling.tip().subject, &w.agent);
    assert_eq!(verdict(&w, &floor, &sibling, &sr), Ok(()));
    let mut floor = RevocationFloor::new(&w.anchors);
    w.install(&mut floor, list(&w, 1, &[], &[[7; 32]], &[[8; 32]]));
    assert_eq!(verdict(&w, &floor, &t, &r), Ok(()));
}

#[test]
fn a_certificate_revoked_in_the_ledger_voids_tokens_signed_under_it() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&me, &w.agent);
    // The realm root's revocation of serial 1, carried by a list that the successor steward signed.
    let (steward2, cert2) = (key(20), test_issue(&w.realm, 2, pk(&key(20))));
    let revocation = {
        use ed25519_dalek::Signer;
        let mut body = Vec::new();
        body.extend_from_slice(&test_realm_id(&w.realm));
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&2u32.to_be_bytes());
        let mut msg = b"benixos-d1 v4 steward cert revoke\0".to_vec();
        msg.extend_from_slice(&body);
        body.extend_from_slice(&w.realm.sign(&msg).to_bytes());
        body
    };
    let l = RevocationList::sign(
        &steward2,
        &cert2,
        1,
        NOW,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![revocation],
    )
    .unwrap();
    assert_eq!(verdict(&w, &w.floor, &t, &r), Ok(()));
    let mut floor = RevocationFloor::new(&w.anchors);
    let head = LedgerHead::sign(&steward2, &cert2, &l, NOW - 10).unwrap();
    floor.install(l).unwrap();
    floor.install_head(head, NOW).unwrap();
    assert_eq!(
        verdict(&w, &floor, &t, &r),
        Err(DenialReason::UntrustedRealm)
    );
}

#[test]
fn the_floor_only_moves_forward() {
    let w = world();
    let me = p(&w.realm, PrincipalKind::Agent, "x");
    let mut floor = RevocationFloor::new(&w.anchors);
    floor.install(list(&w, 5, &[&me], &[], &[])).unwrap();
    assert_eq!(
        floor.install(list(&w, 4, &[&me], &[], &[])),
        Err(RevocationError::NotNewer {
            installed: 5,
            offered: 4
        })
    );
    assert_eq!(
        floor.install(list(&w, 5, &[&me], &[], &[])),
        Err(RevocationError::NotNewer {
            installed: 5,
            offered: 5
        })
    );
    assert!(floor.is_principal_revoked(&me));
    let other = World {
        realm: key(9),
        ..world()
    };
    let foreign = RevocationList::sign(
        &w.steward,
        &test_issue(&other.realm, 1, pk(&w.steward)),
        6,
        NOW,
        BTreeSet::new(),
        Default::default(),
        Default::default(),
        vec![],
        vec![],
    )
    .unwrap();
    assert_eq!(floor.install(foreign), Err(RevocationError::WrongRealm));
    let mut bad = list(&w, 6, &[&me], &[], &[]);
    bad.seq = 7;
    assert_eq!(floor.install(bad), Err(RevocationError::BadSignature));
    assert_eq!(floor.seq(), 5);
    // a principal revocation never drops
    assert_eq!(
        floor.install(list(&w, 6, &[], &[], &[])),
        Err(RevocationError::NotCumulative)
    );
    floor.install(list(&w, 6, &[&me], &[], &[])).unwrap();
    assert_eq!(floor.seq(), 6);
}

#[test]
fn an_equal_head_never_replaces_the_one_held() {
    let w = world();
    let cert = test_issue(&w.realm, 1, pk(&w.steward));
    let l = list(&w, 1, &[], &[], &[]);
    let a = LedgerHead::sign(&w.steward, &cert, &l, NOW).unwrap();
    let b = LedgerHead::sign_for(&w.steward, &cert, 1, [9; 32], NOW).unwrap();
    assert_ne!(a.to_cbor(), b.to_cbor());
    let mut floor = RevocationFloor::new(&w.anchors);
    floor.install(l.clone()).unwrap();
    floor.install_head(a.clone(), NOW).unwrap();
    let first = floor.to_state().unwrap();
    floor.install_head(b.clone(), NOW).unwrap();
    assert_eq!(
        floor.to_state().unwrap(),
        first,
        "the head first held stays"
    );
    let mut other = RevocationFloor::new(&w.anchors);
    other.install(l).unwrap();
    other.install_head(b, NOW).unwrap();
    assert_ne!(other.to_state().unwrap(), first);
}

#[test]
fn list_and_head_round_trip_through_the_wire() {
    let w = world();
    let me = p(&w.realm, PrincipalKind::Agent, "x");
    let l = list(&w, 3, &[&me], &[[1; 32], [2; 32]], &[[3; 32]]);
    assert_eq!(RevocationList::from_cbor(&l.to_cbor()).unwrap(), l);
    let mut t = l.to_cbor();
    t.push(0);
    assert!(RevocationList::from_cbor(&t).is_err());
    let cert = test_issue(&w.realm, 1, pk(&w.steward));
    let h = LedgerHead::sign(&w.steward, &cert, &l, NOW).unwrap();
    assert_eq!(LedgerHead::from_cbor(&h.to_cbor()).unwrap(), h);
    assert_eq!(h.list_digest, l.digest());
}

// ---------------------------------------------------------------- shape and kind rules, enforced on decode

fn consent_chain(
    w: &World,
    mutate: impl FnOnce(&mut Constraints),
) -> (CapabilityToken, RealmPrincipal) {
    let cert = test_issue(&w.realm, 1, pk(&w.steward));
    let who = p(&w.realm, PrincipalKind::Device, "device-a");
    let svc = p(&w.realm, PrincipalKind::Service, "kernel");
    let c = Constraints {
        res: vec![res("/kit/benixos/inference")],
        ops: ops(&[Op::Fix]),
        ..base()
    };
    let issuer = CapabilityToken::mint_root(
        &w.steward,
        &cert,
        TokenKind::ConsentIssuer,
        [4; 16],
        who.clone(),
        pk(&w.os),
        c.clone(),
    )
    .unwrap();
    let mut cc = Constraints {
        max_d: 0,
        uses: Uses::Once,
        aud: Some(svc),
        bind: Some(ActDigest([1; 32])),
        presence: Some(Presence::SecureUi),
        nbf: NOW - 10,
        exp: NOW + 100,
        ..c
    };
    mutate(&mut cc);
    let mut t = issuer;
    t.push_unchecked(&w.os, TokenKind::Consent, who.clone(), pk(&w.os), cc);
    (t, who)
}

#[test]
fn the_verifier_enforces_the_consent_shape_on_decode() {
    let w = world();
    let r = |who: &RealmPrincipal| ActionRequest {
        resource: res("/kit/benixos/inference/doctor/c"),
        op: Op::Fix,
        aud: p(&w.realm, PrincipalKind::Service, "kernel"),
        act: Some(ActDigest([1; 32])),
        ..req(who, &w.os)
    };
    let (ok, who) = consent_chain(&w, |_| {});
    assert!(
        verify_wire(&w.ctx(&w.floor), &ok.to_cbor(), &r(&who)).is_ok(),
        "a well-formed consent verifies"
    );
    for (name, f) in [
        (
            "max_d 1",
            (|c: &mut Constraints| c.max_d = 1) as fn(&mut Constraints),
        ),
        ("many uses", |c| c.uses = Uses::Many),
        ("ttl 301", |c| c.exp = c.nbf + 301),
        ("no aud", |c| c.aud = None),
        ("no bind", |c| c.bind = None),
        ("no presence", |c| c.presence = None),
    ] {
        let (t, who) = consent_chain(&w, f);
        assert_eq!(
            denied(&w, &t, &r(&who)),
            DenialReason::MalformedToken,
            "{name}"
        );
    }
    let (t, who) = consent_chain(&w, |c| c.exp = c.nbf + 300);
    assert!(
        verify_wire(&w.ctx(&w.floor), &t.to_cbor(), &r(&who)).is_ok(),
        "300 seconds is allowed"
    );
}

#[test]
fn the_verifier_enforces_resource_and_operation_shape_on_decode() {
    let w = world();
    let me = p(&w.realm, PrincipalKind::Agent, "x");
    let r = req(&me, &w.os);
    let mutated = |f: &dyn Fn(&mut Constraints)| {
        let mut t = w.token.clone();
        f(t.root_mut().constraints_mut());
        t
    };
    let many: Vec<Resource> = (0..65).map(|i| res(&format!("{NOTES}/n{i:02}"))).collect();
    let mut sorted_many = many.clone();
    sorted_many.sort();
    assert_eq!(
        denied(&w, &mutated(&|c| c.res = sorted_many.clone()), &r),
        DenialReason::MalformedToken,
        "65 resources"
    );
    assert_ne!(
        denied(&w, &mutated(&|c| c.res = sorted_many[..64].to_vec()), &r),
        DenialReason::MalformedToken,
        "64 resources"
    );
    let (a, b) = (res(&format!("{NOTES}/a")), res(&format!("{NOTES}/b")));
    assert_eq!(
        denied(&w, &mutated(&|c| c.res = vec![b.clone(), a.clone()]), &r),
        DenialReason::MalformedToken,
        "unsorted"
    );
    assert_eq!(
        denied(&w, &mutated(&|c| c.res = vec![a.clone(), a.clone()]), &r),
        DenialReason::MalformedToken,
        "duplicate"
    );
    assert_eq!(
        denied(&w, &mutated(&|c| c.res = vec![]), &r),
        DenialReason::MalformedToken,
        "none"
    );
    assert_eq!(
        denied(&w, &mutated(&|c| c.ops = BTreeSet::new()), &r),
        DenialReason::MalformedToken,
        "no ops"
    );
    assert_eq!(
        denied(&w, &mutated(&|c| c.ops = ops(&[Op::Fetch])), &r),
        DenialReason::MalformedToken,
        "op outside namespace"
    );
    assert_eq!(
        denied(&w, &mutated(&|c| c.exp = c.nbf - 1), &r),
        DenialReason::MalformedToken,
        "exp before nbf"
    );
    assert_eq!(
        denied(&w, &mutated(&|c| c.exp = c.nbf + MAX_ROOT_TTL_SECS + 1), &r),
        DenialReason::MalformedToken,
        "root too long"
    );
    assert_ne!(
        denied(&w, &mutated(&|c| c.exp = c.nbf + MAX_ROOT_TTL_SECS), &r),
        DenialReason::MalformedToken,
        "30 days is allowed"
    );
    assert_eq!(
        denied(&w, &mutated(&|c| c.presence = Some(Presence::SecureUi)), &r),
        DenialReason::MalformedToken,
        "presence on a grant"
    );
    assert_eq!(
        denied(
            &w,
            &mutated(&|c| c.obo = Some(p(&w.realm, PrincipalKind::User, "kid1"))),
            &r
        ),
        DenialReason::MalformedToken,
        "obo mismatch"
    );
}

#[test]
fn the_verifier_refuses_every_wrong_kind_transition() {
    let w = world();
    let cert = test_issue(&w.realm, 1, pk(&w.steward));
    let who = p(&w.realm, PrincipalKind::Device, "device-a");
    let c = Constraints {
        res: vec![res("/kit/benixos/inference")],
        ops: ops(&[Op::Fix]),
        ..base()
    };
    // Grants name a check (depth 4); only a consent issuer may name the whole Kit.
    let cg = Constraints {
        res: vec![res("/kit/benixos/inference/doctor/c")],
        ..c.clone()
    };
    let issuer = CapabilityToken::mint_root(
        &w.steward,
        &cert,
        TokenKind::ConsentIssuer,
        [5; 16],
        who.clone(),
        pk(&w.os),
        c.clone(),
    )
    .unwrap();
    let r = ActionRequest {
        resource: res("/kit/benixos/inference/doctor/c"),
        op: Op::Fix,
        ..req(&who, &w.os)
    };
    let mut grant_under_issuer = issuer.clone();
    grant_under_issuer.push_unchecked(
        &w.os,
        TokenKind::Grant,
        who.clone(),
        pk(&w.os),
        Constraints {
            max_d: 0,
            ..cg.clone()
        },
    );
    assert_eq!(
        denied(&w, &grant_under_issuer, &r),
        DenialReason::KindMismatch
    );
    let grant = CapabilityToken::mint_root(
        &w.steward,
        &cert,
        TokenKind::Grant,
        [6; 16],
        who.clone(),
        pk(&w.os),
        cg.clone(),
    )
    .unwrap();
    let consent_c = Constraints {
        max_d: 0,
        uses: Uses::Once,
        aud: Some(p(&w.realm, PrincipalKind::Service, "s")),
        bind: Some(ActDigest([1; 32])),
        presence: Some(Presence::SecureUi),
        nbf: NOW - 10,
        exp: NOW + 100,
        ..c.clone()
    };
    let mut consent_under_grant = grant.clone();
    consent_under_grant.push_unchecked(
        &w.os,
        TokenKind::Consent,
        who.clone(),
        pk(&w.os),
        consent_c.clone(),
    );
    assert_eq!(
        denied(&w, &consent_under_grant, &r),
        DenialReason::KindMismatch
    );
    let mut issuer_under_issuer = issuer.clone();
    issuer_under_issuer.push_unchecked(
        &w.os,
        TokenKind::ConsentIssuer,
        who.clone(),
        pk(&w.os),
        Constraints {
            max_d: 0,
            ..c.clone()
        },
    );
    assert_eq!(
        denied(&w, &issuer_under_issuer, &r),
        DenialReason::KindMismatch
    );
    let mut after_consent = issuer.clone();
    after_consent.push_unchecked(&w.os, TokenKind::Consent, who.clone(), pk(&w.os), consent_c);
    after_consent.push_unchecked(
        &w.os,
        TokenKind::Grant,
        who.clone(),
        pk(&w.os),
        Constraints { max_d: 0, ..cg },
    );
    assert_eq!(denied(&w, &after_consent, &r), DenialReason::KindMismatch);
}

#[test]
fn a_block_that_does_not_link_to_its_parent_is_refused() {
    let w = world();
    let me = p(&w.realm, PrincipalKind::Agent, "x");
    let mut t = w
        .token
        .attenuate(
            &w.os,
            me.clone(),
            pk(&w.agent),
            Constraints { max_d: 0, ..base() },
        )
        .unwrap();
    let mut bad = *t.chain()[0].parent();
    bad[0] ^= 1;
    t.chain_mut()[0].set_parent(bad);
    assert_eq!(
        denied(&w, &t, &req(&me, &w.agent)),
        DenialReason::BadBlockSignature
    );
}

#[test]
fn a_token_that_would_exceed_the_size_limit_cannot_be_built() {
    let w = world();
    // 64 long resources fit one element; two more elements do not fit the 64 KiB limit.
    let long = |i: usize| {
        let seg = "a".repeat(60);
        let mut path = format!("/store/person:dj/apps/org.example.notes/n{i:02}");
        for _ in 0..13 {
            path.push('/');
            path.push_str(&seg);
        }
        res(&path)
    };
    let c = Constraints {
        res: (0..64).map(long).collect(),
        max_d: 3,
        ..base()
    };
    let cert = test_issue(&w.realm, 1, pk(&w.steward));
    let root = CapabilityToken::mint_root(
        &w.steward,
        &cert,
        TokenKind::Grant,
        [1; 16],
        p(&w.realm, PrincipalKind::Service, "s"),
        pk(&w.os),
        c.clone(),
    )
    .unwrap();
    assert!(root.to_cbor().len() > 50_000 && root.to_cbor().len() <= 65_536);
    let one = root.attenuate(
        &w.os,
        p(&w.realm, PrincipalKind::Agent, "x"),
        pk(&w.os),
        Constraints {
            max_d: 2,
            ..c.clone()
        },
    );
    assert_eq!(one.err(), Some(AttenuationError::TooLarge));
}

// ---------------------------------------------------------------- wire-level tampering that keeps the structure

use super::cbor::{self, Value};

/// Re-encode `token` after `f` edited the root body's constraint map. Signatures are left as they were.
fn tamper_root_constraints(token: &[u8], f: impl FnOnce(&mut Vec<(String, Value)>)) -> Vec<u8> {
    let Value::Map(mut top) = cbor::decode(token).unwrap() else {
        panic!()
    };
    let root = &mut top.iter_mut().find(|(k, _)| k == "root").unwrap().1;
    let Value::Map(root_fields) = root else {
        panic!()
    };
    let body = &mut root_fields.iter_mut().find(|(k, _)| k == "body").unwrap().1;
    let Value::Bytes(bytes) = body else { panic!() };
    let Value::Map(mut b) = cbor::decode(bytes).unwrap() else {
        panic!()
    };
    let c = &mut b.iter_mut().find(|(k, _)| k == "c").unwrap().1;
    let Value::Map(cm) = c else { panic!() };
    f(cm);
    *bytes = cbor::encode(&Value::Map(b)).unwrap();
    cbor::encode(&Value::Map(top)).unwrap()
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn field<'a>(m: &'a mut [(String, Value)], k: &str) -> &'a mut Value {
    &mut m.iter_mut().find(|(n, _)| n == k).unwrap().1
}

#[test]
fn the_decoder_refuses_every_wire_deviation_from_the_canonical_constraint_form() {
    let w = world();
    let r = req(w.token.root_grant().subject(), &w.os);
    let ctx = w.ctx(&w.floor);
    let reason = |bytes: &[u8]| match verify_audited(&ctx, bytes, &r).1 {
        AuditOutcome::Denied(d) => d,
        other => panic!("{other:?}"),
    };
    let good = w.token.to_cbor();
    let a = format!("{NOTES}/a");
    let b = format!("{NOTES}/b");
    type Edit = Box<dyn Fn(&mut Vec<(String, Value)>)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "ops unsorted",
            Box::new(|m| *field(m, "ops") = Value::Array(vec![text("read"), text("list")])),
        ),
        (
            "ops duplicate",
            Box::new(|m| *field(m, "ops") = Value::Array(vec![text("read"), text("read")])),
        ),
        (
            "ops unknown",
            Box::new(|m| *field(m, "ops") = Value::Array(vec![text("zap")])),
        ),
        (
            "ops wrong type",
            Box::new(|m| *field(m, "ops") = Value::Uint(1)),
        ),
        (
            "res unsorted",
            Box::new({
                let (a, b) = (a.clone(), b.clone());
                move |m| *field(m, "res") = Value::Array(vec![text(&b), text(&a)])
            }),
        ),
        (
            "res duplicate",
            Box::new({
                let a = a.clone();
                move |m| *field(m, "res") = Value::Array(vec![text(&a), text(&a)])
            }),
        ),
        ("loc peer", Box::new(|m| *field(m, "loc") = Value::Uint(3))),
        (
            "loc unknown",
            Box::new(|m| *field(m, "loc") = Value::Uint(9)),
        ),
        (
            "uses unknown",
            Box::new(|m| *field(m, "uses") = Value::Uint(2)),
        ),
        (
            "presence unknown",
            Box::new(|m| m.push(("presence".into(), Value::Uint(2)))),
        ),
        (
            "max_d out of range",
            Box::new(|m| *field(m, "max_d") = Value::Uint(256)),
        ),
        (
            "unknown field",
            Box::new(|m| m.push(("zz".into(), Value::Uint(1)))),
        ),
        (
            "missing field",
            Box::new(|m| m.retain(|(k, _)| k != "spend")),
        ),
        (
            "bad aud",
            Box::new(|m| m.push(("aud".into(), text("not a principal")))),
        ),
        (
            "bad bind length",
            Box::new(|m| m.push(("bind".into(), Value::Bytes(vec![0; 31])))),
        ),
        (
            "bad sess length",
            Box::new(|m| m.push(("sess".into(), Value::Bytes(vec![0; 15])))),
        ),
    ];
    for (name, f) in cases {
        let t = tamper_root_constraints(&good, f);
        assert_eq!(reason(&t), DenialReason::MalformedToken, "{name}");
    }
    // The untouched bytes are accepted by every one of those paths.
    assert!(matches!(
        verify_audited(&ctx, &good, &r).1,
        AuditOutcome::Allowed { .. }
    ));
    // A peer or reserved principal inside the token is refused too.
    let guest = format!(
        "{}/guest:x1",
        test_realm_id(&w.realm)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let t = tamper_root_constraints(&good, move |m| m.push(("aud".into(), Value::Text(guest))));
    assert_eq!(reason(&t), DenialReason::MalformedToken);
}

#[test]
fn realm_and_principal_checks_come_before_the_signature() {
    let w = world();
    let me = p(&w.realm, PrincipalKind::Agent, "x");
    let r = req(&me, &w.os);
    // The realm field alone differs: the body changes, but the verdict is about the realm, not the signature.
    let mut t = w.token.clone();
    t.root_mut().set_realm([9; 32]);
    assert_eq!(denied(&w, &t, &r), DenialReason::UntrustedRealm);
    // An audience or on-behalf-of principal from another realm is refused as a foreign principal.
    let foreign = p(&key(9), PrincipalKind::User, "dj");
    for f in [
        (|c: &mut Constraints, f: &RealmPrincipal| c.aud = Some(f.clone()))
            as fn(&mut Constraints, &RealmPrincipal),
        |c, f| c.obo = Some(f.clone()),
    ] {
        let mut t = w.token.clone();
        f(t.root_mut().constraints_mut(), &foreign);
        t.root_mut().resign(&w.steward);
        assert_eq!(denied(&w, &t, &r), DenialReason::UntrustedRealm);
    }
}

#[test]
fn a_block_pointing_at_another_chain_does_not_link() {
    let w = world();
    let me = p(&w.realm, PrincipalKind::Agent, "x");
    // A second chain under the same root key and holder, so only the parent link can tell them apart.
    let other = CapabilityToken::mint_root(
        &w.steward,
        &test_issue(&w.realm, 1, pk(&w.steward)),
        TokenKind::Grant,
        [99; 16],
        w.token.root_grant().subject().clone(),
        pk(&w.os),
        base(),
    )
    .unwrap();
    let mut t = w.token.clone();
    t.push_unchecked_with_parent(
        &w.os,
        TokenKind::Grant,
        *other.tip().signature,
        me.clone(),
        pk(&w.agent),
        Constraints { max_d: 0, ..base() },
    );
    assert_eq!(
        denied(&w, &t, &req(&me, &w.agent)),
        DenialReason::BadBlockSignature
    );
}

#[test]
fn the_locality_ceiling_is_enforced_even_when_a_token_carries_a_wider_locality() {
    let w = world();
    let me = p(&w.realm, PrincipalKind::Agent, "x");
    let host = res("/store/host:n1/sys/log");
    let c = Constraints {
        res: vec![host],
        loc: Locality::Device,
        ..base()
    };
    let mut t = w.mint(1, TokenKind::Grant, &w.os, c).unwrap();
    // A steward could not mint this, but a verifier must still hold the line if one ever appears.
    t.root_mut().constraints_mut().loc = Locality::Remote;
    t.root_mut().resign(&w.steward);
    let _ = me;
    let r = ActionRequest {
        resource: res("/store/host:n1/sys/log/a"),
        ..req(t.root_grant().subject(), &w.os)
    };
    allowed(&w, &t, &r);
    for loc in [Locality::Home, Locality::Remote] {
        assert_eq!(
            denied(&w, &t, &ActionRequest { loc, ..r.clone() }),
            DenialReason::LocalityDenied
        );
    }
}

// ---------------------------------------------------------------- proofs signed under another domain

#[test]
fn a_proof_signed_under_any_other_domain_is_refused() {
    use super::domains::*;
    use ed25519_dalek::Signer;
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&me, &w.agent);
    let bytes = t.to_cbor();
    let ctx = w.ctx(&w.floor);
    let mut proof = PopProof::sign(
        &w.agent,
        t.chain_id(),
        r.aud.clone(),
        r.request_digest,
        [1; 16],
        NOW,
    );
    let check = |p: &PopProof| {
        super::verify_audited(
            &ctx,
            &bytes,
            &r,
            Possession::Pop(p),
            &mut MemorySpentSet::new(4, 0),
        )
        .1
    };
    assert!(matches!(check(&proof), AuditOutcome::Allowed { .. }));
    for (name, d) in [
        ("root", ROOT_V2),
        ("block", BLOCK_V2),
        ("consent", CONSENT_V2),
        ("revoked", REVOKED_V2),
        ("head", HEAD_V2),
        ("act", ACT_V2),
        ("v1 root", V1_ROOT),
        ("v1 block", V1_BLOCK),
        ("v1 revoked", V1_REVOKED),
        ("no domain", b""),
    ] {
        let mut msg = d.to_vec();
        msg.extend_from_slice(&proof.body_bytes());
        let edited = PopProof {
            sig: w.agent.sign(&msg).to_bytes(),
            ..proof.clone()
        };
        assert_eq!(
            check(&edited),
            AuditOutcome::Denied(DenialReason::PopInvalid),
            "{name}"
        );
    }
    proof.ts += 0;
}

#[test]
fn the_consent_issuer_is_the_device_named_by_the_issuer_root() {
    let w = world();
    let (t, who) = consent_chain(&w, |_| {});
    // Even if the consent block names another subject, the issuer reported is the root's device.
    let other_device = p(&w.realm, PrincipalKind::Device, "other_device");
    let mut edited = t.clone();
    edited.chain_mut().pop();
    let c = Constraints {
        res: vec![res("/kit/benixos/inference")],
        ops: ops(&[Op::Fix]),
        max_d: 0,
        uses: Uses::Once,
        aud: Some(p(&w.realm, PrincipalKind::Service, "kernel")),
        bind: Some(ActDigest([1; 32])),
        presence: Some(Presence::LocalConsole),
        nbf: NOW - 10,
        exp: NOW + 100,
        ..base()
    };
    edited.push_unchecked(
        &w.os,
        TokenKind::Consent,
        other_device.clone(),
        pk(&w.os),
        c,
    );
    let r = ActionRequest {
        resource: res("/kit/benixos/inference/doctor/c"),
        op: Op::Fix,
        aud: p(&w.realm, PrincipalKind::Service, "kernel"),
        act: Some(ActDigest([1; 32])),
        ..req(&other_device, &w.os)
    };
    let g = verify_wire(&w.ctx(&w.floor), &edited.to_cbor(), &r).expect("verifies");
    assert_eq!(g.subject, other_device);
    assert_eq!(g.consent_issuer, Some(who));
    assert_eq!(g.presence, Some(Presence::LocalConsole));
}

#[test]
fn a_block_signed_under_the_wrong_domain_for_its_kind_is_refused() {
    use super::domains::{BLOCK_V2, CONSENT_V2};
    let w = world();
    let (control, who) = consent_chain(&w, |_| {});
    let r = ActionRequest {
        resource: res("/kit/benixos/inference/doctor/c"),
        op: Op::Fix,
        aud: p(&w.realm, PrincipalKind::Service, "kernel"),
        act: Some(ActDigest([1; 32])),
        ..req(&who, &w.os)
    };
    assert!(verify_wire(&w.ctx(&w.floor), &control.to_cbor(), &r).is_ok());
    // The same consent, signed under the grant-block domain instead of its own.
    let cert = test_issue(&w.realm, 1, pk(&w.steward));
    let c = control.chain()[0].constraints().clone();
    let issuer = CapabilityToken::mint_root(
        &w.steward,
        &cert,
        TokenKind::ConsentIssuer,
        [4; 16],
        who.clone(),
        pk(&w.os),
        Constraints {
            res: vec![res("/kit/benixos/inference")],
            ops: ops(&[Op::Fix]),
            ..base()
        },
    )
    .unwrap();
    let mut wrong = issuer.clone();
    wrong.push_unchecked_under(
        &w.os,
        BLOCK_V2,
        TokenKind::Consent,
        who.clone(),
        pk(&w.os),
        c.clone(),
    );
    assert_eq!(denied(&w, &wrong, &r), DenialReason::BadBlockSignature);
    let mut right = issuer;
    right.push_unchecked_under(
        &w.os,
        CONSENT_V2,
        TokenKind::Consent,
        who.clone(),
        pk(&w.os),
        c,
    );
    assert!(verify_wire(&w.ctx(&w.floor), &right.to_cbor(), &r).is_ok());
    // And a plain grant block signed under the consent domain.
    let g = Constraints { max_d: 0, ..base() };
    let me = p(&w.realm, PrincipalKind::Agent, "x");
    let mut grant = w.token.clone();
    grant.push_unchecked_under(
        &w.os,
        CONSENT_V2,
        TokenKind::Grant,
        me.clone(),
        pk(&w.agent),
        g.clone(),
    );
    assert_eq!(
        denied(&w, &grant, &req(&me, &w.agent)),
        DenialReason::BadBlockSignature
    );
    let mut grant = w.token.clone();
    grant.push_unchecked_under(
        &w.os,
        BLOCK_V2,
        TokenKind::Grant,
        me.clone(),
        pk(&w.agent),
        g,
    );
    allowed(&w, &grant, &req(&me, &w.agent));
}

#[test]
fn a_floor_built_for_another_realm_is_refused() {
    let w = world();
    let (t, me) = sub_agent(&w);
    let r = req(&me, &w.agent);
    let foreign =
        RevocationFloor::new(&TrustAnchors::own(pk(&key(42)), test_realm_id(&key(42))).unwrap());
    let ctx = w.ctx(&foreign);
    assert_eq!(
        verify_audited(&ctx, &t.to_cbor(), &r).1,
        AuditOutcome::Denied(DenialReason::UntrustedRealm)
    );
}
