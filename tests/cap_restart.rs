//! What an in-memory spent set can vouch for after it has been built: the clock is injected everywhere, so every
//! boundary is exact.
//!
//! The set forgets what an earlier process spent. A verifier accepts a token from `nbf - skew + 1` on, so a
//! single-use token can have been presented before the set began (`start`) only if its first single-use link has
//! `nbf < start + skew`. Those tokens are refused (`ConsentReplayed`), however long they live; a token starting at
//! or after `start + skew` needs no waiting. The same holds for a proof of possession, whose nonce the set also
//! forgets: it is refused (`PopInvalid`) when `ts < start + skew`. A set that persists what it remembers has no such
//! gap.
#![cfg(feature = "cap")]

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use identity_kit::cap::*;

fn present(
    w: &World,
    t: &CapabilityToken,
    holder: &SigningKey,
    spent: &mut dyn SpentSet,
    nonce: u8,
    now: u64,
    skew: Option<u64>,
) -> AuditOutcome {
    present_proof_at(w, t, holder, spent, nonce, now, now, skew)
}

/// Like `present`, with the proof of possession made at `ts` rather than at the verifier's `now`.
#[allow(clippy::too_many_arguments)]
fn present_proof_at(
    w: &World,
    t: &CapabilityToken,
    holder: &SigningKey,
    spent: &mut dyn SpentSet,
    nonce: u8,
    now: u64,
    ts: u64,
    skew: Option<u64>,
) -> AuditOutcome {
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
        holder,
        t.chain_id(),
        r.aud.clone(),
        r.request_digest,
        [nonce; 16],
        ts,
    );
    let policy = RevocationPolicy::Floor {
        floor: &w.floor,
        reach: Reach::AtHome,
    };
    let mut ctx = VerifyContext::new(&w.anchors, policy, now);
    if let Some(s) = skew {
        ctx = ctx.with_clock_skew(s);
    }
    verify_audited(&ctx, &t.to_cbor(), &r, Possession::Pop(&proof), spent).1
}

fn allowed(o: &AuditOutcome) -> bool {
    matches!(o, AuditOutcome::Allowed { .. })
}

fn replayed() -> AuditOutcome {
    AuditOutcome::Denied(DenialReason::ConsentReplayed)
}

fn pop_refused() -> AuditOutcome {
    AuditOutcome::Denied(DenialReason::PopInvalid)
}

/// A single-use root grant to `w.os` living from `nbf` to `exp`.
fn once(w: &World, nonce: u8, nbf: u64, exp: u64) -> CapabilityToken {
    w.mint(
        nonce,
        TokenKind::Grant,
        &w.os,
        Constraints {
            uses: Uses::Once,
            max_d: 0,
            nbf,
            exp,
            ..base()
        },
    )
    .unwrap()
}

/// A set that keeps what it remembers across restarts: the trait's default.
struct Persisted(MemorySpentSet);

impl SpentSet for Persisted {
    fn insert_if_absent(&mut self, key: SpentKey, until: u64) -> Result<bool, SpentSetError> {
        self.0.insert_if_absent(key, until)
    }
}

#[test]
fn a_long_lived_single_use_grant_spent_before_a_restart_is_refused_after_it() {
    let w = world();
    let t = once(&w, 3, NOW - 100, NOW + 86_400);
    let mut before = MemorySpentSet::new(64, NOW - 10_000);
    assert!(allowed(&present(&w, &t, &w.os, &mut before, 1, NOW, None)));
    assert_eq!(
        present(&w, &t, &w.os, &mut before, 2, NOW + 1, None),
        replayed()
    );
    // The enforcer restarts at NOW + 100 and forgets. The grant started before the restart, so it is refused at the
    // restart, 330 seconds later, and for as long as it lives.
    let start = NOW + 100;
    for later in [0, 1, 30, 329, 330, 331, 3_600, 80_000] {
        let mut after = MemorySpentSet::new(64, start);
        assert_eq!(
            present(&w, &t, &w.os, &mut after, 3, start + later, None),
            replayed(),
            "{later} seconds after the restart"
        );
        assert!(after.is_empty(), "a refused attempt remembers nothing");
    }
}

#[test]
fn a_short_single_use_token_that_started_within_the_skew_of_a_restart_is_refused_for_good() {
    let w = world();
    // Valid from NOW + 29 - 30 = NOW - 1 on, to NOW + 329 + 30. Used just before the restart at NOW.
    let t = once(&w, 12, NOW + 29, NOW + 329);
    let mut before = MemorySpentSet::new(64, 0);
    assert!(allowed(&present(&w, &t, &w.os, &mut before, 1, NOW, None)));
    for at in [NOW, NOW + 100, NOW + 329, NOW + 330, NOW + 358] {
        let mut after = MemorySpentSet::new(64, NOW);
        assert_eq!(
            present(&w, &t, &w.os, &mut after, 2, at, None),
            replayed(),
            "at {at}"
        );
    }
    // Past exp + skew it is expired, as it always was.
    let mut after = MemorySpentSet::new(64, NOW);
    assert_eq!(
        present(&w, &t, &w.os, &mut after, 2, NOW + 359, None),
        AuditOutcome::Denied(DenialReason::Expired)
    );
}

#[test]
fn the_boundary_is_nbf_against_start_plus_30_whatever_skew_the_verifier_uses() {
    let w = world();
    // The set began at NOW - 30, so the horizon is NOW: nbf = NOW + offset. The clock reads NOW + 3.
    let now = NOW + 3;
    let start = NOW - 30;
    for skew in [0u64, 1, 7, 29, 30, 1000] {
        for (offset, ok) in [(-2i64, false), (-1, false), (0, true), (1, true), (2, true)] {
            let nbf = (NOW as i64 + offset) as u64;
            let t = once(&w, 20, nbf, nbf + 600);
            let mut spent = MemorySpentSet::new(8, start);
            let got = present(&w, &t, &w.os, &mut spent, 1, now, Some(skew));
            assert_eq!(
                allowed(&got),
                ok,
                "skew {skew}, nbf = start + 30 {offset:+}: {got:?}"
            );
            if ok {
                assert_eq!(spent.len(), 2, "its proof nonce and its single use");
            } else {
                assert_eq!(got, replayed());
                assert!(spent.is_empty(), "a refused attempt remembers nothing");
            }
        }
    }
}

#[test]
fn a_restart_with_a_smaller_skew_still_refuses_what_the_larger_skew_accepted() {
    let w = world();
    // The process before the restart allows 30 seconds of skew, and accepts the token 29 seconds before its start, at
    // NOW - 14 (a token is accepted from `nbf - skew + 1`). The restart is at NOW. The new process allows less, and sees the same token at NOW + 16, once its own
    // skew lets it start: the token was spent before, so it is refused.
    let t = once(&w, 23, NOW + 15, NOW + 615);
    let mut before = MemorySpentSet::new(64, NOW - 10_000);
    assert!(allowed(&present(
        &w,
        &t,
        &w.os,
        &mut before,
        1,
        NOW - 14,
        Some(30)
    )));
    for skew in [0u64, 1, 10, 29, 30] {
        let mut after = MemorySpentSet::new(64, NOW);
        assert_eq!(
            present(&w, &t, &w.os, &mut after, 2, NOW + 16, Some(skew)),
            replayed(),
            "restarted with skew {skew}"
        );
        assert!(after.is_empty());
    }
    // A token that starts 30 seconds or more after the restart could not have been presented before it.
    for skew in [0u64, 10, 30] {
        let at = NOW + 30;
        let fresh = once(&w, 24, at, at + 600);
        let mut after = MemorySpentSet::new(64, NOW);
        assert!(
            allowed(&present(
                &w,
                &fresh,
                &w.os,
                &mut after,
                1,
                at + 1,
                Some(skew)
            )),
            "skew {skew}"
        );
        let early = once(&w, 25, at - 1, at + 599);
        let mut after = MemorySpentSet::new(64, NOW);
        assert_eq!(
            present(&w, &early, &w.os, &mut after, 1, at + 1, Some(skew)),
            replayed(),
            "skew {skew}"
        );
    }
}

#[test]
fn a_proof_accepted_under_a_larger_skew_is_not_accepted_again_after_a_restart_with_a_smaller_one() {
    let w = world();
    let t = &w.token;
    // Before the restart (skew 30) a proof made at NOW + 15 is accepted at NOW - 10, and spends its nonce.
    let mut before = MemorySpentSet::new(64, NOW - 10_000);
    assert!(allowed(&present_proof_at(
        &w,
        t,
        &w.os,
        &mut before,
        9,
        NOW - 10,
        NOW + 15,
        Some(30)
    )));
    // The restart is at NOW, with a skew of 0: at NOW + 15 the same proof is dated now, but its nonce was seen.
    for skew in [0u64, 10, 29] {
        let mut after = MemorySpentSet::new(64, NOW);
        assert_eq!(
            present_proof_at(&w, t, &w.os, &mut after, 9, NOW + 15, NOW + 15, Some(skew)),
            pop_refused(),
            "restarted with skew {skew}"
        );
        assert!(after.is_empty());
    }
}

#[test]
fn a_start_time_at_the_end_of_time_does_not_wrap_around() {
    let w = world();
    let t = once(&w, 23, NOW - 100, NOW + 3_000);
    let mut never = MemorySpentSet::new(8, u64::MAX);
    assert_eq!(present(&w, &t, &w.os, &mut never, 1, NOW, None), replayed());
}

#[test]
fn the_first_single_use_link_decides_not_the_tip() {
    let w = world();
    // A many-use root, a single-use block starting at X, and a delegation of it starting 90 seconds later.
    let x = NOW - 100;
    let root = w
        .mint(
            24,
            TokenKind::Grant,
            &w.os,
            Constraints {
                max_d: 2,
                nbf: NOW - 3_600,
                ..base()
            },
        )
        .unwrap();
    let me = root.tip().subject.clone();
    let block = root
        .attenuate(
            &w.os,
            me.clone(),
            pk(&w.os),
            Constraints {
                uses: Uses::Once,
                max_d: 1,
                nbf: x,
                exp: NOW + 2_000,
                ..base()
            },
        )
        .unwrap();
    let tip = block
        .attenuate(
            &w.os,
            me,
            pk(&w.os),
            Constraints {
                uses: Uses::Once,
                max_d: 0,
                nbf: x + 90,
                exp: NOW + 1_000,
                ..base()
            },
        )
        .unwrap();
    // x = start + 30: the first single-use link starts at the boundary, so accepted (the tip starts later).
    let mut a = MemorySpentSet::new(8, x - 30);
    assert!(allowed(&present(&w, &tip, &w.os, &mut a, 1, NOW, None)));
    // x = start + 29: refused, although the tip alone (x + 90) would be far beyond the boundary.
    let mut b = MemorySpentSet::new(8, x - 29);
    assert_eq!(present(&w, &tip, &w.os, &mut b, 1, NOW, None), replayed());
    // The same family spent through any of its members is one use.
    assert_eq!(present(&w, &block, &w.os, &mut a, 2, NOW, None), replayed());
}

#[test]
fn a_single_use_root_is_held_to_its_own_start_not_to_its_delegations() {
    let w = world();
    // A single-use root starting at X, and a delegation of it starting 90 seconds later (single use is inherited).
    let x = NOW - 100;
    let root = w
        .mint(
            27,
            TokenKind::Grant,
            &w.os,
            Constraints {
                uses: Uses::Once,
                max_d: 1,
                nbf: x,
                ..base()
            },
        )
        .unwrap();
    let child = root
        .attenuate(
            &w.os,
            root.tip().subject.clone(),
            pk(&w.os),
            Constraints {
                uses: Uses::Once,
                max_d: 0,
                nbf: x + 90,
                ..base()
            },
        )
        .unwrap();
    // X = start + 30: accepted, whichever member is presented.
    let mut a = MemorySpentSet::new(8, x - 30);
    assert!(allowed(&present(&w, &child, &w.os, &mut a, 1, NOW, None)));
    let mut b = MemorySpentSet::new(8, x - 30);
    assert!(allowed(&present(&w, &root, &w.os, &mut b, 1, NOW, None)));
    // X = start + 29: refused, although the delegation alone starts far beyond the boundary.
    let mut c = MemorySpentSet::new(8, x - 29);
    assert_eq!(present(&w, &child, &w.os, &mut c, 1, NOW, None), replayed());
    assert_eq!(present(&w, &root, &w.os, &mut c, 1, NOW, None), replayed());
}

#[test]
fn a_consent_minted_after_the_start_is_accepted_at_once_and_once_only() {
    let w = world();
    let device = p(&w.realm, PrincipalKind::Device, "device-a");
    let issuer = CapabilityToken::mint_root(
        &w.steward,
        &w.cert,
        TokenKind::ConsentIssuer,
        [60; 16],
        device.clone(),
        pk(&w.os),
        Constraints {
            res: vec![res("/kit/benixos/inference")],
            ops: ops(&[Op::Fix]),
            max_d: 1,
            ..base()
        },
    )
    .unwrap();
    let act = ActDigest::compute(Namespace::Kit, b"gpu-visible on inference");
    let consent = |nbf: u64| {
        issuer
            .consent(
                &w.os,
                enforcer(&w.realm),
                act,
                Presence::SecureUi,
                nbf,
                nbf + 120,
            )
            .unwrap()
    };
    let run = |t: &CapabilityToken, spent: &mut dyn SpentSet, nonce: u8| {
        let mut r = ActionRequest::new(
            device.clone(),
            res("/kit/benixos/inference/doctor/gpu-visible"),
            Op::Fix,
            Locality::Device,
            0,
            enforcer(&w.realm),
            [5; 32],
        );
        r.act = Some(act);
        let proof = PopProof::sign(
            &w.os,
            t.chain_id(),
            r.aud.clone(),
            r.request_digest,
            [nonce; 16],
            NOW,
        );
        let policy = RevocationPolicy::Floor {
            floor: &w.floor,
            reach: Reach::AtHome,
        };
        let ctx = VerifyContext::new(&w.anchors, policy, NOW);
        verify_audited(&ctx, &t.to_cbor(), &r, Possession::Pop(&proof), spent).1
    };
    // The set started 100 seconds ago and the consent a minute ago: no waiting.
    let t = consent(NOW - 60);
    let mut spent = MemorySpentSet::new(8, NOW - 100);
    assert!(allowed(&run(&t, &mut spent, 1)));
    assert_eq!(
        run(&t, &mut spent, 2),
        replayed(),
        "and a second use is not"
    );
    // Boundary: the consent starts at start + 30 (accepted), start + 29 (refused).
    let mut at = MemorySpentSet::new(8, NOW - 90);
    assert!(allowed(&run(&t, &mut at, 1)));
    let mut inside = MemorySpentSet::new(8, NOW - 89);
    assert_eq!(run(&t, &mut inside, 1), replayed());
    assert!(inside.is_empty());
    // The set is built the moment the request arrives: refused.
    let mut now = MemorySpentSet::new(8, NOW);
    assert_eq!(run(&t, &mut now, 1), replayed());
}

#[test]
fn a_set_that_persists_what_it_remembers_has_no_gap() {
    let w = world();
    let t = once(&w, 25, NOW - 100, NOW + 86_400);
    assert_eq!(
        Persisted(MemorySpentSet::new(8, NOW)).remembers_since(),
        None
    );
    // Built this very second, and still accepts an old single-use grant -- once.
    let mut persisted = Persisted(MemorySpentSet::new(8, NOW));
    assert!(allowed(&present(
        &w,
        &t,
        &w.os,
        &mut persisted,
        1,
        NOW,
        None
    )));
    assert_eq!(
        present(&w, &t, &w.os, &mut persisted, 2, NOW + 1, None),
        replayed()
    );
}

#[test]
fn an_in_memory_set_says_when_it_began_remembering() {
    assert_eq!(MemorySpentSet::new(1, 41).remembers_since(), Some(41));
    assert_eq!(MemorySpentSet::new(1, 0).remembers_since(), Some(0));
}

#[test]
fn a_many_use_token_has_no_single_use_link_to_wait_for() {
    let w = world();
    // Presented with a proof made after the set began plus the skew: nothing to wait for.
    let mut spent = MemorySpentSet::new(8, NOW - 30);
    let got = present(&w, &w.token, &w.os, &mut spent, 1, NOW, None);
    assert!(allowed(&got), "{got:?}");
}

#[test]
fn a_proof_seen_before_a_restart_is_not_accepted_again_after_it() {
    let w = world();
    let t = &w.token;
    // A proof made at NOW + 30 is accepted from NOW to NOW + 60, and spends its nonce.
    let mut before = MemorySpentSet::new(64, 0);
    assert!(allowed(&present_proof_at(
        &w,
        t,
        &w.os,
        &mut before,
        9,
        NOW,
        NOW + 30,
        None
    )));
    assert_eq!(
        present_proof_at(&w, t, &w.os, &mut before, 9, NOW + 1, NOW + 30, None),
        pop_refused()
    );
    // The enforcer restarts at NOW + 20 and forgets the nonce. The proof is still inside the skew of the new clock,
    // but it was made before the set began plus the skew: refused, for as long as it could be presented.
    for at in [NOW + 20, NOW + 30, NOW + 59, NOW + 60] {
        let mut after = MemorySpentSet::new(64, NOW + 20);
        assert_eq!(
            present_proof_at(&w, t, &w.os, &mut after, 9, at, NOW + 30, None),
            pop_refused(),
            "at {at}"
        );
        assert!(after.is_empty(), "a refused attempt remembers nothing");
    }
}

#[test]
fn the_proof_boundary_is_ts_against_start_plus_30_whatever_skew_the_verifier_uses() {
    let w = world();
    let start = NOW - 30;
    for skew in [0u64, 1, 7, 29, 30, 1000] {
        for (offset, ok) in [(-2i64, false), (-1, false), (0, true), (1, true), (2, true)] {
            let ts = (NOW as i64 + offset) as u64;
            let mut spent = MemorySpentSet::new(8, start);
            let got = present_proof_at(&w, &w.token, &w.os, &mut spent, 1, ts, ts, Some(skew));
            assert_eq!(
                allowed(&got),
                ok,
                "skew {skew}, ts = start + 30 {offset:+}: {got:?}"
            );
            if ok {
                assert_eq!(spent.len(), 1, "the nonce is remembered");
            } else {
                assert_eq!(got, pop_refused());
                assert!(spent.is_empty());
            }
        }
    }
}

#[test]
fn a_proof_made_in_the_past_or_the_future_of_the_verifier_is_held_to_the_same_rule() {
    let w = world();
    // The set began at NOW - 50: proofs from NOW - 20 on are fine, even though the clock reads NOW.
    let mut a = MemorySpentSet::new(8, NOW - 50);
    assert!(allowed(&present_proof_at(
        &w,
        &w.token,
        &w.os,
        &mut a,
        1,
        NOW,
        NOW - 20,
        None
    )));
    let mut b = MemorySpentSet::new(8, NOW - 49);
    assert_eq!(
        present_proof_at(&w, &w.token, &w.os, &mut b, 1, NOW, NOW - 20, None),
        pop_refused()
    );
    // And a proof from the verifier's future, up to the skew.
    let mut c = MemorySpentSet::new(8, NOW - 20);
    assert!(allowed(&present_proof_at(
        &w,
        &w.token,
        &w.os,
        &mut c,
        1,
        NOW,
        NOW + 10,
        None
    )));
    let mut d = MemorySpentSet::new(8, NOW - 19);
    assert_eq!(
        present_proof_at(&w, &w.token, &w.os, &mut d, 1, NOW, NOW + 10, None),
        pop_refused()
    );
}

#[test]
fn a_set_that_persists_what_it_remembers_accepts_a_fresh_proof_once() {
    let w = world();
    let mut persisted = Persisted(MemorySpentSet::new(8, NOW));
    assert!(allowed(&present(
        &w,
        &w.token,
        &w.os,
        &mut persisted,
        1,
        NOW,
        None
    )));
    assert_eq!(
        present(&w, &w.token, &w.os, &mut persisted, 1, NOW, None),
        pop_refused(),
        "the nonce is still spent"
    );
}

#[test]
fn a_channel_binding_has_no_nonce_and_is_not_held_up() {
    let w = world();
    let t = &w.token;
    let r = ActionRequest::new(
        t.tip().subject.clone(),
        res(NOTES),
        Op::Read,
        Locality::Device,
        0,
        enforcer(&w.realm),
        [5; 32],
    );
    let channel = [0x44; 32];
    let proof = ChannelProof::sign(&w.os, t.chain_id(), r.aud.clone(), channel);
    let binding = ChannelBinding::new(proof, common::channel(channel));
    let policy = RevocationPolicy::Floor {
        floor: &w.floor,
        reach: Reach::AtHome,
    };
    let ctx = VerifyContext::new(&w.anchors, policy, NOW);
    // A set built a second ago.
    let mut spent = MemorySpentSet::new(8, NOW - 1);
    let got = verify_audited(
        &ctx,
        &t.to_cbor(),
        &r,
        Possession::Channel(&binding),
        &mut spent,
    )
    .1;
    assert!(allowed(&got), "{got:?}");
    assert!(spent.is_empty());
}

#[test]
fn when_both_rules_refuse_the_single_use_one_speaks_and_each_stands_alone() {
    let w = world();
    // A single-use grant starting at NOW + 20, on a set that began at NOW - 10: start + skew = NOW + 20.
    let t = once(&w, 26, NOW + 20, NOW + 3_000);
    let start = NOW - 10;
    // The token passes its rule (nbf = start + skew); a proof made at NOW + 10 does not (ts < start + skew).
    let mut a = MemorySpentSet::new(8, start);
    assert_eq!(
        present_proof_at(&w, &t, &w.os, &mut a, 1, NOW, NOW + 10, None),
        pop_refused()
    );
    assert!(a.is_empty(), "nothing is used up");
    // A proof made at NOW + 20 does, and the grant is spent by it.
    assert!(allowed(&present_proof_at(
        &w,
        &t,
        &w.os,
        &mut a,
        1,
        NOW,
        NOW + 20,
        None
    )));
    // Both refused: the single-use rule is the one reported.
    let mut b = MemorySpentSet::new(8, NOW);
    assert_eq!(
        present_proof_at(&w, &t, &w.os, &mut b, 1, NOW, NOW + 10, None),
        replayed()
    );
    assert!(b.is_empty());
}
