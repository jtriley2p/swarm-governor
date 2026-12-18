//! Unit tests and property-based tests for all four `swarm-governor-std` voting rule plugins:
//! - `std.relative_majority`
//! - `std.absolute_threshold`
//! - `std.consensus`
//! - `std.sociocracy`

use std::collections::BTreeMap;

use proptest::prelude::*;
use swarm_governor_core::*;
use swarm_governor_std::*;

fn make_weights(weights: &[u64]) -> BTreeMap<AgentId, Weight> {
    weights
        .iter()
        .enumerate()
        .map(|(i, &w)| (AgentId::new(format!("v{i}")), Weight(w)))
        .collect()
}

fn cast(
    rule: &dyn VotingRulePlugin,
    cfg: &CanonicalBytes,
    tally: &CanonicalBytes,
    voter_idx: usize,
    choice: &str,
    weight: Weight,
) -> CanonicalBytes {
    let voter = AgentId::new(format!("v{voter_idx}"));
    let value = BallotValue::choice(choice);
    rule.record_ballot(
        cfg,
        tally,
        &BallotInput {
            voter: &voter,
            weight,
            value: &value,
            reason: None,
        },
    )
    .unwrap()
}

#[test]
fn abstain_and_stand_aside_count_toward_quorum() {
    let rel_rule = RelativeMajorityRule;
    let rel_cfg = RelativeMajorityConfig::spec(Ratio::HALF, Some(Ratio::new(3, 5).unwrap()))
        .unwrap()
        .config;
    let weights = make_weights(&[Weight::SCALE; 5]);
    let mut tally = rel_rule.init_tally(&rel_cfg, &weights).unwrap();

    // 1 Approve + 2 Abstain => cast = 3/5 (meets quorum!), approve=1 > reject=0 => Passed at expiry.
    tally = cast(&rel_rule, &rel_cfg, &tally, 0, "approve", Weight::ONE);
    tally = cast(&rel_rule, &rel_cfg, &tally, 1, "abstain", Weight::ONE);
    tally = cast(&rel_rule, &rel_cfg, &tally, 2, "abstain", Weight::ONE);
    let decoded = WeightedTally::from_bytes(&tally).unwrap();
    assert_eq!(decoded.cast_weight, 3 * Weight::ONE.as_u128());
    assert_eq!(decoded.approve_weight, Weight::ONE.as_u128());
    assert_eq!(decoded.reject_weight, 0);
    let ctx_exp = EvalContext {
        default_quorum: Ratio::HALF,
        early_finalize: true,
        is_expired: true,
    };
    assert_eq!(
        rel_rule.evaluate(&rel_cfg, &tally, &ctx_exp).unwrap(),
        PolicyOutcome::Passed
    );

    // All Abstain meets quorum but approve + reject == 0 => Failed(threshold_not_met).
    let weights3 = make_weights(&[Weight::SCALE; 3]);
    let mut all_abstain = rel_rule.init_tally(&rel_cfg, &weights3).unwrap();
    for i in 0..3 {
        all_abstain = cast(&rel_rule, &rel_cfg, &all_abstain, i, "abstain", Weight::ONE);
    }
    assert_eq!(
        rel_rule.evaluate(&rel_cfg, &all_abstain, &ctx_exp).unwrap(),
        PolicyOutcome::Failed(FailureOutcome::non_blocking(FAILURE_THRESHOLD_NOT_MET))
    );

    // Consensus: StandAside counts toward quorum while min_support checks approve / eligible.
    let cons_rule = ConsensusRule;
    let cons_cfg =
        ConsensusConfig::spec(Some(Ratio::new(4, 5).unwrap()), Ratio::new(2, 5).unwrap())
            .unwrap()
            .config;
    let mut ct = cons_rule.init_tally(&cons_cfg, &weights).unwrap();
    ct = cast(&cons_rule, &cons_cfg, &ct, 0, "support", Weight::ONE);
    ct = cast(&cons_rule, &cons_cfg, &ct, 1, "support", Weight::ONE);
    ct = cast(&cons_rule, &cons_cfg, &ct, 2, "stand_aside", Weight::ONE);
    ct = cast(&cons_rule, &cons_cfg, &ct, 3, "stand_aside", Weight::ONE);

    let ctx_open = EvalContext {
        default_quorum: Ratio::HALF,
        early_finalize: true,
        is_expired: false,
    };
    // 4/5 cast with 1 uncast: pass-side early finalize MUST stay Pending while uncast > 0!
    assert_eq!(
        cons_rule.evaluate(&cons_cfg, &ct, &ctx_open).unwrap(),
        PolicyOutcome::Pending
    );
    // At expiry: quorum 4/5 met, min_support 2/5 met, block_count == 0 => Passed.
    assert_eq!(
        cons_rule.evaluate(&cons_cfg, &ct, &ctx_exp).unwrap(),
        PolicyOutcome::Passed
    );
    // If the 5th voter also casts StandAside (uncast == 0), pass-side early finalize triggers!
    ct = cast(&cons_rule, &cons_cfg, &ct, 4, "stand_aside", Weight::ONE);
    assert_eq!(
        cons_rule.evaluate(&cons_cfg, &ct, &ctx_open).unwrap(),
        PolicyOutcome::Passed
    );
}

#[test]
fn sociocracy_lazy_consensus_and_block_precedence() {
    let soc_rule = SociocracyRule;
    let soc_cfg = SociocracyConfig::spec(None).unwrap().config;
    let weights = make_weights(&[Weight::SCALE; 5]);
    let tally = soc_rule.init_tally(&soc_cfg, &weights).unwrap();

    let ctx_open = EvalContext {
        default_quorum: Ratio::HALF,
        early_finalize: true,
        is_expired: false,
    };
    let ctx_exp = EvalContext {
        default_quorum: Ratio::HALF,
        early_finalize: true,
        is_expired: true,
    };

    // While uncast > 0 and not expired: MUST stay Pending!
    assert_eq!(
        soc_rule.evaluate(&soc_cfg, &tally, &ctx_open).unwrap(),
        PolicyOutcome::Pending
    );
    // On expiry with 0 ballots cast and block_count == 0: MUST Pass!
    assert_eq!(
        soc_rule.evaluate(&soc_cfg, &tally, &ctx_exp).unwrap(),
        PolicyOutcome::Passed
    );

    // 1 ParamountObjection overrides everything (even with low quorum) and early-fails if enabled.
    let blocked = cast(
        &soc_rule,
        &soc_cfg,
        &tally,
        0,
        "paramount_objection",
        Weight::ONE,
    );
    assert_eq!(
        soc_rule.evaluate(&soc_cfg, &blocked, &ctx_open).unwrap(),
        PolicyOutcome::Failed(FailureOutcome::blocking(FAILURE_PARAMOUNT_OBJECTION))
    );
    assert!(
        !soc_rule
            .can_still_pass(&soc_cfg, &blocked, 4 * Weight::ONE.as_u128(), &ctx_open)
            .unwrap()
    );

    // With early_finalize = false, stays Pending until expiry so all objections can be gathered.
    let ctx_no_early_open = EvalContext {
        default_quorum: Ratio::HALF,
        early_finalize: false,
        is_expired: false,
    };
    let ctx_no_early_exp = EvalContext {
        default_quorum: Ratio::HALF,
        early_finalize: false,
        is_expired: true,
    };
    assert_eq!(
        soc_rule
            .evaluate(&soc_cfg, &blocked, &ctx_no_early_open)
            .unwrap(),
        PolicyOutcome::Pending
    );
    assert_eq!(
        soc_rule
            .evaluate(&soc_cfg, &blocked, &ctx_no_early_exp)
            .unwrap(),
        PolicyOutcome::Failed(FailureOutcome::blocking(FAILURE_PARAMOUNT_OBJECTION))
    );

    // Consensus Block precedence over NoQuorum & InsufficientSupport.
    let cons_rule = ConsensusRule;
    let cons_cfg =
        ConsensusConfig::spec(Some(Ratio::new(4, 5).unwrap()), Ratio::new(3, 5).unwrap())
            .unwrap()
            .config;
    let cinit = cons_rule.init_tally(&cons_cfg, &weights).unwrap();
    let cblocked = cast(&cons_rule, &cons_cfg, &cinit, 0, "block", Weight::ONE);
    assert_eq!(
        cons_rule
            .evaluate(&cons_cfg, &cblocked, &ctx_no_early_exp)
            .unwrap(),
        PolicyOutcome::Failed(FailureOutcome::blocking(FAILURE_BLOCK))
    );
}

#[test]
fn can_still_pass_and_summarize_tally_work_without_floats() {
    let rel_rule = RelativeMajorityRule;
    let cfg =
        RelativeMajorityConfig::spec(Ratio::new(2, 3).unwrap(), Some(Ratio::new(2, 3).unwrap()))
            .unwrap()
            .config;
    let weights = make_weights(&[Weight::SCALE; 3]);
    let mut tally = rel_rule.init_tally(&cfg, &weights).unwrap();
    tally = cast(&rel_rule, &cfg, &tally, 0, "reject", Weight::ONE);
    tally = cast(&rel_rule, &cfg, &tally, 1, "reject", Weight::ONE);

    let ctx = EvalContext {
        default_quorum: Ratio::HALF,
        early_finalize: true,
        is_expired: false,
    };
    // With 2/3 rejected, 1 remaining active voter cannot reach 2/3 approve.
    assert!(
        !rel_rule
            .can_still_pass(&cfg, &tally, Weight::ONE.as_u128(), &ctx)
            .unwrap()
    );

    let summary = rel_rule.summarize_tally(&cfg, &tally).unwrap();
    let map = summary.as_map().unwrap();
    assert_eq!(map["reject_weight"], CanonicalValue::String("2".into()));
    assert_eq!(map["eligible_weight"], CanonicalValue::String("3".into()));
    // Summary encodes to valid float-free canonical CBOR.
    let cbor = summary.to_cbor_bytes().unwrap();
    assert_eq!(
        CanonicalValue::from_cbor_bytes(cbor.as_slice()).unwrap(),
        summary
    );
}

proptest! {
    /// Strict permutation invariance + zero-float canonical CBOR across ALL 4 standard voting rules.
    #[test]
    fn prop_permutation_invariance_all_std_rules(
        rule_idx in 0usize..4,
        ballots in prop::collection::vec((1u64..=10_000_000u64, 0usize..3), 1..18),
        tau_idx in 0usize..4,
    ) {
        let thresholds = [
            Ratio::HALF,
            Ratio::new(3, 5).unwrap(),
            Ratio::new(2, 3).unwrap(),
            Ratio::new(5, 7).unwrap(),
        ];
        let (rule, cfg, choices): (&dyn VotingRulePlugin, CanonicalBytes, &[&str]) = match rule_idx {
            0 => (
                &RelativeMajorityRule,
                RelativeMajorityConfig::spec(thresholds[tau_idx], Some(Ratio::HALF)).unwrap().config,
                &["approve", "reject", "abstain"],
            ),
            1 => (
                &AbsoluteThresholdRule,
                AbsoluteThresholdConfig::spec(thresholds[tau_idx]).unwrap().config,
                &["approve", "reject", "abstain"],
            ),
            2 => (
                &ConsensusRule,
                ConsensusConfig::spec(Some(Ratio::HALF), Ratio::new(1, 3).unwrap()).unwrap().config,
                &["support", "stand_aside", "block"],
            ),
            _ => (
                &SociocracyRule,
                SociocracyConfig::spec(None).unwrap().config,
                &["consent", "paramount_objection", "consent"],
            ),
        };

        let weights: BTreeMap<AgentId, Weight> = ballots
            .iter()
            .enumerate()
            .map(|(i, (w, _))| (AgentId::new(format!("v{i}")), Weight(*w)))
            .collect();

        let mut forward = rule.init_tally(&cfg, &weights).unwrap();
        for (i, &(w, c_idx)) in ballots.iter().enumerate() {
            forward = cast(rule, &cfg, &forward, i, choices[c_idx], Weight(w));
        }
        let mut reversed = rule.init_tally(&cfg, &weights).unwrap();
        for (i, &(w, c_idx)) in ballots.iter().enumerate().rev() {
            reversed = cast(rule, &cfg, &reversed, i, choices[c_idx], Weight(w));
        }

        // Exact bytewise equality of canonical CBOR tally state regardless of ballot arrival order!
        prop_assert_eq!(&forward, &reversed);
        let ctx = EvalContext {
            default_quorum: Ratio::HALF,
            early_finalize: false,
            is_expired: true,
        };
        prop_assert_eq!(
            rule.evaluate(&cfg, &forward, &ctx).unwrap(),
            rule.evaluate(&cfg, &reversed, &ctx).unwrap()
        );
        // Zero-float canonical CBOR check on summary too.
        let summary = rule.summarize_tally(&cfg, &forward).unwrap();
        let summary_cbor = summary.to_cbor_bytes().unwrap();
        prop_assert_eq!(
            CanonicalValue::from_cbor_bytes(summary_cbor.as_slice()).unwrap(),
            summary
        );
    }

    /// Monotonicity: adding additional Approve weight never flips Passed -> Failed.
    #[test]
    fn prop_monotonicity_relative_and_absolute(
        approve in 0u128..1_000_000_000_000u128,
        reject in 0u128..1_000_000_000_000u128,
        extra in 1u128..1_000_000_000u128,
        is_abs in any::<bool>(),
        tau_idx in 0usize..4,
    ) {
        let thresholds = [
            Ratio::HALF,
            Ratio::new(3, 5).unwrap(),
            Ratio::new(2, 3).unwrap(),
            Ratio::new(5, 7).unwrap(),
        ];
        let eligible = approve + reject + extra;
        let (rule, cfg): (&dyn VotingRulePlugin, CanonicalBytes) = if is_abs {
            (
                &AbsoluteThresholdRule,
                AbsoluteThresholdConfig::spec(thresholds[tau_idx]).unwrap().config,
            )
        } else {
            (
                &RelativeMajorityRule,
                RelativeMajorityConfig::spec(thresholds[tau_idx], Some(Ratio::HALF)).unwrap().config,
            )
        };

        let before = WeightedTally {
            block_count: 0,
            approve_weight: approve,
            reject_weight: if is_abs { 0 } else { reject },
            cast_weight: approve + reject,
            eligible_weight: eligible,
        }
        .to_bytes()
        .unwrap();
        let after = WeightedTally {
            block_count: 0,
            approve_weight: approve + extra,
            reject_weight: if is_abs { 0 } else { reject },
            cast_weight: approve + reject + extra,
            eligible_weight: eligible,
        }
        .to_bytes()
        .unwrap();

        let ctx = EvalContext {
            default_quorum: Ratio::HALF,
            early_finalize: false,
            is_expired: true,
        };
        let out_before = rule.evaluate(&cfg, &before, &ctx).unwrap();
        let out_after = rule.evaluate(&cfg, &after, &ctx).unwrap();
        if out_before == PolicyOutcome::Passed {
            prop_assert_eq!(out_after, PolicyOutcome::Passed);
        }
    }

    /// Checked u128 overflow safety: large fixed-point sums never panic.
    #[test]
    fn prop_no_overflow_on_large_weights(
        voters in 1u128..10_000u128,
        approve_voters in 0u128..10_000u128,
    ) {
        let approve_voters = approve_voters.min(voters);
        let w = Weight::DEFAULT_MAX.as_u128();
        let tally = WeightedTally {
            block_count: 0,
            approve_weight: approve_voters * w,
            reject_weight: (voters - approve_voters) * w,
            cast_weight: voters * w,
            eligible_weight: voters * w,
        }
        .to_bytes()
        .unwrap();
        let cfg = RelativeMajorityConfig::spec(
            Ratio::new(5, 7).unwrap(),
            Some(Ratio::new(2, 3).unwrap()),
        )
        .unwrap()
        .config;
        let ctx = EvalContext {
            default_quorum: Ratio::HALF,
            early_finalize: true,
            is_expired: true,
        };
        let res = RelativeMajorityRule.evaluate(&cfg, &tally, &ctx);
        prop_assert!(res.is_ok());
    }
}
