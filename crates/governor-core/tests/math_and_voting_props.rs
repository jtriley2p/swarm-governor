//! Unit tests and property-based tests for exact math, RFC 8949 Canonical CBOR,
//! and the exact integer-weighted `VotingEngine`.

use std::collections::BTreeMap;

use governor_core::*;
use proptest::prelude::*;

#[test]
fn weight_decimal_parsing_and_formatting() {
    assert_eq!(Weight::parse_decimal("0").unwrap(), Weight::ZERO);
    assert_eq!(Weight::parse_decimal("1").unwrap(), Weight::ONE);
    assert_eq!(Weight::parse_decimal("1.0").unwrap(), Weight::ONE);
    assert_eq!(Weight::parse_decimal("1.5").unwrap(), Weight(1_500_000));
    assert_eq!(
        Weight::parse_decimal("10.000001").unwrap(),
        Weight(10_000_001)
    );
    assert_eq!(Weight(1_500_000).to_string(), "1.5");
    assert_eq!(Weight(10_000_000).to_string(), "10");

    assert!(Weight::parse_decimal("-1").is_err());
    assert!(Weight::parse_decimal("+1").is_err());
    assert!(Weight::parse_decimal("1.0000001").is_err()); // > 6 decimals
    assert!(Weight::parse_decimal("1.").is_err());
    assert!(Weight::parse_decimal(".5").is_err());
    assert!(Weight::parse_decimal("NaN").is_err());
}

#[test]
fn ratio_parsing_gcd_and_exact_boundaries() {
    assert_eq!(Ratio::parse("0.6").unwrap(), Ratio::new(3, 5).unwrap());
    assert_eq!(Ratio::parse("0.8").unwrap(), Ratio::new(4, 5).unwrap());
    assert_eq!(Ratio::parse("4/6").unwrap(), Ratio::new(2, 3).unwrap());
    assert_eq!(Ratio::parse("0/5").unwrap(), Ratio::ZERO);
    assert_eq!(Ratio::parse("1").unwrap(), Ratio::ONE);
    assert_eq!(Ratio::parse("5/7").unwrap(), Ratio::new(5, 7).unwrap());
    assert!(Ratio::parse("6/5").is_err());
    assert!(Ratio::parse("1/0").is_err());
    assert!(Ratio::parse("-1/2").is_err());

    // Enshrined tie-breaking: 1/2 is STRICT (ties fail), supermajority (> 1/2) is INCLUSIVE.
    assert!(!Ratio::HALF.relative_threshold_met(5, 5).unwrap());
    assert!(Ratio::HALF.relative_threshold_met(6, 5).unwrap());
    assert!(!Ratio::HALF.absolute_threshold_met(5, 10).unwrap());
    assert!(Ratio::HALF.absolute_threshold_met(6, 10).unwrap());

    // Exact repeating / binary-non-terminating fractions (IEEE-754 traps):
    let three_fifths = Ratio::new(3, 5).unwrap();
    assert!(three_fifths.relative_threshold_met(3, 2).unwrap());
    assert!(
        !three_fifths
            .relative_threshold_met(2_999_999, 2_000_001)
            .unwrap()
    );

    let four_fifths = Ratio::new(4, 5).unwrap();
    assert!(
        four_fifths
            .absolute_threshold_met(4_000_000, 5_000_000)
            .unwrap()
    );
    assert!(
        !four_fifths
            .absolute_threshold_met(3_999_999, 5_000_000)
            .unwrap()
    );

    let two_thirds = Ratio::new(2, 3).unwrap();
    assert!(two_thirds.relative_threshold_met(2, 1).unwrap());
    assert!(
        !two_thirds
            .relative_threshold_met(1_999_999, 1_000_001)
            .unwrap()
    );

    let five_sevenths = Ratio::new(5, 7).unwrap();
    assert!(five_sevenths.relative_threshold_met(5, 2).unwrap());
    assert!(!five_sevenths.relative_threshold_met(4, 3).unwrap());
}

#[test]
fn canonical_cbor_sorts_keys_rfc8949_and_forbids_floats() {
    // RFC 8949 §4.2.1: shorter encoded text key sorts BEFORE longer encoded text key,
    // even when lexicographically larger ("z" < "aa" because 0x61 'z' < 0x62 'a' 'a').
    let mut map1 = BTreeMap::new();
    map1.insert("aa".to_string(), 1u64);
    map1.insert("z".to_string(), 2u64);

    let bytes = to_canonical_cbor(&map1).unwrap();
    let z_pos = bytes.windows(1).position(|w| w == b"z").unwrap();
    let aa_pos = bytes.windows(2).position(|w| w == b"aa").unwrap();
    assert!(
        z_pos < aa_pos,
        "RFC 8949 length-first CBOR map key order violated"
    );

    let decoded: BTreeMap<String, u64> = from_canonical_cbor(&bytes).unwrap();
    assert_eq!(decoded, map1);

    // Floats are strictly rejected.
    assert_eq!(
        to_canonical_cbor(&1.5f64),
        Err(GovernorError::FloatForbidden)
    );
    assert_eq!(
        to_canonical_cbor(&f64::NAN),
        Err(GovernorError::FloatForbidden)
    );
}

#[test]
fn abstain_and_stand_aside_count_toward_quorum() {
    let leaf = LeafPolicy::group(
        "g",
        VotingRule::RelativeMajority {
            threshold: Ratio::HALF,
            quorum: Some(Ratio::new(3, 5).unwrap()),
        },
    );
    let mut tally = TallyScore::new(5 * Weight::ONE.as_u128());
    // 1 Approve + 2 Abstain => cast = 3/5 (meets quorum!), approve=1 > reject=0 => Passed at expiry.
    tally
        .record_ballot(&leaf, BallotChoice::Approve, Weight::ONE)
        .unwrap();
    tally
        .record_ballot(&leaf, BallotChoice::Abstain, Weight::ONE)
        .unwrap();
    tally
        .record_ballot(&leaf, BallotChoice::Abstain, Weight::ONE)
        .unwrap();
    assert_eq!(tally.cast_weight, 3 * Weight::ONE.as_u128());
    assert_eq!(tally.approve_weight, Weight::ONE.as_u128());
    assert_eq!(tally.reject_weight, 0);
    assert_eq!(
        evaluate_leaf(&leaf, &tally, Ratio::HALF, true, true).unwrap(),
        PolicyOutcome::Passed
    );

    // All Abstain meets quorum but approve + reject == 0 => Failed(ThresholdNotMet).
    let mut all_abstain = TallyScore::new(3 * Weight::ONE.as_u128());
    for _ in 0..3 {
        all_abstain
            .record_ballot(&leaf, BallotChoice::Abstain, Weight::ONE)
            .unwrap();
    }
    assert_eq!(
        evaluate_leaf(&leaf, &all_abstain, Ratio::HALF, true, true).unwrap(),
        PolicyOutcome::Failed {
            reason: FailureReason::ThresholdNotMet,
            block_driven: false
        }
    );

    // Consensus: StandAside counts toward quorum while min_support checks approve / eligible.
    let cons = LeafPolicy::group(
        "g",
        VotingRule::Consensus {
            quorum: Some(Ratio::new(4, 5).unwrap()),
            min_support: Ratio::new(2, 5).unwrap(),
        },
    );
    let mut ct = TallyScore::new(5 * Weight::ONE.as_u128());
    ct.record_ballot(&cons, BallotChoice::Support, Weight::ONE)
        .unwrap();
    ct.record_ballot(&cons, BallotChoice::Support, Weight::ONE)
        .unwrap();
    ct.record_ballot(&cons, BallotChoice::StandAside, Weight::ONE)
        .unwrap();
    ct.record_ballot(&cons, BallotChoice::StandAside, Weight::ONE)
        .unwrap();
    // 4/5 cast with 1 uncast: pass-side early finalize MUST stay Pending while uncast > 0!
    assert_eq!(
        evaluate_leaf(&cons, &ct, Ratio::HALF, true, false).unwrap(),
        PolicyOutcome::Pending
    );
    // At expiry: quorum 4/5 met, min_support 2/5 met, block_count == 0 => Passed.
    assert_eq!(
        evaluate_leaf(&cons, &ct, Ratio::HALF, true, true).unwrap(),
        PolicyOutcome::Passed
    );
    // If the 5th voter also casts StandAside (uncast == 0), pass-side early finalize triggers!
    ct.record_ballot(&cons, BallotChoice::StandAside, Weight::ONE)
        .unwrap();
    assert_eq!(
        evaluate_leaf(&cons, &ct, Ratio::HALF, true, false).unwrap(),
        PolicyOutcome::Passed
    );
}

#[test]
fn sociocracy_lazy_consensus_and_block_precedence() {
    let soc = LeafPolicy::group("pod", VotingRule::Sociocracy { quorum: None });
    let tally = TallyScore::new(5 * Weight::ONE.as_u128());
    // While uncast > 0 and not expired: MUST stay Pending!
    assert_eq!(
        evaluate_leaf(&soc, &tally, Ratio::HALF, true, false).unwrap(),
        PolicyOutcome::Pending
    );
    // On expiry with 0 ballots cast and block_count == 0: MUST Pass!
    assert_eq!(
        evaluate_leaf(&soc, &tally, Ratio::HALF, true, true).unwrap(),
        PolicyOutcome::Passed
    );

    // 1 ParamountObjection overrides everything (even with low quorum) and early-fails if enabled.
    let mut blocked = TallyScore::new(5 * Weight::ONE.as_u128());
    blocked
        .record_ballot(&soc, BallotChoice::ParamountObjection, Weight::ONE)
        .unwrap();
    assert_eq!(
        evaluate_leaf(&soc, &blocked, Ratio::HALF, true, false).unwrap(),
        PolicyOutcome::Failed {
            reason: FailureReason::ParamountObjection,
            block_driven: true,
        }
    );
    // With early_finalize = false, stays Pending until expiry so all objections can be gathered.
    assert_eq!(
        evaluate_leaf(&soc, &blocked, Ratio::HALF, false, false).unwrap(),
        PolicyOutcome::Pending
    );
    assert_eq!(
        evaluate_leaf(&soc, &blocked, Ratio::HALF, false, true).unwrap(),
        PolicyOutcome::Failed {
            reason: FailureReason::ParamountObjection,
            block_driven: true,
        }
    );

    // Consensus Block precedence over NoQuorum & InsufficientSupport.
    let cons = LeafPolicy::group(
        "pod",
        VotingRule::Consensus {
            quorum: Some(Ratio::new(4, 5).unwrap()),
            min_support: Ratio::new(3, 5).unwrap(),
        },
    );
    let mut cblocked = TallyScore::new(5 * Weight::ONE.as_u128());
    cblocked
        .record_ballot(&cons, BallotChoice::Block, Weight::ONE)
        .unwrap();
    assert_eq!(
        evaluate_leaf(&cons, &cblocked, Ratio::HALF, false, true).unwrap(),
        PolicyOutcome::Failed {
            reason: FailureReason::Block,
            block_driven: true,
        }
    );
}

#[test]
fn weighted_combine_boundary_clamping_and_strict_majority_tie_fail() {
    let leaf = || {
        Policy::Leaf(LeafPolicy::group(
            "g",
            VotingRule::Sociocracy { quorum: None },
        ))
    };
    let wc = Policy::WeightedCombine(vec![
        (leaf(), Weight::from_int(2).unwrap()),
        (leaf(), Weight::from_int(2).unwrap()),
        (leaf(), Weight::from_int(1).unwrap()),
    ]);

    // Tie: wc.0 Passed (2), wc.1 Failed(ParamountObjection) (2), wc.2 Pending (1).
    let mut outcomes = BTreeMap::new();
    outcomes.insert(SubPolicyId::new("wc.0"), PolicyOutcome::Passed);
    outcomes.insert(
        SubPolicyId::new("wc.1"),
        PolicyOutcome::Failed {
            reason: FailureReason::ParamountObjection,
            block_driven: true,
        },
    );
    outcomes.insert(SubPolicyId::new("wc.2"), PolicyOutcome::Pending);
    assert_eq!(
        evaluate_policy_tree(&wc, "", &outcomes, true, false).unwrap(),
        PolicyOutcome::Pending
    );

    // Boundary clamping: wc.2 passes => 3/5 > 1/2 => Passed despite wc.1 ParamountObjection!
    outcomes.insert(SubPolicyId::new("wc.2"), PolicyOutcome::Passed);
    assert_eq!(
        evaluate_policy_tree(&wc, "", &outcomes, true, false).unwrap(),
        PolicyOutcome::Passed
    );

    // Exact 50/50 tie MUST fail (strict `pass_weight * 2 > total_weight`).
    let tie_wc = Policy::WeightedCombine(vec![(leaf(), Weight::ONE), (leaf(), Weight::ONE)]);
    let mut tie_outcomes = BTreeMap::new();
    tie_outcomes.insert(SubPolicyId::new("wc.0"), PolicyOutcome::Passed);
    tie_outcomes.insert(
        SubPolicyId::new("wc.1"),
        PolicyOutcome::Failed {
            reason: FailureReason::ParamountObjection,
            block_driven: true,
        },
    );
    assert_eq!(
        evaluate_policy_tree(&tie_wc, "", &tie_outcomes, true, false).unwrap(),
        PolicyOutcome::Failed {
            reason: FailureReason::ParamountObjection,
            block_driven: true,
        }
    );
}

#[test]
fn policy_depth_limit_enforced() {
    let mut graph = OrgGraph::new();
    graph.groups.insert(
        GroupId::new("g"),
        GroupNode {
            kind: GroupKind::Pod,
            metadata: BTreeMap::new(),
        },
    );

    let leaf = Policy::Leaf(LeafPolicy::group(
        "g",
        VotingRule::RelativeMajority {
            threshold: Ratio::HALF,
            quorum: None,
        },
    ));
    // Depth 2: Sequential -> All -> Leaf (VALID)
    let depth2 = Policy::Sequential(vec![Policy::All(vec![leaf.clone()]), leaf.clone()]);
    assert!(depth2.validate(&graph).is_ok());

    // Depth 3: Sequential -> All -> Any -> Leaf (INVALID)
    let depth3 = Policy::Sequential(vec![Policy::All(vec![Policy::Any(vec![leaf])])]);
    assert!(matches!(
        depth3.validate(&graph),
        Err(GovernorError::InvalidPolicy(_))
    ));
}

proptest! {
    /// Strict permutation invariance: any ordering of the same ballots produces the exact same TallyScore & outcome.
    #[test]
    fn prop_permutation_invariance_relative_majority(
        ballots in prop::collection::vec(
            (1u64..=10_000_000u64, prop_oneof![
                Just(BallotChoice::Approve),
                Just(BallotChoice::Reject),
                Just(BallotChoice::Abstain),
            ]),
            1..20
        ),
        tau_idx in 0usize..4,
    ) {
        let thresholds = [
            Ratio::HALF,
            Ratio::new(3, 5).unwrap(),
            Ratio::new(2, 3).unwrap(),
            Ratio::new(5, 7).unwrap(),
        ];
        let leaf = LeafPolicy::group(
            "g",
            VotingRule::RelativeMajority {
                threshold: thresholds[tau_idx],
                quorum: Some(Ratio::HALF),
            },
        );
        let eligible: u128 = ballots.iter().map(|(w, _)| *w as u128).sum();

        let mut forward = TallyScore::new(eligible);
        for &(w, c) in &ballots {
            forward.record_ballot(&leaf, c, Weight(w)).unwrap();
        }
        let mut reversed = TallyScore::new(eligible);
        for &(w, c) in ballots.iter().rev() {
            reversed.record_ballot(&leaf, c, Weight(w)).unwrap();
        }
        prop_assert_eq!(forward, reversed);
        prop_assert_eq!(
            evaluate_leaf(&leaf, &forward, Ratio::HALF, false, true).unwrap(),
            evaluate_leaf(&leaf, &reversed, Ratio::HALF, false, true).unwrap()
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
        let leaf = LeafPolicy::group(
            "g",
            if is_abs {
                VotingRule::AbsoluteThreshold {
                    threshold: thresholds[tau_idx],
                }
            } else {
                VotingRule::RelativeMajority {
                    threshold: thresholds[tau_idx],
                    quorum: Some(Ratio::HALF),
                }
            },
        );

        let before = TallyScore {
            block_count: 0,
            approve_weight: approve,
            reject_weight: if is_abs { 0 } else { reject },
            cast_weight: approve + reject,
            eligible_weight: eligible,
        };
        let after = TallyScore {
            block_count: 0,
            approve_weight: approve + extra,
            reject_weight: if is_abs { 0 } else { reject },
            cast_weight: approve + reject + extra,
            eligible_weight: eligible,
        };

        let out_before = evaluate_leaf(&leaf, &before, Ratio::HALF, false, true).unwrap();
        let out_after = evaluate_leaf(&leaf, &after, Ratio::HALF, false, true).unwrap();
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
        let tally = TallyScore {
            block_count: 0,
            approve_weight: approve_voters * w,
            reject_weight: (voters - approve_voters) * w,
            cast_weight: voters * w,
            eligible_weight: voters * w,
        };
        let leaf = LeafPolicy::group(
            "g",
            VotingRule::RelativeMajority {
                threshold: Ratio::new(5, 7).unwrap(),
                quorum: Some(Ratio::new(2, 3).unwrap()),
            },
        );
        let res = evaluate_leaf(&leaf, &tally, Ratio::HALF, true, true);
        prop_assert!(res.is_ok());
    }
}
