//! Pure kernel unit tests for `governor-core` (zero dependency on `governor-std`).

use std::collections::BTreeMap;

use governor_core::*;

#[test]
fn weight_decimal_parsing_formatting_and_serde() {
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

    // Serde from CanonicalValue string and round-trip through Canonical CBOR.
    let w_from_str: Weight = CanonicalValue::String("2.5".into())
        .deserialize_into()
        .unwrap();
    assert_eq!(w_from_str, Weight(2_500_000));

    let cbor = to_canonical_cbor(&w_from_str).unwrap();
    let w_roundtrip: Weight = from_canonical_cbor(&cbor).unwrap();
    assert_eq!(w_roundtrip, w_from_str);

    // JSON float is strictly rejected.
    assert!(serde_json::from_str::<Weight>("1.5").is_err());
}

#[test]
fn ratio_parsing_gcd_exact_boundaries_and_serde() {
    assert_eq!(Ratio::parse("0.6").unwrap(), Ratio::new(3, 5).unwrap());
    assert_eq!(Ratio::parse("0.8").unwrap(), Ratio::new(4, 5).unwrap());
    assert_eq!(Ratio::parse("4/6").unwrap(), Ratio::new(2, 3).unwrap());
    assert_eq!(Ratio::parse("0/5").unwrap(), Ratio::ZERO);
    assert_eq!(Ratio::parse("1").unwrap(), Ratio::ONE);
    assert_eq!(Ratio::parse("5/7").unwrap(), Ratio::new(5, 7).unwrap());
    assert!(Ratio::parse("6/5").is_err());
    assert!(Ratio::parse("1/0").is_err());
    assert!(Ratio::parse("-1/2").is_err());

    // Serde from CanonicalValue strings, integers 0/1, and CBOR { num, den } roundtrip.
    let r_str: Ratio = CanonicalValue::String("2/3".into())
        .deserialize_into()
        .unwrap();
    assert_eq!(r_str, Ratio::new(2, 3).unwrap());
    let r_one: Ratio = CanonicalValue::Int(1).deserialize_into().unwrap();
    assert_eq!(r_one, Ratio::ONE);
    let r_zero: Ratio = CanonicalValue::Int(0).deserialize_into().unwrap();
    assert_eq!(r_zero, Ratio::ZERO);
    assert!(CanonicalValue::Int(2).deserialize_into::<Ratio>().is_err());
    assert!(serde_json::from_str::<Ratio>("0.5").is_err());

    let cbor = to_canonical_cbor(&r_str).unwrap();
    let r_rt: Ratio = from_canonical_cbor(&cbor).unwrap();
    assert_eq!(r_rt, r_str);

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
fn canonical_cbor_and_canonical_value_roundtrip_and_forbid_floats() {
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
    assert!(serde_json::from_str::<CanonicalValue>("1.25").is_err());

    // CanonicalValue rich AST roundtrips losslessly through Canonical CBOR.
    let mut nested = BTreeMap::new();
    nested.insert("null".into(), CanonicalValue::Null);
    nested.insert("flag".into(), CanonicalValue::Bool(true));
    nested.insert("neg".into(), CanonicalValue::Int(-42));
    nested.insert("big".into(), CanonicalValue::Int(i128::from(u64::MAX)));
    nested.insert("text".into(), CanonicalValue::String("hello".into()));
    nested.insert("raw".into(), CanonicalValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]));
    nested.insert(
        "arr".into(),
        CanonicalValue::Array(vec![
            CanonicalValue::Int(1),
            CanonicalValue::String("two".into()),
        ]),
    );
    let val = CanonicalValue::Map(nested);
    let cbor = val.to_cbor_bytes().unwrap();
    let decoded_val = CanonicalValue::from_cbor_bytes(cbor.as_slice()).unwrap();
    assert_eq!(decoded_val, val);
}

#[test]
fn weighted_combine_boundary_clamping_and_strict_majority_tie_fail() {
    let leaf = || Policy::Leaf(LeafPolicy::group("g", PluginSpec::empty("test.rule")));
    let wc = Policy::WeightedCombine(vec![
        (leaf(), Weight::from_int(2).unwrap()),
        (leaf(), Weight::from_int(2).unwrap()),
        (leaf(), Weight::from_int(1).unwrap()),
    ]);

    // Tie: wc.0 Passed (2), wc.1 Failed(paramount_objection) (2), wc.2 Pending (1).
    let mut outcomes = BTreeMap::new();
    outcomes.insert(SubPolicyId::new("wc.0"), PolicyOutcome::Passed);
    outcomes.insert(
        SubPolicyId::new("wc.1"),
        PolicyOutcome::Failed(FailureOutcome::blocking("paramount_objection")),
    );
    outcomes.insert(SubPolicyId::new("wc.2"), PolicyOutcome::Pending);
    assert_eq!(
        evaluate_policy_tree(&wc, "", &outcomes, true, false).unwrap(),
        PolicyOutcome::Pending
    );

    // Boundary clamping: wc.2 passes => 3/5 > 1/2 => Passed despite wc.1 block!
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
        PolicyOutcome::Failed(FailureOutcome::blocking("paramount_objection")),
    );
    assert_eq!(
        evaluate_policy_tree(&tie_wc, "", &tie_outcomes, true, false).unwrap(),
        PolicyOutcome::Failed(FailureOutcome::blocking("paramount_objection"))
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

    let leaf = Policy::Leaf(LeafPolicy::group("g", PluginSpec::empty("test.rule")));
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

#[test]
fn mock_signature_scheme_role_and_algorithm_binding() {
    use governor_core::crypto::MockSignatureScheme;

    let scheme = MockSignatureScheme::ecdsa_p384();
    assert!(scheme.supports_role(KeyRole::Agent));
    assert!(scheme.supports_role(KeyRole::HumanRoot));
    assert!(!MockSignatureScheme::ml_dsa_65().supports_role(KeyRole::HumanRoot));
    assert!(!MockSignatureScheme::slh_dsa().supports_role(KeyRole::Agent));

    let pk = MockSignatureScheme::ecdsa_p384_pubkey("agent-1");
    let mut cmd = SignedCommand {
        author: EventAuthor::Agent(AgentId::new("agent-1")),
        author_nonce: 1,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Escalate,
        payload: CanonicalBytes(to_canonical_cbor(&"payload").unwrap()),
        author_sig: Signature::empty("ecdsa-p384"),
    };
    MockSignatureScheme::sign_command(&mut cmd, &pk).unwrap();
    verify_signed_command(&cmd, &pk, &scheme).unwrap();

    // Algorithm mismatch is strictly rejected.
    let wrong_alg_pk = PublicKey::new("ml-dsa-65", pk.bytes.clone());
    assert_eq!(
        verify_signed_command(&cmd, &wrong_alg_pk, &scheme),
        Err(GovernorError::SignatureAlgorithmMismatch)
    );
    assert_eq!(
        verify_signed_command(&cmd, &pk, &MockSignatureScheme::ml_dsa_65()),
        Err(GovernorError::SignatureAlgorithmMismatch)
    );
}
