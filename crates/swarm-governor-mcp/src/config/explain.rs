//! Static analysis of a validated action. No state, key material, or sortition seed is needed.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use swarm_governor_core::{
    ActionSpec, ActionType, AgentId, BallotInput, BallotValue, BallotVisibility, CanonicalValue,
    Constitution, EvalContext, GovernorEngine, LeafPolicy, ParamType, PayloadCaps, PluginSpec,
    Policy, PolicyOutcome, Ratio, VoterExclusion, VoterTarget, Weight, WeightContext,
    format_scaled_u128, from_canonical_cbor,
};
use swarm_governor_std::actions::{
    ACTION_ESCALATE, ACTION_EXTERNAL_HANDLER, ACTION_REGISTER_AGENT, ACTION_SANCTION,
    ACTION_TYPED_KV, SanctionGenesisConfig, TypedKvActionConfig, TypedKvGenesisConfig,
    TypedKvKeyType,
};
use swarm_governor_std::voting::{
    AbsoluteThresholdConfig, ConsensusConfig, RULE_ABSOLUTE_THRESHOLD, RULE_CONSENSUS,
    RULE_RELATIVE_MAJORITY, RULE_SOCIOCRACY, RelativeMajorityConfig, SociocracyConfig,
    WeightedTally,
};

use crate::error::{McpError, McpResult};

struct Decision<'a> {
    engine: &'a GovernorEngine,
    constitution: &'a Constitution,
    spec: &'a ActionSpec,
    proposers: BTreeSet<AgentId>,
    exclude_proposer: bool,
    exclusions: Vec<String>,
    max_param_exclusions: usize,
}

struct Electorate {
    candidates: BTreeMap<AgentId, Weight>,
    // A best-case proposal at genesis. Other parameter choices may remove more voters.
    excluded: Option<AgentId>,
    possible_removals: usize,
    needed: usize,
}

impl Electorate {
    fn available(&self) -> usize {
        self.candidates.len() - usize::from(self.excluded.is_some())
    }
}

impl<'a> Decision<'a> {
    fn new(
        engine: &'a GovernorEngine,
        constitution: &'a Constitution,
        spec: &'a ActionSpec,
    ) -> Self {
        let proposers = constitution
            .swarm_graph_genesis
            .active_members_of_group(&spec.proposers);
        let mut exclusions = Vec::new();
        let mut fields = BTreeSet::new();
        for rule in &spec.exclude_voters {
            match rule {
                VoterExclusion::Proposer => exclusions.push("proposer".into()),
                // Registration rejects existing IDs, so the new agent cannot be a genesis voter.
                VoterExclusion::ParamField(name)
                    if spec.module.kind == ACTION_REGISTER_AGENT && name == "agent_id" =>
                {
                    exclusions.push("params.agent_id (new agent)".into());
                }
                VoterExclusion::ParamField(name) => {
                    fields.insert(name.as_str());
                    if spec.module.kind != ACTION_SANCTION || name != "target_agent" {
                        exclusions.push(format!("params.{name}"));
                    }
                }
            }
        }
        // Sanctions always exclude their target, even when the selector is omitted.
        // A field also named in exclude_voters still removes at most one target.
        if spec.module.kind == ACTION_SANCTION {
            exclusions.push("params.target_agent (required by std.sanction)".into());
            fields.insert("target_agent");
        }
        let max_param_exclusions = fields.into_iter().fold(0usize, |n, name| {
            n.saturating_add(match spec.params_schema[name].ty {
                ParamType::AgentIdList { max_items } => {
                    max_items.unwrap_or(constitution.payload_caps().max_list_items)
                }
                _ => 1,
            })
        });
        Self {
            engine,
            constitution,
            spec,
            proposers,
            exclude_proposer: spec.exclude_voters.contains(&VoterExclusion::Proposer),
            exclusions,
            max_param_exclusions,
        }
    }

    fn electorate(&self, leaf: &LeafPolicy) -> McpResult<Electorate> {
        let graph = &self.constitution.swarm_graph_genesis;
        let members = graph.active_members_of_group(leaf.target_group());
        let (candidates, needed) = match &leaf.target {
            VoterTarget::Sortition { k, .. } => (
                members.into_iter().map(|a| (a, Weight::ONE)).collect(),
                *k as usize,
            ),
            VoterTarget::Group(group) => {
                let ctx = WeightContext {
                    target_group: group,
                    action_scope: self.spec.scope.as_deref(),
                };
                let mut weights = self
                    .engine
                    .weight_resolver()
                    .resolve_weights(graph, &ctx, &members);
                if let Some(id) = weights.keys().find(|a| !members.contains(*a)) {
                    return Err(McpError::Config(format!(
                        "weight resolver returned ineligible voter `{id}` for group `{group}`"
                    )));
                }
                weights.retain(|_, w| *w > Weight::ZERO);
                (weights, 1)
            }
        };
        let can_remove_proposer =
            self.exclude_proposer && self.proposers.iter().any(|id| candidates.contains_key(id));
        let mut excluded = None;
        if self.exclude_proposer && self.proposers.iter().all(|id| candidates.contains_key(id)) {
            excluded = self.proposers.first().cloned();
        }
        // Other AgentId fields can name non-voters. A sanction target must be a
        // real, non-expelled agent, but can coincide with an excluded proposer.
        if self.spec.module.kind == ACTION_SANCTION
            && excluded.is_none()
            && graph
                .agents
                .iter()
                .all(|(id, a)| a.status.is_expelled() || candidates.contains_key(id))
        {
            excluded = candidates.keys().next().cloned();
        }
        let possible_removals = self
            .max_param_exclusions
            .saturating_add(usize::from(can_remove_proposer));
        Ok(Electorate {
            candidates,
            excluded,
            possible_removals,
            needed,
        })
    }

    fn stage(&self, out: &mut String, index: usize, policy: &Policy) -> McpResult<()> {
        let visibility = match self.constitution.resolved_visibility(self.spec) {
            BallotVisibility::Public => "public",
            BallotVisibility::TallyOnly => "tally_only",
            BallotVisibility::AuditorOnly => "auditor_only",
        };
        let early = if self.constitution.resolved_early_finalize(self.spec) {
            "enabled"
        } else {
            "disabled"
        };
        writeln!(
            out,
            "Stage {}  {}s  early finalization {early}  {visibility}",
            index + 1,
            self.constitution.resolved_ttl(self.spec)
        )
        .unwrap();
        if index > 0 {
            out.push_str("  Assuming earlier stages passed and membership is unchanged.\n");
        }
        self.policy(out, policy, "  ")
    }

    fn policy(&self, out: &mut String, policy: &Policy, indent: &str) -> McpResult<()> {
        match policy {
            Policy::Immediate => out.push_str("Immediate  no ballot\n"),
            Policy::Sequential(stages) => {
                out.push_str("Sequential  each stage must pass in order\n");
                for (i, child) in stages.iter().enumerate() {
                    self.stage(out, i, child)?;
                }
            }
            Policy::All(children) | Policy::Any(children) => {
                let requirement = if matches!(policy, Policy::All(_)) {
                    "All children must pass"
                } else {
                    "Any one child must pass"
                };
                writeln!(out, "{indent}{requirement}").unwrap();
                for child in children {
                    self.policy(out, child, &format!("{indent}  "))?;
                }
            }
            Policy::WeightedCombine(children) => {
                writeln!(
                    out,
                    "{indent}Weighted combine  passing weight must exceed half the total"
                )
                .unwrap();
                for (child, weight) in children {
                    writeln!(out, "{indent}  Child weight {weight}").unwrap();
                    self.policy(out, child, &format!("{indent}    "))?;
                }
            }
            Policy::Leaf(leaf) => self.leaf(out, leaf, indent)?,
        }
        Ok(())
    }

    fn leaf(&self, out: &mut String, leaf: &LeafPolicy, indent: &str) -> McpResult<()> {
        let mut voters = self.electorate(leaf)?;
        match &leaf.target {
            VoterTarget::Group(group) => {
                let people = voters
                    .candidates
                    .iter()
                    .map(|(id, w)| format!("{id} ({w})"));
                writeln!(out, "{indent}Voters in {group}  {}", list(people)).unwrap();
            }
            VoterTarget::Sortition { pool, k } => {
                writeln!(
                    out,
                    "{indent}Sortition pool {pool}  {}  {k} seats  replacement timeout {}s",
                    list(voters.candidates.keys()),
                    self.constitution.resolved_t_replace(self.spec)
                )
                .unwrap();
            }
        }
        writeln!(out, "{indent}Exclusions  {}", list(&self.exclusions)).unwrap();
        let ctx = EvalContext {
            default_quorum: self.constitution.default_quorum(),
            early_finalize: self.constitution.resolved_early_finalize(self.spec),
            is_expired: true,
        };
        let (description, choice) = describe_rule(&leaf.rule, ctx.default_quorum)?;
        writeln!(out, "{indent}Rule  {}  {description}", leaf.rule.kind).unwrap();
        if voters.available() < voters.needed {
            writeln!(
                out,
                "{indent}No electorate possible at genesis ({} available after exclusions, {} needed)",
                voters.available(), voters.needed
            ).unwrap();
            return Ok(());
        }
        if voters.possible_removals > 0 {
            if let Some(id) = voters.excluded {
                voters.candidates.remove(&id);
                writeln!(
                    out,
                    "{indent}Assuming exclusions remove only {id} from the pool"
                )
                .unwrap();
            } else {
                writeln!(out, "{indent}Assuming exclusions fall outside the pool").unwrap();
            }
        }
        let weights = if leaf.is_sortition() {
            writeln!(out, "{indent}Hypothetical equal-weight seats").unwrap();
            (1..=voters.needed)
                .map(|i| (AgentId::new(format!("seat-{i}")), Weight::ONE))
                .collect()
        } else {
            voters.candidates
        };
        if let Some(choice) = choice {
            let result = example(self.engine, &leaf.rule, &weights, choice, &ctx)?;
            writeln!(out, "{indent}Example  {result}").unwrap();
        } else {
            writeln!(out, "{indent}example unavailable").unwrap();
        }
        Ok(())
    }
}

fn list(items: impl IntoIterator<Item = impl ToString>) -> String {
    let text = items
        .into_iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if text.is_empty() { "none".into() } else { text }
}

// std.escalate rejects proposals before any ballot opens, regardless of policy.
fn disabled_reason(constitution: &Constitution, spec: &ActionSpec) -> Option<&'static str> {
    (spec.module.kind == ACTION_ESCALATE && !constitution.invariants.always_allow_human_escalation)
        .then_some("Escalation disabled because invariants.always_allow_human_escalation is false")
}

pub(super) fn warnings(
    engine: &GovernorEngine,
    constitution: &Constitution,
) -> McpResult<Vec<(String, String)>> {
    let mut result = Vec::new();
    for (name, spec) in &constitution.actions {
        if let Some(reason) = disabled_reason(constitution, spec) {
            result.push((
                format!("actions.{name}.module"),
                format!("W_ESCALATION_DISABLED {reason}"),
            ));
            continue;
        }
        let decision = Decision::new(engine, constitution, spec);
        if decision.proposers.is_empty() {
            result.push((
                format!("actions.{name}.proposers"),
                "W_EMPTY_PROPOSERS no active proposers at genesis".into(),
            ));
        }
        for item in spec.policy.collect_leaves("") {
            let voters = decision.electorate(item.leaf)?;
            let code = if item.leaf.is_sortition() {
                "W_JURY_SHORTAGE"
            } else {
                "W_EMPTY_ELECTORATE"
            };
            let condition = if voters.available() < voters.needed {
                "insufficient eligible voters"
            } else if voters
                .candidates
                .len()
                .saturating_sub(voters.possible_removals)
                < voters.needed
            {
                "possible shortage after exclusions"
            } else {
                continue;
            };
            result.push((
                format!("actions.{name}.policy"),
                format!(
                    "{code} {condition} at genesis for {} in {} ({} candidates, {} needed)",
                    item.id,
                    item.leaf.target_group(),
                    voters.candidates.len(),
                    voters.needed
                ),
            ));
        }
    }
    Ok(result)
}

fn describe_rule(rule: &PluginSpec, quorum: Ratio) -> McpResult<(String, Option<&'static str>)> {
    let cfg = rule.config.as_slice();
    let threshold = |r: Ratio| {
        let op = if r.is_half() { ">" } else { ">=" };
        format!("{op} {r}")
    };
    let (description, choice) = match rule.kind.as_str() {
        RULE_RELATIVE_MAJORITY => {
            let c: RelativeMajorityConfig = from_canonical_cbor(cfg)?;
            let quorum = c.quorum.unwrap_or(quorum);
            let threshold = threshold(c.threshold);
            (
                format!(
                    "quorum {quorum} of eligible weight, threshold {threshold} of decisive weight (approve + reject)"
                ),
                "approve",
            )
        }
        RULE_ABSOLUTE_THRESHOLD => {
            let c: AbsoluteThresholdConfig = from_canonical_cbor(cfg)?;
            let threshold = threshold(c.threshold);
            (
                format!("threshold {threshold} of eligible weight"),
                "approve",
            )
        }
        RULE_CONSENSUS => {
            let c: ConsensusConfig = from_canonical_cbor(cfg)?;
            let quorum = c.quorum.unwrap_or(quorum);
            let support = c.min_support;
            (
                format!(
                    "no blocks, quorum {quorum} and minimum support {support} of eligible weight"
                ),
                "support",
            )
        }
        RULE_SOCIOCRACY => {
            let c: SociocracyConfig = from_canonical_cbor(cfg)?;
            let quorum = c.quorum.unwrap_or(Ratio::ZERO);
            (
                format!("no paramount objections, quorum {quorum} of eligible weight"),
                "consent",
            )
        }
        _ => return Ok((String::new(), None)),
    };
    Ok((description, Some(choice)))
}

// Exercise the registered rule, including its actual expiry semantics. The decoded
// tally is used only to present exact weights, never to decide the result.
fn example(
    engine: &GovernorEngine,
    spec: &PluginSpec,
    weights: &BTreeMap<AgentId, Weight>,
    choice: &str,
    ctx: &EvalContext,
) -> McpResult<String> {
    let plugin = engine
        .voting_rule(&spec.kind)
        .ok_or_else(|| McpError::Config(format!("unknown rule {}", spec.kind)))?;
    let cfg = &spec.config;
    let mut tally = plugin.init_tally(cfg, weights)?;
    for (i, (voter, &weight)) in weights.iter().enumerate() {
        let tag = if choice == "approve" && i > 0 {
            "abstain"
        } else {
            choice
        };
        tally = plugin.record_ballot(
            cfg,
            &tally,
            &BallotInput {
                voter,
                weight,
                value: &BallotValue::choice(tag),
                reason: None,
            },
        )?;
    }
    let result = match plugin.evaluate(cfg, &tally, ctx)? {
        PolicyOutcome::Passed => "passes".into(),
        PolicyOutcome::Failed(reason) => format!("fails ({})", reason.code),
        PolicyOutcome::Pending => "pending".into(),
    };
    let t = WeightedTally::from_bytes(&tally)?;
    let cast = format_scaled_u128(t.cast_weight);
    let total = format_scaled_u128(t.eligible_weight);
    let positive = format_scaled_u128(t.approve_weight);
    let votes = if choice == "approve" {
        let denominator = if spec.kind == RULE_RELATIVE_MAJORITY {
            format!(
                "{} decisive",
                format_scaled_u128(t.approve_weight + t.reject_weight)
            )
        } else {
            format!("{total} eligible")
        };
        format!(
            "1 approve ({}), 0 reject, {} abstain  {positive}/{denominator} weight approved",
            weights.first_key_value().unwrap().0,
            weights.len() - 1
        )
    } else {
        format!(
            "{} {choice}  {positive}/{total} eligible weight",
            weights.len()
        )
    };
    Ok(format!(
        "{votes}  {cast}/{total} participated  {result} at close"
    ))
}

fn config_text(spec: &PluginSpec) -> McpResult<String> {
    let value = CanonicalValue::from_cbor_bytes(spec.config.as_slice())?;
    Ok(if value.is_null() {
        String::new()
    } else {
        serde_json::to_string(&value)?
    })
}

fn describe_module(
    out: &mut String,
    constitution: &Constitution,
    action: &ActionSpec,
) -> McpResult<()> {
    let config = &action.module;
    let genesis = constitution.module_genesis.get(&config.kind);
    match config.kind.as_str() {
        ACTION_TYPED_KV => {
            let cfg: TypedKvActionConfig = from_canonical_cbor(config.config.as_slice())?;
            let genesis =
                genesis.ok_or_else(|| McpError::Config("missing typed KV genesis".into()))?;
            let keys: TypedKvGenesisConfig = from_canonical_cbor(genesis.as_slice())?;
            let caps = constitution.payload_caps();
            for key in &cfg.allowed_keys {
                let ty = match keys.keys[key].ty {
                    TypedKvKeyType::U64 { min, max } => ParamType::U64 { min, max },
                    TypedKvKeyType::Bool => ParamType::Bool,
                    TypedKvKeyType::String { max_bytes } => ParamType::String { max_bytes },
                    TypedKvKeyType::StringList {
                        max_items,
                        max_item_bytes,
                    } => ParamType::StringList {
                        max_items,
                        max_item_bytes,
                    },
                };
                writeln!(out, "Key  {key}  {}", bounds(&ty, caps)).unwrap();
            }
            out.push_str("Both the key bounds and the parameter schema apply.\n");
        }
        ACTION_SANCTION => {
            let cfg: SanctionGenesisConfig = genesis
                .map(|bytes| from_canonical_cbor(bytes.as_slice()))
                .transpose()?
                .unwrap_or_default();
            writeln!(out, "Sanctions  {}", serde_json::to_string(&cfg)?).unwrap();
        }
        ACTION_ESCALATE => {
            let rate = constitution.escalation_rate_limit();
            writeln!(
                out,
                "Escalation  {} per {}s per proposer for immediate actions",
                rate.max_count, rate.window_secs
            )
            .unwrap();
        }
        ACTION_EXTERNAL_HANDLER => writeln!(
            out,
            "Handler  {}  dispatch bindings unchecked",
            config_text(config)?
        )
        .unwrap(),
        _ => writeln!(out, "Module settings  {}", config_text(config)?).unwrap(),
    }
    Ok(())
}

fn bounds(ty: &ParamType, caps: PayloadCaps) -> String {
    match ty {
        ParamType::U64 { min, max } => format!(
            "u64 {}..{}",
            min.unwrap_or_default(),
            max.unwrap_or(u64::MAX)
        ),
        ParamType::Bool => "bool".into(),
        ParamType::String { max_bytes } => format!(
            "string up to {} bytes",
            max_bytes.unwrap_or(caps.max_summary_bytes)
        ),
        ParamType::Bytes { max_bytes } => format!("bytes up to {}", max_bytes.unwrap_or(4096)),
        ParamType::StringList {
            max_items,
            max_item_bytes,
        } => format!(
            "string list up to {} items, {} bytes each",
            max_items.unwrap_or(caps.max_list_items),
            max_item_bytes.unwrap_or(caps.max_list_item_bytes)
        ),
        ParamType::AgentId => "AgentId".into(),
        ParamType::AgentIdList { max_items } => format!(
            "AgentId list up to {} items",
            max_items.unwrap_or(caps.max_list_items)
        ),
        ParamType::EvidenceRefList => {
            format!("evidence list up to {} references", caps.max_evidence_refs)
        }
        ParamType::Enum { variants } => format!("one of {variants:?}"),
    }
}

pub(super) fn render(
    engine: &GovernorEngine,
    constitution: &Constitution,
    action: &str,
) -> McpResult<String> {
    let spec = constitution
        .actions
        .get(&ActionType::new(action))
        .ok_or_else(|| McpError::Config(format!("unknown action `{action}`")))?;
    let mut out = format!(
        "{action}  {}  scope {}\n",
        spec.module.kind,
        spec.scope.as_deref().unwrap_or("none")
    );
    if let Some(reason) = disabled_reason(constitution, spec) {
        writeln!(out, "{reason}. No agent can propose this action.").unwrap();
        return Ok(out);
    }
    let decision = Decision::new(engine, constitution, spec);
    describe_module(&mut out, constitution, spec)?;
    for (name, param) in &spec.params_schema {
        let requirement = if param.required {
            "required"
        } else {
            "optional"
        };
        let description = match &param.ty {
            ParamType::U64 {
                min: None,
                max: None,
            } => "u64".into(),
            ty => bounds(ty, constitution.payload_caps()),
        };
        writeln!(out, "Parameter  {name}  {requirement}  {description}").unwrap();
    }
    writeln!(
        out,
        "Proposers in {}  {}",
        spec.proposers,
        list(&decision.proposers)
    )
    .unwrap();
    let guards = constitution.effective_guards(spec);
    if guards.is_empty() {
        out.push_str("Guards  none\n");
    }
    for guard in guards {
        writeln!(out, "Guard  {}  {}", guard.kind, config_text(&guard)?).unwrap();
    }
    out.push_str("Membership at genesis can change.\n");
    if !matches!(spec.policy, Policy::Immediate | Policy::Leaf(_)) {
        out.push_str("Each example applies only to its leaf.\n");
    }
    match &spec.policy {
        Policy::Immediate | Policy::Sequential(_) => decision.policy(&mut out, &spec.policy, "")?,
        policy => decision.stage(&mut out, 0, policy)?,
    }
    Ok(out)
}
