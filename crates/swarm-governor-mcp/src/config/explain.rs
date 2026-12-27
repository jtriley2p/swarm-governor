//! Static analysis of a validated action. No state, key material, or sortition seed is needed.
use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::fmt::Write;
use std::rc::Rc;

use super::*;
use swarm_governor_core::{
    BallotInput, BallotValue, EvalContext, PolicyOutcome, VoterTarget, WeightContext,
    format_scaled_u128 as scaled, from_canonical_cbor,
};
use swarm_governor_std::{
    ACTION_ESCALATE, ACTION_EXTERNAL_HANDLER, ACTION_REGISTER_AGENT, ACTION_SANCTION,
    ACTION_TYPED_KV, AbsoluteThresholdConfig, ConsensusConfig, RULE_ABSOLUTE_THRESHOLD,
    RULE_CONSENSUS, RULE_RELATIVE_MAJORITY, RULE_SOCIOCRACY, RelativeMajorityConfig,
    SanctionGenesisConfig, SociocracyConfig, TypedKvActionConfig, TypedKvGenesisConfig,
    TypedKvKeyType, WeightedTally,
};

// Writing to a String is infallible.
macro_rules! line {
    ($out:expr, $($arg:tt)*) => { writeln!($out, $($arg)*).unwrap() };
}

type Weights = BTreeMap<AgentId, Weight>;

// A resolver may select or reweight voters based on the entire eligible set.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Pool<'a> {
    group: &'a GroupId,
    scope: Option<&'a str>,
    excluded: Option<AgentId>,
}

impl Pool<'_> {
    fn resolve(&self, action: &Action<'_>, active: &BTreeSet<AgentId>) -> McpResult<Weights> {
        let mut eligible = Cow::Borrowed(active);
        if let Some(id) = &self.excluded {
            eligible.to_mut().remove(id);
        }
        if eligible.is_empty() {
            return Ok(Weights::new());
        }
        let ctx = WeightContext {
            target_group: self.group,
            action_scope: self.scope,
        };
        let resolver = action.engine.weight_resolver();
        let mut weights = resolver.resolve_weights(&action.c.swarm_graph_genesis, &ctx, &eligible);
        if let Some(id) = weights.keys().find(|a| !eligible.contains(*a)) {
            return Err(McpError::Config(format!(
                "weight resolver returned ineligible voter `{id}` for group `{}`",
                self.group
            )));
        }
        weights.retain(|_, w| *w > Weight::ZERO);
        Ok(weights)
    }
}

#[derive(Default)]
struct Cache<'a> {
    members: BTreeMap<&'a GroupId, Rc<BTreeSet<AgentId>>>,
    pools: BTreeMap<Pool<'a>, Weights>,
}

struct Electorate<'a> {
    active: Rc<BTreeSet<AgentId>>,
    weights: Option<&'a Weights>,
    excluded: Option<AgentId>,
    possible_removals: usize,
    needed: usize,
    variable: bool,
}

impl Electorate<'_> {
    fn available(&self) -> usize {
        self.weights.map_or_else(
            || self.active.len() - usize::from(self.excluded.is_some()),
            Weights::len,
        )
    }

    fn impossible(&self) -> bool {
        // A different exclusion can change a custom resolver's entire result.
        let remaining = self.active.len() - usize::from(self.excluded.is_some());
        remaining < self.needed || (!self.variable && self.available() < self.needed)
    }
}

// Keep memory proportional to the graph, even with thousands of distinct scopes.
// Repeated policies normally share a small working set of groups and scopes.
fn cache_entry<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K) -> Entry<'_, K, V> {
    if map.len() >= 8 && !map.contains_key(&key) {
        map.clear();
    }
    map.entry(key)
}

impl<'a> Cache<'a> {
    fn members(&mut self, c: &Constitution, group: &'a GroupId) -> Rc<BTreeSet<AgentId>> {
        cache_entry(&mut self.members, group)
            .or_insert_with(|| Rc::new(c.swarm_graph_genesis.active_members_of_group(group)))
            .clone()
    }

    fn electorate(
        &mut self,
        action: &Action<'a>,
        leaf: &'a LeafPolicy,
    ) -> McpResult<Electorate<'_>> {
        let spec = action.spec;
        let graph = &action.c.swarm_graph_genesis;
        let group = leaf.target_group();
        let active = self.members(action.c, group);
        let proposers = self.members(action.c, &spec.proposers);
        let author = action.exclude_proposer;
        let possible = author && !proposers.is_disjoint(&active);
        let possible_removals = action.max_params.saturating_add(usize::from(possible));
        // A sanction can target the excluded proposer. Other fields can name non-voters.
        let mut excluded = proposers
            .first()
            .filter(|_| author && proposers.is_subset(&active));
        if excluded.is_none()
            && spec.module.kind == ACTION_SANCTION
            && graph
                .agents
                .iter()
                .all(|(id, a)| a.status.is_expelled() || active.contains(id))
        {
            excluded = active.first();
        }

        let (weights, needed) = match &leaf.target {
            VoterTarget::Sortition { k, .. } => (None, *k as usize),
            VoterTarget::Group(_) => {
                let scope = spec.scope.as_deref();
                let pool = Pool {
                    group,
                    scope,
                    excluded: excluded.cloned(),
                };
                let weights: &Weights = match cache_entry(&mut self.pools, pool) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        let weights = entry.key().resolve(action, &active)?;
                        entry.insert(weights)
                    }
                };
                (Some(weights), 1)
            }
        };
        Ok(Electorate {
            excluded: excluded.cloned(),
            active,
            weights,
            possible_removals,
            needed,
            variable: action.max_params > 0 || (possible && proposers.len() > 1),
        })
    }
}

struct Action<'a> {
    engine: &'a GovernorEngine,
    c: &'a Constitution,
    spec: &'a ActionSpec,
    exclusions: Vec<String>,
    max_params: usize,
    exclude_proposer: bool,
}

impl<'a> Action<'a> {
    fn new(engine: &'a GovernorEngine, c: &'a Constitution, spec: &'a ActionSpec) -> Self {
        let mut fields = BTreeSet::new();
        let mut exclusions = Vec::new();
        let kind = spec.module.kind.as_str();
        for rule in &spec.exclude_voters {
            use VoterExclusion::*;
            match (kind, rule) {
                (_, Proposer) => exclusions.push("proposer".into()),
                (ACTION_REGISTER_AGENT, ParamField(n)) if n == "agent_id" => {
                    // The new ID cannot already be a voter.
                    exclusions.push("params.agent_id (new agent)".into());
                }
                (ACTION_SANCTION, ParamField(n)) if n == "target_agent" => (),
                (_, ParamField(name)) => {
                    fields.insert(name);
                    exclusions.push(format!("params.{name}"));
                }
            }
        }
        // Sanctions always exclude their target, even without a selector.
        let sanction = kind == ACTION_SANCTION;
        if sanction {
            exclusions.push("params.target_agent (required by std.sanction)".into());
        }
        let limit = c.payload_caps().max_list_items;
        let max_params = fields.into_iter().fold(usize::from(sanction), |n, name| {
            n.saturating_add(match spec.params_schema[name].ty {
                ParamType::AgentIdList { max_items } => max_items.unwrap_or(limit),
                _ => 1,
            })
        });
        let exclude_proposer = spec.exclude_voters.contains(&VoterExclusion::Proposer);
        Self {
            engine,
            c,
            spec,
            exclusions,
            max_params,
            exclude_proposer,
        }
    }

    fn policy(
        &self,
        cache: &mut Cache<'a>,
        out: &mut String,
        policy: &'a Policy,
        indent: &str,
    ) -> McpResult<()> {
        let child_indent = format!("{indent}  ");
        match policy {
            Policy::All(children) | Policy::Any(children) => {
                let requirement = if matches!(policy, Policy::All(_)) {
                    "All children must pass"
                } else {
                    "Any one child must pass"
                };
                line!(out, "{indent}{requirement}");
                for child in children {
                    self.policy(cache, out, child, &child_indent)?;
                }
            }
            Policy::WeightedCombine(children) => {
                line!(
                    out,
                    "{indent}Weighted combine  passing weight must exceed half the total"
                );
                let nested = format!("{child_indent}  ");
                for (child, weight) in children {
                    line!(out, "{child_indent}Child weight {weight}");
                    self.policy(cache, out, child, &nested)?;
                }
            }
            Policy::Leaf(leaf) => self.leaf(cache, out, leaf, indent)?,
            Policy::Immediate | Policy::Sequential(_) => unreachable!("root-only policies"),
        }
        Ok(())
    }

    fn leaf(
        &self,
        cache: &mut Cache<'a>,
        out: &mut String,
        leaf: &'a LeafPolicy,
        indent: &str,
    ) -> McpResult<()> {
        let voters = cache.electorate(self, leaf)?;
        let group = leaf.target_group();
        if let Some(weights) = voters.weights {
            let people = weights.iter().map(|(id, w)| format!("{id} ({w})"));
            line!(out, "{indent}Voters in {group}  {}", list(people));
        } else {
            let timeout = self.c.resolved_t_replace(self.spec);
            line!(
                out,
                "{indent}Sortition pool {group}  {}  {} seats  replacement timeout {timeout}s",
                list(voters.active.iter()),
                voters.needed
            );
        }
        line!(out, "{indent}Exclusions  {}", list(&self.exclusions));
        let ctx = EvalContext {
            default_quorum: self.c.default_quorum(),
            early_finalize: self.c.resolved_early_finalize(self.spec),
            is_expired: true,
        };
        let (description, choice) = describe_rule(&leaf.rule, ctx.default_quorum)?;
        line!(out, "{indent}Rule  {}  {description}", leaf.rule.kind);
        let needed = voters.needed;
        let available = voters.available();
        if voters.impossible() {
            line!(
                out,
                "{indent}No electorate possible at genesis ({available} available after exclusions, {needed} needed)"
            );
            return Ok(());
        }
        if let Some(id) = voters.excluded {
            line!(
                out,
                "{indent}Assuming exclusions remove only {id} from the pool"
            );
        } else if voters.possible_removals > 0 {
            line!(out, "{indent}Assuming exclusions fall outside the pool");
        }
        if available < needed {
            line!(out, "{indent}No eligible voters under these assumptions");
            return Ok(());
        }
        let seats;
        let weights = if let Some(weights) = voters.weights {
            weights
        } else {
            line!(out, "{indent}Hypothetical equal-weight seats");
            seats = (1..=needed)
                .map(|i| (AgentId::new(format!("seat-{i}")), Weight::ONE))
                .collect();
            &seats
        };
        if let Some(choice) = choice {
            let result = example(self.engine, &leaf.rule, weights, choice, &ctx)?;
            line!(out, "{indent}Example  {result}");
        } else {
            line!(out, "{indent}example unavailable");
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
    c: &Constitution,
) -> McpResult<Vec<(String, String)>> {
    let mut result = Vec::new();
    let mut cache = Cache::default();
    for (name, spec) in &c.actions {
        let mut warn =
            |field: &str, message| result.push((format!("actions.{name}.{field}"), message));
        if let Some(reason) = disabled_reason(c, spec) {
            warn("module", format!("W_ESCALATION_DISABLED {reason}"));
            continue;
        }
        let decision = Action::new(engine, c, spec);
        if cache.members(c, &spec.proposers).is_empty() {
            warn(
                "proposers",
                "W_EMPTY_PROPOSERS no active proposers at genesis".into(),
            );
        }
        // Opening a stage requires every leaf to have voters, even under Any.
        for item in spec.policy.collect_leaves("") {
            let leaf = item.leaf;
            let voters = cache.electorate(&decision, leaf)?;
            let count = voters.active.len();
            let needed = voters.needed;
            let condition = if voters.impossible() {
                "insufficient eligible voters"
            } else if voters.available() < needed
                || count.saturating_sub(voters.possible_removals) < needed
            {
                "possible shortage after exclusions"
            } else {
                continue;
            };
            let code = match leaf.target {
                VoterTarget::Group(_) => "W_EMPTY_ELECTORATE",
                VoterTarget::Sortition { .. } => "W_JURY_SHORTAGE",
            };
            let group = leaf.target_group();
            let id = item.id;
            let message = format!(
                "{code} {condition} at genesis for {id} in {group} ({count} candidates, {needed} needed)"
            );
            warn("policy", message);
        }
    }
    Ok(result)
}

fn describe_rule(rule: &PluginSpec, quorum: Ratio) -> McpResult<(String, Option<&'static str>)> {
    let cfg = rule.config.as_slice();
    let threshold = |r: Ratio| format!("{} {r}", if r.is_half() { ">" } else { ">=" });
    let approve = |text| (text, Some("approve"));
    Ok(match rule.kind.as_str() {
        RULE_RELATIVE_MAJORITY => {
            let c: RelativeMajorityConfig = from_canonical_cbor(cfg)?;
            let quorum = c.quorum.unwrap_or(quorum);
            let threshold = threshold(c.threshold);
            approve(format!(
                "quorum {quorum} of eligible weight, threshold {threshold} of decisive weight (approve + reject)"
            ))
        }
        RULE_ABSOLUTE_THRESHOLD => {
            let c: AbsoluteThresholdConfig = from_canonical_cbor(cfg)?;
            let threshold = threshold(c.threshold);
            approve(format!("threshold {threshold} of eligible weight"))
        }
        RULE_CONSENSUS => {
            let c: ConsensusConfig = from_canonical_cbor(cfg)?;
            let quorum = c.quorum.unwrap_or(quorum);
            let support = c.min_support;
            let text = format!(
                "no blocks, quorum {quorum} and minimum support {support} of eligible weight"
            );
            (text, Some("support"))
        }
        RULE_SOCIOCRACY => {
            let c: SociocracyConfig = from_canonical_cbor(cfg)?;
            let quorum = c.quorum.unwrap_or(Ratio::ZERO);
            let text = format!("no paramount objections, quorum {quorum} of eligible weight");
            (text, Some("consent"))
        }
        _ => (String::new(), None),
    })
}

// Exercise the registered rule at expiry. Decode the tally only to display exact weights.
fn example(
    engine: &GovernorEngine,
    rule: &PluginSpec,
    weights: &Weights,
    choice: &str,
    ctx: &EvalContext,
) -> McpResult<String> {
    let plugin = engine
        .voting_rule(&rule.kind)
        .ok_or_else(|| McpError::Config(format!("unknown rule {}", rule.kind)))?;
    let cfg = &rule.config;
    let mut tally = plugin.init_tally(cfg, weights)?;
    let first = weights.first_key_value().unwrap().0;
    let positive = BallotValue::choice(choice);
    let abstain = BallotValue::choice("abstain");
    for (voter, &weight) in weights {
        let abstains = choice == "approve" && voter != first;
        let value = if abstains { &abstain } else { &positive };
        let ballot = BallotInput {
            voter,
            weight,
            value,
            reason: None,
        };
        tally = plugin.record_ballot(cfg, &tally, &ballot)?;
    }
    let result = match plugin.evaluate(cfg, &tally, ctx)? {
        PolicyOutcome::Passed => "passes".into(),
        PolicyOutcome::Failed(reason) => format!("fails ({})", reason.code),
        PolicyOutcome::Pending => "pending".into(),
    };
    let t = WeightedTally::from_bytes(&tally)?;
    let cast = scaled(t.cast_weight);
    let total = scaled(t.eligible_weight);
    let yes = scaled(t.approve_weight);
    let count = weights.len();
    let votes = if choice == "approve" {
        let denominator = if rule.kind == RULE_RELATIVE_MAJORITY {
            format!("{} decisive", scaled(t.approve_weight + t.reject_weight))
        } else {
            format!("{total} eligible")
        };
        let abstain = count - 1;
        format!(
            "1 approve ({first}), 0 reject, {abstain} abstain  {yes}/{denominator} weight approved"
        )
    } else {
        format!("{count} {choice}  {yes}/{total} eligible weight")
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

fn describe_module(out: &mut String, c: &Constitution, module: &PluginSpec) -> McpResult<()> {
    let genesis = c.module_genesis.get(&module.kind);
    match module.kind.as_str() {
        ACTION_TYPED_KV => {
            let cfg: TypedKvActionConfig = from_canonical_cbor(module.config.as_slice())?;
            let keys =
                genesis.ok_or_else(|| McpError::Config("missing typed KV genesis".into()))?;
            let keys: TypedKvGenesisConfig = from_canonical_cbor(keys.as_slice())?;
            for key in &cfg.allowed_keys {
                use TypedKvKeyType as Key;
                let ty = match keys.keys[key].ty {
                    Key::U64 { min, max } => ParamType::U64 { min, max },
                    Key::Bool => ParamType::Bool,
                    Key::String { max_bytes } => ParamType::String { max_bytes },
                    Key::StringList {
                        max_items,
                        max_item_bytes,
                    } => ParamType::StringList {
                        max_items,
                        max_item_bytes,
                    },
                };
                line!(out, "Key  {key}  {}", bounds(&ty, c.payload_caps()));
            }
            out.push_str("Both the key bounds and the parameter schema apply.\n");
        }
        ACTION_SANCTION => {
            let cfg: SanctionGenesisConfig = genesis
                .map(|bytes| from_canonical_cbor(bytes.as_slice()))
                .transpose()?
                .unwrap_or_default();
            line!(out, "Sanctions  {}", serde_json::to_string(&cfg)?);
        }
        ACTION_ESCALATE => {
            let rate = c.escalation_rate_limit();
            let limit = format!("{} per {}s", rate.max_count, rate.window_secs);
            line!(
                out,
                "Escalation  {limit} per proposer for immediate actions"
            );
        }
        ACTION_EXTERNAL_HANDLER => {
            let handler = config_text(module)?;
            line!(out, "Handler  {handler}  dispatch bindings unchecked");
        }
        _ => line!(out, "Module settings  {}", config_text(module)?),
    }
    Ok(())
}

fn bounds(ty: &ParamType, caps: PayloadCaps) -> String {
    use ParamType::*;
    match ty {
        U64 { min, max } => format!("u64 {}..{}", min.unwrap_or(0), max.unwrap_or(u64::MAX)),
        Bool => "bool".into(),
        String { max_bytes } => {
            let limit = max_bytes.unwrap_or(caps.max_summary_bytes);
            format!("string up to {limit} bytes")
        }
        Bytes { max_bytes } => format!("bytes up to {}", max_bytes.unwrap_or(4096)),
        StringList {
            max_items,
            max_item_bytes,
        } => {
            let items = max_items.unwrap_or(caps.max_list_items);
            let bytes = max_item_bytes.unwrap_or(caps.max_list_item_bytes);
            format!("string list up to {items} items, {bytes} bytes each")
        }
        AgentId => "AgentId".into(),
        AgentIdList { max_items } => {
            let items = max_items.unwrap_or(caps.max_list_items);
            format!("AgentId list up to {items} items")
        }
        EvidenceRefList => format!("evidence list up to {} references", caps.max_evidence_refs),
        Enum { variants } => format!("one of {variants:?}"),
    }
}

pub(super) fn render(engine: &GovernorEngine, c: &Constitution, action: &str) -> McpResult<String> {
    let spec = c
        .actions
        .get(&ActionType::new(action))
        .ok_or_else(|| McpError::Config(format!("unknown action `{action}`")))?;
    let scope = spec.scope.as_deref().unwrap_or("none");
    let mut out = format!("{action}  {}  scope {scope}\n", spec.module.kind);
    if let Some(reason) = disabled_reason(c, spec) {
        line!(out, "{reason}. No agent can propose this action.");
        return Ok(out);
    }
    describe_module(&mut out, c, &spec.module)?;
    for (name, param) in &spec.params_schema {
        let mode = if param.required {
            "required"
        } else {
            "optional"
        };
        let description = match &param.ty {
            ParamType::U64 { min, max } if min.is_none() && max.is_none() => "u64".into(),
            ty => bounds(ty, c.payload_caps()),
        };
        line!(out, "Parameter  {name}  {mode}  {description}");
    }
    let mut cache = Cache::default();
    let decision = Action::new(engine, c, spec);
    let proposers = list(cache.members(c, &spec.proposers).iter());
    line!(out, "Proposers in {}  {proposers}", spec.proposers);
    let guards = c.effective_guards(spec);
    if guards.is_empty() {
        out.push_str("Guards  none\n");
    }
    for guard in guards {
        line!(out, "Guard  {}  {}", guard.kind, config_text(&guard)?);
    }
    out.push_str("Membership at genesis can change.\n");
    if matches!(spec.policy, Policy::Immediate) {
        out.push_str("Immediate  no ballot\n");
        return Ok(out);
    }
    if !matches!(spec.policy, Policy::Leaf(_)) {
        out.push_str("Each example applies only to its leaf. Every leaf needs enough voters to open the stage, even under `any`.\n");
    }
    let stages = match &spec.policy {
        Policy::Sequential(stages) => {
            out.push_str("Sequential  each stage must pass in order\n");
            stages.as_slice()
        }
        policy => std::slice::from_ref(policy),
    };
    let visibility = match c.resolved_visibility(spec) {
        BallotVisibility::Public => "public",
        BallotVisibility::TallyOnly => "tally_only",
        BallotVisibility::AuditorOnly => "auditor_only",
    };
    let early = c.resolved_early_finalize(spec);
    let early = if early { "enabled" } else { "disabled" };
    let ttl = c.resolved_ttl(spec);
    for (i, stage) in stages.iter().enumerate() {
        let number = i + 1;
        line!(
            out,
            "Stage {number}  {ttl}s  early finalization {early}  {visibility}"
        );
        if i > 0 {
            out.push_str("  Assuming earlier stages passed and membership is unchanged.\n");
        }
        decision.policy(&mut cache, &mut out, stage, "  ")?;
    }
    Ok(out)
}
