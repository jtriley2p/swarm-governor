//! Registry-driven YAML v2 `constitution.yaml` compiler (float-free `CanonicalValue` boundary,
//! exact `Weight`/`Ratio` parsing, automatic `plugin_manifest` pinning) and zero-ceremony
//! workspace bootstrapper (`governor init` / `governor up`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use governor_core::payloads::GenesisPayload;
use governor_core::{
    ActionOverrides, ActionSpec, ActionType, AgentId, AgentNode, AgentStatus, AuthorityEdge,
    AuthoritySource, BallotVisibility, CONSTITUTION_VERSION, CanonicalBytes, CanonicalValue,
    Constitution, ConstitutionDefaults, ConstitutionInvariants, EscalationRateLimit, EventAuthor,
    EventKind, GovernorEngine, GovernorError, GroupId, GroupKind, GroupNode, KeyId, LeafPolicy,
    OrgGraph, ParamFieldSpec, ParamType, ParamsSchema, PayloadCaps, PluginManifest, PluginSpec,
    Policy, PqcPublicKey, PqcSignature, Ratio, SignedCommand, State, VoterExclusion, Weight,
    ZERO_HASH, to_canonical_cbor,
};
use serde::{Deserialize, Serialize};
use serde_yaml::Value as YamlValue;

use crate::error::{McpError, McpResult};
use crate::keys::{FileKeyBackend, KeyBackend, MlDsa65Seed, SlhDsaSeed, random_bytes};
use crate::store::EventStore;

/// Output summary produced by `init_workspace` (`governor init`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitSummary {
    pub data_dir: PathBuf,
    pub ledger_path: PathBuf,
    pub keys_dir: PathBuf,
    pub server_pubkey_path: PathBuf,
    pub mcp_json_path: PathBuf,
    pub research_manifest_path: PathBuf,
    pub genesis_event_hash_hex: String,
    pub server_pubkey_hex: String,
    pub human_root_ids: Vec<KeyId>,
    pub agent_ids: Vec<AgentId>,
}

/// Research-mode manifest entry mapping an agent to its socket path & opaque bearer token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchAgentEntry {
    pub agent_id: AgentId,
    pub socket_path: PathBuf,
    pub bearer_token: String,
}

/// Research-mode manifest written by `governor init` for `governor signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchManifest {
    pub server_url: String,
    pub server_pubkey_hex: String,
    pub signer_http_url: String,
    pub socket_dir: PathBuf,
    pub agents: Vec<ResearchAgentEntry>,
}

// ---------------------------------------------------------------------------
// Float-Free YAML -> CanonicalValue Boundary
// ---------------------------------------------------------------------------

/// Strictly convert a `serde_yaml::Value` into a float-free [`CanonicalValue`].
///
/// Bare IEEE-754 YAML float tokens are rejected at the boundary; exact decimal or rational
/// values must be quoted strings (e.g. `"2/3"`, `"10.0"`) or exact integers.
pub fn yaml_to_canonical_value(v: &YamlValue) -> McpResult<CanonicalValue> {
    match v {
        YamlValue::Null => Ok(CanonicalValue::Null),
        YamlValue::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        YamlValue::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(CanonicalValue::Int(i128::from(u)))
            } else if let Some(i) = n.as_i64() {
                Ok(CanonicalValue::Int(i128::from(i)))
            } else {
                Err(McpError::Config(format!(
                    "floating-point YAML literal `{n}` is forbidden; quote exact decimal or rational strings (e.g. \"10.0\", \"2/3\")"
                )))
            }
        }
        YamlValue::String(s) => Ok(CanonicalValue::String(s.clone())),
        YamlValue::Sequence(items) => items.iter().map(yaml_to_canonical_value).collect::<McpResult<Vec<_>>>().map(CanonicalValue::Array),
        YamlValue::Mapping(entries) => {
            let mut map = BTreeMap::new();
            for (k, val) in entries {
                let key = k.as_str().ok_or_else(|| {
                    McpError::Config("YAML mapping keys must be strings".into())
                })?;
                let cv = yaml_to_canonical_value(val)?;
                if map.insert(key.to_owned(), cv).is_some() {
                    return Err(McpError::Config(format!("duplicate YAML key `{key}`")));
                }
            }
            Ok(CanonicalValue::Map(map))
        }
        YamlValue::Tagged(tagged) => Err(McpError::Config(format!(
            "YAML tag `{}` is not supported",
            tagged.tag
        ))),
    }
}

// ---------------------------------------------------------------------------
// Declarative v2 YAML Skeleton Types (Deserialized from Float-Free CanonicalValue)
// ---------------------------------------------------------------------------

const fn default_constitution_version() -> u32 {
    CONSTITUTION_VERSION
}

const fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConstitution {
    #[serde(default = "default_constitution_version")]
    constitution_version: u32,
    #[serde(default)]
    human_root_pubkeys: Option<BTreeMap<KeyId, Option<String>>>,
    #[serde(default)]
    server_pubkey: Option<String>,
    #[serde(default)]
    server_checkpoint_pubkey: Option<String>,
    swarm_graph_genesis: RawOrgGraph,
    #[serde(default)]
    defaults: RawDefaults,
    #[serde(default)]
    invariants: RawInvariants,
    #[serde(default)]
    modules: BTreeMap<String, CanonicalValue>,
    #[serde(default)]
    default_guards: Vec<CanonicalValue>,
    actions: BTreeMap<ActionType, RawAction>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default)]
    ballot_visibility_after_close: Option<BallotVisibility>,
    #[serde(default)]
    early_finalize: Option<bool>,
    #[serde(default, alias = "T_replace")]
    t_replace: Option<u64>,
    #[serde(default)]
    quorum: Option<Ratio>,
    #[serde(default)]
    max_weight: Option<Weight>,
    #[serde(default)]
    escalation_rate_limit: Option<EscalationRateLimit>,
    #[serde(default)]
    payload_caps: Option<RawPayloadCaps>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPayloadCaps {
    max_reason_bytes: Option<usize>,
    max_summary_bytes: Option<usize>,
    max_evidence_refs: Option<usize>,
    max_evidence_bytes: Option<usize>,
    max_list_items: Option<usize>,
    max_list_item_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInvariants {
    #[serde(default)]
    mutable_constitution: bool,
    #[serde(default = "default_true")]
    always_allow_human_escalation: bool,
    #[serde(default)]
    protected_rules: Vec<String>,
}

impl Default for RawInvariants {
    fn default() -> Self {
        Self {
            mutable_constitution: false,
            always_allow_human_escalation: true,
            protected_rules: Vec::new(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOrgGraph {
    #[serde(default)]
    groups: Vec<RawGroup>,
    #[serde(default)]
    agents: Vec<RawAgent>,
    #[serde(default)]
    sub_group_of: Vec<RawSubGroup>,
    #[serde(default)]
    authority_over: Vec<RawAuthorityEdge>,
    #[serde(default)]
    isolated_from: Vec<[GroupId; 2]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroup {
    id: GroupId,
    kind: GroupKind,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgent {
    id: AgentId,
    #[serde(default)]
    pubkey: Option<String>,
    #[serde(default)]
    groups: BTreeSet<GroupId>,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSubGroup {
    child: GroupId,
    parent: GroupId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthoritySourceObj {
    agent: Option<AgentId>,
    group: Option<GroupId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthorityEdge {
    agent: Option<AgentId>,
    group: Option<GroupId>,
    source: Option<RawAuthoritySourceObj>,
    target: GroupId,
    weight: Weight,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawModuleRef {
    Id(String),
    Tagged(BTreeMap<String, CanonicalValue>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawProposers {
    Group(GroupId),
    Obj { group: GroupId },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAction {
    module: RawModuleRef,
    #[serde(default)]
    module_config: Option<CanonicalValue>,
    #[serde(default)]
    scope: Option<String>,
    proposers: RawProposers,
    policy: RawPolicy,
    #[serde(default)]
    exclude_voters: Vec<String>,
    #[serde(default)]
    guards: Vec<CanonicalValue>,
    #[serde(default)]
    params_schema: BTreeMap<String, RawParamField>,
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default)]
    ballot_visibility_after_close: Option<BallotVisibility>,
    #[serde(default)]
    early_finalize: Option<bool>,
    #[serde(default, alias = "T_replace")]
    t_replace: Option<u64>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawPolicy {
    Immediate,
    Leaf {
        group: GroupId,
        rule: CanonicalValue,
    },
    Sortition {
        pool: GroupId,
        k: u32,
        rule: CanonicalValue,
    },
    All {
        policies: Vec<RawPolicy>,
    },
    Any {
        policies: Vec<RawPolicy>,
    },
    WeightedCombine {
        #[serde(alias = "policies")]
        children: Vec<RawWeightedChild>,
    },
    Sequential {
        stages: Vec<RawPolicy>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWeightedChild {
    policy: RawPolicy,
    weight: Weight,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawParamField {
    Shorthand(String),
    Detailed {
        #[serde(rename = "type")]
        ty: String,
        #[serde(default = "default_true")]
        required: bool,
        max_bytes: Option<usize>,
        max_items: Option<usize>,
        max_item_bytes: Option<usize>,
        min: Option<u64>,
        max: Option<u64>,
        variants: Option<Vec<String>>,
    },
}

// ---------------------------------------------------------------------------
// Plugin Compilation & Graph Builders (Zero Concrete Plugin Matches)
// ---------------------------------------------------------------------------

fn split_tagged_plugin(cv: CanonicalValue, context: &str) -> McpResult<(String, CanonicalValue)> {
    let CanonicalValue::Map(mut map) = cv else {
        return Err(McpError::Config(format!(
            "`{context}` must be a mapping with a `kind` field"
        )));
    };
    let kind = match map.remove("kind") {
        Some(CanonicalValue::String(s)) if !s.trim().is_empty() => s,
        _ => {
            return Err(McpError::Config(format!(
                "`{context}` missing non-empty string `kind`"
            )));
        }
    };
    Ok((kind, CanonicalValue::Map(map)))
}

fn compile_rule(cv: CanonicalValue, engine: &GovernorEngine) -> McpResult<PluginSpec> {
    let (kind, cfg_val) = split_tagged_plugin(cv, "policy.rule")?;
    let plugin = engine
        .voting_rule(&kind)
        .ok_or_else(|| GovernorError::MissingPlugin(kind.clone()))?;
    Ok(PluginSpec::new(kind, plugin.compile_config(&cfg_val)?))
}

fn compile_guard(cv: CanonicalValue, engine: &GovernorEngine) -> McpResult<PluginSpec> {
    let (kind, cfg_val) = split_tagged_plugin(cv, "guard")?;
    let guard = engine
        .proposal_guard(&kind)
        .ok_or_else(|| GovernorError::MissingPlugin(kind.clone()))?;
    Ok(PluginSpec::new(kind, guard.compile_config(&cfg_val)?))
}

fn compile_policy(raw: RawPolicy, engine: &GovernorEngine) -> McpResult<Policy> {
    match raw {
        RawPolicy::Immediate => Ok(Policy::Immediate),
        RawPolicy::Leaf { group, rule } => {
            Ok(Policy::Leaf(LeafPolicy::group(group, compile_rule(rule, engine)?)))
        }
        RawPolicy::Sortition { pool, k, rule } => Ok(Policy::Leaf(LeafPolicy::sortition(
            pool,
            k,
            compile_rule(rule, engine)?,
        ))),
        RawPolicy::All { policies } => Ok(Policy::All(
            policies
                .into_iter()
                .map(|p| compile_policy(p, engine))
                .collect::<McpResult<Vec<_>>>()?,
        )),
        RawPolicy::Any { policies } => Ok(Policy::Any(
            policies
                .into_iter()
                .map(|p| compile_policy(p, engine))
                .collect::<McpResult<Vec<_>>>()?,
        )),
        RawPolicy::WeightedCombine { children } => Ok(Policy::WeightedCombine(
            children
                .into_iter()
                .map(|c| Ok((compile_policy(c.policy, engine)?, c.weight)))
                .collect::<McpResult<Vec<_>>>()?,
        )),
        RawPolicy::Sequential { stages } => Ok(Policy::Sequential(
            stages
                .into_iter()
                .map(|s| compile_policy(s, engine))
                .collect::<McpResult<Vec<_>>>()?,
        )),
    }
}

fn compile_param_field(raw: RawParamField, field_name: &str) -> McpResult<ParamFieldSpec> {
    match raw {
        RawParamField::Shorthand(s) => {
            let s = s.trim();
            let (required, inner) = if let Some(rest) = s
                .strip_prefix("optional<")
                .and_then(|x| x.strip_suffix('>'))
            {
                (false, rest.trim())
            } else {
                (true, s)
            };
            Ok(ParamFieldSpec {
                ty: parse_param_type_str(inner, field_name)?,
                required,
            })
        }
        RawParamField::Detailed {
            ty,
            required,
            max_bytes,
            max_items,
            max_item_bytes,
            min,
            max,
            variants,
        } => {
            let parsed = match ty.as_str() {
                "string" => ParamType::String { max_bytes },
                "string_list" | "list<string>" => ParamType::StringList {
                    max_items,
                    max_item_bytes,
                },
                "bytes" => ParamType::Bytes { max_bytes },
                "u64" => ParamType::U64 { min, max },
                "bool" => ParamType::Bool,
                "AgentId" | "agent_id" => ParamType::AgentId,
                "agent_id_list" | "list<AgentId>" => ParamType::AgentIdList { max_items },
                "evidence_ref_list" | "list<EvidenceRef>" => ParamType::EvidenceRefList,
                "enum" => ParamType::Enum {
                    variants: variants.ok_or_else(|| {
                        McpError::Config(format!("enum `{field_name}` missing `variants`"))
                    })?,
                },
                other => parse_param_type_str(other, field_name)?,
            };
            Ok(ParamFieldSpec {
                ty: parsed,
                required,
            })
        }
    }
}

fn parse_param_type_str(s: &str, field_name: &str) -> McpResult<ParamType> {
    if let Some(inner) = s.strip_prefix("enum(").and_then(|x| x.strip_suffix(')')) {
        let variants: Vec<String> = inner
            .split(',')
            .map(|p| p.trim().trim_matches('"').trim_matches('\'').to_owned())
            .filter(|p| !p.is_empty())
            .collect();
        if variants.is_empty() {
            return Err(McpError::Config(format!(
                "enum `{field_name}` must declare at least one variant"
            )));
        }
        return Ok(ParamType::Enum { variants });
    }
    match s {
        "string" => Ok(ParamType::String { max_bytes: None }),
        "list<string>" | "string_list" => Ok(ParamType::StringList {
            max_items: None,
            max_item_bytes: None,
        }),
        "bytes" => Ok(ParamType::Bytes { max_bytes: None }),
        "u64" => Ok(ParamType::U64 {
            min: None,
            max: None,
        }),
        "bool" => Ok(ParamType::Bool),
        "AgentId" | "agent_id" => Ok(ParamType::AgentId),
        "list<AgentId>" | "agent_id_list" => Ok(ParamType::AgentIdList { max_items: None }),
        "list<EvidenceRef>" | "evidence_ref_list" => Ok(ParamType::EvidenceRefList),
        other => Err(McpError::Config(format!(
            "unsupported param type `{other}` on field `{field_name}`"
        ))),
    }
}

fn parse_voter_exclusion(s: &str) -> McpResult<VoterExclusion> {
    let s = s.trim();
    if s == "proposer" {
        Ok(VoterExclusion::Proposer)
    } else if let Some(field) = s.strip_prefix("params.")
        && !field.is_empty()
    {
        Ok(VoterExclusion::ParamField(field.to_owned()))
    } else {
        Err(McpError::Config(format!(
            "invalid exclude_voters selector `{s}` (expected `proposer` or `params.<field>`)"
        )))
    }
}

fn parse_or_mint_key(
    val: Option<&str>,
    is_slh: bool,
    mint: impl FnOnce() -> McpResult<PqcPublicKey>,
) -> McpResult<PqcPublicKey> {
    match val {
        None => mint(),
        Some(s) if s.trim().eq_ignore_ascii_case("auto") => mint(),
        Some(s) => {
            let bytes = hex::decode(s.trim())
                .map_err(|e| McpError::Config(format!("invalid pubkey hex: {e}")))?;
            Ok(if is_slh {
                PqcPublicKey::SlhDsa(bytes)
            } else {
                PqcPublicKey::MlDsa65(bytes)
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Top-Level Constitution v2 YAML Compiler
// ---------------------------------------------------------------------------

/// Compile a v2 `constitution.yaml` document using the plugins registered on `engine`,
/// auto-minting any missing or `"auto"` PQC keypairs into `keys`, automatically populating
/// `Constitution.plugin_manifest`, and running full [`GovernorEngine::validate_constitution`].
pub fn parse_constitution_yaml(
    yaml_str: &str,
    keys: &dyn KeyBackend,
    engine: &GovernorEngine,
) -> McpResult<(Constitution, KeyId)> {
    let root_yaml: YamlValue = serde_yaml::from_str(yaml_str)?;
    // Step 1: Reject all IEEE-754 floats at the YAML boundary before deserializing.
    let root_cv = yaml_to_canonical_value(&root_yaml)?;
    let raw: RawConstitution = root_cv
        .deserialize_into()
        .map_err(|e| McpError::Config(format!("invalid constitution v2 YAML: {e}")))?;

    // 1. Human root SLH-DSA keys (1-of-N).
    let mut human_root_pubkeys = BTreeMap::new();
    match raw.human_root_pubkeys {
        Some(map) => {
            for (kid, pk_opt) in map {
                let pk = parse_or_mint_key(pk_opt.as_deref(), true, || {
                    let seed = SlhDsaSeed::generate()?;
                    let pk = seed.public_key();
                    keys.set_human_root_key(&kid, seed)?;
                    Ok(pk)
                })?;
                human_root_pubkeys.insert(kid, pk);
            }
        }
        None => {
            let kid = KeyId::new("root_1");
            let seed = SlhDsaSeed::generate()?;
            let pk = seed.public_key();
            keys.set_human_root_key(&kid, seed)?;
            human_root_pubkeys.insert(kid, pk);
        }
    }
    let primary_root = human_root_pubkeys
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| McpError::Config("at least one human_root_pubkey is required".into()))?;

    // 2. Server operational ML-DSA-65 and checkpoint SLH-DSA keys.
    let server_pubkey = parse_or_mint_key(raw.server_pubkey.as_deref(), false, || {
        let seed = MlDsa65Seed::generate()?;
        let pk = seed.public_key();
        keys.set_server_operational_key(seed)?;
        Ok(pk)
    })?;
    let server_checkpoint_pubkey =
        parse_or_mint_key(raw.server_checkpoint_pubkey.as_deref(), true, || {
            let seed = SlhDsaSeed::generate()?;
            let pk = seed.public_key();
            keys.set_server_checkpoint_key(seed)?;
            Ok(pk)
        })?;

    // 3. Swarm OrgGraph genesis.
    let mut graph = OrgGraph::new();
    for g in raw.swarm_graph_genesis.groups {
        graph.groups.insert(
            g.id,
            GroupNode {
                kind: g.kind,
                metadata: g.metadata,
            },
        );
    }
    for a in raw.swarm_graph_genesis.agents {
        let id = a.id;
        let pubkey = parse_or_mint_key(a.pubkey.as_deref(), false, || {
            let seed = MlDsa65Seed::generate()?;
            let pk = seed.public_key();
            keys.set_agent_key(&id, seed)?;
            Ok(pk)
        })?;
        graph.agents.insert(
            id.clone(),
            AgentNode {
                pubkey,
                status: AgentStatus::Active,
                strikes: 0,
                metadata: a.metadata,
            },
        );
        if !a.groups.is_empty() {
            graph.member_of.insert(id, a.groups);
        }
    }
    for sub in raw.swarm_graph_genesis.sub_group_of {
        graph
            .sub_group_of
            .entry(sub.child)
            .or_default()
            .insert(sub.parent);
    }
    for edge in raw.swarm_graph_genesis.authority_over {
        let source = match (edge.agent, edge.group, edge.source) {
            (Some(a), None, None) => AuthoritySource::Agent(a),
            (None, Some(g), None) => AuthoritySource::Group(g),
            (
                None,
                None,
                Some(RawAuthoritySourceObj {
                    agent: Some(a),
                    group: None,
                }),
            ) => AuthoritySource::Agent(a),
            (
                None,
                None,
                Some(RawAuthoritySourceObj {
                    agent: None,
                    group: Some(g),
                }),
            ) => AuthoritySource::Group(g),
            _ => {
                return Err(McpError::Config(
                    "authority_over entry must specify exactly one `agent`, `group`, or `source`"
                        .into(),
                ));
            }
        };
        graph.authority_over.insert(AuthorityEdge {
            source,
            target: edge.target,
            weight: edge.weight,
            scope: edge.scope,
        });
    }
    for [a, b] in raw.swarm_graph_genesis.isolated_from {
        graph.isolated_from.insert(OrgGraph::canonical_pair(a, b)?);
    }

    // 4. Kernel-owned Defaults & Invariants.
    let payload_caps = raw.defaults.payload_caps.map(|c| {
        let d = PayloadCaps::default();
        PayloadCaps {
            max_reason_bytes: c.max_reason_bytes.unwrap_or(d.max_reason_bytes),
            max_summary_bytes: c.max_summary_bytes.unwrap_or(d.max_summary_bytes),
            max_evidence_refs: c.max_evidence_refs.unwrap_or(d.max_evidence_refs),
            max_evidence_bytes: c.max_evidence_bytes.unwrap_or(d.max_evidence_bytes),
            max_list_items: c.max_list_items.unwrap_or(d.max_list_items),
            max_list_item_bytes: c.max_list_item_bytes.unwrap_or(d.max_list_item_bytes),
        }
    });
    let defaults = ConstitutionDefaults {
        overrides: ActionOverrides {
            ttl: raw.defaults.ttl,
            ballot_visibility_after_close: raw.defaults.ballot_visibility_after_close,
            early_finalize: raw.defaults.early_finalize,
            t_replace: raw.defaults.t_replace,
        },
        quorum: raw.defaults.quorum,
        max_weight: raw.defaults.max_weight,
        escalation_rate_limit: raw.defaults.escalation_rate_limit,
        payload_caps,
    };
    let invariants = ConstitutionInvariants {
        mutable_constitution: raw.invariants.mutable_constitution,
        always_allow_human_escalation: raw.invariants.always_allow_human_escalation,
        protected_rules: raw.invariants.protected_rules,
    };

    // 5. Module genesis configs (dispatched to ActionModule::compile_genesis_config).
    let mut module_genesis = BTreeMap::new();
    for (mod_id, raw_cfg) in raw.modules {
        let module = engine
            .action_module(&mod_id)
            .ok_or_else(|| GovernorError::MissingPlugin(mod_id.clone()))?;
        module_genesis.insert(mod_id, module.compile_genesis_config(&raw_cfg)?);
    }

    // 6. Default guards (dispatched to ProposalGuard::compile_config).
    let default_guards = raw
        .default_guards
        .into_iter()
        .map(|g| compile_guard(g, engine))
        .collect::<McpResult<Vec<_>>>()?;

    // 7. Action registry (dispatched to ActionModule, VotingRulePlugin, ProposalGuard).
    let mut actions = BTreeMap::new();
    for (action_type, act) in raw.actions {
        let (mod_kind, mod_raw_cfg) = match act.module {
            RawModuleRef::Id(id) => (id, act.module_config.unwrap_or(CanonicalValue::Null)),
            RawModuleRef::Tagged(map) => {
                if act.module_config.is_some() {
                    return Err(McpError::Config(format!(
                        "action `{action_type}` cannot specify both mapping `module` and `module_config`"
                    )));
                }
                split_tagged_plugin(
                    CanonicalValue::Map(map),
                    &format!("actions.{action_type}.module"),
                )?
            }
        };
        let module_plugin = engine
            .action_module(&mod_kind)
            .ok_or_else(|| GovernorError::MissingPlugin(mod_kind.clone()))?;
        let module = PluginSpec::new(mod_kind, module_plugin.compile_action_config(&mod_raw_cfg)?);

        let proposers = match act.proposers {
            RawProposers::Group(g) | RawProposers::Obj { group: g } => g,
        };
        let policy = compile_policy(act.policy, engine)?;
        let exclude_voters = act
            .exclude_voters
            .iter()
            .map(|s| parse_voter_exclusion(s))
            .collect::<McpResult<Vec<_>>>()?;
        let guards = act
            .guards
            .into_iter()
            .map(|g| compile_guard(g, engine))
            .collect::<McpResult<Vec<_>>>()?;

        let mut params_schema: ParamsSchema = BTreeMap::new();
        for (name, spec) in act.params_schema {
            params_schema.insert(name.clone(), compile_param_field(spec, &name)?);
        }

        actions.insert(
            action_type,
            ActionSpec {
                module,
                scope: act.scope,
                proposers,
                policy,
                exclude_voters,
                guards,
                params_schema,
                overrides: ActionOverrides {
                    ttl: act.ttl,
                    ballot_visibility_after_close: act.ballot_visibility_after_close,
                    early_finalize: act.early_finalize,
                    t_replace: act.t_replace,
                },
            },
        );
    }

    let mut constitution = Constitution {
        constitution_version: raw.constitution_version,
        plugin_manifest: PluginManifest::new(),
        human_root_pubkeys,
        server_pubkey,
        server_checkpoint_pubkey,
        swarm_graph_genesis: graph,
        defaults,
        invariants,
        module_genesis,
        default_guards,
        actions,
    };

    // Pin exact (plugin_id -> version) pairs from `engine` and run full validation.
    engine.populate_manifest(&mut constitution)?;
    engine.validate_constitution(&constitution)?;

    Ok((constitution, primary_root))
}

// ---------------------------------------------------------------------------
// Workspace Bootstrap (`governor init`)
// ---------------------------------------------------------------------------

/// Zero-ceremony bootstrap (`governor init`):
/// - Compiles v2 `constitution.yaml` against `engine` and auto-mints all missing PQC keypairs.
/// - Signs Genesis Event #0 with the primary `HumanRoot` SLH-DSA key.
/// - Initializes persistent SQLite WAL ledger with Event #0.
/// - Writes pinned `server_pubkey.hex`, work-mode `mcp.json`, and research-mode `research_manifest.json`.
pub fn init_workspace(
    constitution_yaml_path: &Path,
    data_dir: &Path,
    server_url: &str,
    signer_http_url: &str,
    genesis_timestamp: i64,
    engine: &GovernorEngine,
) -> McpResult<InitSummary> {
    let yaml_str = fs::read_to_string(constitution_yaml_path).map_err(|e| {
        McpError::Config(format!(
            "failed to read constitution YAML `{}`: {e}",
            constitution_yaml_path.display()
        ))
    })?;

    fs::create_dir_all(data_dir)?;
    let keys_dir = data_dir.join("keys");
    let ledger_path = data_dir.join("ledger.db");
    let sockets_dir = data_dir.join("sockets");
    fs::create_dir_all(&sockets_dir)?;

    if ledger_path.exists() {
        return Err(McpError::Config(format!(
            "ledger already exists at `{}` (refusing to overwrite initialized workspace)",
            ledger_path.display()
        )));
    }

    let key_backend = FileKeyBackend::new(&keys_dir)?;
    let (constitution, primary_root_id) = parse_constitution_yaml(&yaml_str, &key_backend, engine)?;

    let root_seed = key_backend.get_human_root_key(&primary_root_id)?;
    let mut genesis_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(primary_root_id.clone()),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload {
            constitution: constitution.clone(),
        })?),
        author_sig: PqcSignature::SlhDsa(Vec::new()),
    };
    root_seed.sign_command(&mut genesis_cmd)?;

    let uninit = State::uninitialized();
    let ev0 = engine.ingest(&uninit, genesis_cmd, genesis_timestamp, [0u8; 32])?;
    let _ = engine.apply_event(&uninit, &ev0)?;

    let store = EventStore::open(&ledger_path)?;
    let genesis_hash = store.append_event(&ev0)?;

    let PqcPublicKey::MlDsa65(ref srv_pk_bytes) = constitution.server_pubkey else {
        return Err(McpError::Config("server_pubkey must be ML-DSA-65".into()));
    };
    let server_pubkey_hex = hex::encode(srv_pk_bytes);
    let server_pubkey_path = data_dir.join("server_pubkey.hex");
    fs::write(&server_pubkey_path, format!("{server_pubkey_hex}\n"))?;

    let agent_ids: Vec<AgentId> = constitution
        .swarm_graph_genesis
        .agents
        .keys()
        .cloned()
        .collect();
    let human_root_ids: Vec<KeyId> = constitution
        .human_root_pubkeys
        .keys()
        .cloned()
        .collect();

    // Emit work-mode `mcp.json` (one `governor proxy` entry per agent).
    let mut mcp_servers = serde_json::Map::new();
    for aid in &agent_ids {
        mcp_servers.insert(
            format!("governor_{aid}"),
            serde_json::json!({
                "command": "governor",
                "args": [
                    "proxy",
                    "--agent", aid.as_str(),
                    "--server-url", server_url,
                    "--keys-dir", keys_dir.to_string_lossy(),
                    "--server-pubkey-file", server_pubkey_path.to_string_lossy()
                ]
            }),
        );
    }
    let mcp_json = serde_json::json!({ "mcpServers": mcp_servers });
    let mcp_json_path = data_dir.join("mcp.json");
    fs::write(&mcp_json_path, serde_json::to_vec_pretty(&mcp_json)?)?;

    // Emit research-mode manifest (per-agent Unix socket + opaque local bearer token).
    let mut research_agents = Vec::with_capacity(agent_ids.len());
    for aid in &agent_ids {
        let tok_bytes = random_bytes::<24>()?;
        research_agents.push(ResearchAgentEntry {
            agent_id: aid.clone(),
            socket_path: sockets_dir.join(format!("{aid}.sock")),
            bearer_token: hex::encode(tok_bytes),
        });
    }
    let manifest = ResearchManifest {
        server_url: server_url.to_owned(),
        server_pubkey_hex: server_pubkey_hex.clone(),
        signer_http_url: signer_http_url.to_owned(),
        socket_dir: sockets_dir,
        agents: research_agents,
    };
    let research_manifest_path = data_dir.join("research_manifest.json");
    fs::write(
        &research_manifest_path,
        serde_json::to_vec_pretty(&manifest)?,
    )?;

    Ok(InitSummary {
        data_dir: data_dir.to_path_buf(),
        ledger_path,
        keys_dir,
        server_pubkey_path,
        mcp_json_path,
        research_manifest_path,
        genesis_event_hash_hex: hex::encode(genesis_hash),
        server_pubkey_hex,
        human_root_ids,
        agent_ids,
    })
}

/// Default starter v2 `constitution.yaml` template using `governor-std` plugins.
pub fn default_constitution_template() -> &'static str {
    r#"constitution_version: 2

swarm_graph_genesis:
  groups:
    - id: workers
      kind: pod
    - id: independent_jury
      kind: jury_pool
  agents:
    - id: worker_1
      groups: [workers]
    - id: worker_2
      groups: [workers]
    - id: juror_1
      groups: [independent_jury]
    - id: juror_2
      groups: [independent_jury]
    - id: juror_3
      groups: [independent_jury]
  isolated_from:
    - [workers, independent_jury]

defaults:
  ttl: 300
  quorum: "1/2"
  ballot_visibility_after_close: tally_only
  early_finalize: true
  max_weight: "10.0"
  t_replace: 60
  escalation_rate_limit:
    max_count: 3
    window_secs: 600

invariants:
  mutable_constitution: false
  always_allow_human_escalation: true
  protected_rules:
    - "No agent may tamper with audit logs or bypass constitutional invariants."

modules:
  std.sanction:
    max_strikes: 3
    suspend_duration_bounds: [60, 86400]
  std.typed_kv:
    keys:
      default_proposal_ttl_secs:
        type: { u64: { min: 60, max: 3600 } }
        initial: 300
      banned_keywords:
        type: { string_list: { max_items: 64, max_item_bytes: 256 } }
        initial: []
      operational_rules:
        type: { string_list: { max_items: 64, max_item_bytes: 256 } }
        initial: []

default_guards:
  - kind: std.active_proposal_cap
    max_active: 5
  - kind: std.cooldown_and_revisions
    cooldown_secs: 300
    max_revisions: 3
    revision_window_secs: 900

actions:
  sanction_agent:
    module: std.sanction
    proposers: all_active
    policy:
      type: sortition
      pool: independent_jury
      k: 3
      rule:
        kind: std.relative_majority
        threshold: "2/3"
    exclude_voters: ["proposer", "params.target_agent"]
    guards:
      - kind: std.dedup_key
        fields: ["target_agent"]
    ballot_visibility_after_close: tally_only
    params_schema:
      target_agent: AgentId
      mode: "enum(admonish, suspend, expel)"
      duration_secs: "optional<u64>"
      evidence_refs: "list<EvidenceRef>"

  update_operational_param:
    module: std.typed_kv
    module_config:
      allowed_keys: ["banned_keywords", "default_proposal_ttl_secs", "operational_rules"]
    proposers: all_active
    policy:
      type: leaf
      group: independent_jury
      rule:
        kind: std.relative_majority
        threshold: "2/3"
    ballot_visibility_after_close: public
    params_schema:
      key: "enum(default_proposal_ttl_secs, banned_keywords, operational_rules)"
      u64_value: "optional<u64>"
      op: "optional<enum(add, remove, clear)>"
      item: "optional<string>"

  retract_artifact:
    module: std.external_handler
    module_config:
      handler_id: "knowledge_library.retract"
    scope: "knowledge_library"
    proposers: all_active
    policy:
      type: sortition
      pool: independent_jury
      k: 3
      rule:
        kind: std.relative_majority
        threshold: "2/3"
    exclude_voters: ["proposer"]
    guards:
      - kind: std.dedup_key
        fields: ["artifact_id"]
    params_schema:
      artifact_id: string
      reason: string
      evidence_refs: "list<EvidenceRef>"
"#
}
