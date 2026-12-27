//! Registry-driven YAML v2 `constitution.yaml` compiler and workspace bootstrapper (`governor init`).
//!
//! Converts YAML strictly into float-free [`CanonicalValue`] via [`yaml_to_canonical_value`],
//! delegates plugin configs to registered [`GovernorEngine`] plugins in [`parse_constitution_yaml`],
//! auto-mints missing keypairs for the selected [`SignatureSuite`], signs Genesis `#0`, and writes
//! `.governor/` artifacts (`ledger.db`, `keys/`, `server_pubkey.hex`, `mcp.json`,
//! `research_manifest.json`) via [`init_workspace`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use swarm_governor_core::payloads::GenesisPayload;
use swarm_governor_core::{
    ActionOverrides, ActionSpec, ActionType, AgentId, AgentNode, AgentStatus, AuthorityEdge,
    AuthoritySource, BallotVisibility, CONSTITUTION_VERSION, CanonicalBytes, CanonicalValue,
    Constitution, ConstitutionDefaults, ConstitutionInvariants, EscalationRateLimit, EventAuthor,
    EventKind, GovernorEngine, GovernorError, GroupId, GroupKind, GroupNode, KeyId, KeyRole,
    LeafPolicy, OrgGraph, ParamFieldSpec, ParamType, ParamsSchema, PayloadCaps, PluginManifest,
    PluginSpec, Policy, PublicKey, Ratio, SignedCommand, State, VoterExclusion, Weight, ZERO_HASH,
    to_canonical_cbor,
};
use yaml_rust2::Yaml as YamlValue;

mod authoring;
mod explain;
mod source;
mod typed_kv;
use source::{Locations, parse_source};
use zeroize::Zeroizing;

use crate::error::{McpError, McpResult};
use crate::keys::{
    ALG_ECDSA_P384, ALG_ML_DSA_65, ALG_SLH_DSA, EcdsaP384Seed, FileKeyBackend, KeyBackend,
    MlDsa65Seed, SigningKeySeed, SlhDsaSeed, format_server_pubkey_file, normalize_alg_name,
    parse_public_key, random_bytes, write_atomic_restricted,
};
use crate::store::EventStore;

/// Default signature suite used when auto-minting keys during `constitution.yaml` compilation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureSuite {
    /// Post-quantum suite: ML-DSA-65 (agents & server operational) + SLH-DSA-SHA2-128s (roots & checkpoints).
    #[default]
    Pqc,
    /// Lightweight NIST P-384 ECDSA (`secp384r1` + SHA-384) across all roles.
    #[serde(alias = "ecdsa-p384", alias = "p384", alias = "p-384")]
    EcdsaP384,
}

impl SignatureSuite {
    fn operational_alg(self) -> &'static str {
        match self {
            Self::Pqc => ALG_ML_DSA_65,
            Self::EcdsaP384 => ALG_ECDSA_P384,
        }
    }

    fn root_or_checkpoint_alg(self) -> &'static str {
        match self {
            Self::Pqc => ALG_SLH_DSA,
            Self::EcdsaP384 => ALG_ECDSA_P384,
        }
    }
}

fn default_server_pubkey_alg() -> String {
    ALG_ML_DSA_65.to_owned()
}

/// Output summary produced by `init_workspace` (`governor init`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitSummary {
    /// Root workspace directory (e.g. `.governor`).
    pub data_dir: PathBuf,
    /// Path to the initialized SQLite WAL ledger (`ledger.db`).
    pub ledger_path: PathBuf,
    /// Path to the restricted host-side key directory (`keys/`).
    pub keys_dir: PathBuf,
    /// Path to the pinned server operational public key file (`server_pubkey.hex`).
    pub server_pubkey_path: PathBuf,
    /// Path to the generated `stdio` MCP client config (`mcp.json`).
    pub mcp_json_path: PathBuf,
    /// Path to the `0600`-restricted multiplexed signer manifest (`research_manifest.json`).
    pub research_manifest_path: PathBuf,
    /// Hex-encoded `event_hash` of Genesis Event `#0`.
    pub genesis_event_hash_hex: String,
    /// Canonical algorithm identifier of the server operational public key.
    #[serde(default = "default_server_pubkey_alg")]
    pub server_pubkey_alg: String,
    /// Hex-encoded bytes of the server operational public key.
    pub server_pubkey_hex: String,
    /// All human root key IDs configured in Genesis `#0`.
    pub human_root_ids: Vec<KeyId>,
    /// All agent IDs configured in Genesis `#0`.
    pub agent_ids: Vec<AgentId>,
}

/// Research-mode manifest entry mapping an agent to its socket path & opaque bearer token.
#[derive(Clone, Serialize, Deserialize)]
pub struct ResearchAgentEntry {
    /// Bound agent identifier.
    pub agent_id: AgentId,
    /// Per-agent Unix domain socket path created by `governor signer`.
    pub socket_path: PathBuf,
    /// Opaque localhost HTTP bearer token (redacted in `Debug`, zeroized on drop).
    pub bearer_token: String,
}

impl std::fmt::Debug for ResearchAgentEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResearchAgentEntry")
            .field("agent_id", &self.agent_id)
            .field("socket_path", &self.socket_path)
            .field("bearer_token", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ResearchAgentEntry {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bearer_token.zeroize();
    }
}

/// Research-mode manifest written by `governor init` for `governor signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchManifest {
    /// Upstream agent MCP server URL.
    pub server_url: String,
    /// Canonical algorithm identifier of the pinned server operational key.
    #[serde(default = "default_server_pubkey_alg")]
    pub server_pubkey_alg: String,
    /// Hex-encoded bytes of the pinned server operational key.
    pub server_pubkey_hex: String,
    /// Localhost HTTP endpoint exposed by `governor signer`.
    pub signer_http_url: String,
    /// Confinement directory for per-agent Unix domain sockets.
    pub socket_dir: PathBuf,
    /// Per-agent socket and bearer-token entries.
    pub agents: Vec<ResearchAgentEntry>,
}

// ---------------------------------------------------------------------------
// Float-Free YAML -> CanonicalValue Boundary
// ---------------------------------------------------------------------------

const MAX_YAML_DEPTH: usize = 64;

/// Strictly convert a [`yaml_rust2::Yaml`] into a float-free [`CanonicalValue`].
///
/// Bare IEEE-754 YAML float tokens are rejected at the boundary; exact decimal or rational
/// values must be quoted strings (e.g. `"2/3"`, `"10.0"`) or exact integers.
pub fn yaml_to_canonical_value(v: &YamlValue) -> McpResult<CanonicalValue> {
    yaml_to_canonical_value_depth(v, 0)
}

fn yaml_to_canonical_value_depth(v: &YamlValue, depth: usize) -> McpResult<CanonicalValue> {
    if depth > MAX_YAML_DEPTH {
        return Err(McpError::Config(format!(
            "YAML nesting depth exceeds maximum allowed ({MAX_YAML_DEPTH})"
        )));
    }
    match v {
        YamlValue::Null => Ok(CanonicalValue::Null),
        YamlValue::Boolean(b) => Ok(CanonicalValue::Bool(*b)),
        YamlValue::Integer(i) => Ok(CanonicalValue::Int(i128::from(*i))),
        YamlValue::Real(r) => Err(McpError::Config(format!(
            "floating-point YAML literal `{r}` is forbidden; quote exact decimal or rational strings (e.g. \"10.0\", \"2/3\")"
        ))),
        YamlValue::String(s) => Ok(CanonicalValue::String(s.clone())),
        YamlValue::Array(items) => items
            .iter()
            .map(|item| yaml_to_canonical_value_depth(item, depth + 1))
            .collect::<McpResult<Vec<_>>>()
            .map(CanonicalValue::Array),
        YamlValue::Hash(entries) => {
            let mut map = BTreeMap::new();
            for (k, val) in entries {
                let key = k
                    .as_str()
                    .ok_or_else(|| McpError::Config("YAML mapping keys must be strings".into()))?;
                let cv = yaml_to_canonical_value_depth(val, depth + 1)?;
                if map.insert(key.to_owned(), cv).is_some() {
                    return Err(McpError::Config(format!("duplicate YAML key `{key}`")));
                }
            }
            Ok(CanonicalValue::Map(map))
        }
        YamlValue::Alias(_) => Err(McpError::Config(
            "YAML aliases are not supported in constitution files".into(),
        )),
        YamlValue::BadValue => Err(McpError::Config("invalid YAML value".into())),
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
    signature_suite: SignatureSuite,
    human_root_pubkeys: Option<BTreeMap<KeyId, Option<String>>>,
    server_pubkey: Option<String>,
    server_checkpoint_pubkey: Option<String>,
    swarm_graph_genesis: RawOrgGraph,
    #[serde(default)]
    defaults: RawDefaults,
    #[serde(default)]
    invariants: ConstitutionInvariants,
    #[serde(default)]
    modules: BTreeMap<String, CanonicalValue>,
    #[serde(default)]
    default_guards: Vec<CanonicalValue>,
    actions: BTreeMap<ActionType, RawAction>,
}

/// YAML-facing weight deserialization wrapper: treats bare whole integers (`3`) as
/// whole weights (`Weight::from_int(3)` == `3.0`), quoted decimal strings (`"1.5"`, `"10.0"`)
/// via `Weight::parse_decimal`, and strictly rejects floats.
#[derive(Debug, Clone, Copy)]
struct YamlWeight(Weight);

impl<'de> Deserialize<'de> for YamlWeight {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{self, Visitor};
        struct YamlWeightVisitor;

        impl<'de> Visitor<'de> for YamlWeightVisitor {
            type Value = YamlWeight;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a non-negative whole integer weight (e.g. 3) or exact decimal string (e.g. \"1.5\")")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Weight::from_int(v).map(YamlWeight).ok_or_else(|| {
                    E::custom(format!("weight integer `{v}` overflows fixed-point scale"))
                })
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                let u = u64::try_from(v)
                    .map_err(|_| E::custom(format!("weight must be non-negative, got {v}")))?;
                self.visit_u64(u)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Weight::parse_decimal(v).map(YamlWeight).map_err(E::custom)
            }

            fn visit_f32<E: de::Error>(self, _v: f32) -> Result<Self::Value, E> {
                Err(E::custom("floating-point values are forbidden in Weight"))
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Err(E::custom("floating-point values are forbidden in Weight"))
            }
        }

        deserializer.deserialize_any(YamlWeightVisitor)
    }
}

fn validate_safe_id(kind: &str, id: &str) -> McpResult<()> {
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || id.contains("..")
        || id == "."
    {
        return Err(McpError::Config(format!(
            "invalid {kind} `{id}` (must contain only ASCII alphanumerics, '-', '_', '.' without '..')"
        )));
    }
    Ok(())
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> McpResult<()> {
    write_atomic_restricted(path, bytes, false)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    ttl: Option<u64>,
    ballot_visibility_after_close: Option<BallotVisibility>,
    early_finalize: Option<bool>,
    t_replace: Option<u64>,
    quorum: Option<Ratio>,
    max_weight: Option<YamlWeight>,
    escalation_rate_limit: Option<EscalationRateLimit>,
    payload_caps: Option<PayloadCaps>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawOrgGraph {
    groups: Vec<RawGroup>,
    agents: Vec<RawAgent>,
    sub_group_of: Vec<RawSubGroup>,
    authority_over: Vec<RawAuthorityEdge>,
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
struct RawAuthorityEdge {
    source: AuthoritySource,
    target: GroupId,
    weight: YamlWeight,
    scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAction {
    module: String,
    module_config: Option<CanonicalValue>,
    scope: Option<String>,
    proposers: GroupId,
    policy: RawPolicy,
    #[serde(default)]
    exclude_voters: Vec<String>,
    #[serde(default)]
    guards: Vec<CanonicalValue>,
    #[serde(default)]
    params_schema: BTreeMap<String, RawParamField>,
    ttl: Option<u64>,
    ballot_visibility_after_close: Option<BallotVisibility>,
    early_finalize: Option<bool>,
    t_replace: Option<u64>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawPolicy {
    Immediate {},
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
    weight: YamlWeight,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawParamFieldDetailed {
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
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawParamField {
    Shorthand(String),
    Detailed(RawParamFieldDetailed),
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
    let children = |items: Vec<RawPolicy>| {
        items
            .into_iter()
            .map(|p| compile_policy(p, engine))
            .collect::<McpResult<_>>()
    };
    Ok(match raw {
        RawPolicy::Immediate {} => Policy::Immediate,
        RawPolicy::Leaf { group, rule } => {
            Policy::Leaf(LeafPolicy::group(group, compile_rule(rule, engine)?))
        }
        RawPolicy::Sortition { pool, k, rule } => {
            Policy::Leaf(LeafPolicy::sortition(pool, k, compile_rule(rule, engine)?))
        }
        RawPolicy::All { policies } => Policy::All(children(policies)?),
        RawPolicy::Any { policies } => Policy::Any(children(policies)?),
        RawPolicy::Sequential { stages } => Policy::Sequential(children(stages)?),
        RawPolicy::WeightedCombine { children } => Policy::WeightedCombine(
            children
                .into_iter()
                .map(|c| Ok((compile_policy(c.policy, engine)?, c.weight.0)))
                .collect::<McpResult<_>>()?,
        ),
    })
}

fn compile_param_field(raw: RawParamField, field_name: &str) -> McpResult<ParamFieldSpec> {
    let mut field = match raw {
        RawParamField::Detailed(field) => field,
        RawParamField::Shorthand(s) => {
            let s = s.trim();
            let optional = s
                .strip_prefix("optional<")
                .and_then(|x| x.strip_suffix('>'));
            RawParamFieldDetailed {
                ty: optional.unwrap_or(s).trim().to_owned(),
                required: optional.is_none(),
                ..Default::default()
            }
        }
    };

    // Consume only bounds supported by this type. Anything left is a schema error.
    let name = field.ty.as_str();
    let ty = match name {
        "string" => ParamType::String {
            max_bytes: field.max_bytes.take(),
        },
        "bytes" => ParamType::Bytes {
            max_bytes: field.max_bytes.take(),
        },
        "list<string>" => ParamType::StringList {
            max_items: field.max_items.take(),
            max_item_bytes: field.max_item_bytes.take(),
        },
        "u64" => {
            if let (Some(min), Some(max)) = (field.min, field.max)
                && min > max
            {
                return Err(McpError::Config(format!(
                    "u64 param field `{field_name}` has min ({min}) > max ({max})"
                )));
            }
            ParamType::U64 {
                min: field.min.take(),
                max: field.max.take(),
            }
        }
        "bool" => ParamType::Bool,
        "AgentId" => ParamType::AgentId,
        "list<AgentId>" => ParamType::AgentIdList {
            max_items: field.max_items.take(),
        },
        "list<EvidenceRef>" => ParamType::EvidenceRefList,
        "enum" => {
            let variants = field.variants.take().ok_or_else(|| {
                McpError::Config(format!("enum `{field_name}` missing `variants`"))
            })?;
            if variants.is_empty() {
                return Err(McpError::Config(format!(
                    "enum `{field_name}` must declare at least one variant"
                )));
            }
            ParamType::Enum { variants }
        }
        other => {
            let Some(inner) = other
                .strip_prefix("enum(")
                .and_then(|s| s.strip_suffix(')'))
            else {
                return Err(McpError::Config(format!(
                    "unsupported param type `{other}` on field `{field_name}`"
                )));
            };
            let variants = inner
                .split(',')
                .map(|part| {
                    part.trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .trim()
                        .to_owned()
                })
                .collect();
            ParamType::Enum { variants }
        }
    };
    for (bound, present) in [
        ("max_bytes", field.max_bytes.is_some()),
        ("max_items", field.max_items.is_some()),
        ("max_item_bytes", field.max_item_bytes.is_some()),
        ("min", field.min.is_some()),
        ("max", field.max.is_some()),
        ("variants", field.variants.is_some()),
    ] {
        if present {
            return Err(McpError::Config(format!(
                "bound `{bound}` is not applicable to `{name}` param field `{field_name}`"
            )));
        }
    }
    if let ParamType::Enum { variants } = &ty
        && variants.iter().any(|v| v.trim().is_empty())
    {
        return Err(McpError::Config(format!(
            "enum `{field_name}` contains an empty variant"
        )));
    }
    Ok(ParamFieldSpec {
        ty,
        required: field.required,
    })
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

fn mint_seed_for_alg(alg: &str) -> McpResult<SigningKeySeed> {
    match normalize_alg_name(alg)? {
        ALG_ML_DSA_65 => Ok(MlDsa65Seed::generate()?.into()),
        ALG_SLH_DSA => Ok(SlhDsaSeed::generate()?.into()),
        ALG_ECDSA_P384 => Ok(EcdsaP384Seed::generate()?.into()),
        _ => unreachable!(),
    }
}

// An empty byte vector is reserved for a deferred key in a private draft.
// Explicit keys are always decoded and checked, including when no keys are minted.
fn parse_key_request(val: Option<&str>, default_alg: &str) -> McpResult<PublicKey> {
    let input = val.unwrap_or_default().trim();
    let (alg, bytes) = input.split_once(':').unwrap_or((default_alg, input));
    if input.is_empty() || bytes.trim().eq_ignore_ascii_case("auto") {
        let alg = normalize_alg_name(alg)
            .map_err(|_| McpError::Config("unsupported automatic key algorithm".into()))?;
        return Ok(PublicKey::new(alg, Vec::new()));
    }
    let pk = parse_public_key(input, default_alg)
        .map_err(|_| McpError::Config("invalid explicit public key".into()))?;
    if pk.as_bytes().is_empty() {
        return Err(McpError::Config("empty explicit public key".into()));
    }
    Ok(pk)
}

fn key_path(path: &str) -> bool {
    path == "server_pubkey"
        || path == "server_checkpoint_pubkey"
        || path.starts_with("human_root_pubkeys.")
        || (path.starts_with("swarm_graph_genesis.agents[") && path.ends_with("].pubkey"))
}

fn materialize(pk: &mut PublicKey) -> McpResult<Option<SigningKeySeed>> {
    if !pk.as_bytes().is_empty() {
        return Ok(None);
    }
    let seed = mint_seed_for_alg(pk.alg())?;
    *pk = seed.public_key();
    Ok(Some(seed))
}

// ---------------------------------------------------------------------------
// Top-Level Constitution v2 YAML Compiler
// ---------------------------------------------------------------------------

struct StagedConstitution {
    constitution: Constitution,
    staged_roots: Vec<(KeyId, SigningKeySeed)>,
    staged_server_op: Option<SigningKeySeed>,
    staged_server_cp: Option<SigningKeySeed>,
    staged_agents: Vec<(AgentId, SigningKeySeed)>,
}

impl StagedConstitution {
    fn commit_keys(self, keys: &dyn KeyBackend) -> McpResult<Constitution> {
        for (kid, seed) in self.staged_roots {
            keys.set_human_root_key(&kid, seed)?;
        }
        if let Some(seed) = self.staged_server_op {
            keys.set_server_operational_key(seed)?;
        }
        if let Some(seed) = self.staged_server_cp {
            keys.set_server_checkpoint_key(seed)?;
        }
        for (aid, seed) in self.staged_agents {
            keys.set_agent_key(&aid, seed)?;
        }
        Ok(self.constitution)
    }
}

struct Draft {
    constitution: Constitution,
    expanded: CanonicalValue,
    warning_count: usize,
}

impl Draft {
    fn read(path: &Path, engine: &GovernorEngine) -> McpResult<Self> {
        Self::compile(
            &fs::read_to_string(path)?,
            &path.display().to_string(),
            engine,
        )
    }

    fn compile(yaml_str: &str, file: &str, engine: &GovernorEngine) -> McpResult<Self> {
        let (mut expanded, mut locations, nodes) = parse_source(yaml_str, file)?;
        let constitution = authoring::compile(&mut expanded, &mut locations, nodes, engine)?;
        let mut warnings = typed_kv::check(&constitution, &locations)?;
        warnings.extend(explain::warnings(engine, &constitution)?);
        if !warnings.is_empty() {
            eprintln!("{}", locations.report(&mut warnings));
        }
        Ok(Self {
            constitution,
            expanded,
            warning_count: warnings.len(),
        })
    }

    fn stage(self, engine: &GovernorEngine) -> McpResult<StagedConstitution> {
        let mut constitution = self.constitution;
        let mut staged_roots = Vec::new();
        let mut staged_agents = Vec::new();
        for (id, pk) in &mut constitution.human_root_pubkeys {
            if let Some(seed) = materialize(pk)? {
                staged_roots.push((id.clone(), seed));
            }
        }
        let staged_server_op = materialize(&mut constitution.server_pubkey)?;
        let staged_server_cp = materialize(&mut constitution.server_checkpoint_pubkey)?;
        for (id, node) in &mut constitution.swarm_graph_genesis.agents {
            if let Some(seed) = materialize(&mut node.pubkey)? {
                staged_agents.push((id.clone(), seed));
            }
        }
        engine.validate_constitution(&constitution)?;
        Ok(StagedConstitution {
            constitution,
            staged_roots,
            staged_agents,
            staged_server_op,
            staged_server_cp,
        })
    }
}

/// Validate a source document without accessing a workspace or minting keys.
pub fn check_constitution(
    path: &Path,
    engine: &GovernorEngine,
    explain: Option<&str>,
) -> McpResult<String> {
    let draft = Draft::read(path, engine)?;
    let c = &draft.constitution;
    let graph = &c.swarm_graph_genesis;
    let deferred = c
        .human_root_pubkeys
        .values()
        .chain([&c.server_pubkey, &c.server_checkpoint_pubkey])
        .chain(graph.agents.values().map(|a| &a.pubkey))
        .filter(|k| k.as_bytes().is_empty())
        .count();
    let count = |n: usize, noun: &str| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
    let mut report = format!(
        "{}, {}, {}, {}, {}\n",
        count(graph.agents.len(), "agent"),
        count(graph.groups.len(), "group"),
        count(c.actions.len(), "action"),
        count(deferred, "deferred key check"),
        count(draft.warning_count, "warning")
    );
    if let Some(name) = explain {
        report.push_str(&explain::render(engine, c, name)?);
    }
    Ok(report)
}

/// Return deterministic, validated concrete YAML without materializing keys.
pub fn expand_constitution(path: &Path, engine: &GovernorEngine) -> McpResult<String> {
    authoring::emit(&mut Draft::read(path, engine)?.expanded)
}

fn compile_expanded(
    expanded: &CanonicalValue,
    locations: &Locations,
    engine: &GovernorEngine,
) -> McpResult<Constitution> {
    let raw: RawConstitution = serde_path_to_error::deserialize(serde_json::to_value(expanded)?)
        .map_err(|e| {
            let path = e.path().to_string();
            if key_path(&path) || path == "human_root_pubkeys" {
                locations.error(&path, "invalid public key scalar")
            } else {
                locations.error(
                    &path,
                    format!("invalid constitution v2 YAML: {}", e.inner()),
                )
            }
        })?;
    compile_draft(raw, engine, locations)
}

fn compile_action(
    act: RawAction,
    engine: &GovernorEngine,
    graph: &OrgGraph,
) -> Result<ActionSpec, (String, McpError)> {
    let plugin = engine.action_module(&act.module).ok_or_else(|| {
        (
            "module".into(),
            GovernorError::MissingPlugin(act.module.clone()).into(),
        )
    })?;
    let config = plugin
        .compile_action_config(act.module_config.as_ref().unwrap_or(&CanonicalValue::Null))
        .map_err(|e| ("module_config".into(), e.into()))?;
    if !OrgGraph::is_all_active(&act.proposers) && !graph.groups.contains_key(&act.proposers) {
        return Err((
            "proposers".into(),
            GovernorError::UnknownGroup(act.proposers).into(),
        ));
    }
    let policy = compile_policy(act.policy, engine).map_err(|e| ("policy".into(), e))?;
    policy
        .validate(graph)
        .map_err(|e| ("policy".into(), e.into()))?;
    let exclude_voters = act
        .exclude_voters
        .iter()
        .enumerate()
        .map(|(i, s)| parse_voter_exclusion(s).map_err(|e| (format!("exclude_voters[{i}]"), e)))
        .collect::<Result<_, _>>()?;
    let guards = act
        .guards
        .into_iter()
        .enumerate()
        .map(|(i, g)| compile_guard(g, engine).map_err(|e| (format!("guards[{i}]"), e)))
        .collect::<Result<_, _>>()?;
    let mut params_schema = ParamsSchema::new();
    for (name, spec) in act.params_schema {
        let field =
            compile_param_field(spec, &name).map_err(|e| (format!("params_schema.{name}"), e))?;
        params_schema.insert(name, field);
    }
    Ok(ActionSpec {
        module: PluginSpec::new(act.module, config),
        scope: act.scope,
        proposers: act.proposers,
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
    })
}

fn compile_draft(
    raw: RawConstitution,
    engine: &GovernorEngine,
    loc: &Locations,
) -> McpResult<Constitution> {
    let suite = raw.signature_suite;
    let root_default_alg = suite.root_or_checkpoint_alg();
    let op_default_alg = suite.operational_alg();

    let mut seen_keys = BTreeMap::new();
    let mut draft_key =
        |input: Option<&str>, alg: &str, role: KeyRole, path: String| -> McpResult<PublicKey> {
            let pk = parse_key_request(input, alg).map_err(|e| loc.error(&path, e))?;
            let scheme = engine
                .signature_scheme(pk.alg())
                .ok_or_else(|| loc.error(&path, "missing signature scheme"))?;
            if !scheme.supports_role(role) {
                return Err(loc.error(
                    &path,
                    format!("algorithm `{}` is not permitted for {role:?}", pk.alg()),
                ));
            }
            if !pk.as_bytes().is_empty() {
                engine
                    .validate_pubkey_for_role(&pk, role)
                    .map_err(|_| loc.error(&path, "invalid explicit public key"))?;
                if let Some(previous) = seen_keys.insert(pk.clone(), path.clone()) {
                    return Err(loc.error(
                        &path,
                        format!(
                            "duplicate public key also supplied at {} {previous}",
                            loc.location(&previous)
                        ),
                    ));
                }
            }
            Ok(pk)
        };
    let mut human_root_pubkeys = BTreeMap::new();
    for (kid, pk) in raw
        .human_root_pubkeys
        .unwrap_or_else(|| BTreeMap::from([(KeyId::new("root_1"), None)]))
    {
        let path = format!("human_root_pubkeys.{kid}");
        validate_safe_id("human root key_id", kid.as_str()).map_err(|e| loc.error(&path, e))?;
        let pk = draft_key(pk.as_deref(), root_default_alg, KeyRole::HumanRoot, path)?;
        human_root_pubkeys.insert(kid, pk);
    }
    let server_pubkey = draft_key(
        raw.server_pubkey.as_deref(),
        op_default_alg,
        KeyRole::ServerOperational,
        "server_pubkey".into(),
    )?;
    let server_checkpoint_pubkey = draft_key(
        raw.server_checkpoint_pubkey.as_deref(),
        root_default_alg,
        KeyRole::ServerCheckpoint,
        "server_checkpoint_pubkey".into(),
    )?;

    let mut graph = OrgGraph::new();
    let mut seen = BTreeMap::new();
    for (i, g) in raw.swarm_graph_genesis.groups.into_iter().enumerate() {
        let path = format!("swarm_graph_genesis.groups[{i}].id");
        if let Some(first) = seen.insert(g.id.clone(), path.clone()) {
            return Err(loc.error(
                &path,
                format!(
                    "duplicate group `{}` also at {} {first}",
                    g.id,
                    loc.location(&first)
                ),
            ));
        }
        graph.groups.insert(
            g.id,
            GroupNode {
                kind: g.kind,
                metadata: g.metadata,
            },
        );
    }
    let mut seen = BTreeMap::new();
    for (i, a) in raw.swarm_graph_genesis.agents.into_iter().enumerate() {
        let path = format!("swarm_graph_genesis.agents[{i}]");
        let id = a.id;
        validate_safe_id("agent_id", id.as_str()).map_err(|e| loc.error(&path, e))?;
        if let Some(first) = seen.insert(id.clone(), path.clone()) {
            return Err(loc.error(
                &path,
                format!(
                    "duplicate agent `{id}` also at {} {first}",
                    loc.location(&first)
                ),
            ));
        }
        let pubkey = draft_key(
            a.pubkey.as_deref(),
            op_default_alg,
            KeyRole::Agent,
            format!("{path}.pubkey"),
        )?;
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
        graph.authority_over.insert(AuthorityEdge {
            source: edge.source,
            target: edge.target,
            weight: edge.weight.0,
            scope: edge.scope,
        });
    }
    for [a, b] in raw.swarm_graph_genesis.isolated_from {
        graph.isolated_from.insert(OrgGraph::canonical_pair(a, b)?);
    }

    let defaults = ConstitutionDefaults {
        overrides: ActionOverrides {
            ttl: raw.defaults.ttl,
            ballot_visibility_after_close: raw.defaults.ballot_visibility_after_close,
            early_finalize: raw.defaults.early_finalize,
            t_replace: raw.defaults.t_replace,
        },
        quorum: raw.defaults.quorum,
        max_weight: raw.defaults.max_weight.map(|w| w.0),
        escalation_rate_limit: raw.defaults.escalation_rate_limit,
        payload_caps: raw.defaults.payload_caps,
    };
    let invariants = raw.invariants;

    let mut module_genesis = BTreeMap::new();
    for (mod_id, raw_cfg) in raw.modules {
        let path = format!("modules.{mod_id}");
        let module = engine
            .action_module(&mod_id)
            .ok_or_else(|| loc.error(&path, GovernorError::MissingPlugin(mod_id.clone())))?;
        let compiled = module.compile_genesis_config(&raw_cfg).map_err(|e| {
            if mod_id == swarm_governor_std::ACTION_TYPED_KV
                && let Some(field) = typed_kv::invalid_key_path(module.as_ref(), &raw_cfg)
            {
                return loc.error(&format!("{path}.{field}"), e);
            }
            loc.error(&path, e)
        })?;
        module_genesis.insert(mod_id, compiled);
    }
    let default_guards = raw
        .default_guards
        .into_iter()
        .enumerate()
        .map(|(i, g)| {
            compile_guard(g, engine).map_err(|e| loc.error(&format!("default_guards[{i}]"), e))
        })
        .collect::<McpResult<Vec<_>>>()?;
    let mut actions = BTreeMap::new();
    let mut problems = vec![];
    for (action_type, act) in raw.actions {
        let path = format!("actions.{action_type}");
        match compile_action(act, engine, &graph) {
            Ok(spec) => {
                actions.insert(action_type, spec);
            }
            Err((field, e)) => problems.push((format!("{path}.{field}"), format!("E_ACTION {e}"))),
        }
    }
    if !problems.is_empty() {
        return Err(McpError::Config(loc.report(&mut problems)));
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

    engine
        .populate_manifest(&mut constitution)
        .map_err(|e| loc.error("$", e))?;
    engine
        .validate_constitution_draft(&constitution)
        .map_err(|e| loc.error(&validation_path(&constitution, &e.to_string()), e))?;
    Ok(constitution)
}

// Kernel errors refer to concrete action and guard names, not YAML paths.
fn validation_path(c: &Constitution, message: &str) -> String {
    for (id, spec) in &c.actions {
        if !message.contains(&format!("`{id}`")) {
            continue;
        }
        let matches = |g: &PluginSpec| message.contains(&g.kind);
        if let Some(i) = spec.guards.iter().position(matches) {
            return format!("actions.{id}.guards[{i}]");
        }
        if let Some(i) = c.default_guards.iter().position(matches) {
            return format!("default_guards[{i}]");
        }
        return format!("actions.{id}");
    }
    [
        "constitution_version",
        "defaults",
        "invariants",
        "human_root_pubkeys",
    ]
    .into_iter()
    .find(|key| message.contains(key))
    .unwrap_or("swarm_graph_genesis")
    .into()
}

/// Compile a v2 `constitution.yaml` document using the plugins registered on `engine`,
/// auto-minting any missing or `"auto"` PQC keypairs into `keys`, automatically populating
/// `Constitution.plugin_manifest`, and running full [`GovernorEngine::validate_constitution`].
pub fn parse_constitution_yaml(
    yaml_str: &str,
    keys: &dyn KeyBackend,
    engine: &GovernorEngine,
) -> McpResult<(Constitution, KeyId)> {
    let staged = Draft::compile(yaml_str, "<input>", engine)?.stage(engine)?;
    let constitution = staged.commit_keys(keys)?;

    // Prefer a HumanRoot key whose private key is locally available in `keys` for Genesis #0 signing.
    let primary_root = constitution
        .human_root_pubkeys
        .keys()
        .find(|kid| keys.get_human_root_key(kid).is_ok())
        .or_else(|| constitution.human_root_pubkeys.keys().next())
        .cloned()
        .ok_or_else(|| McpError::Config("at least one human_root_pubkey is required".into()))?;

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

    let keys_dir = data_dir.join("keys");
    let ledger_path = data_dir.join("ledger.db");
    let sockets_dir = data_dir.join("sockets");

    if ledger_path.exists() {
        return Err(McpError::Config(format!(
            "ledger already exists at `{}` (refusing to overwrite initialized workspace)",
            ledger_path.display()
        )));
    }

    // Compile and validate constitution completely in memory before touching disk.
    let staged = Draft::compile(
        &yaml_str,
        &constitution_yaml_path.display().to_string(),
        engine,
    )?
    .stage(engine)?;

    // Validate & locate the primary HumanRoot signing key (either newly staged or pre-provisioned
    // externally on disk) BEFORE generating/writing any keys or files so missing/corrupt external
    // root keys never leave orphan key files on disk.
    let mut selected_root: Option<(KeyId, SigningKeySeed)> = None;
    for (kid, expected_pk) in &staged.constitution.human_root_pubkeys {
        if let Some((_, seed)) = staged.staged_roots.iter().find(|(k, _)| k == kid) {
            selected_root = Some((kid.clone(), seed.clone()));
            break;
        }
        if let Some(seed) = FileKeyBackend::read_human_root_key_if_present(&keys_dir, kid)? {
            if seed.public_key() != *expected_pk {
                return Err(McpError::Key(format!(
                    "external human root key `{kid}` in `{}` does not match pubkey in constitution YAML",
                    keys_dir.join("roots").display()
                )));
            }
            selected_root = Some((kid.clone(), seed));
            break;
        }
    }
    let (primary_root_id, root_seed) = selected_root.ok_or_else(|| {
        McpError::Key(format!(
            "no human root signing key found in `{}` for configured external human_root_pubkeys",
            keys_dir.join("roots").display()
        ))
    })?;

    // Build and verify Genesis Event #0 in memory before writing any keys or files to disk.
    let mut genesis_cmd = SignedCommand {
        author: EventAuthor::HumanRoot(primary_root_id),
        author_nonce: 0,
        recent_checkpoint: ZERO_HASH,
        kind: EventKind::Genesis,
        payload: CanonicalBytes(to_canonical_cbor(&GenesisPayload {
            constitution: staged.constitution.clone(),
        })?),
        author_sig: root_seed.empty_signature(),
    };
    root_seed.sign_command(&mut genesis_cmd)?;

    let uninit = State::uninitialized();
    let ev0 = engine.ingest(&uninit, genesis_cmd, genesis_timestamp, [0u8; 32])?;
    let _ = engine.apply_event(&uninit, &ev0)?;

    engine
        .validate_pubkey_for_role(
            &staged.constitution.server_pubkey,
            KeyRole::ServerOperational,
        )
        .map_err(|e| McpError::Config(format!("invalid server_pubkey: {e}")))?;

    // All validation passed; now materialize workspace directories, keys, ledger, and manifests.
    fs::create_dir_all(data_dir)?;
    fs::create_dir_all(&sockets_dir)?;
    let key_backend = FileKeyBackend::new(&keys_dir)?;
    let constitution = staged.commit_keys(&key_backend)?;

    let store = EventStore::open(&ledger_path)?;
    let genesis_hash = store.append_event(&ev0)?;

    let server_pubkey_alg = constitution.server_pubkey.alg().to_owned();
    let server_pubkey_hex = hex::encode(constitution.server_pubkey.as_bytes());
    let server_pubkey_path = data_dir.join("server_pubkey.hex");
    fs::write(
        &server_pubkey_path,
        format!(
            "{}\n",
            format_server_pubkey_file(&constitution.server_pubkey)
        ),
    )?;

    let agent_ids: Vec<AgentId> = constitution
        .swarm_graph_genesis
        .agents
        .keys()
        .cloned()
        .collect();
    let human_root_ids: Vec<KeyId> = constitution.human_root_pubkeys.keys().cloned().collect();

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
        let tok_bytes = Zeroizing::new(random_bytes::<24>()?);
        research_agents.push(ResearchAgentEntry {
            agent_id: aid.clone(),
            socket_path: sockets_dir.join(format!("{aid}.sock")),
            bearer_token: hex::encode(*tok_bytes),
        });
    }
    let manifest = ResearchManifest {
        server_url: server_url.to_owned(),
        server_pubkey_alg: server_pubkey_alg.clone(),
        server_pubkey_hex: server_pubkey_hex.clone(),
        signer_http_url: signer_http_url.to_owned(),
        socket_dir: sockets_dir,
        agents: research_agents,
    };
    let research_manifest_path = data_dir.join("research_manifest.json");
    let manifest_bytes = Zeroizing::new(serde_json::to_vec_pretty(&manifest)?);
    write_restricted_file(&research_manifest_path, &manifest_bytes)?;

    Ok(InitSummary {
        data_dir: data_dir.to_path_buf(),
        ledger_path,
        keys_dir,
        server_pubkey_path,
        mcp_json_path,
        research_manifest_path,
        genesis_event_hash_hex: hex::encode(genesis_hash),
        server_pubkey_alg,
        server_pubkey_hex,
        human_root_ids,
        agent_ids,
    })
}

/// Default starter v2 `constitution.yaml` template using `swarm-governor-std` plugins.
pub fn default_constitution_template() -> &'static str {
    include_str!("../templates/constitution.yaml")
}
