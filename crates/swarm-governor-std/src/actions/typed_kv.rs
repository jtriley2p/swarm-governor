//! `std.typed_kv` — constitutionally declared, schema-bounded operational key-value store.
//!
//! Declares typed keys (`u64`, `bool`, `string`, `string_list`) and bounds in genesis config,
//! restricts mutations per action via `allowed_keys`, and tracks per-key/per-list-item proposal
//! provenance so `auditor_only` and `IsolatedFrom` values stay redacted in agent projections.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use swarm_governor_core::{
    ActionModule, ActionSpec, ActionType, AgentId, CanonicalBytes, CanonicalValue, Constitution,
    Effect, ExecutionContext, GovernorError, PayloadCaps, PluginSpec, ProposalId, ProposalState,
    State, TypedParams, TypedValue, from_canonical_cbor, to_canonical_cbor, validate_string_list,
};

/// Plugin identifier for [`TypedKvActionModule`] (`"std.typed_kv"`).
pub const ACTION_TYPED_KV: &str = "std.typed_kv";

/// Supported typed key schemas inside `std.typed_kv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TypedKvKeyType {
    /// Unsigned 64-bit integer with optional inclusive `[min, max]` bounds.
    U64 {
        /// Optional inclusive lower bound.
        #[serde(default)]
        min: Option<u64>,
        /// Optional inclusive upper bound.
        #[serde(default)]
        max: Option<u64>,
    },
    /// Boolean flag.
    Bool,
    /// UTF-8 string bounded by `max_bytes` (or `PayloadCaps::max_summary_bytes`).
    String {
        /// Optional byte-length cap override.
        #[serde(default)]
        max_bytes: Option<usize>,
    },
    /// Set-like list of non-empty strings mutated via `add`, `remove`, or `clear`.
    StringList {
        /// Optional maximum element count override.
        #[serde(default)]
        max_items: Option<usize>,
        /// Optional per-element byte-length cap override.
        #[serde(default)]
        max_item_bytes: Option<usize>,
    },
}

/// Stored runtime value for a key in `std.typed_kv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypedKvValue {
    /// Unsigned 64-bit integer value.
    U64(u64),
    /// Boolean value.
    Bool(bool),
    /// UTF-8 string value.
    String(String),
    /// Ordered list of unique non-empty strings.
    StringList(Vec<String>),
}

impl TypedKvValue {
    /// Convert this typed KV value into a float-free [`CanonicalValue`].
    pub fn to_canonical_value(&self) -> CanonicalValue {
        match self {
            Self::U64(v) => CanonicalValue::Int(i128::from(*v)),
            Self::Bool(b) => CanonicalValue::Bool(*b),
            Self::String(s) => CanonicalValue::String(s.clone()),
            Self::StringList(items) => {
                CanonicalValue::Array(items.iter().cloned().map(CanonicalValue::String).collect())
            }
        }
    }

    /// Return the inner `u64` if this is [`TypedKvValue::U64`].
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(v) => Some(*v),
            _ => None,
        }
    }

    /// Return the inner `bool` if this is [`TypedKvValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Return the inner string slice if this is [`TypedKvValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Return the inner slice if this is [`TypedKvValue::StringList`].
    pub fn as_string_list(&self) -> Option<&[String]> {
        match self {
            Self::StringList(v) => Some(v.as_slice()),
            _ => None,
        }
    }
}

/// Schema + initial value for one key in `std.typed_kv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedKvKeySpec {
    /// Declared value type and optional bounds.
    #[serde(rename = "type")]
    pub ty: TypedKvKeyType,
    /// Genesis initial value (validated against `ty` and constitutional `PayloadCaps`).
    pub initial: TypedKvValue,
}

/// Genesis configuration for `std.typed_kv` (`Constitution.module_genesis["std.typed_kv"]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedKvGenesisConfig {
    /// Declared keys mapped to their schema and initial value.
    pub keys: BTreeMap<String, TypedKvKeySpec>,
}

impl TypedKvGenesisConfig {
    /// Encode this genesis config as canonical CBOR bytes.
    pub fn to_bytes(&self) -> Result<CanonicalBytes, GovernorError> {
        Ok(CanonicalBytes(to_canonical_cbor(self)?))
    }

    /// Validate key names and explicit schema bounds without enforcing default `PayloadCaps`
    /// (constitution-specific `PayloadCaps` are enforced during `validate_genesis_config` / `init_state`).
    pub fn validate_structure(&self) -> Result<(), GovernorError> {
        for (name, spec) in &self.keys {
            if name.trim().is_empty() {
                return Err(GovernorError::InvalidPluginConfig {
                    plugin: ACTION_TYPED_KV.to_owned(),
                    message: "key name must be non-empty".into(),
                });
            }
            if let TypedKvKeyType::U64 {
                min: Some(lo),
                max: Some(hi),
            } = spec.ty
                && lo > hi
            {
                return Err(GovernorError::InvalidPluginConfig {
                    plugin: ACTION_TYPED_KV.to_owned(),
                    message: format!("key `{name}` has invalid u64 bounds [{lo}, {hi}]"),
                });
            }
            // Validate initial value against explicit per-key bounds only.
            let unbounded_caps = PayloadCaps {
                max_reason_bytes: usize::MAX,
                max_summary_bytes: usize::MAX,
                max_evidence_refs: usize::MAX,
                max_evidence_bytes: usize::MAX,
                max_list_items: usize::MAX,
                max_list_item_bytes: usize::MAX,
            };
            validate_kv_value(name, &spec.initial, &spec.ty, &unbounded_caps)?;
        }
        Ok(())
    }

    /// Validate structure and all initial values against explicit bounds and `caps`.
    pub fn validate(&self, caps: &PayloadCaps) -> Result<(), GovernorError> {
        self.validate_structure()?;
        for (name, spec) in &self.keys {
            validate_kv_value(name, &spec.initial, &spec.ty, caps)?;
        }
        Ok(())
    }
}

/// Per-action config for a proposal action mutating keys in `std.typed_kv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedKvActionConfig {
    /// Non-empty subset of genesis keys that this action is authorized to mutate.
    pub allowed_keys: BTreeSet<String>,
}

impl TypedKvActionConfig {
    /// Encode a [`PluginSpec`] targeting [`ACTION_TYPED_KV`].
    pub fn spec(allowed_keys: BTreeSet<String>) -> Result<PluginSpec, GovernorError> {
        PluginSpec::from_config(ACTION_TYPED_KV, &Self { allowed_keys })
    }
}

/// Persistent state stored under `State.module_state["std.typed_kv"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedKvState {
    /// Immutable key schemas initialized from genesis config.
    pub schema: BTreeMap<String, TypedKvKeyType>,
    /// Current runtime values keyed by key name.
    pub values: BTreeMap<String, TypedKvValue>,
    /// Originating proposal ID for the latest mutation of each key (omitted for genesis defaults).
    #[serde(default)]
    pub last_updated_by: BTreeMap<String, ProposalId>,
    /// Per-element originating proposal IDs for `StringList` keys so a subsequent public
    /// `ListAdd` / `ListRemove` cannot overwrite provenance and declassify hidden items.
    #[serde(default)]
    pub list_item_updated_by: BTreeMap<String, BTreeMap<String, ProposalId>>,
}

/// Raw YAML-friendly genesis key spec where `initial` is an untagged `CanonicalValue`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTypedKvKeySpec {
    #[serde(rename = "type")]
    ty: TypedKvKeyType,
    initial: CanonicalValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTypedKvGenesisConfig {
    keys: BTreeMap<String, RawTypedKvKeySpec>,
}

enum KvMutation {
    Set(TypedKvValue),
    ListAdd(String),
    ListRemove(String),
    ListClear,
}

/// Standard schema-bounded operational key-value [`ActionModule`].
#[derive(Debug, Default, Clone, Copy)]
pub struct TypedKvActionModule;

impl TypedKvActionModule {
    /// Validate the action schema and its key references against a supplied
    /// namespace, including symbolic key parameters during source compilation.
    pub fn validate_key_references(
        action_type: &ActionType,
        spec: &ActionSpec,
        cfg: &TypedKvActionConfig,
        declared: impl Fn(&str) -> bool,
    ) -> Result<(), GovernorError> {
        for key in &cfg.allowed_keys {
            if !declared(key) {
                return Err(GovernorError::InvalidConstitution(format!(
                    "std.typed_kv action `{action_type}` references undeclared key `{key}`"
                )));
            }
        }
        if spec.params_schema.contains_key("key") && spec.params_schema.contains_key("param") {
            return Err(GovernorError::InvalidConstitution(format!(
                "std.typed_kv action `{action_type}` cannot declare both `key` and `param` in params_schema"
            )));
        }
        let has_key_param = spec
            .params_schema
            .get("key")
            .or_else(|| spec.params_schema.get("param"))
            .is_some_and(|f| {
                matches!(
                    f.ty,
                    swarm_governor_core::ParamType::Enum { .. }
                        | swarm_governor_core::ParamType::String { .. }
                )
            });
        if !has_key_param {
            return Err(GovernorError::InvalidConstitution(format!(
                "std.typed_kv action `{action_type}` must declare string/enum `key` (or `param`) in params_schema"
            )));
        }
        Ok(())
    }

    /// Read the current `TypedKvState` from `State.module_state`.
    pub fn read_state(state: &State) -> Result<TypedKvState, GovernorError> {
        match state.module_state_entry(ACTION_TYPED_KV) {
            Some(bytes) => from_canonical_cbor(bytes.as_slice()),
            None => Ok(TypedKvState::default()),
        }
    }

    fn decode_genesis_cfg(bytes: &CanonicalBytes) -> Result<TypedKvGenesisConfig, GovernorError> {
        let val: CanonicalValue = from_canonical_cbor(bytes.as_slice()).map_err(|e| {
            GovernorError::InvalidPluginConfig {
                plugin: ACTION_TYPED_KV.to_owned(),
                message: e.to_string(),
            }
        })?;
        if val.is_null() {
            return Ok(TypedKvGenesisConfig::default());
        }
        from_canonical_cbor(bytes.as_slice()).map_err(|e| GovernorError::InvalidPluginConfig {
            plugin: ACTION_TYPED_KV.to_owned(),
            message: e.to_string(),
        })
    }
}

impl ActionModule for TypedKvActionModule {
    fn id(&self) -> &'static str {
        ACTION_TYPED_KV
    }

    fn compile_genesis_config(
        &self,
        raw: &CanonicalValue,
    ) -> Result<CanonicalBytes, GovernorError> {
        if raw.is_null() {
            return TypedKvGenesisConfig::default().to_bytes();
        }
        let parsed: RawTypedKvGenesisConfig =
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?;
        let mut keys = BTreeMap::new();
        for (name, spec) in parsed.keys {
            let initial = parse_initial_value(&name, &spec.ty, &spec.initial)?;
            keys.insert(
                name,
                TypedKvKeySpec {
                    ty: spec.ty,
                    initial,
                },
            );
        }
        let cfg = TypedKvGenesisConfig { keys };
        cfg.validate_structure()?;
        cfg.to_bytes()
    }

    fn validate_genesis_config(
        &self,
        genesis_cfg: &CanonicalBytes,
        constitution: &Constitution,
    ) -> Result<(), GovernorError> {
        Self::decode_genesis_cfg(genesis_cfg)?.validate(&constitution.payload_caps())
    }

    fn init_state(
        &self,
        genesis_cfg: &CanonicalBytes,
        constitution: &Constitution,
    ) -> Result<Option<CanonicalBytes>, GovernorError> {
        let cfg = Self::decode_genesis_cfg(genesis_cfg)?;
        cfg.validate(&constitution.payload_caps())?;
        let mut schema = BTreeMap::new();
        let mut values = BTreeMap::new();
        for (name, spec) in cfg.keys {
            schema.insert(name.clone(), spec.ty);
            values.insert(name, spec.initial);
        }
        let state = TypedKvState {
            schema,
            values,
            last_updated_by: BTreeMap::new(),
            list_item_updated_by: BTreeMap::new(),
        };
        Ok(Some(CanonicalBytes(to_canonical_cbor(&state)?)))
    }

    fn compile_action_config(&self, raw: &CanonicalValue) -> Result<CanonicalBytes, GovernorError> {
        let cfg: TypedKvActionConfig =
            raw.deserialize_into()
                .map_err(|e| GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                })?;
        if cfg.allowed_keys.is_empty() {
            return Err(GovernorError::InvalidPluginConfig {
                plugin: self.id().to_owned(),
                message: "allowed_keys must be non-empty".into(),
            });
        }
        Ok(CanonicalBytes(to_canonical_cbor(&cfg)?))
    }

    fn validate_action_spec(
        &self,
        constitution: &Constitution,
        action_type: &ActionType,
        spec: &ActionSpec,
    ) -> Result<(), GovernorError> {
        let cfg: TypedKvActionConfig =
            from_canonical_cbor(spec.module.config.as_slice()).map_err(|e| {
                GovernorError::InvalidPluginConfig {
                    plugin: self.id().to_owned(),
                    message: e.to_string(),
                }
            })?;
        if cfg.allowed_keys.is_empty() {
            return Err(GovernorError::InvalidConstitution(format!(
                "std.typed_kv action `{action_type}` must specify non-empty allowed_keys"
            )));
        }
        let genesis = match constitution.module_genesis.get(ACTION_TYPED_KV) {
            Some(bytes) => Self::decode_genesis_cfg(bytes)?,
            None => {
                return Err(GovernorError::InvalidConstitution(format!(
                    "std.typed_kv action `{action_type}` requires modules.std.typed_kv genesis config"
                )));
            }
        };
        Self::validate_key_references(action_type, spec, &cfg, |key| {
            genesis.keys.contains_key(key)
        })
    }

    fn validate_proposal(
        &self,
        state: &State,
        spec: &ActionSpec,
        _proposer: &AgentId,
        params: &TypedParams,
    ) -> Result<(), GovernorError> {
        let cfg: TypedKvActionConfig = from_canonical_cbor(spec.module.config.as_slice())?;
        let kv_state = Self::read_state(state)?;
        let caps = state.constitution()?.payload_caps();
        let (_key, _mutation) = parse_and_validate_mutation(params, &cfg, &kv_state, &caps)?;
        Ok(())
    }

    fn execute(
        &self,
        state: &mut State,
        ctx: &ExecutionContext<'_>,
        spec: &ActionSpec,
        proposal: &ProposalState,
        effects: &mut Vec<Effect>,
    ) -> Result<(), GovernorError> {
        let cfg: TypedKvActionConfig = from_canonical_cbor(spec.module.config.as_slice())?;
        let mut kv_state = Self::read_state(state)?;
        let caps = ctx.constitution.payload_caps();
        let (key, mutation) =
            parse_and_validate_mutation(&proposal.params, &cfg, &kv_state, &caps)?;
        let key_owned = key.to_owned();
        let key_ty = kv_state
            .schema
            .get(&key_owned)
            .ok_or_else(|| {
                GovernorError::InvalidParams(format!("unknown typed_kv key `{key_owned}`"))
            })?
            .clone();

        match mutation {
            KvMutation::Set(val) => {
                if let TypedKvValue::StringList(ref items) = val {
                    let per_item = items
                        .iter()
                        .map(|s| (s.clone(), proposal.id.clone()))
                        .collect();
                    kv_state
                        .list_item_updated_by
                        .insert(key_owned.clone(), per_item);
                } else {
                    kv_state.list_item_updated_by.remove(&key_owned);
                }
                kv_state.values.insert(key_owned.clone(), val);
                kv_state
                    .last_updated_by
                    .insert(key_owned, proposal.id.clone());
            }
            KvMutation::ListAdd(item) => {
                let max_items = match key_ty {
                    TypedKvKeyType::StringList { max_items, .. } => {
                        max_items.unwrap_or(caps.max_list_items)
                    }
                    _ => unreachable!("validated above"),
                };
                if let Some(TypedKvValue::StringList(list)) = kv_state.values.get_mut(&key_owned)
                    && !list.contains(&item)
                {
                    if list.len() < max_items {
                        list.push(item.clone());
                        kv_state
                            .list_item_updated_by
                            .entry(key_owned.clone())
                            .or_default()
                            .insert(item, proposal.id.clone());
                        kv_state
                            .last_updated_by
                            .insert(key_owned, proposal.id.clone());
                    } else {
                        effects.push(Effect::HumanAlert {
                            code: "typed_kv_list_full".into(),
                            message: format!(
                                "passed typed_kv proposal `{}` could not append to `{key_owned}` (already at max_items {max_items})",
                                proposal.id
                            ),
                            proposal_id: Some(proposal.id.clone()),
                            seq: ctx.resolving_seq,
                        });
                    }
                }
            }
            KvMutation::ListRemove(item) => {
                if let Some(TypedKvValue::StringList(list)) = kv_state.values.get_mut(&key_owned) {
                    let before_len = list.len();
                    list.retain(|x| x != &item);
                    if list.len() < before_len {
                        if let Some(per_item) = kv_state.list_item_updated_by.get_mut(&key_owned) {
                            per_item.remove(&item);
                            if per_item.is_empty() {
                                kv_state.list_item_updated_by.remove(&key_owned);
                            }
                        }
                        kv_state
                            .last_updated_by
                            .insert(key_owned, proposal.id.clone());
                    }
                }
            }
            KvMutation::ListClear => {
                if let Some(TypedKvValue::StringList(list)) = kv_state.values.get_mut(&key_owned)
                    && !list.is_empty()
                {
                    list.clear();
                    kv_state.list_item_updated_by.remove(&key_owned);
                    kv_state
                        .last_updated_by
                        .insert(key_owned, proposal.id.clone());
                }
            }
        }

        state.set_module_state(
            ACTION_TYPED_KV,
            CanonicalBytes(to_canonical_cbor(&kv_state)?),
        );
        Ok(())
    }

    fn project_state(&self, state: &State) -> Result<Option<CanonicalValue>, GovernorError> {
        let Some(bytes) = state.module_state_entry(ACTION_TYPED_KV) else {
            return Ok(None);
        };
        let kv_state: TypedKvState = from_canonical_cbor(bytes.as_slice())?;
        let mut map = BTreeMap::new();
        for (k, v) in &kv_state.values {
            map.insert(k.clone(), v.to_canonical_value());
        }
        Ok(Some(CanonicalValue::Map(map)))
    }
}

fn parse_initial_value(
    name: &str,
    ty: &TypedKvKeyType,
    raw: &CanonicalValue,
) -> Result<TypedKvValue, GovernorError> {
    let err = |msg: &str| GovernorError::InvalidPluginConfig {
        plugin: ACTION_TYPED_KV.to_owned(),
        message: format!("key `{name}` initial value {msg}"),
    };
    match ty {
        TypedKvKeyType::U64 { .. } => raw
            .as_u64()
            .map(TypedKvValue::U64)
            .ok_or_else(|| err("must be an unsigned integer")),
        TypedKvKeyType::Bool => raw
            .as_bool()
            .map(TypedKvValue::Bool)
            .ok_or_else(|| err("must be a boolean")),
        TypedKvKeyType::String { .. } => raw
            .as_str()
            .map(|s| TypedKvValue::String(s.to_owned()))
            .ok_or_else(|| err("must be a string")),
        TypedKvKeyType::StringList { .. } => {
            let arr = raw
                .as_array()
                .ok_or_else(|| err("must be a string array"))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| err("must contain only strings"))?;
                out.push(s.to_owned());
            }
            Ok(TypedKvValue::StringList(out))
        }
    }
}

fn validate_kv_value(
    name: &str,
    val: &TypedKvValue,
    ty: &TypedKvKeyType,
    caps: &PayloadCaps,
) -> Result<(), GovernorError> {
    match (val, ty) {
        (TypedKvValue::U64(v), TypedKvKeyType::U64 { min, max }) => {
            if let Some(lo) = min
                && v < lo
            {
                return Err(GovernorError::InvalidParams(format!(
                    "typed_kv key `{name}` value {v} below min {lo}"
                )));
            }
            if let Some(hi) = max
                && v > hi
            {
                return Err(GovernorError::InvalidParams(format!(
                    "typed_kv key `{name}` value {v} above max {hi}"
                )));
            }
            Ok(())
        }
        (TypedKvValue::Bool(_), TypedKvKeyType::Bool) => Ok(()),
        (TypedKvValue::String(s), TypedKvKeyType::String { max_bytes }) => {
            let cap = max_bytes.unwrap_or(caps.max_summary_bytes);
            if s.len() > cap {
                return Err(GovernorError::InvalidParams(format!(
                    "typed_kv key `{name}` string exceeds max_bytes ({} > {cap})",
                    s.len()
                )));
            }
            Ok(())
        }
        (
            TypedKvValue::StringList(items),
            TypedKvKeyType::StringList {
                max_items,
                max_item_bytes,
            },
        ) => {
            validate_string_list(
                items,
                max_items.unwrap_or(caps.max_list_items),
                max_item_bytes.unwrap_or(caps.max_list_item_bytes),
                name,
            )?;
            if items.iter().any(|s| s.trim().is_empty()) {
                return Err(GovernorError::InvalidParams(format!(
                    "typed_kv key `{name}` string_list items must be non-empty / non-whitespace"
                )));
            }
            Ok(())
        }
        _ => Err(GovernorError::InvalidParams(format!(
            "typed_kv key `{name}` value type mismatch"
        ))),
    }
}

const KV_RESERVED_FIELDS: &[&str] = &[
    "key",
    "param",
    "u64_value",
    "bool_value",
    "string_value",
    "value",
    "op",
    "item",
];

fn ensure_only_params(params: &TypedParams, allowed_kv: &[&str]) -> Result<(), GovernorError> {
    for k in params.keys() {
        let ks = k.as_str();
        if KV_RESERVED_FIELDS.contains(&ks) && !allowed_kv.contains(&ks) {
            return Err(GovernorError::InvalidParams(format!(
                "unexpected or unused parameter `{k}` for std.typed_kv mutation"
            )));
        }
    }
    Ok(())
}

fn parse_and_validate_mutation<'a>(
    params: &'a TypedParams,
    cfg: &TypedKvActionConfig,
    kv_state: &TypedKvState,
    caps: &PayloadCaps,
) -> Result<(&'a str, KvMutation), GovernorError> {
    let (key_field, key) = match (params.get("key"), params.get("param")) {
        (Some(_), Some(_)) => {
            return Err(GovernorError::InvalidParams(
                "std.typed_kv cannot specify both `key` and `param`".into(),
            ));
        }
        (Some(TypedValue::Enum(s) | TypedValue::String(s)), None) => ("key", s.as_str()),
        (None, Some(TypedValue::Enum(s) | TypedValue::String(s))) => ("param", s.as_str()),
        _ => {
            return Err(GovernorError::InvalidParams(
                "std.typed_kv requires enum or string `key` (or `param`)".into(),
            ));
        }
    };
    if !cfg.allowed_keys.contains(key) {
        return Err(GovernorError::InvalidParams(format!(
            "typed_kv key `{key}` is not in action allowed_keys"
        )));
    }
    let key_ty = kv_state
        .schema
        .get(key)
        .ok_or_else(|| GovernorError::InvalidParams(format!("unknown typed_kv key `{key}`")))?;

    match key_ty {
        TypedKvKeyType::U64 { .. } => {
            let (val_field, v) = match (params.get("u64_value"), params.get("value")) {
                (Some(_), Some(_)) => {
                    return Err(GovernorError::InvalidParams(format!(
                        "updating u64 key `{key}` cannot specify both `u64_value` and `value`"
                    )));
                }
                (Some(TypedValue::U64(v)), None) => ("u64_value", *v),
                (None, Some(TypedValue::U64(v))) => ("value", *v),
                _ => {
                    return Err(GovernorError::InvalidParams(format!(
                        "updating u64 key `{key}` requires `u64_value` (or `value`)"
                    )));
                }
            };
            ensure_only_params(params, &[key_field, val_field])?;
            let val = TypedKvValue::U64(v);
            validate_kv_value(key, &val, key_ty, caps)?;
            Ok((key, KvMutation::Set(val)))
        }
        TypedKvKeyType::Bool => {
            let (val_field, v) = match (params.get("bool_value"), params.get("value")) {
                (Some(_), Some(_)) => {
                    return Err(GovernorError::InvalidParams(format!(
                        "updating bool key `{key}` cannot specify both `bool_value` and `value`"
                    )));
                }
                (Some(TypedValue::Bool(v)), None) => ("bool_value", *v),
                (None, Some(TypedValue::Bool(v))) => ("value", *v),
                _ => {
                    return Err(GovernorError::InvalidParams(format!(
                        "updating bool key `{key}` requires `bool_value` (or `value`)"
                    )));
                }
            };
            ensure_only_params(params, &[key_field, val_field])?;
            Ok((key, KvMutation::Set(TypedKvValue::Bool(v))))
        }
        TypedKvKeyType::String { .. } => {
            let (val_field, v) = match (params.get("string_value"), params.get("value")) {
                (Some(_), Some(_)) => {
                    return Err(GovernorError::InvalidParams(format!(
                        "updating string key `{key}` cannot specify both `string_value` and `value`"
                    )));
                }
                (Some(TypedValue::String(v)), None) => ("string_value", v.clone()),
                (None, Some(TypedValue::String(v))) => ("value", v.clone()),
                _ => {
                    return Err(GovernorError::InvalidParams(format!(
                        "updating string key `{key}` requires `string_value` (or `value`)"
                    )));
                }
            };
            ensure_only_params(params, &[key_field, val_field])?;
            let val = TypedKvValue::String(v);
            validate_kv_value(key, &val, key_ty, caps)?;
            Ok((key, KvMutation::Set(val)))
        }
        TypedKvKeyType::StringList { max_item_bytes, .. } => {
            let op_str = match params.get("op") {
                Some(TypedValue::Enum(s)) | Some(TypedValue::String(s)) => s.as_str(),
                _ => {
                    return Err(GovernorError::InvalidParams(
                        "updating string_list key requires `op` (add|remove|clear)".into(),
                    ));
                }
            };
            let max_item = max_item_bytes.unwrap_or(caps.max_list_item_bytes);
            match op_str {
                "add" | "remove" => {
                    ensure_only_params(params, &[key_field, "op", "item"])?;
                    match params.get("item") {
                        Some(TypedValue::String(s))
                            if !s.trim().is_empty() && s.len() <= max_item =>
                        {
                            let m = if op_str == "add" {
                                KvMutation::ListAdd(s.clone())
                            } else {
                                KvMutation::ListRemove(s.clone())
                            };
                            Ok((key, m))
                        }
                        Some(TypedValue::String(_)) => Err(GovernorError::InvalidParams(format!(
                            "list `item` must be non-empty and <= {max_item} bytes"
                        ))),
                        _ => Err(GovernorError::InvalidParams(
                            "list `add`/`remove` requires string `item`".into(),
                        )),
                    }
                }
                "clear" => {
                    ensure_only_params(params, &[key_field, "op"])?;
                    Ok((key, KvMutation::ListClear))
                }
                other => Err(GovernorError::InvalidParams(format!(
                    "invalid list op `{other}`"
                ))),
            }
        }
    }
}
