#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use swarm_governor_core::crypto::MockSignatureScheme;
use swarm_governor_core::payloads::GenesisPayload;
use swarm_governor_core::*;
use swarm_governor_std::{
    ActiveProposalCapConfig, CooldownAndRevisionsConfig, DEFAULT_COOLDOWN_SECS,
    DEFAULT_MAX_ACTIVE_PROPOSALS, DEFAULT_MAX_REVISIONS, DEFAULT_REVISION_WINDOW_SECS,
    register_std_plugins,
};

pub struct TestHarness {
    pub engine: GovernorEngine,
    pub state: State,
    pub events: Vec<Event>,
    pub root_key_id: KeyId,
    pub root_pk: PublicKey,
    pub server_pk: PublicKey,
    pub server_cp_pk: PublicKey,
    pub agent_pks: BTreeMap<AgentId, PublicKey>,
    pub now: i64,
    entropy_counter: u64,
}

impl TestHarness {
    pub fn new(
        constitution: Constitution,
        root_key_id: KeyId,
        root_pk: PublicKey,
        server_pk: PublicKey,
        server_cp_pk: PublicKey,
        start_now: i64,
    ) -> Self {
        let engine =
            MockSignatureScheme::register_all(register_std_plugins(GovernorEngine::builder()))
                .build();
        Self::with_engine(
            engine,
            constitution,
            root_key_id,
            root_pk,
            server_pk,
            server_cp_pk,
            start_now,
        )
    }

    pub fn with_engine(
        engine: GovernorEngine,
        mut constitution: Constitution,
        root_key_id: KeyId,
        root_pk: PublicKey,
        server_pk: PublicKey,
        server_cp_pk: PublicKey,
        start_now: i64,
    ) -> Self {
        let agent_pks: BTreeMap<AgentId, PublicKey> = constitution
            .swarm_graph_genesis
            .agents
            .iter()
            .map(|(id, node)| (id.clone(), node.pubkey.clone()))
            .collect();
        constitution
            .human_root_pubkeys
            .insert(root_key_id.clone(), root_pk.clone());
        constitution.server_pubkey = server_pk.clone();
        constitution.server_checkpoint_pubkey = server_cp_pk.clone();
        if constitution.plugin_manifest.is_empty() {
            engine.populate_manifest(&mut constitution).unwrap();
        }

        let payload = CanonicalBytes(to_canonical_cbor(&GenesisPayload { constitution }).unwrap());
        let mut cmd = SignedCommand {
            author: EventAuthor::HumanRoot(root_key_id.clone()),
            author_nonce: 0,
            recent_checkpoint: ZERO_HASH,
            kind: EventKind::Genesis,
            payload,
            author_sig: Signature::empty(root_pk.alg()),
        };
        MockSignatureScheme::sign_command(&mut cmd, &root_pk).unwrap();

        let state = State::uninitialized();
        let ev = engine.ingest(&state, cmd, start_now, [0u8; 32]).unwrap();
        let (next, effects) = engine.apply_event(&state, &ev).unwrap();
        assert!(effects.is_empty());

        Self {
            engine,
            state: next,
            events: vec![ev],
            root_key_id,
            root_pk,
            server_pk,
            server_cp_pk,
            agent_pks,
            now: start_now,
            entropy_counter: 1,
        }
    }

    pub fn new_mock(
        graph: OrgGraph,
        actions: BTreeMap<ActionType, ActionSpec>,
        defaults: ConstitutionDefaults,
        start_now: i64,
    ) -> Self {
        let root_id = KeyId::new("root-1");
        let root_pk = MockSignatureScheme::slh_dsa_pubkey("root-1");
        let server_pk = MockSignatureScheme::ml_dsa_pubkey("server");
        let server_cp_pk = MockSignatureScheme::slh_dsa_pubkey("server-cp");
        let constitution = Constitution {
            constitution_version: CONSTITUTION_VERSION,
            plugin_manifest: PluginManifest::new(),
            human_root_pubkeys: BTreeMap::from([(root_id.clone(), root_pk.clone())]),
            server_pubkey: server_pk.clone(),
            server_checkpoint_pubkey: server_cp_pk.clone(),
            swarm_graph_genesis: graph,
            defaults,
            invariants: ConstitutionInvariants {
                mutable_constitution: false,
                always_allow_human_escalation: true,
                protected_rules: vec!["never_disable_human_escalation".into()],
            },
            module_genesis: BTreeMap::new(),
            default_guards: standard_default_guards(),
            actions,
        };
        Self::new(
            constitution,
            root_id,
            root_pk,
            server_pk,
            server_cp_pk,
            start_now,
        )
    }

    pub fn next_entropy(&mut self) -> [u8; 32] {
        self.entropy_counter += 1;
        blake3_hash(&self.entropy_counter.to_le_bytes())
    }

    pub fn submit<T: serde::Serialize>(
        &mut self,
        author: EventAuthor,
        kind: EventKind,
        body: &T,
    ) -> Result<(Event, Vec<Effect>), GovernorError> {
        let pk = match &author {
            EventAuthor::HumanRoot(_) => self.root_pk.clone(),
            EventAuthor::Server if kind == EventKind::Checkpoint => self.server_cp_pk.clone(),
            EventAuthor::Server => self.server_pk.clone(),
            EventAuthor::Agent(id) => self
                .agent_pks
                .get(id)
                .cloned()
                .unwrap_or_else(|| MockSignatureScheme::ml_dsa_pubkey("unknown")),
        };
        let mut cmd = SignedCommand {
            author: author.clone(),
            author_nonce: self.state.expected_next_nonce(&author),
            recent_checkpoint: self.state.latest_checkpoint_hash().unwrap_or(ZERO_HASH),
            kind,
            payload: CanonicalBytes(to_canonical_cbor(body)?),
            author_sig: Signature::empty(pk.alg()),
        };
        MockSignatureScheme::sign_command(&mut cmd, &pk)?;
        let entropy = self.next_entropy();
        let ev = self.engine.ingest(&self.state, cmd, self.now, entropy)?;
        let (next, effects) = self.engine.apply_event(&self.state, &ev)?;
        self.state = next;
        self.events.push(ev.clone());
        Ok((ev, effects))
    }

    pub fn emit_checkpoint(&mut self) -> Event {
        let body = CheckpointBody {
            checkpoint_id: self.state.last_checkpoint_id + 1,
            covers_seq: self.state.last_seq,
            covers_head_hash: self.state.head_hash.0,
            state_root_hash: self.state.state_root_hash().unwrap(),
        };
        self.submit(EventAuthor::Server, EventKind::Checkpoint, &body)
            .unwrap()
            .0
    }

    pub fn verify_full_replay(&self) {
        let replayed = self.engine.verify_event_chain(&self.events).unwrap();
        assert_eq!(
            replayed.state_root_hash().unwrap(),
            self.state.state_root_hash().unwrap()
        );
        assert_eq!(replayed, self.state);
    }
}

pub fn standard_default_guards() -> Vec<PluginSpec> {
    vec![
        ActiveProposalCapConfig::spec(DEFAULT_MAX_ACTIVE_PROPOSALS).unwrap(),
        CooldownAndRevisionsConfig::spec(
            DEFAULT_COOLDOWN_SECS,
            DEFAULT_MAX_REVISIONS,
            DEFAULT_REVISION_WINDOW_SECS,
        )
        .unwrap(),
    ]
}

pub fn add_group(graph: &mut OrgGraph, id: &str, kind: GroupKind) {
    graph.groups.insert(
        GroupId::new(id),
        GroupNode {
            kind,
            metadata: BTreeMap::new(),
        },
    );
}

pub fn add_agent(graph: &mut OrgGraph, id: &str, pubkey: PublicKey, groups: &[&str]) {
    let aid = AgentId::new(id);
    graph.agents.insert(
        aid.clone(),
        AgentNode {
            pubkey,
            status: AgentStatus::Active,
            strikes: 0,
            metadata: BTreeMap::new(),
        },
    );
    if !groups.is_empty() {
        graph.member_of.insert(
            aid,
            groups
                .iter()
                .map(|g| GroupId::new(*g))
                .collect::<BTreeSet<_>>(),
        );
    }
}

pub fn sanction_schema() -> ParamsSchema {
    BTreeMap::from([
        (
            "target_agent".into(),
            ParamFieldSpec {
                ty: ParamType::AgentId,
                required: true,
            },
        ),
        (
            "mode".into(),
            ParamFieldSpec {
                ty: ParamType::Enum {
                    variants: vec!["admonish".into(), "suspend".into(), "expel".into()],
                },
                required: true,
            },
        ),
        (
            "duration_secs".into(),
            ParamFieldSpec {
                ty: ParamType::U64 {
                    min: Some(60),
                    max: Some(86400),
                },
                required: false,
            },
        ),
    ])
}
