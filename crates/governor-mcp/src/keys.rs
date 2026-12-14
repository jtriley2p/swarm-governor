//! Post-quantum key management (`KeyBackend` trait, `FileKeyBackend`, `InMemoryKeyBackend`),
//! ML-DSA-65 & SLH-DSA-SHA2-128s signing helpers, and runtime cryptographic envelopes:
//! - Session auth challenge-response (`governor.session_auth.v1`)
//! - Agent-scoped checkpoint header (`governor.agent_checkpoint.v1`)
//! - Action dispatch proof (`governor.dispatch_proof.v1`)
//! - Expel revocation receipt (`governor.revocation_receipt.v1`)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use governor_core::{
    AgentId, CommandId, Hash, HashBytes, KeyId, PqcPublicKey, PqcSignature, PqcVerifier,
    ProposalId, RealPqcVerifier, SignedCommand, command_signing_bytes, to_canonical_cbor,
};
use ml_dsa::{KeyExport, Keypair, MlDsa65, Seed, Signer as MlSigner, SigningKey as MlSigningKey};
use serde::{Deserialize, Serialize};
use slh_dsa::{Sha2_128s, SigningKey as SlhSigningKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{McpError, McpResult};

pub const SESSION_AUTH_DOMAIN: &str = "governor.session_auth.v1";
pub const AGENT_CHECKPOINT_DOMAIN: &str = "governor.agent_checkpoint.v1";
pub const DISPATCH_PROOF_DOMAIN: &str = "governor.dispatch_proof.v1";
pub const REVOCATION_RECEIPT_DOMAIN: &str = "governor.revocation_receipt.v1";

/// Fill a buffer using the OS CSPRNG (`getrandom`).
pub fn random_bytes<const N: usize>() -> McpResult<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| McpError::Key(format!("CSPRNG failed: {e}")))?;
    Ok(buf)
}

/// Zeroizing 32-byte ML-DSA-65 seed material (NIST FIPS 204).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65Seed {
    seed: [u8; 32],
}

impl MlDsa65Seed {
    pub fn generate() -> McpResult<Self> {
        Ok(Self {
            seed: random_bytes::<32>()?,
        })
    }

    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn signing_key(&self) -> MlSigningKey<MlDsa65> {
        MlSigningKey::<MlDsa65>::from_seed(&Seed::from(self.seed))
    }

    pub fn public_key(&self) -> PqcPublicKey {
        PqcPublicKey::MlDsa65(self.signing_key().verifying_key().to_bytes().to_vec())
    }

    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key().sign(msg).encode().to_vec()
    }

    pub fn sign_command(&self, cmd: &mut SignedCommand) -> McpResult<()> {
        let msg = command_signing_bytes(cmd)?;
        cmd.author_sig = PqcSignature::MlDsa65(self.sign_raw(&msg));
        Ok(())
    }
}

/// Zeroizing 48-byte SLH-DSA-SHA2-128s seed material (`sk_seed || sk_prf || pk_seed`, NIST FIPS 205).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SlhDsaSeed {
    sk_seed: [u8; 16],
    sk_prf: [u8; 16],
    pk_seed: [u8; 16],
}

impl SlhDsaSeed {
    pub fn generate() -> McpResult<Self> {
        Ok(Self {
            sk_seed: random_bytes::<16>()?,
            sk_prf: random_bytes::<16>()?,
            pk_seed: random_bytes::<16>()?,
        })
    }

    pub fn from_parts(sk_seed: [u8; 16], sk_prf: [u8; 16], pk_seed: [u8; 16]) -> Self {
        Self {
            sk_seed,
            sk_prf,
            pk_seed,
        }
    }

    pub fn to_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[0..16].copy_from_slice(&self.sk_seed);
        out[16..32].copy_from_slice(&self.sk_prf);
        out[32..48].copy_from_slice(&self.pk_seed);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> McpResult<Self> {
        if bytes.len() != 48 {
            return Err(McpError::Key(format!(
                "expected 48-byte SLH-DSA seed, got {}",
                bytes.len()
            )));
        }
        let mut sk_seed = [0u8; 16];
        let mut sk_prf = [0u8; 16];
        let mut pk_seed = [0u8; 16];
        sk_seed.copy_from_slice(&bytes[0..16]);
        sk_prf.copy_from_slice(&bytes[16..32]);
        pk_seed.copy_from_slice(&bytes[32..48]);
        Ok(Self {
            sk_seed,
            sk_prf,
            pk_seed,
        })
    }

    pub fn signing_key(&self) -> SlhSigningKey<Sha2_128s> {
        SlhSigningKey::<Sha2_128s>::slh_keygen_internal(&self.sk_seed, &self.sk_prf, &self.pk_seed)
    }

    pub fn public_key(&self) -> PqcPublicKey {
        PqcPublicKey::SlhDsa(self.signing_key().verifying_key().to_vec())
    }

    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key().sign(msg).to_vec()
    }

    pub fn sign_command(&self, cmd: &mut SignedCommand) -> McpResult<()> {
        let msg = command_signing_bytes(cmd)?;
        cmd.author_sig = PqcSignature::SlhDsa(self.sign_raw(&msg));
        Ok(())
    }
}

/// Pluggable host-side key storage backend (abstracts file store, in-memory pool, or future KMS/HSM).
pub trait KeyBackend: Send + Sync {
    fn get_agent_key(&self, agent_id: &AgentId) -> McpResult<MlDsa65Seed>;
    fn set_agent_key(&self, agent_id: &AgentId, seed: MlDsa65Seed) -> McpResult<()>;
    fn remove_and_zeroize_agent_key(&self, agent_id: &AgentId) -> McpResult<bool>;
    fn list_agents(&self) -> McpResult<Vec<AgentId>>;

    fn get_server_operational_key(&self) -> McpResult<MlDsa65Seed>;
    fn set_server_operational_key(&self, seed: MlDsa65Seed) -> McpResult<()>;

    fn get_server_checkpoint_key(&self) -> McpResult<SlhDsaSeed>;
    fn set_server_checkpoint_key(&self, seed: SlhDsaSeed) -> McpResult<()>;

    fn get_human_root_key(&self, key_id: &KeyId) -> McpResult<SlhDsaSeed>;
    fn set_human_root_key(&self, key_id: &KeyId, seed: SlhDsaSeed) -> McpResult<()>;
}

/// In-memory keypool with explicit zeroization on removal/drop (used by `governor signer` and tests).
#[derive(Default)]
pub struct InMemoryKeyBackend {
    agents: RwLock<BTreeMap<AgentId, MlDsa65Seed>>,
    server_op: RwLock<Option<MlDsa65Seed>>,
    server_cp: RwLock<Option<SlhDsaSeed>>,
    human_roots: RwLock<BTreeMap<KeyId, SlhDsaSeed>>,
}

impl InMemoryKeyBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyBackend for InMemoryKeyBackend {
    fn get_agent_key(&self, agent_id: &AgentId) -> McpResult<MlDsa65Seed> {
        self.agents
            .read()
            .unwrap()
            .get(agent_id)
            .cloned()
            .ok_or_else(|| McpError::Key(format!("no ML-DSA-65 key loaded for agent `{agent_id}`")))
    }

    fn set_agent_key(&self, agent_id: &AgentId, seed: MlDsa65Seed) -> McpResult<()> {
        self.agents.write().unwrap().insert(agent_id.clone(), seed);
        Ok(())
    }

    fn remove_and_zeroize_agent_key(&self, agent_id: &AgentId) -> McpResult<bool> {
        let removed = self.agents.write().unwrap().remove(agent_id);
        if let Some(mut seed) = removed {
            seed.zeroize();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn list_agents(&self) -> McpResult<Vec<AgentId>> {
        Ok(self.agents.read().unwrap().keys().cloned().collect())
    }

    fn get_server_operational_key(&self) -> McpResult<MlDsa65Seed> {
        self.server_op
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| McpError::Key("server operational ML-DSA-65 key not loaded".into()))
    }

    fn set_server_operational_key(&self, seed: MlDsa65Seed) -> McpResult<()> {
        *self.server_op.write().unwrap() = Some(seed);
        Ok(())
    }

    fn get_server_checkpoint_key(&self) -> McpResult<SlhDsaSeed> {
        self.server_cp
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| McpError::Key("server checkpoint SLH-DSA key not loaded".into()))
    }

    fn set_server_checkpoint_key(&self, seed: SlhDsaSeed) -> McpResult<()> {
        *self.server_cp.write().unwrap() = Some(seed);
        Ok(())
    }

    fn get_human_root_key(&self, key_id: &KeyId) -> McpResult<SlhDsaSeed> {
        self.human_roots
            .read()
            .unwrap()
            .get(key_id)
            .cloned()
            .ok_or_else(|| McpError::Key(format!("no SLH-DSA human root key `{key_id}`")))
    }

    fn set_human_root_key(&self, key_id: &KeyId, seed: SlhDsaSeed) -> McpResult<()> {
        self.human_roots
            .write()
            .unwrap()
            .insert(key_id.clone(), seed);
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyFileRecord {
    alg: String,
    seed_hex: String,
    pubkey_hex: String,
}

/// On-disk key store (`{dir}/agents/{id}.key.json`, `{dir}/server_op.key.json`,
/// `{dir}/server_cp.key.json`, `{dir}/roots/{id}.key.json`) written with `0600` permissions on Unix.
#[derive(Debug, Clone)]
pub struct FileKeyBackend {
    root_dir: PathBuf,
}

impl FileKeyBackend {
    pub fn new(root_dir: impl Into<PathBuf>) -> McpResult<Self> {
        let root_dir = root_dir.into();
        fs::create_dir_all(root_dir.join("agents"))?;
        fs::create_dir_all(root_dir.join("roots"))?;
        Ok(Self { root_dir })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn safe_filename(id: &str) -> McpResult<String> {
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            || id.contains("..")
        {
            return Err(McpError::Key(format!("invalid key identifier `{id}`")));
        }
        Ok(format!("{id}.key.json"))
    }

    fn agent_path(&self, agent_id: &AgentId) -> McpResult<PathBuf> {
        Ok(self
            .root_dir
            .join("agents")
            .join(Self::safe_filename(agent_id.as_str())?))
    }

    fn root_path(&self, key_id: &KeyId) -> McpResult<PathBuf> {
        Ok(self
            .root_dir
            .join("roots")
            .join(Self::safe_filename(key_id.as_str())?))
    }

    fn write_restricted(path: &Path, rec: &KeyFileRecord) -> McpResult<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_vec_pretty(rec)?;
        fs::write(path, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    fn read_ml_dsa(path: &Path) -> McpResult<MlDsa65Seed> {
        let data = fs::read(path).map_err(|e| {
            McpError::Key(format!("failed to read key file `{}`: {e}", path.display()))
        })?;
        let rec: KeyFileRecord = serde_json::from_slice(&data)?;
        if rec.alg != "ml-dsa-65" {
            return Err(McpError::Key(format!(
                "expected ml-dsa-65 key in `{}`, got `{}`",
                path.display(),
                rec.alg
            )));
        }
        let mut raw = hex::decode(&rec.seed_hex)
            .map_err(|e| McpError::Key(format!("invalid seed_hex: {e}")))?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(McpError::Key("ML-DSA-65 seed must be 32 bytes".into()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        raw.zeroize();
        Ok(MlDsa65Seed::from_bytes(arr))
    }

    fn read_slh_dsa(path: &Path) -> McpResult<SlhDsaSeed> {
        let data = fs::read(path).map_err(|e| {
            McpError::Key(format!("failed to read key file `{}`: {e}", path.display()))
        })?;
        let rec: KeyFileRecord = serde_json::from_slice(&data)?;
        if rec.alg != "slh-dsa-sha2-128s" {
            return Err(McpError::Key(format!(
                "expected slh-dsa-sha2-128s key in `{}`, got `{}`",
                path.display(),
                rec.alg
            )));
        }
        let mut raw = hex::decode(&rec.seed_hex)
            .map_err(|e| McpError::Key(format!("invalid seed_hex: {e}")))?;
        let res = SlhDsaSeed::from_bytes(&raw);
        raw.zeroize();
        res
    }

    /// Load all agent keys currently stored on disk into an `InMemoryKeyBackend` pool.
    pub fn load_agents_into_memory(&self) -> McpResult<InMemoryKeyBackend> {
        let pool = InMemoryKeyBackend::new();
        for agent_id in self.list_agents()? {
            let seed = self.get_agent_key(&agent_id)?;
            pool.set_agent_key(&agent_id, seed)?;
        }
        Ok(pool)
    }
}

impl KeyBackend for FileKeyBackend {
    fn get_agent_key(&self, agent_id: &AgentId) -> McpResult<MlDsa65Seed> {
        Self::read_ml_dsa(&self.agent_path(agent_id)?)
    }

    fn set_agent_key(&self, agent_id: &AgentId, seed: MlDsa65Seed) -> McpResult<()> {
        let PqcPublicKey::MlDsa65(pk) = seed.public_key() else {
            unreachable!()
        };
        let rec = KeyFileRecord {
            alg: "ml-dsa-65".into(),
            seed_hex: hex::encode(seed.as_bytes()),
            pubkey_hex: hex::encode(pk),
        };
        Self::write_restricted(&self.agent_path(agent_id)?, &rec)
    }

    fn remove_and_zeroize_agent_key(&self, agent_id: &AgentId) -> McpResult<bool> {
        let path = self.agent_path(agent_id)?;
        if !path.exists() {
            return Ok(false);
        }
        // Overwrite with zeroes before unlinking.
        if let Ok(meta) = fs::metadata(&path) {
            let zeros = vec![0u8; meta.len() as usize];
            let _ = fs::write(&path, zeros);
        }
        fs::remove_file(&path)?;
        Ok(true)
    }

    fn list_agents(&self) -> McpResult<Vec<AgentId>> {
        let dir = self.root_dir.join("agents");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && let Some(id) = name.strip_suffix(".key.json")
            {
                out.push(AgentId::new(id));
            }
        }
        out.sort();
        Ok(out)
    }

    fn get_server_operational_key(&self) -> McpResult<MlDsa65Seed> {
        Self::read_ml_dsa(&self.root_dir.join("server_op.key.json"))
    }

    fn set_server_operational_key(&self, seed: MlDsa65Seed) -> McpResult<()> {
        let PqcPublicKey::MlDsa65(pk) = seed.public_key() else {
            unreachable!()
        };
        let rec = KeyFileRecord {
            alg: "ml-dsa-65".into(),
            seed_hex: hex::encode(seed.as_bytes()),
            pubkey_hex: hex::encode(pk),
        };
        Self::write_restricted(&self.root_dir.join("server_op.key.json"), &rec)
    }

    fn get_server_checkpoint_key(&self) -> McpResult<SlhDsaSeed> {
        Self::read_slh_dsa(&self.root_dir.join("server_cp.key.json"))
    }

    fn set_server_checkpoint_key(&self, seed: SlhDsaSeed) -> McpResult<()> {
        let PqcPublicKey::SlhDsa(pk) = seed.public_key() else {
            unreachable!()
        };
        let rec = KeyFileRecord {
            alg: "slh-dsa-sha2-128s".into(),
            seed_hex: hex::encode(seed.to_bytes()),
            pubkey_hex: hex::encode(pk),
        };
        Self::write_restricted(&self.root_dir.join("server_cp.key.json"), &rec)
    }

    fn get_human_root_key(&self, key_id: &KeyId) -> McpResult<SlhDsaSeed> {
        Self::read_slh_dsa(&self.root_path(key_id)?)
    }

    fn set_human_root_key(&self, key_id: &KeyId, seed: SlhDsaSeed) -> McpResult<()> {
        let PqcPublicKey::SlhDsa(pk) = seed.public_key() else {
            unreachable!()
        };
        let rec = KeyFileRecord {
            alg: "slh-dsa-sha2-128s".into(),
            seed_hex: hex::encode(seed.to_bytes()),
            pubkey_hex: hex::encode(pk),
        };
        Self::write_restricted(&self.root_path(key_id)?, &rec)
    }
}

// ---------------------------------------------------------------------------
// Canonical Signing Envelopes (§5.2, §6.2, §7.2)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SessionAuthInput<'a> {
    domain: &'static str,
    agent_id: &'a AgentId,
    challenge: HashBytes,
}

/// Build `CanonicalCBOR(domain="governor.session_auth.v1", agent_id, challenge)`.
pub fn session_auth_signing_bytes(agent_id: &AgentId, challenge: Hash) -> McpResult<Vec<u8>> {
    let input = SessionAuthInput {
        domain: SESSION_AUTH_DOMAIN,
        agent_id,
        challenge: HashBytes(challenge),
    };
    Ok(to_canonical_cbor(&input)?)
}

/// Verify an ML-DSA-65 session-auth signature against `pubkey`.
pub fn verify_session_auth(
    agent_id: &AgentId,
    challenge: Hash,
    signature: &[u8],
    pubkey: &PqcPublicKey,
) -> McpResult<()> {
    let PqcPublicKey::MlDsa65(pk) = pubkey else {
        return Err(McpError::Auth("agent pubkey must be ML-DSA-65".into()));
    };
    let msg = session_auth_signing_bytes(agent_id, challenge)?;
    RealPqcVerifier
        .verify_ml_dsa_65(pk, &msg, signature)
        .map_err(|e| McpError::Auth(format!("session auth verification failed: {e}")))
}

/// Compact agent-scoped checkpoint header (§6.2) — omits `covers_seq` and raw `seq`!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCheckpointHeader {
    pub checkpoint_id: u64,
    pub checkpoint_hash_hex: String,
    pub timestamp: i64,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct AgentCheckpointInput {
    domain: &'static str,
    checkpoint_id: u64,
    checkpoint_hash: HashBytes,
    timestamp: i64,
}

impl AgentCheckpointHeader {
    pub fn sign(
        checkpoint_id: u64,
        checkpoint_hash: Hash,
        timestamp: i64,
        server_op_key: &MlDsa65Seed,
    ) -> McpResult<Self> {
        let msg = to_canonical_cbor(&AgentCheckpointInput {
            domain: AGENT_CHECKPOINT_DOMAIN,
            checkpoint_id,
            checkpoint_hash: HashBytes(checkpoint_hash),
            timestamp,
        })?;
        let sig = server_op_key.sign_raw(&msg);
        Ok(Self {
            checkpoint_id,
            checkpoint_hash_hex: hex::encode(checkpoint_hash),
            timestamp,
            signature_hex: hex::encode(sig),
        })
    }

    pub fn checkpoint_hash(&self) -> McpResult<Hash> {
        decode_hash32(&self.checkpoint_hash_hex)
    }

    /// Verify locally against the Genesis-pinned `server_pubkey` (ML-DSA-65).
    pub fn verify(&self, server_pubkey: &PqcPublicKey) -> McpResult<()> {
        let PqcPublicKey::MlDsa65(pk) = server_pubkey else {
            return Err(McpError::Auth("server_pubkey must be ML-DSA-65".into()));
        };
        let hash = self.checkpoint_hash()?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| McpError::Auth(format!("invalid checkpoint signature hex: {e}")))?;
        let msg = to_canonical_cbor(&AgentCheckpointInput {
            domain: AGENT_CHECKPOINT_DOMAIN,
            checkpoint_id: self.checkpoint_id,
            checkpoint_hash: HashBytes(hash),
            timestamp: self.timestamp,
        })?;
        RealPqcVerifier
            .verify_ml_dsa_65(pk, &msg, &sig)
            .map_err(|e| McpError::Auth(format!("agent checkpoint signature invalid: {e}")))
    }
}

/// Server-signed proof attached to an emitted `ActionCommand` at dispatch time (§7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchProof {
    pub state_root_hash_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct DispatchProofInput<'a> {
    domain: &'static str,
    command_id: CommandId,
    proposal_id: &'a Option<ProposalId>,
    resolving_seq: u64,
    resolving_event_hash: HashBytes,
    state_root_hash: HashBytes,
    params_hash: HashBytes,
}

impl DispatchProof {
    pub fn sign(
        cmd: &governor_core::ActionCommand,
        state_root_hash: Hash,
        server_op_key: &MlDsa65Seed,
    ) -> McpResult<Self> {
        let msg = to_canonical_cbor(&DispatchProofInput {
            domain: DISPATCH_PROOF_DOMAIN,
            command_id: cmd.command_id,
            proposal_id: &cmd.proposal_id,
            resolving_seq: cmd.resolving_seq,
            resolving_event_hash: HashBytes(cmd.resolving_event_hash),
            state_root_hash: HashBytes(state_root_hash),
            params_hash: HashBytes(cmd.params_hash),
        })?;
        let sig = server_op_key.sign_raw(&msg);
        Ok(Self {
            state_root_hash_hex: hex::encode(state_root_hash),
            signature_hex: hex::encode(sig),
        })
    }

    pub fn verify(
        &self,
        cmd: &governor_core::ActionCommand,
        server_pubkey: &PqcPublicKey,
    ) -> McpResult<()> {
        let PqcPublicKey::MlDsa65(pk) = server_pubkey else {
            return Err(McpError::Auth("server_pubkey must be ML-DSA-65".into()));
        };
        let state_root_hash = decode_hash32(&self.state_root_hash_hex)?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| McpError::Auth(format!("invalid dispatch proof signature hex: {e}")))?;
        let msg = to_canonical_cbor(&DispatchProofInput {
            domain: DISPATCH_PROOF_DOMAIN,
            command_id: cmd.command_id,
            proposal_id: &cmd.proposal_id,
            resolving_seq: cmd.resolving_seq,
            resolving_event_hash: HashBytes(cmd.resolving_event_hash),
            state_root_hash: HashBytes(state_root_hash),
            params_hash: HashBytes(cmd.params_hash),
        })?;
        RealPqcVerifier
            .verify_ml_dsa_65(pk, &msg, &sig)
            .map_err(|e| McpError::Auth(format!("dispatch proof verification failed: {e}")))
    }
}

/// Optional server-signed revocation receipt / CRL entry emitted on `Expel` (§5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationReceipt {
    pub agent_id: AgentId,
    pub pubkey_hex: String,
    pub revoked_seq: u64,
    pub timestamp: i64,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct RevocationReceiptInput<'a> {
    domain: &'static str,
    agent_id: &'a AgentId,
    pubkey: &'a PqcPublicKey,
    revoked_seq: u64,
    timestamp: i64,
}

impl RevocationReceipt {
    pub fn sign(
        agent_id: AgentId,
        pubkey: &PqcPublicKey,
        revoked_seq: u64,
        timestamp: i64,
        server_op_key: &MlDsa65Seed,
    ) -> McpResult<Self> {
        let msg = to_canonical_cbor(&RevocationReceiptInput {
            domain: REVOCATION_RECEIPT_DOMAIN,
            agent_id: &agent_id,
            pubkey,
            revoked_seq,
            timestamp,
        })?;
        let sig = server_op_key.sign_raw(&msg);
        let pk_bytes = match pubkey {
            PqcPublicKey::MlDsa65(b) | PqcPublicKey::SlhDsa(b) => b,
        };
        Ok(Self {
            agent_id,
            pubkey_hex: hex::encode(pk_bytes),
            revoked_seq,
            timestamp,
            signature_hex: hex::encode(sig),
        })
    }
}

/// Decode a 64-char lowercase/mixed hex string into a 32-byte hash.
pub fn decode_hash32(hex_str: &str) -> McpResult<Hash> {
    let raw = hex::decode(hex_str)
        .map_err(|e| McpError::Protocol(format!("invalid 32-byte hex `{hex_str}`: {e}")))?;
    raw.as_slice()
        .try_into()
        .map_err(|_| McpError::Protocol(format!("expected 32 bytes, got {}", raw.len())))
}
