//! Host-side key management, zeroizing signing seeds, and protocol cryptographic envelopes.
//!
//! Abstracts storage behind [`KeyBackend`] ([`FileKeyBackend`] with `0600` atomic writes and
//! [`InMemoryKeyBackend`] with explicit zeroization), supports `ML-DSA-65` ([`MlDsa65Seed`]),
//! `SLH-DSA-SHA2-128s` ([`SlhDsaSeed`]), and `ECDSA P-384` ([`EcdsaP384Seed`]) via
//! [`SigningKeySeed`], and defines domain-separated signing envelopes:
//! - Session auth challenge-response ([`SESSION_AUTH_DOMAIN`])
//! - Agent checkpoint header ([`AgentCheckpointHeader`])
//! - Action dispatch proof ([`DispatchProof`])
//! - Expel revocation receipt ([`RevocationReceipt`])

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use base64::Engine as _;
use ml_dsa::{KeyExport, Keypair, MlDsa65, Seed, Signer as MlSigner, SigningKey as MlSigningKey};
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use serde::{Deserialize, Serialize};
use slh_dsa::{Sha2_128s, SigningKey as SlhSigningKey};
use swarm_governor_core::{
    AgentId, CommandId, GovernorEngine, Hash, HashBytes, KeyId, KeyRole, ProposalId, PublicKey,
    Signature, SignedCommand, command_signing_bytes, from_cbor, to_canonical_cbor,
};
use swarm_governor_std::verify_with_std_scheme;
pub use swarm_governor_std::{
    ALG_ECDSA_P384, ALG_ML_DSA_65, ALG_SLH_DSA, ECDSA_P384_COMPRESSED_PUBKEY_LEN,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{McpError, McpResult};

/// Domain separator for agent MCP session authentication signatures.
pub const SESSION_AUTH_DOMAIN: &str = "governor.session_auth.v1";
/// Domain separator for compact server-signed [`AgentCheckpointHeader`]s.
pub const AGENT_CHECKPOINT_DOMAIN: &str = "governor.agent_checkpoint.v1";
/// Domain separator for server-signed [`DispatchProof`]s attached to outbox commands.
pub const DISPATCH_PROOF_DOMAIN: &str = "governor.dispatch_proof.v1";
/// Domain separator for server-signed [`RevocationReceipt`]s emitted on `Expel`.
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
    /// Generate a fresh random 32-byte seed using the OS CSPRNG.
    pub fn generate() -> McpResult<Self> {
        Ok(Self {
            seed: random_bytes::<32>()?,
        })
    }

    /// Construct from an existing 32-byte seed.
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Borrow the raw 32-byte seed.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Derive the expanded ML-DSA-65 signing key from this seed.
    pub fn signing_key(&self) -> MlSigningKey<MlDsa65> {
        MlSigningKey::<MlDsa65>::from_seed(&Seed::from(self.seed))
    }

    /// Derive the tagged [`PublicKey`] (`ml-dsa-65`).
    pub fn public_key(&self) -> PublicKey {
        PublicKey::new(
            ALG_ML_DSA_65,
            self.signing_key().verifying_key().to_bytes().to_vec(),
        )
    }

    /// Sign arbitrary message bytes with ML-DSA-65.
    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key().sign(msg).encode().to_vec()
    }

    /// Sign `cmd` in place over [`command_signing_bytes`].
    pub fn sign_command(&self, cmd: &mut SignedCommand) -> McpResult<()> {
        let msg = command_signing_bytes(cmd)?;
        cmd.author_sig = Signature::new(ALG_ML_DSA_65, self.sign_raw(&msg));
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
    /// Generate a fresh random 48-byte seed triple using the OS CSPRNG.
    pub fn generate() -> McpResult<Self> {
        Ok(Self {
            sk_seed: random_bytes::<16>()?,
            sk_prf: random_bytes::<16>()?,
            pk_seed: random_bytes::<16>()?,
        })
    }

    /// Construct from explicit `(sk_seed, sk_prf, pk_seed)` 16-byte components.
    pub fn from_parts(sk_seed: [u8; 16], sk_prf: [u8; 16], pk_seed: [u8; 16]) -> Self {
        Self {
            sk_seed,
            sk_prf,
            pk_seed,
        }
    }

    /// Serialize the seed triple as `sk_seed || sk_prf || pk_seed` (48 bytes).
    pub fn to_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[0..16].copy_from_slice(&self.sk_seed);
        out[16..32].copy_from_slice(&self.sk_prf);
        out[32..48].copy_from_slice(&self.pk_seed);
        out
    }

    /// Deserialize from a 48-byte `sk_seed || sk_prf || pk_seed` slice.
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

    /// Derive the expanded SLH-DSA-SHA2-128s signing key.
    pub fn signing_key(&self) -> SlhSigningKey<Sha2_128s> {
        SlhSigningKey::<Sha2_128s>::slh_keygen_internal(&self.sk_seed, &self.sk_prf, &self.pk_seed)
    }

    /// Derive the tagged [`PublicKey`] (`slh-dsa-sha2-128s`).
    pub fn public_key(&self) -> PublicKey {
        PublicKey::new(ALG_SLH_DSA, self.signing_key().verifying_key().to_vec())
    }

    /// Sign arbitrary message bytes with SLH-DSA-SHA2-128s.
    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key().sign(msg).to_vec()
    }

    /// Sign `cmd` in place over [`command_signing_bytes`].
    pub fn sign_command(&self, cmd: &mut SignedCommand) -> McpResult<()> {
        let msg = command_signing_bytes(cmd)?;
        cmd.author_sig = Signature::new(ALG_SLH_DSA, self.sign_raw(&msg));
        Ok(())
    }
}

/// Zeroizing 48-byte NIST P-384 (`secp384r1`) ECDSA private scalar (NIST FIPS 186-5).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EcdsaP384Seed {
    scalar: [u8; 48],
}

impl EcdsaP384Seed {
    /// Generate a uniformly random valid P-384 private scalar via OS CSPRNG rejection sampling.
    pub fn generate() -> McpResult<Self> {
        loop {
            let mut candidate = random_bytes::<48>()?;
            if P384SigningKey::from_slice(&candidate).is_ok() {
                return Ok(Self { scalar: candidate });
            }
            candidate.zeroize();
        }
    }

    /// Validate and construct from a 48-byte big-endian private scalar in `[1, n - 1]`.
    pub fn from_bytes(bytes: &[u8]) -> McpResult<Self> {
        if bytes.len() != 48 {
            return Err(McpError::Key(format!(
                "expected 48-byte ECDSA P-384 private key, got {}",
                bytes.len()
            )));
        }
        P384SigningKey::from_slice(bytes).map_err(|_| {
            McpError::Key("invalid ECDSA P-384 private scalar (zero or >= n)".into())
        })?;
        let mut scalar = [0u8; 48];
        scalar.copy_from_slice(bytes);
        Ok(Self { scalar })
    }

    /// Borrow the raw 48-byte private scalar.
    pub fn as_bytes(&self) -> &[u8; 48] {
        &self.scalar
    }

    /// Derive the `p384` ECDSA signing key.
    pub fn signing_key(&self) -> P384SigningKey {
        P384SigningKey::from_slice(&self.scalar)
            .expect("EcdsaP384Seed scalar validated at construction")
    }

    /// Canonical 49-byte SEC1 compressed verifying key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::new(
            ALG_ECDSA_P384,
            self.signing_key()
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
        )
    }

    /// Sign `msg` with deterministic RFC 6979 ECDSA-SHA384, producing a canonical
    /// 96-byte low-S normalized `(r || s)` signature.
    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        let sig: P384Signature = self.signing_key().sign(msg);
        sig.normalize_s().to_bytes().to_vec()
    }

    /// Sign `cmd` in place over [`command_signing_bytes`].
    pub fn sign_command(&self, cmd: &mut SignedCommand) -> McpResult<()> {
        let msg = command_signing_bytes(cmd)?;
        cmd.author_sig = Signature::new(ALG_ECDSA_P384, self.sign_raw(&msg));
        Ok(())
    }
}

/// Algorithm-tagged zeroizing signing key seed supporting ML-DSA-65, SLH-DSA, and ECDSA P-384.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum SigningKeySeed {
    /// Post-quantum operational key (`Agent` / `ServerOperational`).
    MlDsa65(MlDsa65Seed),
    /// Post-quantum long-lived root/checkpoint key (`HumanRoot` / `ServerCheckpoint`).
    SlhDsa(SlhDsaSeed),
    /// Lightweight NIST P-384 ECDSA key (permitted for all key roles).
    EcdsaP384(EcdsaP384Seed),
}

impl From<MlDsa65Seed> for SigningKeySeed {
    fn from(s: MlDsa65Seed) -> Self {
        Self::MlDsa65(s)
    }
}

impl From<SlhDsaSeed> for SigningKeySeed {
    fn from(s: SlhDsaSeed) -> Self {
        Self::SlhDsa(s)
    }
}

impl From<EcdsaP384Seed> for SigningKeySeed {
    fn from(s: EcdsaP384Seed) -> Self {
        Self::EcdsaP384(s)
    }
}

impl SigningKeySeed {
    /// Canonical algorithm identifier for this seed variant.
    pub fn alg_name(&self) -> &'static str {
        match self {
            Self::MlDsa65(_) => ALG_ML_DSA_65,
            Self::SlhDsa(_) => ALG_SLH_DSA,
            Self::EcdsaP384(_) => ALG_ECDSA_P384,
        }
    }

    /// Returns `true` if this algorithm is permitted for `Agent` and `ServerOperational` roles.
    pub fn is_operational_alg(&self) -> bool {
        matches!(self, Self::MlDsa65(_) | Self::EcdsaP384(_))
    }

    /// Returns `true` if this algorithm is permitted for `HumanRoot` and `ServerCheckpoint` roles.
    pub fn is_root_or_checkpoint_alg(&self) -> bool {
        matches!(self, Self::SlhDsa(_) | Self::EcdsaP384(_))
    }

    /// Derive the tagged [`PublicKey`] corresponding to this seed.
    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::MlDsa65(s) => s.public_key(),
            Self::SlhDsa(s) => s.public_key(),
            Self::EcdsaP384(s) => s.public_key(),
        }
    }

    /// Sign arbitrary message bytes using this seed's algorithm.
    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa65(s) => s.sign_raw(msg),
            Self::SlhDsa(s) => s.sign_raw(msg),
            Self::EcdsaP384(s) => s.sign_raw(msg),
        }
    }

    /// Sign `cmd` in place over [`command_signing_bytes`].
    pub fn sign_command(&self, cmd: &mut SignedCommand) -> McpResult<()> {
        match self {
            Self::MlDsa65(s) => s.sign_command(cmd),
            Self::SlhDsa(s) => s.sign_command(cmd),
            Self::EcdsaP384(s) => s.sign_command(cmd),
        }
    }

    /// Empty placeholder [`Signature`] matching this seed's algorithm variant.
    pub fn empty_signature(&self) -> Signature {
        Signature::empty(self.alg_name())
    }
}

/// Normalize an algorithm label (`ml-dsa-65`, `slh-dsa`, `slh-dsa-sha2-128s`, `ecdsa-p384`, `p384`, `p-384`).
pub fn normalize_alg_name(alg: &str) -> McpResult<&'static str> {
    match alg.trim().to_ascii_lowercase().as_str() {
        "ml-dsa-65" | "ml_dsa_65" => Ok(ALG_ML_DSA_65),
        "slh-dsa" | "slh_dsa" | "slh-dsa-sha2-128s" | "slh_dsa_sha2_128s" => Ok(ALG_SLH_DSA),
        "ecdsa-p384" | "ecdsa_p384" | "p384" | "p-384" => Ok(ALG_ECDSA_P384),
        other => Err(McpError::Config(format!(
            "unsupported signature algorithm `{other}` (expected `ml-dsa-65`, `slh-dsa`, or `ecdsa-p384`)"
        ))),
    }
}

/// Build a [`PublicKey`] from an algorithm name and raw key bytes.
pub fn public_key_from_alg_and_bytes(alg: &str, bytes: Vec<u8>) -> McpResult<PublicKey> {
    let canonical = normalize_alg_name(alg)?;
    Ok(PublicKey::new(canonical, bytes))
}

/// Parse a public key string that may be tagged (`"<alg>:<hex>"`) or bare hex (interpreted using `default_alg`).
pub fn parse_public_key(input: &str, default_alg: &str) -> McpResult<PublicKey> {
    let trimmed = input.trim();
    let (alg, hex_part) = match trimmed.split_once(':') {
        Some((prefix, rest)) => (prefix.trim(), rest.trim()),
        None => (default_alg, trimmed),
    };
    let bytes =
        hex::decode(hex_part).map_err(|e| McpError::Config(format!("invalid pubkey hex: {e}")))?;
    public_key_from_alg_and_bytes(alg, bytes)
}

/// Parse a pinned server operational public key from either `"<alg>:<hex>"` or bare hex.
///
/// For bare hex without an explicit prefix, 49-byte SEC1 compressed points (`0x02`/`0x03`)
/// are parsed as `ECDSA P-384` and all other byte strings default to `ML-DSA-65`.
pub fn parse_server_pubkey(input: &str) -> McpResult<PublicKey> {
    let trimmed = input.trim();
    if trimmed.contains(':') {
        let pk = parse_public_key(trimmed, ALG_ML_DSA_65)?;
        if pk.alg() == ALG_SLH_DSA {
            return Err(McpError::Config(format!(
                "server_pubkey must be ML-DSA-65 or ECDSA P-384, got `{}`",
                pk.alg()
            )));
        }
        return Ok(pk);
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| McpError::Config(format!("invalid server_pubkey hex: {e}")))?;
    if bytes.len() == ECDSA_P384_COMPRESSED_PUBKEY_LEN && matches!(bytes[0], 0x02 | 0x03) {
        Ok(PublicKey::new(ALG_ECDSA_P384, bytes))
    } else {
        Ok(PublicKey::new(ALG_ML_DSA_65, bytes))
    }
}

/// Format a server public key for `server_pubkey.hex`: bare hex for ML-DSA-65 (preserving
/// legacy format) and `"<alg>:<hex>"` for all other algorithms.
pub fn format_server_pubkey_file(pk: &PublicKey) -> String {
    if pk.alg() == ALG_ML_DSA_65 {
        hex::encode(pk.as_bytes())
    } else {
        format!("{}:{}", pk.alg(), hex::encode(pk.as_bytes()))
    }
}

/// Pluggable host-side key storage backend (abstracts file store, in-memory pool, or future KMS/HSM).
pub trait KeyBackend: Send + Sync {
    /// Load the operational signing seed for `agent_id`.
    fn get_agent_key(&self, agent_id: &AgentId) -> McpResult<SigningKeySeed>;
    /// Store or replace the operational signing seed for `agent_id`.
    fn set_agent_key(&self, agent_id: &AgentId, seed: SigningKeySeed) -> McpResult<()>;
    /// Remove and zeroize the signing seed for `agent_id`, returning `true` if one existed.
    fn remove_and_zeroize_agent_key(&self, agent_id: &AgentId) -> McpResult<bool>;
    /// Return all agent IDs currently stored in this backend in sorted order.
    fn list_agents(&self) -> McpResult<Vec<AgentId>>;

    /// Load the server operational signing seed (`server_pubkey`).
    fn get_server_operational_key(&self) -> McpResult<SigningKeySeed>;
    /// Store or replace the server operational signing seed.
    fn set_server_operational_key(&self, seed: SigningKeySeed) -> McpResult<()>;

    /// Load the server checkpoint signing seed (`server_checkpoint_pubkey`).
    fn get_server_checkpoint_key(&self) -> McpResult<SigningKeySeed>;
    /// Store or replace the server checkpoint signing seed.
    fn set_server_checkpoint_key(&self, seed: SigningKeySeed) -> McpResult<()>;

    /// Load the `HumanRoot` signing seed for `key_id`.
    fn get_human_root_key(&self, key_id: &KeyId) -> McpResult<SigningKeySeed>;
    /// Store or replace the `HumanRoot` signing seed for `key_id`.
    fn set_human_root_key(&self, key_id: &KeyId, seed: SigningKeySeed) -> McpResult<()>;
}

/// In-memory keypool with explicit zeroization on removal/drop (used by `governor signer` and tests).
#[derive(Default)]
pub struct InMemoryKeyBackend {
    agents: RwLock<BTreeMap<AgentId, SigningKeySeed>>,
    server_op: RwLock<Option<SigningKeySeed>>,
    server_cp: RwLock<Option<SigningKeySeed>>,
    human_roots: RwLock<BTreeMap<KeyId, SigningKeySeed>>,
}

impl InMemoryKeyBackend {
    /// Create an empty in-memory keypool.
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyBackend for InMemoryKeyBackend {
    fn get_agent_key(&self, agent_id: &AgentId) -> McpResult<SigningKeySeed> {
        self.agents
            .read()
            .unwrap()
            .get(agent_id)
            .cloned()
            .ok_or_else(|| McpError::Key(format!("no key loaded for agent `{agent_id}`")))
    }

    fn set_agent_key(&self, agent_id: &AgentId, seed: SigningKeySeed) -> McpResult<()> {
        if !seed.is_operational_alg() {
            return Err(McpError::Key(format!(
                "agent key must be ML-DSA-65 or ECDSA P-384, got `{}`",
                seed.alg_name()
            )));
        }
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

    fn get_server_operational_key(&self) -> McpResult<SigningKeySeed> {
        self.server_op
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| McpError::Key("server operational key not loaded".into()))
    }

    fn set_server_operational_key(&self, seed: SigningKeySeed) -> McpResult<()> {
        if !seed.is_operational_alg() {
            return Err(McpError::Key(format!(
                "server operational key must be ML-DSA-65 or ECDSA P-384, got `{}`",
                seed.alg_name()
            )));
        }
        *self.server_op.write().unwrap() = Some(seed);
        Ok(())
    }

    fn get_server_checkpoint_key(&self) -> McpResult<SigningKeySeed> {
        self.server_cp
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| McpError::Key("server checkpoint key not loaded".into()))
    }

    fn set_server_checkpoint_key(&self, seed: SigningKeySeed) -> McpResult<()> {
        if !seed.is_root_or_checkpoint_alg() {
            return Err(McpError::Key(format!(
                "server checkpoint key must be SLH-DSA or ECDSA P-384, got `{}`",
                seed.alg_name()
            )));
        }
        *self.server_cp.write().unwrap() = Some(seed);
        Ok(())
    }

    fn get_human_root_key(&self, key_id: &KeyId) -> McpResult<SigningKeySeed> {
        self.human_roots
            .read()
            .unwrap()
            .get(key_id)
            .cloned()
            .ok_or_else(|| McpError::Key(format!("no human root key `{key_id}`")))
    }

    fn set_human_root_key(&self, key_id: &KeyId, seed: SigningKeySeed) -> McpResult<()> {
        if !seed.is_root_or_checkpoint_alg() {
            return Err(McpError::Key(format!(
                "human root key must be SLH-DSA or ECDSA P-384, got `{}`",
                seed.alg_name()
            )));
        }
        self.human_roots
            .write()
            .unwrap()
            .insert(key_id.clone(), seed);
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct KeyFileRecord {
    alg: String,
    seed_hex: String,
    pubkey_hex: String,
}

impl std::fmt::Debug for KeyFileRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFileRecord")
            .field("alg", &self.alg)
            .field("seed_hex", &"[REDACTED]")
            .field("pubkey_hex", &self.pubkey_hex)
            .finish()
    }
}

/// Atomically write secret bytes to `path` via a uniquely named sibling temp file created with
/// `create_new(true)` (`0o600` on Unix), `sync_all()`, and `rename()`, cleaning up the temp file
/// on any error. When `restrict_parent_dir` is true, ensures the parent directory is `0o700` on Unix.
pub fn write_atomic_restricted(
    path: &Path,
    bytes: &[u8],
    restrict_parent_dir: bool,
) -> McpResult<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent_dir) = parent {
        fs::create_dir_all(parent_dir)?;
        #[cfg(unix)]
        if restrict_parent_dir {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent_dir, fs::Permissions::from_mode(0o700))?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let nonce = hex::encode(random_bytes::<16>()?);
    let tmp_name = format!(".{file_name}.{nonce}.tmp");
    let tmp_path = match parent {
        Some(parent_dir) => parent_dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

/// On-disk key store (`{dir}/agents/{id}.key.json`, `{dir}/server_op.key.json`,
/// `{dir}/server_cp.key.json`, `{dir}/roots/{id}.key.json`) written atomically with `0600` permissions on Unix.
#[derive(Debug, Clone)]
pub struct FileKeyBackend {
    root_dir: PathBuf,
}

impl FileKeyBackend {
    /// Initialize (creating `0700` `agents/` and `roots/` subdirectories on Unix) a file key store at `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> McpResult<Self> {
        let root_dir = root_dir.into();
        for dir in [&root_dir, &root_dir.join("agents"), &root_dir.join("roots")] {
            fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(Self { root_dir })
    }

    /// Read and validate an existing human root key from `root_dir` without creating any directories.
    /// Returns `Ok(None)` if the key file does not exist.
    pub(crate) fn read_human_root_key_if_present(
        root_dir: &Path,
        key_id: &KeyId,
    ) -> McpResult<Option<SigningKeySeed>> {
        let path = root_dir
            .join("roots")
            .join(Self::safe_filename(key_id.as_str())?);
        if !path.exists() {
            return Ok(None);
        }
        Self::read_root_or_checkpoint_seed(&path, "human root key").map(Some)
    }

    /// Borrow the root directory path of this key store.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Overwrite with zeros, fsync, and remove an agent's on-disk key file (e.g. on `Expel`).
    ///
    /// Refuses to follow or overwrite symlinks (preventing arbitrary-file zeroization via symlink
    /// swap or pre-populated symlink attacks).
    pub fn delete_and_zeroize_agent_key(&self, agent_id: &AgentId) -> McpResult<bool> {
        Self::delete_and_zeroize_agent_key_in_dir(&self.root_dir, agent_id)
    }

    /// Overwrite with zeros, fsync, and remove an agent's on-disk key file directly under
    /// `{root_dir}/agents/` without creating or `chmod`-ing `root_dir` or `roots/`.
    ///
    /// Safe for least-privilege signer processes that only hold write permissions on `agents/`.
    pub fn delete_and_zeroize_agent_key_in_dir(
        root_dir: &Path,
        agent_id: &AgentId,
    ) -> McpResult<bool> {
        let path = root_dir
            .join("agents")
            .join(Self::safe_filename(agent_id.as_str())?);
        let sym_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        if sym_meta.file_type().is_symlink() {
            return Err(McpError::Key(format!(
                "refusing to zeroize symlinked agent key path {}",
                path.display()
            )));
        }
        let mut overwrite_err: Option<std::io::Error> = None;
        if sym_meta.file_type().is_file() {
            let mut opts = OpenOptions::new();
            opts.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
            }
            let mut f = opts.open(&path).map_err(|e| {
                McpError::Key(format!(
                    "failed opening agent key path {} for zeroization: {e}",
                    path.display()
                ))
            })?;
            let fd_meta = f.metadata()?;
            if !fd_meta.file_type().is_file() {
                return Err(McpError::Key(format!(
                    "refusing to zeroize non-regular file at {}",
                    path.display()
                )));
            }
            let len = usize::try_from(fd_meta.len())
                .unwrap_or(4096)
                .min(1024 * 1024);
            let zeros = vec![0u8; len.max(64)];
            if let Err(e) = f.write_all(&zeros).and_then(|()| f.sync_all()) {
                overwrite_err = Some(e);
            }
        }
        fs::remove_file(&path)?;
        if let Some(e) = overwrite_err {
            return Err(McpError::Key(format!(
                "removed agent key {} but zeroize overwrite/fsync failed: {e}",
                path.display()
            )));
        }
        Ok(true)
    }

    fn safe_filename(id: &str) -> McpResult<String> {
        if id.is_empty()
            || id == "."
            || id == ".."
            || id.contains("..")
            || id.contains('/')
            || id.contains('\\')
            || id.contains('\0')
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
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
        let body = Zeroizing::new(serde_json::to_vec_pretty(rec)?);
        write_atomic_restricted(path, &body, true)
    }

    fn write_seed_file(path: &Path, seed: &SigningKeySeed) -> McpResult<()> {
        let pubkey = seed.public_key();
        let rec = match seed {
            SigningKeySeed::MlDsa65(s) => KeyFileRecord {
                alg: ALG_ML_DSA_65.to_owned(),
                seed_hex: hex::encode(s.as_bytes()),
                pubkey_hex: hex::encode(pubkey.as_bytes()),
            },
            SigningKeySeed::SlhDsa(s) => {
                let raw = Zeroizing::new(s.to_bytes());
                KeyFileRecord {
                    alg: ALG_SLH_DSA.to_owned(),
                    seed_hex: hex::encode(*raw),
                    pubkey_hex: hex::encode(pubkey.as_bytes()),
                }
            }
            SigningKeySeed::EcdsaP384(s) => KeyFileRecord {
                alg: ALG_ECDSA_P384.to_owned(),
                seed_hex: hex::encode(s.as_bytes()),
                pubkey_hex: hex::encode(pubkey.as_bytes()),
            },
        };
        Self::write_restricted(path, &rec)
    }

    fn read_seed_file(path: &Path) -> McpResult<SigningKeySeed> {
        let data = Zeroizing::new(fs::read(path).map_err(|e| {
            McpError::Key(format!("failed to read key file `{}`: {e}", path.display()))
        })?);
        let rec: KeyFileRecord = serde_json::from_slice(&data)?;
        drop(data);
        let raw = Zeroizing::new(
            hex::decode(&rec.seed_hex)
                .map_err(|e| McpError::Key(format!("invalid seed_hex: {e}")))?,
        );

        let seed = match rec.alg.as_str() {
            ALG_ML_DSA_65 => {
                if raw.len() != 32 {
                    return Err(McpError::Key(format!(
                        "{ALG_ML_DSA_65} seed must be 32 bytes, got {}",
                        raw.len()
                    )));
                }
                let mut arr = Zeroizing::new([0u8; 32]);
                arr.copy_from_slice(&raw);
                SigningKeySeed::MlDsa65(MlDsa65Seed::from_bytes(*arr))
            }
            ALG_SLH_DSA => SlhDsaSeed::from_bytes(&raw).map(SigningKeySeed::SlhDsa)?,
            ALG_ECDSA_P384 => EcdsaP384Seed::from_bytes(&raw).map(SigningKeySeed::EcdsaP384)?,
            other => {
                return Err(McpError::Key(format!(
                    "unsupported key algorithm `{other}` in `{}`",
                    path.display()
                )));
            }
        };
        drop(raw);
        let expected_pk_hex = hex::encode(seed.public_key().as_bytes());
        if !rec.pubkey_hex.eq_ignore_ascii_case(&expected_pk_hex) {
            return Err(McpError::Key(format!(
                "corrupted key file `{}`: pubkey_hex does not match derived seed public key",
                path.display()
            )));
        }
        Ok(seed)
    }

    fn read_operational_seed(path: &Path, label: &str) -> McpResult<SigningKeySeed> {
        let seed = Self::read_seed_file(path)?;
        if !seed.is_operational_alg() {
            return Err(McpError::Key(format!(
                "{label} in `{}` must be ML-DSA-65 or ECDSA P-384, got `{}`",
                path.display(),
                seed.alg_name()
            )));
        }
        Ok(seed)
    }

    fn read_root_or_checkpoint_seed(path: &Path, label: &str) -> McpResult<SigningKeySeed> {
        let seed = Self::read_seed_file(path)?;
        if !seed.is_root_or_checkpoint_alg() {
            return Err(McpError::Key(format!(
                "{label} in `{}` must be SLH-DSA or ECDSA P-384, got `{}`",
                path.display(),
                seed.alg_name()
            )));
        }
        Ok(seed)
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
    fn get_agent_key(&self, agent_id: &AgentId) -> McpResult<SigningKeySeed> {
        Self::read_operational_seed(&self.agent_path(agent_id)?, "agent key")
    }

    fn set_agent_key(&self, agent_id: &AgentId, seed: SigningKeySeed) -> McpResult<()> {
        if !seed.is_operational_alg() {
            return Err(McpError::Key(format!(
                "agent key must be ML-DSA-65 or ECDSA P-384, got `{}`",
                seed.alg_name()
            )));
        }
        Self::write_seed_file(&self.agent_path(agent_id)?, &seed)
    }

    fn remove_and_zeroize_agent_key(&self, agent_id: &AgentId) -> McpResult<bool> {
        self.delete_and_zeroize_agent_key(agent_id)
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

    fn get_server_operational_key(&self) -> McpResult<SigningKeySeed> {
        Self::read_operational_seed(&self.root_dir.join("server_op.key.json"), "server_op key")
    }

    fn set_server_operational_key(&self, seed: SigningKeySeed) -> McpResult<()> {
        if !seed.is_operational_alg() {
            return Err(McpError::Key(format!(
                "server operational key must be ML-DSA-65 or ECDSA P-384, got `{}`",
                seed.alg_name()
            )));
        }
        Self::write_seed_file(&self.root_dir.join("server_op.key.json"), &seed)
    }

    fn get_server_checkpoint_key(&self) -> McpResult<SigningKeySeed> {
        Self::read_root_or_checkpoint_seed(
            &self.root_dir.join("server_cp.key.json"),
            "server_cp key",
        )
    }

    fn set_server_checkpoint_key(&self, seed: SigningKeySeed) -> McpResult<()> {
        if !seed.is_root_or_checkpoint_alg() {
            return Err(McpError::Key(format!(
                "server checkpoint key must be SLH-DSA or ECDSA P-384, got `{}`",
                seed.alg_name()
            )));
        }
        Self::write_seed_file(&self.root_dir.join("server_cp.key.json"), &seed)
    }

    fn get_human_root_key(&self, key_id: &KeyId) -> McpResult<SigningKeySeed> {
        Self::read_root_or_checkpoint_seed(&self.root_path(key_id)?, "human root key")
    }

    fn set_human_root_key(&self, key_id: &KeyId, seed: SigningKeySeed) -> McpResult<()> {
        if !seed.is_root_or_checkpoint_alg() {
            return Err(McpError::Key(format!(
                "human root key must be SLH-DSA or ECDSA P-384, got `{}`",
                seed.alg_name()
            )));
        }
        Self::write_seed_file(&self.root_path(key_id)?, &seed)
    }
}

// ---------------------------------------------------------------------------
// Canonical Signing Envelopes (§5.2, §6.2, §7.2)
// ---------------------------------------------------------------------------

fn sign_cbor_operational<T: Serialize>(input: &T, key: &SigningKeySeed) -> McpResult<String> {
    if !key.is_operational_alg() {
        return Err(McpError::Key(format!(
            "operational signing key must be ML-DSA-65 or ECDSA P-384, got `{}`",
            key.alg_name()
        )));
    }
    let msg = to_canonical_cbor(input)?;
    Ok(hex::encode(key.sign_raw(&msg)))
}

fn verify_operational_raw(
    msg: &[u8],
    sig: &[u8],
    pubkey: &PublicKey,
    role: KeyRole,
    err_label: &str,
    engine: Option<&GovernorEngine>,
) -> McpResult<()> {
    let res = match engine {
        Some(eng) => eng.verify_raw(pubkey, role, msg, sig),
        None => verify_with_std_scheme(pubkey, role, msg, sig),
    };
    res.map_err(|e| McpError::Auth(format!("{err_label}: {e}")))
}

fn verify_cbor_operational<T: Serialize>(
    input: &T,
    signature_hex: &str,
    pubkey: &PublicKey,
    err_label: &str,
    engine: Option<&GovernorEngine>,
) -> McpResult<()> {
    let sig = hex::decode(signature_hex)
        .map_err(|e| McpError::Auth(format!("invalid signature hex ({err_label}): {e}")))?;
    let msg = to_canonical_cbor(input)?;
    verify_operational_raw(
        &msg,
        &sig,
        pubkey,
        KeyRole::ServerOperational,
        err_label,
        engine,
    )
}

#[derive(Serialize)]
struct SessionAuthInput<'a> {
    domain: &'static str,
    agent_id: &'a AgentId,
    challenge: HashBytes,
}

/// Build `CanonicalCBOR(domain="governor.session_auth.v1", agent_id, challenge)`.
pub fn session_auth_signing_bytes(agent_id: &AgentId, challenge: Hash) -> McpResult<Vec<u8>> {
    Ok(to_canonical_cbor(&SessionAuthInput {
        domain: SESSION_AUTH_DOMAIN,
        agent_id,
        challenge: HashBytes(challenge),
    })?)
}

/// Verify an agent session-auth signature against `pubkey` using the standard schemes from `swarm-governor-std`.
pub fn verify_session_auth(
    agent_id: &AgentId,
    challenge: Hash,
    signature: &[u8],
    pubkey: &PublicKey,
) -> McpResult<()> {
    let msg = session_auth_signing_bytes(agent_id, challenge)?;
    verify_operational_raw(
        &msg,
        signature,
        pubkey,
        KeyRole::Agent,
        "session auth verification failed",
        None,
    )
}

/// Verify an agent session-auth signature using the [`swarm_governor_core::SignatureScheme`]s registered on `engine`.
pub fn verify_session_auth_with_engine(
    engine: &GovernorEngine,
    agent_id: &AgentId,
    challenge: Hash,
    signature: &[u8],
    pubkey: &PublicKey,
) -> McpResult<()> {
    let msg = session_auth_signing_bytes(agent_id, challenge)?;
    verify_operational_raw(
        &msg,
        signature,
        pubkey,
        KeyRole::Agent,
        "session auth verification failed",
        Some(engine),
    )
}

/// Compact agent-scoped checkpoint header — intentionally omits `covers_seq` and raw ledger `seq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCheckpointHeader {
    /// Monotonic checkpoint identifier (`0` for Genesis bootstrap, `1..` thereafter).
    pub checkpoint_id: u64,
    /// Lowercase hex 32-byte checkpoint hash bound into outgoing `SignedCommand.recent_checkpoint`.
    pub checkpoint_hash_hex: String,
    /// Unix timestamp (seconds) of the checkpoint event.
    pub timestamp: i64,
    /// Hex-encoded server operational signature over [`AGENT_CHECKPOINT_DOMAIN`].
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
    fn signing_input(
        checkpoint_id: u64,
        checkpoint_hash: Hash,
        timestamp: i64,
    ) -> AgentCheckpointInput {
        AgentCheckpointInput {
            domain: AGENT_CHECKPOINT_DOMAIN,
            checkpoint_id,
            checkpoint_hash: HashBytes(checkpoint_hash),
            timestamp,
        }
    }

    /// Sign a compact agent checkpoint header using the server operational key.
    pub fn sign(
        checkpoint_id: u64,
        checkpoint_hash: Hash,
        timestamp: i64,
        server_op_key: &SigningKeySeed,
    ) -> McpResult<Self> {
        let signature_hex = sign_cbor_operational(
            &Self::signing_input(checkpoint_id, checkpoint_hash, timestamp),
            server_op_key,
        )?;
        Ok(Self {
            checkpoint_id,
            checkpoint_hash_hex: hex::encode(checkpoint_hash),
            timestamp,
            signature_hex,
        })
    }

    /// Decode `checkpoint_hash_hex` into its raw 32-byte [`type@Hash`].
    pub fn checkpoint_hash(&self) -> McpResult<Hash> {
        decode_hash32(&self.checkpoint_hash_hex)
    }

    /// Verify locally against the Genesis-pinned `server_pubkey` using standard schemes from `swarm-governor-std`.
    pub fn verify(&self, server_pubkey: &PublicKey) -> McpResult<()> {
        let hash = self.checkpoint_hash()?;
        verify_cbor_operational(
            &Self::signing_input(self.checkpoint_id, hash, self.timestamp),
            &self.signature_hex,
            server_pubkey,
            "agent checkpoint signature invalid",
            None,
        )
    }

    /// Verify locally against `server_pubkey` using the [`swarm_governor_core::SignatureScheme`]s registered on `engine`.
    pub fn verify_with(&self, server_pubkey: &PublicKey, engine: &GovernorEngine) -> McpResult<()> {
        let hash = self.checkpoint_hash()?;
        verify_cbor_operational(
            &Self::signing_input(self.checkpoint_id, hash, self.timestamp),
            &self.signature_hex,
            server_pubkey,
            "agent checkpoint signature invalid",
            Some(engine),
        )
    }

    /// Encode into a compact ASCII HTTP header value (`base64(CBOR(id, hash, ts, sig))`).
    pub fn encode_header_value(&self) -> McpResult<String> {
        let hash = self.checkpoint_hash()?;
        let sig = hex::decode(&self.signature_hex)
            .map_err(|e| McpError::Protocol(format!("invalid checkpoint signature hex: {e}")))?;
        let raw = to_canonical_cbor(&(
            self.checkpoint_id,
            HashBytes(hash),
            self.timestamp,
            serde_bytes::ByteBuf::from(sig),
        ))?;
        Ok(base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw))
    }

    /// Decode a compact ASCII HTTP header value produced by [`Self::encode_header_value`].
    pub fn decode_header_value(encoded: &str) -> McpResult<Self> {
        let raw = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(encoded.trim())
            .map_err(|e| McpError::Protocol(format!("invalid checkpoint header base64: {e}")))?;
        let (checkpoint_id, hash, timestamp, sig): (u64, HashBytes, i64, serde_bytes::ByteBuf) =
            from_cbor(&raw)
                .map_err(|e| McpError::Protocol(format!("invalid checkpoint header CBOR: {e}")))?;
        Ok(Self {
            checkpoint_id,
            checkpoint_hash_hex: hex::encode(hash.0),
            timestamp,
            signature_hex: hex::encode(sig.into_vec()),
        })
    }
}

/// Server-signed proof attached to an emitted `ActionCommand` at dispatch time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchProof {
    /// Hex-encoded `state_root_hash` captured at `command.resolving_seq`.
    pub state_root_hash_hex: String,
    /// Hex-encoded server operational signature over [`DISPATCH_PROOF_DOMAIN`].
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
    fn signing_input(
        cmd: &swarm_governor_core::ActionCommand,
        state_root_hash: Hash,
    ) -> DispatchProofInput<'_> {
        DispatchProofInput {
            domain: DISPATCH_PROOF_DOMAIN,
            command_id: cmd.command_id,
            proposal_id: &cmd.proposal_id,
            resolving_seq: cmd.resolving_seq,
            resolving_event_hash: HashBytes(cmd.resolving_event_hash),
            state_root_hash: HashBytes(state_root_hash),
            params_hash: HashBytes(cmd.params_hash),
        }
    }

    /// Sign a dispatch proof binding `cmd` and its resolving `state_root_hash` with `server_op_key`.
    pub fn sign(
        cmd: &swarm_governor_core::ActionCommand,
        state_root_hash: Hash,
        server_op_key: &SigningKeySeed,
    ) -> McpResult<Self> {
        let signature_hex =
            sign_cbor_operational(&Self::signing_input(cmd, state_root_hash), server_op_key)?;
        Ok(Self {
            state_root_hash_hex: hex::encode(state_root_hash),
            signature_hex,
        })
    }

    /// Verify this proof against `cmd` and `server_pubkey` using standard schemes from `swarm-governor-std`.
    pub fn verify(
        &self,
        cmd: &swarm_governor_core::ActionCommand,
        server_pubkey: &PublicKey,
    ) -> McpResult<()> {
        let state_root_hash = decode_hash32(&self.state_root_hash_hex)?;
        verify_cbor_operational(
            &Self::signing_input(cmd, state_root_hash),
            &self.signature_hex,
            server_pubkey,
            "dispatch proof verification failed",
            None,
        )
    }

    /// Verify this proof against `cmd` and `server_pubkey` using schemes registered on `engine`.
    pub fn verify_with(
        &self,
        cmd: &swarm_governor_core::ActionCommand,
        server_pubkey: &PublicKey,
        engine: &GovernorEngine,
    ) -> McpResult<()> {
        let state_root_hash = decode_hash32(&self.state_root_hash_hex)?;
        verify_cbor_operational(
            &Self::signing_input(cmd, state_root_hash),
            &self.signature_hex,
            server_pubkey,
            "dispatch proof verification failed",
            Some(engine),
        )
    }
}

/// Server-signed revocation receipt / CRL entry emitted on `Expel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationReceipt {
    /// Permanently expelled agent identifier.
    pub agent_id: AgentId,
    /// Algorithm identifier of the revoked public key.
    pub pubkey_alg: String,
    /// Hex-encoded bytes of the revoked public key.
    pub pubkey_hex: String,
    /// Ledger sequence number of the expelling event.
    pub revoked_seq: u64,
    /// Unix timestamp (seconds) of the expelling event.
    pub timestamp: i64,
    /// Hex-encoded server operational signature over [`REVOCATION_RECEIPT_DOMAIN`].
    pub signature_hex: String,
}

#[derive(Serialize)]
struct RevocationReceiptInput<'a> {
    domain: &'static str,
    agent_id: &'a AgentId,
    pubkey: &'a PublicKey,
    revoked_seq: u64,
    timestamp: i64,
}

impl RevocationReceipt {
    /// Sign a revocation receipt binding `(agent_id, pubkey, revoked_seq, timestamp)` with `server_op_key`.
    pub fn sign(
        agent_id: AgentId,
        pubkey: &PublicKey,
        revoked_seq: u64,
        timestamp: i64,
        server_op_key: &SigningKeySeed,
    ) -> McpResult<Self> {
        let signature_hex = sign_cbor_operational(
            &RevocationReceiptInput {
                domain: REVOCATION_RECEIPT_DOMAIN,
                agent_id: &agent_id,
                pubkey,
                revoked_seq,
                timestamp,
            },
            server_op_key,
        )?;
        Ok(Self {
            agent_id,
            pubkey_alg: pubkey.alg().to_owned(),
            pubkey_hex: hex::encode(pubkey.as_bytes()),
            revoked_seq,
            timestamp,
            signature_hex,
        })
    }

    /// Verify this receipt against `server_pubkey` using standard schemes from `swarm-governor-std`.
    pub fn verify(&self, server_pubkey: &PublicKey) -> McpResult<()> {
        let pk_bytes = hex::decode(&self.pubkey_hex)
            .map_err(|e| McpError::Auth(format!("invalid revocation pubkey_hex: {e}")))?;
        let pubkey = PublicKey::new(self.pubkey_alg.clone(), pk_bytes);
        verify_cbor_operational(
            &RevocationReceiptInput {
                domain: REVOCATION_RECEIPT_DOMAIN,
                agent_id: &self.agent_id,
                pubkey: &pubkey,
                revoked_seq: self.revoked_seq,
                timestamp: self.timestamp,
            },
            &self.signature_hex,
            server_pubkey,
            "revocation receipt verification failed",
            None,
        )
    }

    /// Verify this receipt against `server_pubkey` using schemes registered on `engine`.
    pub fn verify_with(&self, server_pubkey: &PublicKey, engine: &GovernorEngine) -> McpResult<()> {
        let pk_bytes = hex::decode(&self.pubkey_hex)
            .map_err(|e| McpError::Auth(format!("invalid revocation pubkey_hex: {e}")))?;
        let pubkey = PublicKey::new(self.pubkey_alg.clone(), pk_bytes);
        verify_cbor_operational(
            &RevocationReceiptInput {
                domain: REVOCATION_RECEIPT_DOMAIN,
                agent_id: &self.agent_id,
                pubkey: &pubkey,
                revoked_seq: self.revoked_seq,
                timestamp: self.timestamp,
            },
            &self.signature_hex,
            server_pubkey,
            "revocation receipt verification failed",
            Some(engine),
        )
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
