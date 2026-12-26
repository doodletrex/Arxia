//! Offline settlement between separate processes.
//!
//! Each invocation is one device doing one thing: a wallet signing a
//! payment, a witness confirming it, a receiver crediting it. Devices
//! share nothing but the files they hand to each other, which stand in
//! for radio packets: a bundle is a sequence of frames, each small
//! enough for one LoRa packet (see `arxia_lattice::bundle`).
//!
//! State lives in a redb database per device and survives between
//! invocations. Every block is on storage before the file that carries
//! it is written.
//!
//! This is a demonstration of the settlement rules end to end. It is
//! not the node: keys and seeds are kept in plain files, there is no
//! transport, and none of the requirements of
//! `docs/SECURITY_INTERFACES.md` are claimed.
//!
//! ```text
//! offline_settlement authority-init --dir AUTH
//! offline_settlement init     --data DIR [--seed HEX]
//! offline_settlement network  --issuers AUTH/issuers.json --witness KEY:WEIGHT... --out NET
//! offline_settlement certify  --dir AUTH --account KEY --amount N --out CERT
//! offline_settlement open     --data DIR --network NET [--certificate CERT]
//! offline_settlement pay      --data DIR --network NET --to KEY --amount N --out BUNDLE [--bundle full|delta]
//! offline_settlement witness  --data DIR --network NET --in BUNDLE --out CONFIRMATION
//! offline_settlement receive  --data DIR --network NET --in BUNDLE [--confirmation FILE]...
//! offline_settlement settle   --data DIR --network NET --in BUNDLE --confirmation FILE...
//! offline_settlement balance  --data DIR --network NET
//! offline_settlement stats    --data DIR --network NET   (JSON: open time, snapshot, ledger counts)
//! ```
//!
//! Passing on what a device has learned, so that a double spend seen
//! by one witness freezes the account everywhere:
//!
//! ```text
//! offline_settlement proofs   --data DIR --network NET --out PROOFS
//! offline_settlement ingest   --data DIR --network NET --in BUNDLE_OR_PROOFS
//! offline_settlement attest   --data WITNESS --network NET --in BUNDLE --synced UNIX [--now UNIX] --out ATTESTATION
//! ```
//!
//! The witness roster can be fixed in the network file (`--witness`),
//! or governed: the network file then names the hash of a genesis
//! roster certificate and a chain file, and the roster changes by
//! epochs signed by governance keys (SLH-DSA, see
//! `arxia_lattice::roster`):
//!
//! ```text
//! offline_settlement governance-key --out KEY
//! offline_settlement roster-draft   --out CERT (--network-id HEX | --after NET) --valid-from UNIX --overlap S
//!                                   --expires UNIX --governance-threshold T --governance PUBKEY... --witness KEY:WEIGHT:IDENTITY...
//! offline_settlement roster-sign    --cert CERT --key KEY [--after NET]
//! offline_settlement network        --issuers AUTH/issuers.json --genesis HASH --chain FILE --out NET
//! offline_settlement roster-add     --network NET --in CERT_OR_CHAIN
//! offline_settlement roster-show    --network NET
//! offline_settlement roster-export  --network NET [--since EPOCH] --out CHAIN
//! ```
//!
//! Post-quantum epochs (stage B, see `arxia_lattice::roster`): a roster
//! certificate drafted with `--pq yes` gives each witness an ML-DSA-44
//! key (`pq-key` prints a witness's), so confirmations under it are
//! hybrid; it names SLH-DSA issuer keys (made with `governance-key`)
//! that sign post-quantum issuance certificates; `--cutoff yes` refuses
//! Ed25519 issuance from that epoch on.
//!
//! ```text
//! offline_settlement pq-key       --data WITNESS
//! offline_settlement roster-draft ... --pq yes --witness KEY:WEIGHT:IDENTITY:MLDSAKEY_HEX_OR_@FILE...
//!                                 [--issuer-threshold T --issuer PUBKEY...] [--cutoff yes]
//! offline_settlement pq-certify   --network NET --epoch E --account KEY --amount N --key ISSUERKEY... --out CERT
//! offline_settlement open         --data DIR --network NET --certificate CERT   (either kind)
//! ```
//!
//! Finality is then judged under the roster in force at the time of
//! the command, with the previous epoch's roster also counting during
//! the new epoch's overlap window. `ARXIA_NOW` (Unix seconds) replaces
//! the clock, for tests.
//!
//! Cold signing (see `arxia_lattice::cold`): an offline signer holds
//! the key; a watch-only device holds the account's chain in its ledger
//! and builds bundles. Codes are typed between them.
//!
//! ```text
//! offline_settlement cold-init     --dir SIGNER [--seed HEX]        (ARXIA_PASSPHRASE_FILE required)
//! offline_settlement cold-signer   --dir SIGNER                     (interactive: request in, answer out)
//! offline_settlement watch-request --data DIR --network NET --account CODE
//!                                  (--open yes | --to KEY --amount N | --receive HASH) [--timestamp UNIX]
//! offline_settlement watch-attach  --data DIR --network NET --account CODE --request CODE --answer CODE [--out BUNDLE]
//! offline_settlement watch-bundle  --data DIR --network NET --account CODE --position N --out BUNDLE
//! offline_settlement watch-settle  --data DIR --network NET --in BUNDLE --confirmation FILE...
//! offline_settlement watch-show    --data DIR --network NET --account CODE
//! ```
//!
//! `proofs` and `ingest` print one line per frozen account:
//! `frozen ACCOUNT NONCE`. `attest` is a witness's signed statement of
//! when it last synced with a quorum (see [`attest`]).
//!
//! A reserve, for paying where no witness is in reach, is a second
//! device funded by an ordinary payment and then certified:
//!
//! ```text
//! offline_settlement request  --data RESERVE --network NET --out BUNDLE
//! offline_settlement witness  --data WITNESS --network NET --in BUNDLE --out CONFIRMATION
//! offline_settlement reserve  --data RESERVE --network NET --confirmation FILE...
//! offline_settlement receive  --data DIR --network NET --in BUNDLE --mode isolated
//! ```
//!
//! Batches and anchoring (see `arxia_finality::anchor`): a gateway puts
//! the latest settled block of each account in a batch, the witnesses
//! sign its header after checking every leaf against their own ledger,
//! and a header signed by more than two thirds of the epoch's weight is
//! a batch certificate. Its header hash is what goes on the external
//! chain. Leaves are given as JSON `[{"account", "position", "hash"}]`
//! and passed between devices as 72-byte records.
//!
//! ```text
//! offline_settlement batch-draft   --network NET --leaves LEAVES.json --sequence N [--previous HASH]
//!                                  [--epoch E] --out HEADER --leaves-out LEAVES
//! offline_settlement batch-sign    --data WITNESS --network NET --header HEADER --leaves LEAVES --out SIGNATURE
//! offline_settlement batch-certify --network NET --header HEADER --signature FILE... --out CERTIFICATE
//! offline_settlement batch-proof   --network NET --certificate CERTIFICATE --leaves LEAVES --account KEY --out PROOF
//! offline_settlement batch-verify  --network NET --certificate CERTIFICATE --proof PROOF [--anchored yes] [--data DIR]
//! offline_settlement batch-ingest  --data DIR --network NET --certificate CERTIFICATE [--leaves LEAVES] [--proof PROOF]...
//! offline_settlement pay ... --bundle delta-batch [--out-full BUNDLE]
//! ```
//!
//! A device that holds a batch certificate (`batch-ingest`) takes it as
//! proof that the blocks the batch holds are final, as their
//! confirmations would be: with `--leaves`, for every leaf whose block it
//! holds (a witness); with `--proof`, for its own block (a wallet). A
//! `delta-batch` bundle then cites the batch instead of carrying the
//! confirmations. Under a post-quantum epoch such a block is also a
//! hybrid checkpoint.
//!
//! Amounts are in micro-ARX.
//!
//! If the environment variable `ARXIA_PASSPHRASE_FILE` names a file,
//! its first line is the passphrase that seals the device's signing
//! seed at rest (Argon2id and ChaCha20-Poly1305): a new seed is stored
//! sealed, a seed in clear is sealed on the next open, and a sealed
//! seed cannot be opened without it. `ARXIA_KDF_MEMORY_KIB` sets the
//! Argon2id memory for a seed sealed from now on (default 19456).
//!
//! `init --seed HEX` creates the device from a known seed, for
//! example one derived from a backup. Restoring a device this way
//! gives it the key, not the history: see `ingest`.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use arxia_core::ArxiaError;
use arxia_crypto::slh_dsa;
use arxia_finality::anchor;
use arxia_finality::witness::{receive_final, Witness, WitnessRoster};
use arxia_lattice::bundle::{decode, encode, Frame};
use arxia_lattice::cold::{self, ColdAnswer, ColdKind, ColdRequest, Head};
use arxia_lattice::durable::KdfParams;
use arxia_lattice::roster::{PqPolicy, RosterBody, RosterCertificate, RosterChain, RosterWitness};
use arxia_lattice::witness::WitnessConfirmation;
use arxia_lattice::{
    BlockType, DurableWallet, EquivocationProof, IssuanceCertificate, IssuancePolicy,
    PqIssuanceCertificate, ReserveCertificate, Wallet, WalletConfig,
};
use arxia_storage_redb::RedbStorage;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

type Outcome<T> = Result<T, Box<dyn Error>>;
type Device = DurableWallet<RedbStorage>;

/// Issuer public keys and how many must sign.
#[derive(Serialize, Deserialize)]
struct Issuers {
    threshold: usize,
    issuers: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct WitnessEntry {
    key: String,
    weight: u64,
}

/// Where a governed roster comes from: the hash of the trusted genesis
/// certificate, and the file holding the certificate chain (relative to
/// the network file).
#[derive(Serialize, Deserialize)]
struct RosterSource {
    genesis: String,
    chain: String,
}

/// What every device of one network is configured with. The roster is
/// either a fixed list of witnesses or a governed chain of roster
/// certificates. The file itself never changes when the roster does.
#[derive(Serialize, Deserialize)]
struct Network {
    threshold: usize,
    issuers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    witnesses: Vec<WitnessEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    roster: Option<RosterSource>,
    #[serde(skip)]
    path: PathBuf,
}

/// The current time in Unix seconds, or `ARXIA_NOW` if set.
fn now() -> Outcome<u32> {
    if let Some(value) = std::env::var_os("ARXIA_NOW") {
        return Ok(value.to_str().ok_or("ARXIA_NOW is not text")?.parse()?);
    }
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

/// Command-line flags, in order of appearance.
struct Flags(Vec<(String, String)>);

impl Flags {
    fn parse(args: &[String]) -> Outcome<Self> {
        let mut flags = Vec::new();
        let mut rest = args.iter();
        while let Some(name) = rest.next() {
            let name = name
                .strip_prefix("--")
                .ok_or_else(|| format!("expected a --flag, got '{name}'"))?;
            let value = rest
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?;
            flags.push((name.to_string(), value.clone()));
        }
        Ok(Self(flags))
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(flag, _)| flag == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn one(&self, name: &str) -> Outcome<&str> {
        match self.all(name).as_slice() {
            [value] => Ok(value),
            [] => Err(format!("--{name} is required").into()),
            _ => Err(format!("--{name} was given more than once").into()),
        }
    }

    fn optional(&self, name: &str) -> Outcome<Option<&str>> {
        match self.all(name).as_slice() {
            [] => Ok(None),
            [value] => Ok(Some(value)),
            _ => Err(format!("--{name} was given more than once").into()),
        }
    }

    fn amount(&self) -> Outcome<u64> {
        Ok(self.one("amount")?.parse()?)
    }
}

fn key_from_hex(text: &str) -> Outcome<[u8; 32]> {
    let bytes = hex::decode(text.trim())?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "a key must be 32 bytes of hex".into())
}

fn policy(threshold: usize, issuers: &[String]) -> Outcome<IssuancePolicy> {
    let keys = issuers
        .iter()
        .map(|key| key_from_hex(key))
        .collect::<Outcome<Vec<_>>>()?;
    Ok(IssuancePolicy::new(keys, threshold)?)
}

impl Network {
    fn load(path: &str) -> Outcome<Self> {
        let mut network: Self = serde_json::from_str(&fs::read_to_string(path)?)?;
        if network.witnesses.is_empty() == network.roster.is_none() {
            return Err("a network file needs either witnesses or a roster, not both".into());
        }
        network.path = PathBuf::from(path);
        Ok(network)
    }

    /// Path of the roster chain file, for a governed roster.
    fn chain_path(&self) -> Option<PathBuf> {
        let source = self.roster.as_ref()?;
        let dir = self.path.parent().unwrap_or(Path::new("."));
        Some(dir.join(&source.chain))
    }

    fn genesis(&self) -> Outcome<[u8; 32]> {
        let source = self
            .roster
            .as_ref()
            .ok_or("this network has a fixed roster")?;
        key_from_hex(&source.genesis)
    }

    /// The checked roster chain, for a governed roster.
    fn chain(&self) -> Outcome<Option<RosterChain>> {
        let Some(path) = self.chain_path() else {
            return Ok(None);
        };
        let bytes = fs::read(&path).map_err(|e| {
            format!(
                "no roster chain at {} ({e}); add the genesis certificate with roster-add",
                path.display()
            )
        })?;
        Ok(Some(RosterChain::from_bytes(&self.genesis()?, &bytes)?))
    }

    /// The roster that decides finality now.
    fn roster(&self) -> Outcome<WitnessRoster> {
        if let Some(chain) = self.chain()? {
            return Ok(chain.roster_at(now()?)?);
        }
        let entries = self
            .witnesses
            .iter()
            .map(|entry| Ok((key_from_hex(&entry.key)?, entry.weight)))
            .collect::<Outcome<Vec<_>>>()?;
        Ok(WitnessRoster::new(entries)?)
    }

    /// The epoch in force now; 0 for a fixed roster.
    fn epoch(&self) -> Outcome<u32> {
        Ok(match self.chain()? {
            Some(chain) => chain.current_at(now()?)?.body().epoch,
            None => 0,
        })
    }

    fn config(&self) -> Outcome<WalletConfig> {
        Ok(WalletConfig {
            issuance: Some(policy(self.threshold, &self.issuers)?),
            witnesses: Some(self.roster()?),
        })
    }
}

/// The passphrase from `ARXIA_PASSPHRASE_FILE`, if set.
fn passphrase() -> Outcome<Option<Vec<u8>>> {
    match std::env::var_os("ARXIA_PASSPHRASE_FILE") {
        None => Ok(None),
        Some(path) => {
            let text = fs::read_to_string(path)?;
            let line = text.lines().next().unwrap_or("");
            if line.is_empty() {
                return Err("the passphrase file is empty".into());
            }
            Ok(Some(line.as_bytes().to_vec()))
        }
    }
}

fn kdf_params() -> Outcome<KdfParams> {
    let mut params = KdfParams::DEFAULT;
    if let Some(memory) = std::env::var_os("ARXIA_KDF_MEMORY_KIB") {
        params.memory_kib = memory.to_string_lossy().parse()?;
    }
    Ok(params)
}

/// 32 random bytes from the workspace's cryptographic source.
fn random32() -> [u8; 32] {
    arxia_lattice::Wallet::new().seed()
}

/// Open (or create) the wallet in `data`, with `seed` for a new one.
fn open_wallet(data: &str, config: WalletConfig, seed: Option<[u8; 32]>) -> Outcome<Device> {
    let storage = database(data)?;
    let new_seed = move || seed.unwrap_or_else(random32);
    Ok(match passphrase()? {
        Some(passphrase) => DurableWallet::open_with_passphrase(
            storage,
            config,
            &passphrase,
            kdf_params()?,
            move || {
                let mut bytes = [0u8; 60];
                bytes[..32].copy_from_slice(&new_seed());
                bytes[32..].copy_from_slice(&random32()[..28]);
                bytes
            },
        )?,
        None => DurableWallet::open_with_entropy(storage, config, new_seed)?,
    })
}

/// The device's signing seed, made (from `seed`, or at random) if it
/// has none. The ledger is not opened: the identity must not depend on
/// a replay under the right configuration (see
/// `DurableWallet::stored_seed`).
fn identity(data: &str, seed: Option<[u8; 32]>) -> Outcome<[u8; 32]> {
    let held = DurableWallet::stored_seed(&database(data)?, passphrase()?.as_deref())?;
    match held {
        Some(held) => Ok(held),
        // Nothing to replay yet, or a clear seed to seal: open (and
        // write) under the default configuration.
        None => Ok(open_wallet(data, WalletConfig::default(), seed)?
            .wallet()
            .seed()),
    }
}

fn database(data: &str) -> Outcome<RedbStorage> {
    fs::create_dir_all(data)?;
    Ok(RedbStorage::open(Path::new(data).join("wallet.redb"))?)
}

/// Open the device in `--data` under the configuration in `--network`.
fn device(flags: &Flags) -> Outcome<(Device, Network)> {
    let network = Network::load(flags.one("network")?)?;
    let wallet = open_wallet(flags.one("data")?, network.config()?, None)?;
    Ok((wallet, network))
}

fn authority_init(flags: &Flags) -> Outcome<()> {
    let dir = PathBuf::from(flags.one("dir")?);
    fs::create_dir_all(&dir)?;
    let mut issuers = Vec::new();
    for index in 0..3 {
        // A wallet is the workspace's way to obtain a fresh key.
        let seed = arxia_lattice::Wallet::new().seed();
        let key = SigningKey::from_bytes(&seed);
        fs::write(dir.join(format!("issuer-{index}.seed")), hex::encode(seed))?;
        issuers.push(hex::encode(key.verifying_key().to_bytes()));
    }
    let issuers = Issuers {
        threshold: 2,
        issuers,
    };
    fs::write(
        dir.join("issuers.json"),
        serde_json::to_string_pretty(&issuers)?,
    )?;
    Ok(())
}

fn certify(flags: &Flags) -> Outcome<()> {
    let dir = PathBuf::from(flags.one("dir")?);
    let issuers: Issuers = serde_json::from_str(&fs::read_to_string(dir.join("issuers.json"))?)?;
    let policy = policy(issuers.threshold, &issuers.issuers)?;
    let mut certificate = IssuanceCertificate::new(flags.one("account")?, flags.amount()?)?;
    for index in 0..issuers.threshold {
        let seed = key_from_hex(&fs::read_to_string(
            dir.join(format!("issuer-{index}.seed")),
        )?)?;
        certificate.sign(&policy, &SigningKey::from_bytes(&seed))?;
    }
    fs::write(flags.one("out")?, certificate.to_bytes())?;
    Ok(())
}

fn init(flags: &Flags) -> Outcome<()> {
    let seed = flags.optional("seed")?.map(key_from_hex).transpose()?;
    let held = identity(flags.one("data")?, seed)?;
    if let Some(seed) = seed {
        if held != seed {
            return Err("this device already holds a different seed".into());
        }
    }
    println!("{}", Wallet::from_seed(&held, WalletConfig::default()).id());
    Ok(())
}

fn network(flags: &Flags) -> Outcome<()> {
    let issuers: Issuers = serde_json::from_str(&fs::read_to_string(flags.one("issuers")?)?)?;
    let witnesses = flags
        .all("witness")
        .into_iter()
        .map(|entry| {
            let (key, weight) = entry.split_once(':').ok_or("--witness takes KEY:WEIGHT")?;
            Ok(WitnessEntry {
                key: key.to_string(),
                weight: weight.parse()?,
            })
        })
        .collect::<Outcome<Vec<_>>>()?;
    let roster = match (flags.optional("genesis")?, flags.optional("chain")?) {
        (Some(genesis), Some(chain)) => {
            key_from_hex(genesis)?;
            Some(RosterSource {
                genesis: genesis.to_string(),
                chain: chain.to_string(),
            })
        }
        (None, None) => None,
        _ => return Err("--genesis and --chain go together".into()),
    };
    if witnesses.is_empty() == roster.is_none() {
        return Err("give either --witness or --genesis and --chain".into());
    }
    let fixed = roster.is_none();
    let network = Network {
        threshold: issuers.threshold,
        issuers: issuers.issuers,
        witnesses,
        roster,
        path: PathBuf::new(),
    };
    // Refuse to write a configuration no device could load. A governed
    // roster is checked when its certificates are added.
    if fixed {
        network.config()?;
    } else {
        policy(network.threshold, &network.issuers)?;
    }
    fs::write(flags.one("out")?, serde_json::to_string_pretty(&network)?)?;
    Ok(())
}

fn open(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    match flags.optional("certificate")? {
        Some(path) => {
            let bytes = fs::read(path)?;
            if bytes.starts_with(b"AXI") {
                wallet.open_pq_certified(&PqIssuanceCertificate::from_bytes(&bytes)?)?;
            } else {
                wallet.open_certified(&IssuanceCertificate::from_bytes(&bytes)?)?;
            }
        }
        None => {
            wallet.open_account(0)?;
        }
    }
    println!("{}", wallet.balance());
    Ok(())
}

fn pay(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    // The payment is on storage before the bundle is written.
    let payment = wallet.send(flags.one("to")?, flags.amount()?)?;
    // `full` carries the whole history; `delta` starts at this device's
    // last settled block (see `settle`), so its size follows recent
    // activity rather than the age of the account.
    // `delta-batch` is `delta` with batch references in place of the
    // confirmations of blocks a certified batch settled (see
    // `batch-ingest`): a few hundred bytes instead of about 7.9 KB under a
    // post-quantum roster, for a receiver that holds the batch.
    // `--out-full` also writes the `delta` form, for one that does not.
    let bundle = match flags.optional("bundle")? {
        None | Some("full") => wallet.payment_bundle(&payment)?,
        Some("delta") => wallet.delta_bundle(&payment),
        Some("delta-batch") => wallet.delta_bundle_batched(&payment),
        Some(other) => return Err(format!("unknown bundle kind '{other}'").into()),
    };
    fs::write(flags.one("out")?, encode(&bundle)?)?;
    if let Some(path) = flags.optional("out-full")? {
        fs::write(path, encode(&wallet.delta_bundle(&payment))?)?;
    }
    println!("{}", wallet.balance());
    Ok(())
}

fn witness(flags: &Flags) -> Outcome<()> {
    let (mut wallet, network) = device(flags)?;
    // Under a governed roster, only a witness of the epoch in force (or
    // of the previous one, during its overlap) confirms: a witness that
    // was removed stops. A fixed roster leaves this to the receivers,
    // which ignore confirmations from outside it.
    let own = SigningKey::from_bytes(&wallet.wallet().seed())
        .verifying_key()
        .to_bytes();
    if network.roster.is_some() && !network.roster()?.recognises(&own) {
        return Err(format!("this device is not a witness of epoch {}", network.epoch()?).into());
    }
    let frames = decode(&fs::read(flags.one("in")?)?)?;
    let (payment, _confirmations) = wallet.ingest_bundle(&frames)?;
    // The ledger accepts again a block it already holds, even at a
    // frozen position. A witness must not sign it again: once it holds
    // the proof, every confirmation for that position is void.
    if let Some(proof) = wallet.wallet().ledger().equivocation_for(&payment.account) {
        if payment.nonce >= proof.nonce() {
            return Err(format!(
                "account {} is frozen from position {} by an equivocation proof",
                payment.account,
                proof.nonce()
            )
            .into());
        }
    }
    // Confirming stores the payment in the witness's own ledger first;
    // a different block for the same account position is refused.
    let confirmation = Witness::new(wallet).confirm(&payment)?;
    fs::write(
        flags.one("out")?,
        encode(&[Frame::Confirmation(confirmation)])?,
    )?;
    Ok(())
}

/// The confirmations in the files given as `--confirmation`.
fn confirmation_files(flags: &Flags) -> Outcome<Vec<WitnessConfirmation>> {
    let mut confirmations = Vec::new();
    for path in flags.all("confirmation") {
        for frame in decode(&fs::read(path)?)? {
            if let Frame::Confirmation(confirmation) = frame {
                confirmations.push(confirmation);
            }
        }
    }
    Ok(confirmations)
}

/// Ask for a confirmation of this device's latest block: the bundle a
/// witness needs to replay it.
fn request(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    let latest = wallet
        .chain()
        .last()
        .ok_or("this device has no block yet")?
        .clone();
    fs::write(flags.one("out")?, encode(&wallet.payment_bundle(&latest)?)?)?;
    Ok(())
}

/// Turn this device into a certified reserve. Its chain must be an
/// empty opening followed by the RECEIVE of the funding payment, and
/// the confirmations must be of that RECEIVE.
fn reserve(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let [opening, received] = wallet.chain() else {
        return Err("a reserve is an empty account that received exactly one payment".into());
    };
    let BlockType::Receive { source_hash } = &received.block_type else {
        return Err("the second block of a reserve must be a RECEIVE".into());
    };
    let funding = wallet
        .history()?
        .into_iter()
        .find(|block| block.hash == *source_hash)
        .ok_or("the funding payment is not on this device")?;
    let certificate = ReserveCertificate::new(
        funding,
        opening.clone(),
        received.clone(),
        confirmation_files(flags)?,
    )?;
    // Verified against the roster, then kept: every later payment
    // from this device carries it.
    wallet.ingest_reserve(&certificate)?;
    println!("{}", certificate.amount());
    Ok(())
}

fn receive(flags: &Flags) -> Outcome<()> {
    let (mut wallet, network) = device(flags)?;
    let frames = decode(&fs::read(flags.one("in")?)?)?;
    let (payment, mut confirmations) = wallet.ingest_bundle(&frames)?;
    confirmations.extend(confirmation_files(flags)?);
    match flags.optional("mode")? {
        None | Some("final") => {}
        Some("isolated") => {
            // No witness in reach: only a payment from a certified
            // reserve is credited, and the ledger bounds it by the
            // certified amount.
            if wallet
                .wallet()
                .ledger()
                .reserve_for(&payment.account)
                .is_none()
            {
                return Err("an isolated payment must come from a certified reserve".into());
            }
            wallet.receive(&payment)?;
            println!("{}", wallet.balance());
            return Ok(());
        }
        Some(other) => return Err(format!("unknown mode '{other}'").into()),
    }
    // Credited only when the witnesses that confirmed this exact block
    // hold more than two thirds of the roster weight.
    receive_final(&mut wallet, &payment, &confirmations, &network.roster()?)?;
    println!("{}", wallet.balance());
    Ok(())
}

/// Record that this device's own payment was settled: the payment from
/// the bundle it sent, with the confirmations the witnesses returned.
/// The next `pay --bundle delta` starts from it.
fn settle(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let payment = decode(&fs::read(flags.one("in")?)?)?
        .into_iter()
        .find_map(|frame| match frame {
            Frame::Payment(block) => Some(block),
            _ => None,
        })
        .ok_or("the bundle holds no payment")?;
    if payment.account != wallet.id() {
        return Err("the payment is not from this device".into());
    }
    // Verified against the roster: kept only if the confirmations of
    // this exact block hold more than two thirds of the weight.
    wallet.ingest_settlement(&payment, &confirmation_files(flags)?)?;
    println!("{}", wallet.balance());
    Ok(())
}

fn balance(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    println!("{}", wallet.balance());
    Ok(())
}

/// How the wallet opened and what its ledger holds in memory (phase 12:
/// the soak test reads it).
fn stats(flags: &Flags) -> Outcome<()> {
    let started = std::time::Instant::now();
    let (wallet, _network) = device(flags)?;
    let open_ms = started.elapsed().as_secs_f64() * 1000.0;
    let counts = wallet.wallet().ledger().counts();
    println!(
        "{}",
        serde_json::json!({
            "open_ms": open_ms,
            "opened_from_snapshot": wallet.opened_from_snapshot(),
            "snapshot_at": wallet.snapshot_at(),
            "replay_bytes": wallet.replay_bytes(),
            "balance": wallet.balance(),
            "own_chain": wallet.chain().len(),
            "accounts": counts.accounts,
            "blocks": counts.blocks,
            "unreceived_sends": counts.unreceived_sends,
            "received_sends": counts.received_sends,
            "settlements": counts.settlements,
            "settlement_confirmations": counts.settlement_confirmations,
            "batches": counts.batches,
            "issuances": counts.issuances,
        })
    );
    Ok(())
}

/// The equivocation proofs this device holds, two frames each.
fn proof_frames(wallet: &Device) -> Vec<Frame> {
    let mut frames = Vec::new();
    for proof in wallet.wallet().ledger().equivocations() {
        let (first, second) = proof.blocks();
        frames.push(Frame::EquivocationBlock(first.clone()));
        frames.push(Frame::EquivocationBlock(second.clone()));
    }
    frames
}

fn print_frozen(wallet: &Device) {
    for proof in wallet.wallet().ledger().equivocations() {
        println!("frozen {} {}", proof.account(), proof.nonce());
    }
}

/// Write the equivocation proofs this device holds, for other nodes.
fn proofs(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    fs::write(flags.one("out")?, encode(&proof_frames(&wallet))?)?;
    print_frozen(&wallet);
    Ok(())
}

/// Take in what another node passed on: equivocation proofs, and/or a
/// payment bundle it accepted. Nothing is confirmed or credited.
///
/// A payment that conflicts with a block this device holds is not an
/// error here: the device keeps the pair as a proof and freezes the
/// account, which is what passing the bundle on is for. Proofs are
/// taken in first, so a payment from an account they freeze is
/// refused rather than stored.
fn ingest(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let frames = decode(&fs::read(flags.one("in")?)?)?;
    let (proof_blocks, rest): (Vec<Frame>, Vec<Frame>) = frames
        .into_iter()
        .partition(|frame| matches!(frame, Frame::EquivocationBlock(_)));
    let proof_blocks: Vec<_> = proof_blocks
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::EquivocationBlock(block) => Some(block),
            _ => None,
        })
        .collect();
    if !proof_blocks.len().is_multiple_of(2) {
        return Err("equivocation blocks come in pairs".into());
    }
    for pair in proof_blocks.chunks_exact(2) {
        let proof = EquivocationProof::new(pair[0].clone(), pair[1].clone())?;
        wallet.ingest_equivocation(&proof)?;
    }
    if rest.iter().any(|frame| matches!(frame, Frame::Payment(_))) {
        let outcome = wallet
            .ingest_bundle(&rest)
            .and_then(|(payment, _confirmations)| wallet.ingest(&payment).map(|()| payment));
        match outcome {
            Ok(payment) => println!(
                "accepted {} {} {}",
                payment.account, payment.nonce, payment.hash
            ),
            Err(error @ (ArxiaError::NonceConflict { .. } | ArxiaError::Equivocation { .. })) => {
                println!("refused: {error}");
            }
            Err(error) => return Err(error.into()),
        }
    }
    print_frozen(&wallet);
    Ok(())
}

/// Domain prefix of a freshness attestation. This is a convention of
/// the Reticulum adapter, not one of Arxia's settlement rules.
const FRESHNESS_DOMAIN: &[u8] = b"arxia-rns-freshness-v2";

/// A witness's signed statement that, when it confirmed the payment in
/// `--in`, it had last synced with a quorum of the roster at
/// `--synced` (Unix seconds, 0 for never). A receiver can then give no
/// weight to a confirmation from a witness that was cut off.
///
/// It also names the roster epoch the witness confirmed under, so a
/// receiver can tell confirmations of an old epoch apart.
///
/// Signed message: domain, witness key (32), block hash (32), synced
/// (4, big-endian), issued (4), epoch (4). Output: synced, issued,
/// epoch, signature: 76 bytes. Prints `ACCOUNT NONCE HASH` of the
/// payment.
fn attest(flags: &Flags) -> Outcome<()> {
    let (wallet, network) = device(flags)?;
    let epoch = network.epoch()?;
    let frames = decode(&fs::read(flags.one("in")?)?)?;
    let payment = frames
        .iter()
        .find_map(|frame| match frame {
            Frame::Payment(block) => Some(block),
            _ => None,
        })
        .ok_or("the bundle holds no payment")?;
    let synced: u32 = flags.one("synced")?.parse()?;
    let issued: u32 = match flags.optional("now")? {
        Some(now) => now.parse()?,
        None => now()?,
    };
    let hash = key_from_hex(&payment.hash)?;
    let key = SigningKey::from_bytes(&wallet.wallet().seed());
    let mut message = FRESHNESS_DOMAIN.to_vec();
    message.extend_from_slice(&key.verifying_key().to_bytes());
    message.extend_from_slice(&hash);
    message.extend_from_slice(&synced.to_be_bytes());
    message.extend_from_slice(&issued.to_be_bytes());
    message.extend_from_slice(&epoch.to_be_bytes());
    let mut out = Vec::with_capacity(76);
    out.extend_from_slice(&synced.to_be_bytes());
    out.extend_from_slice(&issued.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&key.sign(&message).to_bytes());
    fs::write(flags.one("out")?, out)?;
    println!("{} {} {}", payment.account, payment.nonce, payment.hash);
    Ok(())
}

fn slh_public_from_hex(text: &str) -> Outcome<[u8; slh_dsa::PUBLIC_KEY_LEN]> {
    key_from_hex(text)
}

fn read_governance_key(path: &str) -> Outcome<[u8; slh_dsa::SECRET_KEY_LEN]> {
    let bytes = hex::decode(fs::read_to_string(path)?.trim())?;
    <[u8; slh_dsa::SECRET_KEY_LEN]>::try_from(bytes.as_slice())
        .map_err(|_| "a governance key file holds 64 bytes of hex".into())
}

/// Make an SLH-DSA governance key. The secret goes to `--out` (readable
/// by its owner only), the public key is printed. Keep the file offline.
fn governance_key(flags: &Flags) -> Outcome<()> {
    let mut seed = [0u8; slh_dsa::SEED_LEN];
    seed[..32].copy_from_slice(&random32());
    seed[32..].copy_from_slice(&random32()[..16]);
    let (secret, public) = slh_dsa::keypair_from_seed(&seed);
    let path = flags.one("out")?;
    if Path::new(path).exists() {
        return Err(format!("{path} already exists").into());
    }
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(hex::encode(secret).as_bytes())?;
    }
    println!("{}", hex::encode(public));
    Ok(())
}

/// Write an unsigned roster certificate. With `--after NET` it is the
/// next epoch of that network's chain; with `--network-id` it is a
/// genesis certificate. Prints the body hash.
fn roster_draft(flags: &Flags) -> Outcome<()> {
    let (network_id, epoch, previous) =
        match (flags.optional("after")?, flags.optional("network-id")?) {
            (Some(after), None) => {
                let chain = Network::load(after)?
                    .chain()?
                    .ok_or("that network has a fixed roster")?;
                let last = chain.latest().body();
                (last.network, last.epoch + 1, last.hash())
            }
            (None, Some(id)) => (key_from_hex(id)?, 1, [0u8; 32]),
            _ => return Err("give one of --after NET or --network-id HEX".into()),
        };
    if let Some(given) = flags.optional("epoch")? {
        if given.parse::<u32>()? != epoch {
            return Err(format!("the next epoch is {epoch}").into());
        }
    }
    let governance = flags
        .all("governance")
        .into_iter()
        .map(slh_public_from_hex)
        .collect::<Outcome<Vec<_>>>()?;
    let yes = |name: &str| -> Outcome<bool> {
        match flags.optional(name)? {
            None | Some("no") => Ok(false),
            Some("yes") => Ok(true),
            Some(other) => Err(format!("--{name} takes yes or no, not '{other}'").into()),
        }
    };
    let pq = yes("pq")?;
    let pq_policy = if pq {
        let issuers = flags
            .all("issuer")
            .into_iter()
            .map(slh_public_from_hex)
            .collect::<Outcome<Vec<_>>>()?;
        Some(PqPolicy {
            cutoff: yes("cutoff")?,
            issuer_threshold: flags
                .optional("issuer-threshold")?
                .map(str::parse)
                .transpose()?
                .unwrap_or(0),
            issuers,
        })
    } else {
        if yes("cutoff")? || !flags.all("issuer").is_empty() {
            return Err("--issuer and --cutoff need --pq yes".into());
        }
        None
    };
    let witnesses = flags
        .all("witness")
        .into_iter()
        .map(|entry| {
            let parts: Vec<&str> = entry.split(':').collect();
            let (key, weight, identity, pq_key) = match (pq, parts.as_slice()) {
                (false, [key, weight, identity]) => (key, weight, identity, None),
                (true, [key, weight, identity, pq_key]) => {
                    let text = match pq_key.strip_prefix('@') {
                        Some(path) => fs::read_to_string(path)?,
                        None => pq_key.to_string(),
                    };
                    (key, weight, identity, Some(hex::decode(text.trim())?))
                }
                (false, _) => return Err("--witness takes KEY:WEIGHT:IDENTITY".into()),
                (true, _) => {
                    return Err(
                        "with --pq yes, --witness takes KEY:WEIGHT:IDENTITY:MLDSAKEY".into(),
                    )
                }
            };
            let binding = hex::decode(identity)?;
            Ok(RosterWitness {
                key: key_from_hex(key)?,
                weight: weight.parse()?,
                binding: <[u8; 16]>::try_from(binding.as_slice())
                    .map_err(|_| "a Reticulum identity hash is 16 bytes of hex")?,
                pq_key,
            })
        })
        .collect::<Outcome<Vec<_>>>()?;
    let body = RosterBody {
        network: network_id,
        epoch,
        previous,
        valid_from: flags.one("valid-from")?.parse()?,
        overlap: flags.one("overlap")?.parse()?,
        expires: flags.one("expires")?.parse()?,
        governance_threshold: flags.one("governance-threshold")?.parse()?,
        governance,
        witnesses,
        pq: pq_policy,
    };
    let hash = body.hash();
    let certificate = RosterCertificate::new(body)?;
    fs::write(flags.one("out")?, certificate.to_bytes())?;
    println!("{}", hex::encode(hash));
    Ok(())
}

/// Add one governance signature to the certificate in `--cert`. The
/// signing set is the governance set of the latest certificate of the
/// chain in `--after NET`, or the certificate's own for genesis.
fn roster_sign(flags: &Flags) -> Outcome<()> {
    let path = flags.one("cert")?;
    let mut certificate = RosterCertificate::from_bytes(&fs::read(path)?)?;
    let signing_set = match flags.optional("after")? {
        Some(after) => {
            let chain = Network::load(after)?
                .chain()?
                .ok_or("that network has a fixed roster")?;
            if certificate.body().previous != chain.latest().body().hash() {
                return Err("this certificate does not follow that chain's latest epoch".into());
            }
            chain.latest().body().governance.clone()
        }
        None => {
            if certificate.body().previous != [0u8; 32] {
                return Err("only a genesis certificate is signed without --after".into());
            }
            certificate.body().governance.clone()
        }
    };
    certificate.sign(&signing_set, &read_governance_key(flags.one("key")?)?)?;
    fs::write(path, certificate.to_bytes())?;
    println!("{} signatures", certificate.signatures().len());
    Ok(())
}

/// Check and add roster certificates to the network's chain file: one
/// certificate, or a chain export. Certificates the chain already holds
/// are skipped; a different certificate for an epoch already held is
/// refused. Prints the epoch of each certificate added, then `latest N`.
fn roster_add(flags: &Flags) -> Outcome<()> {
    let network = Network::load(flags.one("network")?)?;
    let path = network
        .chain_path()
        .ok_or("this network has a fixed roster")?;
    let bytes = fs::read(flags.one("in")?)?;
    let incoming: Vec<RosterCertificate> = if bytes.starts_with(b"AXR") {
        vec![RosterCertificate::from_bytes(&bytes)?]
    } else {
        arxia_lattice::roster::split(&bytes)?
            .into_iter()
            .map(RosterCertificate::from_bytes)
            .collect::<Result<_, _>>()?
    };
    let mut chain = if path.exists() {
        network.chain()?
    } else {
        None
    };
    for certificate in incoming {
        let epoch = certificate.body().epoch;
        match chain.as_mut() {
            None => chain = Some(RosterChain::new(&network.genesis()?, certificate)?),
            Some(chain) => {
                if let Some(held) = chain
                    .certificates()
                    .iter()
                    .find(|c| c.body().epoch == epoch)
                {
                    if held.body() != certificate.body() {
                        return Err(format!(
                            "a different certificate for epoch {epoch} is already held"
                        )
                        .into());
                    }
                    continue;
                }
                chain.append(certificate)?;
            }
        }
        println!("added {epoch}");
    }
    let chain = chain.ok_or("no certificates")?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, chain.to_bytes())?;
    fs::rename(&tmp, &path)?;
    println!("latest {}", chain.latest().body().epoch);
    Ok(())
}

/// The chain's certificates after epoch `--since` (default: all), in
/// chain encoding, for passing to another device.
fn roster_export(flags: &Flags) -> Outcome<()> {
    let network = Network::load(flags.one("network")?)?;
    let chain = network.chain()?.ok_or("this network has a fixed roster")?;
    let since: u32 = flags
        .optional("since")?
        .map(str::parse)
        .transpose()?
        .unwrap_or(0);
    let mut out = Vec::new();
    for certificate in chain
        .certificates()
        .iter()
        .filter(|c| c.body().epoch > since)
    {
        let bytes = certificate.to_bytes();
        out.extend_from_slice(&u32::try_from(bytes.len())?.to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    fs::write(flags.one("out")?, out)?;
    Ok(())
}

/// Print the roster in force now as JSON: epoch, witnesses, whether the
/// previous roster still counts and until when, the latest epoch known,
/// and `index`, every witness key of the chain in order of first
/// appearance (a stable numbering for compact encodings).
fn roster_show(flags: &Flags) -> Outcome<()> {
    let network = Network::load(flags.one("network")?)?;
    let entry = |w: &RosterWitness| serde_json::json!({"key": hex::encode(w.key), "weight": w.weight, "identity": hex::encode(w.binding)});
    let out = match network.chain()? {
        None => serde_json::json!({
            "epoch": 0,
            "latest": 0,
            "witnesses": network.witnesses.iter().map(|w| serde_json::json!({"key": w.key, "weight": w.weight})).collect::<Vec<_>>(),
            "index": network.witnesses.iter().map(|w| w.key.clone()).collect::<Vec<_>>(),
            "previous": null,
            "overlap_until": null,
        }),
        Some(chain) => {
            let now = now()?;
            let mut index: Vec<String> = Vec::new();
            for certificate in chain.certificates() {
                for w in &certificate.body().witnesses {
                    let key = hex::encode(w.key);
                    if !index.contains(&key) {
                        index.push(key);
                    }
                }
            }
            let current = chain.current_at(now)?;
            let position = chain
                .certificates()
                .iter()
                .position(|c| c.body().epoch == current.body().epoch)
                .unwrap_or(0);
            let overlap_until = chain.overlap_until(now);
            let previous = match (overlap_until, position.checked_sub(1)) {
                (Some(_), Some(p)) => serde_json::json!(chain.certificates()[p]
                    .body()
                    .witnesses
                    .iter()
                    .map(entry)
                    .collect::<Vec<_>>()),
                _ => serde_json::Value::Null,
            };
            let body = current.body();
            serde_json::json!({
                "epoch": body.epoch,
                "latest": chain.latest().body().epoch,
                "hash": hex::encode(body.hash()),
                "valid_from": body.valid_from,
                "expires": body.expires,
                "expired": now >= body.expires,
                "witnesses": body.witnesses.iter().map(entry).collect::<Vec<_>>(),
                "previous": previous,
                "overlap_until": overlap_until,
                "next_valid_from": chain.certificates().get(position + 1).map(|c| c.body().valid_from),
                "index": index,
                "pq": body.is_pq(),
                "cutoff": body.cutoff(),
                "issuers": body.pq.as_ref().map(|pq| pq.issuers.iter().map(hex::encode).collect::<Vec<_>>()),
                "issuer_threshold": body.pq.as_ref().map(|pq| pq.issuer_threshold),
            })
        }
    };
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

/// Print this witness's ML-DSA-44 public key (hex), to be named in a
/// post-quantum roster certificate. It is derived from the device's
/// seed, so there is no second secret to keep.
fn pq_key(flags: &Flags) -> Outcome<()> {
    let seed = arxia_lattice::witness::pq_seed(&identity(flags.one("data")?, None)?);
    println!("{}", hex::encode(arxia_crypto::ml_dsa::public_key(&seed)));
    Ok(())
}

/// Make a post-quantum issuance certificate for `--account` and
/// `--amount`, signed by the SLH-DSA issuer keys in the `--key` files,
/// which must belong to the issuer set of `--epoch` in the network's
/// chain. Checked against that set before it is written.
fn pq_certify(flags: &Flags) -> Outcome<()> {
    let network = Network::load(flags.one("network")?)?;
    let chain = network.chain()?.ok_or("this network has a fixed roster")?;
    let epoch: u32 = flags.one("epoch")?.parse()?;
    let certificate = chain
        .epoch(epoch)
        .ok_or_else(|| format!("the chain has no epoch {epoch}"))?;
    let pq = certificate
        .body()
        .pq
        .as_ref()
        .ok_or_else(|| format!("epoch {epoch} is not a post-quantum epoch"))?;
    let mut issuance = PqIssuanceCertificate::new(flags.one("account")?, flags.amount()?, epoch)?;
    for path in flags.all("key") {
        issuance.sign(&pq.issuers, &read_governance_key(path)?)?;
    }
    issuance.verify(&pq.issuers, pq.issuer_threshold)?;
    let bytes = issuance.to_bytes();
    fs::write(flags.one("out")?, &bytes)?;
    println!("{} bytes", bytes.len());
    Ok(())
}

// ---------------------------------------------------------------- cold signing

#[derive(Serialize, Deserialize)]
struct SignerHead {
    hash: String,
    balance: u64,
    position: u64,
    timestamp: u64,
}

/// The cold signer's record: its account and its last signed block (the
/// high-water mark). `head` is `None` for a signer restored from its seed.
#[derive(Serialize, Deserialize)]
struct SignerState {
    account: String,
    head: Option<SignerHead>,
}

impl SignerState {
    fn head(&self) -> Option<Head> {
        self.head.as_ref().map(|h| Head {
            hash: h.hash.clone(),
            balance: h.balance,
            position: h.position,
            timestamp: h.timestamp,
        })
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Outcome<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Create a cold signer in `--dir`: a new seed (or `--seed HEX`, which
/// restores the key but not the record, so the signer stays locked),
/// sealed under the passphrase in `ARXIA_PASSPHRASE_FILE`. Prints the
/// account code and key.
fn cold_init(flags: &Flags) -> Outcome<()> {
    let dir = PathBuf::from(flags.one("dir")?);
    fs::create_dir_all(&dir)?;
    let sealed_path = dir.join("seed.sealed");
    if sealed_path.exists() {
        return Err(format!("{} already exists", sealed_path.display()).into());
    }
    let passphrase = passphrase()?.ok_or("a cold signer needs ARXIA_PASSPHRASE_FILE")?;
    let restored = flags.optional("seed")?.map(key_from_hex).transpose()?;
    let seed = restored.unwrap_or_else(random32);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&random32()[..16]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&random32()[..12]);
    let record = arxia_crypto::sealed::seal_seed(&seed, &passphrase, kdf_params()?, salt, nonce)
        .map_err(|e| format!("{e:?}"))?;
    write_private(&sealed_path, &record)?;
    let account = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let state = SignerState {
        account: hex::encode(account),
        head: if restored.is_some() {
            None
        } else {
            Some(SignerHead {
                hash: String::new(),
                balance: 0,
                position: 0,
                timestamp: 0,
            })
        },
    };
    write_private(
        &dir.join("signer.json"),
        serde_json::to_string_pretty(&state)?.as_bytes(),
    )?;
    println!("{}", cold::account_code(&account));
    println!("{}", hex::encode(account));
    Ok(())
}

/// The cold signer, interactive: it reads a request code, shows what it
/// asks, signs only after `y`, records the new high-water mark, then
/// shows the answer code. An empty line or end of input quits.
fn cold_signer(flags: &Flags) -> Outcome<()> {
    use std::io::{BufRead, Write};
    let dir = PathBuf::from(flags.one("dir")?);
    let passphrase = passphrase()?.ok_or("a cold signer needs ARXIA_PASSPHRASE_FILE")?;
    let seed = arxia_crypto::sealed::open_seed(&fs::read(dir.join("seed.sealed"))?, &passphrase)
        .map_err(|e| format!("the seed does not open: {e:?}"))?;
    let key = SigningKey::from_bytes(&seed);
    let state_path = dir.join("signer.json");
    let mut state: SignerState = serde_json::from_str(&fs::read_to_string(&state_path)?)?;
    if state.account != hex::encode(key.verifying_key().to_bytes()) {
        return Err("signer.json belongs to another key".into());
    }
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let mut out = std::io::stdout();
    match state.head() {
        Some(h) => println!(
            "cold signer for {}: position {}, balance {}",
            cold::account_code(&key.verifying_key().to_bytes()),
            h.position,
            h.balance
        ),
        None => println!("cold signer LOCKED: restored from seed, no high-water mark"),
    }
    loop {
        print!("request> ");
        out.flush()?;
        let Some(line) = lines.next() else { break };
        let line = line?;
        if line.trim().is_empty() {
            break;
        }
        let request = match ColdRequest::from_code(&line) {
            Ok(r) => r,
            Err(e) => {
                println!("error: {e}");
                continue;
            }
        };
        let head = state.head();
        // Check before asking, so a refused request is never offered.
        let account = key.verifying_key().to_bytes();
        if let Err(e) = head
            .as_ref()
            .ok_or(cold::ColdError::Locked)
            .and_then(|h| cold::rebuild(&account, h, &request))
        {
            println!("error: {e}");
            continue;
        }
        print!(
            "sign: {} at position {}? [y/N] ",
            cold::describe(&request),
            request.position
        );
        out.flush()?;
        let yes = lines
            .next()
            .transpose()?
            .is_some_and(|a| a.trim().eq_ignore_ascii_case("y"));
        if !yes {
            println!("not signed");
            continue;
        }
        let (answer, block, next) = match cold::sign_request(&key, head.as_ref(), &request) {
            Ok(r) => r,
            Err(e) => {
                println!("error: {e}");
                continue;
            }
        };
        // The high-water mark is on storage before the answer is shown.
        state.head = Some(SignerHead {
            hash: next.hash,
            balance: next.balance,
            position: next.position,
            timestamp: next.timestamp,
        });
        write_private(
            &state_path,
            serde_json::to_string_pretty(&state)?.as_bytes(),
        )?;
        println!(
            "signed block {} (position {}, balance {})",
            &block.hash[..16],
            block.nonce,
            block.balance
        );
        println!("answer: {}", answer.to_code());
    }
    Ok(())
}

fn watched_account(flags: &Flags) -> Outcome<[u8; 32]> {
    let text = flags.one("account")?;
    if text.len() == 64 {
        if let Ok(key) = key_from_hex(text) {
            return Ok(key);
        }
    }
    Ok(cold::read_account_code(text)?)
}

fn watched_head(wallet: &Device, account: &[u8; 32]) -> Head {
    wallet
        .wallet()
        .ledger()
        .get_chain(&hex::encode(account))
        .and_then(|chain| chain.last())
        .map(Head::after)
        .unwrap_or_else(Head::empty)
}

/// Print the request code for the next block of the watched account.
fn watch_request(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    let account = watched_account(flags)?;
    let head = watched_head(&wallet, &account);
    let timestamp: u32 = match flags.optional("timestamp")? {
        Some(t) => t.parse()?,
        None => now()?,
    };
    // Arxia stores milliseconds; never go back before the last block.
    let timestamp = timestamp.max(u32::try_from(head.timestamp.div_ceil(1000))?);
    let previous = if head.hash.is_empty() {
        [0u8; 4]
    } else {
        let p = key_from_hex(&head.hash)?;
        [p[0], p[1], p[2], p[3]]
    };
    let next = u32::try_from(head.position + 1)?;
    let request = if flags.optional("open")?.is_some() {
        ColdRequest {
            kind: ColdKind::Open,
            position: 1,
            amount: 0,
            timestamp,
            field: [0; 32],
            previous: [0; 4],
        }
    } else if let Some(source) = flags.optional("receive")? {
        let send = wallet
            .wallet()
            .ledger()
            .find_block(source)
            .ok_or("this device does not hold that payment")?
            .clone();
        let BlockType::Send {
            destination,
            amount,
        } = &send.block_type
        else {
            return Err("that block is not a payment".into());
        };
        if *destination != hex::encode(account) {
            return Err("that payment is not to the watched account".into());
        }
        ColdRequest {
            kind: ColdKind::Receive,
            position: next,
            amount: *amount,
            timestamp,
            field: key_from_hex(&send.hash)?,
            previous,
        }
    } else {
        ColdRequest {
            kind: ColdKind::Send,
            position: next,
            amount: flags.amount()?,
            timestamp,
            field: key_from_hex(flags.one("to")?)?,
            previous,
        }
    };
    // Refuse here what the signer would refuse.
    cold::rebuild(&account, &head, &request)?;
    println!("{}", request.to_code());
    println!(
        "{} at position {}",
        cold::describe(&request),
        request.position
    );
    Ok(())
}

/// Attach the signer's answer to the block of the request, check it, and
/// take it into this device's ledger. For a payment, also write the
/// bundle to send to witnesses (`--out`).
fn watch_attach(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let account = watched_account(flags)?;
    let request = ColdRequest::from_code(flags.one("request")?)?;
    let answer = ColdAnswer::from_code(flags.one("answer")?)?;
    let head = watched_head(&wallet, &account);
    let block = answer.attach(cold::rebuild(&account, &head, &request)?)?;
    wallet.ingest(&block)?;
    if request.kind == ColdKind::Send {
        let chain = wallet
            .wallet()
            .ledger()
            .get_chain(&block.account)
            .cloned()
            .unwrap_or_default();
        let frames = wallet.delta_frames_for(&chain, &block, false);
        fs::write(flags.one("out")?, encode(&frames)?)?;
    }
    println!("signed {} {} {}", block.account, block.nonce, block.hash);
    Ok(())
}

/// Write the bundle for the watched account's payment at `--position`
/// again (to retry sending it).
fn watch_bundle(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    let account = hex::encode(watched_account(flags)?);
    let position: u64 = flags.one("position")?.parse()?;
    let ledger = wallet.wallet().ledger();
    let chain = ledger.get_chain(&account).cloned().unwrap_or_default();
    let block = chain
        .iter()
        .find(|b| b.nonce == position)
        .ok_or("no block at that position")?;
    if !matches!(block.block_type, BlockType::Send { .. }) {
        return Err("the block at that position is not a payment".into());
    }
    fs::write(
        flags.one("out")?,
        encode(&wallet.delta_frames_for(&chain, block, false))?,
    )?;
    Ok(())
}

/// Record that the watched account's payment in `--in` was settled by
/// the confirmations given.
fn watch_settle(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let payment = decode(&fs::read(flags.one("in")?)?)?
        .into_iter()
        .find_map(|frame| match frame {
            Frame::Payment(block) => Some(block),
            _ => None,
        })
        .ok_or("the bundle holds no payment")?;
    wallet.ingest_settlement(&payment, &confirmation_files(flags)?)?;
    println!("settled {} {}", payment.nonce, payment.hash);
    Ok(())
}

/// The watched account as JSON: position, balance, last settled
/// position, and payments to it this device holds but the account has
/// not taken in yet.
fn watch_show(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    let account = watched_account(flags)?;
    let account_hex = hex::encode(account);
    let ledger = wallet.wallet().ledger();
    let chain = ledger.get_chain(&account_hex).cloned().unwrap_or_default();
    let head = watched_head(&wallet, &account);
    let received: Vec<String> = chain
        .iter()
        .filter_map(|b| match &b.block_type {
            BlockType::Receive { source_hash } => Some(source_hash.clone()),
            _ => None,
        })
        .collect();
    let mut incoming = Vec::new();
    for (from, blocks) in &ledger.chains {
        for b in blocks {
            if let BlockType::Send {
                destination,
                amount,
            } = &b.block_type
            {
                if *destination == account_hex && !received.contains(&b.hash) {
                    incoming.push(serde_json::json!({
                        "hash": b.hash, "amount": amount, "from": from,
                        "settled": ledger.is_settled(&b.hash),
                    }));
                }
            }
        }
    }
    let settled = chain
        .iter()
        .rev()
        .find(|b| ledger.is_settled(&b.hash))
        .map(|b| b.nonce);
    println!(
        "{}",
        serde_json::json!({
            "account": account_hex,
            "account_code": cold::account_code(&account),
            "position": head.position,
            "balance": head.balance,
            "head": head.hash,
            "settled_position": settled,
            "incoming": incoming,
        })
    );
    Ok(())
}

/// Dispatch one command line.
pub fn run(args: &[String]) -> Outcome<()> {
    let (command, rest) = args.split_first().ok_or("a command is required")?;
    let flags = Flags::parse(rest)?;
    match command.as_str() {
        "authority-init" => authority_init(&flags),
        "certify" => certify(&flags),
        "init" => init(&flags),
        "network" => network(&flags),
        "open" => open(&flags),
        "pay" => pay(&flags),
        "witness" => witness(&flags),
        "request" => request(&flags),
        "reserve" => reserve(&flags),
        "receive" => receive(&flags),
        "settle" => settle(&flags),
        "balance" => balance(&flags),
        "stats" => stats(&flags),
        "proofs" => proofs(&flags),
        "ingest" => ingest(&flags),
        "attest" => attest(&flags),
        "governance-key" => governance_key(&flags),
        "roster-draft" => roster_draft(&flags),
        "roster-sign" => roster_sign(&flags),
        "roster-add" => roster_add(&flags),
        "roster-export" => roster_export(&flags),
        "roster-show" => roster_show(&flags),
        "pq-key" => pq_key(&flags),
        "pq-certify" => pq_certify(&flags),
        "cold-init" => cold_init(&flags),
        "cold-signer" => cold_signer(&flags),
        "watch-request" => watch_request(&flags),
        "watch-attach" => watch_attach(&flags),
        "watch-bundle" => watch_bundle(&flags),
        "watch-settle" => watch_settle(&flags),
        "watch-show" => watch_show(&flags),
        "batch-draft" => batch_draft(&flags),
        "batch-sign" => batch_sign(&flags),
        "batch-certify" => batch_certify(&flags),
        "batch-proof" => batch_proof(&flags),
        "batch-verify" => batch_verify(&flags),
        "batch-ingest" => batch_ingest(&flags),
        other => Err(format!("unknown command '{other}'").into()),
    }
}

fn yes_flag(flags: &Flags, name: &str) -> Outcome<bool> {
    match flags.optional(name)? {
        None | Some("no") => Ok(false),
        Some("yes") => Ok(true),
        Some(other) => Err(format!("--{name} takes yes or no, not '{other}'").into()),
    }
}

#[derive(Deserialize)]
struct LeafEntry {
    account: String,
    position: u64,
    hash: String,
}

/// The governed chain of `network`, its network identifier, and the
/// roster of `epoch` in it.
fn epoch_roster(network: &Network, epoch: u32) -> Outcome<([u8; 32], WitnessRoster)> {
    let chain = network
        .chain()?
        .ok_or("batches need a governed roster chain")?;
    let certificate = chain
        .epoch(epoch)
        .ok_or_else(|| format!("the chain has no epoch {epoch}"))?;
    Ok((certificate.body().network, certificate.body().roster()?))
}

fn read_leaves(path: &str) -> Outcome<Vec<anchor::Leaf>> {
    let bytes = fs::read(path)?;
    if bytes.len() % anchor::LEAF_LEN != 0 {
        return Err("a leaves file holds 72-byte records".into());
    }
    Ok(bytes
        .chunks(anchor::LEAF_LEN)
        .map(anchor::Leaf::from_bytes)
        .collect::<Result<_, _>>()?)
}

fn read_header(path: &str) -> Outcome<anchor::BatchHeader> {
    Ok(anchor::BatchHeader::from_bytes(&fs::read(path)?)?)
}

/// Write a batch header for the leaves in `--leaves` (JSON), sorted by
/// account, and the leaves as records. Prints the header hash, the root
/// and the leaf count as JSON.
fn batch_draft(flags: &Flags) -> Outcome<()> {
    let network = Network::load(flags.one("network")?)?;
    let epoch = match flags.optional("epoch")? {
        Some(epoch) => epoch.parse()?,
        None => network.epoch()?,
    };
    let (network_id, _roster) = epoch_roster(&network, epoch)?;
    let entries: Vec<LeafEntry> = serde_json::from_str(&fs::read_to_string(flags.one("leaves")?)?)?;
    let mut leaves = entries
        .iter()
        .map(|entry| {
            Ok(anchor::Leaf {
                account: key_from_hex(&entry.account)?,
                position: entry.position,
                block_hash: key_from_hex(&entry.hash)?,
            })
        })
        .collect::<Outcome<Vec<_>>>()?;
    leaves.sort();
    let previous = match flags.optional("previous")? {
        Some(previous) => key_from_hex(previous)?,
        None => [0u8; 32],
    };
    let header = anchor::BatchHeader::new(
        network_id,
        epoch,
        flags.one("sequence")?.parse()?,
        previous,
        &leaves,
        now()?,
    )?;
    fs::write(flags.one("out")?, header.to_bytes())?;
    let records: Vec<u8> = leaves.iter().flat_map(|leaf| leaf.to_bytes()).collect();
    fs::write(flags.one("leaves-out")?, records)?;
    println!(
        "{}",
        serde_json::json!({
            "hash": hex::encode(header.hash()),
            "network": hex::encode(header.network),
            "root": hex::encode(header.root),
            "leaves": header.leaves,
            "epoch": header.epoch,
            "sequence": header.sequence,
        })
    );
    Ok(())
}

/// A witness signs a batch header, after checking that the leaves give
/// its root and that its own ledger holds every leaf's block at that
/// position, with no equivocation proof freezing the account there.
/// The header must be of the epoch in force, and this device one of its
/// witnesses. Under a post-quantum epoch the signature is hybrid.
fn batch_sign(flags: &Flags) -> Outcome<()> {
    let (wallet, network) = device(flags)?;
    let header = read_header(flags.one("header")?)?;
    let leaves = read_leaves(flags.one("leaves")?)?;
    let current = network.epoch()?;
    if header.epoch != current {
        return Err(format!(
            "the batch is for epoch {}, the epoch in force is {current}",
            header.epoch
        )
        .into());
    }
    let (network_id, roster) = epoch_roster(&network, header.epoch)?;
    if header.network != network_id {
        return Err(anchor::AnchorError::WrongNetwork.into());
    }
    header.check(&leaves)?;
    let seed = wallet.wallet().seed();
    let key = SigningKey::from_bytes(&seed);
    if roster.weight_of(&key.verifying_key().to_bytes()).is_none() {
        return Err(format!("this device is not a witness of epoch {}", header.epoch).into());
    }
    let ledger = wallet.wallet().ledger();
    for leaf in &leaves {
        let account = hex::encode(leaf.account);
        let held = ledger.block_at(&account, leaf.position).ok_or_else(|| {
            format!(
                "this witness holds no block of {account} at position {}",
                leaf.position
            )
        })?;
        if key_from_hex(&held.hash)? != leaf.block_hash {
            return Err(format!(
                "this witness holds a different block of {account} at position {}",
                leaf.position
            )
            .into());
        }
        if let Some(proof) = ledger.equivocation_for(&account) {
            if leaf.position >= proof.nonce() {
                return Err(format!(
                    "account {account} is frozen from position {} by an equivocation proof",
                    proof.nonce()
                )
                .into());
            }
        }
    }
    let pq_seed = arxia_lattice::witness::pq_seed(&seed);
    let signature =
        anchor::BatchSignature::sign(&key, roster.pq().is_some().then_some(&pq_seed), &header)?;
    fs::write(flags.one("out")?, signature.to_bytes())?;
    println!("{}", hex::encode(header.hash()));
    Ok(())
}

/// Put witness signatures together into a batch certificate, and check
/// it under the roster of the header's epoch. Prints the weight as JSON.
fn batch_certify(flags: &Flags) -> Outcome<()> {
    let network = Network::load(flags.one("network")?)?;
    let header = read_header(flags.one("header")?)?;
    let (network_id, roster) = epoch_roster(&network, header.epoch)?;
    let mut signatures = Vec::new();
    for path in flags.all("signature") {
        let bytes = fs::read(path)?;
        let (signature, used) = anchor::BatchSignature::read(&bytes)?;
        if used != bytes.len() {
            return Err(format!("{path} holds more than one signature").into());
        }
        // Keep only what counts, so the certificate carries no dead weight.
        if signature.verifies(&header, &roster)
            && !signatures
                .iter()
                .any(|held: &anchor::BatchSignature| held.witness == signature.witness)
        {
            signatures.push(signature);
        }
    }
    let certificate = anchor::BatchCertificate { header, signatures };
    let certified = certificate.verify(&network_id, &roster)?;
    let bytes = certificate.to_bytes();
    fs::write(flags.one("out")?, &bytes)?;
    println!(
        "{}",
        serde_json::json!({
            "hash": hex::encode(header.hash()),
            "signed": certified.signed,
            "total": certified.total,
            "witnesses": certified.witnesses,
            "bytes": bytes.len(),
        })
    );
    Ok(())
}

/// Write the inclusion proof for `--account`'s leaf in a certified batch.
fn batch_proof(flags: &Flags) -> Outcome<()> {
    let network = Network::load(flags.one("network")?)?;
    let certificate = anchor::BatchCertificate::from_bytes(&fs::read(flags.one("certificate")?)?)?;
    let (network_id, _roster) = epoch_roster(&network, certificate.header.epoch)?;
    let leaves = read_leaves(flags.one("leaves")?)?;
    certificate.header.check(&leaves)?;
    let proof =
        anchor::InclusionProof::build(&network_id, &leaves, &key_from_hex(flags.one("account")?)?)?;
    fs::write(flags.one("out")?, proof.to_bytes())?;
    println!("{}", proof.leaf.position);
    Ok(())
}

/// The tier of the block in `--proof`: Batch if the certificate is
/// signed by more than two thirds of its epoch's weight and the proof
/// leads to its root, Anchored if `--anchored yes` says the external
/// chain holds the header hash. Prints JSON; refuses otherwise.
fn batch_verify(flags: &Flags) -> Outcome<()> {
    let network = Network::load(flags.one("network")?)?;
    let certificate = anchor::BatchCertificate::from_bytes(&fs::read(flags.one("certificate")?)?)?;
    let (network_id, roster) = epoch_roster(&network, certificate.header.epoch)?;
    let proof = anchor::InclusionProof::from_bytes(&fs::read(flags.one("proof")?)?)?;
    let tier = anchor::tier(
        &network_id,
        &certificate,
        &proof,
        &roster,
        yes_flag(flags, "anchored")?,
    )?;
    // With --data, the leaf must be the block this device holds at that position: a certificate
    // for another block of the account says nothing about this device's own.
    if flags.optional("data")?.is_some() {
        let (wallet, _) = device(flags)?;
        let account = hex::encode(proof.leaf.account);
        let held = wallet
            .wallet()
            .ledger()
            .block_at(&account, proof.leaf.position)
            .ok_or_else(|| {
                format!(
                    "this device holds no block of {account} at position {}",
                    proof.leaf.position
                )
            })?;
        if key_from_hex(&held.hash)? != proof.leaf.block_hash {
            return Err(format!(
                "the batch names a different block of {account} at position {} than this device holds",
                proof.leaf.position
            )
            .into());
        }
    }
    let certified = certificate.weigh(&roster);
    println!(
        "{}",
        serde_json::json!({
            "tier": tier.to_string(),
            "account": hex::encode(proof.leaf.account),
            "position": proof.leaf.position,
            "hash": hex::encode(proof.leaf.block_hash),
            "header": hex::encode(certificate.header.hash()),
            "sequence": certificate.header.sequence,
            "epoch": certificate.header.epoch,
            "signed": certified.signed,
            "total": certified.total,
        })
    );
    Ok(())
}

/// Keep a batch certificate, checked under the roster, and record the
/// blocks it settles that this device holds: every leaf of `--leaves`,
/// and the leaf of each `--proof`. Prints JSON.
fn batch_ingest(flags: &Flags) -> Outcome<()> {
    let (mut wallet, network) = device(flags)?;
    let certificate = anchor::BatchCertificate::from_bytes(&fs::read(flags.one("certificate")?)?)?;
    let header_hash = certificate.header.hash();
    let (network_id, _roster) = epoch_roster(&network, certificate.header.epoch)?;
    if certificate.header.network != network_id {
        return Err(anchor::AnchorError::WrongNetwork.into());
    }
    let pq = wallet.ingest_batch(&certificate)?;
    let mut proofs = Vec::new();
    if let Some(path) = flags.optional("leaves")? {
        let leaves = read_leaves(path)?;
        certificate.header.check(&leaves)?;
        for leaf in &leaves {
            proofs.push(anchor::InclusionProof::build(
                &network_id,
                &leaves,
                &leaf.account,
            )?);
        }
    }
    for path in flags.all("proof") {
        proofs.push(anchor::InclusionProof::from_bytes(&fs::read(path)?)?);
    }
    let mut settled = 0;
    for proof in &proofs {
        let hash = hex::encode(proof.leaf.block_hash);
        let Some(block) = wallet.wallet().ledger().find_block(&hash).cloned() else {
            continue;
        };
        wallet.ingest_batch_settlement(&block, &header_hash, proof)?;
        settled += 1;
    }
    println!(
        "{}",
        serde_json::json!({
            "header": hex::encode(header_hash),
            "sequence": certificate.header.sequence,
            "pq": pq,
            "settled": settled,
            "leaves": proofs.len(),
        })
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(error) = run(&args) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
