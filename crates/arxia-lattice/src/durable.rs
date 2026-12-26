//! A wallet whose state survives power loss.
//!
//! [`DurableWallet`] wraps a [`Wallet`] and a
//! [`StorageBackend`]. Every block the
//! wallet accepts or signs is written to storage, and the wallet is
//! rebuilt from storage alone when the device starts.
//!
//! # Durable before released
//!
//! A signed block is returned to the caller only after the storage
//! backend has accepted it. A device that loses power therefore comes
//! back in one of two states: the block was never returned and the
//! account position is still free, or the block is on storage and the
//! position is taken. It cannot come back having handed out a
//! signature it no longer remembers, which is what would let the same
//! position be signed twice.
//!
//! # Failed writes
//!
//! If the backend refuses a write, the operation returns the error,
//! the block is not released, and the wallet refuses further work with
//! [`StorageFault::ReopenRequired`]. Reopening from storage restores
//! the last durable state.
//!
//! # Opening
//!
//! [`DurableWallet::open`] replays every stored block through the
//! ledger rules, in the order the blocks were accepted. A record that
//! does not decode, or a block the ledger refuses, fails the open:
//! storage is checked, not trusted.
//!
//! The replay reads one block at a time, with its settlement, and prunes
//! as it goes (see [`crate::Ledger::prune`]): the memory it takes is
//! that of the pruned ledger, not of the history.
//!
//! # Snapshots
//!
//! Once [`SNAPSHOT_BYTES`] of records, or [`SNAPSHOT_EVERY`] records,
//! were written since the last one, the wallet stores a snapshot of its
//! pruned ledger ([`DurableWallet::checkpoint`]); the records written
//! after it are listed in a journal. An open then starts from the
//! snapshot and replays only those records. The snapshot is not checked
//! against the history, so it is authenticated: a key derived from the
//! signing seed seals it, and it is bound to the configuration (issuance
//! policy and witness roster) it was taken under. One that does not
//! verify, was taken under another configuration, or is followed by a
//! record the ledger refuses, is not used: the wallet replays the whole
//! history instead, as it would without one. Opening writes nothing.
//!
//! # Layout
//!
//! - `w/k`: the signing seed: 32 bytes as is, or 90 bytes sealed under
//!   a passphrase (see [`arxia_crypto::sealed`] and
//!   [`DurableWallet::open_with_passphrase`]).
//! - `w/b/<sequence, 8 bytes big-endian>`: one block in the 193-byte
//!   compact form, in acceptance order.
//! - `w/i/<account, 32 bytes>`: the issuance certificate held for an
//!   account, when the wallet runs under an issuance policy.
//!
//! - `w/e/<account, 32 bytes><0 or 1>`: the two blocks of an
//!   equivocation proof, one record each.
//! - `w/r/<reserve account, 32 bytes><index>`: the records of a
//!   reserve certificate, when the wallet has a witness roster.
//! - `w/s/<block hash, 32 bytes><index>`: the confirmations that
//!   settled a block, one record each.
//! - `w/q/<account, 32 bytes>`: a post-quantum issuance certificate.
//! - `w/a/<header hash, 32 bytes>`: a batch certificate; `w/t/<block
//!   hash, 32 bytes>`: the batch that settles a block, with its
//!   inclusion proof.
//! - `w/z`: the snapshot: `AXS1`, the sequence it was taken at (8 bytes
//!   big-endian), the configuration fingerprint (32 bytes), the ledger
//!   encoding ([`crate::Ledger::snapshot`]), and a 32-byte BLAKE3 keyed
//!   hash of all that.
//! - `w/j/<sequence, 8 bytes big-endian>`: a journal record: the key of
//!   a record written after the snapshot, in the sequence numbers the
//!   blocks use.
//!
//! All of them fit the limits of the flash backend.
//!
//! # Scope
//!
//! The signing seed is stored as is unless the wallet is opened with
//! [`DurableWallet::open_with_passphrase`], which seals it under the
//! passphrase (Argon2id and ChaCha20-Poly1305). Once sealed, the seed
//! is never written in clear again and every open needs the
//! passphrase. The seed is held in memory in clear while the wallet is
//! open. A holder who restores an older copy
//! of the storage medium gets an older wallet: that case is covered by
//! confirmations from other nodes, not by local persistence.

use crate::anchor::{BatchCertificate, InclusionProof};
use crate::block::Block;
use crate::equivocation::EquivocationProof;
#[cfg(feature = "std")]
use crate::issuance::IssuancePolicy;
use crate::issuance::{IssuanceCertificate, PqIssuanceCertificate};
use crate::ledger::Ledger;
use crate::reserve::ReserveCertificate;
use crate::serialization::{from_compact_bytes, to_compact_bytes};
use crate::wallet::{Wallet, WalletConfig};
use crate::witness::WitnessConfirmation;
#[allow(unused_imports)]
use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use arxia_core::{ArxiaError, StorageFault};
pub use arxia_crypto::kdf::KdfParams;
use arxia_crypto::sealed::{self, SealError};
use arxia_storage::{BatchOp, StorageBackend};

const SEED_KEY: &[u8] = b"w/k";
const BLOCK_PREFIX: &[u8] = b"w/b/";
const ISSUANCE_PREFIX: &[u8] = b"w/i/";
const EQUIVOCATION_PREFIX: &[u8] = b"w/e/";
const RESERVE_PREFIX: &[u8] = b"w/r/";
const SETTLEMENT_PREFIX: &[u8] = b"w/s/";
const PQ_ISSUANCE_PREFIX: &[u8] = b"w/q/";
/// Batch certificates, by header hash.
const BATCH_PREFIX: &[u8] = b"w/a/";
/// Batch settlements, by block hash: header hash, then inclusion proof.
const BATCH_SETTLEMENT_PREFIX: &[u8] = b"w/t/";
/// The snapshot of the pruned ledger (see [`DurableWallet::checkpoint`]).
const SNAPSHOT_KEY: &[u8] = b"w/z";
/// Records written after the snapshot, by sequence number (shared with
/// the blocks): the key each record was written under.
const JOURNAL_PREFIX: &[u8] = b"w/j/";
const SNAPSHOT_MAGIC: &[u8] = b"AXS1";
const SNAPSHOT_CONTEXT: &str = "arxia-lattice 2026 wallet snapshot v1";
/// After this many records since the last snapshot, the wallet takes a
/// new one.
pub const SNAPSHOT_EVERY: u64 = 64;
/// After this many bytes of records since the last snapshot, the wallet
/// takes a new one, whatever their number. An open replays (and
/// verifies) what was written after the snapshot, and under a
/// post-quantum roster one payment's settlement is about 10 KB of
/// signatures: on a phone-class processor 64 records took up to 3 s to
/// replay, at every open (phase 13). About three payments' worth bounds
/// that to a fraction of a second.
pub const SNAPSHOT_BYTES: u64 = 32 * 1024;

/// A [`Wallet`] persisted through a storage backend.
pub struct DurableWallet<S: StorageBackend> {
    wallet: Wallet,
    storage: S,
    /// The next block sequence number: one past the highest ever used.
    stored_blocks: u64,
    /// Set when a write failed after the in-memory state advanced.
    reopen_required: bool,
    /// The sequence the snapshot on storage was taken at, if there is
    /// one: records written since then are journaled.
    snapshot_at: Option<u64>,
    /// The configuration the wallet runs under, as the snapshot binds it.
    fingerprint: [u8; 32],
    /// The sequence of the snapshot this wallet opened from, if it did.
    opened_from: Option<u64>,
    /// About how many bytes of records an open would replay after the
    /// snapshot (all of them without one): from the open's own replay,
    /// plus what was written since.
    replay_bytes: u64,
}

fn block_key(sequence: u64) -> Vec<u8> {
    let mut key = BLOCK_PREFIX.to_vec();
    key.extend_from_slice(&sequence.to_be_bytes());
    key
}

fn undecodable() -> ArxiaError {
    ArxiaError::Storage {
        fault: StorageFault::RecordUndecodable,
    }
}

/// The next free sequence number: one past the highest used by a block
/// or a journal record. Only keys are looked at.
fn next_sequence<S: StorageBackend>(storage: &S) -> Result<u64, ArxiaError> {
    let mut next = 0u64;
    for prefix in [BLOCK_PREFIX, JOURNAL_PREFIX] {
        let mut last: Option<u64> = None;
        let mut keys_ok = true;
        storage.scan_prefix(prefix, &mut |key, _value| {
            match <[u8; 8]>::try_from(&key[prefix.len()..]) {
                Ok(bytes) => last = Some(u64::from_be_bytes(bytes)),
                Err(_) => keys_ok = false,
            }
            keys_ok
        })?;
        if !keys_ok {
            return Err(undecodable());
        }
        if let Some(last) = last {
            next = next.max(last.checked_add(1).ok_or_else(undecodable)?);
        }
    }
    Ok(next)
}

fn journal_key(sequence: u64) -> Vec<u8> {
    let mut key = JOURNAL_PREFIX.to_vec();
    key.extend_from_slice(&sequence.to_be_bytes());
    key
}

/// Feeds formatted text into a hash, so nothing is held in full.
struct HashWriter<'a>(&'a mut blake3::Hasher);

impl core::fmt::Write for HashWriter<'_> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        self.0.update(text.as_bytes());
        Ok(())
    }
}

/// What the snapshot binds of the configuration: the issuance policy and
/// the witness roster with its history and post-quantum rules, all of
/// what the ledger was built under. A wallet opened under any other
/// configuration does not use the snapshot.
fn config_fingerprint(config: &WalletConfig) -> [u8; 32] {
    use core::fmt::Write as _;
    let mut hasher = blake3::Hasher::new();
    hasher.update(SNAPSHOT_CONTEXT.as_bytes());
    let _ = write!(HashWriter(&mut hasher), "{config:?}");
    *hasher.finalize().as_bytes()
}

/// The key that authenticates this wallet's snapshot, derived from its
/// signing seed: no one without the seed can write a snapshot the wallet
/// accepts.
fn snapshot_mac_key(seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(SNAPSHOT_CONTEXT, seed)
}

/// The snapshot on storage, if it is authentic and was taken under this
/// configuration: the sequence it was taken at, and the ledger encoding.
fn read_snapshot<S: StorageBackend>(
    storage: &S,
    mac_key: &[u8; 32],
    fingerprint: &[u8; 32],
) -> Result<Option<(u64, Vec<u8>)>, ArxiaError> {
    let Some(mut record) = storage.get(SNAPSHOT_KEY)? else {
        return Ok(None);
    };
    let head = SNAPSHOT_MAGIC.len() + 8 + 32;
    if record.len() < head + 32 || !record.starts_with(SNAPSHOT_MAGIC) {
        return Ok(None);
    }
    let (body, mac) = record.split_at(record.len() - 32);
    let expected = blake3::keyed_hash(mac_key, body);
    // blake3::Hash compares in constant time.
    if expected != blake3::Hash::from_bytes(mac.try_into().map_err(|_| undecodable())?) {
        return Ok(None);
    }
    let mut at = [0u8; 8];
    at.copy_from_slice(&body[SNAPSHOT_MAGIC.len()..SNAPSHOT_MAGIC.len() + 8]);
    if &body[SNAPSHOT_MAGIC.len() + 8..head] != fingerprint {
        return Ok(None);
    }
    // The ledger encoding, in place: the snapshot is not copied.
    record.truncate(record.len() - 32);
    record.drain(..head);
    Ok(Some((u64::from_be_bytes(at), record)))
}

/// Called with each record's key and value.
type RecordVisitor<'a> = dyn FnMut(&[u8], &[u8]) -> Result<(), ArxiaError> + 'a;

/// Visit every record under `prefix`, one at a time, stopping at the
/// first error `visit` returns.
fn each_record<S: StorageBackend>(
    storage: &S,
    prefix: &[u8],
    visit: &mut RecordVisitor<'_>,
) -> Result<(), ArxiaError> {
    let mut failed: Option<ArxiaError> = None;
    storage.scan_prefix(prefix, &mut |key, value| match visit(key, value) {
        Ok(()) => true,
        Err(error) => {
            failed = Some(error);
            false
        }
    })?;
    failed.map_or(Ok(()), Err)
}

fn restore_reserve(ledger: &mut Ledger, records: &[Vec<u8>]) -> Result<(), ArxiaError> {
    let certificate = ReserveCertificate::from_records(records).map_err(|_| undecodable())?;
    ledger.restore_reserve(&certificate)
}

/// Restore the reserve certificates whose records start with `prefix`
/// (all of them, or one account's), one certificate at a time.
fn restore_reserves<S: StorageBackend>(
    storage: &S,
    ledger: &mut Ledger,
    prefix: &[u8],
) -> Result<(), ArxiaError> {
    // One certificate per reserve account: its records share the
    // account part of the key and come back in order.
    let mut group: (Vec<u8>, Vec<Vec<u8>>) = (Vec::new(), Vec::new());
    each_record(storage, prefix, &mut |key, value| {
        let account = &key[..key.len().saturating_sub(1)];
        if !group.1.is_empty() && group.0 != account {
            restore_reserve(ledger, &group.1)?;
            group.1.clear();
        }
        group.0 = account.to_vec();
        group.1.push(value.to_vec());
        Ok(())
    })?;
    if !group.1.is_empty() {
        restore_reserve(ledger, &group.1)?;
    }
    Ok(())
}

/// Everything a full replay restores before the blocks: certificates
/// and batch headers, one record at a time.
fn restore_certificates<S: StorageBackend>(
    storage: &S,
    ledger: &mut Ledger,
    witnessed: bool,
    issued: bool,
) -> Result<(), ArxiaError> {
    if issued {
        each_record(storage, ISSUANCE_PREFIX, &mut |_key, value| {
            let certificate = IssuanceCertificate::from_bytes(value).map_err(|_| undecodable())?;
            ledger.add_issuance(&certificate)
        })?;
    }
    if witnessed {
        each_record(storage, PQ_ISSUANCE_PREFIX, &mut |_key, value| {
            let certificate =
                PqIssuanceCertificate::from_bytes(value).map_err(|_| undecodable())?;
            ledger.add_pq_issuance(&certificate)
        })?;
        restore_reserves(storage, ledger, RESERVE_PREFIX)?;
        // Batch headers before the replay: a block a batch settled may
        // be the first one held for its account.
        each_record(storage, BATCH_PREFIX, &mut |_key, value| {
            let certificate = BatchCertificate::from_bytes(value).map_err(|_| undecodable())?;
            ledger.restore_batch(&certificate).map(|_| ())
        })?;
    }
    Ok(())
}

/// The confirmations stored for the block with this hash, and the
/// bytes read.
fn stored_confirmations<S: StorageBackend>(
    storage: &S,
    hash: &[u8],
) -> Result<(Vec<WitnessConfirmation>, u64), ArxiaError> {
    let mut prefix = SETTLEMENT_PREFIX.to_vec();
    prefix.extend_from_slice(hash);
    let mut confirmations: Vec<WitnessConfirmation> = Vec::new();
    let mut bytes = 0u64;
    each_record(storage, &prefix, &mut |key, value| {
        // The key is the prefix and a one-byte index.
        if key.len() == prefix.len() + 1 {
            bytes += value.len() as u64;
            confirmations.push(WitnessConfirmation::from_bytes(value).map_err(|_| undecodable())?);
        }
        Ok(())
    })?;
    Ok((confirmations, bytes))
}

/// The batch settlement stored for the block with this hash: the batch
/// header hash and the inclusion proof.
fn stored_batch_settlement<S: StorageBackend>(
    storage: &S,
    hash: &[u8],
) -> Result<Option<([u8; 32], InclusionProof)>, ArxiaError> {
    let mut key = BATCH_SETTLEMENT_PREFIX.to_vec();
    key.extend_from_slice(hash);
    let Some(value) = storage.get(&key)? else {
        return Ok(None);
    };
    if value.len() < 32 {
        return Err(undecodable());
    }
    let mut header = [0u8; 32];
    header.copy_from_slice(&value[..32]);
    let proof = InclusionProof::from_bytes(&value[32..]).map_err(|_| undecodable())?;
    Ok(Some((header, proof)))
}

/// The block with this hash: from the ledger, or else from the stored
/// history (a block pruned from memory).
fn find_block<S: StorageBackend>(
    storage: &S,
    ledger: &Ledger,
    hash: &str,
) -> Result<Option<Block>, ArxiaError> {
    if let Some(block) = ledger
        .chains
        .values()
        .flat_map(|chain| chain.iter())
        .find(|block| block.hash == hash)
    {
        return Ok(Some(block.clone()));
    }
    let mut found: Option<Block> = None;
    each_record(storage, BLOCK_PREFIX, &mut |_key, value| {
        if found.is_none() {
            let block = from_compact_bytes(value).map_err(|_| undecodable())?;
            if block.hash == hash {
                found = Some(block);
            }
        }
        Ok(())
    })?;
    Ok(found)
}

/// Replay the records with sequence numbers `from..to`, one at a time,
/// in the order they were written. A block's settlement is restored
/// just before the block (it may be the first one held for its
/// account), and the account is pruned after it, so memory stays at
/// what the ledger rules need. With `journal`, the journal records
/// (written after a snapshot) are applied too. Returns about how many
/// bytes of records it read.
fn replay<S: StorageBackend>(
    storage: &S,
    ledger: &mut Ledger,
    from: u64,
    to: u64,
    witnessed: bool,
    journal: bool,
) -> Result<u64, ArxiaError> {
    let mut bytes = 0u64;
    for sequence in from..to {
        if let Some(record) = storage.get(&block_key(sequence))? {
            bytes += record.len() as u64;
            let block = from_compact_bytes(&record).map_err(|_| undecodable())?;
            if witnessed {
                let hash = hex::decode(&block.hash).map_err(|_| undecodable())?;
                let (confirmations, read) = stored_confirmations(storage, &hash)?;
                // After a snapshot, a settlement written since is counted
                // with its journal record, as the wallet counted it when
                // it was written.
                if !journal {
                    bytes += read;
                }
                if !confirmations.is_empty() {
                    ledger.restore_settlement(&block, &confirmations)?;
                }
                drop(confirmations);
                if let Some((header, proof)) = stored_batch_settlement(storage, &hash)? {
                    // After a snapshot, the batch may come later in the
                    // journal, and the batch settlement with it.
                    if !journal || ledger.batch_header(&header).is_some() {
                        ledger.add_batch_settlement(&block, &header, &proof)?;
                    }
                }
            }
            let account = block.account.clone();
            ledger.add_block(block)?;
            ledger.prune(&account);
        } else if journal {
            if let Some(written) = storage.get(&journal_key(sequence))? {
                bytes += apply_journal(storage, ledger, &written)?;
            }
        }
    }
    Ok(bytes)
}

/// Apply again a record written after the snapshot. `written` is the
/// key it was written under (without the record index, for records in
/// several parts). Returns about how many bytes of records it read.
fn apply_journal<S: StorageBackend>(
    storage: &S,
    ledger: &mut Ledger,
    written: &[u8],
) -> Result<u64, ArxiaError> {
    let after = |prefix: &[u8]| written.strip_prefix(prefix);
    let mut bytes = 0u64;
    if let Some(hash) = after(SETTLEMENT_PREFIX) {
        // A settlement for a block not stored (yet) is restored with the
        // block, if it comes.
        if let Some(block) = find_block(storage, ledger, &hex::encode(hash))? {
            let (confirmations, read) = stored_confirmations(storage, hash)?;
            bytes += read;
            ledger.restore_settlement(&block, &confirmations)?;
            ledger.prune(&block.account);
        }
    } else if let Some(hash) = after(BATCH_SETTLEMENT_PREFIX) {
        if let Some(block) = find_block(storage, ledger, &hex::encode(hash))? {
            if let Some((header, proof)) = stored_batch_settlement(storage, hash)? {
                ledger.add_batch_settlement(&block, &header, &proof)?;
                ledger.prune(&block.account);
            }
        }
    } else if after(BATCH_PREFIX).is_some() {
        let record = storage.get(written)?.ok_or_else(undecodable)?;
        bytes += record.len() as u64;
        let certificate = BatchCertificate::from_bytes(&record).map_err(|_| undecodable())?;
        ledger.restore_batch(&certificate)?;
    } else if after(ISSUANCE_PREFIX).is_some() {
        let record = storage.get(written)?.ok_or_else(undecodable)?;
        bytes += record.len() as u64;
        let certificate = IssuanceCertificate::from_bytes(&record).map_err(|_| undecodable())?;
        ledger.add_issuance(&certificate)?;
    } else if after(PQ_ISSUANCE_PREFIX).is_some() {
        let record = storage.get(written)?.ok_or_else(undecodable)?;
        bytes += record.len() as u64;
        let certificate = PqIssuanceCertificate::from_bytes(&record).map_err(|_| undecodable())?;
        ledger.add_pq_issuance(&certificate)?;
    } else if after(RESERVE_PREFIX).is_some() {
        restore_reserves(storage, ledger, written)?;
    } else {
        return Err(undecodable());
    }
    Ok(bytes)
}

impl<S: StorageBackend> DurableWallet<S> {
    /// The signing seed held in `storage`, read without opening the
    /// ledger: for what needs only the device's identity (its account
    /// key, its witness keys). Opening replays the stored history
    /// under the configuration given, and history accepted under
    /// another one may not replay (a settled block whose account's
    /// earlier blocks were never held needs the witness set), so the
    /// identity must not depend on it.
    ///
    /// `None` when opening would write: no wallet yet, or a seed in
    /// clear that `passphrase` would seal. Reads only.
    ///
    /// # Errors
    ///
    /// - [`StorageFault::SeedLocked`] if the seed is sealed and no
    ///   passphrase is given.
    /// - [`StorageFault::SeedPassphrase`] if the passphrase does not
    ///   open the sealed seed.
    /// - [`StorageFault::RecordUndecodable`] if the seed record does
    ///   not decode.
    /// - Any backend error.
    pub fn stored_seed(
        storage: &S,
        passphrase: Option<&[u8]>,
    ) -> Result<Option<[u8; 32]>, ArxiaError> {
        let Some(bytes) = storage.get(SEED_KEY)? else {
            return Ok(None);
        };
        if sealed::is_sealed(&bytes) {
            let passphrase = passphrase.ok_or(ArxiaError::Storage {
                fault: StorageFault::SeedLocked,
            })?;
            return sealed::open_seed(&bytes, passphrase)
                .map(Some)
                .map_err(|error| match error {
                    SealError::Passphrase => ArxiaError::Storage {
                        fault: StorageFault::SeedPassphrase,
                    },
                    SealError::Malformed | SealError::Parameters => undecodable(),
                });
        }
        if passphrase.is_some() {
            return Ok(None);
        }
        <[u8; 32]>::try_from(bytes.as_slice())
            .map(Some)
            .map_err(|_| undecodable())
    }

    /// Open the wallet held in `storage`, creating a new one if the
    /// storage holds none.
    ///
    /// # Errors
    ///
    /// - [`StorageFault::RecordUndecodable`] if the seed or a block
    ///   record does not decode.
    /// - Any ledger error if a stored block is refused on replay.
    /// - Any backend error.
    #[cfg(feature = "std")]
    pub fn open(storage: S) -> Result<Self, ArxiaError> {
        Self::open_with_config(storage, WalletConfig::default())
    }

    /// As [`DurableWallet::open`], under an issuance policy. Stored
    /// certificates are verified against `policy` before the blocks
    /// are replayed. The policy is configuration: it is supplied on
    /// every open and is not read from storage.
    ///
    /// # Errors
    ///
    /// As [`DurableWallet::open`], plus any issuance error for a
    /// stored certificate the policy refuses.
    #[cfg(feature = "std")]
    pub fn open_with_issuance(storage: S, policy: IssuancePolicy) -> Result<Self, ArxiaError> {
        Self::open_with_config(
            storage,
            WalletConfig {
                issuance: Some(policy),
                witnesses: None,
            },
        )
    }

    /// As [`DurableWallet::open`], under a configuration. Stored
    /// issuance and reserve certificates are verified against it
    /// before the blocks are replayed. The configuration is supplied
    /// on every open and is not read from storage.
    ///
    /// # Errors
    ///
    /// As [`DurableWallet::open`], plus any error for a stored
    /// certificate the configuration refuses.
    #[cfg(feature = "std")]
    pub fn open_with_config(storage: S, config: WalletConfig) -> Result<Self, ArxiaError> {
        Self::open_with_entropy(storage, config, || Wallet::new().seed())
    }

    /// As [`DurableWallet::open_with_config`], with the entropy for a
    /// new signing seed supplied by the caller. `entropy` is called
    /// only when the storage holds no wallet yet; it must return 32
    /// bytes from a cryptographic source, such as the hardware random
    /// generator of the device. This is the constructor for targets
    /// without an operating system.
    ///
    /// # Errors
    ///
    /// As [`DurableWallet::open`], plus any error for a stored
    /// certificate the configuration refuses.
    pub fn open_with_entropy(
        mut storage: S,
        config: WalletConfig,
        entropy: impl FnOnce() -> [u8; 32],
    ) -> Result<Self, ArxiaError> {
        let seed = match storage.get(SEED_KEY)? {
            Some(bytes) if sealed::is_sealed(&bytes) => {
                return Err(ArxiaError::Storage {
                    fault: StorageFault::SeedLocked,
                })
            }
            Some(bytes) => <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| undecodable())?,
            None => {
                let seed = entropy();
                storage.put(SEED_KEY, &seed)?;
                seed
            }
        };
        Self::open_with_seed(storage, config, seed)
    }

    /// As [`DurableWallet::open_with_entropy`], with the signing seed
    /// sealed under `passphrase` at rest.
    ///
    /// - No wallet yet: a new seed is made from `entropy` and stored
    ///   sealed, never in clear.
    /// - A seed stored in clear: it is sealed now, and the clear
    ///   record replaced.
    /// - A sealed seed: it is opened with `passphrase`; `params` are
    ///   ignored, the record carries its own.
    ///
    /// `entropy` is called at most once and must return 60 bytes from
    /// a cryptographic source: a seed (32), a salt (16), a nonce (12).
    ///
    /// # Errors
    ///
    /// - [`StorageFault::SeedPassphrase`] if the passphrase does not
    ///   open the sealed seed.
    /// - [`StorageFault::RecordUndecodable`] if the seed record is
    ///   neither a seed nor a sealed seed, or its parameters are out
    ///   of range.
    /// - As [`DurableWallet::open_with_entropy`] otherwise.
    pub fn open_with_passphrase(
        mut storage: S,
        config: WalletConfig,
        passphrase: &[u8],
        params: KdfParams,
        entropy: impl FnOnce() -> [u8; 60],
    ) -> Result<Self, ArxiaError> {
        let held = storage.get(SEED_KEY)?;
        let seed = match held {
            Some(bytes) if sealed::is_sealed(&bytes) => sealed::open_seed(&bytes, passphrase)
                .map_err(|error| match error {
                    SealError::Passphrase => ArxiaError::Storage {
                        fault: StorageFault::SeedPassphrase,
                    },
                    SealError::Malformed | SealError::Parameters => undecodable(),
                })?,
            held => {
                let fresh = entropy();
                let seed = match held {
                    Some(bytes) => {
                        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| undecodable())?
                    }
                    None => <[u8; 32]>::try_from(&fresh[..32]).map_err(|_| undecodable())?,
                };
                let salt = <[u8; 16]>::try_from(&fresh[32..48]).map_err(|_| undecodable())?;
                let nonce = <[u8; 12]>::try_from(&fresh[48..]).map_err(|_| undecodable())?;
                let record = sealed::seal_seed(&seed, passphrase, params, salt, nonce)
                    .map_err(|_| undecodable())?;
                storage.put(SEED_KEY, &record)?;
                seed
            }
        };
        Self::open_with_seed(storage, config, seed)
    }

    /// Open with a seed already read (and, if sealed, opened).
    fn open_with_seed(
        storage: S,
        config: WalletConfig,
        seed: [u8; 32],
    ) -> Result<Self, ArxiaError> {
        let witnessed = config.witnesses.is_some();
        let issued = config.issuance.is_some();
        let fingerprint = config_fingerprint(&config);
        let mac_key = snapshot_mac_key(&seed);
        let mut stored_blocks = next_sequence(&storage)?;

        // A snapshot of the pruned ledger, if this device wrote one under
        // the same configuration, and the records written since. Anything
        // wrong with it (not authentic, another configuration, a record
        // after it the ledger refuses) and the wallet is rebuilt from the
        // whole history instead.
        let mut built: Option<(Ledger, u64, u64)> = None;
        if let Some((at, payload)) = read_snapshot(&storage, &mac_key, &fingerprint)? {
            stored_blocks = stored_blocks.max(at);
            let mut ledger = config.clone().ledger();
            ledger.keep_bodies(false);
            if ledger.restore_snapshot(&payload).is_ok() {
                drop(payload);
                if let Ok(bytes) = replay(&storage, &mut ledger, at, stored_blocks, witnessed, true)
                {
                    built = Some((ledger, at, bytes));
                }
            }
        }
        let (ledger, snapshot_at, replay_bytes) = match built {
            Some((ledger, at, bytes)) => (ledger, Some(at), bytes),
            None => {
                let mut ledger = config.ledger();
                // The bodies stay on storage (see `Ledger::keep_bodies`).
                ledger.keep_bodies(false);
                restore_certificates(&storage, &mut ledger, witnessed, issued)?;
                let bytes = replay(&storage, &mut ledger, 0, stored_blocks, witnessed, false)?;
                (ledger, None, bytes)
            }
        };
        let mut wallet = Wallet::from_ledger(&seed, ledger);

        // Proofs are applied after the replay: the blocks an account
        // signed before it was frozen were accepted at the time and
        // must replay.
        let mut records: Vec<Vec<u8>> = Vec::new();
        storage.scan_prefix(EQUIVOCATION_PREFIX, &mut |_key, value| {
            records.push(value.to_vec());
            true
        })?;
        if !records.len().is_multiple_of(2) {
            return Err(undecodable());
        }
        for pair in records.chunks_exact(2) {
            let first = from_compact_bytes(&pair[0]).map_err(|_| undecodable())?;
            let second = from_compact_bytes(&pair[1]).map_err(|_| undecodable())?;
            wallet.ingest_equivocation(&EquivocationProof::new(first, second)?)?;
        }

        // The settled history stays on storage; memory keeps what the
        // ledger rules need from here on (see `Ledger::prune`).
        wallet.prune_all();

        // Opening writes nothing: after a long replay, the next write
        // takes a snapshot (see `checkpoint_if_due`).
        Ok(Self {
            wallet,
            storage,
            stored_blocks,
            reopen_required: false,
            snapshot_at,
            fingerprint,
            opened_from: snapshot_at,
            replay_bytes,
        })
    }

    /// The wallet as currently held in memory.
    pub fn wallet(&self) -> &Wallet {
        &self.wallet
    }

    /// Hex-encoded public key of the account.
    pub fn id(&self) -> &str {
        self.wallet.id()
    }

    /// Current balance in micro-ARX.
    pub fn balance(&self) -> u64 {
        self.wallet.balance()
    }

    /// The account's own blocks, in order.
    pub fn chain(&self) -> &[Block] {
        self.wallet.chain()
    }

    /// Every block on storage, in the order the blocks were accepted.
    /// Replaying them in this order satisfies the ledger rules.
    ///
    /// # Errors
    ///
    /// [`StorageFault::RecordUndecodable`] for a record that does not
    /// decode, or any backend error.
    pub fn history(&self) -> Result<Vec<Block>, ArxiaError> {
        let mut records: Vec<Vec<u8>> = Vec::new();
        self.storage.scan_prefix(BLOCK_PREFIX, &mut |_key, value| {
            records.push(value.to_vec());
            true
        })?;
        records
            .iter()
            .map(|record| from_compact_bytes(record).map_err(|_| undecodable()))
            .collect()
    }

    /// Give the storage backend back, for example to reopen it.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Open the account. The block is durable before it is returned.
    ///
    /// # Errors
    ///
    /// As [`Wallet::open`], plus any backend error.
    pub fn open_account(&mut self, initial_balance: u64) -> Result<Block, ArxiaError> {
        self.ready()?;
        let block = self.wallet.open(initial_balance)?;
        self.persist(&block)?;
        Ok(block)
    }

    /// Open the account with the balance a certificate states. The
    /// certificate and the block are durable before the block is
    /// returned.
    ///
    /// # Errors
    ///
    /// As [`Wallet::open_certified`], plus any backend error.
    pub fn open_certified(
        &mut self,
        certificate: &IssuanceCertificate,
    ) -> Result<Block, ArxiaError> {
        self.ingest_issuance(certificate)?;
        self.open_account(certificate.amount())
    }

    /// Open the account with the balance a post-quantum certificate
    /// states. The certificate and the block are durable before the
    /// block is returned.
    ///
    /// # Errors
    ///
    /// As [`DurableWallet::ingest_pq_issuance`] and
    /// [`DurableWallet::open_account`].
    pub fn open_pq_certified(
        &mut self,
        certificate: &PqIssuanceCertificate,
    ) -> Result<Block, ArxiaError> {
        self.ingest_pq_issuance(certificate)?;
        self.open_account(certificate.amount())
    }

    /// Accept a post-quantum issuance certificate from another device
    /// and make it durable.
    ///
    /// # Errors
    ///
    /// As [`Wallet::ingest_pq_issuance`], plus any backend error.
    pub fn ingest_pq_issuance(
        &mut self,
        certificate: &PqIssuanceCertificate,
    ) -> Result<(), ArxiaError> {
        self.ready()?;
        self.wallet.ingest_pq_issuance(certificate)?;
        let record = certificate.to_bytes();
        let mut key = PQ_ISSUANCE_PREFIX.to_vec();
        key.extend_from_slice(&hex::decode(certificate.account()).map_err(ArxiaError::HexDecode)?);
        self.put_journaled(&key, &record, &key)
    }

    /// Accept an issuance certificate from another device and make it
    /// durable.
    ///
    /// # Errors
    ///
    /// As [`Wallet::ingest_issuance`], plus any backend error.
    pub fn ingest_issuance(&mut self, certificate: &IssuanceCertificate) -> Result<(), ArxiaError> {
        self.ready()?;
        self.wallet.ingest_issuance(certificate)?;
        if self.wallet.ledger().issuance_policy().is_none() {
            return Ok(());
        }
        let record = certificate.to_bytes();
        let mut key = ISSUANCE_PREFIX.to_vec();
        key.extend_from_slice(&record[..32]);
        self.put_journaled(&key, &record, &key)
    }

    /// Sign a SEND. The block is durable before it is returned.
    ///
    /// # Errors
    ///
    /// As [`Wallet::send`], plus any backend error.
    pub fn send(&mut self, destination: &str, amount: u64) -> Result<Block, ArxiaError> {
        self.ready()?;
        let block = self.wallet.send(destination, amount)?;
        self.persist(&block)?;
        Ok(block)
    }

    /// Accept a block from another device and make it durable.
    ///
    /// # Errors
    ///
    /// As [`Wallet::ingest`], plus any backend error.
    pub fn ingest(&mut self, block: &Block) -> Result<(), ArxiaError> {
        self.ready()?;
        let already_held = self.holds(block);
        match self.wallet.ingest(block) {
            Ok(()) => {}
            Err(conflict @ ArxiaError::NonceConflict { .. }) => {
                // The wallet kept the two blocks as a proof; make the
                // proof durable before reporting the conflict.
                self.persist_equivocation(&block.account)?;
                return Err(conflict);
            }
            Err(error) => return Err(error),
        }
        let replaced = self.wallet.take_replaced();
        if !replaced.is_empty() {
            // The ledger let an unsettled block go for the settled
            // one. Storage follows in one batch: the old records out,
            // the new block in.
            return self.persist_replacement(&replaced, block);
        }
        if !already_held {
            self.persist(block)?;
        }
        Ok(())
    }

    /// Accept a reserve and make it durable: the certificate first,
    /// then the reserve account's opening and reserve blocks.
    ///
    /// # Errors
    ///
    /// As [`Wallet::ingest_reserve`], plus any backend error.
    pub fn ingest_reserve(&mut self, certificate: &ReserveCertificate) -> Result<(), ArxiaError> {
        self.ready()?;
        self.wallet.ingest_reserve_certificate(certificate)?;
        let mut entry = None;
        let mut bytes = 0;
        let outcome = (|| {
            let account = hex::decode(certificate.account()).map_err(ArxiaError::HexDecode)?;
            let mut written = RESERVE_PREFIX.to_vec();
            written.extend_from_slice(&account);
            entry = self.journal_entry(&written);
            let records = certificate.to_records()?;
            bytes = records.iter().map(Vec::len).sum();
            let keys: Vec<Vec<u8>> = (0..records.len())
                .map(|index| {
                    let mut key = RESERVE_PREFIX.to_vec();
                    key.extend_from_slice(&account);
                    // A certificate holds three blocks and at most one
                    // confirmation per roster witness.
                    key.push(index as u8);
                    key
                })
                .collect();
            let mut batch: Vec<BatchOp<'_>> = keys
                .iter()
                .zip(&records)
                .map(|(key, value)| BatchOp::Put { key, value })
                .collect();
            if let Some((key, value)) = &entry {
                batch.push(BatchOp::Put { key, value });
            }
            self.storage.apply_batch(&batch)
        })();
        if outcome.is_err() {
            self.reopen_required = true;
            return outcome;
        }
        self.journaled(&entry, bytes);
        let (_funding, opening, reserve) = certificate.blocks();
        self.ingest(opening)?;
        self.ingest(reserve)
    }

    /// Credit a payment made from a reserve, as
    /// [`Wallet::receive_from_reserve`]. Everything accepted is
    /// durable before the RECEIVE is returned.
    ///
    /// # Errors
    ///
    /// As [`Wallet::receive_from_reserve`], plus any backend error.
    pub fn receive_from_reserve(
        &mut self,
        certificate: &ReserveCertificate,
        spends: &[Block],
    ) -> Result<Block, ArxiaError> {
        let payment = spends.last().ok_or(ArxiaError::NotSendBlock)?;
        self.ingest_reserve(certificate)?;
        self.ingest_all(spends)?;
        self.receive(payment)
    }

    /// Record that `block` is final under the witness roster and make
    /// the confirmations durable. See [`Ledger::add_settlement`].
    ///
    /// # Errors
    ///
    /// As [`Wallet::ingest_settlement`], plus any backend error.
    ///
    /// [`Ledger::add_settlement`]: crate::Ledger::add_settlement
    pub fn ingest_settlement(
        &mut self,
        block: &Block,
        confirmations: &[WitnessConfirmation],
    ) -> Result<(), ArxiaError> {
        self.ready()?;
        let kept = self.wallet.ingest_settlement_kept(block, confirmations)?;
        self.wallet.prune(&block.account);
        let mut entry = None;
        let mut bytes = 0;
        let outcome = (|| {
            let hash = hex::decode(&block.hash).map_err(ArxiaError::HexDecode)?;
            let mut written = SETTLEMENT_PREFIX.to_vec();
            written.extend_from_slice(&hash);
            entry = self.journal_entry(&written);
            let entries: Vec<(Vec<u8>, Vec<u8>)> = kept
                .iter()
                .enumerate()
                .map(|(index, confirmation)| {
                    let mut key = SETTLEMENT_PREFIX.to_vec();
                    key.extend_from_slice(&hash);
                    // At most one confirmation per roster witness.
                    key.push(index as u8);
                    (key, confirmation.to_record())
                })
                .collect();
            bytes = entries.iter().map(|(_, value)| value.len()).sum();
            let mut batch: Vec<BatchOp<'_>> = entries
                .iter()
                .map(|(key, value)| BatchOp::Put { key, value })
                .collect();
            if let Some((key, value)) = &entry {
                batch.push(BatchOp::Put { key, value });
            }
            self.storage.apply_batch(&batch)
        })();
        if outcome.is_err() {
            self.reopen_required = true;
            return outcome;
        }
        self.journaled(&entry, bytes);
        Ok(())
    }

    /// Verify a batch certificate and make it durable. See
    /// [`Ledger::add_batch`]. Returns whether a post-quantum roster
    /// certified it.
    ///
    /// # Errors
    ///
    /// As [`Wallet::ingest_batch`], plus any backend error.
    ///
    /// [`Ledger::add_batch`]: crate::Ledger::add_batch
    pub fn ingest_batch(&mut self, certificate: &BatchCertificate) -> Result<bool, ArxiaError> {
        self.ready()?;
        let pq = self.wallet.ingest_batch(certificate)?;
        let mut key = BATCH_PREFIX.to_vec();
        key.extend_from_slice(&certificate.header.hash());
        let value = certificate.to_bytes();
        self.put_journaled(&key, &value, &key).map(|()| pq)
    }

    /// Record that a certified batch this wallet holds settles `block`,
    /// and make it durable. See [`Ledger::add_batch_settlement`].
    ///
    /// # Errors
    ///
    /// As [`Wallet::ingest_batch_settlement`], plus any backend error.
    ///
    /// [`Ledger::add_batch_settlement`]: crate::Ledger::add_batch_settlement
    pub fn ingest_batch_settlement(
        &mut self,
        block: &Block,
        header: &[u8; 32],
        proof: &InclusionProof,
    ) -> Result<(), ArxiaError> {
        self.ready()?;
        self.wallet.ingest_batch_settlement(block, header, proof)?;
        self.wallet.prune(&block.account);
        let mut key = BATCH_SETTLEMENT_PREFIX.to_vec();
        key.extend_from_slice(&hex::decode(&block.hash).map_err(ArxiaError::HexDecode)?);
        let mut value = header.to_vec();
        value.extend_from_slice(&proof.to_bytes());
        self.put_journaled(&key, &value, &key)
    }

    /// Write `value` at `key`, with its journal record (naming
    /// `written`) while a snapshot is held, in one batch.
    fn put_journaled(
        &mut self,
        key: &[u8],
        value: &[u8],
        written: &[u8],
    ) -> Result<(), ArxiaError> {
        let entry = self.journal_entry(written);
        let mut batch = vec![BatchOp::Put { key, value }];
        if let Some((key, value)) = &entry {
            batch.push(BatchOp::Put { key, value });
        }
        if let Err(error) = self.storage.apply_batch(&batch) {
            self.reopen_required = true;
            return Err(error);
        }
        self.journaled(&entry, value.len());
        Ok(())
    }

    /// Accept an equivocation proof from another device and make it
    /// durable.
    ///
    /// # Errors
    ///
    /// As [`Wallet::ingest_equivocation`], plus any backend error.
    pub fn ingest_equivocation(&mut self, proof: &EquivocationProof) -> Result<(), ArxiaError> {
        self.ready()?;
        self.wallet.ingest_equivocation(proof)?;
        self.persist_equivocation(proof.account())
    }

    /// Accept a sequence of blocks in order, as [`Wallet::ingest_all`].
    ///
    /// # Errors
    ///
    /// The error of the first refused block or failed write.
    pub fn ingest_all(&mut self, blocks: &[Block]) -> Result<(), ArxiaError> {
        blocks.iter().try_for_each(|block| self.ingest(block))
    }

    /// Credit a payment. Both the SEND and the resulting RECEIVE are
    /// durable before the RECEIVE is returned.
    ///
    /// # Errors
    ///
    /// As [`Wallet::receive`], plus any backend error.
    pub fn receive(&mut self, send_block: &Block) -> Result<Block, ArxiaError> {
        self.ingest(send_block)?;
        let block = self.wallet.receive(send_block)?;
        self.persist(&block)?;
        Ok(block)
    }

    fn ready(&self) -> Result<(), ArxiaError> {
        if self.reopen_required {
            return Err(ArxiaError::Storage {
                fault: StorageFault::ReopenRequired,
            });
        }
        Ok(())
    }

    /// Whether the ledger already holds exactly this block.
    fn holds(&self, block: &Block) -> bool {
        let ledger = self.wallet.ledger();
        // A block older than the settled one the ledger starts that
        // account from is superseded: nothing to store for it.
        ledger.covers(block)
            || ledger
                .block_at(&block.account, block.nonce)
                .is_some_and(|known| known.hash == block.hash)
    }

    /// Write the proof the ledger holds for `account`, both blocks in
    /// one batch.
    fn persist_equivocation(&mut self, account: &str) -> Result<(), ArxiaError> {
        let Some(proof) = self.wallet.ledger().equivocation_for(account) else {
            return Ok(());
        };
        let (first, second) = proof.blocks();
        let outcome = (|| {
            let account_bytes = hex::decode(account).map_err(ArxiaError::HexDecode)?;
            let mut first_key = EQUIVOCATION_PREFIX.to_vec();
            first_key.extend_from_slice(&account_bytes);
            let mut second_key = first_key.clone();
            first_key.push(0);
            second_key.push(1);
            let first_record = to_compact_bytes(first)?;
            let second_record = to_compact_bytes(second)?;
            self.storage.apply_batch(&[
                BatchOp::Put {
                    key: &first_key,
                    value: &first_record,
                },
                BatchOp::Put {
                    key: &second_key,
                    value: &second_record,
                },
            ])
        })();
        if outcome.is_err() {
            self.reopen_required = true;
        }
        outcome
    }

    /// Remove the records of `removed` and append `block`, atomically.
    fn persist_replacement(&mut self, removed: &[Block], block: &Block) -> Result<(), ArxiaError> {
        let outcome = (|| {
            let gone = removed
                .iter()
                .map(to_compact_bytes)
                .collect::<Result<Vec<_>, ArxiaError>>()?;
            let mut stale_keys: Vec<Vec<u8>> = Vec::new();
            self.storage.scan_prefix(BLOCK_PREFIX, &mut |key, value| {
                if gone.iter().any(|record| record.as_slice() == value) {
                    stale_keys.push(key.to_vec());
                }
                true
            })?;
            let new_key = block_key(self.stored_blocks);
            let new_record = to_compact_bytes(block)?;
            let mut batch: Vec<BatchOp<'_>> = stale_keys
                .iter()
                .map(|key| BatchOp::Delete { key })
                .collect();
            batch.push(BatchOp::Put {
                key: &new_key,
                value: &new_record,
            });
            // The snapshot holds blocks removed here: it goes too, and the
            // next open replays the whole history (or a later snapshot).
            if self.snapshot_at.is_some() {
                batch.push(BatchOp::Delete { key: SNAPSHOT_KEY });
            }
            self.storage.apply_batch(&batch)
        })();
        match outcome {
            Ok(()) => {
                self.snapshot_at = None;
                self.stored_blocks += 1;
                self.persist_equivocation(&block.account)
            }
            Err(error) => {
                self.reopen_required = true;
                Err(error)
            }
        }
    }

    /// Write one accepted block. On failure the wallet stops accepting
    /// work: memory is ahead of storage until the wallet is reopened.
    fn persist(&mut self, block: &Block) -> Result<(), ArxiaError> {
        let outcome = to_compact_bytes(block).and_then(|record| {
            self.storage
                .put(&block_key(self.stored_blocks), &record)
                .map(|()| record.len())
        });
        match outcome {
            Ok(bytes) => {
                self.stored_blocks += 1;
                self.replay_bytes += bytes as u64;
                self.checkpoint_if_due();
                Ok(())
            }
            Err(error) => {
                self.reopen_required = true;
                Err(error)
            }
        }
    }
}

impl<S: StorageBackend> DurableWallet<S> {
    /// Store a snapshot of the ledger as it is in memory, so the next
    /// open starts from it and replays only what was written after.
    ///
    /// The snapshot is what the pruned ledger holds: its size grows with
    /// the accounts, not with the history. It is authenticated with a key
    /// derived from the signing seed and bound to the configuration
    /// (issuance policy and witness roster) the wallet runs under; a
    /// wallet opened under another configuration, or finding a snapshot
    /// that does not verify, replays the whole history instead, as it
    /// would without one. Taking it also removes the journal records it
    /// covers.
    ///
    /// The wallet takes one on its own every [`SNAPSHOT_EVERY`] records;
    /// this takes one now, for example before the device powers down.
    ///
    /// # Errors
    ///
    /// [`StorageFault::ReopenRequired`] after a failed write, or any
    /// backend error. The snapshot held before stays in place.
    pub fn checkpoint(&mut self) -> Result<(), ArxiaError> {
        self.ready()?;
        let Some(payload) = self.wallet.ledger().snapshot() else {
            return Ok(());
        };
        let at = self.stored_blocks;
        let mut record = SNAPSHOT_MAGIC.to_vec();
        record.extend_from_slice(&at.to_be_bytes());
        record.extend_from_slice(&self.fingerprint);
        record.extend_from_slice(&payload);
        drop(payload);
        let mac = blake3::keyed_hash(&snapshot_mac_key(&self.wallet.seed()), &record);
        record.extend_from_slice(mac.as_bytes());
        let mut covered: Vec<Vec<u8>> = Vec::new();
        self.storage
            .scan_prefix(JOURNAL_PREFIX, &mut |key, _value| {
                covered.push(key.to_vec());
                true
            })?;
        // The snapshot first: if the backend stops part way, journal
        // records it covers may stay behind, and are skipped.
        let mut batch = vec![BatchOp::Put {
            key: SNAPSHOT_KEY,
            value: &record,
        }];
        batch.extend(covered.iter().map(|key| BatchOp::Delete { key }));
        self.storage.apply_batch(&batch)?;
        self.snapshot_at = Some(at);
        self.replay_bytes = 0;
        Ok(())
    }

    /// The sequence of the snapshot this wallet opened from, or `None`
    /// if it replayed the whole history (no snapshot, or one it did not
    /// use).
    pub fn opened_from_snapshot(&self) -> Option<u64> {
        self.opened_from
    }

    /// About how many bytes of records the next open would replay after
    /// the snapshot (all of them, without one). A snapshot is taken once
    /// it reaches [`SNAPSHOT_BYTES`].
    pub fn replay_bytes(&self) -> u64 {
        self.replay_bytes
    }

    /// The sequence the snapshot held on storage was taken at, if there
    /// is one this wallet uses.
    pub fn snapshot_at(&self) -> Option<u64> {
        self.snapshot_at
    }

    /// Take a snapshot if [`SNAPSHOT_EVERY`] records, or
    /// [`SNAPSHOT_BYTES`] of them, were written since the last one. A
    /// failure is not the caller's: the records are durable, and the
    /// snapshot held stays valid.
    fn checkpoint_if_due(&mut self) {
        if self.stored_blocks - self.snapshot_at.unwrap_or(0) >= SNAPSHOT_EVERY
            || self.replay_bytes >= SNAPSHOT_BYTES
        {
            let _ = self.checkpoint();
        }
    }

    /// The journal record to write with a record under `written`, while
    /// a snapshot is held: records before a snapshot need none.
    fn journal_entry(&self, written: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        self.snapshot_at
            .map(|_| (journal_key(self.stored_blocks), written.to_vec()))
    }

    /// After a write of `bytes` that carried `entry`: its sequence
    /// number is taken. Without an entry (no snapshot yet) the bytes
    /// still count, towards the first one.
    fn journaled(&mut self, entry: &Option<(Vec<u8>, Vec<u8>)>, bytes: usize) {
        self.replay_bytes += bytes as u64;
        if entry.is_some() {
            self.stored_blocks += 1;
        }
        self.checkpoint_if_due();
    }

    /// The confirmations that settled the block with this hash, read from
    /// storage: the ledger keeps only that the block is settled (see
    /// [`crate::Ledger::keep_bodies`]). Empty if it is not settled by
    /// confirmations.
    pub fn settlement_confirmations(&self, block_hash: &str) -> Vec<WitnessConfirmation> {
        crate::bundle::Bodies::confirmations(self, block_hash)
    }

    /// The batch certificate with this header hash, read from storage (the
    /// ledger keeps its header; see [`crate::Ledger::keep_bodies`]).
    pub fn batch_certificate(&self, header_hash: &[u8; 32]) -> Option<BatchCertificate> {
        if let Some(certificate) = self.wallet.ledger().batch(header_hash) {
            return Some(certificate.clone());
        }
        self.wallet.ledger().batch_header(header_hash)?;
        let mut key = BATCH_PREFIX.to_vec();
        key.extend_from_slice(header_hash);
        let record = self.storage.get(&key).ok()??;
        BatchCertificate::from_bytes(&record).ok()
    }
}

impl<S: StorageBackend> crate::bundle::Bodies for DurableWallet<S> {
    fn confirmations(&self, block_hash: &str) -> Vec<WitnessConfirmation> {
        let ledger = self.wallet.ledger();
        if ledger.keeps_bodies() || ledger.settlement_for(block_hash).is_none() {
            return crate::bundle::Bodies::confirmations(ledger, block_hash);
        }
        let Ok(hash) = hex::decode(block_hash) else {
            return Vec::new();
        };
        let mut prefix = SETTLEMENT_PREFIX.to_vec();
        prefix.extend_from_slice(&hash);
        let mut out = Vec::new();
        let _ = self.storage.scan_prefix(&prefix, &mut |key, value| {
            // The key is the prefix and one index byte.
            if key.len() == prefix.len() + 1 {
                if let Ok(confirmation) = WitnessConfirmation::from_bytes(value) {
                    out.push(confirmation);
                }
            }
            true
        });
        out
    }

    fn pq_issuance(&self, account: &str) -> Option<PqIssuanceCertificate> {
        let ledger = self.wallet.ledger();
        if ledger.keeps_bodies() {
            return crate::bundle::Bodies::pq_issuance(ledger, account);
        }
        ledger.pq_issued(account)?;
        let mut key = PQ_ISSUANCE_PREFIX.to_vec();
        key.extend_from_slice(&hex::decode(account).ok()?);
        let record = self.storage.get(&key).ok()??;
        PqIssuanceCertificate::from_bytes(&record).ok()
    }

    fn block(&self, hash: &str) -> Option<Block> {
        if let Some(block) = self.wallet.ledger().find_block(hash) {
            return Some(block.clone());
        }
        // Pruned from memory: read the stored history.
        self.history()
            .ok()?
            .into_iter()
            .find(|block| block.hash == hash)
    }

    fn pq_issuances(&self) -> Vec<PqIssuanceCertificate> {
        let ledger = self.wallet.ledger();
        if ledger.keeps_bodies() {
            return crate::bundle::Bodies::pq_issuances(ledger);
        }
        let mut out = Vec::new();
        let _ = self
            .storage
            .scan_prefix(PQ_ISSUANCE_PREFIX, &mut |_key, value| {
                if let Ok(certificate) = PqIssuanceCertificate::from_bytes(value) {
                    out.push(certificate);
                }
                true
            });
        out
    }
}
