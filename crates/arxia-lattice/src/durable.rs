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

/// A [`Wallet`] persisted through a storage backend.
pub struct DurableWallet<S: StorageBackend> {
    wallet: Wallet,
    storage: S,
    /// The next block sequence number: one past the highest ever used.
    stored_blocks: u64,
    /// Set when a write failed after the in-memory state advanced.
    reopen_required: bool,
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

impl<S: StorageBackend> DurableWallet<S> {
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
        let mut records: Vec<Vec<u8>> = Vec::new();
        let mut last_sequence: Option<u64> = None;
        storage.scan_prefix(BLOCK_PREFIX, &mut |key, value| {
            records.push(value.to_vec());
            last_sequence = <[u8; 8]>::try_from(&key[BLOCK_PREFIX.len()..])
                .ok()
                .map(u64::from_be_bytes);
            true
        })?;
        let blocks = records
            .iter()
            .map(|record| from_compact_bytes(record).map_err(|_| undecodable()))
            .collect::<Result<Vec<Block>, ArxiaError>>()?;
        // Sequence numbers are never reused: records can be removed
        // when the ledger follows the witnesses to a settled block.
        let stored_blocks = match (records.is_empty(), last_sequence) {
            (true, _) => 0,
            (false, Some(last)) => last.checked_add(1).ok_or_else(undecodable)?,
            (false, None) => return Err(undecodable()),
        };
        let by_hash: alloc::collections::BTreeMap<String, Block> = blocks
            .iter()
            .map(|block| (block.hash.clone(), block.clone()))
            .collect();
        let issuance = if config.issuance.is_some() {
            let mut records: Vec<Vec<u8>> = Vec::new();
            storage.scan_prefix(ISSUANCE_PREFIX, &mut |_key, value| {
                records.push(value.to_vec());
                true
            })?;
            records
                .iter()
                .map(|record| IssuanceCertificate::from_bytes(record).map_err(|_| undecodable()))
                .collect::<Result<Vec<_>, ArxiaError>>()?
        } else {
            Vec::new()
        };
        let reserves = if config.witnesses.is_some() {
            // One certificate per reserve account: its records share
            // the account part of the key and come back in order.
            let mut grouped: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
            storage.scan_prefix(RESERVE_PREFIX, &mut |key, value| {
                let account = key[..key.len().saturating_sub(1)].to_vec();
                match grouped.last_mut() {
                    Some((held, records)) if *held == account => records.push(value.to_vec()),
                    _ => grouped.push((account, vec![value.to_vec()])),
                }
                true
            })?;
            grouped
                .iter()
                .map(|(_account, records)| {
                    ReserveCertificate::from_records(records).map_err(|_| undecodable())
                })
                .collect::<Result<Vec<_>, ArxiaError>>()?
        } else {
            Vec::new()
        };
        // Settlements are loaded before the replay: a settled block
        // may be the first one held for its account.
        let mut settlements: Vec<(Block, Vec<WitnessConfirmation>)> = Vec::new();
        if config.witnesses.is_some() {
            let mut grouped: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
            storage.scan_prefix(SETTLEMENT_PREFIX, &mut |key, value| {
                let hash = key[SETTLEMENT_PREFIX.len()..key.len().saturating_sub(1)].to_vec();
                match grouped.last_mut() {
                    Some((held, records)) if *held == hash => records.push(value.to_vec()),
                    _ => grouped.push((hash, vec![value.to_vec()])),
                }
                true
            })?;
            for (hash, records) in &grouped {
                let Some(block) = by_hash.get(&hex::encode(hash)) else {
                    continue;
                };
                let confirmations = records
                    .iter()
                    .map(|record| {
                        WitnessConfirmation::from_bytes(record).map_err(|_| undecodable())
                    })
                    .collect::<Result<Vec<_>, ArxiaError>>()?;
                settlements.push((block.clone(), confirmations));
            }
        }
        let pq_issuance = if config.witnesses.is_some() {
            let mut records: Vec<Vec<u8>> = Vec::new();
            storage.scan_prefix(PQ_ISSUANCE_PREFIX, &mut |_key, value| {
                records.push(value.to_vec());
                true
            })?;
            records
                .iter()
                .map(|record| PqIssuanceCertificate::from_bytes(record).map_err(|_| undecodable()))
                .collect::<Result<Vec<_>, ArxiaError>>()?
        } else {
            Vec::new()
        };
        // Batches and the blocks they settle, also before the replay.
        let mut batches: Vec<BatchCertificate> = Vec::new();
        let mut batch_settlements: Vec<(Block, [u8; 32], InclusionProof)> = Vec::new();
        if config.witnesses.is_some() {
            let mut records: Vec<Vec<u8>> = Vec::new();
            storage.scan_prefix(BATCH_PREFIX, &mut |_key, value| {
                records.push(value.to_vec());
                true
            })?;
            for record in &records {
                batches.push(BatchCertificate::from_bytes(record).map_err(|_| undecodable())?);
            }
            let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            storage.scan_prefix(BATCH_SETTLEMENT_PREFIX, &mut |key, value| {
                records.push((
                    key[BATCH_SETTLEMENT_PREFIX.len()..].to_vec(),
                    value.to_vec(),
                ));
                true
            })?;
            for (hash, value) in &records {
                let Some(block) = by_hash.get(&hex::encode(hash)) else {
                    continue;
                };
                if value.len() < 32 {
                    return Err(undecodable());
                }
                let mut header = [0u8; 32];
                header.copy_from_slice(&value[..32]);
                let proof = InclusionProof::from_bytes(&value[32..]).map_err(|_| undecodable())?;
                batch_settlements.push((block.clone(), header, proof));
            }
        }
        let mut wallet = Wallet::restore_with_config(
            &seed,
            config,
            crate::wallet::StoredRecords {
                issuance: &issuance,
                pq_issuance: &pq_issuance,
                reserves: &reserves,
                settlements: &settlements,
                batches: &batches,
                batch_settlements: &batch_settlements,
                bodies_on_storage: true,
            },
            blocks,
        )?;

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

        Ok(Self {
            wallet,
            storage,
            stored_blocks,
            reopen_required: false,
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
        if let Err(error) = self.storage.put(&key, &record) {
            self.reopen_required = true;
            return Err(error);
        }
        Ok(())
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
        if let Err(error) = self.storage.put(&key, &record) {
            self.reopen_required = true;
            return Err(error);
        }
        Ok(())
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
        let outcome = (|| {
            let account = hex::decode(certificate.account()).map_err(ArxiaError::HexDecode)?;
            let records = certificate.to_records()?;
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
            let batch: Vec<BatchOp<'_>> = keys
                .iter()
                .zip(&records)
                .map(|(key, value)| BatchOp::Put { key, value })
                .collect();
            self.storage.apply_batch(&batch)
        })();
        if outcome.is_err() {
            self.reopen_required = true;
            return outcome;
        }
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
        let outcome = (|| {
            let hash = hex::decode(&block.hash).map_err(ArxiaError::HexDecode)?;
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
            let batch: Vec<BatchOp<'_>> = entries
                .iter()
                .map(|(key, value)| BatchOp::Put { key, value })
                .collect();
            self.storage.apply_batch(&batch)
        })();
        if outcome.is_err() {
            self.reopen_required = true;
        }
        outcome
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
        let outcome = self.storage.apply_batch(&[BatchOp::Put {
            key: &key,
            value: &value,
        }]);
        if outcome.is_err() {
            self.reopen_required = true;
        }
        outcome.map(|()| pq)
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
        let outcome = (|| {
            let mut key = BATCH_SETTLEMENT_PREFIX.to_vec();
            key.extend_from_slice(&hex::decode(&block.hash).map_err(ArxiaError::HexDecode)?);
            let mut value = header.to_vec();
            value.extend_from_slice(&proof.to_bytes());
            self.storage.apply_batch(&[BatchOp::Put {
                key: &key,
                value: &value,
            }])
        })();
        if outcome.is_err() {
            self.reopen_required = true;
        }
        outcome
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
            self.storage.apply_batch(&batch)
        })();
        match outcome {
            Ok(()) => {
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
        let outcome = to_compact_bytes(block)
            .and_then(|record| self.storage.put(&block_key(self.stored_blocks), &record));
        match outcome {
            Ok(()) => {
                self.stored_blocks += 1;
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
