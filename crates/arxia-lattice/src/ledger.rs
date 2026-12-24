//! Global ledger indexing all account chains.
//!
//! # Global supply ceiling
//!
//! `Ledger` maintains `total_supply: u64`, the running sum of
//! `initial_balance` across every accepted `Open` block. `add_block`
//! refuses any `Open` whose `initial_balance` would push this sum
//! above [`arxia_core::TOTAL_SUPPLY_MICRO_ARX`]. The check fires
//! BEFORE chain-state mutation, so a rejected Open leaves
//! `total_supply` untouched.
//!
//! Send and Receive do not change the total supply (they are
//! conservation-preserving — Alice balance −amount, Bob balance
//! +amount nets to 0). Only Open mints. There is no current burn
//! path ; if one is added later it should decrement the
//! accumulator at the same boundary.
//!
//! Combined with the per-account ceiling
//! [`arxia_core::MAX_INITIAL_BALANCE_PER_ACCOUNT`] enforced at
//! `AccountChain::open` and `AccountChain::receive`, the two caps
//! form a layered guard : the global cap bounds total supply
//! across all accounts, the per-account cap bounds concentration
//! within any single account.
//!
//! # Threading
//!
//! `add_block` takes `&mut self`, so two concurrent calls are a
//! compile error: the borrow checker enforces the serialisation, not
//! a convention. The read-then-write sequence over `send_index` and
//! `consumed_sends` is therefore never interleaved in safe Rust.
//!
//! `Ledger` is `Send + Sync`, so the supported way to share one is
//! `Arc<Mutex<Ledger>>`. Its economic invariants — the supply
//! accumulator and the cross-chain receive dedup — are ledger state
//! rather than per-call state, so they hold across interleaved
//! ingestion from many threads. `tests/concurrency.rs` exercises both
//! with real threads.
//!
//! What remains genuinely single-threaded is capacity, not
//! correctness: the ledger is an in-memory `BTreeMap` with no pruning,
//! so a long-lived node needs a storage strategy before it needs more
//! parallelism.
//!
//! # Receive referential integrity
//!
//! A `Receive` block carries a `source_hash` that is supposed to point
//! at the matching `Send` block on the sender's chain. Without an
//! integrity check at ingest time, a signed `Receive` citing any
//! 64-hex `source_hash` — including one that points at no real `Send`
//! anywhere in the lattice — would be accepted by `add_block`,
//! creating balance out of nothing.
//!
//! `add_block` enforces three conditions on every `Receive`, in
//! order :
//!
//! 1. the `source_hash` is the hash of an accepted `Send` block in
//!    the ledger (`UnknownSourceSend` if not) ;
//! 2. that `Send`'s `destination` equals the `Receive`'s `account`
//!    (`WrongDestination` if not) ;
//! 3. the `source_hash` has not already been consumed by another
//!    `Receive` anywhere in the lattice (`DuplicateReceive` if it
//!    has).
//!
//! The ledger maintains two indices to keep the check O(1) :
//! `send_index` maps `Send` block hashes to their `(destination,
//! amount)` pair ; `consumed_sends` is the set of `source_hash`es
//! already credited. Inserts to both indices happen only AFTER all
//! checks (referential + chain-continuity) have passed, so a
//! rejected block never pollutes them.

use crate::anchor::{BatchCertificate, BatchHeader, InclusionProof};
use crate::block::{Block, BlockType};
use crate::equivocation::EquivocationProof;
use crate::issuance::{IssuanceCertificate, IssuancePolicy, PqIssuanceCertificate};
use crate::reserve::ReserveCertificate;
use crate::validation::verify_block;
use crate::witness::{
    assess, counted, final_under_chain, final_under_pq, WitnessConfirmation, WitnessRoster,
};
use alloc::collections::{BTreeMap, BTreeSet};
#[allow(unused_imports)]
use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use arxia_core::{
    ArxiaError, EquivocationFault, GenesisRule, IssuanceFault, ReserveFault, WitnessFault,
};

/// Compact summary of an accepted `Send` block, kept in
/// [`Ledger::send_index`] for O(1) lookup at `Receive` ingest time.
#[derive(Debug, Clone)]
struct SendInfo {
    destination: [u8; 32],
    /// Amount of the `Send`, as recorded at its own ingestion. This is
    /// the source of authority for the credit of the `Receive` that
    /// later cites this block: the conservation check derives the
    /// expected post-balance from it, never from what the `Receive`
    /// declares about itself.
    amount: u64,
    /// Account and position of the `Send`, to tell whether it lies in
    /// the frozen part of an account that equivocated.
    account: [u8; 32],
    nonce: u64,
}

/// A 32-byte key or hash from its hex form, as the ledger indexes it: half
/// the memory of the hex `String`, without its allocation. Blocks the
/// ledger holds are verified, so their keys and hashes are 64 hex digits;
/// anything else maps to a value no verified block has.
fn id32(text: &str) -> [u8; 32] {
    let mut out = [0xffu8; 32];
    if hex::decode_to_slice(text, &mut out).is_err() {
        out = [0xffu8; 32];
    }
    out
}

/// Global ledger index of all account chains.
#[derive(Clone)]
pub struct Ledger {
    /// Map from account hex public key to block list.
    pub chains: BTreeMap<String, Vec<Block>>,
    /// Index of all accepted `Send` block hashes → destination + amount.
    /// Maintained incrementally on every accepted `Send` so a `Receive`
    /// referential check is O(1).
    send_index: BTreeMap<[u8; 32], SendInfo>,
    /// Set of `source_hash`es already credited by an accepted `Receive`
    /// somewhere in the lattice. The per-chain `AccountChain.consumed_sources`
    /// is local to each receiver ; this set is the cross-chain
    /// counterpart preventing the same `Send` from funding two
    /// different `Receive`s on different chains.
    consumed_sends: BTreeSet<[u8; 32]>,
    /// Running sum of `initial_balance` across every accepted
    /// `Open` block. Compared against
    /// [`arxia_core::TOTAL_SUPPLY_MICRO_ARX`] before each new Open
    /// is accepted, so the ledger refuses to mint past the
    /// protocol-wide ceiling. See module docstring.
    total_supply: u64,
    /// Issuer keys and threshold, when the ledger restricts who may
    /// open an account with a balance. See [`crate::issuance`].
    issuance: Option<IssuancePolicy>,
    /// Verified certificates, by account.
    certificates: BTreeMap<String, IssuanceCertificate>,
    /// Verified post-quantum (SLH-DSA) certificates, by account.
    /// Verified post-quantum issuance certificates, by account: the
    /// certified amount, and the certificate itself unless the bodies are
    /// kept on storage ([`Ledger::keep_bodies`]).
    pq_certificates: BTreeMap<String, (u64, Option<PqIssuanceCertificate>)>,
    /// Accounts that signed two blocks for one position, with the
    /// proof. See [`crate::equivocation`].
    equivocations: BTreeMap<String, EquivocationProof>,
    /// Witnesses this ledger recognises, when it accepts reserve
    /// certificates. See [`crate::reserve`].
    roster: Option<WitnessRoster>,
    /// Verified reserve certificates, by reserve account.
    reserves: BTreeMap<String, ReserveCertificate>,
    /// Owner accounts frozen because a reserve they funded was spent
    /// twice, with the first frozen position.
    owner_freezes: BTreeMap<String, u64>,
    /// Blocks known to be final under the roster, by hash, with the
    /// confirmations that prove it. A settled block is not subject to
    /// a freeze.
    settlements: BTreeMap<String, Settled>,
    /// Batch certificates this ledger verified, by header hash, and
    /// whether a post-quantum roster certified each.
    batches: BTreeMap<[u8; 32], HeldBatch>,
    /// Blocks known to be final because a certified batch holds them:
    /// the batch's header hash and the block's inclusion proof, by
    /// block hash. Like `settlements`, and exempt from freezes alike.
    batch_settlements: BTreeMap<String, ([u8; 32], InclusionProof)>,
    /// Whether the bodies of settlements, post-quantum issuance
    /// certificates and batch certificates are kept here, or only what the
    /// rules need of them (see [`Ledger::keep_bodies`]).
    bodies: bool,
    /// Accounts whose chain began covered for the post-quantum cutoff (see
    /// [`Ledger::covered`]) before older blocks of it were pruned.
    covered_origins: BTreeSet<String>,
}

/// What [`Ledger::counts`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LedgerCounts {
    /// Accounts with a chain held.
    pub accounts: usize,
    /// Blocks held in memory, over all chains.
    pub blocks: usize,
    /// SENDs not yet received, as far as this ledger knows.
    pub unreceived_sends: usize,
    /// SENDs received (each may fund one RECEIVE only).
    pub received_sends: usize,
    /// Settled blocks recorded.
    pub settlements: usize,
    /// Confirmations held in memory for them (0 with the bodies on storage).
    pub settlement_confirmations: usize,
    /// Batch certificates held.
    pub batches: usize,
    /// Blocks settled by a batch.
    pub batch_settlements: usize,
    /// Issuance certificates, both kinds.
    pub issuances: usize,
}

/// Blocks an account's chain always keeps in memory when it is pruned
/// ([`Ledger::prune`]).
pub const PRUNE_KEEP: usize = 8;

/// What the ledger keeps of a settlement.
#[derive(Debug, Clone)]
struct Settled {
    /// The confirmations that count, unless the bodies are on storage.
    confirmations: Vec<WitnessConfirmation>,
    /// Final under a post-quantum roster with both signatures counted: a
    /// hybrid checkpoint. Decided when the settlement is verified.
    hybrid: bool,
}

/// What the ledger keeps of a batch certificate.
#[derive(Debug, Clone)]
struct HeldBatch {
    header: BatchHeader,
    /// Certified under a post-quantum roster.
    pq: bool,
    /// The certificate, unless the bodies are on storage.
    certificate: Option<BatchCertificate>,
}

impl Ledger {
    /// Create a new empty ledger with no issuance policy: any account
    /// may open with a balance, within the supply ceilings. This is
    /// the mode for simulations and tests; a deployed ledger is built
    /// with [`Ledger::with_issuance`].
    pub fn new() -> Self {
        Self {
            chains: BTreeMap::new(),
            send_index: BTreeMap::new(),
            consumed_sends: BTreeSet::new(),
            total_supply: 0,
            issuance: None,
            certificates: BTreeMap::new(),
            pq_certificates: BTreeMap::new(),
            equivocations: BTreeMap::new(),
            roster: None,
            reserves: BTreeMap::new(),
            owner_freezes: BTreeMap::new(),
            settlements: BTreeMap::new(),
            batches: BTreeMap::new(),
            batch_settlements: BTreeMap::new(),
            bodies: true,
            covered_origins: BTreeSet::new(),
        }
    }

    /// Drop from memory the blocks of `account` that precede its latest
    /// settled block (by confirmations or by a batch), keeping at least the
    /// last [`PRUNE_KEEP`]. The settled block stands for the history before
    /// it, as it does when a chain starts from a settled block
    /// ([`Ledger::add_block`]). A durable wallet still holds every block on
    /// its storage. Returns the number of blocks dropped.
    ///
    /// What is given up: a second block signed for a pruned position is
    /// refused as out of sequence, not recorded as an equivocation. Those
    /// positions are final already, so the settled block is what counts.
    pub fn prune(&mut self, account: &str) -> usize {
        let Some(chain) = self.chains.get(account) else {
            return 0;
        };
        let Some(settled) = chain.iter().rposition(|block| self.is_settled(&block.hash)) else {
            return 0;
        };
        let cut = settled.min(chain.len().saturating_sub(PRUNE_KEEP));
        if cut == 0 {
            return 0;
        }
        // Coverage for the cutoff looks at how the chain began and at its
        // hybrid checkpoints; remember it before that part goes.
        let began_covered = match &chain[0].block_type {
            BlockType::Open { initial_balance } => {
                *initial_balance == 0 || self.pq_certificates.contains_key(account)
            }
            _ => false,
        };
        let checkpoint_dropped = chain[..cut].iter().any(|block| {
            self.settlements
                .get(&block.hash)
                .is_some_and(|settled| settled.hybrid)
                || self
                    .batch_settlements
                    .get(&block.hash)
                    .and_then(|(header, _)| self.batches.get(header))
                    .is_some_and(|held| held.pq)
        });
        if began_covered || checkpoint_dropped {
            self.covered_origins.insert(account.to_string());
        }
        let dropped: Vec<Block> = match self.chains.get_mut(account) {
            Some(chain) => {
                let dropped = chain.drain(..cut).collect();
                // Give the room back: a drained Vec keeps its capacity.
                chain.shrink_to_fit();
                dropped
            }
            None => Vec::new(),
        };
        // Their settlements go too, except where a payment not yet received
        // still needs it (a settled SEND is receivable from a frozen account).
        for block in &dropped {
            if !self.send_index.contains_key(&id32(&block.hash)) {
                self.settlements.remove(&block.hash);
                self.batch_settlements.remove(&block.hash);
            }
        }
        cut
    }

    /// How many items of each kind this ledger holds in memory: for
    /// operators, and for checking that memory follows the accounts rather
    /// than the history.
    pub fn counts(&self) -> LedgerCounts {
        LedgerCounts {
            accounts: self.chains.len(),
            blocks: self.chains.values().map(Vec::len).sum(),
            unreceived_sends: self.send_index.len(),
            received_sends: self.consumed_sends.len(),
            settlements: self.settlements.len(),
            settlement_confirmations: self
                .settlements
                .values()
                .map(|s| s.confirmations.len())
                .sum(),
            batches: self.batches.len(),
            batch_settlements: self.batch_settlements.len(),
            issuances: self.certificates.len() + self.pq_certificates.len(),
        }
    }

    /// [`Ledger::prune`] every account. Returns the blocks dropped.
    pub fn prune_all(&mut self) -> usize {
        let accounts: Vec<String> = self.chains.keys().cloned().collect();
        accounts.iter().map(|account| self.prune(account)).sum()
    }

    /// Keep the bodies of settlements (the confirmations), of post-quantum
    /// issuance certificates and of batch certificates here (`true`, the
    /// default), or only what the ledger rules need of them (`false`): that
    /// a block is settled and whether it is a hybrid checkpoint, the
    /// certified amount, the batch header. Every body is verified before
    /// it is dropped.
    ///
    /// Under a post-quantum roster the bodies are most of a ledger's
    /// memory: about 7.6 KB of confirmations per settled block, 15.7 KB per
    /// post-quantum issuance certificate, 7.7 KB per batch. A durable
    /// wallet keeps them on its storage and reads them back when a bundle
    /// needs them ([`crate::DurableWallet`]).
    pub fn keep_bodies(&mut self, keep: bool) {
        self.bodies = keep;
        if !keep {
            for settled in self.settlements.values_mut() {
                settled.confirmations = Vec::new();
            }
            for held in self.pq_certificates.values_mut() {
                held.1 = None;
            }
            for held in self.batches.values_mut() {
                held.certificate = None;
            }
        }
    }

    /// Whether the bodies are kept here (see [`Ledger::keep_bodies`]).
    pub fn keeps_bodies(&self) -> bool {
        self.bodies
    }

    /// Record that `block` is final: its confirmations hold more than
    /// two thirds of the roster weight. The confirmations that count
    /// are kept, so they can be passed on with the block.
    ///
    /// A settled block is exempt from the freeze that follows an
    /// equivocation: it stays acceptable to [`Ledger::add_block`], and
    /// if it is a SEND it stays receivable. The witnesses decided for
    /// this block; a second block signed for the same position does
    /// not undo that for the party that was paid.
    ///
    /// The block itself does not need to be in the ledger yet.
    ///
    /// # Errors
    ///
    /// - [`WitnessFault::NoRoster`] if no roster is set.
    /// - [`WitnessFault::NotFinal`] if the confirmations do not reach
    ///   finality.
    pub fn add_settlement(
        &mut self,
        block: &Block,
        confirmations: &[WitnessConfirmation],
    ) -> Result<(), ArxiaError> {
        self.add_settlement_kept(block, confirmations).map(|_| ())
    }

    /// As [`Ledger::add_settlement`], and return the confirmations that
    /// count, the set worth keeping (on storage, when the bodies are not
    /// kept here).
    ///
    /// # Errors
    ///
    /// As [`Ledger::add_settlement`].
    pub fn add_settlement_kept(
        &mut self,
        block: &Block,
        confirmations: &[WitnessConfirmation],
    ) -> Result<Vec<WitnessConfirmation>, ArxiaError> {
        let roster = self.roster.as_ref().ok_or(ArxiaError::Witness {
            fault: WitnessFault::NoRoster,
        })?;
        let settlement = assess(block, confirmations, roster)?;
        if !settlement.is_final() {
            return Err(ArxiaError::Witness {
                fault: WitnessFault::NotFinal {
                    confirmed: settlement.confirmed_weight,
                    total: settlement.total_weight,
                },
            });
        }
        let kept = counted(block, confirmations, roster)?;
        let hybrid = final_under_pq(block, &kept, roster);
        self.settlements.insert(
            block.hash.clone(),
            Settled {
                confirmations: if self.bodies {
                    kept.clone()
                } else {
                    Vec::new()
                },
                hybrid,
            },
        );
        Ok(kept)
    }

    /// Take back a settlement this ledger recorded earlier, from its own
    /// storage.
    ///
    /// It must be final under the roster now, or have been final under
    /// an earlier epoch of the same roster chain
    /// ([`WitnessRoster::with_history`]): a change of roster does not
    /// undo a settlement, but a roster from elsewhere does not vouch for
    /// it. The confirmations kept are those that name this block, verify,
    /// come first from their witness, and come from a witness of any of
    /// those rosters. A settlement that arrives from another device goes
    /// through [`Ledger::add_settlement`].
    ///
    /// # Errors
    ///
    /// - [`WitnessFault::NoRoster`] if no roster is set.
    /// - [`WitnessFault::NotFinal`] if it was never final under the
    ///   chain, with the count under the roster now.
    /// - Any error of [`verify_block`] if `block` is not authentic.
    pub fn restore_settlement(
        &mut self,
        block: &Block,
        confirmations: &[WitnessConfirmation],
    ) -> Result<(), ArxiaError> {
        let roster = self.roster.as_ref().ok_or(ArxiaError::Witness {
            fault: WitnessFault::NoRoster,
        })?;
        if !final_under_chain(block, confirmations, roster)? {
            let settlement = assess(block, confirmations, roster)?;
            return Err(ArxiaError::Witness {
                fault: WitnessFault::NotFinal {
                    confirmed: settlement.confirmed_weight,
                    total: settlement.total_weight,
                },
            });
        }
        let known = |key: &[u8; 32]| {
            roster.recognises(key)
                || roster
                    .history()
                    .iter()
                    .any(|earlier| earlier.weight_of(key).is_some())
        };
        let mut kept: Vec<WitnessConfirmation> = Vec::new();
        for confirmation in confirmations {
            if hex::encode(confirmation.block_hash()) != block.hash
                || kept
                    .iter()
                    .any(|held| held.witness() == confirmation.witness())
                || !known(confirmation.witness())
                || !confirmation.verifies()
            {
                continue;
            }
            kept.push(confirmation.clone());
        }
        let hybrid = final_under_pq(block, &kept, roster);
        self.settlements.insert(
            block.hash.clone(),
            Settled {
                confirmations: if self.bodies { kept } else { Vec::new() },
                hybrid,
            },
        );
        Ok(())
    }

    /// Replace the block held at `block`'s account position with
    /// `block`, which the witnesses settled.
    ///
    /// When an account signs two blocks for one position, a ledger may
    /// have taken in the one that did not become final. This lets it
    /// follow the witnesses: the held block and whatever the account
    /// built on it are removed, and the settled block takes the
    /// position under the ordinary rules.
    ///
    /// Nothing is replaced unless it is safe. The call fails, and the
    /// ledger is left exactly as it was, if any block to remove is
    /// itself settled, or is a SEND that was already received.
    ///
    /// Returns the removed blocks, oldest first; empty if `block` is
    /// already the one held.
    ///
    /// # Errors
    ///
    /// - [`EquivocationFault::NotAConflict`] if `block` is not settled
    ///   or the ledger holds nothing at that position.
    /// - [`EquivocationFault::CannotReplace`] if a block to remove is
    ///   settled or already received.
    /// - Any error of [`Ledger::add_block`] for `block` itself.
    pub fn replace_with_settled(&mut self, block: &Block) -> Result<Vec<Block>, ArxiaError> {
        let refuse = |fault| Err(ArxiaError::Equivocation { fault });
        if !self.is_settled(&block.hash) {
            return refuse(EquivocationFault::NotAConflict);
        }
        let index = self
            .chains
            .get(&block.account)
            .and_then(|chain| chain.first())
            .and_then(|first| block.nonce.checked_sub(first.nonce))
            .and_then(|offset| usize::try_from(offset).ok());
        let tail: Vec<Block> = match (index, self.chains.get(&block.account)) {
            (Some(index), Some(chain)) if index < chain.len() => chain[index..].to_vec(),
            _ => return refuse(EquivocationFault::NotAConflict),
        };
        if tail[0].hash == block.hash {
            return Ok(Vec::new());
        }
        let depended_on = tail.iter().any(|held| {
            self.is_settled(&held.hash) || self.consumed_sends.contains(&id32(&held.hash))
        });
        if depended_on {
            return refuse(EquivocationFault::CannotReplace);
        }

        let snapshot = self.clone();
        for held in &tail {
            match &held.block_type {
                BlockType::Send { .. } => {
                    self.send_index.remove(&id32(&held.hash));
                }
                BlockType::Receive { source_hash } => {
                    // The source is free to be received again.
                    self.consumed_sends.remove(&id32(source_hash));
                    let source = self
                        .chains
                        .values()
                        .flatten()
                        .find(|candidate| candidate.hash == *source_hash)
                        .cloned();
                    if let Some(Block {
                        account,
                        nonce,
                        block_type:
                            BlockType::Send {
                                destination,
                                amount,
                            },
                        ..
                    }) = source
                    {
                        self.send_index.insert(
                            id32(source_hash),
                            SendInfo {
                                destination: id32(&destination),
                                amount,
                                account: id32(&account),
                                nonce,
                            },
                        );
                    }
                }
                BlockType::Open { initial_balance } => {
                    self.total_supply = self.total_supply.saturating_sub(*initial_balance);
                }
                BlockType::Revoke { .. } => {}
            }
        }
        if let (Some(index), Some(chain)) = (index, self.chains.get_mut(&block.account)) {
            chain.truncate(index);
        }
        if let Err(error) = self.add_block(block.clone()) {
            *self = snapshot;
            return Err(error);
        }
        Ok(tail)
    }

    /// Whether the block with this hash is known to be final: by its
    /// confirmations, or by a certified batch that holds it.
    pub fn is_settled(&self, block_hash: &str) -> bool {
        self.settlements.contains_key(block_hash) || self.batch_settlements.contains_key(block_hash)
    }

    /// Verify a batch certificate under the roster (or the previous one,
    /// during its overlap) and keep it. Returns whether the roster that
    /// certified it is post-quantum: then its signatures are hybrid, and
    /// a block it holds is a hybrid checkpoint.
    ///
    /// The certificate is checked against the network it names: like a
    /// confirmation, it is bound to the witnesses' keys, not to a
    /// network this ledger knows.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::NoRoster`] without a roster;
    /// [`WitnessFault::BatchInvalid`] unless more than two thirds of a
    /// roster's weight signed.
    pub fn add_batch(&mut self, certificate: &BatchCertificate) -> Result<bool, ArxiaError> {
        let roster = self.roster.as_ref().ok_or(ArxiaError::Witness {
            fault: WitnessFault::NoRoster,
        })?;
        let pq = Self::certify(
            certificate,
            core::iter::once(roster).chain(roster.previous()),
        )?;
        self.hold_batch(certificate, pq);
        Ok(pq)
    }

    /// Take back a batch certificate this ledger kept earlier, from its
    /// own storage: as [`Ledger::add_batch`], and certified under an
    /// earlier epoch of the roster chain also counts.
    ///
    /// # Errors
    ///
    /// As [`Ledger::add_batch`].
    pub fn restore_batch(&mut self, certificate: &BatchCertificate) -> Result<bool, ArxiaError> {
        let roster = self.roster.as_ref().ok_or(ArxiaError::Witness {
            fault: WitnessFault::NoRoster,
        })?;
        let pq = Self::certify(
            certificate,
            core::iter::once(roster)
                .chain(roster.previous())
                .chain(roster.history().iter()),
        )?;
        self.hold_batch(certificate, pq);
        Ok(pq)
    }

    fn hold_batch(&mut self, certificate: &BatchCertificate, pq: bool) {
        self.batches.insert(
            certificate.header.hash(),
            HeldBatch {
                header: certificate.header,
                pq,
                certificate: self.bodies.then(|| certificate.clone()),
            },
        );
    }

    fn certify<'a>(
        certificate: &BatchCertificate,
        rosters: impl Iterator<Item = &'a WitnessRoster>,
    ) -> Result<bool, ArxiaError> {
        let network = certificate.header.network;
        let mut pq = None;
        for roster in rosters {
            if certificate.verify(&network, roster).is_ok() {
                pq = Some(pq.unwrap_or(false) || roster.pq().is_some());
            }
        }
        pq.ok_or(ArxiaError::Witness {
            fault: WitnessFault::BatchInvalid,
        })
    }

    /// The batch certificate with this header hash, if this ledger holds
    /// it and keeps the bodies ([`Ledger::keep_bodies`]).
    pub fn batch(&self, header_hash: &[u8; 32]) -> Option<&BatchCertificate> {
        self.batches
            .get(header_hash)
            .and_then(|held| held.certificate.as_ref())
    }

    /// The header of a certified batch this ledger holds.
    pub fn batch_header(&self, header_hash: &[u8; 32]) -> Option<&BatchHeader> {
        self.batches.get(header_hash).map(|held| &held.header)
    }

    /// Every batch certificate this ledger holds.
    pub fn batches(&self) -> impl Iterator<Item = &BatchCertificate> {
        self.batches
            .values()
            .filter_map(|held| held.certificate.as_ref())
    }

    /// Record that `block` is final because the certified batch with
    /// header hash `header` holds it: `proof` leads from the block's leaf
    /// (its account, position and hash) to the batch root. The block
    /// itself does not need to be in the ledger yet.
    ///
    /// # Errors
    ///
    /// - [`WitnessFault::BatchUnknown`] if this ledger holds no such batch.
    /// - [`WitnessFault::BatchInvalid`] if the leaf is not this block's,
    ///   or the proof does not lead to the root.
    /// - Any error of [`verify_block`] if `block` is not authentic.
    pub fn add_batch_settlement(
        &mut self,
        block: &Block,
        header: &[u8; 32],
        proof: &InclusionProof,
    ) -> Result<(), ArxiaError> {
        verify_block(block)?;
        let held_header =
            self.batches
                .get(header)
                .map(|held| held.header)
                .ok_or(ArxiaError::Witness {
                    fault: WitnessFault::BatchUnknown,
                })?;
        let invalid = ArxiaError::Witness {
            fault: WitnessFault::BatchInvalid,
        };
        let leaf = &proof.leaf;
        if hex::encode(leaf.account) != block.account
            || leaf.position != block.nonce
            || hex::encode(leaf.block_hash) != block.hash
            || proof.root(&held_header.network) != held_header.root
        {
            return Err(invalid);
        }
        self.batch_settlements
            .insert(block.hash.clone(), (*header, proof.clone()));
        Ok(())
    }

    /// The batch and inclusion proof that settled the block with this
    /// hash, if a batch did.
    pub fn batch_settlement_for(&self, block_hash: &str) -> Option<(&[u8; 32], &InclusionProof)> {
        self.batch_settlements
            .get(block_hash)
            .map(|(header, proof)| (header, proof))
    }

    /// Every batch settlement this ledger holds: block hash, header hash
    /// and proof.
    pub fn batch_settlements(&self) -> impl Iterator<Item = (&str, &[u8; 32], &InclusionProof)> {
        self.batch_settlements
            .iter()
            .map(|(hash, (header, proof))| (hash.as_str(), header, proof))
    }

    /// The confirmations that settled the block with this hash, if it
    /// is settled.
    ///
    /// When the bodies are kept on storage ([`Ledger::keep_bodies`]), a
    /// settled block gives an empty slice: it is settled, and its
    /// confirmations are read from storage.
    pub fn settlement_for(&self, block_hash: &str) -> Option<&[WitnessConfirmation]> {
        self.settlements
            .get(block_hash)
            .map(|settled| settled.confirmations.as_slice())
    }

    /// Every settlement this ledger holds: block hash and
    /// confirmations.
    pub fn settlements(&self) -> impl Iterator<Item = (&str, &[WitnessConfirmation])> {
        self.settlements
            .iter()
            .map(|(hash, settled)| (hash.as_str(), settled.confirmations.as_slice()))
    }

    /// Set the witnesses this ledger recognises. Required before
    /// [`Ledger::add_reserve`].
    pub fn set_witness_roster(&mut self, roster: WitnessRoster) {
        self.roster = Some(roster);
    }

    /// The witness roster, if the ledger has one.
    pub fn witness_roster(&self) -> Option<&WitnessRoster> {
        self.roster.as_ref()
    }

    /// Verify a reserve certificate against the roster and keep it.
    /// From then on [`Ledger::add_block`] accepts the certified
    /// RECEIVE of the reserve account without holding the funding
    /// block. Adding the same certificate again has no effect.
    ///
    /// # Errors
    ///
    /// - [`ReserveFault::NoRoster`] if no roster is set.
    /// - [`arxia_core::WitnessFault::NotFinal`] if the confirmations
    ///   do not reach finality.
    /// - [`ReserveFault::Conflict`] if a different certificate is held
    ///   for the same reserve account.
    pub fn add_reserve(&mut self, certificate: &ReserveCertificate) -> Result<(), ArxiaError> {
        let roster = self.roster.as_ref().ok_or(ArxiaError::Reserve {
            fault: ReserveFault::NoRoster,
        })?;
        certificate.verify(roster)?;
        self.insert_reserve(certificate)
    }

    /// Take back a reserve certificate this ledger accepted earlier, from
    /// its own storage: its reserve block must be final under the roster
    /// now or under an earlier epoch of the same chain (see
    /// [`Ledger::restore_settlement`]).
    ///
    /// # Errors
    ///
    /// - [`ReserveFault::NoRoster`] if no roster is set.
    /// - [`WitnessFault::NotFinal`] if it was never final under the chain.
    /// - [`ReserveFault::Conflict`] if another reserve is held for the
    ///   same account.
    pub fn restore_reserve(&mut self, certificate: &ReserveCertificate) -> Result<(), ArxiaError> {
        let roster = self.roster.as_ref().ok_or(ArxiaError::Reserve {
            fault: ReserveFault::NoRoster,
        })?;
        let (_, _, reserve) = certificate.blocks();
        if !final_under_chain(reserve, certificate.confirmations(), roster)? {
            // Report the count under the roster in force now.
            certificate.verify(roster)?;
        }
        self.insert_reserve(certificate)
    }

    fn insert_reserve(&mut self, certificate: &ReserveCertificate) -> Result<(), ArxiaError> {
        if let Some(held) = self.reserves.get(certificate.account()) {
            if held.blocks().2.hash != certificate.blocks().2.hash {
                return Err(ArxiaError::Reserve {
                    fault: ReserveFault::Conflict,
                });
            }
            return Ok(());
        }
        self.reserves
            .insert(certificate.account().to_string(), certificate.clone());
        if self.equivocations.contains_key(certificate.account()) {
            self.freeze_owner_of(certificate.account());
        }
        Ok(())
    }

    /// Every reserve certificate this ledger holds.
    pub fn reserves(&self) -> impl Iterator<Item = &ReserveCertificate> {
        self.reserves.values()
    }

    /// The verified certificate held for a reserve account, if any.
    pub fn reserve_for(&self, account: &str) -> Option<&ReserveCertificate> {
        self.reserves.get(account)
    }

    /// Freeze the owner of a reserve after its funding block.
    fn freeze_owner_of(&mut self, reserve_account: &str) {
        let Some(certificate) = self.reserves.get(reserve_account) else {
            return;
        };
        let from = certificate.owner_nonce().saturating_add(1);
        let entry = self
            .owner_freezes
            .entry(certificate.owner().to_string())
            .or_insert(from);
        *entry = (*entry).min(from);
    }

    /// Verify an equivocation proof and freeze the account from the
    /// conflicting position onward. See [`crate::equivocation`] for
    /// what the freeze covers. If the account is already frozen, the
    /// earlier of the two positions is kept.
    ///
    /// # Errors
    ///
    /// Any error of [`crate::verify_block`] for a block of the proof
    /// that is not authentic.
    pub fn add_equivocation(&mut self, proof: &EquivocationProof) -> Result<(), ArxiaError> {
        let (first, second) = proof.blocks();
        let checked = EquivocationProof::new(first.clone(), second.clone())?;
        match self.equivocations.get(checked.account()) {
            Some(held) if held.nonce() <= checked.nonce() => {}
            _ => {
                self.equivocations
                    .insert(checked.account().to_string(), checked);
            }
        }
        // A reserve spent twice also freezes the account that funded
        // it. See [`crate::reserve`].
        self.freeze_owner_of(proof.account());
        Ok(())
    }

    /// The proof that froze `account`, if it is frozen.
    pub fn equivocation_for(&self, account: &str) -> Option<&EquivocationProof> {
        self.equivocations.get(account)
    }

    /// Every proof this ledger holds, to pass on to other nodes.
    pub fn equivocations(&self) -> impl Iterator<Item = &EquivocationProof> {
        self.equivocations.values()
    }

    /// `Err(AccountFrozen)` if `account` is frozen at `nonce`.
    fn check_not_frozen(&self, account: &str, nonce: u64) -> Result<(), ArxiaError> {
        let by_proof = self.equivocations.get(account).map(|proof| proof.nonce());
        let as_owner = self.owner_freezes.get(account).copied();
        let from_nonce = match (by_proof, as_owner) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return Ok(()),
        };
        if nonce >= from_nonce {
            return Err(ArxiaError::Equivocation {
                fault: EquivocationFault::AccountFrozen { from_nonce },
            });
        }
        Ok(())
    }

    /// Create a new empty ledger under an issuance policy: an `Open`
    /// with a non-zero balance is accepted only for an account and an
    /// amount covered by a certificate added through
    /// [`Ledger::add_issuance`].
    pub fn with_issuance(policy: IssuancePolicy) -> Self {
        Self {
            issuance: Some(policy),
            ..Self::new()
        }
    }

    /// The issuance policy, if the ledger has one.
    pub fn issuance_policy(&self) -> Option<&IssuancePolicy> {
        self.issuance.as_ref()
    }

    /// Every issuance certificate this ledger holds.
    pub fn issuances(&self) -> impl Iterator<Item = &IssuanceCertificate> {
        self.certificates.values()
    }

    /// The verified certificate held for `account`, if any.
    pub fn issuance_for(&self, account: &str) -> Option<&IssuanceCertificate> {
        self.certificates.get(account)
    }

    /// Verify a certificate against the policy and keep it. Adding the
    /// same certificate again has no effect. A ledger without a policy
    /// accepts and ignores certificates.
    ///
    /// # Errors
    ///
    /// - [`IssuanceFault::InsufficientSignatures`] if the certificate
    ///   does not meet the policy.
    /// - [`IssuanceFault::ConflictingCertificate`] if a certificate
    ///   with a different amount is already held for the account.
    pub fn add_issuance(&mut self, certificate: &IssuanceCertificate) -> Result<(), ArxiaError> {
        let Some(policy) = &self.issuance else {
            return Ok(());
        };
        policy.verify(certificate)?;
        let account = certificate.account();
        if let Some(held) = self.certificates.get(&account) {
            if held.amount() != certificate.amount() {
                return Err(ArxiaError::Issuance {
                    fault: IssuanceFault::ConflictingCertificate,
                });
            }
            return Ok(());
        }
        self.certificates.insert(account, certificate.clone());
        Ok(())
    }

    /// Every post-quantum issuance certificate this ledger holds.
    ///
    /// Only those whose body is kept here ([`Ledger::keep_bodies`]).
    pub fn pq_issuances(&self) -> impl Iterator<Item = &PqIssuanceCertificate> {
        self.pq_certificates
            .values()
            .filter_map(|held| held.1.as_ref())
    }

    /// The verified post-quantum certificate held for `account`, if any.
    ///
    /// Only if its body is kept here ([`Ledger::keep_bodies`]); see
    /// [`Ledger::pq_issued`].
    pub fn pq_issuance_for(&self, account: &str) -> Option<&PqIssuanceCertificate> {
        self.pq_certificates
            .get(account)
            .and_then(|held| held.1.as_ref())
    }

    /// The amount a verified post-quantum issuance certificate certified
    /// for `account`, if one did.
    pub fn pq_issued(&self, account: &str) -> Option<u64> {
        self.pq_certificates.get(account).map(|held| held.0)
    }

    /// Verify a post-quantum issuance certificate against the issuer set
    /// of the epoch it names, from this ledger's roster (the epoch in
    /// force, the previous one, or an earlier one of its chain), and keep
    /// it. Adding the same certificate again has no effect.
    ///
    /// # Errors
    ///
    /// - [`IssuanceFault::UnknownEpoch`] if the roster has no
    ///   post-quantum epoch of that number.
    /// - [`IssuanceFault::InsufficientSignatures`] if too few of that
    ///   epoch's issuers signed.
    /// - [`IssuanceFault::ConflictingCertificate`] if a certificate of
    ///   either kind with a different amount is already held for the
    ///   account.
    pub fn add_pq_issuance(
        &mut self,
        certificate: &PqIssuanceCertificate,
    ) -> Result<(), ArxiaError> {
        let rules = self
            .roster
            .as_ref()
            .and_then(|roster| roster.pq_of_epoch(certificate.epoch()))
            .ok_or(ArxiaError::Issuance {
                fault: IssuanceFault::UnknownEpoch {
                    epoch: certificate.epoch(),
                },
            })?;
        certificate.verify(&rules.issuers, rules.issuer_threshold)?;
        let account = certificate.account();
        let held = self
            .pq_certificates
            .get(&account)
            .map(|held| held.0)
            .or_else(|| {
                self.certificates
                    .get(&account)
                    .map(IssuanceCertificate::amount)
            });
        if let Some(amount) = held {
            if amount != certificate.amount() {
                return Err(ArxiaError::Issuance {
                    fault: IssuanceFault::ConflictingCertificate,
                });
            }
            if self.pq_certificates.contains_key(&account) {
                return Ok(());
            }
        }
        let body = self.bodies.then(|| certificate.clone());
        self.pq_certificates
            .insert(account, (certificate.amount(), body));
        Ok(())
    }

    /// Whether the post-quantum cutoff lets `block` through: always,
    /// unless the roster in force has set the cutoff. Then the block's
    /// account must be **covered**: its chain here starts with an `Open`
    /// of zero balance or one certified by a post-quantum issuance
    /// certificate, or one of its blocks is a hybrid checkpoint (settled
    /// under a post-quantum roster, with both signatures counted).
    /// `block` itself counts as the start of its chain if this ledger
    /// holds nothing of the account yet.
    pub fn covered(&self, block: &Block) -> bool {
        if !self.roster.as_ref().is_some_and(WitnessRoster::cutoff) {
            return true;
        }
        if self.covered_origins.contains(&block.account) {
            return true;
        }
        let chain = self.chains.get(&block.account);
        let first = chain.and_then(|chain| chain.first()).unwrap_or(block);
        if let BlockType::Open { initial_balance } = &first.block_type {
            if *initial_balance == 0 || self.pq_certificates.contains_key(&first.account) {
                return true;
            }
        }
        self.hybrid_checkpoint(&block.account).is_some()
    }

    /// The latest block of `account` held here that is a hybrid
    /// checkpoint: settled, and final under a post-quantum roster of this
    /// ledger's chain with both signatures of each confirmation counted.
    pub fn hybrid_checkpoint(&self, account: &str) -> Option<&Block> {
        self.roster.as_ref()?;
        self.chains.get(account)?.iter().rev().find(|block| {
            self.settlements
                .get(&block.hash)
                .is_some_and(|settled| settled.hybrid)
                || self
                    .batch_settlements
                    .get(&block.hash)
                    .and_then(|(header, _)| self.batches.get(header))
                    .is_some_and(|held| held.pq)
        })
    }

    /// Read-only access to the running total supply (sum of every
    /// accepted Open's `initial_balance`).
    pub fn total_supply(&self) -> u64 {
        self.total_supply
    }

    /// Add a block to the ledger, after verifying its Ed25519 signature
    /// and recomputed Blake3 hash AND its position in the per-account
    /// chain (HIGH-003).
    ///
    /// The chain-continuity check enforces incrementally what
    /// [`crate::validation::verify_chain_integrity`] enforces post-hoc:
    ///
    /// - On an empty chain (genesis): the block MUST be
    ///   [`BlockType::Open`], MUST have `nonce == 1`, and MUST have
    ///   an empty `previous` field. Otherwise
    ///   [`ArxiaError::NonceGap`] (for the nonce mismatch) or
    ///   [`ArxiaError::InvalidGenesis`] (for the variant / previous).
    /// - On a non-empty chain: the block MUST have
    ///   `nonce == last.nonce + 1` (otherwise
    ///   [`ArxiaError::NonceGap`]) and `previous == last.hash`
    ///   (otherwise [`ArxiaError::HashChainBroken`]).
    ///
    /// The check fires BEFORE the chain is mutated, so a rejected
    /// block leaves the per-account chain exactly as it was. Pinned
    /// by `test_add_block_chain_state_unchanged_on_rejection`.
    ///
    /// # Errors
    ///
    /// In addition to the [`verify_block`] errors:
    /// - [`ArxiaError::HashMismatch`] if the stored hash does not match.
    /// - [`ArxiaError::SignatureInvalid`] if the signature does not verify
    ///   against the account public key.
    /// - [`ArxiaError::InvalidKey`] if the account hex is not a valid
    ///   Ed25519 public key.
    ///
    /// the chain-continuity check may also return:
    /// - [`ArxiaError::NonceGap`] — `nonce` is not the expected value.
    /// - [`ArxiaError::HashChainBroken`] — `previous` does not match
    ///   the last block's hash.
    /// - [`ArxiaError::InvalidGenesis`] — the first block of an account
    ///   is not a valid OPEN with `previous == ""`.
    pub fn add_block(&mut self, block: Block) -> Result<(), ArxiaError> {
        verify_block(&block)?;

        // A block the witnesses settled can start an account's chain
        // in this ledger, or carry it forward over blocks this ledger
        // never saw. The witnesses replayed what precedes it; their
        // confirmations stand for that history, and the balance the
        // block states is taken as the starting balance.
        if block.nonce > 1 && self.is_settled(&block.hash) {
            let last_held = self
                .chains
                .get(&block.account)
                .and_then(|chain| chain.last())
                .map(|held| held.nonce);
            let starts = match last_held {
                None => true,
                Some(last) => block.nonce > last.saturating_add(1),
            };
            if starts {
                return self.start_from_settled(block);
            }
        }

        // Open blocks must not push the cumulative supply past the
        // protocol-wide ceiling. See module docstring (Global supply
        // ceiling). Checked here, before any chain mutation, so a
        // rejected Open leaves `total_supply` untouched.
        if let BlockType::Open { initial_balance } = &block.block_type {
            let projected = self.total_supply.checked_add(*initial_balance).ok_or(
                ArxiaError::SupplyCapExceeded {
                    requested: u64::MAX,
                    max: arxia_core::TOTAL_SUPPLY_MICRO_ARX,
                },
            )?;
            if projected > arxia_core::TOTAL_SUPPLY_MICRO_ARX {
                return Err(ArxiaError::SupplyCapExceeded {
                    requested: projected,
                    max: arxia_core::TOTAL_SUPPLY_MICRO_ARX,
                });
            }
            // Under an issuance policy, a balance exists only if the
            // issuers certified this account for this exact amount.
            if self.issuance.is_some() && *initial_balance > 0 {
                let certified = self
                    .pq_certificates
                    .get(&block.account)
                    .map(|held| held.0)
                    .or_else(|| {
                        self.certificates
                            .get(&block.account)
                            .map(IssuanceCertificate::amount)
                    })
                    .ok_or(ArxiaError::Issuance {
                        fault: IssuanceFault::MissingCertificate,
                    })?;
                if certified != *initial_balance {
                    return Err(ArxiaError::Issuance {
                        fault: IssuanceFault::AmountMismatch {
                            certified,
                            opened: *initial_balance,
                        },
                    });
                }
            }
        }

        // Receive blocks must reference an accepted Send block whose
        // destination matches this account and which has not already
        // been consumed elsewhere in the lattice. See module docstring.
        // The cited Send's `amount` is the ONLY authority on how much a
        // Receive may credit — captured here for the conservation check.
        let mut credited_amount: u64 = 0;
        if let BlockType::Receive { source_hash } = &block.block_type {
            // Order matters. `consumed_sends` is checked first because a
            // consumed Send is evicted from `send_index` below: without
            // this ordering a replayed Receive would surface as
            // `UnknownSourceSend` and become indistinguishable from a
            // phantom one. Membership in `consumed_sends` is itself proof
            // the Send was real, since nothing enters that set without
            // having passed the lookup.
            if self.consumed_sends.contains(&id32(source_hash)) {
                return Err(ArxiaError::DuplicateReceive {
                    source_hash: source_hash.clone(),
                });
            }
            match self.send_index.get(&id32(source_hash)) {
                Some(send_info) => {
                    if send_info.destination != id32(&block.account) {
                        return Err(ArxiaError::WrongDestination);
                    }
                    // A SEND in the frozen part of an account that
                    // equivocated can no longer be received, unless
                    // the witnesses settled it.
                    if !self.is_settled(source_hash) {
                        self.check_not_frozen(&hex::encode(send_info.account), send_info.nonce)?;
                    }
                    credited_amount = send_info.amount;
                }
                None => {
                    // The funding block is not held. The RECEIVE is
                    // accepted only if a verified reserve certificate
                    // names exactly this block: the witnesses that
                    // confirmed it replayed the funding.
                    let certified = self
                        .reserves
                        .get(&block.account)
                        .filter(|certificate| certificate.blocks().2.hash == block.hash)
                        .ok_or_else(|| ArxiaError::UnknownSourceSend {
                            source_hash: source_hash.clone(),
                        })?;
                    credited_amount = certified.amount();
                }
            }
        }

        // Nothing new is accepted from an account at or after the
        // position where it signed two blocks, except a block the
        // witnesses settled.
        if !self.is_settled(&block.hash) {
            self.check_not_frozen(&block.account, block.nonce)?;
        }

        let chain = self.chains.entry(block.account.clone()).or_default();

        // Balances are derived from chain history, never taken from the
        // block's self-declared `balance` field. `verify_block` proves a
        // block is well-formed and signed; it says nothing about
        // economics, and a peer signs its own blocks.
        let prior_balance = chain.last().map(|b| b.balance).unwrap_or(0);
        let is_genesis = chain.last().is_none();

        // HIGH-003: incremental chain-continuity check.
        // Mirrors `verify_chain_integrity` but per-block, so the ledger
        // never accepts orphan blocks or parallel history within one
        // chain.
        if let Some(last) = chain.last() {
            let expected_nonce = last.nonce + 1;
            if block.nonce != expected_nonce {
                return Err(ArxiaError::NonceGap {
                    index: chain.len(),
                    expected: expected_nonce,
                    got: block.nonce,
                });
            }
            if block.previous != last.hash {
                return Err(ArxiaError::HashChainBroken(chain.len()));
            }
        } else {
            // Genesis block requirements.
            if block.nonce != 1 {
                return Err(ArxiaError::NonceGap {
                    index: 0,
                    expected: 1,
                    got: block.nonce,
                });
            }
            if !matches!(block.block_type, BlockType::Open { .. }) {
                return Err(ArxiaError::InvalidGenesis {
                    rule: GenesisRule::FirstBlockMustBeOpen,
                });
            }
            if !block.previous.is_empty() {
                return Err(ArxiaError::InvalidGenesis {
                    rule: GenesisRule::PreviousMustBeEmpty,
                });
            }
        }

        // Value-conservation check. Every accepted block must leave a
        // balance that follows from the account's prior balance and the
        // block's own operation. This runs after the continuity checks,
        // so nonce/hash-chain errors still take precedence, and before
        // any index mutation, so a rejected block leaves ledger state
        // untouched.
        match &block.block_type {
            BlockType::Open { initial_balance } => {
                if !is_genesis {
                    return Err(ArxiaError::OpenNotGenesis {
                        account: block.account.clone(),
                    });
                }
                if block.balance != *initial_balance {
                    return Err(ArxiaError::BalanceMismatch {
                        account: block.account.clone(),
                        expected: *initial_balance,
                        got: block.balance,
                    });
                }
            }
            BlockType::Send { amount, .. } => {
                if prior_balance < *amount {
                    return Err(ArxiaError::InsufficientBalance {
                        available: prior_balance,
                        required: *amount,
                    });
                }
                let expected = prior_balance - *amount;
                if block.balance != expected {
                    return Err(ArxiaError::BalanceMismatch {
                        account: block.account.clone(),
                        expected,
                        got: block.balance,
                    });
                }
            }
            BlockType::Receive { .. } => {
                let expected = prior_balance.checked_add(credited_amount).ok_or(
                    ArxiaError::BalanceOverflow {
                        current: prior_balance,
                        incoming: credited_amount,
                    },
                )?;
                if block.balance != expected {
                    return Err(ArxiaError::BalanceMismatch {
                        account: block.account.clone(),
                        expected,
                        got: block.balance,
                    });
                }
            }
            BlockType::Revoke { .. } => {
                if block.balance != prior_balance {
                    return Err(ArxiaError::BalanceMismatch {
                        account: block.account.clone(),
                        expected: prior_balance,
                        got: block.balance,
                    });
                }
            }
        }

        // Maintain the cross-chain indices. Both inserts happen after
        // every other check has passed, so a rejected block never
        // pollutes them.
        match &block.block_type {
            BlockType::Send {
                destination,
                amount,
            } => {
                self.send_index.insert(
                    id32(&block.hash),
                    SendInfo {
                        destination: id32(destination),
                        amount: *amount,
                        account: id32(&block.account),
                        nonce: block.nonce,
                    },
                );
            }
            BlockType::Receive { source_hash } => {
                // A Send funds exactly one Receive, so once consumed its
                // entry can never be read again: `consumed_sends` alone
                // answers every later question about it. Dropping the
                // `send_index` entry releases the destination string and
                // amount that would otherwise be retained for the life of
                // the ledger.
                self.send_index.remove(&id32(source_hash));
                self.consumed_sends.insert(id32(source_hash));
            }
            BlockType::Open { initial_balance } => {
                // The cap check at the top of this function already
                // proved this addition cannot overflow nor exceed
                // TOTAL_SUPPLY_MICRO_ARX. `checked_add` here is
                // belt-and-braces.
                self.total_supply = self
                    .total_supply
                    .checked_add(*initial_balance)
                    .expect("total_supply addition pre-validated by cap check above");
            }
            BlockType::Revoke { .. } => {}
        }

        chain.push(block);
        Ok(())
    }

    /// Take `block`, which is settled, as the first block this ledger
    /// holds for its account. Earlier blocks of that account held here,
    /// if any, are dropped: the settled block supersedes them.
    fn start_from_settled(&mut self, block: Block) -> Result<(), ArxiaError> {
        match &block.block_type {
            BlockType::Open { .. } => {
                return Err(ArxiaError::OpenNotGenesis {
                    account: block.account.clone(),
                });
            }
            BlockType::Send {
                destination,
                amount,
            } => {
                if !self.consumed_sends.contains(&id32(&block.hash)) {
                    self.send_index.insert(
                        id32(&block.hash),
                        SendInfo {
                            destination: id32(destination),
                            amount: *amount,
                            account: id32(&block.account),
                            nonce: block.nonce,
                        },
                    );
                }
            }
            BlockType::Receive { source_hash } => {
                self.send_index.remove(&id32(source_hash));
                self.consumed_sends.insert(id32(source_hash));
            }
            BlockType::Revoke { .. } => {}
        }
        self.chains.insert(block.account.clone(), vec![block]);
        Ok(())
    }

    /// The block held for `account` at position `nonce`, if any. A
    /// chain may start at a settled block rather than at position 1,
    /// so positions are not vector indices.
    pub fn block_at(&self, account: &str, nonce: u64) -> Option<&Block> {
        let chain = self.chains.get(account)?;
        let first = chain.first()?.nonce;
        let index = usize::try_from(nonce.checked_sub(first)?).ok()?;
        chain.get(index)
    }

    /// Whether `block` lies before the first block held for its
    /// account: the ledger started that chain at a later, settled
    /// block, which supersedes it.
    pub fn covers(&self, block: &Block) -> bool {
        self.chains
            .get(&block.account)
            .and_then(|chain| chain.first())
            .is_some_and(|first| block.nonce < first.nonce)
    }

    /// The block with this hash, if the ledger holds it.
    pub fn find_block(&self, hash: &str) -> Option<&Block> {
        self.chains
            .values()
            .flatten()
            .find(|block| block.hash == hash)
    }

    /// Get the chain for a specific account.
    pub fn get_chain(&self, account: &str) -> Option<&Vec<Block>> {
        self.chains.get(account)
    }
}

impl Default for Ledger {
    fn default() -> Self {
        Self::new()
    }
}

/// Writes the fields of a ledger snapshot (see [`Ledger::snapshot`]).
struct SnapshotWriter(Vec<u8>);

impl SnapshotWriter {
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }
    fn len(&mut self, value: usize) {
        self.0.extend_from_slice(&(value as u32).to_be_bytes());
    }
    fn bytes(&mut self, value: &[u8]) {
        self.len(value.len());
        self.0.extend_from_slice(value);
    }
    fn id(&mut self, value: &[u8; 32]) {
        self.0.extend_from_slice(value);
    }
}

/// Reads what [`SnapshotWriter`] wrote. Every read fails rather than
/// running past the end.
struct SnapshotReader<'a>(&'a [u8]);

impl<'a> SnapshotReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ArxiaError> {
        if self.0.len() < n {
            return Err(snapshot_invalid());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u64(&mut self) -> Result<u64, ArxiaError> {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(bytes))
    }
    fn len(&mut self) -> Result<usize, ArxiaError> {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(self.take(4)?);
        let len = u32::from_be_bytes(bytes) as usize;
        // No count or length can exceed what is left to read.
        if len > self.0.len() {
            return Err(snapshot_invalid());
        }
        Ok(len)
    }
    fn bytes(&mut self) -> Result<&'a [u8], ArxiaError> {
        let len = self.len()?;
        self.take(len)
    }
    fn string(&mut self) -> Result<String, ArxiaError> {
        core::str::from_utf8(self.bytes()?)
            .map(ToString::to_string)
            .map_err(|_| snapshot_invalid())
    }
    fn id(&mut self) -> Result<[u8; 32], ArxiaError> {
        let mut id = [0u8; 32];
        id.copy_from_slice(self.take(32)?);
        Ok(id)
    }
    fn flag(&mut self) -> Result<bool, ArxiaError> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(snapshot_invalid()),
        }
    }
}

fn snapshot_invalid() -> ArxiaError {
    ArxiaError::Storage {
        fault: arxia_core::StorageFault::RecordUndecodable,
    }
}

const SNAPSHOT_FORMAT: u8 = 1;

impl Ledger {
    /// Encode what this ledger holds, for [`Ledger::restore_snapshot`].
    ///
    /// Only a ledger that keeps its bodies on storage
    /// ([`Ledger::keep_bodies`]) is encoded: the snapshot carries what
    /// such a ledger holds in memory, which is bounded by its accounts
    /// once it is pruned. The issuance policy and the witness roster are
    /// not in it: they come from the wallet's configuration. Returns
    /// `None` for a ledger that keeps its bodies.
    ///
    /// The snapshot is not signed: whoever stores it must authenticate
    /// it (see [`crate::DurableWallet::checkpoint`]).
    pub fn snapshot(&self) -> Option<Vec<u8>> {
        if self.bodies {
            return None;
        }
        let mut w = SnapshotWriter(Vec::new());
        w.0.push(SNAPSHOT_FORMAT);
        w.u64(self.total_supply);
        w.len(self.chains.len());
        for (account, chain) in &self.chains {
            w.bytes(account.as_bytes());
            w.len(chain.len());
            for block in chain {
                w.bytes(&crate::serialization::to_compact_bytes(block).ok()?);
            }
        }
        w.len(self.send_index.len());
        for (hash, info) in &self.send_index {
            w.id(hash);
            w.id(&info.destination);
            w.u64(info.amount);
            w.id(&info.account);
            w.u64(info.nonce);
        }
        w.len(self.consumed_sends.len());
        for hash in &self.consumed_sends {
            w.id(hash);
        }
        w.len(self.certificates.len());
        for (account, certificate) in &self.certificates {
            w.bytes(account.as_bytes());
            w.bytes(&certificate.to_bytes());
        }
        w.len(self.pq_certificates.len());
        for (account, (amount, _)) in &self.pq_certificates {
            w.bytes(account.as_bytes());
            w.u64(*amount);
        }
        w.len(self.equivocations.len());
        for (account, proof) in &self.equivocations {
            w.bytes(account.as_bytes());
            w.bytes(&proof.to_bytes().ok()?);
        }
        w.len(self.reserves.len());
        for (account, certificate) in &self.reserves {
            w.bytes(account.as_bytes());
            let records = certificate.to_records().ok()?;
            w.len(records.len());
            for record in &records {
                w.bytes(record);
            }
        }
        w.len(self.owner_freezes.len());
        for (account, nonce) in &self.owner_freezes {
            w.bytes(account.as_bytes());
            w.u64(*nonce);
        }
        w.len(self.settlements.len());
        for (hash, settled) in &self.settlements {
            w.bytes(hash.as_bytes());
            w.0.push(u8::from(settled.hybrid));
        }
        w.len(self.batches.len());
        for (hash, held) in &self.batches {
            w.id(hash);
            w.bytes(&held.header.to_bytes());
            w.0.push(u8::from(held.pq));
        }
        w.len(self.batch_settlements.len());
        for (hash, (header, proof)) in &self.batch_settlements {
            w.bytes(hash.as_bytes());
            w.id(header);
            w.bytes(&proof.to_bytes());
        }
        w.len(self.covered_origins.len());
        for account in &self.covered_origins {
            w.bytes(account.as_bytes());
        }
        Some(w.0)
    }

    /// Take back the state [`Ledger::snapshot`] encoded, into a ledger
    /// that has only its configuration (issuance policy and roster)
    /// set. The ledger then keeps its bodies on storage.
    ///
    /// Nothing in the snapshot is verified again: it must come from this
    /// device, authenticated. The ledger is left as it was if it does
    /// not decode.
    ///
    /// # Errors
    ///
    /// [`arxia_core::StorageFault::RecordUndecodable`] if `bytes` is
    /// not a snapshot of this format.
    pub fn restore_snapshot(&mut self, bytes: &[u8]) -> Result<(), ArxiaError> {
        let mut r = SnapshotReader(bytes);
        if r.take(1)?[0] != SNAPSHOT_FORMAT {
            return Err(snapshot_invalid());
        }
        let total_supply = r.u64()?;
        let mut chains = BTreeMap::new();
        for _ in 0..r.len()? {
            let account = r.string()?;
            let count = r.len()?;
            let mut chain = Vec::with_capacity(count);
            for _ in 0..count {
                chain.push(
                    crate::serialization::from_compact_bytes(r.bytes()?)
                        .map_err(|_| snapshot_invalid())?,
                );
            }
            chains.insert(account, chain);
        }
        let mut send_index = BTreeMap::new();
        for _ in 0..r.len()? {
            let hash = r.id()?;
            let info = SendInfo {
                destination: r.id()?,
                amount: r.u64()?,
                account: r.id()?,
                nonce: r.u64()?,
            };
            send_index.insert(hash, info);
        }
        let mut consumed_sends = BTreeSet::new();
        for _ in 0..r.len()? {
            consumed_sends.insert(r.id()?);
        }
        let mut certificates = BTreeMap::new();
        for _ in 0..r.len()? {
            let account = r.string()?;
            let certificate =
                IssuanceCertificate::from_bytes(r.bytes()?).map_err(|_| snapshot_invalid())?;
            certificates.insert(account, certificate);
        }
        let mut pq_certificates = BTreeMap::new();
        for _ in 0..r.len()? {
            let account = r.string()?;
            pq_certificates.insert(account, (r.u64()?, None));
        }
        let mut equivocations = BTreeMap::new();
        for _ in 0..r.len()? {
            let account = r.string()?;
            let proof =
                EquivocationProof::from_bytes(r.bytes()?).map_err(|_| snapshot_invalid())?;
            equivocations.insert(account, proof);
        }
        let mut reserves = BTreeMap::new();
        for _ in 0..r.len()? {
            let account = r.string()?;
            let count = r.len()?;
            let mut records = Vec::with_capacity(count);
            for _ in 0..count {
                records.push(r.bytes()?.to_vec());
            }
            let certificate =
                ReserveCertificate::from_records(&records).map_err(|_| snapshot_invalid())?;
            reserves.insert(account, certificate);
        }
        let mut owner_freezes = BTreeMap::new();
        for _ in 0..r.len()? {
            let account = r.string()?;
            owner_freezes.insert(account, r.u64()?);
        }
        let mut settlements = BTreeMap::new();
        for _ in 0..r.len()? {
            let hash = r.string()?;
            let hybrid = r.flag()?;
            settlements.insert(
                hash,
                Settled {
                    confirmations: Vec::new(),
                    hybrid,
                },
            );
        }
        let mut batches = BTreeMap::new();
        for _ in 0..r.len()? {
            let hash = r.id()?;
            let header = BatchHeader::from_bytes(r.bytes()?).map_err(|_| snapshot_invalid())?;
            let pq = r.flag()?;
            batches.insert(
                hash,
                HeldBatch {
                    header,
                    pq,
                    certificate: None,
                },
            );
        }
        let mut batch_settlements = BTreeMap::new();
        for _ in 0..r.len()? {
            let hash = r.string()?;
            let header = r.id()?;
            let proof = InclusionProof::from_bytes(r.bytes()?).map_err(|_| snapshot_invalid())?;
            batch_settlements.insert(hash, (header, proof));
        }
        let mut covered_origins = BTreeSet::new();
        for _ in 0..r.len()? {
            covered_origins.insert(r.string()?);
        }
        if !r.0.is_empty() {
            return Err(snapshot_invalid());
        }
        self.total_supply = total_supply;
        self.chains = chains;
        self.send_index = send_index;
        self.consumed_sends = consumed_sends;
        self.certificates = certificates;
        self.pq_certificates = pq_certificates;
        self.equivocations = equivocations;
        self.reserves = reserves;
        self.owner_freezes = owner_freezes;
        self.settlements = settlements;
        self.batches = batches;
        self.batch_settlements = batch_settlements;
        self.covered_origins = covered_origins;
        self.bodies = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{AccountChain, VectorClock};

    #[test]
    fn test_add_block_accepts_signed_block() {
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let block = alice.open(1_000_000, &mut vc).unwrap();
        assert!(ledger.add_block(block).is_ok());
        assert!(ledger.get_chain(alice.id()).is_some());
    }

    #[test]
    fn test_add_block_rejects_tampered_hash() {
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let mut block = alice.open(1_000_000, &mut vc).unwrap();
        block.hash = "0".repeat(64);
        let result = ledger.add_block(block);
        assert!(matches!(result, Err(ArxiaError::HashMismatch)));
        assert!(ledger.get_chain(alice.id()).is_none());
    }

    #[test]
    fn test_add_block_rejects_tampered_signature() {
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let mut block = alice.open(1_000_000, &mut vc).unwrap();
        block.signature[0] ^= 0xFF;
        let result = ledger.add_block(block);
        assert!(
            matches!(result, Err(ArxiaError::SignatureInvalid { .. })),
            "expected SignatureInvalid, got {:?}",
            result
        );
        assert!(ledger.get_chain(alice.id()).is_none());
    }

    #[test]
    fn test_add_block_rejects_wrong_signer() {
        // Block signed by Alice's key but with Bob's pubkey recorded as account.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let bob = AccountChain::new();
        let mut block = alice.open(1_000_000, &mut vc).unwrap();
        block.account = bob.id().to_string();
        // The hash now no longer matches the account field baked into the
        // Blake3 input, so verify_block catches it on HashMismatch first.
        let result = ledger.add_block(block);
        assert!(
            matches!(
                result,
                Err(ArxiaError::HashMismatch)
                    | Err(ArxiaError::SignatureInvalid { .. })
                    | Err(ArxiaError::InvalidKey { .. })
            ),
            "expected verification failure, got {:?}",
            result
        );
        assert!(ledger.get_chain(bob.id()).is_none());
    }

    #[test]
    fn test_add_block_rejects_zero_signature() {
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let mut block = alice.open(1_000_000, &mut vc).unwrap();
        block.signature = vec![0u8; 64];
        let result = ledger.add_block(block);
        assert!(matches!(result, Err(ArxiaError::SignatureInvalid { .. })));
        assert!(ledger.get_chain(alice.id()).is_none());
    }

    // ========================================================================
    // Adversarial tests for HIGH-003 (ledger chain-continuity)
    //
    // `Ledger::add_block` must enforce per-block chain continuity:
    //   - genesis: nonce==1, OPEN variant, previous==""
    //   - subsequent: nonce==last.nonce+1, previous==last.hash
    // Mirrors `verify_chain_integrity` but per-block. Without these
    // checks, the ledger accepts orphan blocks and parallel history
    // within a single account chain.
    // ========================================================================

    use crate::block::BlockType;
    use ed25519_dalek::Signer;

    /// Forge a block with arbitrary `previous` while keeping the
    /// signature / hash valid (so `verify_block` passes — the
    /// adversarial scenario is "attacker holds the signing key and
    /// produces a block whose `previous` doesn't extend the
    /// honest chain").
    fn forge_block_with_previous(
        alice: &AccountChain,
        previous: String,
        nonce: u64,
        balance: u64,
        block_type: BlockType,
    ) -> Block {
        let timestamp = arxia_core::now_millis();
        let hash = Block::compute_hash(
            alice.id(),
            &previous,
            &block_type,
            balance,
            nonce,
            timestamp,
        )
        .expect("test helper: canonical BlockType always serializes");
        let hash_bytes = hex::decode(&hash).expect("test helper: blake3 hex always decodes");
        let signature = alice.signing_key().sign(&hash_bytes);
        Block {
            account: alice.id().to_string(),
            previous,
            block_type,
            balance,
            nonce,
            timestamp,
            hash,
            signature: signature.to_bytes().to_vec(),
        }
    }

    #[test]
    fn test_add_block_rejects_nonce_gap() {
        // Chain has [open@1, send@2]. Attacker submits a block at
        // nonce=5 (gap of 2 missing). Ledger must reject with
        // NonceGap and leave the chain unchanged.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let bob = AccountChain::new();
        let open = alice.open(1_000_000, &mut vc).unwrap();
        let send2 = alice.send(bob.id(), 100, &mut vc).unwrap();
        ledger.add_block(open).unwrap();
        ledger.add_block(send2.clone()).unwrap();

        // Forge a block at nonce=5 with valid signature/hash but
        // wrong nonce (the chain has length 2; expected next nonce
        // is 3).
        let forged = forge_block_with_previous(
            &alice,
            send2.hash.clone(),
            5,
            alice.balance - 100,
            BlockType::Send {
                destination: bob.id().to_string(),
                amount: 100,
            },
        );
        let result = ledger.add_block(forged);
        assert!(
            matches!(
                result,
                Err(ArxiaError::NonceGap {
                    expected: 3,
                    got: 5,
                    ..
                })
            ),
            "expected NonceGap{{expected:3, got:5}}, got {:?}",
            result
        );
        assert_eq!(
            ledger.get_chain(alice.id()).unwrap().len(),
            2,
            "chain must not have grown"
        );
    }

    #[test]
    fn test_add_block_rejects_prev_mismatch() {
        // Chain has [open@1, send@2]. Attacker forges a block at
        // nonce=3 with valid hash/signature but wrong `previous`
        // (not equal to send@2.hash). Ledger must reject with
        // HashChainBroken.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let bob = AccountChain::new();
        let open = alice.open(1_000_000, &mut vc).unwrap();
        let send2 = alice.send(bob.id(), 100, &mut vc).unwrap();
        ledger.add_block(open).unwrap();
        ledger.add_block(send2.clone()).unwrap();

        let wrong_prev = "ab".repeat(32); // 64 hex chars, not send2.hash
        assert_ne!(wrong_prev, send2.hash);

        let forged = forge_block_with_previous(
            &alice,
            wrong_prev,
            3,
            alice.balance - 50,
            BlockType::Send {
                destination: bob.id().to_string(),
                amount: 50,
            },
        );
        let result = ledger.add_block(forged);
        assert!(
            matches!(result, Err(ArxiaError::HashChainBroken(2))),
            "expected HashChainBroken(2), got {:?}",
            result
        );
        assert_eq!(ledger.get_chain(alice.id()).unwrap().len(), 2);
    }

    #[test]
    fn test_add_block_rejects_duplicate_nonce_with_different_hash() {
        // Chain has [open@1, send@2]. Attacker tries to add a SECOND
        // block also at nonce=2 (a forked SEND with a different
        // destination, hence different hash). Strict monotonicity
        // catches this as NonceGap (expected=3, got=2).
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let bob = AccountChain::new();
        let carol = AccountChain::new();
        let open = alice.open(1_000_000, &mut vc).unwrap();
        let send_bob = alice.send(bob.id(), 100, &mut vc).unwrap();
        ledger.add_block(open.clone()).unwrap();
        ledger.add_block(send_bob.clone()).unwrap();

        // Rewind alice's local state and produce a competing SEND to
        // carol (also nonce=2, previous=open.hash, different hash).
        alice.chain.pop();
        alice.balance += 100;
        alice.nonce -= 1;
        alice.consumed_sources.clear();
        let send_carol = alice.send(carol.id(), 100, &mut vc).unwrap();
        assert_eq!(send_carol.nonce, send_bob.nonce);
        assert_ne!(send_carol.hash, send_bob.hash);

        let result = ledger.add_block(send_carol);
        assert!(
            matches!(
                result,
                Err(ArxiaError::NonceGap {
                    expected: 3,
                    got: 2,
                    ..
                })
            ),
            "expected NonceGap{{expected:3, got:2}}, got {:?}",
            result
        );
        assert_eq!(ledger.get_chain(alice.id()).unwrap().len(), 2);
    }

    #[test]
    fn test_add_block_rejects_genesis_with_send_block() {
        // Empty chain + first block is a SEND (not OPEN). Must reject
        // with InvalidGenesis. The nonce check fires AFTER the
        // OPEN-variant check would normally catch this — but the
        // check order is `nonce-then-variant`, so a SEND with
        // nonce=1 fails on the variant check.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let bob = AccountChain::new();
        // Build alice with [open, send], then take just the SEND
        // and feed it to a fresh ledger as if it were the first block.
        alice.open(1_000_000, &mut vc).unwrap();
        let send2 = alice.send(bob.id(), 100, &mut vc).unwrap();
        // Forge a "send" block with nonce=1 and previous="" so the
        // nonce / previous parts pass; the variant check should
        // catch it.
        let forged_send_genesis = forge_block_with_previous(
            &AccountChain::new(), // throw-away alice for forging context
            String::new(),
            1,
            send2.balance,
            BlockType::Send {
                destination: bob.id().to_string(),
                amount: 100,
            },
        );
        let result = ledger.add_block(forged_send_genesis);
        assert!(
            matches!(result, Err(ArxiaError::InvalidGenesis { .. })),
            "expected InvalidGenesis (variant check), got {:?}",
            result
        );
    }

    #[test]
    fn test_add_block_rejects_genesis_with_nonce_other_than_1() {
        // Empty chain + OPEN block but nonce=5. Must reject with
        // NonceGap (expected=1, got=5) — the nonce check fires before
        // the variant check.
        let mut ledger = Ledger::new();
        let alice = AccountChain::new();
        let forged_high_nonce_open = forge_block_with_previous(
            &alice,
            String::new(),
            5,
            1_000_000,
            BlockType::Open {
                initial_balance: 1_000_000,
            },
        );
        let result = ledger.add_block(forged_high_nonce_open);
        assert!(
            matches!(
                result,
                Err(ArxiaError::NonceGap {
                    expected: 1,
                    got: 5,
                    ..
                })
            ),
            "expected NonceGap{{expected:1, got:5}}, got {:?}",
            result
        );
    }

    #[test]
    fn test_add_block_accepts_valid_chain_extension() {
        // Regression guard: the happy path (open@1 → send@2 → send@3)
        // continues to work after the new checks land.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let bob = AccountChain::new();
        let open = alice.open(1_000_000, &mut vc).unwrap();
        let send2 = alice.send(bob.id(), 100, &mut vc).unwrap();
        let send3 = alice.send(bob.id(), 200, &mut vc).unwrap();
        ledger.add_block(open).expect("genesis ok");
        ledger.add_block(send2).expect("send@2 ok");
        ledger.add_block(send3).expect("send@3 ok");
        assert_eq!(ledger.get_chain(alice.id()).unwrap().len(), 3);
    }

    // ========================================================================
    // Adversarial tests for the Receive referential-integrity check.
    //
    // `Ledger::add_block` must enforce that every accepted `Receive`
    // block points at a real `Send` whose destination matches the
    // receiver and which has not already been credited. Without these
    // checks, a signed `Receive` citing a fabricated source_hash mints
    // balance from nothing.
    // ========================================================================

    #[test]
    fn test_add_block_accepts_legitimate_send_then_receive() {
        // Happy path : alice opens, alice sends to bob, bob opens,
        // bob receives. Each block accepted in order. Pin against
        // any future regression that would over-tighten the new
        // referential check and reject legitimate flows.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let mut bob = AccountChain::new();

        let alice_open = alice.open(1_000_000, &mut vc).unwrap();
        let bob_open = bob.open(0, &mut vc).unwrap();
        let alice_send = alice.send(bob.id(), 100_000, &mut vc).unwrap();
        let bob_receive = bob.receive(&alice_send, &mut vc).unwrap();

        ledger.add_block(alice_open).expect("alice open");
        ledger.add_block(bob_open).expect("bob open");
        ledger.add_block(alice_send).expect("alice send");
        ledger.add_block(bob_receive).expect("bob receive");

        assert_eq!(ledger.get_chain(alice.id()).unwrap().len(), 2);
        assert_eq!(ledger.get_chain(bob.id()).unwrap().len(), 2);
    }

    #[test]
    fn test_add_block_rejects_phantom_receive_no_matching_send() {
        // Bob opens his chain, then signs a Receive whose source_hash
        // is a fabricated 64-hex string corresponding to no real Send
        // anywhere in the lattice. Pre-fix this was accepted ; post-fix
        // the ledger rejects with UnknownSourceSend.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut bob = AccountChain::new();
        let bob_open = bob.open(0, &mut vc).unwrap();
        ledger.add_block(bob_open.clone()).unwrap();

        let phantom_source = "ff".repeat(32);
        let phantom_receive = forge_block_with_previous(
            &bob,
            bob_open.hash.clone(),
            2,
            1_000_000, // balance the attacker hopes to mint
            BlockType::Receive {
                source_hash: phantom_source.clone(),
            },
        );

        let result = ledger.add_block(phantom_receive);
        assert!(
            matches!(
                result,
                Err(ArxiaError::UnknownSourceSend { ref source_hash })
                    if source_hash == &phantom_source
            ),
            "expected UnknownSourceSend, got {:?}",
            result
        );
        // Bob's chain stays at length 1 (just the open).
        assert_eq!(ledger.get_chain(bob.id()).unwrap().len(), 1);
    }

    #[test]
    fn test_add_block_rejects_receive_with_wrong_destination() {
        // Alice sends to Bob ; Carol forges a Receive citing the
        // Send's hash. The Send's destination is Bob, not Carol —
        // post-fix the ledger rejects with WrongDestination.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let bob = AccountChain::new();
        let mut carol = AccountChain::new();

        let alice_open = alice.open(1_000_000, &mut vc).unwrap();
        let carol_open = carol.open(0, &mut vc).unwrap();
        let alice_send_to_bob = alice.send(bob.id(), 100_000, &mut vc).unwrap();
        ledger.add_block(alice_open).unwrap();
        ledger.add_block(carol_open.clone()).unwrap();
        ledger.add_block(alice_send_to_bob.clone()).unwrap();

        // Carol forges a Receive with Alice's Send hash. The destination
        // recorded in the Send is Bob's pubkey ; Carol's pubkey doesn't
        // match.
        let stolen_receive = forge_block_with_previous(
            &carol,
            carol_open.hash.clone(),
            2,
            100_000,
            BlockType::Receive {
                source_hash: alice_send_to_bob.hash.clone(),
            },
        );

        let result = ledger.add_block(stolen_receive);
        assert!(
            matches!(result, Err(ArxiaError::WrongDestination)),
            "expected WrongDestination, got {:?}",
            result
        );
        // Carol's chain stays at length 1 ; the legitimate Send was
        // already credited and is still in the index awaiting Bob.
        assert_eq!(ledger.get_chain(carol.id()).unwrap().len(), 1);
    }

    #[test]
    fn test_add_block_rejects_double_receive_across_chains() {
        // Alice sends to Bob, Bob receives (legitimate). A second
        // chain (Eve, who happens to also have Bob's pubkey would
        // be impossible, so we forge a Receive on Bob's chain
        // again — same source_hash, different nonce). Post-fix the
        // ledger's cross-chain `consumed_sends` set rejects with
        // DuplicateReceive.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let mut bob = AccountChain::new();

        let alice_open = alice.open(1_000_000, &mut vc).unwrap();
        let bob_open = bob.open(0, &mut vc).unwrap();
        let alice_send = alice.send(bob.id(), 100_000, &mut vc).unwrap();
        let bob_receive = bob.receive(&alice_send, &mut vc).unwrap();
        ledger.add_block(alice_open).unwrap();
        ledger.add_block(bob_open).unwrap();
        ledger.add_block(alice_send.clone()).unwrap();
        ledger.add_block(bob_receive.clone()).unwrap();

        // Forge a SECOND Receive on Bob's chain with the same
        // source_hash but a fabricated nonce / previous to bypass
        // chain continuity. (The cross-chain consumed_sends check
        // fires before chain continuity, so we use forge to give
        // it a syntactically valid block.)
        let double_receive = forge_block_with_previous(
            &bob,
            bob_receive.hash.clone(),
            3,
            bob.balance + 100_000,
            BlockType::Receive {
                source_hash: alice_send.hash.clone(),
            },
        );

        let result = ledger.add_block(double_receive);
        assert!(
            matches!(
                result,
                Err(ArxiaError::DuplicateReceive { ref source_hash })
                    if source_hash == &alice_send.hash
            ),
            "expected DuplicateReceive, got {:?}",
            result
        );
        // Bob's chain stays at length 2.
        assert_eq!(ledger.get_chain(bob.id()).unwrap().len(), 2);
    }

    // ========================================================================
    // Adversarial tests for the global supply accumulator.
    //
    // `Ledger::add_block` must refuse any `Open` whose `initial_balance`
    // would push the cumulative supply above
    // `arxia_core::TOTAL_SUPPLY_MICRO_ARX`. Send and Receive must NOT
    // affect the running total (they are conservation-preserving).
    // ========================================================================

    #[test]
    fn test_add_block_open_increments_total_supply() {
        // Each accepted Open adds its initial_balance to the running
        // total. Pin the accumulator's incremental behaviour.
        let mut ledger = Ledger::new();
        assert_eq!(ledger.total_supply(), 0);
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let mut bob = AccountChain::new();
        let alice_open = alice.open(1_000_000, &mut vc).unwrap();
        let bob_open = bob.open(2_500_000, &mut vc).unwrap();
        ledger.add_block(alice_open).unwrap();
        assert_eq!(ledger.total_supply(), 1_000_000);
        ledger.add_block(bob_open).unwrap();
        assert_eq!(ledger.total_supply(), 3_500_000);
    }

    #[test]
    fn test_add_block_send_and_receive_leave_total_supply_unchanged() {
        // Send and Receive are conservation-preserving (Alice
        // -amount, Bob +amount nets to zero). Only Open mints.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let mut bob = AccountChain::new();
        let alice_open = alice.open(1_000_000, &mut vc).unwrap();
        let bob_open = bob.open(0, &mut vc).unwrap();
        let send = alice.send(bob.id(), 100_000, &mut vc).unwrap();
        let recv = bob.receive(&send, &mut vc).unwrap();
        ledger.add_block(alice_open).unwrap();
        ledger.add_block(bob_open).unwrap();
        let supply_before = ledger.total_supply();
        ledger.add_block(send).unwrap();
        ledger.add_block(recv).unwrap();
        assert_eq!(
            ledger.total_supply(),
            supply_before,
            "send + receive must not change total supply"
        );
    }

    #[test]
    fn test_add_block_accepts_open_at_exact_supply_ceiling() {
        // Boundary : the very last Open whose initial_balance brings
        // the running total to exactly TOTAL_SUPPLY_MICRO_ARX must
        // be accepted (=, not <).
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        // Open 10 chains at the per-account cap ; 10 × cap = total
        // supply exactly.
        for _ in 0..10 {
            let mut acct = AccountChain::new();
            let open = acct
                .open(arxia_core::MAX_INITIAL_BALANCE_PER_ACCOUNT, &mut vc)
                .unwrap();
            ledger.add_block(open).expect("each open at cap is fine");
        }
        assert_eq!(ledger.total_supply(), arxia_core::TOTAL_SUPPLY_MICRO_ARX);
    }

    #[test]
    fn test_add_block_rejects_open_that_would_exceed_supply_ceiling() {
        // Open the protocol to its full capacity, then attempt one
        // more Open. The eleventh Open must be rejected with
        // SupplyCapExceeded against the global ceiling.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        for _ in 0..10 {
            let mut acct = AccountChain::new();
            let open = acct
                .open(arxia_core::MAX_INITIAL_BALANCE_PER_ACCOUNT, &mut vc)
                .unwrap();
            ledger.add_block(open).unwrap();
        }
        let mut overflow_acct = AccountChain::new();
        let overflow_open = overflow_acct.open(1, &mut vc).unwrap();
        let result = ledger.add_block(overflow_open);
        assert!(
            matches!(
                result,
                Err(ArxiaError::SupplyCapExceeded { requested, max })
                    if requested == arxia_core::TOTAL_SUPPLY_MICRO_ARX + 1
                        && max == arxia_core::TOTAL_SUPPLY_MICRO_ARX
            ),
            "expected SupplyCapExceeded against TOTAL_SUPPLY ceiling, got {:?}",
            result
        );
        // Total supply is unchanged after the rejected Open.
        assert_eq!(ledger.total_supply(), arxia_core::TOTAL_SUPPLY_MICRO_ARX);
    }

    #[test]
    fn test_add_block_chain_state_unchanged_on_rejection() {
        // Pin the no-state-mutation invariant: a rejected block leaves
        // the per-account chain bit-identical to the pre-call state.
        let mut ledger = Ledger::new();
        let mut vc = VectorClock::new();
        let mut alice = AccountChain::new();
        let bob = AccountChain::new();
        let open = alice.open(1_000_000, &mut vc).unwrap();
        let send2 = alice.send(bob.id(), 100, &mut vc).unwrap();
        ledger.add_block(open).unwrap();
        ledger.add_block(send2.clone()).unwrap();

        let chain_before: Vec<Block> = ledger.get_chain(alice.id()).unwrap().clone();
        let chain_len_before = chain_before.len();
        let last_hash_before = chain_before.last().unwrap().hash.clone();

        // Try several pathological inputs.
        let _ = ledger.add_block(forge_block_with_previous(
            &alice,
            "00".repeat(32),
            3,
            alice.balance - 50,
            BlockType::Send {
                destination: bob.id().to_string(),
                amount: 50,
            },
        )); // HashChainBroken — wrong prev

        let _ = ledger.add_block(forge_block_with_previous(
            &alice,
            send2.hash.clone(),
            99,
            alice.balance - 50,
            BlockType::Send {
                destination: bob.id().to_string(),
                amount: 50,
            },
        )); // NonceGap — wrong nonce

        let chain_after = ledger.get_chain(alice.id()).unwrap();
        assert_eq!(chain_after.len(), chain_len_before);
        assert_eq!(chain_after.last().unwrap().hash, last_hash_before);
    }
}
