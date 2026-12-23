//! Witness confirmations and how a receiver counts them.
//!
//! A witness is a node that keeps a ledger and signs a confirmation
//! for a block only when its own ledger accepts it: [`Witness`]. This
//! module also holds the roster of recognised witnesses, the signed
//! confirmation, the count that decides whether a block is final,
//! and [`receive_final`], which credits only final payments.
//!
//! [`assess`] counts the weight of the roster witnesses that confirmed
//! exactly this block. A block is final when that weight is more than
//! two thirds of the roster total. Two quorums of more than two thirds
//! share more than one third of the weight, so two conflicting blocks
//! cannot both become final while witnesses holding more than one
//! third of the weight follow the rules.
//!
//! A confirmation counts only if it names this block, comes from a
//! roster witness other than the block's own account, verifies, and is
//! the first from that witness. Anything else is ignored rather than
//! fatal.

use alloc::collections::BTreeMap;
#[allow(unused_imports)]
use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::block::Block;
use crate::durable::DurableWallet;
use crate::issuance::IssuanceCertificate;
use crate::validation::verify_block;
use arxia_core::{ArxiaError, WitnessFault};
use arxia_storage::StorageBackend;
use ed25519_dalek::SigningKey;

/// Domain prefix of the message a witness signs.
pub const WITNESS_CONFIRMATION_DOMAIN: &[u8] = b"arxia-witness-confirmation-v1";

/// Encoded length of the Ed25519 part of a [`WitnessConfirmation`].
pub const CONFIRMATION_LEN: usize = 32 + 32 + 64;

/// ML-DSA context of the post-quantum half of a hybrid confirmation.
pub const WITNESS_CONFIRMATION_PQ_CONTEXT: &[u8] = b"arxia-witness-confirmation-pq-v1";

/// Encoded length of a hybrid confirmation: the Ed25519 part, then the
/// ML-DSA-44 signature.
pub const HYBRID_CONFIRMATION_LEN: usize = CONFIRMATION_LEN + arxia_crypto::ml_dsa::SIGNATURE_LEN;

fn fault(fault: WitnessFault) -> ArxiaError {
    ArxiaError::Witness { fault }
}

fn hash_bytes(block: &Block) -> Result<[u8; 32], ArxiaError> {
    let bytes = hex::decode(&block.hash).map_err(|_| fault(WitnessFault::Undecodable))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| fault(WitnessFault::Undecodable))
}

fn key_bytes(hex_key: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_key).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// The post-quantum rules of a version 2 roster epoch (see
/// [`crate::roster`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqRules {
    /// The epoch these rules belong to.
    pub epoch: u32,
    /// ML-DSA-44 public key of each witness, by its Ed25519 key. A
    /// confirmation counts only if its ML-DSA signature verifies under
    /// the key listed here as well.
    pub keys: BTreeMap<[u8; 32], Vec<u8>>,
    /// Ed25519 issuance certificates are refused.
    pub cutoff: bool,
    /// How many issuer keys must sign a post-quantum issuance certificate.
    pub issuer_threshold: u8,
    /// SLH-DSA public keys of the issuers.
    pub issuers: Vec<[u8; arxia_crypto::slh_dsa::PUBLIC_KEY_LEN]>,
}

/// The witnesses a receiver recognises, and the weight of each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessRoster {
    weights: BTreeMap<[u8; 32], u64>,
    total: u64,
    /// Post-quantum rules, for a version 2 epoch.
    pq: Option<PqRules>,
    /// The roster of the epoch before, while its overlap window runs.
    previous: Option<alloc::boxed::Box<WitnessRoster>>,
    /// Every earlier roster of the same chain, for checking what a
    /// device recorded in its own storage under an epoch now past.
    history: Vec<WitnessRoster>,
}

impl WitnessRoster {
    /// Build a roster from `(public key, weight)` pairs.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::RosterInvalid`] if the roster is empty, a
    /// weight is zero, a key is repeated, or the total overflows. Any
    /// error of [`arxia_crypto::validate_pubkey_strict`] for a key
    /// that is not a valid public key.
    pub fn new(witnesses: Vec<([u8; 32], u64)>) -> Result<Self, ArxiaError> {
        let invalid = || fault(WitnessFault::RosterInvalid);
        if witnesses.is_empty() {
            return Err(invalid());
        }
        let mut weights = BTreeMap::new();
        let mut total = 0u64;
        for (key, weight) in witnesses {
            arxia_crypto::validate_pubkey_strict(&key)?;
            if weight == 0 || weights.insert(key, weight).is_some() {
                return Err(invalid());
            }
            total = total.checked_add(weight).ok_or_else(invalid)?;
        }
        Ok(Self {
            weights,
            total,
            pq: None,
            previous: None,
            history: Vec::new(),
        })
    }

    /// This roster under the post-quantum rules of a version 2 epoch:
    /// a confirmation counts only if both its Ed25519 and its ML-DSA
    /// signature verify.
    pub fn with_pq(mut self, rules: PqRules) -> Self {
        self.pq = Some(rules);
        self
    }

    /// The post-quantum rules of this roster, if it is a version 2 epoch.
    pub fn pq(&self) -> Option<&PqRules> {
        self.pq.as_ref()
    }

    /// Whether Ed25519 issuance certificates are refused under this
    /// roster.
    pub fn cutoff(&self) -> bool {
        self.pq.as_ref().is_some_and(|pq| pq.cutoff)
    }

    /// The post-quantum rules of `epoch`: this roster's, the previous
    /// one's, or one from the history.
    pub fn pq_of_epoch(&self, epoch: u32) -> Option<&PqRules> {
        core::iter::once(self)
            .chain(self.previous.as_deref())
            .chain(self.history.iter())
            .filter_map(|roster| roster.pq.as_ref())
            .find(|pq| pq.epoch == epoch)
    }

    /// This roster, with `previous` still counting beside it: the
    /// roster of the epoch before, during the overlap window after a
    /// roster change. A block is final if more than two thirds of either
    /// roster confirmed it. The caller decides, from the roster
    /// certificates and the clock, whether the window is still open.
    /// Only one epoch back is kept: `previous`'s own predecessor is
    /// dropped.
    pub fn with_previous(mut self, mut previous: WitnessRoster) -> Self {
        previous.previous = None;
        previous.history.clear();
        self.previous = Some(alloc::boxed::Box::new(previous));
        self
    }

    /// This roster, with the rosters of every earlier epoch of the same
    /// certificate chain. They never count for new confirmations: they
    /// let a device reopen with settlements and reserves it recorded,
    /// when they were final, under an epoch that has since passed (see
    /// [`final_under_chain`]).
    pub fn with_history(mut self, history: Vec<WitnessRoster>) -> Self {
        self.history = history
            .into_iter()
            .map(|mut roster| {
                roster.previous = None;
                roster.history.clear();
                roster
            })
            .collect();
        self
    }

    /// The rosters of earlier epochs, oldest first.
    pub fn history(&self) -> &[WitnessRoster] {
        &self.history
    }

    /// The previous epoch's roster, if it still counts.
    pub fn previous(&self) -> Option<&WitnessRoster> {
        self.previous.as_deref()
    }

    /// Whether `key` is a witness of this roster or of the previous one
    /// while it still counts.
    pub fn recognises(&self, key: &[u8; 32]) -> bool {
        self.weights.contains_key(key)
            || self
                .previous
                .as_ref()
                .is_some_and(|previous| previous.weights.contains_key(key))
    }

    /// Weight of `key`, if it is a witness.
    pub fn weight_of(&self, key: &[u8; 32]) -> Option<u64> {
        self.weights.get(key).copied()
    }

    /// Sum of all weights.
    pub fn total_weight(&self) -> u64 {
        self.total
    }
}

/// A witness's signed statement that its ledger accepted a block.
///
/// Under a post-quantum roster (version 2 epoch) it is **hybrid**: it
/// also carries an ML-DSA-44 signature by the same witness over the
/// same witness key and block hash, with the context
/// [`WITNESS_CONFIRMATION_PQ_CONTEXT`], and it counts only if both
/// signatures verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessConfirmation {
    witness: [u8; 32],
    block_hash: [u8; 32],
    signature: [u8; 64],
    pq_signature: Option<Vec<u8>>,
}

impl WitnessConfirmation {
    fn message(witness: &[u8; 32], block_hash: &[u8; 32]) -> Vec<u8> {
        let mut message = Vec::with_capacity(WITNESS_CONFIRMATION_DOMAIN.len() + 64);
        message.extend_from_slice(WITNESS_CONFIRMATION_DOMAIN);
        message.extend_from_slice(witness);
        message.extend_from_slice(block_hash);
        message
    }

    /// Sign a confirmation of `block` with a witness key. The caller
    /// is a witness whose ledger has accepted the block.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::Undecodable`] if the block hash is not 32 bytes
    /// of hex.
    pub fn sign(key: &SigningKey, block: &Block) -> Result<Self, ArxiaError> {
        let witness = key.verifying_key().to_bytes();
        let block_hash = hash_bytes(block)?;
        let message = Self::message(&witness, &block_hash);
        Ok(Self {
            witness,
            block_hash,
            signature: arxia_crypto::sign(key, &message),
            pq_signature: None,
        })
    }

    /// Sign a hybrid confirmation of `block`: Ed25519 with `key` and
    /// ML-DSA-44 with the key made from `pq_seed`.
    ///
    /// # Errors
    ///
    /// As [`WitnessConfirmation::sign`].
    pub fn sign_hybrid(
        key: &SigningKey,
        pq_seed: &[u8; arxia_crypto::ml_dsa::SEED_LEN],
        block: &Block,
    ) -> Result<Self, ArxiaError> {
        let mut confirmation = Self::sign(key, block)?;
        let message = confirmation.pq_message();
        confirmation.pq_signature = Some(
            arxia_crypto::ml_dsa::sign(pq_seed, WITNESS_CONFIRMATION_PQ_CONTEXT, &message)
                .map_err(|_| fault(WitnessFault::Undecodable))?,
        );
        Ok(confirmation)
    }

    fn pq_message(&self) -> Vec<u8> {
        let mut message = Vec::with_capacity(64);
        message.extend_from_slice(&self.witness);
        message.extend_from_slice(&self.block_hash);
        message
    }

    /// As [`WitnessConfirmation::sign_hybrid`], with an ML-DSA key already
    /// expanded ([`arxia_crypto::ml_dsa::Signer`]).
    ///
    /// # Errors
    ///
    /// As [`WitnessConfirmation::sign`].
    pub fn sign_hybrid_with(
        key: &SigningKey,
        signer: &arxia_crypto::ml_dsa::Signer,
        block: &Block,
    ) -> Result<Self, ArxiaError> {
        let mut confirmation = Self::sign(key, block)?;
        let message = confirmation.pq_message();
        confirmation.pq_signature = Some(
            signer
                .sign(WITNESS_CONFIRMATION_PQ_CONTEXT, &message)
                .map_err(|_| fault(WitnessFault::Undecodable))?,
        );
        Ok(confirmation)
    }

    /// This confirmation without its ML-DSA half.
    pub fn without_pq(mut self) -> Self {
        self.pq_signature = None;
        self
    }

    /// The ML-DSA-44 signature, if this confirmation is hybrid.
    pub fn pq_signature(&self) -> Option<&[u8]> {
        self.pq_signature.as_deref()
    }

    /// This confirmation with `signature` as its ML-DSA-44 half. It is
    /// checked only when the confirmation is counted.
    pub fn with_pq_signature(mut self, signature: Vec<u8>) -> Self {
        self.pq_signature = Some(signature);
        self
    }

    /// Whether this confirmation counts under `pq`: its ML-DSA signature
    /// is present and verifies under the key `pq` lists for the witness.
    /// The Ed25519 half is checked by [`WitnessConfirmation::verifies`].
    pub fn pq_verifies(&self, pq: &PqRules) -> bool {
        let (Some(signature), Some(key)) = (&self.pq_signature, pq.keys.get(&self.witness)) else {
            return false;
        };
        arxia_crypto::ml_dsa::verify(
            key,
            WITNESS_CONFIRMATION_PQ_CONTEXT,
            &self.pq_message(),
            signature,
        )
        .is_ok()
    }

    /// Whether this confirmation's signatures verify as `roster` needs:
    /// Ed25519 always, and ML-DSA as well under a post-quantum roster.
    pub fn verifies_under(&self, roster: &WitnessRoster) -> bool {
        self.verifies() && roster.pq().is_none_or(|pq| self.pq_verifies(pq))
    }

    /// Public key of the witness.
    pub fn witness(&self) -> &[u8; 32] {
        &self.witness
    }

    /// Hash of the confirmed block.
    pub fn block_hash(&self) -> &[u8; 32] {
        &self.block_hash
    }

    /// Whether the signature verifies under the witness key.
    pub fn verifies(&self) -> bool {
        let message = Self::message(&self.witness, &self.block_hash);
        arxia_crypto::verify(&self.witness, &message, &self.signature).is_ok()
    }

    /// Encode the whole confirmation: [`WitnessConfirmation::to_bytes`],
    /// then the ML-DSA signature if it is hybrid. [`WitnessConfirmation::from_bytes`]
    /// reads either form.
    pub fn to_record(&self) -> Vec<u8> {
        let mut out = self.to_bytes().to_vec();
        if let Some(signature) = &self.pq_signature {
            out.extend_from_slice(signature);
        }
        out
    }

    /// Encode the Ed25519 part for transport: witness key, block hash,
    /// signature.
    pub fn to_bytes(&self) -> [u8; CONFIRMATION_LEN] {
        let mut bytes = [0u8; CONFIRMATION_LEN];
        bytes[..32].copy_from_slice(&self.witness);
        bytes[32..64].copy_from_slice(&self.block_hash);
        bytes[64..].copy_from_slice(&self.signature);
        bytes
    }

    /// Decode a confirmation.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::Undecodable`] if the length is neither
    /// [`CONFIRMATION_LEN`] nor [`HYBRID_CONFIRMATION_LEN`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ArxiaError> {
        let pq_signature = match bytes.len() {
            CONFIRMATION_LEN => None,
            HYBRID_CONFIRMATION_LEN => Some(bytes[CONFIRMATION_LEN..].to_vec()),
            _ => return Err(fault(WitnessFault::Undecodable)),
        };
        let bytes: &[u8; CONFIRMATION_LEN] = bytes[..CONFIRMATION_LEN]
            .try_into()
            .map_err(|_| fault(WitnessFault::Undecodable))?;
        let mut witness = [0u8; 32];
        let mut block_hash = [0u8; 32];
        let mut signature = [0u8; 64];
        witness.copy_from_slice(&bytes[..32]);
        block_hash.copy_from_slice(&bytes[32..64]);
        signature.copy_from_slice(&bytes[64..]);
        Ok(Self {
            witness,
            block_hash,
            signature,
            pq_signature,
        })
    }
}

/// How far a block is confirmed under a roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settlement {
    /// Weight of the roster witnesses that confirmed this block.
    pub confirmed_weight: u64,
    /// Total weight of the roster.
    pub total_weight: u64,
    /// Number of witnesses counted.
    pub witnesses: usize,
}

impl Settlement {
    /// Whether the confirmed weight is more than two thirds of the
    /// roster total.
    pub fn is_final(&self) -> bool {
        u128::from(self.confirmed_weight) * 3 > u128::from(self.total_weight) * 2
    }
}

/// The confirmations of `block` that [`assess`] counts under `roster`:
/// one per roster witness other than the block's own account, each
/// verified. This is the set worth keeping or passing on.
///
/// # Errors
///
/// As [`assess`].
pub fn counted(
    block: &Block,
    confirmations: &[WitnessConfirmation],
    roster: &WitnessRoster,
) -> Result<Vec<WitnessConfirmation>, ArxiaError> {
    verify_block(block)?;
    let block_hash = hash_bytes(block)?;
    let payer = key_bytes(&block.account);
    let mut kept: Vec<WitnessConfirmation> = Vec::new();
    for confirmation in confirmations {
        if confirmation.block_hash != block_hash
            || Some(confirmation.witness) == payer
            || kept.iter().any(|held| held.witness == confirmation.witness)
            || !roster.recognises(&confirmation.witness)
            || !(confirmation.verifies_under(roster)
                || roster
                    .previous()
                    .is_some_and(|previous| confirmation.verifies_under(previous)))
        {
            continue;
        }
        kept.push(confirmation.clone());
    }
    Ok(kept)
}

/// Whether `block` is final under `roster` now (see [`assess`]), or was
/// final under one of the earlier rosters of its chain
/// ([`WitnessRoster::with_history`]). This is for records a device
/// takes back from its own storage; a confirmation set that arrives
/// from elsewhere is judged by [`assess`] alone.
///
/// # Errors
///
/// As [`assess`].
pub fn final_under_chain(
    block: &Block,
    confirmations: &[WitnessConfirmation],
    roster: &WitnessRoster,
) -> Result<bool, ArxiaError> {
    if assess(block, confirmations, roster)?.is_final() {
        return Ok(true);
    }
    for earlier in roster.history() {
        if assess_one(block, confirmations, earlier)?.is_final() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `block` is a **hybrid checkpoint** under `roster`'s chain:
/// final under a post-quantum roster (the one in force, the previous one
/// or an earlier one), counting only confirmations whose Ed25519 and
/// ML-DSA signatures both verify.
///
/// A block that is not authentic is never one.
pub fn final_under_pq(
    block: &Block,
    confirmations: &[WitnessConfirmation],
    roster: &WitnessRoster,
) -> bool {
    core::iter::once(roster)
        .chain(roster.previous())
        .chain(roster.history().iter())
        .filter(|roster| roster.pq().is_some())
        .any(|roster| {
            assess_one(block, confirmations, roster).is_ok_and(|settlement| settlement.is_final())
        })
}

/// Count the confirmations of `block` under `roster`.
///
/// When the roster carries the previous epoch's roster (see
/// [`WitnessRoster::with_previous`]), the count under the current roster
/// is returned unless it is not final and the count under the previous
/// one is: then that one is returned, with the previous roster's total.
///
/// # Errors
///
/// Any error of [`verify_block`] if `block` itself is
/// not authentic. Confirmations never cause an error: the ones that do
/// not count are ignored.
pub fn assess(
    block: &Block,
    confirmations: &[WitnessConfirmation],
    roster: &WitnessRoster,
) -> Result<Settlement, ArxiaError> {
    let current = assess_one(block, confirmations, roster)?;
    if current.is_final() {
        return Ok(current);
    }
    match roster.previous() {
        Some(previous) => {
            let earlier = assess_one(block, confirmations, previous)?;
            Ok(if earlier.is_final() { earlier } else { current })
        }
        None => Ok(current),
    }
}

fn assess_one(
    block: &Block,
    confirmations: &[WitnessConfirmation],
    roster: &WitnessRoster,
) -> Result<Settlement, ArxiaError> {
    verify_block(block)?;
    let block_hash = hash_bytes(block)?;
    let payer = key_bytes(&block.account);

    let mut counted: Vec<[u8; 32]> = Vec::new();
    let mut confirmed_weight = 0u64;
    for confirmation in confirmations {
        if confirmation.block_hash != block_hash
            || Some(confirmation.witness) == payer
            || counted.contains(&confirmation.witness)
        {
            continue;
        }
        let Some(weight) = roster.weight_of(&confirmation.witness) else {
            continue;
        };
        if !confirmation.verifies_under(roster) {
            continue;
        }
        counted.push(confirmation.witness);
        confirmed_weight = confirmed_weight.saturating_add(weight);
    }
    Ok(Settlement {
        confirmed_weight,
        total_weight: roster.total_weight(),
        witnesses: counted.len(),
    })
}

/// A node that confirms blocks its own ledger accepts.
pub struct Witness<S: StorageBackend> {
    wallet: DurableWallet<S>,
    key: SigningKey,
    pq_seed: [u8; arxia_crypto::ml_dsa::SEED_LEN],
    pq_signer: Option<arxia_crypto::ml_dsa::Signer>,
}

/// Key-derivation context of a witness's ML-DSA-44 key, derived from its
/// wallet seed (see [`pq_seed`]).
pub const WITNESS_PQ_KEY_CONTEXT: &str = "arxia witness ML-DSA-44 key v1";

/// The ML-DSA-44 seed of the witness whose wallet seed is `seed`: BLAKE3
/// key derivation with the context [`WITNESS_PQ_KEY_CONTEXT`]. A witness
/// keeps no second secret; its ML-DSA key is named in the roster
/// certificate next to its Ed25519 key.
pub fn pq_seed(seed: &[u8; 32]) -> [u8; arxia_crypto::ml_dsa::SEED_LEN] {
    blake3::derive_key(WITNESS_PQ_KEY_CONTEXT, seed)
}

impl<S: StorageBackend> Witness<S> {
    /// Run a witness on top of a durable wallet. The witness signs
    /// with the wallet's account key, and its ledger is the wallet's.
    pub fn new(wallet: DurableWallet<S>) -> Self {
        let seed = wallet.wallet().seed();
        let key = SigningKey::from_bytes(&seed);
        let pq_seed = pq_seed(&seed);
        Self {
            wallet,
            key,
            pq_seed,
            pq_signer: None,
        }
    }

    /// This witness, signing its ML-DSA halves with `signer`, kept expanded
    /// instead of expanding the key for every confirmation.
    ///
    /// `signer` must be made from this witness's own ML-DSA seed
    /// (`Signer::new(&pq_seed(&seed))`). It is not checked here: checking
    /// would expand the key a second time, which is what a device with a
    /// small heap makes the signer early to avoid. A signer for another key
    /// makes ML-DSA halves that no roster counts.
    pub fn with_pq_signer(mut self, signer: arxia_crypto::ml_dsa::Signer) -> Self {
        self.pq_signer = Some(signer);
        self
    }

    /// The witness's ML-DSA-44 public key, to be named in a version 2
    /// roster certificate.
    pub fn pq_public_key(&self) -> Vec<u8> {
        arxia_crypto::ml_dsa::public_key(&self.pq_seed)
    }

    /// Public key of the witness.
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// The witness's wallet, whose ledger is the witness's.
    pub fn wallet(&self) -> &DurableWallet<S> {
        &self.wallet
    }

    /// The witness's wallet, to take in what its ledger learns (sync,
    /// proofs, batches) outside a confirmation.
    pub fn wallet_mut(&mut self) -> &mut DurableWallet<S> {
        &mut self.wallet
    }

    /// Give the wallet back, for example to restart the witness.
    pub fn into_wallet(self) -> DurableWallet<S> {
        self.wallet
    }

    /// Accept an issuance certificate, as
    /// [`DurableWallet::ingest_issuance`].
    ///
    /// # Errors
    ///
    /// As [`DurableWallet::ingest_issuance`].
    pub fn ingest_issuance(&mut self, certificate: &IssuanceCertificate) -> Result<(), ArxiaError> {
        self.wallet.ingest_issuance(certificate)
    }

    /// Accept the blocks that lead up to a payment, as
    /// [`DurableWallet::ingest_all`].
    ///
    /// # Errors
    ///
    /// As [`DurableWallet::ingest_all`].
    pub fn ingest_all(&mut self, blocks: &[Block]) -> Result<(), ArxiaError> {
        self.wallet.ingest_all(blocks)
    }

    /// Take in a bundle, as [`DurableWallet::ingest_bundle`]: its
    /// certificates and history under the ledger rules. Returns the
    /// payment and the confirmations it carried, without confirming
    /// anything.
    ///
    /// # Errors
    ///
    /// As [`DurableWallet::ingest_bundle`].
    pub fn ingest_bundle(
        &mut self,
        frames: &[crate::bundle::Frame],
    ) -> Result<(Block, Vec<WitnessConfirmation>), ArxiaError> {
        self.wallet.ingest_bundle(frames)
    }

    /// Confirm `block`, if this witness's ledger accepts it.
    ///
    /// The block is stored before the confirmation is signed.
    /// Confirming a block already held returns the same confirmation
    /// again.
    ///
    /// # Errors
    ///
    /// - [`ArxiaError::NonceConflict`] if the ledger holds a different
    ///   block at that account position.
    /// - Any other error of [`DurableWallet::ingest`]: the block is
    ///   not authentic, not in sequence, not funded.
    /// - [`arxia_core::IssuanceFault::NotCovered`] after the
    ///   post-quantum cutoff, for a block of an account issued under
    ///   Ed25519 that no hybrid checkpoint covers (see
    ///   [`crate::Ledger::covered`]).
    ///
    /// Under a post-quantum roster the confirmation is hybrid.
    pub fn confirm(&mut self, block: &Block) -> Result<WitnessConfirmation, ArxiaError> {
        let ledger = self.wallet.wallet().ledger();
        if !ledger.covered(block) {
            return Err(ArxiaError::Issuance {
                fault: arxia_core::IssuanceFault::NotCovered,
            });
        }
        let hybrid = ledger.witness_roster().is_some_and(|r| r.pq().is_some());
        self.wallet.ingest(block)?;
        if hybrid {
            match &self.pq_signer {
                Some(signer) => WitnessConfirmation::sign_hybrid_with(&self.key, signer, block),
                None => WitnessConfirmation::sign_hybrid(&self.key, &self.pq_seed, block),
            }
        } else {
            WitnessConfirmation::sign(&self.key, block)
        }
    }
}

/// Credit a payment only if it is final under `roster`.
///
/// # Errors
///
/// - [`WitnessFault::NotFinal`] if the confirmed weight is not more
///   than two thirds of the roster total. The wallet is untouched.
/// - Any error of [`assess`] or [`DurableWallet::receive`].
pub fn receive_final<S: StorageBackend>(
    wallet: &mut DurableWallet<S>,
    send_block: &Block,
    confirmations: &[WitnessConfirmation],
    roster: &WitnessRoster,
) -> Result<Block, ArxiaError> {
    let settlement = assess(send_block, confirmations, roster)?;
    if !settlement.is_final() {
        return Err(fault(WitnessFault::NotFinal {
            confirmed: settlement.confirmed_weight,
            total: settlement.total_weight,
        }));
    }
    // Keep the confirmations with the block, so that the payment stays
    // acceptable, and can be shown to be final, if the payer is later
    // found to have signed another block for the same position.
    // Recorded before the block is taken in: a settled block is accepted
    // without the history that precedes it.
    if wallet.wallet().ledger().witness_roster().is_some() {
        wallet.ingest_settlement(send_block, confirmations)?;
    }
    wallet.receive(send_block)
}
