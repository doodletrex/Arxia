//! Bundles: what one device hands to another.
//!
//! A payment travels as a sequence of small frames: the issuance
//! certificates and the blocks the receiver needs to replay the
//! funding, then the payment block itself. Witness confirmations
//! travel the same way.
//!
//! # Frame format
//!
//! `[1B tag][1B payload length][payload]`
//!
//! | tag | payload |
//! |---|---|
//! | 1 | issuance certificate ([`IssuanceCertificate::to_bytes`]) |
//! | 2 | block, 193-byte compact form: history to replay |
//! | 3 | block, 193-byte compact form: the payment being made |
//! | 4 | witness confirmation, 128 bytes |
//! | 5 | block of a reserve certificate: funding, opening, reserve, in that order |
//! | 6 | block of an equivocation proof; the two blocks of a pair follow each other |
//! | 7 | chunk of the ML-DSA half of the hybrid confirmation just before it |
//! | 8 | chunk of a post-quantum issuance certificate ([`PqIssuanceCertificate::to_bytes`]) |
//! | 9 | chunk of a batch reference: the header hash of a certified batch, then the inclusion proof of the block just before it ([`crate::anchor`]) |
//!
//! # Post-quantum items in chunks
//!
//! An ML-DSA-44 signature (2,420 bytes) and an SLH-DSA issuance
//! certificate (about 16 KB) don't fit one frame, so they travel as runs
//! of chunk frames, each still within one radio packet. A chunk's
//! payload is a sequence number (0, 1, 2, ...) and up to
//! [`CHUNK_LEN`] bytes. A run starts at sequence 0 and ends at the
//! first frame that does not continue it.
//!
//! - A run of tag 7 follows the tag 4 frame of a hybrid confirmation.
//!   Joined, it is the witness key (32), the block hash (32), and the
//!   ML-DSA signature, and the key and hash must be the confirmation's:
//!   2,484 bytes in 11 frames.
//! - A run of tag 8 is one post-quantum issuance certificate.
//! - A run of tag 9 is one batch reference: in place of a settled
//!   block's confirmations (about 7.9 KB under a post-quantum roster),
//!   the batch that holds it and the path from its leaf to the root
//!   (a few hundred bytes). The receiver must hold the batch
//!   certificate; one certificate serves every account in the batch.
//!
//! A reserve certificate takes three frames of tag 5; its
//! confirmations travel as frames of tag 4 like any other. An
//! equivocation proof takes two frames of tag 6.
//!
//! The largest frame is [`MAX_FRAME_LEN`] bytes, below the LoRa MTU,
//! so each frame fits one radio packet. A bundle is the concatenation
//! of its frames; frames carry no ordering information beyond their
//! position.
//!
//! # Trust
//!
//! Decoding checks shape only. Every item is verified when it is
//! ingested: certificates against the issuance policy, blocks under
//! the ledger rules, confirmations against the witness roster.

use crate::anchor::InclusionProof;
use crate::block::{Block, BlockType};
use crate::durable::DurableWallet;
use crate::equivocation::EquivocationProof;
use crate::issuance::{IssuanceCertificate, PqIssuanceCertificate};
use crate::reserve::ReserveCertificate;
use crate::serialization::{from_compact_bytes, to_compact_bytes};
use crate::witness::{counted, WitnessConfirmation};
#[allow(unused_imports)]
use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use arxia_core::{ArxiaError, BundleFault, WitnessFault};
use arxia_storage::StorageBackend;

/// Where a bundle's heavy items come from: a ledger that keeps the bodies
/// ([`crate::Ledger::keep_bodies`]), or a durable wallet that reads them
/// from its storage.
pub trait Bodies {
    /// The confirmations that settled the block with this hash; empty if
    /// it is not settled by confirmations.
    fn confirmations(&self, block_hash: &str) -> Vec<WitnessConfirmation>;
    /// The post-quantum issuance certificate of `account`, if one opened it.
    fn pq_issuance(&self, account: &str) -> Option<PqIssuanceCertificate>;
    /// Every post-quantum issuance certificate held.
    fn pq_issuances(&self) -> Vec<PqIssuanceCertificate>;
    /// The block with this hash, also one no longer in memory.
    fn block(&self, hash: &str) -> Option<Block>;
}

impl Bodies for crate::Ledger {
    fn confirmations(&self, block_hash: &str) -> Vec<WitnessConfirmation> {
        self.settlement_for(block_hash).unwrap_or_default().to_vec()
    }
    fn pq_issuance(&self, account: &str) -> Option<PqIssuanceCertificate> {
        self.pq_issuance_for(account).cloned()
    }
    fn pq_issuances(&self) -> Vec<PqIssuanceCertificate> {
        crate::Ledger::pq_issuances(self).cloned().collect()
    }
    fn block(&self, hash: &str) -> Option<Block> {
        self.find_block(hash).cloned()
    }
}

/// Largest encoded frame: tag, length, and an issuance certificate
/// with three signatures.
pub const MAX_FRAME_LEN: usize = 2 + 236;

// A frame must fit one radio packet.
const _: () = assert!(MAX_FRAME_LEN <= arxia_core::constants::LORA_MTU);

const TAG_ISSUANCE: u8 = 1;
const TAG_BLOCK: u8 = 2;
const TAG_PAYMENT: u8 = 3;
const TAG_CONFIRMATION: u8 = 4;
const TAG_RESERVE_BLOCK: u8 = 5;
const TAG_EQUIVOCATION_BLOCK: u8 = 6;
const TAG_PQ_SIGNATURE_CHUNK: u8 = 7;
const TAG_PQ_ISSUANCE_CHUNK: u8 = 8;
const TAG_BATCH_REFERENCE_CHUNK: u8 = 9;

/// Largest piece of a post-quantum item in one chunk frame: a frame,
/// less its tag, length and sequence number.
pub const CHUNK_LEN: usize = MAX_FRAME_LEN - 3;

/// Encode `data` as a run of chunk frames with `tag`.
fn chunks(tag: u8, data: &[u8]) -> Result<Vec<u8>, ArxiaError> {
    if data.is_empty() || data.len() > 256 * CHUNK_LEN {
        return Err(fault(BundleFault::TooLong));
    }
    let mut out = Vec::with_capacity(data.len() + data.len() / CHUNK_LEN * 3 + 3);
    for (sequence, part) in data.chunks(CHUNK_LEN).enumerate() {
        out.push(tag);
        // Bounded by CHUNK_LEN + 1 < 256 and by the 256-chunk check above.
        out.push((part.len() + 1) as u8);
        out.push(sequence as u8);
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// Read the run of chunk frames with `tag` at the start of `bytes`, if
/// one starts there. Returns the joined data and the bytes taken.
fn read_chunks(tag: u8, bytes: &[u8]) -> Result<Option<(Vec<u8>, usize)>, ArxiaError> {
    let mut data = Vec::new();
    let mut taken = 0;
    let mut expected = 0u16;
    while let [t, length, rest @ ..] = &bytes[taken..] {
        let length = usize::from(*length);
        if *t != tag || length < 2 {
            break;
        }
        let payload = rest.get(..length).ok_or(fault(BundleFault::Truncated))?;
        if u16::from(payload[0]) != expected {
            break;
        }
        data.extend_from_slice(&payload[1..]);
        taken += 2 + length;
        expected += 1;
        if expected == 256 {
            break;
        }
    }
    Ok((taken > 0).then_some((data, taken)))
}

fn fault(fault: BundleFault) -> ArxiaError {
    ArxiaError::Bundle { fault }
}

/// One item of a bundle.
#[derive(Debug, Clone)]
pub enum Frame {
    /// An issuance certificate.
    Issuance(IssuanceCertificate),
    /// A post-quantum issuance certificate (a run of chunk frames).
    PqIssuance(PqIssuanceCertificate),
    /// A block of the history the receiver replays.
    Block(Block),
    /// The payment block.
    Payment(Block),
    /// A witness confirmation.
    Confirmation(WitnessConfirmation),
    /// One of the three blocks of a reserve certificate.
    ReserveBlock(Block),
    /// One of the two blocks of an equivocation proof.
    EquivocationBlock(Block),
    /// The certified batch that holds a block, and the block's inclusion
    /// proof (a run of chunk frames): it stands for that block's
    /// confirmations.
    BatchReference {
        /// Header hash of the batch.
        header: [u8; 32],
        /// Path from the block's leaf to the batch root.
        proof: InclusionProof,
    },
}

impl Frame {
    /// Encode one frame.
    ///
    /// # Errors
    ///
    /// Any error of [`to_compact_bytes`]; [`BundleFault::TooLong`] if
    /// the payload does not fit a frame.
    ///
    /// A hybrid confirmation is its tag 4 frame followed by the chunks
    /// of its ML-DSA half; a post-quantum issuance certificate is a run
    /// of chunks.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ArxiaError> {
        match self {
            Self::PqIssuance(certificate) => {
                return chunks(TAG_PQ_ISSUANCE_CHUNK, &certificate.to_bytes());
            }
            Self::BatchReference { header, proof } => {
                let mut data = header.to_vec();
                data.extend_from_slice(&proof.to_bytes());
                return chunks(TAG_BATCH_REFERENCE_CHUNK, &data);
            }
            Self::Confirmation(confirmation) => {
                if let Some(signature) = confirmation.pq_signature() {
                    let mut out =
                        Self::Confirmation(confirmation.clone().without_pq()).to_bytes()?;
                    let mut half = Vec::with_capacity(64 + signature.len());
                    half.extend_from_slice(confirmation.witness());
                    half.extend_from_slice(confirmation.block_hash());
                    half.extend_from_slice(signature);
                    out.extend(chunks(TAG_PQ_SIGNATURE_CHUNK, &half)?);
                    return Ok(out);
                }
            }
            _ => {}
        }
        let (tag, payload) = match self {
            Self::PqIssuance(_) | Self::BatchReference { .. } => {
                return Err(fault(BundleFault::TooLong))
            }
            Self::Issuance(certificate) => (TAG_ISSUANCE, certificate.to_bytes()),
            Self::Block(block) => (TAG_BLOCK, to_compact_bytes(block)?),
            Self::Payment(block) => (TAG_PAYMENT, to_compact_bytes(block)?),
            Self::ReserveBlock(block) => (TAG_RESERVE_BLOCK, to_compact_bytes(block)?),
            Self::EquivocationBlock(block) => (TAG_EQUIVOCATION_BLOCK, to_compact_bytes(block)?),
            Self::Confirmation(confirmation) => {
                (TAG_CONFIRMATION, confirmation.to_bytes().to_vec())
            }
        };
        let length = u8::try_from(payload.len()).map_err(|_| fault(BundleFault::TooLong))?;
        if payload.len() + 2 > MAX_FRAME_LEN {
            return Err(fault(BundleFault::TooLong));
        }
        let mut bytes = Vec::with_capacity(payload.len() + 2);
        bytes.push(tag);
        bytes.push(length);
        bytes.extend_from_slice(&payload);
        Ok(bytes)
    }

    /// Decode the frame at the start of `bytes`. Returns the frame and
    /// the number of bytes it took.
    ///
    /// # Errors
    ///
    /// - [`BundleFault::Truncated`] if `bytes` ends inside a frame.
    /// - [`BundleFault::UnknownTag`] for a tag this version does not
    ///   know.
    /// - [`BundleFault::Payload`] if the payload does not decode.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), ArxiaError> {
        let [tag, length, rest @ ..] = bytes else {
            return Err(fault(BundleFault::Truncated));
        };
        let bad_payload = |_| fault(BundleFault::Payload);
        if *tag == TAG_PQ_ISSUANCE_CHUNK {
            let (data, taken) =
                read_chunks(TAG_PQ_ISSUANCE_CHUNK, bytes)?.ok_or(fault(BundleFault::Payload))?;
            let certificate = PqIssuanceCertificate::from_bytes(&data).map_err(bad_payload)?;
            return Ok((Self::PqIssuance(certificate), taken));
        }
        if *tag == TAG_BATCH_REFERENCE_CHUNK {
            let (data, taken) = read_chunks(TAG_BATCH_REFERENCE_CHUNK, bytes)?
                .ok_or(fault(BundleFault::Payload))?;
            if data.len() < 32 {
                return Err(fault(BundleFault::Payload));
            }
            let mut header = [0u8; 32];
            header.copy_from_slice(&data[..32]);
            let proof =
                InclusionProof::from_bytes(&data[32..]).map_err(|_| fault(BundleFault::Payload))?;
            return Ok((Self::BatchReference { header, proof }, taken));
        }
        if *tag == TAG_PQ_SIGNATURE_CHUNK {
            // A run of ML-DSA chunks with no confirmation before it.
            return Err(fault(BundleFault::Payload));
        }
        let length = usize::from(*length);
        let payload = rest.get(..length).ok_or(fault(BundleFault::Truncated))?;
        let frame = match *tag {
            TAG_ISSUANCE => {
                Self::Issuance(IssuanceCertificate::from_bytes(payload).map_err(bad_payload)?)
            }
            TAG_BLOCK => Self::Block(from_compact_bytes(payload).map_err(bad_payload)?),
            TAG_PAYMENT => Self::Payment(from_compact_bytes(payload).map_err(bad_payload)?),
            TAG_RESERVE_BLOCK => {
                Self::ReserveBlock(from_compact_bytes(payload).map_err(bad_payload)?)
            }
            TAG_EQUIVOCATION_BLOCK => {
                Self::EquivocationBlock(from_compact_bytes(payload).map_err(bad_payload)?)
            }
            TAG_CONFIRMATION => {
                Self::Confirmation(WitnessConfirmation::from_bytes(payload).map_err(bad_payload)?)
            }
            _ => return Err(fault(BundleFault::UnknownTag)),
        };
        let taken = length + 2;
        if let Self::Confirmation(confirmation) = &frame {
            if let Some((half, run)) = read_chunks(TAG_PQ_SIGNATURE_CHUNK, &bytes[taken..])? {
                if half.len() != 64 + arxia_crypto::ml_dsa::SIGNATURE_LEN
                    || half[..32] != confirmation.witness()[..]
                    || half[32..64] != confirmation.block_hash()[..]
                {
                    return Err(fault(BundleFault::Payload));
                }
                let hybrid = confirmation.clone().with_pq_signature(half[64..].to_vec());
                return Ok((Self::Confirmation(hybrid), taken + run));
            }
        }
        Ok((frame, taken))
    }
}

/// Encode frames one after another.
///
/// # Errors
///
/// As [`Frame::to_bytes`].
pub fn encode(frames: &[Frame]) -> Result<Vec<u8>, ArxiaError> {
    let mut bytes = Vec::new();
    for frame in frames {
        bytes.extend_from_slice(&frame.to_bytes()?);
    }
    Ok(bytes)
}

/// Decode a concatenation of frames. All of `bytes` must be consumed.
///
/// # Errors
///
/// As [`Frame::from_bytes`].
pub fn decode(mut bytes: &[u8]) -> Result<Vec<Frame>, ArxiaError> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let (frame, taken) = Frame::from_bytes(bytes)?;
        frames.push(frame);
        bytes = &bytes[taken..];
    }
    Ok(frames)
}

impl<S: StorageBackend> DurableWallet<S> {
    /// Build the bundle for `payment`, a SEND this wallet signed: the
    /// issuance and reserve certificates and every block this wallet
    /// holds, in the order they were accepted, the confirmations it
    /// keeps, the equivocation proofs it knows of, then the payment.
    ///
    /// The whole history is sent. It is always sufficient for the
    /// receiver to replay; sending only the part a given receiver
    /// lacks is a later refinement.
    ///
    /// # Errors
    ///
    /// Any backend error while reading the stored history.
    pub fn payment_bundle(&self, payment: &Block) -> Result<Vec<Frame>, ArxiaError> {
        let mut frames: Vec<Frame> = self
            .wallet()
            .ledger()
            .issuances()
            .cloned()
            .map(Frame::Issuance)
            .collect();
        frames.extend(
            Bodies::pq_issuances(self)
                .into_iter()
                .map(Frame::PqIssuance),
        );
        let ledger = self.wallet().ledger();
        for certificate in ledger.reserves() {
            let (funding, opening, reserve) = certificate.blocks();
            frames.extend([funding, opening, reserve].map(|b| Frame::ReserveBlock(b.clone())));
            frames.extend(
                certificate
                    .confirmations()
                    .iter()
                    .cloned()
                    .map(Frame::Confirmation),
            );
        }
        frames.extend(
            self.history()?
                .into_iter()
                .filter(|block| block.hash != payment.hash)
                .map(Frame::Block),
        );
        // Confirmations of the settled blocks in that history, so that
        // a receiver who has since learned of an equivocation still
        // accepts what the witnesses decided.
        let settled: Vec<String> = self
            .wallet()
            .ledger()
            .settlements()
            .map(|(hash, _)| hash.to_string())
            .collect();
        for hash in settled {
            frames.extend(
                Bodies::confirmations(self, &hash)
                    .into_iter()
                    .map(Frame::Confirmation),
            );
        }
        // Proofs travel with every payment, so that news of an
        // equivocation spreads along the same paths as value.
        for proof in self.wallet().ledger().equivocations() {
            let (first, second) = proof.blocks();
            frames.push(Frame::EquivocationBlock(first.clone()));
            frames.push(Frame::EquivocationBlock(second.clone()));
        }
        frames.push(Frame::Payment(payment.clone()));
        Ok(frames)
    }

    /// Build a short bundle for `payment`: this wallet's own blocks
    /// since the last one the witnesses settled, and for every payment
    /// it received in that span, the SEND it received with the
    /// confirmations that settled it.
    ///
    /// A receiver or a witness with a roster takes each settled block
    /// as a starting point and needs nothing older, so the size of the
    /// bundle follows recent activity, not the age of the account.
    ///
    /// It is sufficient when everything received in that span was
    /// itself settled. Funds that rest on something else, such as a
    /// reserve, need [`DurableWallet::payment_bundle`].
    pub fn delta_bundle(&self, payment: &Block) -> Vec<Frame> {
        delta_frames_with(self.wallet().ledger(), self, self.chain(), payment, false)
    }

    /// The delta bundle for `payment` on the chain `own`, which this wallet's
    /// ledger holds but which need not be its own account's: as
    /// [`delta_frames`], with the bodies read from this wallet's storage. A
    /// watch-only wallet builds its cold account's bundles with it.
    pub fn delta_frames_for(&self, own: &[Block], payment: &Block, batched: bool) -> Vec<Frame> {
        delta_frames_with(self.wallet().ledger(), self, own, payment, batched)
    }

    /// As [`DurableWallet::delta_bundle`], with batch references in place
    /// of confirmations where a certified batch settled a block (see
    /// [`delta_frames_batched`]).
    pub fn delta_bundle_batched(&self, payment: &Block) -> Vec<Frame> {
        delta_frames_with(self.wallet().ledger(), self, self.chain(), payment, true)
    }

    /// Take in the certificates and history blocks of a bundle, under
    /// the usual rules, and return its payment block and its
    /// confirmations without acting on them. The caller decides how
    /// the payment is settled.
    ///
    /// Order of application, whatever the order of the frames:
    /// issuance certificates, reserve certificates, history blocks,
    /// then equivocation proofs. Proofs come last because the history
    /// was valid for its sender before the proof existed.
    ///
    /// # Errors
    ///
    /// - Any error of [`DurableWallet::ingest_issuance`],
    ///   [`DurableWallet::ingest_reserve`], [`DurableWallet::ingest`]
    ///   or [`DurableWallet::ingest_equivocation`] for an item that is
    ///   refused.
    /// - [`BundleFault::IncompleteGroup`] if reserve blocks do not
    ///   come in threes or equivocation blocks in pairs.
    /// - [`BundleFault::PaymentCount`] if the bundle does not carry
    ///   exactly one payment.
    pub fn ingest_bundle(
        &mut self,
        frames: &[Frame],
    ) -> Result<(Block, Vec<WitnessConfirmation>), ArxiaError> {
        let mut payments = Vec::new();
        let confirmations: Vec<WitnessConfirmation> = frames
            .iter()
            .filter_map(|frame| match frame {
                Frame::Confirmation(confirmation) => Some(confirmation.clone()),
                _ => None,
            })
            .collect();
        let has_roster = self.wallet().ledger().witness_roster().is_some();
        let grouped = |pick: fn(&Frame) -> Option<&Block>, size: usize| {
            let blocks: Vec<&Block> = frames.iter().filter_map(pick).collect();
            if !blocks.len().is_multiple_of(size) {
                return Err(fault(BundleFault::IncompleteGroup));
            }
            Ok(blocks)
        };
        let reserve_blocks = grouped(
            |frame| match frame {
                Frame::ReserveBlock(block) => Some(block),
                _ => None,
            },
            3,
        )?;
        let equivocation_blocks = grouped(
            |frame| match frame {
                Frame::EquivocationBlock(block) => Some(block),
                _ => None,
            },
            2,
        )?;

        for frame in frames {
            match frame {
                Frame::Issuance(certificate) => self.ingest_issuance(certificate)?,
                Frame::PqIssuance(certificate) => self.ingest_pq_issuance(certificate)?,
                _ => {}
            }
        }
        // Reserves need a roster; a device without one skips them and
        // will refuse any history that rests on them.
        if has_roster {
            for group in reserve_blocks.chunks_exact(3) {
                let kept = match self.wallet().ledger().witness_roster() {
                    Some(roster) => counted(group[2], &confirmations, roster)?,
                    None => Vec::new(),
                };
                let certificate = ReserveCertificate::new(
                    group[0].clone(),
                    group[1].clone(),
                    group[2].clone(),
                    kept,
                )?;
                self.ingest_reserve(&certificate)?;
            }
        }
        for frame in frames {
            match frame {
                Frame::Issuance(_)
                | Frame::PqIssuance(_)
                | Frame::ReserveBlock(_)
                | Frame::EquivocationBlock(_) => {}
                Frame::Block(block) => {
                    // If the bundle proves the block final, record that
                    // first: a settled block is accepted even where the
                    // account is frozen. A block that is not final is
                    // simply ingested under the ordinary rules.
                    if has_roster && !confirmations.is_empty() {
                        match self.ingest_settlement(block, &confirmations) {
                            Ok(()) | Err(ArxiaError::Witness { .. }) => {}
                            Err(error) => return Err(error),
                        }
                    }
                    // Or a certified batch holds it. A device that holds
                    // the block already needs no proof that it is final;
                    // one that holds neither the block nor the batch is
                    // told so, and can ask for the confirmations instead.
                    if has_roster {
                        for (header, proof) in frames.iter().filter_map(|frame| match frame {
                            Frame::BatchReference { header, proof }
                                if hex::encode(proof.leaf.block_hash) == block.hash =>
                            {
                                Some((header, proof))
                            }
                            _ => None,
                        }) {
                            match self.ingest_batch_settlement(block, header, proof) {
                                Ok(()) => {}
                                Err(ArxiaError::Witness {
                                    fault: WitnessFault::BatchUnknown,
                                }) if self.wallet().ledger().find_block(&block.hash).is_some() => {}
                                Err(error) => return Err(error),
                            }
                        }
                    }
                    self.ingest(block)?;
                }
                Frame::Payment(block) => payments.push(block.clone()),
                Frame::Confirmation(_) | Frame::BatchReference { .. } => {}
            }
        }
        for pair in equivocation_blocks.chunks_exact(2) {
            let proof = EquivocationProof::new(pair[0].clone(), pair[1].clone())?;
            self.ingest_equivocation(&proof)?;
        }
        match <[Block; 1]>::try_from(payments) {
            Ok([payment]) => Ok((payment, confirmations)),
            Err(_) => Err(fault(BundleFault::PaymentCount)),
        }
    }
}

/// The delta bundle for `payment`, the next block of the account whose
/// blocks are `own` (oldest first, as `ledger` holds them), built from
/// what `ledger` knows: the account's blocks since its last settled one,
/// with that one's confirmations; for every payment received in that
/// span, the SEND with the confirmations that settled it; equivocation
/// proofs; then the payment. See [`DurableWallet::delta_bundle`].
///
/// A device that does not hold the account's key can build it, as long
/// as its ledger holds the account's chain: this is how a watch-only
/// wallet sends payments its cold signer signed ([`crate::cold`]).
pub fn delta_frames(ledger: &crate::Ledger, own: &[Block], payment: &Block) -> Vec<Frame> {
    delta_frames_with(ledger, ledger, own, payment, false)
}

/// As [`delta_frames`], but a settled block that a certified batch holds
/// is followed by a [`Frame::BatchReference`] instead of its
/// confirmations, when this ledger holds the batch settlement. The
/// receiver must hold that batch certificate (or the block); one that
/// does not refuses with [`WitnessFault::BatchUnknown`], and can be sent
/// the [`delta_frames`] form instead.
pub fn delta_frames_batched(ledger: &crate::Ledger, own: &[Block], payment: &Block) -> Vec<Frame> {
    delta_frames_with(ledger, ledger, own, payment, true)
}

fn delta_frames_with(
    ledger: &crate::Ledger,
    bodies: &dyn Bodies,
    own: &[Block],
    payment: &Block,
    batched: bool,
) -> Vec<Frame> {
    let end = own
        .iter()
        .position(|block| block.hash == payment.hash)
        .unwrap_or(own.len());
    let last = |found: &dyn Fn(&Block) -> bool| own[..end].iter().rposition(found);
    // Batched, the bundle starts at the account's latest block a batch
    // settled, and the blocks after it travel without their
    // confirmations: a few hundred bytes each instead of about 7.9 KB.
    // That is safe because the payment counts only once it is final,
    // that is once a witness quorum accepted it on top of those very
    // blocks; a conflicting block there would have been refused.
    let batch_start = if batched {
        last(&|block| ledger.batch_settlement_for(&block.hash).is_some())
    } else {
        None
    };
    let start = batch_start
        .or_else(|| last(&|block| ledger.is_settled(&block.hash)))
        .unwrap_or(0);

    let mut frames = Vec::new();
    let push_with_settlement = |frames: &mut Vec<Frame>, block: &Block, proof_wanted: bool| {
        frames.push(Frame::Block(block.clone()));
        if !proof_wanted {
            return;
        }
        let batch = ledger.batch_settlement_for(&block.hash);
        let by_confirmations = ledger.settlement_for(&block.hash).is_some();
        match (batched, batch, by_confirmations) {
            (true, Some((header, proof)), _) | (false, Some((header, proof)), false) => {
                frames.push(Frame::BatchReference {
                    header: *header,
                    proof: proof.clone(),
                });
            }
            (_, _, true) => {
                frames.extend(
                    bodies
                        .confirmations(&block.hash)
                        .into_iter()
                        .map(Frame::Confirmation),
                );
            }
            _ => {}
        }
    };
    // The issuance certificate goes with a bundle that starts at the
    // account's opening; a chain kept in memory from a settled block on
    // (pruned) starts there instead, and needs none.
    let from_opening = own
        .first()
        .is_none_or(|first| matches!(first.block_type, BlockType::Open { .. }));
    if start == 0 && from_opening {
        if let Some(certificate) = bodies.pq_issuance(&payment.account) {
            frames.push(Frame::PqIssuance(certificate));
        } else if let Some(certificate) = ledger.issuance_for(&payment.account) {
            frames.push(Frame::Issuance(certificate.clone()));
        }
    }
    for (offset, block) in own[start..end].iter().enumerate() {
        if let BlockType::Receive { source_hash } = &block.block_type {
            if let Some(source) = bodies.block(source_hash) {
                push_with_settlement(&mut frames, &source, true);
            }
        }
        push_with_settlement(&mut frames, block, offset == 0 || batch_start.is_none());
    }
    for proof in ledger.equivocations() {
        let (first, second) = proof.blocks();
        frames.push(Frame::EquivocationBlock(first.clone()));
        frames.push(Frame::EquivocationBlock(second.clone()));
    }
    frames.push(Frame::Payment(payment.clone()));
    frames
}
