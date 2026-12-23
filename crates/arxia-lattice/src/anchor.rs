//! Batches of settled heads, and the **Batch** and **Anchored** tiers.
//!
//! A gateway collects the latest settled block of each account (a
//! *head*). It puts the heads in a Merkle tree and writes a
//! [`BatchHeader`] that names the tree's root. The witnesses sign the
//! header:
//! - A witness signs only if its own ledger holds every leaf's block at
//!   that position, and no equivocation proof freezes the account there.
//! - Under a post-quantum roster epoch, each signature is hybrid:
//!   Ed25519 and ML-DSA-44.
//!
//! A header signed by witnesses holding more than two thirds of the
//! epoch's weight is a [`BatchCertificate`]. Every honest witness of
//! that quorum refuses a different block for the same position. So
//! once the batch is certified, no conflicting block can become final
//! with an honest supermajority. A block whose leaf an
//! [`InclusionProof`] ties to a certified header is at the
//! [`Tier::Batch`] tier.
//!
//! Anchoring puts the header hash ([`BatchHeader::hash`]) on an external
//! chain, which records when it first saw it. The chain checks no
//! signatures: it only fixes that the certified batch existed by then.
//! A block in a certified batch whose header hash is on the chain, with
//! enough confirmations, is at the [`Tier::Anchored`] tier. This module
//! does not read the chain. The caller supplies what the chain says.
//!
//! Hashing is BLAKE3 in key-derivation mode, with a different context
//! for leaves, inner nodes and headers. So a leaf can't pass for an
//! inner node, and neither can pass for a header. An odd node at the
//! end of a level moves up unchanged; it is not paired with a copy of
//! itself.

use core::fmt;

use crate::witness::{PqRules, WitnessRoster};
#[allow(unused_imports)]
use alloc::{vec, vec::Vec};
use ed25519_dalek::SigningKey;

/// Key-derivation context of a leaf hash.
pub const LEAF_CONTEXT: &str = "arxia anchor leaf v1";
/// Key-derivation context of an inner node hash.
pub const NODE_CONTEXT: &str = "arxia anchor node v1";
/// Key-derivation context of a header hash.
pub const HEADER_CONTEXT: &str = "arxia anchor batch header v1";
/// Domain of the Ed25519 signature on a batch header.
pub const BATCH_SIGNATURE_DOMAIN: &[u8] = b"arxia-anchor-batch-v1";
/// ML-DSA-44 context of the post-quantum signature on a batch header.
pub const BATCH_PQ_CONTEXT: &[u8] = b"arxia-anchor-batch-pq-v1";

const HEADER_MAGIC: &[u8; 3] = b"AXB";
const HEADER_VERSION: u8 = 1;
/// Length of an encoded [`BatchHeader`].
pub const HEADER_LEN: usize = 3 + 1 + 32 + 4 + 8 + 32 + 32 + 4 + 4;
/// Length of an encoded [`Leaf`].
pub const LEAF_LEN: usize = 32 + 8 + 32;
/// Most leaves in one batch.
pub const MAX_LEAVES: usize = 1 << 16;
/// Most signatures in one certificate (a roster has at most 255 witnesses).
pub const MAX_SIGNATURES: usize = 255;
const MAX_PROOF_STEPS: usize = 32;

/// Why a batch, a certificate or a proof was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorError {
    /// The bytes do not decode: wrong length, magic or version.
    Malformed,
    /// A batch must hold 1 to [`MAX_LEAVES`] leaves, one per account,
    /// sorted by account.
    Leaves,
    /// The leaves do not give the root the header names.
    RootMismatch,
    /// The header belongs to another network.
    WrongNetwork,
    /// The signer is not a witness of the roster.
    NotWitness,
    /// Signing failed (ML-DSA context too long; never with the constants).
    Signing,
    /// Too little weight signed: more than two thirds is needed.
    NotCertified {
        /// Weight of the witnesses whose signatures count.
        signed: u64,
        /// Total weight of the roster.
        total: u64,
    },
    /// The proof does not lead from the leaf to the header's root.
    NotIncluded,
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("the batch data does not decode"),
            Self::Leaves => {
                f.write_str("a batch holds 1 to 65536 leaves, one per account, sorted by account")
            }
            Self::RootMismatch => f.write_str("the leaves do not give the header's root"),
            Self::WrongNetwork => f.write_str("the batch belongs to another network"),
            Self::NotWitness => f.write_str("the signer is not a witness of this roster"),
            Self::Signing => f.write_str("the batch could not be signed"),
            Self::NotCertified { signed, total } => write!(
                f,
                "not certified: signed weight {signed} of {total}, more than two thirds needed"
            ),
            Self::NotIncluded => f.write_str("the proof does not lead to the batch root"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for AnchorError {}

/// Finality tiers above a single payment's confirmations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Confirmed by witnesses in radio reach, above two thirds of the
    /// roster weight.
    Mesh,
    /// In a batch whose header a witness quorum signed.
    Batch,
    /// In a certified batch whose header hash is on the external chain.
    Anchored,
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Mesh => "Mesh",
            Self::Batch => "Batch",
            Self::Anchored => "Anchored",
        })
    }
}

/// The latest settled block of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Leaf {
    /// Account public key.
    pub account: [u8; 32],
    /// Position (nonce) of the block in the account's chain.
    pub position: u64,
    /// Hash of the block.
    pub block_hash: [u8; 32],
}

impl Leaf {
    /// The encoded leaf: account, position (big-endian), block hash.
    pub fn to_bytes(&self) -> [u8; LEAF_LEN] {
        let mut out = [0u8; LEAF_LEN];
        out[..32].copy_from_slice(&self.account);
        out[32..40].copy_from_slice(&self.position.to_be_bytes());
        out[40..].copy_from_slice(&self.block_hash);
        out
    }

    /// Decode a leaf.
    ///
    /// # Errors
    ///
    /// [`AnchorError::Malformed`] unless `bytes` is [`LEAF_LEN`] long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AnchorError> {
        if bytes.len() != LEAF_LEN {
            return Err(AnchorError::Malformed);
        }
        Ok(Self {
            account: array(&bytes[..32]),
            position: u64::from_be_bytes(array(&bytes[32..40])),
            block_hash: array(&bytes[40..]),
        })
    }

    /// Leaf hash, bound to `network`.
    pub fn hash(&self, network: &[u8; 32]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(LEAF_CONTEXT);
        hasher.update(network);
        hasher.update(&self.to_bytes());
        *hasher.finalize().as_bytes()
    }
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(NODE_CONTEXT);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Check that `leaves` form a batch: 1 to [`MAX_LEAVES`] of them, sorted
/// by account, one per account.
///
/// # Errors
///
/// [`AnchorError::Leaves`] otherwise.
pub fn check_leaves(leaves: &[Leaf]) -> Result<(), AnchorError> {
    if leaves.is_empty()
        || leaves.len() > MAX_LEAVES
        || leaves.windows(2).any(|w| w[0].account >= w[1].account)
    {
        return Err(AnchorError::Leaves);
    }
    Ok(())
}

/// Merkle root of `leaves` under `network`.
///
/// # Errors
///
/// As [`check_leaves`].
pub fn root(network: &[u8; 32], leaves: &[Leaf]) -> Result<[u8; 32], AnchorError> {
    check_leaves(leaves)?;
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|leaf| leaf.hash(network)).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [left, right] => node(left, right),
                [single] => *single,
                _ => unreachable!("chunks(2) yields one or two"),
            })
            .collect();
    }
    Ok(level[0])
}

/// One step of an [`InclusionProof`]: the sibling hash, and on which
/// side of the running hash it sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The sibling is on the left.
    pub left: bool,
    /// The sibling's hash.
    pub hash: [u8; 32],
}

/// A path from one leaf to the root of its batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    /// The leaf.
    pub leaf: Leaf,
    /// Steps from the leaf up. A level where the node moved up
    /// unpaired has no step.
    pub steps: Vec<Step>,
}

impl InclusionProof {
    /// The proof for the leaf of `account` in `leaves`.
    ///
    /// # Errors
    ///
    /// As [`check_leaves`]. [`AnchorError::NotIncluded`] if no leaf is
    /// for `account`.
    pub fn build(
        network: &[u8; 32],
        leaves: &[Leaf],
        account: &[u8; 32],
    ) -> Result<Self, AnchorError> {
        check_leaves(leaves)?;
        let mut index = leaves
            .binary_search_by(|leaf| leaf.account.cmp(account))
            .map_err(|_| AnchorError::NotIncluded)?;
        let leaf = leaves[index];
        let mut level: Vec<[u8; 32]> = leaves.iter().map(|leaf| leaf.hash(network)).collect();
        let mut steps = Vec::new();
        while level.len() > 1 {
            let sibling = index ^ 1;
            if sibling < level.len() {
                steps.push(Step {
                    left: sibling < index,
                    hash: level[sibling],
                });
            }
            level = level
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => node(left, right),
                    [single] => *single,
                    _ => unreachable!("chunks(2) yields one or two"),
                })
                .collect();
            index /= 2;
        }
        Ok(Self { leaf, steps })
    }

    /// The root this proof leads to, under `network`.
    pub fn root(&self, network: &[u8; 32]) -> [u8; 32] {
        self.steps
            .iter()
            .fold(self.leaf.hash(network), |running, step| {
                if step.left {
                    node(&step.hash, &running)
                } else {
                    node(&running, &step.hash)
                }
            })
    }

    /// Encoded: leaf, step count (u8), then per step a side byte (1 for
    /// left) and the hash.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEAF_LEN + 1 + self.steps.len() * 33);
        out.extend_from_slice(&self.leaf.to_bytes());
        out.push(self.steps.len() as u8);
        for step in &self.steps {
            out.push(u8::from(step.left));
            out.extend_from_slice(&step.hash);
        }
        out
    }

    /// Decode a proof.
    ///
    /// # Errors
    ///
    /// [`AnchorError::Malformed`] if the bytes are not exactly one proof
    /// of at most 32 steps with side bytes 0 or 1.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AnchorError> {
        if bytes.len() < LEAF_LEN + 1 {
            return Err(AnchorError::Malformed);
        }
        let leaf = Leaf::from_bytes(&bytes[..LEAF_LEN])?;
        let count = usize::from(bytes[LEAF_LEN]);
        let rest = &bytes[LEAF_LEN + 1..];
        if count > MAX_PROOF_STEPS || rest.len() != count * 33 {
            return Err(AnchorError::Malformed);
        }
        let mut steps = Vec::with_capacity(count);
        for chunk in rest.chunks(33) {
            let left = match chunk[0] {
                0 => false,
                1 => true,
                _ => return Err(AnchorError::Malformed),
            };
            steps.push(Step {
                left,
                hash: array(&chunk[1..]),
            });
        }
        Ok(Self { leaf, steps })
    }
}

/// What the witnesses sign and the chain records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchHeader {
    /// Network identifier, as in the roster certificates.
    pub network: [u8; 32],
    /// The roster epoch whose witnesses sign.
    pub epoch: u32,
    /// Sequence number of the batch, from 1.
    pub sequence: u64,
    /// Hash of the previous batch's header; zero for the first.
    pub previous: [u8; 32],
    /// Merkle root of the leaves.
    pub root: [u8; 32],
    /// Number of leaves.
    pub leaves: u32,
    /// When the gateway made the batch (Unix seconds).
    pub created: u32,
}

impl BatchHeader {
    /// A header for `leaves`, with their root.
    ///
    /// # Errors
    ///
    /// As [`check_leaves`].
    pub fn new(
        network: [u8; 32],
        epoch: u32,
        sequence: u64,
        previous: [u8; 32],
        leaves: &[Leaf],
        created: u32,
    ) -> Result<Self, AnchorError> {
        Ok(Self {
            network,
            epoch,
            sequence,
            previous,
            root: root(&network, leaves)?,
            leaves: leaves.len() as u32,
            created,
        })
    }

    /// Check that `leaves` are the ones this header names.
    ///
    /// # Errors
    ///
    /// As [`check_leaves`]; [`AnchorError::RootMismatch`] if the count
    /// or the root differs.
    pub fn check(&self, leaves: &[Leaf]) -> Result<(), AnchorError> {
        if leaves.len() != self.leaves as usize || root(&self.network, leaves)? != self.root {
            return Err(AnchorError::RootMismatch);
        }
        Ok(())
    }

    /// Encoded header, [`HEADER_LEN`] bytes.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..3].copy_from_slice(HEADER_MAGIC);
        out[3] = HEADER_VERSION;
        out[4..36].copy_from_slice(&self.network);
        out[36..40].copy_from_slice(&self.epoch.to_be_bytes());
        out[40..48].copy_from_slice(&self.sequence.to_be_bytes());
        out[48..80].copy_from_slice(&self.previous);
        out[80..112].copy_from_slice(&self.root);
        out[112..116].copy_from_slice(&self.leaves.to_be_bytes());
        out[116..120].copy_from_slice(&self.created.to_be_bytes());
        out
    }

    /// Decode a header.
    ///
    /// # Errors
    ///
    /// [`AnchorError::Malformed`] for a wrong length, magic or version,
    /// or a leaf count of zero.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AnchorError> {
        if bytes.len() != HEADER_LEN || &bytes[..3] != HEADER_MAGIC || bytes[3] != HEADER_VERSION {
            return Err(AnchorError::Malformed);
        }
        let header = Self {
            network: array(&bytes[4..36]),
            epoch: u32::from_be_bytes(array(&bytes[36..40])),
            sequence: u64::from_be_bytes(array(&bytes[40..48])),
            previous: array(&bytes[48..80]),
            root: array(&bytes[80..112]),
            leaves: u32::from_be_bytes(array(&bytes[112..116])),
            created: u32::from_be_bytes(array(&bytes[116..120])),
        };
        if header.leaves == 0 || header.leaves as usize > MAX_LEAVES {
            return Err(AnchorError::Malformed);
        }
        Ok(header)
    }

    /// The header hash: what witnesses sign and the chain records.
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(HEADER_CONTEXT);
        hasher.update(&self.to_bytes());
        *hasher.finalize().as_bytes()
    }
}

/// One witness's signature on a batch header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchSignature {
    /// The witness's Ed25519 key.
    pub witness: [u8; 32],
    /// Ed25519 signature over [`BATCH_SIGNATURE_DOMAIN`], the witness key
    /// and the header hash.
    pub signature: [u8; 64],
    /// ML-DSA-44 signature over the witness key and the header hash, with
    /// the context [`BATCH_PQ_CONTEXT`]; present under a post-quantum epoch.
    pub pq_signature: Option<Vec<u8>>,
}

impl BatchSignature {
    fn message(witness: &[u8; 32], header_hash: &[u8; 32]) -> Vec<u8> {
        let mut message = Vec::with_capacity(BATCH_SIGNATURE_DOMAIN.len() + 64);
        message.extend_from_slice(BATCH_SIGNATURE_DOMAIN);
        message.extend_from_slice(witness);
        message.extend_from_slice(header_hash);
        message
    }

    fn pq_message(witness: &[u8; 32], header_hash: &[u8; 32]) -> Vec<u8> {
        let mut message = Vec::with_capacity(64);
        message.extend_from_slice(witness);
        message.extend_from_slice(header_hash);
        message
    }

    /// Sign `header` with a witness key. With `pq_seed`, the signature is
    /// hybrid. The caller has checked the leaves against its ledger.
    ///
    /// # Errors
    ///
    /// [`AnchorError::Signing`] if ML-DSA signing fails.
    pub fn sign(
        key: &SigningKey,
        pq_seed: Option<&[u8; arxia_crypto::ml_dsa::SEED_LEN]>,
        header: &BatchHeader,
    ) -> Result<Self, AnchorError> {
        let witness = key.verifying_key().to_bytes();
        let hash = header.hash();
        let signature = arxia_crypto::sign(key, &Self::message(&witness, &hash));
        let pq_signature = pq_seed
            .map(|seed| {
                arxia_crypto::ml_dsa::sign(
                    seed,
                    BATCH_PQ_CONTEXT,
                    &Self::pq_message(&witness, &hash),
                )
                .map_err(|_| AnchorError::Signing)
            })
            .transpose()?;
        Ok(Self {
            witness,
            signature,
            pq_signature,
        })
    }

    /// Whether this signature counts for `header` under `roster`: the
    /// signer is a roster witness, the Ed25519 half verifies, and under a
    /// post-quantum roster the ML-DSA half verifies under the key the
    /// roster lists for it.
    pub fn verifies(&self, header: &BatchHeader, roster: &WitnessRoster) -> bool {
        if roster.weight_of(&self.witness).is_none() {
            return false;
        }
        let hash = header.hash();
        if arxia_crypto::verify(
            &self.witness,
            &Self::message(&self.witness, &hash),
            &self.signature,
        )
        .is_err()
        {
            return false;
        }
        roster.pq().is_none_or(|pq| self.pq_verifies(pq, &hash))
    }

    fn pq_verifies(&self, pq: &PqRules, hash: &[u8; 32]) -> bool {
        let (Some(signature), Some(key)) = (&self.pq_signature, pq.keys.get(&self.witness)) else {
            return false;
        };
        arxia_crypto::ml_dsa::verify(
            key,
            BATCH_PQ_CONTEXT,
            &Self::pq_message(&self.witness, hash),
            signature,
        )
        .is_ok()
    }

    /// Encoded: witness, Ed25519 signature, ML-DSA length (u16, 0 when
    /// absent), ML-DSA signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let pq = self.pq_signature.as_deref().unwrap_or(&[]);
        let mut out = Vec::with_capacity(32 + 64 + 2 + pq.len());
        out.extend_from_slice(&self.witness);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&(pq.len() as u16).to_be_bytes());
        out.extend_from_slice(pq);
        out
    }

    /// Decode one signature from the front of `bytes`; returns it and the
    /// bytes it used.
    ///
    /// # Errors
    ///
    /// [`AnchorError::Malformed`] if `bytes` is too short.
    pub fn read(bytes: &[u8]) -> Result<(Self, usize), AnchorError> {
        if bytes.len() < 98 {
            return Err(AnchorError::Malformed);
        }
        let pq_len = usize::from(u16::from_be_bytes(array(&bytes[96..98])));
        let end = 98 + pq_len;
        if bytes.len() < end {
            return Err(AnchorError::Malformed);
        }
        Ok((
            Self {
                witness: array(&bytes[..32]),
                signature: array(&bytes[32..96]),
                pq_signature: (pq_len > 0).then(|| bytes[98..end].to_vec()),
            },
            end,
        ))
    }
}

/// A batch header and the witness signatures on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCertificate {
    /// The header.
    pub header: BatchHeader,
    /// Signatures, at most one per witness.
    pub signatures: Vec<BatchSignature>,
}

/// What [`BatchCertificate::verify`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certified {
    /// Weight of the witnesses whose signatures count.
    pub signed: u64,
    /// Total weight of the roster.
    pub total: u64,
    /// Number of signatures that count.
    pub witnesses: usize,
}

impl BatchCertificate {
    /// The weight that signed under `roster`, counting each witness once
    /// and only signatures that verify.
    pub fn weigh(&self, roster: &WitnessRoster) -> Certified {
        let mut counted: Vec<[u8; 32]> = Vec::new();
        let mut signed = 0u64;
        for signature in &self.signatures {
            if counted.contains(&signature.witness) || !signature.verifies(&self.header, roster) {
                continue;
            }
            counted.push(signature.witness);
            signed = signed.saturating_add(roster.weight_of(&signature.witness).unwrap_or(0));
        }
        Certified {
            signed,
            total: roster.total_weight(),
            witnesses: counted.len(),
        }
    }

    /// Check the certificate for `network` under `roster`, the roster of
    /// the header's epoch.
    ///
    /// # Errors
    ///
    /// [`AnchorError::WrongNetwork`]; [`AnchorError::NotCertified`] unless
    /// more than two thirds of the roster weight signed.
    pub fn verify(
        &self,
        network: &[u8; 32],
        roster: &WitnessRoster,
    ) -> Result<Certified, AnchorError> {
        if &self.header.network != network {
            return Err(AnchorError::WrongNetwork);
        }
        let certified = self.weigh(roster);
        if u128::from(certified.signed) * 3 <= u128::from(certified.total) * 2 {
            return Err(AnchorError::NotCertified {
                signed: certified.signed,
                total: certified.total,
            });
        }
        Ok(certified)
    }

    /// Encoded: header, signature count (u8), signatures.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header.to_bytes().to_vec();
        out.push(self.signatures.len() as u8);
        for signature in &self.signatures {
            out.extend_from_slice(&signature.to_bytes());
        }
        out
    }

    /// Decode a certificate.
    ///
    /// # Errors
    ///
    /// [`AnchorError::Malformed`] unless the bytes are exactly one
    /// certificate.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AnchorError> {
        if bytes.len() < HEADER_LEN + 1 {
            return Err(AnchorError::Malformed);
        }
        let header = BatchHeader::from_bytes(&bytes[..HEADER_LEN])?;
        let count = usize::from(bytes[HEADER_LEN]);
        let mut rest = &bytes[HEADER_LEN + 1..];
        let mut signatures = Vec::with_capacity(count.min(MAX_SIGNATURES));
        for _ in 0..count {
            let (signature, used) = BatchSignature::read(rest)?;
            signatures.push(signature);
            rest = &rest[used..];
        }
        if !rest.is_empty() {
            return Err(AnchorError::Malformed);
        }
        Ok(Self { header, signatures })
    }
}

/// The tier of the block in `proof`, given a certificate for its batch:
/// - [`Tier::Batch`] if the certificate verifies under `roster` and the
///   proof leads to its root;
/// - [`Tier::Anchored`] if, in addition, `anchored` says the chain holds
///   the header hash with enough confirmations.
///
/// # Errors
///
/// Any error of [`BatchCertificate::verify`]; [`AnchorError::NotIncluded`]
/// if the proof does not lead to the certified root.
pub fn tier(
    network: &[u8; 32],
    certificate: &BatchCertificate,
    proof: &InclusionProof,
    roster: &WitnessRoster,
    anchored: bool,
) -> Result<Tier, AnchorError> {
    certificate.verify(network, roster)?;
    if proof.root(network) != certificate.header.root {
        return Err(AnchorError::NotIncluded);
    }
    Ok(if anchored {
        Tier::Anchored
    } else {
        Tier::Batch
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::PqRules;
    use alloc::collections::BTreeMap;

    const NET: [u8; 32] = [7u8; 32];

    fn key(i: u8) -> SigningKey {
        SigningKey::from_bytes(&[i + 1; 32])
    }

    fn pq_seed(i: u8) -> [u8; 32] {
        [i + 101; 32]
    }

    fn roster(pq: bool) -> WitnessRoster {
        let roster = WitnessRoster::new(
            (0..4)
                .map(|i| (key(i).verifying_key().to_bytes(), 10))
                .collect(),
        )
        .unwrap();
        if !pq {
            return roster;
        }
        let keys: BTreeMap<[u8; 32], Vec<u8>> = (0..4)
            .map(|i| {
                (
                    key(i).verifying_key().to_bytes(),
                    arxia_crypto::ml_dsa::public_key(&pq_seed(i)),
                )
            })
            .collect();
        roster.with_pq(PqRules {
            epoch: 2,
            keys,
            cutoff: false,
            issuer_threshold: 0,
            issuers: Vec::new(),
        })
    }

    fn leaves(n: usize) -> Vec<Leaf> {
        let mut leaves: Vec<Leaf> = (0..n)
            .map(|i| Leaf {
                account: *blake3::hash(&(i as u64).to_be_bytes()).as_bytes(),
                position: i as u64 + 1,
                block_hash: [i as u8; 32],
            })
            .collect();
        leaves.sort();
        leaves
    }

    fn certificate(n_leaves: usize, signers: &[u8], pq: bool) -> BatchCertificate {
        let header = BatchHeader::new(NET, 2, 1, [0; 32], &leaves(n_leaves), 1_000).unwrap();
        let signatures = signers
            .iter()
            .map(|&i| {
                let seed = pq_seed(i);
                BatchSignature::sign(&key(i), pq.then_some(&seed), &header).unwrap()
            })
            .collect();
        BatchCertificate { header, signatures }
    }

    #[test]
    fn every_leaf_of_batches_of_every_size_has_a_proof_to_the_root() {
        for n in 1..=17 {
            let leaves = leaves(n);
            let root = root(&NET, &leaves).unwrap();
            for leaf in &leaves {
                let proof = InclusionProof::build(&NET, &leaves, &leaf.account).unwrap();
                assert_eq!(proof.root(&NET), root, "n={n}");
                let decoded = InclusionProof::from_bytes(&proof.to_bytes()).unwrap();
                assert_eq!(decoded, proof);
            }
        }
    }

    #[test]
    fn a_changed_leaf_side_or_network_misses_the_root() {
        let leaves = leaves(5);
        let root = root(&NET, &leaves).unwrap();
        let proof = InclusionProof::build(&NET, &leaves, &leaves[2].account).unwrap();
        let mut moved = proof.clone();
        moved.leaf.position += 1;
        assert_ne!(moved.root(&NET), root);
        let mut flipped = proof.clone();
        flipped.steps[0].left = !flipped.steps[0].left;
        assert_ne!(flipped.root(&NET), root);
        assert_ne!(proof.root(&[8u8; 32]), root);
    }

    #[test]
    fn leaves_must_be_sorted_unique_and_present() {
        assert_eq!(root(&NET, &[]), Err(AnchorError::Leaves));
        let mut unsorted = leaves(3);
        unsorted.swap(0, 1);
        assert_eq!(root(&NET, &unsorted), Err(AnchorError::Leaves));
        let mut twice = leaves(2);
        twice[1].account = twice[0].account;
        assert_eq!(root(&NET, &twice), Err(AnchorError::Leaves));
        let leaves = leaves(3);
        assert_eq!(
            InclusionProof::build(&NET, &leaves, &[0u8; 32]),
            Err(AnchorError::NotIncluded)
        );
    }

    #[test]
    fn a_header_and_certificate_round_trip_and_the_header_checks_its_leaves() {
        let cert = certificate(6, &[0, 1, 2], true);
        assert_eq!(
            BatchCertificate::from_bytes(&cert.to_bytes()).unwrap(),
            cert
        );
        assert_eq!(cert.header.to_bytes().len(), HEADER_LEN);
        cert.header.check(&leaves(6)).unwrap();
        assert_eq!(
            cert.header.check(&leaves(5)),
            Err(AnchorError::RootMismatch)
        );
        let mut bytes = cert.to_bytes();
        bytes.push(0);
        assert_eq!(
            BatchCertificate::from_bytes(&bytes),
            Err(AnchorError::Malformed)
        );
    }

    #[test]
    fn more_than_two_thirds_of_the_weight_certifies_a_batch() {
        let roster = roster(false);
        assert_eq!(
            certificate(4, &[0, 1, 2], false)
                .verify(&NET, &roster)
                .unwrap()
                .signed,
            30
        );
        assert_eq!(
            certificate(4, &[0, 1], false).verify(&NET, &roster),
            Err(AnchorError::NotCertified {
                signed: 20,
                total: 40
            })
        );
        // The same witness twice counts once.
        assert!(certificate(4, &[0, 1, 1], false)
            .verify(&NET, &roster)
            .is_err());
        assert_eq!(
            certificate(4, &[0, 1, 2], false).verify(&[9u8; 32], &roster),
            Err(AnchorError::WrongNetwork)
        );
    }

    #[test]
    fn under_a_post_quantum_roster_only_hybrid_signatures_count() {
        let roster = roster(true);
        certificate(4, &[0, 1, 2], true)
            .verify(&NET, &roster)
            .unwrap();
        let ed_only = certificate(4, &[0, 1, 2], false);
        assert_eq!(
            ed_only.verify(&NET, &roster),
            Err(AnchorError::NotCertified {
                signed: 0,
                total: 40
            })
        );
        // An ML-DSA half from another key does not count.
        let mut wrong = certificate(4, &[0, 1, 2], true);
        wrong.signatures[0].pq_signature = wrong.signatures[1].pq_signature.clone();
        assert!(wrong.verify(&NET, &roster).is_err());
    }

    #[test]
    fn a_signature_is_bound_to_its_header() {
        let roster = roster(false);
        let mut cert = certificate(4, &[0, 1, 2], false);
        cert.header.sequence = 2;
        assert!(cert.verify(&NET, &roster).is_err());
        let outsider = BatchSignature::sign(&key(9), None, &cert.header).unwrap();
        assert!(!outsider.verifies(&cert.header, &roster));
    }

    #[test]
    fn the_tier_is_batch_until_the_chain_holds_the_header() {
        let roster = roster(true);
        let cert = certificate(5, &[0, 1, 2], true);
        let leaves = leaves(5);
        let proof = InclusionProof::build(&NET, &leaves, &leaves[4].account).unwrap();
        assert_eq!(tier(&NET, &cert, &proof, &roster, false), Ok(Tier::Batch));
        assert_eq!(tier(&NET, &cert, &proof, &roster, true), Ok(Tier::Anchored));
        let mut forged = proof.clone();
        forged.leaf.block_hash = [0xee; 32];
        assert_eq!(
            tier(&NET, &cert, &forged, &roster, true),
            Err(AnchorError::NotIncluded)
        );
        let weak = certificate(5, &[0, 1], true);
        assert!(tier(&NET, &weak, &proof, &roster, true).is_err());
        assert!(Tier::Mesh < Tier::Batch && Tier::Batch < Tier::Anchored);
    }
}
