//! A certified batch stands for a block's confirmations (phase 9 of the
//! Reticulum integration): the ledger takes a block a certified batch
//! holds as final, and under a post-quantum roster as a hybrid
//! checkpoint, which the cutoff accepts.

use std::collections::BTreeMap;

use arxia_core::{ArxiaError, WitnessFault};
use arxia_lattice::anchor::{BatchCertificate, BatchHeader, BatchSignature, InclusionProof, Leaf};
use arxia_lattice::witness::{PqRules, WitnessRoster};
use arxia_lattice::{Ledger, Wallet};
use ed25519_dalek::SigningKey;

const NET: [u8; 32] = [3u8; 32];

fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i + 11; 32])
}

fn pq_seed(i: u8) -> [u8; 32] {
    [i + 77; 32]
}

fn roster(cutoff: bool) -> WitnessRoster {
    let roster = WitnessRoster::new(
        (0..4)
            .map(|i| (key(i).verifying_key().to_bytes(), 10))
            .collect(),
    )
    .unwrap();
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
        cutoff,
        issuer_threshold: 0,
        issuers: Vec::new(),
    })
}

fn leaf_of(block: &arxia_lattice::Block) -> Leaf {
    let bytes = |hex: &str| <[u8; 32]>::try_from(hex::decode(hex).unwrap().as_slice()).unwrap();
    Leaf {
        account: bytes(&block.account),
        position: block.nonce,
        block_hash: bytes(&block.hash),
    }
}

fn fault_of<T: std::fmt::Debug>(result: Result<T, ArxiaError>) -> WitnessFault {
    match result {
        Err(ArxiaError::Witness { fault }) => fault,
        other => panic!("expected a witness fault, got {other:?}"),
    }
}

fn certify(leaves: &[Leaf], signers: &[u8], hybrid: bool) -> BatchCertificate {
    let header = BatchHeader::new(NET, 2, 1, [0; 32], leaves, 1_000).unwrap();
    let signatures = signers
        .iter()
        .map(|&i| {
            let seed = pq_seed(i);
            BatchSignature::sign(&key(i), hybrid.then_some(&seed), &header).unwrap()
        })
        .collect();
    BatchCertificate { header, signatures }
}

/// Alice opens with 100 and pays Bob 10 in her own wallet; the payment
/// is batched with her account's latest head.
fn alice_payment() -> (arxia_lattice::Block, Vec<arxia_lattice::Block>) {
    let mut alice = Wallet::new();
    let open = alice.open(100).unwrap();
    let bob = Wallet::new();
    let send = alice.send(bob.id(), 10).unwrap();
    (send, vec![open])
}

#[test]
fn a_block_in_a_certified_batch_is_settled_and_a_hybrid_checkpoint() {
    let (send, _) = alice_payment();
    let leaves = vec![leaf_of(&send)];
    let certificate = certify(&leaves, &[0, 1, 2], true);
    let header = certificate.header.hash();
    let proof = InclusionProof::build(&NET, &leaves, &leaves[0].account).unwrap();

    let mut ledger = Ledger::new();
    ledger.set_witness_roster(roster(true));
    // Unknown batch: the ledger says so.
    assert_eq!(
        fault_of(ledger.add_batch_settlement(&send, &header, &proof)),
        WitnessFault::BatchUnknown
    );
    assert!(ledger.add_batch(&certificate).unwrap());
    ledger.add_batch_settlement(&send, &header, &proof).unwrap();
    assert!(ledger.is_settled(&send.hash));
    assert!(ledger.settlement_for(&send.hash).is_none());
    // A settled block starts Alice's chain in a ledger that never saw her
    // open, and under the cutoff it covers her account.
    ledger.add_block(send.clone()).unwrap();
    assert_eq!(
        ledger.hybrid_checkpoint(&send.account).map(|b| &b.hash),
        Some(&send.hash)
    );
    assert!(ledger.covered(&send));
}

#[test]
fn a_reference_must_name_the_block_and_the_batch_must_be_certified() {
    let (send, mut others) = alice_payment();
    let open = others.remove(0);
    let leaves = vec![leaf_of(&send)];
    let header_of = |c: &BatchCertificate| c.header.hash();
    let proof = InclusionProof::build(&NET, &leaves, &leaves[0].account).unwrap();
    let mut ledger = Ledger::new();
    ledger.set_witness_roster(roster(false));

    // Two of four witnesses: 20 of 40 is not more than two thirds.
    let weak = certify(&leaves, &[0, 1], true);
    assert_eq!(
        fault_of(ledger.add_batch(&weak)),
        WitnessFault::BatchInvalid
    );
    // Ed25519 halves only, under a post-quantum roster: nothing counts.
    assert!(ledger
        .add_batch(&certify(&leaves, &[0, 1, 2], false))
        .is_err());

    let certificate = certify(&leaves, &[0, 1, 2], true);
    ledger.add_batch(&certificate).unwrap();
    let header = header_of(&certificate);
    // The proof is for the payment, not for Alice's open.
    assert_eq!(
        fault_of(ledger.add_batch_settlement(&open, &header, &proof)),
        WitnessFault::BatchInvalid
    );
    let mut moved = proof.clone();
    moved.leaf.position += 1;
    assert!(ledger.add_batch_settlement(&send, &header, &moved).is_err());
    assert!(!ledger.is_settled(&send.hash));
}
