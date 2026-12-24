//! Post-quantum objects on the flash backend, the storage of an ESP32
//! board. The flash holds at most 256 bytes per value; a hybrid witness
//! confirmation is 2,548 bytes and a batch certificate about 7.7 KB, so
//! the wallet runs on [`ChunkedStorage`] over the flash. The medium is
//! the fault-injecting mock the flash backend is tested with (sixteen
//! 4 KiB pages), with power cuts at chosen write boundaries.

use std::collections::BTreeMap;

use arxia_lattice::anchor::{BatchCertificate, BatchHeader, BatchSignature, InclusionProof, Leaf};
use arxia_lattice::witness::{receive_final, PqRules, Witness, WitnessConfirmation, WitnessRoster};
use arxia_lattice::{DurableWallet, IssuanceCertificate, IssuancePolicy, WalletConfig};
use arxia_storage::ChunkedStorage;
use arxia_storage_flash::testing::{FaultyFlash, RANGE};
use arxia_storage_flash::{FlashStorage, MAX_VALUE_LEN};
use ed25519_dalek::SigningKey;

const ARX: u64 = 1_000_000;
const NET: [u8; 32] = [5u8; 32];

type Store = ChunkedStorage<FlashStorage<FaultyFlash>>;
type Node = DurableWallet<Store>;

fn mount(flash: &FaultyFlash) -> Store {
    ChunkedStorage::new(
        FlashStorage::mount(flash.clone(), RANGE).expect("the flash mounts"),
        MAX_VALUE_LEN,
    )
}

fn open(flash: &FaultyFlash, config: &WalletConfig, seed: u8) -> Node {
    DurableWallet::open_with_entropy(mount(flash), config.clone(), || [seed; 32])
        .expect("the wallet opens")
}

fn reopen(flash: &FaultyFlash, config: &WalletConfig) -> Node {
    DurableWallet::open_with_entropy(mount(flash), config.clone(), || {
        panic!("a wallet already on flash must not draw entropy")
    })
    .expect("the wallet reopens")
}

const WITNESS_SEEDS: [u8; 4] = [101, 102, 103, 104];

fn pq_seed_of(seed: u8) -> [u8; 32] {
    arxia_lattice::witness::pq_seed(&[seed; 32])
}

struct World {
    issuer: SigningKey,
    config: WalletConfig,
    roster: WitnessRoster,
    witnesses: Vec<Witness<Store>>,
}

impl World {
    fn new() -> Self {
        let issuer = SigningKey::from_bytes(&[200; 32]);
        let policy = IssuancePolicy::new(vec![issuer.verifying_key().to_bytes()], 1).unwrap();
        let keys: Vec<[u8; 32]> = WITNESS_SEEDS
            .iter()
            .map(|seed| {
                SigningKey::from_bytes(&[*seed; 32])
                    .verifying_key()
                    .to_bytes()
            })
            .collect();
        let pq_keys: BTreeMap<[u8; 32], Vec<u8>> = WITNESS_SEEDS
            .iter()
            .zip(&keys)
            .map(|(seed, key)| (*key, arxia_crypto::ml_dsa::public_key(&pq_seed_of(*seed))))
            .collect();
        let roster = WitnessRoster::new(keys.iter().map(|key| (*key, 10)).collect())
            .unwrap()
            .with_pq(PqRules {
                epoch: 1,
                keys: pq_keys,
                cutoff: false,
                issuer_threshold: 0,
                issuers: Vec::new(),
            });
        let config = WalletConfig {
            issuance: Some(policy),
            witnesses: Some(roster.clone()),
        };
        let witnesses = WITNESS_SEEDS
            .iter()
            .map(|seed| Witness::new(open(&FaultyFlash::healthy(), &config, *seed)))
            .collect();
        Self {
            issuer,
            config,
            roster,
            witnesses,
        }
    }

    fn funded(&self, seed: u8, amount: u64) -> (Node, FaultyFlash) {
        let flash = FaultyFlash::healthy();
        let mut node = open(&flash, &self.config, seed);
        let policy = self.config.issuance.as_ref().unwrap();
        let mut certificate = IssuanceCertificate::new(node.id(), amount).unwrap();
        certificate.sign(policy, &self.issuer).unwrap();
        node.open_certified(&certificate).unwrap();
        (node, flash)
    }

    fn device(&self, seed: u8) -> (Node, FaultyFlash) {
        let flash = FaultyFlash::healthy();
        let mut node = open(&flash, &self.config, seed);
        node.open_account(0).unwrap();
        (node, flash)
    }

    /// `payer` signs a payment to `to`; three witnesses on flash confirm it.
    fn confirm(
        &mut self,
        payer: &mut Node,
        to: &str,
        amount: u64,
    ) -> (arxia_lattice::Block, Vec<WitnessConfirmation>) {
        let payment = payer.send(to, amount).unwrap();
        let bundle = payer.delta_bundle(&payment);
        let confirmations = self.witnesses[..3]
            .iter_mut()
            .map(|witness| {
                let (heard, _) = witness.ingest_bundle(&bundle).unwrap();
                witness.confirm(&heard).unwrap()
            })
            .collect();
        (payment, confirmations)
    }
}

#[test]
fn hybrid_confirmations_are_signed_kept_and_counted_on_flash() {
    let mut world = World::new();
    let (mut alice, alice_flash) = world.funded(1, 100 * ARX);
    let (mut bob, bob_flash) = world.device(2);
    let bob_id = bob.id().to_string();
    let (payment, confirmations) = world.confirm(&mut alice, &bob_id, 30 * ARX);
    assert!(confirmations.iter().all(|c| c.pq_signature().is_some()));
    assert_eq!(
        WitnessConfirmation::to_record(&confirmations[0]).len(),
        arxia_lattice::witness::HYBRID_CONFIRMATION_LEN
    );
    alice.ingest_settlement(&payment, &confirmations).unwrap();
    receive_final(&mut bob, &payment, &confirmations, &world.roster).unwrap();

    // Power cycle both: the 2,548-byte confirmations come back from
    // flash, and still count under the post-quantum roster.
    drop((alice, bob));
    let alice = reopen(&alice_flash, &world.config);
    let bob = reopen(&bob_flash, &world.config);
    assert_eq!(alice.balance(), 70 * ARX);
    assert_eq!(bob.balance(), 30 * ARX);
    assert!(alice.wallet().ledger().is_settled(&payment.hash));
    let kept = alice.settlement_confirmations(&payment.hash);
    assert_eq!(kept.len(), 3);
    assert!(kept
        .iter()
        .all(|c| c.pq_verifies(world.roster.pq().unwrap())));
}

#[test]
fn a_batch_certificate_and_its_settlement_survive_a_power_cycle() {
    let mut world = World::new();
    let (mut alice, alice_flash) = world.funded(1, 100 * ARX);
    let (bob, _) = world.device(2);
    let (payment, confirmations) = world.confirm(&mut alice, bob.id(), 10 * ARX);
    alice.ingest_settlement(&payment, &confirmations).unwrap();

    let hex32 = |text: &str| <[u8; 32]>::try_from(hex::decode(text).unwrap().as_slice()).unwrap();
    let leaves = vec![Leaf {
        account: hex32(&payment.account),
        position: payment.nonce,
        block_hash: hex32(&payment.hash),
    }];
    let header = BatchHeader::new(NET, 1, 1, [0; 32], &leaves, 1_000).unwrap();
    let signatures = WITNESS_SEEDS[..3]
        .iter()
        .map(|seed| {
            let pq = pq_seed_of(*seed);
            BatchSignature::sign(&SigningKey::from_bytes(&[*seed; 32]), Some(&pq), &header).unwrap()
        })
        .collect();
    let certificate = BatchCertificate { header, signatures };
    assert!(certificate.to_bytes().len() > 7_000);
    let proof = InclusionProof::build(&NET, &leaves, &leaves[0].account).unwrap();
    assert!(alice.ingest_batch(&certificate).unwrap());
    alice
        .ingest_batch_settlement(&payment, &header.hash(), &proof)
        .unwrap();

    drop(alice);
    let alice = reopen(&alice_flash, &world.config);
    assert_eq!(
        alice.batch_certificate(&header.hash()),
        Some(certificate.clone())
    );
    let ledger = alice.wallet().ledger();
    assert!(ledger.batch_settlement_for(&payment.hash).is_some());
    // The next bundle cites the batch instead of the confirmations.
    let next = {
        let mut alice = alice;
        let block = alice.send(bob.id(), 5 * ARX).unwrap();
        arxia_lattice::bundle::encode(&alice.delta_bundle_batched(&block)).unwrap()
    };
    assert!(next.len() < 1_000, "batched bundle {} B", next.len());
}

#[test]
fn a_power_cut_while_hybrid_confirmations_are_kept_leaves_all_or_nothing() {
    // The receiver's flash is cut after `cut` writes while it records the
    // settlement (three chunked confirmations, in one batch) and the
    // receive block. After power returns it is either not credited, or
    // credited with every confirmation intact.
    let mut world = World::new();
    let (mut alice, _) = world.funded(1, 100 * ARX);
    let bob_seed = 2u8;
    let (bob, bob_flash_template) = world.device(bob_seed);
    let bob_id = bob.id().to_string();
    drop((bob, bob_flash_template));
    let (payment, confirmations) = world.confirm(&mut alice, &bob_id, 25 * ARX);

    let mut outcomes = [0usize; 2];
    for cut in (0..240).step_by(4) {
        let flash = FaultyFlash::healthy();
        let mut bob = open(&flash, &world.config, bob_seed);
        bob.open_account(0).unwrap();
        flash.arm_cut(cut);
        let result = receive_final(&mut bob, &payment, &confirmations, &world.roster);
        drop(bob);
        flash.heal();
        let bob = reopen(&flash, &world.config);
        // The ledger records that the payment is settled; the
        // confirmations themselves are read back from flash.
        let settled = bob
            .wallet()
            .ledger()
            .is_settled(&payment.hash)
            .then(|| bob.settlement_confirmations(&payment.hash));
        if bob.balance() == 25 * ARX {
            outcomes[1] += 1;
            assert_eq!(settled.as_ref().map(Vec::len), Some(3), "cut {cut}");
        } else {
            outcomes[0] += 1;
            assert_eq!(bob.balance(), 0, "cut {cut}");
            assert!(
                result.is_err() || settled.is_some(),
                "cut {cut}: an Ok receive must be credited"
            );
            if let Some(kept) = settled {
                assert_eq!(kept.len(), 3, "cut {cut}: a settlement is whole or absent");
            }
        }
    }
    assert!(
        outcomes[0] > 0 && outcomes[1] > 0,
        "both sides of the cut were reached: {outcomes:?}"
    );
}

/// A batch of one, certified by three post-quantum witnesses, and the
/// payment's inclusion proof.
fn batch_of(payment: &arxia_lattice::Block) -> (BatchCertificate, InclusionProof) {
    let hex32 = |text: &str| <[u8; 32]>::try_from(hex::decode(text).unwrap().as_slice()).unwrap();
    let leaves = vec![Leaf {
        account: hex32(&payment.account),
        position: payment.nonce,
        block_hash: hex32(&payment.hash),
    }];
    let header = BatchHeader::new(NET, 1, 1, [0; 32], &leaves, 1_000).unwrap();
    let signatures = WITNESS_SEEDS[..3]
        .iter()
        .map(|seed| {
            let pq = pq_seed_of(*seed);
            BatchSignature::sign(&SigningKey::from_bytes(&[*seed; 32]), Some(&pq), &header).unwrap()
        })
        .collect();
    let proof = InclusionProof::build(&NET, &leaves, &leaves[0].account).unwrap();
    (BatchCertificate { header, signatures }, proof)
}

#[test]
fn a_snapshot_and_the_records_journaled_after_it_survive_a_power_cycle() {
    // Phase 12: a snapshot of the empty wallet, then everything after it
    // journaled: the issuance certificate, the opening, a payment, its
    // settlement, a batch and the batch settlement.
    let mut world = World::new();
    let flash = FaultyFlash::healthy();
    let mut alice = open(&flash, &world.config, 1);
    alice.checkpoint().unwrap();
    assert_eq!(alice.snapshot_at(), Some(0));
    let mut certificate = IssuanceCertificate::new(alice.id(), 100 * ARX).unwrap();
    certificate
        .sign(world.config.issuance.as_ref().unwrap(), &world.issuer)
        .unwrap();
    alice.open_certified(&certificate).unwrap();
    let (bob, _) = world.device(2);
    let (payment, confirmations) = world.confirm(&mut alice, bob.id(), 10 * ARX);
    alice.ingest_settlement(&payment, &confirmations).unwrap();
    let (batch, proof) = batch_of(&payment);
    let header = batch.header.hash();
    assert!(alice.ingest_batch(&batch).unwrap());
    alice
        .ingest_batch_settlement(&payment, &header, &proof)
        .unwrap();
    drop(alice);

    let alice = reopen(&flash, &world.config);
    assert_eq!(alice.opened_from_snapshot(), Some(0));
    assert_eq!(alice.balance(), 90 * ARX);
    assert_eq!(alice.batch_certificate(&header), Some(batch));
    assert!(alice
        .wallet()
        .ledger()
        .batch_settlement_for(&payment.hash)
        .is_some());
    assert_eq!(alice.settlement_confirmations(&payment.hash).len(), 3);
    let from_snapshot = alice.wallet().ledger().snapshot().unwrap();

    // The same wallet as replaying the whole history.
    let mut storage = alice.into_storage();
    assert!(arxia_storage::StorageBackend::delete(&mut storage, b"w/z").unwrap());
    let full = DurableWallet::open_with_config(storage, world.config.clone()).unwrap();
    assert_eq!(full.opened_from_snapshot(), None);
    assert_eq!(full.wallet().ledger().snapshot().unwrap(), from_snapshot);
}

#[test]
fn a_power_cut_while_the_snapshot_is_written_loses_nothing() {
    // Phase 12: the flash is cut after `cut` writes while the receiver
    // stores its snapshot. After power returns it opens with the same
    // ledger, from the new snapshot or by replaying its history.
    let mut world = World::new();
    let (mut alice, _) = world.funded(1, 100 * ARX);
    let bob_seed = 2u8;
    let (bob, _) = world.device(bob_seed);
    let bob_id = bob.id().to_string();
    drop(bob);
    let (payment, confirmations) = world.confirm(&mut alice, &bob_id, 25 * ARX);

    let mut outcomes = [0usize; 2];
    for cut in 0..80 {
        let flash = FaultyFlash::healthy();
        let mut bob = open(&flash, &world.config, bob_seed);
        bob.open_account(0).unwrap();
        receive_final(&mut bob, &payment, &confirmations, &world.roster).unwrap();
        let expected = bob.wallet().ledger().snapshot().unwrap();
        flash.arm_cut(cut);
        let written = bob.checkpoint().is_ok();
        drop(bob);
        flash.heal();
        let bob = reopen(&flash, &world.config);
        assert_eq!(bob.balance(), 25 * ARX, "cut {cut}");
        assert_eq!(bob.settlement_confirmations(&payment.hash).len(), 3);
        assert_eq!(
            bob.wallet().ledger().snapshot().unwrap(),
            expected,
            "cut {cut}"
        );
        match bob.opened_from_snapshot() {
            Some(_) => outcomes[1] += 1,
            None => {
                assert!(!written, "cut {cut}: a snapshot reported written is used");
                outcomes[0] += 1;
            }
        }
    }
    assert!(
        outcomes[0] > 0 && outcomes[1] > 0,
        "both sides of the cut were reached: {outcomes:?}"
    );
}
