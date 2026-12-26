//! Opening a wallet from its snapshot (phase 12).
//!
//! A wallet takes a snapshot of its pruned ledger every `SNAPSHOT_EVERY`
//! records, and opens from it and the records written after. These
//! tests check that such an open gives the same wallet as replaying the
//! whole history, and that a snapshot that is not this wallet's, under
//! this configuration, is not used.

use std::collections::BTreeMap;

use arxia_lattice::witness::{receive_final, PqRules, Witness, WitnessConfirmation, WitnessRoster};
use arxia_lattice::{DurableWallet, IssuanceCertificate, IssuancePolicy, WalletConfig};
use arxia_storage::{MemoryStorage, StorageBackend};
use ed25519_dalek::SigningKey;

const ARX: u64 = 1_000_000;
const SEEDS: [u8; 4] = [101, 102, 103, 104];

fn config(issuer: &SigningKey, pq_epoch: u32) -> (WalletConfig, WitnessRoster) {
    let policy = IssuancePolicy::new(vec![issuer.verifying_key().to_bytes()], 1).unwrap();
    let keys: Vec<[u8; 32]> = SEEDS
        .iter()
        .map(|s| SigningKey::from_bytes(&[*s; 32]).verifying_key().to_bytes())
        .collect();
    let pq_keys: BTreeMap<[u8; 32], Vec<u8>> = SEEDS
        .iter()
        .zip(&keys)
        .map(|(s, k)| {
            let seed = arxia_lattice::witness::pq_seed(&[*s; 32]);
            (*k, arxia_crypto::ml_dsa::public_key(&seed))
        })
        .collect();
    let roster = WitnessRoster::new(keys.iter().map(|k| (*k, 10)).collect())
        .unwrap()
        .with_pq(PqRules {
            epoch: pq_epoch,
            keys: pq_keys,
            cutoff: false,
            issuer_threshold: 0,
            issuers: Vec::new(),
        });
    (
        WalletConfig {
            issuance: Some(policy),
            witnesses: Some(roster.clone()),
        },
        roster,
    )
}

/// A copy of `storage`, without the snapshot if `snapshot` is false.
fn copy(storage: &MemoryStorage, snapshot: bool) -> MemoryStorage {
    let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    storage
        .scan_prefix(b"", &mut |key, value| {
            if snapshot || key != b"w/z" {
                records.push((key.to_vec(), value.to_vec()));
            }
            true
        })
        .unwrap();
    let mut out = MemoryStorage::default();
    for (key, value) in &records {
        out.put(key, value).unwrap();
    }
    out
}

fn count(storage: &MemoryStorage, prefix: &[u8]) -> usize {
    let mut n = 0;
    storage
        .scan_prefix(prefix, &mut |_key, _value| {
            n += 1;
            true
        })
        .unwrap();
    n
}

struct Run {
    config: WalletConfig,
    witness: MemoryStorage,
    bob: MemoryStorage,
}

/// Alice pays Bob `n` times under three witnesses; Bob pays Carol every
/// tenth block of his chain.
fn run(n: usize) -> Run {
    let issuer = SigningKey::from_bytes(&[200; 32]);
    let (config, roster) = config(&issuer, 1);
    let mut alice =
        DurableWallet::open_with_entropy(MemoryStorage::default(), config.clone(), || [1; 32])
            .unwrap();
    let mut certificate = IssuanceCertificate::new(alice.id(), 10_000 * ARX).unwrap();
    certificate
        .sign(config.issuance.as_ref().unwrap(), &issuer)
        .unwrap();
    alice.open_certified(&certificate).unwrap();
    let mut bob =
        DurableWallet::open_with_entropy(MemoryStorage::default(), config.clone(), || [2; 32])
            .unwrap();
    bob.open_account(0).unwrap();
    let carol = arxia_lattice::chain::AccountChain::from_seed(&[3; 32])
        .id()
        .to_string();
    let mut witnesses: Vec<Witness<MemoryStorage>> = SEEDS[..3]
        .iter()
        .map(|s| {
            Witness::new(
                DurableWallet::open_with_entropy(MemoryStorage::default(), config.clone(), || {
                    [*s; 32]
                })
                .unwrap(),
            )
        })
        .collect();
    let confirm = |witnesses: &mut Vec<Witness<MemoryStorage>>, bundle: &_| {
        witnesses
            .iter_mut()
            .map(|w| {
                let (heard, _) = w.ingest_bundle(bundle).unwrap();
                w.confirm(&heard).unwrap()
            })
            .collect::<Vec<WitnessConfirmation>>()
    };
    for _ in 0..n {
        let payment = alice.send(bob.id(), ARX).unwrap();
        let bundle = alice.delta_bundle(&payment);
        let confirmations = confirm(&mut witnesses, &bundle);
        alice.ingest_settlement(&payment, &confirmations).unwrap();
        bob.ingest_bundle(&bundle).unwrap();
        receive_final(&mut bob, &payment, &confirmations, &roster).unwrap();
        if bob.chain().len() % 10 == 0 {
            let spend = bob.send(&carol, ARX / 2).unwrap();
            let bundle = bob.delta_bundle(&spend);
            let confirmations = confirm(&mut witnesses, &bundle);
            bob.ingest_settlement(&spend, &confirmations).unwrap();
        }
    }
    Run {
        config,
        witness: witnesses.remove(0).into_wallet().into_storage(),
        bob: bob.into_storage(),
    }
}

/// What an opened wallet holds, to compare two opens.
fn state(wallet: &DurableWallet<MemoryStorage>) -> (u64, Vec<String>, String, Vec<u8>) {
    (
        wallet.balance(),
        wallet.chain().iter().map(|b| b.hash.clone()).collect(),
        format!("{:?}", wallet.wallet().ledger().counts()),
        wallet.wallet().ledger().snapshot().unwrap(),
    )
}

#[test]
fn opening_from_the_snapshot_gives_the_same_wallet_as_the_full_replay() {
    let run = run(40);
    for storage in [&run.witness, &run.bob] {
        // The wallet took snapshots on its own along the way.
        assert!(count(storage, b"w/z") == 1, "a snapshot was taken");
        let from_snapshot =
            DurableWallet::open_with_config(copy(storage, true), run.config.clone()).unwrap();
        assert!(from_snapshot.opened_from_snapshot().is_some());
        let full =
            DurableWallet::open_with_config(copy(storage, false), run.config.clone()).unwrap();
        assert_eq!(full.opened_from_snapshot(), None);
        assert_eq!(state(&from_snapshot), state(&full));
    }
}

#[test]
fn records_written_after_the_snapshot_are_journaled_and_replayed() {
    let run = run(40);
    let mut bob =
        DurableWallet::open_with_config(copy(&run.bob, true), run.config.clone()).unwrap();
    bob.checkpoint().unwrap();
    let at = bob.snapshot_at().unwrap();
    let storage = bob.into_storage();
    assert_eq!(
        count(&storage, b"w/j/"),
        0,
        "the snapshot covers the journal"
    );

    // More payments on top of that storage: settlements after the
    // snapshot are journaled.
    let mut bob = DurableWallet::open_with_config(storage, run.config.clone()).unwrap();
    let carol = arxia_lattice::chain::AccountChain::from_seed(&[3; 32])
        .id()
        .to_string();
    let mut witnesses: Vec<Witness<MemoryStorage>> = SEEDS[..3]
        .iter()
        .map(|s| {
            Witness::new(
                DurableWallet::open_with_entropy(
                    MemoryStorage::default(),
                    run.config.clone(),
                    || [*s; 32],
                )
                .unwrap(),
            )
        })
        .collect();
    for _ in 0..3 {
        let spend = bob.send(&carol, ARX / 4).unwrap();
        let bundle = bob.delta_bundle(&spend);
        let confirmations: Vec<WitnessConfirmation> = witnesses
            .iter_mut()
            .map(|w| {
                let (heard, _) = w.ingest_bundle(&bundle).unwrap();
                w.confirm(&heard).unwrap()
            })
            .collect();
        bob.ingest_settlement(&spend, &confirmations).unwrap();
    }
    assert_eq!(bob.snapshot_at(), Some(at), "no new snapshot yet");
    let storage = bob.into_storage();
    assert_eq!(
        count(&storage, b"w/j/"),
        3,
        "one journal record per settlement"
    );

    let reopened =
        DurableWallet::open_with_config(copy(&storage, true), run.config.clone()).unwrap();
    assert_eq!(reopened.opened_from_snapshot(), Some(at));
    let full = DurableWallet::open_with_config(copy(&storage, false), run.config.clone()).unwrap();
    assert_eq!(state(&reopened), state(&full));
    // The journaled settlements were applied: the chain is pruned to them.
    assert!(reopened.chain().len() <= arxia_lattice::ledger::PRUNE_KEEP);
}

#[test]
fn a_snapshot_that_does_not_verify_is_not_used() {
    let run = run(40);
    let mut storage = copy(&run.witness, true);
    let mut record = storage.get(b"w/z").unwrap().unwrap();
    let middle = record.len() / 2;
    record[middle] ^= 1;
    storage.put(b"w/z", &record).unwrap();
    let opened = DurableWallet::open_with_config(storage, run.config.clone()).unwrap();
    assert_eq!(opened.opened_from_snapshot(), None);
    let full =
        DurableWallet::open_with_config(copy(&run.witness, false), run.config.clone()).unwrap();
    assert_eq!(state(&opened), state(&full));
}

#[test]
fn a_snapshot_under_another_configuration_is_not_used() {
    let run = run(40);
    let issuer = SigningKey::from_bytes(&[200; 32]);
    // The same witnesses under another post-quantum epoch number: the
    // history opens under it, but not from the snapshot bound to epoch 1.
    let (other, _) = config(&issuer, 2);
    let opened = DurableWallet::open_with_config(copy(&run.witness, true), other.clone()).unwrap();
    assert_eq!(opened.opened_from_snapshot(), None);
    let full = DurableWallet::open_with_config(copy(&run.witness, false), other).unwrap();
    assert_eq!(state(&opened), state(&full));
    // Under its own configuration, the snapshot is used.
    let own =
        DurableWallet::open_with_config(copy(&run.witness, true), run.config.clone()).unwrap();
    assert!(own.opened_from_snapshot().is_some());
}

/// A witness that heard only Alice's second payment holds a settled
/// block whose account's earlier blocks it never had. Under the
/// network's configuration that replays (the settlement is restored
/// first); under the default one it does not. The device's identity
/// must still be readable, without opening the ledger.
#[test]
fn the_seed_is_read_without_the_ledger_a_late_witness_cannot_replay_without_witnesses() {
    let issuer = SigningKey::from_bytes(&[200; 32]);
    let (config, _roster) = config(&issuer, 1);
    let mut alice =
        DurableWallet::open_with_entropy(MemoryStorage::default(), config.clone(), || [1; 32])
            .unwrap();
    let mut certificate = IssuanceCertificate::new(alice.id(), 10_000 * ARX).unwrap();
    certificate
        .sign(config.issuance.as_ref().unwrap(), &issuer)
        .unwrap();
    alice.open_certified(&certificate).unwrap();
    let bob = arxia_lattice::chain::AccountChain::from_seed(&[2; 32])
        .id()
        .to_string();
    let open = |seed: u8| {
        Witness::new(
            DurableWallet::open_with_entropy(MemoryStorage::default(), config.clone(), || {
                [seed; 32]
            })
            .unwrap(),
        )
    };
    let mut early: Vec<Witness<MemoryStorage>> = SEEDS[..3].iter().map(|s| open(*s)).collect();
    let late = open(SEEDS[3]);

    // The first payment: the late witness hears nothing of it.
    let first = alice.send(&bob, ARX).unwrap();
    let bundle = alice.delta_bundle(&first);
    let confirmations: Vec<WitnessConfirmation> = early
        .iter_mut()
        .map(|w| {
            let (heard, _) = w.ingest_bundle(&bundle).unwrap();
            w.confirm(&heard).unwrap()
        })
        .collect();
    alice.ingest_settlement(&first, &confirmations).unwrap();

    // The second: the late witness learns it is settled, as a peer
    // passes on the block and its confirmations.
    let second = alice.send(&bob, ARX).unwrap();
    let bundle = alice.delta_bundle(&second);
    let confirmations: Vec<WitnessConfirmation> = early
        .iter_mut()
        .map(|w| {
            let (heard, _) = w.ingest_bundle(&bundle).unwrap();
            w.confirm(&heard).unwrap()
        })
        .collect();
    let mut late_wallet = late.into_wallet();
    late_wallet
        .ingest_settlement(&second, &confirmations)
        .unwrap();
    late_wallet.ingest(&second).unwrap();
    let storage = late_wallet.into_storage();

    let opened = DurableWallet::open_with_config(copy(&storage, true), config.clone()).unwrap();
    assert!(opened.chain().is_empty());
    assert!(
        DurableWallet::open(copy(&storage, true)).is_err(),
        "the default configuration cannot restore the settlement"
    );
    assert_eq!(
        DurableWallet::stored_seed(&storage, None).unwrap(),
        Some([SEEDS[3]; 32])
    );
    assert_eq!(
        DurableWallet::<MemoryStorage>::stored_seed(&MemoryStorage::default(), None).unwrap(),
        None
    );
}

/// Under a post-quantum roster a payment's settlement is about 10 KB of
/// signatures, which an open verifies again for every record after the
/// snapshot. The wallet snapshots by bytes too, so an open replays at
/// most about `SNAPSHOT_BYTES` and one payment, whenever it happens
/// (phase 13: on the phone, 64 records took up to 3 s at every open).
#[test]
fn an_open_replays_at_most_about_snapshot_bytes() {
    use arxia_lattice::durable::SNAPSHOT_BYTES;
    let one_payment = 16 * 1024;
    for n in [5, 13, 21, 40] {
        let run = run(n);
        for storage in [&run.witness, &run.bob] {
            let opened =
                DurableWallet::open_with_config(copy(storage, true), run.config.clone()).unwrap();
            println!(
                "after {n} payments: open from {:?} replays {} B (full replay {} B)",
                opened.opened_from_snapshot(),
                opened.replay_bytes(),
                DurableWallet::open_with_config(copy(storage, false), run.config.clone())
                    .unwrap()
                    .replay_bytes()
            );
            assert!(
                opened.replay_bytes() < SNAPSHOT_BYTES + one_payment,
                "after {n} payments the open replayed {} bytes",
                opened.replay_bytes()
            );
            let full =
                DurableWallet::open_with_config(copy(storage, false), run.config.clone()).unwrap();
            assert!(full.replay_bytes() >= opened.replay_bytes());
            assert_eq!(state(&opened), state(&full));
        }
    }
}
