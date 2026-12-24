//! How much memory a wallet's ledger holds after it reopens from storage,
//! as its history grows. A counting allocator measures the heap the
//! reopened `DurableWallet` keeps live.
//!
//! The scenario is a witness and a receiver under a post-quantum roster of
//! four witnesses:
//! - Alice pays Bob `n` times, and three witnesses confirm each payment;
//! - each witness takes the payment in;
//! - Bob receives it with its hybrid confirmations, so he keeps a
//!   settlement of about 7.6 KB per payment;
//! - every tenth payment, Bob pays Carol, as a wallet that receives also
//!   spends. His own chain is then settled up to that payment: a delta
//!   bundle carries everything after a wallet's last settled block, so an
//!   unsettled tail stays in memory by design.
//!
//! Phase 11 (ledger kept on storage) bounds what stays in memory: it
//! grows with the accounts, not with the payments. Phase 12 (streaming
//! replay) bounds the peak while the wallet opens in the same way.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicIsize, Ordering};

use arxia_lattice::witness::{receive_final, PqRules, Witness, WitnessConfirmation, WitnessRoster};
use arxia_lattice::{DurableWallet, IssuanceCertificate, IssuancePolicy, WalletConfig};
use arxia_storage::{MemoryStorage, StorageBackend};
use ed25519_dalek::SigningKey;

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

fn grew(by: isize) {
    let now = LIVE.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        grew(new_size as isize - layout.size() as isize);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const ARX: u64 = 1_000_000;
const SEEDS: [u8; 4] = [101, 102, 103, 104];

fn pq_seed_of(seed: u8) -> [u8; 32] {
    arxia_lattice::witness::pq_seed(&[seed; 32])
}

fn config(issuer: &SigningKey) -> (WalletConfig, WitnessRoster) {
    let policy = IssuancePolicy::new(vec![issuer.verifying_key().to_bytes()], 1).unwrap();
    let keys: Vec<[u8; 32]> = SEEDS
        .iter()
        .map(|s| SigningKey::from_bytes(&[*s; 32]).verifying_key().to_bytes())
        .collect();
    let pq_keys: BTreeMap<[u8; 32], Vec<u8>> = SEEDS
        .iter()
        .zip(&keys)
        .map(|(s, k)| (*k, arxia_crypto::ml_dsa::public_key(&pq_seed_of(*s))))
        .collect();
    let roster = WitnessRoster::new(keys.iter().map(|k| (*k, 10)).collect())
        .unwrap()
        .with_pq(PqRules {
            epoch: 1,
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

/// Live heap held by a wallet reopened from `storage`, and the most the
/// heap grew while it opened.
fn held_after_reopen(
    storage: MemoryStorage,
    config: &WalletConfig,
) -> ((isize, isize), MemoryStorage) {
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let started = std::time::Instant::now();
    let wallet = DurableWallet::open_with_config(storage, config.clone()).unwrap();
    let took = started.elapsed();
    let held = LIVE.load(Ordering::Relaxed) - before;
    let peak = PEAK.load(Ordering::Relaxed) - before;
    println!(
        "  {:?}, own chain {}, opened in {took:?} from snapshot {:?}",
        wallet.wallet().ledger().counts(),
        wallet.chain().len(),
        wallet.opened_from_snapshot()
    );
    ((held, peak), wallet.into_storage())
}

/// A copy of `storage` without the wallet's snapshot.
fn without_snapshot(storage: &MemoryStorage) -> MemoryStorage {
    let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    storage
        .scan_prefix(b"", &mut |key, value| {
            if key != b"w/z" {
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

/// (heap held after opening, peak while opening), for a witness and a
/// receiver, opened by a full replay and from the snapshot.
struct Measured {
    w: (isize, isize),
    b: (isize, isize),
    ws: (isize, isize),
    bs: (isize, isize),
}

/// Run `n` payments; measure the reopened witness and receiver.
fn scenario(n: usize) -> Measured {
    let issuer = SigningKey::from_bytes(&[200; 32]);
    let (config, roster) = config(&issuer);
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
    let mut first_payment = None;
    for _ in 0..n {
        let payment = alice.send(bob.id(), ARX).unwrap();
        first_payment.get_or_insert_with(|| payment.clone());
        let bundle = alice.delta_bundle(&payment);
        let confirmations: Vec<WitnessConfirmation> = witnesses
            .iter_mut()
            .map(|w| {
                let (heard, _) = w.ingest_bundle(&bundle).unwrap();
                w.confirm(&heard).unwrap()
            })
            .collect();
        alice.ingest_settlement(&payment, &confirmations).unwrap();
        // Bob holds Alice's chain through the bundle, and the settlement.
        bob.ingest_bundle(&bundle).unwrap();
        receive_final(&mut bob, &payment, &confirmations, &roster).unwrap();
        if bob.chain().len() % 10 == 0 {
            let spend = bob.send(&carol, ARX / 2).unwrap();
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
    }
    let witness_store = witnesses.remove(0).into_wallet().into_storage();
    let bob_store = bob.into_storage();
    // Phase 12: the wallets took a snapshot every SNAPSHOT_EVERY records
    // (none yet after 10 payments). Each is opened twice: replaying the
    // whole history (the snapshot removed), and as stored.
    let (w, _) = held_after_reopen(without_snapshot(&witness_store), &config);
    let (b, _) = held_after_reopen(without_snapshot(&bob_store), &config);
    let (ws, _) = held_after_reopen(witness_store, &config);
    let (bs, bob_store) = held_after_reopen(bob_store, &config);
    // The first payment's receive was pruned from memory with the
    // settled history, and the reopened wallet still refuses to take
    // the payment in twice.
    let mut bob = DurableWallet::open_with_config(bob_store, config.clone()).unwrap();
    let balance = bob.balance();
    assert!(bob.receive(&first_payment.unwrap()).is_err());
    assert_eq!(bob.balance(), balance);
    Measured { w, b, ws, bs }
}

#[test]
fn memory_held_after_reopening_grows_with_accounts_not_payments() {
    let at10 = scenario(10);
    let at40 = scenario(40);
    let ((w10, wp10), (b10, bp10)) = (at10.w, at10.b);
    let ((w40, wp40), (b40, bp40)) = (at40.w, at40.b);
    let per_payment = |a: isize, b: isize| (b - a) / 30;
    let show = |what: &str, a: isize, b: isize| {
        println!(
            "{what}: {a} B after 10 payments, {b} B after 40 ({} B per payment)",
            per_payment(a, b)
        );
    };
    show("reopened witness", w10, w40);
    show("reopened receiver", b10, b40);
    show("witness peak while opening (full replay)", wp10, wp40);
    show("receiver peak while opening (full replay)", bp10, bp40);
    println!(
        "after 40 payments, opened from the snapshot: witness holds {} B (peak {} B), receiver {} B (peak {} B)",
        at40.ws.0, at40.ws.1, at40.bs.0, at40.bs.1
    );
    if std::env::var_os("ARXIA_MEMORY_BASELINE").is_some() {
        return;
    }
    // What stays per payment is the index entry a ledger must keep for
    // every payment it has seen (unreceived, or received once): 32-byte
    // keys, not the payments' bodies.
    // Before phase 11: 8,915 B and 9,851 B per payment (the bodies and
    // every block in memory). After it, the index entries alone, measured
    // at 170 B and 341 B.
    assert!(per_payment(w10, w40) < 300, "witness memory per payment");
    assert!(per_payment(b10, b40) < 500, "receiver memory per payment");
    // Phase 12 (streaming replay): opening reads one block at a time and
    // prunes as it goes. Before it, the peak while opening was the whole
    // history: 27,559 B per payment, about 1 MB after 40 payments.
    assert!(per_payment(wp10, wp40) < 1_000, "witness peak per payment");
    assert!(per_payment(bp10, bp40) < 1_000, "receiver peak per payment");
    assert!(wp40 < 200_000 && bp40 < 200_000, "peak while opening");
    // Opening from the snapshot gives the same wallet, within the same
    // bounds.
    for (snapshot, full) in [(at40.ws, at40.w), (at40.bs, at40.b)] {
        assert!(
            snapshot.0 < full.0 + 8_000,
            "held after opening from the snapshot"
        );
        assert!(snapshot.1 < 200_000, "peak while opening from the snapshot");
    }
}
