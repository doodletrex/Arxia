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
//! grows with the accounts, not with the payments.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicIsize, Ordering};

use arxia_lattice::witness::{receive_final, PqRules, Witness, WitnessConfirmation, WitnessRoster};
use arxia_lattice::{DurableWallet, IssuanceCertificate, IssuancePolicy, WalletConfig};
use arxia_storage::MemoryStorage;
use ed25519_dalek::SigningKey;

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_add(
            new_size as isize - layout.size() as isize,
            Ordering::Relaxed,
        );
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

/// Live heap held by a wallet reopened from `storage`.
fn held_after_reopen(storage: MemoryStorage, config: &WalletConfig) -> (isize, MemoryStorage) {
    let before = LIVE.load(Ordering::Relaxed);
    let wallet = DurableWallet::open_with_config(storage, config.clone()).unwrap();
    let held = LIVE.load(Ordering::Relaxed) - before;
    println!(
        "  {:?}, own chain {}",
        wallet.wallet().ledger().counts(),
        wallet.chain().len()
    );
    (held, wallet.into_storage())
}

/// Run `n` payments; return the heap a reopened witness and a reopened
/// receiver hold.
fn scenario(n: usize) -> (isize, isize) {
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
    for _ in 0..n {
        let payment = alice.send(bob.id(), ARX).unwrap();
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
    let (w, _) = held_after_reopen(witness_store, &config);
    let (b, _) = held_after_reopen(bob.into_storage(), &config);
    (w, b)
}

#[test]
fn memory_held_after_reopening_grows_with_accounts_not_payments() {
    let (w10, b10) = scenario(10);
    let (w40, b40) = scenario(40);
    let per_payment = |a: isize, b: isize| (b - a) / 30;
    println!(
        "reopened witness: {w10} B after 10 payments, {w40} B after 40 ({} B per payment)",
        per_payment(w10, w40)
    );
    println!(
        "reopened receiver: {b10} B after 10 payments, {b40} B after 40 ({} B per payment)",
        per_payment(b10, b40)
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
}
