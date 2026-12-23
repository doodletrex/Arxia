//! A standalone post-quantum Arxia witness on a LilyGO LoRa32 v2.1
//! (ESP32-PICO-D4, SX1276).
//!
//! The board holds the witness's keys, its ledger on its own flash, and
//! every decision:
//! - it replays the payment bundles it is asked about under the ledger
//!   rules;
//! - it refuses a second block for a position it holds;
//! - it signs hybrid confirmations (Ed25519 and ML-DSA-44) under the
//!   post-quantum roster built into it;
//! - it signs freshness attestations from its own record of syncing with
//!   the other witnesses.
//!
//! It reaches the Reticulum network through a bridge, with plain
//! Reticulum packets on the RNodes' own LoRa channel
//! (`arxia_rns_link`). The bridge forwards requests and peers' sync
//! items, signed with the key commissioned here, and the board answers.
//!
//! - **Core 0** runs the radio: it receives frames for the board's
//!   destination, and sends queued frames within the EU duty cycle (at
//!   most 9% of any hour, below the 10% limit).
//! - **Core 1** runs the witness, on a 168 KiB stack. ML-DSA-44 signing
//!   needs about 137 KiB, more than the main stack has. The stack's
//!   high-water mark is reported after every request.
//!
//! Serial lines, one each: `ARXIA-WITNESS boot …`,
//! `KEY ed25519=… mldsa=…`, `WITNESS epoch=… weight=…/…`,
//! `CONFIRMED …`, `REFUSED …`, `SYNCED …`, `STATUS …`, `AIR …`,
//! `HALT …`.

#![no_std]
#![no_main]
// In key mode the witness code is compiled out.
#![cfg_attr(not(commissioned), allow(dead_code, unused_imports))]

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicU32, Ordering};

use arxia_lattice::bundle::{decode, encode, Frame};
use arxia_lattice::witness::Witness;
use arxia_lattice::{DurableWallet, EquivocationProof, IssuancePolicy, RosterChain, WalletConfig};
use arxia_radio::{Bandwidth, RadioConfig, Sx127x};
use arxia_rns_link as link;
use arxia_storage::ChunkedStorage;
use arxia_storage_flash::{FlashStorage, MAX_VALUE_LEN};
use critical_section::Mutex;
use ed25519_dalek::{Signer, SigningKey};
use embassy_embedded_hal::adapter::BlockingAsync;
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::delay::Delay;
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::main;
use esp_hal::rng::{Trng, TrngSource};
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::system::{CpuControl, Stack};
use esp_hal::time::{Instant, Rate};
use esp_println::println;

esp_bootloader_esp_idf::esp_app_desc!();

/// The flash region the wallet owns: the last mebibyte of the 4 MiB
/// part. Commissioning erases the chip once; reflashing the firmware
/// writes the application area only, so the seed and ledger stay.
const RANGE: core::ops::Range<u32> = 0x30_0000..0x40_0000;

#[cfg(commissioned)]
mod commission {
    pub const CHAIN: &[u8] = include_bytes!(concat!(env!("ARXIA_COMMISSION"), "/roster.chain"));
    pub const GENESIS: &[u8] = include_bytes!(concat!(env!("ARXIA_COMMISSION"), "/genesis"));
    pub const ISSUERS: &[u8] = include_bytes!(concat!(env!("ARXIA_COMMISSION"), "/issuers"));
    pub const BRIDGE: &[u8] = include_bytes!(concat!(env!("ARXIA_COMMISSION"), "/bridge"));
    pub const UP: &[u8] = include_bytes!(concat!(env!("ARXIA_COMMISSION"), "/up"));
    pub const DOWN: &[u8] = include_bytes!(concat!(env!("ARXIA_COMMISSION"), "/down"));
}

/// Domain of a freshness attestation (arxia-rns `freshness`, v2).
const FRESHNESS_DOMAIN: &[u8] = b"arxia-rns-freshness-v2";
/// Airtime allowed per rolling hour, in milliseconds: 9% of 3,600 s.
const AIRTIME_MS_PER_HOUR: u64 = 324_000;

static RX: Mutex<RefCell<VecDeque<Vec<u8>>>> = Mutex::new(RefCell::new(VecDeque::new()));
static TX: Mutex<RefCell<VecDeque<Vec<u8>>>> = Mutex::new(RefCell::new(VecDeque::new()));
static AIR_MS: AtomicU32 = AtomicU32::new(0);
/// Size of the witness core's stack. ML-DSA-44 signing alone peaks at
/// about 137 KiB; a confirmation adds the bundle replay around it.
const WITNESS_STACK_LEN: usize = 172_032;
static mut WITNESS_STACK: Stack<WITNESS_STACK_LEN> = Stack::new();
static STACK_USED: AtomicU32 = AtomicU32::new(0);
static RX_FRAMES: AtomicU32 = AtomicU32::new(0);
static TX_FRAMES: AtomicU32 = AtomicU32::new(0);

macro_rules! halt {
    ($($arg:tt)*) => {{
        println!("HALT {}", format_args!($($arg)*));
        loop {
            core::hint::spin_loop();
        }
    }};
}

type Store = ChunkedStorage<FlashStorage<BlockingAsync<esp_storage::FlashStorage<'static>>>>;

#[main]
fn main() -> ! {
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    // The heap lives in RAM the bootloader used (98 KiB, about 14 KiB in
    // use); ordinary RAM goes to the witness core's stack.
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);
    println!(
        "ARXIA-WITNESS boot region={:#x}..{:#x} stack={} unpainted={}",
        RANGE.start, RANGE.end, WITNESS_STACK_LEN, PAINT_FROM
    );

    let _entropy = TrngSource::new(p.RNG, p.ADC1);
    let Ok(trng) = Trng::try_new() else {
        halt!("no true random source");
    };
    // The witness core writes the flash while the radio core runs; a
    // write parks the radio core for its duration (cache off on both).
    let flash = BlockingAsync::new(esp_storage::FlashStorage::new(p.FLASH).multicore_auto_park());
    let store: Store = match FlashStorage::mount(flash, RANGE) {
        Ok(store) => ChunkedStorage::new(store, MAX_VALUE_LEN),
        Err(failure) => halt!("unmountable error={}", failure.error),
    };

    // The radio, on the RNodes' channel and settings: 869.525 MHz, SF8,
    // 125 kHz, CR 4/5, 14 dBm, RNode's 18-symbol preamble (register 14),
    // sync word 0x12, explicit header, CRC on.
    let spi = Spi::new(
        p.SPI2,
        SpiConfig::default().with_frequency(Rate::from_mhz(8)),
    )
    .unwrap()
    .with_sck(p.GPIO5)
    .with_mosi(p.GPIO27)
    .with_miso(p.GPIO19);
    let cs = Output::new(p.GPIO18, Level::High, OutputConfig::default());
    let spi = ExclusiveDevice::new(spi, cs, Delay::new()).unwrap_or_else(|_| halt!("spi"));
    let reset = Output::new(p.GPIO23, Level::High, OutputConfig::default());
    let mut config = RadioConfig::at(869_525_000);
    config.spreading_factor = 8;
    config.bandwidth = Bandwidth::Khz125;
    config.coding_rate = 5;
    config.tx_power_dbm = 14;
    config.preamble_symbols = 14;
    config.sync_word = 0x12;
    let Ok(mut radio) = Sx127x::new(spi, reset, Delay::new(), config) else {
        halt!("radio");
    };

    let mut cpu = CpuControl::new(p.CPU_CTRL);
    #[allow(static_mut_refs)]
    let _witness = cpu
        .start_app_core(unsafe { &mut WITNESS_STACK }, move || {
            paint_stack();
            witness(store, trng)
        })
        .unwrap_or_else(|_| halt!("second core"));

    // Core 0: the radio.
    #[cfg(commissioned)]
    let down: [u8; 16] = commission::DOWN.try_into().unwrap();
    #[cfg(not(commissioned))]
    let down = [0u8; 16];
    let mut buffer = [0u8; 256];
    let mut sent: VecDeque<(u64, u64)> = VecDeque::new();
    let boot = Instant::now();
    let mut last_heard: u64 = 0;
    let mut next_beat: u64 = 30_000;
    let mut hold_until: u64 = 0;
    let mut backoff: u32 = u32::from(down[0]) << 8 | 0x5a;
    radio.start_receive().ok();
    loop {
        if let Ok(Some(got)) = radio.poll_receive(&mut buffer) {
            if let Ok(frame) = link::from_air(&buffer[..got.len], &down) {
                critical_section::with(|cs| RX.borrow_ref_mut(cs).push_back(frame.to_vec()));
                RX_FRAMES.fetch_add(1, Ordering::Relaxed);
            }
            last_heard = boot.elapsed().as_millis();
            radio.start_receive().ok();
        }
        let now_ms = boot.elapsed().as_millis();
        if now_ms >= next_beat {
            println!(
                "RADIO alive rx={} tx={} air_ms={} queued={}",
                RX_FRAMES.load(Ordering::Relaxed),
                TX_FRAMES.load(Ordering::Relaxed),
                AIR_MS.load(Ordering::Relaxed),
                critical_section::with(|cs| TX.borrow_ref(cs).len())
            );
            next_beat = now_ms + 30_000;
        }
        // Listen before talk, as the RNodes do: an RNode cannot hear while
        // it sends, and the board answers within milliseconds of a request.
        if now_ms < hold_until || now_ms - last_heard < 300 {
            continue;
        }
        let busy = radio.receiving().unwrap_or(true) || radio.channel_rssi().unwrap_or(0) > -95;
        if busy {
            backoff = backoff.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            hold_until = now_ms + 100 + u64::from((backoff >> 16) % 600);
            continue;
        }
        while sent.front().is_some_and(|(at, _)| now_ms - at > 3_600_000) {
            sent.pop_front();
        }
        let used: u64 = sent.iter().map(|(_, ms)| ms).sum();
        AIR_MS.store(used as u32, Ordering::Relaxed);
        if used >= AIRTIME_MS_PER_HOUR {
            continue;
        }
        let next = critical_section::with(|cs| TX.borrow_ref_mut(cs).pop_front());
        if let Some(frame) = next {
            let started = Instant::now();
            if radio.transmit(&frame, 3_000).is_err() {
                println!("TX error");
            }
            sent.push_back((now_ms, started.elapsed().as_millis()));
            TX_FRAMES.fetch_add(1, Ordering::Relaxed);
            radio.start_receive().ok();
            // A short gap lets the bridge's RNode answer between frames.
            Delay::new().delay_millis(40);
        }
    }
}

/// Core 1: the witness.
fn witness(store: Store, trng: Trng) {
    let seed_source = || {
        let mut seed = [0u8; 32];
        trng.read(&mut seed);
        seed
    };
    #[cfg(not(commissioned))]
    {
        // Key mode: make or load the seed with no roster yet, and print
        // the public keys a roster certificate must name.
        let wallet =
            match DurableWallet::open_with_entropy(store, WalletConfig::default(), seed_source) {
                Ok(wallet) => wallet,
                Err(error) => halt!("wallet error={}", error),
            };
        print_keys(&wallet.wallet().seed());
        println!("KEYMODE build with ARXIA_COMMISSION to run as a witness");
        loop {
            core::hint::spin_loop();
        }
    }
    #[cfg(commissioned)]
    {
        // Message ids start somewhere new at every boot: the bridge
        // drops a message id it completed recently, and the same ids
        // after a reboot would look like repeats.
        let mut first = [0u8; 2];
        trng.read(&mut first);
        run(store, seed_source, u16::from_be_bytes(first))
    }
}

#[cfg_attr(commissioned, allow(dead_code))]
fn print_keys(seed: &[u8; 32]) {
    let key = SigningKey::from_bytes(seed);
    let pq = arxia_crypto::ml_dsa::public_key(&arxia_lattice::witness::pq_seed(seed));
    println!(
        "KEY ed25519={} mldsa={}",
        hex::encode(key.verifying_key().to_bytes()),
        hex::encode(pq)
    );
}

/// Where painting starts: esp-hal puts the guard word and the core's
/// start-up closure (with what it captured: the store, with its own
/// buffers, and the random source) at the physical bottom of the stack,
/// which must stay intact. 8 KiB of margin above them.
const PAINT_FROM: usize =
    (core::mem::size_of::<Store>() + core::mem::size_of::<Trng>() + 8 * 1024 + 255) & !255;

/// What stays unpainted at the top: the core's start-up frame and the
/// closure's frame, which holds the store it captured.
const PAINT_TOP_MARGIN: usize = 24 * 1024;

/// Fill the witness core's stack with a pattern between [`PAINT_FROM`]
/// and [`PAINT_TOP_MARGIN`] below the top, before the witness runs deep,
/// so the high-water mark can be read later.
fn paint_stack() {
    #[allow(static_mut_refs)]
    let bottom = unsafe { WITNESS_STACK.mem.as_ptr() as usize };
    for at in bottom + PAINT_FROM..bottom + WITNESS_STACK_LEN - PAINT_TOP_MARGIN {
        unsafe { (at as *mut u8).write_volatile(0xA5) };
    }
}

/// Bytes of the witness core's stack used so far (high-water mark),
/// counted from the top. It reads as `WITNESS_STACK_LEN - PAINT_FROM` once
/// the use reaches the unpainted bottom.
fn stack_used() -> u32 {
    #[allow(static_mut_refs)]
    let bottom = unsafe { WITNESS_STACK.mem.as_ptr() as usize };
    let untouched = (bottom + PAINT_FROM..bottom + WITNESS_STACK_LEN - PAINT_TOP_MARGIN)
        .take_while(|&at| unsafe { (at as *const u8).read_volatile() } == 0xA5)
        .count();
    let used = (WITNESS_STACK_LEN - PAINT_FROM - untouched) as u32;
    STACK_USED.store(used, Ordering::Relaxed);
    used
}

/// The bridge's clock, carried forward with the board's own timer.
struct Clock {
    at: Option<(u32, Instant)>,
}

impl Clock {
    fn set(&mut self, now: u32) {
        self.at = Some((now, Instant::now()));
    }
    fn now(&self) -> u32 {
        match self.at {
            Some((now, at)) => now + (at.elapsed().as_secs() as u32),
            None => 0,
        }
    }
}

#[cfg(commissioned)]
fn run(store: Store, seed_source: impl FnOnce() -> [u8; 32], first_message_id: u16) {
    let started = Instant::now();
    // ML-DSA signing needs 24.7 KB of heap in one piece for its expanded
    // key. Parsing the roster chain and replaying the ledger leave the heap
    // in smaller pieces, so a block that size is set aside first of all, and
    // given back just for the moment of signing (see `confirm`).
    let mut reserve = Some(alloc::vec::Vec::<u8>::with_capacity(RESERVE_LEN));
    let genesis: [u8; 32] = commission::GENESIS.try_into().unwrap();
    // The chain is checked (every governance signature) and only what the
    // witness needs is kept: the parsed certificates hold ~23 KB, and
    // ML-DSA signing needs 24.7 KB of heap at once for its expanded key.
    let (epoch, roster, weights) = {
        let chain = match RosterChain::from_bytes(&genesis, commission::CHAIN) {
            Ok(chain) => chain,
            Err(error) => halt!("roster error={}", error),
        };
        let latest = chain.latest().body();
        let roster = match latest.roster() {
            Ok(roster) => roster,
            Err(error) => halt!("roster error={}", error),
        };
        let weights: BTreeMap<[u8; 32], u64> =
            latest.witnesses.iter().map(|w| (w.key, w.weight)).collect();
        (latest.epoch, roster, weights)
    };
    let threshold = commission::ISSUERS[0] as usize;
    let issuers: Vec<[u8; 32]> = commission::ISSUERS[1..]
        .chunks(32)
        .map(|k| k.try_into().unwrap())
        .collect();
    let Ok(policy) = IssuancePolicy::new(issuers, threshold) else {
        halt!("issuance policy");
    };
    let pq = roster.pq().is_some();
    // A board commissioned for another network keeps its seed (its key is
    // what the new roster names) but not that network's ledger: it would
    // not replay under this network's issuers, and it is not this
    // network's history.
    let mut store = store;
    if let Err(error) = forget_other_network(&mut store, &genesis) {
        halt!("recommission error={}", error);
    }
    let config = WalletConfig {
        issuance: Some(policy),
        witnesses: Some(roster),
    };
    let wallet = match DurableWallet::open_with_entropy(store, config, seed_source) {
        Ok(wallet) => wallet,
        Err(error) => halt!("wallet error={}", error),
    };
    let seed = wallet.wallet().seed();
    let key = SigningKey::from_bytes(&seed);
    let own = key.verifying_key().to_bytes();
    // Commissioned, the ML-DSA key is already in the roster: print only
    // the Ed25519 key, and keep the 24.7 KB that deriving the other takes.
    println!(
        "KEY ed25519={} heap_free={} ledger_settlements={}",
        hex::encode(own),
        esp_alloc::HEAP.free(),
        wallet.wallet().ledger().settlements().count()
    );
    let own_weight = weights.get(&own).copied().unwrap_or(0);
    let total: u64 = weights.values().sum();
    if own_weight == 0 {
        halt!("this board is not a witness of epoch {}", epoch);
    }
    println!(
        "WITNESS epoch={} weight={}/{} pq={} held={} heap_free={} ready_ms={}",
        epoch,
        own_weight,
        total,
        pq,
        wallet.history().map(|h| h.len()).unwrap_or(0),
        esp_alloc::HEAP.free(),
        started.elapsed().as_millis()
    );
    let mut witness = Witness::new(wallet);
    let bridge: [u8; 32] = commission::BRIDGE.try_into().unwrap();
    let up: [u8; 16] = commission::UP.try_into().unwrap();
    let mut clock = Clock { at: None };
    let mut last_ok: BTreeMap<[u8; 32], u32> = BTreeMap::new();
    // Memory is the limit here (98 KiB of heap, of which ML-DSA signing
    // takes 24.7 KiB at once): at most two incomplete messages and two
    // cached answers are held.
    let mut reassembler = link::Reassembler::new(2);
    let mut answered: VecDeque<(u32, Vec<u8>, u8)> = VecDeque::new();
    let mut message_id: u16 = first_message_id;
    let mut sequence: u8 = 0;
    let mut beat = Instant::now();

    let synced_at = |last_ok: &BTreeMap<[u8; 32], u32>, now: u32| -> u32 {
        // As arxia-rns `freshness.synced_at`: the latest time T such that
        // this witness and the peers it fully synced with at or after T
        // hold more than two thirds of the roster weight.
        let mut got = own_weight;
        if got * 3 > total * 2 {
            return now;
        }
        let mut times: Vec<(u32, [u8; 32])> = last_ok.iter().map(|(k, t)| (*t, *k)).collect();
        times.sort_unstable_by(|a, b| b.cmp(a));
        for (t, peer) in times {
            got += weights.get(&peer).copied().unwrap_or(0);
            if got * 3 > total * 2 {
                return t;
            }
        }
        0
    };

    loop {
        let frame = critical_section::with(|cs| RX.borrow_ref_mut(cs).pop_front());
        let Some(frame) = frame else {
            if beat.elapsed().as_secs() >= 30 {
                println!(
                    "WITNESS alive heap_free={} stack_used={}",
                    esp_alloc::HEAP.free(),
                    stack_used()
                );
                beat = Instant::now();
            }
            core::hint::spin_loop();
            continue;
        };
        if frame.len() >= link::FRAME_HEADER_LEN {
            println!(
                "RX id={:04x} attempt={} frame={}/{}",
                u16::from_be_bytes([frame[0], frame[1]]),
                frame[2],
                frame[3] + 1,
                frame[4]
            );
        }
        let Ok(Some((_, message))) = reassembler.feed(&frame) else {
            continue;
        };
        let down = match link::Downlink::open_vec(message, &bridge) {
            Ok(down) => down,
            Err(error) => {
                println!("DOWN refused {:?}", error);
                continue;
            }
        };
        clock.set(down.now);
        // A request answered before: the answer was lost on the way.
        // Send it again, as a new attempt, without doing the work again.
        if let Some(entry) = answered
            .iter_mut()
            .find(|(request, _, _)| *request == down.request)
        {
            entry.2 = entry.2.wrapping_add(1);
            let (_, reply, attempt) = entry.clone();
            send(&up, message_id, attempt, &reply, &mut sequence);
            message_id = message_id.wrapping_add(1);
            continue;
        }
        let t = Instant::now();
        let link::Downlink {
            kind,
            request,
            content,
            ..
        } = down;
        let down = Header { kind, request };
        let reply = match down.kind {
            link::DOWN_CONFIRM => match confirm(&mut witness, content, &mut reserve) {
                Ok((confirmation, hash)) => {
                    let now = clock.now();
                    let synced = synced_at(&last_ok, now);
                    let mut message = FRESHNESS_DOMAIN.to_vec();
                    message.extend_from_slice(&own);
                    message.extend_from_slice(&hash);
                    message.extend_from_slice(&synced.to_be_bytes());
                    message.extend_from_slice(&now.to_be_bytes());
                    message.extend_from_slice(&epoch.to_be_bytes());
                    let mut content =
                        encode(&[Frame::Confirmation(confirmation)]).unwrap_or_default();
                    let at = content.len();
                    content.extend_from_slice(&synced.to_be_bytes());
                    content.extend_from_slice(&now.to_be_bytes());
                    content.extend_from_slice(&epoch.to_be_bytes());
                    content.extend_from_slice(&key.sign(&message).to_bytes());
                    println!(
                        "CONFIRMED request={} hash={} bytes={} synced_age={} us={} stack_used={} heap_free={}",
                        down.request,
                        hex::encode(&hash[..8]),
                        at,
                        if synced == 0 { u32::MAX } else { now - synced },
                        t.elapsed().as_micros(),
                        stack_used(),
                        esp_alloc::HEAP.free()
                    );
                    link::uplink(link::UP_CONFIRMED, down.request, &content)
                }
                Err(reason) => {
                    println!("REFUSED request={} {}", down.request, reason);
                    link::uplink(link::UP_REFUSED, down.request, reason.as_bytes())
                }
            },
            link::DOWN_SYNC => match link::sync_items(&content) {
                Ok((peer, items, complete)) => {
                    let mut taken = 0u16;
                    for (kind, data) in items {
                        if take_in(&mut witness, kind, data) {
                            taken += 1;
                        }
                    }
                    if complete {
                        last_ok.insert(peer, clock.now());
                    }
                    let synced = synced_at(&last_ok, clock.now());
                    println!(
                        "SYNCED peer={} taken={} complete={} synced_at={} us={} heap_free={} stack_used={}",
                        hex::encode(&peer[..4]),
                        taken,
                        complete,
                        synced,
                        t.elapsed().as_micros(),
                        esp_alloc::HEAP.free(),
                        stack_used()
                    );
                    let mut content = peer.to_vec();
                    content.extend_from_slice(&taken.to_be_bytes());
                    content.extend_from_slice(&synced.to_be_bytes());
                    link::uplink(link::UP_SYNCED, down.request, &content)
                }
                Err(_) => link::uplink(link::UP_REFUSED, down.request, b"bad sync message"),
            },
            link::DOWN_STATUS => {
                let mut content = own.to_vec();
                content.extend_from_slice(&synced_at(&last_ok, clock.now()).to_be_bytes());
                let held = witness.wallet().history().map(|h| h.len()).unwrap_or(0) as u32;
                content.extend_from_slice(&held.to_be_bytes());
                content.extend_from_slice(&(esp_alloc::HEAP.free() as u32).to_be_bytes());
                content.extend_from_slice(&epoch.to_be_bytes());
                println!(
                    "STATUS held={} heap_free={} air_ms_last_hour={} stack_used={}",
                    held,
                    esp_alloc::HEAP.free(),
                    AIR_MS.load(Ordering::Relaxed),
                    stack_used()
                );
                link::uplink(link::UP_STATUS, down.request, &content)
            }
            _ => link::uplink(link::UP_REFUSED, down.request, b"unknown request"),
        };
        send(&up, message_id, 0, &reply, &mut sequence);
        message_id = message_id.wrapping_add(1);
        answered.push_back((down.request, reply, 0));
        if answered.len() > 2 {
            answered.pop_front();
        }
    }
}

/// Storage key of the genesis hash the ledger on flash belongs to.
const NETWORK_KEY: &[u8] = b"n/genesis";
/// The durable wallet's seed record (`arxia_lattice::durable`).
const SEED_KEY: &[u8] = b"w/k";

/// If the ledger on flash belongs to another network, delete it, all but
/// the seed, and record this network's genesis hash.
#[cfg(commissioned)]
fn forget_other_network(
    store: &mut Store,
    genesis: &[u8; 32],
) -> Result<(), arxia_core::ArxiaError> {
    use arxia_storage::{BatchOp, StorageBackend};
    if store.get(NETWORK_KEY)?.as_deref() == Some(&genesis[..]) {
        return Ok(());
    }
    let mut stale: Vec<Vec<u8>> = Vec::new();
    store.scan_prefix(b"w/", &mut |key, _| {
        if key != SEED_KEY {
            stale.push(key.to_vec());
        }
        true
    })?;
    for keys in stale.chunks(16) {
        let ops: Vec<BatchOp<'_>> = keys.iter().map(|key| BatchOp::Delete { key }).collect();
        store.apply_batch(&ops)?;
    }
    store.put(NETWORK_KEY, genesis)?;
    println!("RECOMMISSIONED records_removed={}", stale.len());
    Ok(())
}

/// What the answer to a downlink needs once its content is consumed.
struct Header {
    kind: u8,
    request: u32,
}

/// Queue an uplink message for the radio, in link frames.
fn send(up: &[u8; 16], id: u16, attempt: u8, message: &[u8], sequence: &mut u8) {
    let Ok(frames) = link::frames(id, attempt, message) else {
        return;
    };
    critical_section::with(|cs| {
        let mut tx = TX.borrow_ref_mut(cs);
        for frame in frames {
            *sequence = sequence.wrapping_add(0x10);
            tx.push_back(link::air_frame(*sequence, up, &frame));
        }
    });
}

/// Confirm the payment in `bundle`, as `offline_settlement witness`
/// does: replay its history, refuse a frozen position, confirm.
/// Heap set aside for ML-DSA signing: the 24.7 KB expanded key and a
/// little more.
const RESERVE_LEN: usize = 26 * 1024;

fn confirm<S: arxia_storage::StorageBackend>(
    witness: &mut Witness<S>,
    bundle: Vec<u8>,
    reserve: &mut Option<Vec<u8>>,
) -> Result<(arxia_lattice::witness::WitnessConfirmation, [u8; 32]), String> {
    let frames = decode(&bundle).map_err(|e| e.to_string())?;
    drop(bundle);
    let (payment, _) = witness.ingest_bundle(&frames).map_err(|e| e.to_string())?;
    if let Some(proof) = witness
        .wallet()
        .wallet()
        .ledger()
        .equivocation_for(&payment.account)
    {
        if payment.nonce >= proof.nonce() {
            return Err(alloc::format!(
                "account {} is frozen from position {} by an equivocation proof",
                payment.account,
                proof.nonce()
            ));
        }
    }
    // Give the set-aside block back for the expanded key, and take it again.
    drop(reserve.take());
    let confirmed = witness.confirm(&payment);
    *reserve = Some(Vec::with_capacity(RESERVE_LEN));
    let confirmation = confirmed.map_err(|e| e.to_string())?;
    let hash = *confirmation.block_hash();
    Ok((confirmation, hash))
}

/// Take in one item of a peer's sync log, as `offline_settlement
/// ingest` does. Kind 1 or 2: frames (a payment bundle, or proofs);
/// kind 3: a batch, `[certificate length, u32][certificate][leaves]`.
fn take_in<S: arxia_storage::StorageBackend>(
    witness: &mut Witness<S>,
    kind: u8,
    data: &[u8],
) -> bool {
    match kind {
        1 | 2 => {
            let Ok(frames) = decode(data) else {
                return false;
            };
            let mut proof_blocks = Vec::new();
            let mut rest = Vec::new();
            for frame in frames {
                match frame {
                    Frame::EquivocationBlock(block) => proof_blocks.push(block),
                    other => rest.push(other),
                }
            }
            let wallet = witness.wallet_mut();
            for pair in proof_blocks.chunks_exact(2) {
                if let Ok(proof) = EquivocationProof::new(pair[0].clone(), pair[1].clone()) {
                    let _ = wallet.ingest_equivocation(&proof);
                }
            }
            if rest.iter().any(|frame| matches!(frame, Frame::Payment(_))) {
                return wallet
                    .ingest_bundle(&rest)
                    .and_then(|(payment, _)| wallet.ingest(&payment))
                    .is_ok();
            }
            true
        }
        3 => {
            if data.len() < 4 {
                return false;
            }
            let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
            let Some(cert) = data.get(4..4 + len) else {
                return false;
            };
            let leaves = &data[4 + len..];
            let Ok(certificate) = arxia_lattice::anchor::BatchCertificate::from_bytes(cert) else {
                return false;
            };
            let wallet = witness.wallet_mut();
            if wallet.ingest_batch(&certificate).is_err() {
                return false;
            }
            let leaves: Vec<arxia_lattice::anchor::Leaf> = leaves
                .chunks(arxia_lattice::anchor::LEAF_LEN)
                .filter_map(|c| arxia_lattice::anchor::Leaf::from_bytes(c).ok())
                .collect();
            let header = certificate.header.hash();
            for leaf in &leaves {
                let hash = hex::encode(leaf.block_hash);
                let Some(block) = wallet.wallet().ledger().find_block(&hash).cloned() else {
                    continue;
                };
                if let Ok(proof) = arxia_lattice::anchor::InclusionProof::build(
                    &certificate.header.network,
                    &leaves,
                    &leaf.account,
                ) {
                    let _ = wallet.ingest_batch_settlement(&block, &header, &proof);
                }
            }
            true
        }
        _ => false,
    }
}
