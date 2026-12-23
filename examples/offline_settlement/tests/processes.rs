//! Settlement between separate operating-system processes.
//!
//! Every step below is one run of the example binary. The processes
//! share no memory: each device keeps its own database, and the only
//! things that pass between devices are files of frames.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ARX: u64 = 1_000_000;

/// A directory holding an authority, a network file and devices.
struct World {
    root: tempfile::TempDir,
    network: String,
    witnesses: Vec<String>,
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_offline_settlement"))
        .args(args)
        .output()
        .expect("the example binary runs")
}

/// Run a step that must succeed and return what it printed.
fn ok(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// Run a step that must be refused and return the reason.
fn refused(args: &[&str]) -> String {
    let output = run(args);
    assert!(!output.status.success(), "{args:?} was expected to fail");
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

impl World {
    /// An authority and three witnesses of equal weight.
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = |name: &str| root.path().join(name).to_string_lossy().to_string();
        ok(&["authority-init", "--dir", &path("authority")]);

        let witnesses: Vec<String> = (0..3).map(|i| path(&format!("witness-{i}"))).collect();
        let mut args: Vec<String> = vec![
            "network".into(),
            "--issuers".into(),
            Path::new(&path("authority"))
                .join("issuers.json")
                .to_string_lossy()
                .to_string(),
            "--out".into(),
            path("network.json"),
        ];
        for witness in &witnesses {
            let key = ok(&["init", "--data", witness]);
            args.push("--witness".into());
            args.push(format!("{key}:10"));
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&args);

        Self {
            network: path("network.json"),
            witnesses,
            root,
        }
    }

    fn path(&self, name: &str) -> String {
        self.root.path().join(name).to_string_lossy().to_string()
    }

    /// Create a device and return its account key.
    fn device(&self, name: &str) -> String {
        ok(&["init", "--data", &self.path(name)])
    }

    /// Open a device's account, with a certified balance or empty.
    fn open(&self, name: &str, key: &str, balance: Option<u64>) {
        let data = self.path(name);
        let mut args = vec!["open", "--data", &data, "--network", &self.network];
        let certificate = self.path(&format!("{name}.certificate"));
        let amount = balance.unwrap_or(0).to_string();
        if balance.is_some() {
            ok(&[
                "certify",
                "--dir",
                &self.path("authority"),
                "--account",
                key,
                "--amount",
                &amount,
                "--out",
                &certificate,
            ]);
            args.extend(["--certificate", &certificate]);
        }
        ok(&args);
    }

    fn balance(&self, name: &str) -> u64 {
        ok(&[
            "balance",
            "--data",
            &self.path(name),
            "--network",
            &self.network,
        ])
        .parse()
        .unwrap()
    }

    /// `from` signs a payment; the bundle lands in a file.
    fn pay(&self, from: &str, to_key: &str, amount: u64, bundle: &str) -> PathBuf {
        let out = self.path(bundle);
        ok(&[
            "pay",
            "--data",
            &self.path(from),
            "--network",
            &self.network,
            "--to",
            to_key,
            "--amount",
            &amount.to_string(),
            "--out",
            &out,
        ]);
        PathBuf::from(out)
    }

    /// Ask every witness to confirm a bundle. Returns the confirmation
    /// files of those that did, and the reasons of those that did not.
    fn confirm(&self, bundle: &Path, tag: &str) -> (Vec<String>, Vec<String>) {
        let mut files = Vec::new();
        let mut reasons = Vec::new();
        for (index, witness) in self.witnesses.iter().enumerate() {
            let out = self.path(&format!("{tag}.confirmation-{index}"));
            let output = run(&[
                "witness",
                "--data",
                witness,
                "--network",
                &self.network,
                "--in",
                &bundle.to_string_lossy(),
                "--out",
                &out,
            ]);
            if output.status.success() {
                files.push(out);
            } else {
                reasons.push(String::from_utf8_lossy(&output.stderr).trim().to_string());
            }
        }
        (files, reasons)
    }

    fn receive_args(&self, name: &str, bundle: &Path, confirmations: &[String]) -> Vec<String> {
        let mut args = vec![
            "receive".to_string(),
            "--data".into(),
            self.path(name),
            "--network".into(),
            self.network.clone(),
            "--in".into(),
            bundle.to_string_lossy().to_string(),
        ];
        for confirmation in confirmations {
            args.push("--confirmation".into());
            args.push(confirmation.clone());
        }
        args
    }

    fn receive(&self, name: &str, bundle: &Path, confirmations: &[String]) {
        let args = self.receive_args(name, bundle, confirmations);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&args);
    }

    fn receive_refused(&self, name: &str, bundle: &Path, confirmations: &[String]) -> String {
        let args = self.receive_args(name, bundle, confirmations);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        refused(&args)
    }
}

#[test]
fn two_payments_settle_between_separate_processes() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    let carol = world.device("carol");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    world.open("carol", &carol, None);

    // Alice pays Bob.
    let bundle = world.pay("alice", &bob, 30 * ARX, "alice-to-bob");
    let (confirmations, reasons) = world.confirm(&bundle, "first");
    assert_eq!(confirmations.len(), 3, "{reasons:?}");
    world.receive("bob", &bundle, &confirmations);
    assert_eq!(world.balance("alice"), 70 * ARX);
    assert_eq!(world.balance("bob"), 30 * ARX);

    // Bob pays Carol with what he just received.
    let bundle = world.pay("bob", &carol, 20 * ARX, "bob-to-carol");
    let (confirmations, reasons) = world.confirm(&bundle, "second");
    assert_eq!(confirmations.len(), 3, "{reasons:?}");
    world.receive("carol", &bundle, &confirmations);

    assert_eq!(world.balance("alice"), 70 * ARX);
    assert_eq!(world.balance("bob"), 10 * ARX);
    assert_eq!(world.balance("carol"), 20 * ARX);
}

#[test]
fn a_payment_is_not_credited_without_enough_confirmations() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);

    let bundle = world.pay("alice", &bob, 30 * ARX, "alice-to-bob");
    let reason = world.receive_refused("bob", &bundle, &[]);
    assert!(reason.contains("not final"), "{reason}");

    let (confirmations, _) = world.confirm(&bundle, "first");
    let reason = world.receive_refused("bob", &bundle, &confirmations[..2]);
    assert!(reason.contains("not final"), "{reason}");
    assert_eq!(world.balance("bob"), 0);

    // With the third confirmation the same bundle is credited.
    world.receive("bob", &bundle, &confirmations);
    assert_eq!(world.balance("bob"), 30 * ARX);
}

#[test]
fn a_restored_copy_of_a_wallet_cannot_pay_a_second_time() {
    // Alice copies her device's storage, pays Bob, then restores the
    // copy and pays Dave with the same funds. The restored device has
    // no memory of the first payment and signs the second one.
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    let dave = world.device("dave");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    world.open("dave", &dave, None);

    std::fs::create_dir_all(world.path("alice-copy")).unwrap();
    std::fs::copy(
        Path::new(&world.path("alice")).join("wallet.redb"),
        Path::new(&world.path("alice-copy")).join("wallet.redb"),
    )
    .unwrap();

    let to_bob = world.pay("alice", &bob, 80 * ARX, "alice-to-bob");
    let (confirmations, _) = world.confirm(&to_bob, "first");
    world.receive("bob", &to_bob, &confirmations);
    assert_eq!(world.balance("bob"), 80 * ARX);

    let to_dave = world.pay("alice-copy", &dave, 80 * ARX, "alice-to-dave");

    // Every witness refuses: it already holds another block for that
    // position of Alice's account.
    let (confirmations, reasons) = world.confirm(&to_dave, "second");
    assert!(confirmations.is_empty());
    assert_eq!(reasons.len(), 3);
    assert!(
        reasons
            .iter()
            .all(|reason| reason.contains("nonce conflict")),
        "{reasons:?}"
    );

    world.receive_refused("dave", &to_dave, &[]);
    assert_eq!(world.balance("dave"), 0);
    assert_eq!(world.balance("bob"), 80 * ARX);
}

#[test]
fn a_reserve_pays_a_receiver_with_no_witness_in_reach() {
    let world = World::new();
    let alice = world.device("alice");
    let reserve = world.device("reserve");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("reserve", &reserve, None);
    world.open("bob", &bob, None);

    // Alice funds the reserve with an ordinary, witnessed payment.
    let funding = world.pay("alice", &reserve, 20 * ARX, "funding");
    let (confirmations, _) = world.confirm(&funding, "funding");
    world.receive("reserve", &funding, &confirmations);

    // The witnesses confirm the reserve's RECEIVE; the reserve is
    // certified.
    let request = world.path("reserve.request");
    ok(&[
        "request",
        "--data",
        &world.path("reserve"),
        "--network",
        &world.network,
        "--out",
        &request,
    ]);
    let (confirmations, reasons) = world.confirm(Path::new(&request), "reserve");
    assert_eq!(confirmations.len(), 3, "{reasons:?}");
    let certify = |files: &[String]| -> Vec<String> {
        let mut args = vec![
            "reserve".to_string(),
            "--data".into(),
            world.path("reserve"),
            "--network".into(),
            world.network.clone(),
        ];
        for file in files {
            args.push("--confirmation".into());
            args.push(file.clone());
        }
        args
    };
    let too_few = certify(&confirmations[..2]);
    let too_few: Vec<&str> = too_few.iter().map(String::as_str).collect();
    assert!(refused(&too_few).contains("not final"));
    let enough = certify(&confirmations);
    let enough: Vec<&str> = enough.iter().map(String::as_str).collect();
    assert_eq!(ok(&enough), (20 * ARX).to_string());

    // Later, with no witness to ask, the reserve pays Bob.
    let payment = world.pay("reserve", &bob, 5 * ARX, "reserve-to-bob");
    let mut args = world.receive_args("bob", &payment, &[]);
    args.extend(["--mode".to_string(), "isolated".to_string()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    ok(&args);
    assert_eq!(world.balance("bob"), 5 * ARX);
    assert_eq!(world.balance("reserve"), 15 * ARX);
}

#[test]
fn an_isolated_payment_from_an_ordinary_account_is_refused() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);

    let payment = world.pay("alice", &bob, 10 * ARX, "alice-to-bob");
    let mut args = world.receive_args("bob", &payment, &[]);
    args.extend(["--mode".to_string(), "isolated".to_string()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(refused(&args).contains("certified reserve"));
    assert_eq!(world.balance("bob"), 0);
}

#[test]
fn delta_bundles_stay_the_same_size_once_payments_settle() {
    // Alice pays Bob five times. After each payment the witnesses'
    // confirmations go back to Alice, who records the settlement; her
    // next delta bundle then starts at that settled block, so from the
    // second payment on every bundle has the same size.
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);

    let mut sizes = Vec::new();
    for round in 0..5 {
        let out = world.path(&format!("delta-{round}"));
        ok(&[
            "pay",
            "--data",
            &world.path("alice"),
            "--network",
            &world.network,
            "--to",
            &bob,
            "--amount",
            &ARX.to_string(),
            "--out",
            &out,
            "--bundle",
            "delta",
        ]);
        let bundle = PathBuf::from(&out);
        let (confirmations, reasons) = world.confirm(&bundle, &format!("delta-{round}"));
        assert_eq!(confirmations.len(), 3, "{reasons:?}");
        world.receive("bob", &bundle, &confirmations);
        let mut args = vec![
            "settle".to_string(),
            "--data".into(),
            world.path("alice"),
            "--network".into(),
            world.network.clone(),
            "--in".into(),
            out.clone(),
        ];
        for confirmation in &confirmations {
            args.push("--confirmation".into());
            args.push(confirmation.clone());
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&args);
        sizes.push(std::fs::metadata(&bundle).unwrap().len());
    }

    assert_eq!(world.balance("bob"), 5 * ARX);
    assert_eq!(world.balance("alice"), 95 * ARX);
    assert!(sizes[1..].iter().all(|size| *size == sizes[1]), "{sizes:?}");
}

#[test]
fn settle_refuses_a_payment_from_another_device() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    let bundle = world.pay("alice", &bob, ARX, "alice-to-bob");
    let (confirmations, _) = world.confirm(&bundle, "first");
    let mut args = vec![
        "settle".to_string(),
        "--data".into(),
        world.path("bob"),
        "--network".into(),
        world.network.clone(),
        "--in".into(),
        bundle.to_string_lossy().to_string(),
    ];
    for confirmation in &confirmations {
        args.push("--confirmation".into());
        args.push(confirmation.clone());
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(refused(&args).contains("not from this device"));
}

#[test]
fn a_balance_without_a_certificate_is_refused() {
    // A device is handed a certificate made out to another account.
    let world = World::new();
    let alice = world.device("alice");
    let mallory = world.device("mallory");
    world.open("alice", &alice, Some(100 * ARX));
    let reason = refused(&[
        "open",
        "--data",
        &world.path("mallory"),
        "--network",
        &world.network,
        "--certificate",
        &world.path("alice.certificate"),
    ]);
    assert!(reason.contains("issuance"), "{reason}");
    let _ = mallory;
}

#[test]
fn malformed_command_lines_are_reported_not_crashed() {
    assert!(refused(&[]).contains("command"));
    assert!(refused(&["launch"]).contains("unknown command"));
    assert!(refused(&["init"]).contains("--data"));
    assert!(refused(&["init", "data"]).contains("--flag"));
    assert!(refused(&["init", "--data"]).contains("needs a value"));
}

/// Run `witness` on one device for a bundle; the reason if it refused.
fn witness_on(world: &World, data: &str, bundle: &Path, out: &str) -> Result<(), String> {
    let output = run(&[
        "witness",
        "--data",
        data,
        "--network",
        &world.network,
        "--in",
        &bundle.to_string_lossy(),
        "--out",
        &world.path(out),
    ]);
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

#[test]
fn a_double_spend_seen_by_one_witness_freezes_the_account_everywhere() {
    // Alice pays Bob, then pays Dave from a restored copy. The roster
    // witnesses refuse the second payment and keep a proof. A ledger
    // that saw neither payment would confirm the second one; once it
    // takes in the proof it refuses it.
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    let dave = world.device("dave");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    world.open("dave", &dave, None);
    std::fs::create_dir_all(world.path("alice-copy")).unwrap();
    std::fs::copy(
        Path::new(&world.path("alice")).join("wallet.redb"),
        Path::new(&world.path("alice-copy")).join("wallet.redb"),
    )
    .unwrap();
    for name in ["outsider", "cut-off"] {
        let key = world.device(name);
        world.open(name, &key, None);
    }

    let to_bob = world.pay("alice", &bob, 80 * ARX, "alice-to-bob");
    let (confirmations, _) = world.confirm(&to_bob, "first");
    world.receive("bob", &to_bob, &confirmations);
    let to_dave = world.pay("alice-copy", &dave, 80 * ARX, "alice-to-dave");
    let (confirmations, _) = world.confirm(&to_dave, "second");
    assert!(confirmations.is_empty());

    // A witness that refused holds the proof and passes it on.
    let proofs = world.path("proofs");
    let frozen = ok(&[
        "proofs",
        "--data",
        &world.witnesses[0],
        "--network",
        &world.network,
        "--out",
        &proofs,
    ]);
    assert_eq!(frozen, format!("frozen {alice} 2"));
    assert_eq!(std::fs::read(&proofs).unwrap().len(), 2 * (2 + 193));

    // A cut-off ledger confirms the double spend: it has seen nothing
    // else. The outsider takes in the proof first and refuses it.
    assert!(witness_on(&world, &world.path("cut-off"), &to_dave, "cut-off.conf").is_ok());
    let printed = ok(&[
        "ingest",
        "--data",
        &world.path("outsider"),
        "--network",
        &world.network,
        "--in",
        &proofs,
    ]);
    assert_eq!(printed, format!("frozen {alice} 2"));
    let reason =
        witness_on(&world, &world.path("outsider"), &to_dave, "outsider.conf").unwrap_err();
    assert!(reason.contains("frozen"), "{reason}");

    // When the cut-off ledger later takes in the honest payment it
    // finds the conflict itself, keeps the proof, and freezes Alice.
    let printed = ok(&[
        "ingest",
        "--data",
        &world.path("cut-off"),
        "--network",
        &world.network,
        "--in",
        &to_bob.to_string_lossy(),
    ]);
    assert!(printed.starts_with("refused: nonce conflict"), "{printed}");
    assert!(printed.ends_with(&format!("frozen {alice} 2")), "{printed}");
    // It holds the double spend itself, but no longer signs it.
    let reason = witness_on(&world, &world.path("cut-off"), &to_dave, "again.conf").unwrap_err();
    assert!(reason.contains("frozen"), "{reason}");
    // Nor the honest payment: every confirmation for that position is void.
    let reason = witness_on(&world, &world.path("cut-off"), &to_bob, "honest.conf").unwrap_err();
    assert!(
        reason.contains("frozen") || reason.contains("nonce conflict"),
        "{reason}"
    );

    // Bob's payment was received before the proof: it stays credited
    // after he takes the proof in, and Dave is refused.
    ok(&[
        "ingest",
        "--data",
        &world.path("bob"),
        "--network",
        &world.network,
        "--in",
        &proofs,
    ]);
    assert_eq!(world.balance("bob"), 80 * ARX);
    ok(&[
        "ingest",
        "--data",
        &world.path("dave"),
        "--network",
        &world.network,
        "--in",
        &proofs,
    ]);
    let cut_off_conf = world.path("cut-off.conf");
    world.receive_refused("dave", &to_dave, &[cut_off_conf]);
    assert_eq!(world.balance("dave"), 0);
}

#[test]
fn an_ingested_payment_is_stored_but_not_credited() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    let to_bob = world.pay("alice", &bob, 30 * ARX, "alice-to-bob");
    let witness = &world.witnesses[0];
    let args = [
        "ingest",
        "--data",
        witness,
        "--network",
        &world.network,
        "--in",
    ];
    let bundle = to_bob.to_string_lossy().to_string();
    let mut first = args.to_vec();
    first.push(&bundle);
    assert!(ok(&first).starts_with(&format!("accepted {alice} 2 ")));
    // The same payment again is harmless, and the witness still
    // confirms it when asked.
    assert!(ok(&first).starts_with(&format!("accepted {alice} 2 ")));
    assert!(witness_on(&world, witness, &to_bob, "conf").is_ok());
    assert_eq!(world.balance("bob"), 0);
}

#[test]
fn an_attestation_is_signed_by_the_witness_key() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    let to_bob = world.pay("alice", &bob, 10 * ARX, "alice-to-bob");
    let witness = &world.witnesses[0];
    let witness_key = ok(&["init", "--data", witness]);
    let out = world.path("attestation");
    let printed = ok(&[
        "attest",
        "--data",
        witness,
        "--network",
        &world.network,
        "--in",
        &to_bob.to_string_lossy(),
        "--synced",
        "1700000000",
        "--now",
        "1700000600",
        "--out",
        &out,
    ]);
    let fields: Vec<&str> = printed.split(' ').collect();
    assert_eq!(fields[..2], [alice.as_str(), "2"]);
    let attestation = std::fs::read(&out).unwrap();
    assert_eq!(attestation.len(), 76);
    assert_eq!(attestation[..4], 1_700_000_000u32.to_be_bytes());
    assert_eq!(attestation[4..8], 1_700_000_600u32.to_be_bytes());
    // A fixed roster has epoch 0.
    assert_eq!(attestation[8..12], 0u32.to_be_bytes());

    let key: [u8; 32] = hex::decode(&witness_key).unwrap().try_into().unwrap();
    let mut message = b"arxia-rns-freshness-v2".to_vec();
    message.extend_from_slice(&key);
    message.extend_from_slice(&hex::decode(fields[2]).unwrap());
    message.extend_from_slice(&attestation[..12]);
    let signature = Signature::from_slice(&attestation[12..]).unwrap();
    let key = VerifyingKey::from_bytes(&key).unwrap();
    assert!(key.verify(&message, &signature).is_ok());
    // Any change to the stated sync time breaks the signature.
    let at = message.len() - 12;
    message[at] ^= 1;
    assert!(key.verify(&message, &signature).is_err());
}

#[test]
fn a_device_restored_from_its_seed_rebuilds_from_the_latest_bundle() {
    // The restored device has the key but no history. A witness hands
    // it the latest payment it holds from the account, with its
    // confirmations; from that the device knows its position and
    // balance, and its next payment follows on.
    let world = World::new();
    let seed = "11".repeat(32);
    let alice = ok(&["init", "--data", &world.path("alice"), "--seed", &seed]);
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    let mut last = (PathBuf::new(), Vec::new());
    for index in 0..3 {
        let bundle = world.pay("alice", &bob, ARX, &format!("p{index}"));
        let (confirmations, _) = world.confirm(&bundle, &format!("c{index}"));
        world.receive("bob", &bundle, &confirmations);
        last = (bundle, confirmations);
    }
    assert_eq!(world.balance("alice"), 97 * ARX);

    let restored = ok(&["init", "--data", &world.path("restored"), "--seed", &seed]);
    assert_eq!(restored, alice);
    assert_eq!(world.balance("restored"), 0);
    let mut bundle = std::fs::read(&last.0).unwrap();
    for confirmation in &last.1 {
        bundle.extend(std::fs::read(confirmation).unwrap());
    }
    let latest = world.path("latest");
    std::fs::write(&latest, bundle).unwrap();
    let printed = ok(&[
        "ingest",
        "--data",
        &world.path("restored"),
        "--network",
        &world.network,
        "--in",
        &latest,
    ]);
    assert!(
        printed.starts_with(&format!("accepted {alice} 4 ")),
        "{printed}"
    );
    assert_eq!(world.balance("restored"), 97 * ARX);

    // Its next payment is the account's position 5: witnesses confirm
    // it and Bob is paid.
    let next = world.pay("restored", &bob, 5 * ARX, "after-restore");
    let (confirmations, reasons) = world.confirm(&next, "after-restore");
    assert!(reasons.is_empty(), "{reasons:?}");
    world.receive("bob", &next, &confirmations);
    assert_eq!(world.balance("bob"), 8 * ARX);
}

fn with_passphrase(args: &[&str], passphrase_file: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_offline_settlement"));
    command.args(args).env("ARXIA_KDF_MEMORY_KIB", "64");
    match passphrase_file {
        Some(file) => command.env("ARXIA_PASSPHRASE_FILE", file),
        None => command.env_remove("ARXIA_PASSPHRASE_FILE"),
    };
    command.output().expect("the example binary runs")
}

#[test]
fn a_sealed_seed_needs_its_passphrase() {
    let world = World::new();
    let right = world.path("right");
    let wrong = world.path("wrong");
    std::fs::write(&right, "correct horse battery\n").unwrap();
    std::fs::write(&wrong, "incorrect horse\n").unwrap();
    let seed_hex = "5a".repeat(32);
    let seed = hex::decode(&seed_hex).unwrap();
    let data = world.path("sealed");

    let output = with_passphrase(
        &["init", "--data", &data, "--seed", &seed_hex],
        Some(&right),
    );
    assert!(output.status.success());
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    // The seed is nowhere on disk in clear.
    let database = std::fs::read(Path::new(&data).join("wallet.redb")).unwrap();
    assert!(!database.windows(32).any(|window| window == seed.as_slice()));

    let output = with_passphrase(&["init", "--data", &data], None);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("passphrase is required"));
    let output = with_passphrase(&["init", "--data", &data], Some(&wrong));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not open"));
    let output = with_passphrase(&["init", "--data", &data], Some(&right));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), id);

    // A wallet created in clear is sealed the first time it is opened
    // with a passphrase, and its seed record no longer holds the seed.
    let plain = world.path("plain");
    let plain_id = ok(&["init", "--data", &plain, "--seed", &seed_hex]);
    let database = std::fs::read(Path::new(&plain).join("wallet.redb")).unwrap();
    assert!(database.windows(32).any(|window| window == seed.as_slice()));
    let output = with_passphrase(&["init", "--data", &plain], Some(&right));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), plain_id);
    let output = with_passphrase(&["init", "--data", &plain], None);
    assert!(!output.status.success());
}

#[test]
fn init_refuses_a_different_seed_for_an_existing_device() {
    let world = World::new();
    let data = world.path("device");
    ok(&["init", "--data", &data, "--seed", &"01".repeat(32)]);
    let reason = refused(&["init", "--data", &data, "--seed", &"02".repeat(32)]);
    assert!(reason.contains("different seed"), "{reason}");
}

/// Run a step with the clock set to `now`.
fn run_at(now: u32, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_offline_settlement"))
        .args(args)
        .env("ARXIA_NOW", now.to_string())
        .output()
        .expect("the example binary runs")
}

fn ok_at(now: u32, args: &[&str]) -> String {
    let output = run_at(now, args);
    assert!(
        output.status.success(),
        "{args:?} at {now} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn refused_at(now: u32, args: &[&str]) -> String {
    let output = run_at(now, args);
    assert!(
        !output.status.success(),
        "{args:?} at {now} was expected to fail"
    );
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn a_governed_roster_adds_a_witness_by_a_new_epoch() {
    // Epoch 1 has four witnesses; epoch 2, signed by two of three
    // governance keys, adds a fifth. During epoch 2's overlap window,
    // confirmations under epoch 1 still count; after it they do not.
    const T0: u32 = 1_800_000_000;
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name).to_string_lossy().to_string();
    ok(&["authority-init", "--dir", &path("authority")]);
    let witnesses: Vec<String> = (1..=5).map(|i| path(&format!("w{i}"))).collect();
    let keys: Vec<String> = witnesses
        .iter()
        .map(|w| ok(&["init", "--data", w]))
        .collect();
    let entry = |i: usize| format!("{}:10:{:032x}", keys[i], i + 1);
    let governance: Vec<String> = (0..3)
        .map(|i| ok(&["governance-key", "--out", &path(&format!("gov{i}.key"))]))
        .collect();
    // A key file is never overwritten.
    let reason = refused(&["governance-key", "--out", &path("gov0.key")]);
    assert!(reason.contains("already exists"), "{reason}");

    let draft = |out: &str, start: u32, after: Option<&str>, members: &[usize]| -> String {
        let start = start.to_string();
        let expires = (T0 + 1_000_000).to_string();
        let mut args: Vec<String> = vec!["roster-draft".into(), "--out".into(), out.into()];
        match after {
            Some(network) => args.extend(["--after".into(), network.into()]),
            None => args.extend(["--network-id".into(), "ab".repeat(32)]),
        }
        args.extend(
            [
                "--valid-from",
                &start,
                "--overlap",
                "500",
                "--expires",
                &expires,
                "--governance-threshold",
                "2",
            ]
            .map(String::from),
        );
        for key in &governance {
            args.extend(["--governance".into(), key.clone()]);
        }
        for i in members {
            args.extend(["--witness".into(), entry(*i)]);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&args)
    };

    // Genesis: epoch 1, signed by its own governance set.
    let genesis = path("epoch1.cert");
    let genesis_hash = draft(&genesis, T0, None, &[0, 1, 2, 3]);
    for i in [0, 2] {
        ok(&[
            "roster-sign",
            "--cert",
            &genesis,
            "--key",
            &path(&format!("gov{i}.key")),
        ]);
    }
    let network = path("network.json");
    ok(&[
        "network",
        "--issuers",
        &path("authority/issuers.json"),
        "--genesis",
        &genesis_hash,
        "--chain",
        "roster.chain",
        "--out",
        &network,
    ]);
    // Without the genesis certificate the network has no roster yet.
    let reason = refused_at(T0, &["roster-show", "--network", &network]);
    assert!(reason.contains("roster-add"), "{reason}");
    assert_eq!(
        ok(&["roster-add", "--network", &network, "--in", &genesis]),
        "added 1\nlatest 1"
    );
    let shown: serde_json::Value =
        serde_json::from_str(&ok_at(T0 + 10, &["roster-show", "--network", &network])).unwrap();
    assert_eq!(shown["epoch"], 1);
    assert_eq!(shown["witnesses"].as_array().unwrap().len(), 4);

    let device = |name: &str| ok(&["init", "--data", &path(name)]);
    let (alice, bob, dave) = (device("alice"), device("bob"), device("dave"));
    let at = T0 + 10;
    let cert = path("alice.certificate");
    ok(&[
        "certify",
        "--dir",
        &path("authority"),
        "--account",
        &alice,
        "--amount",
        &(100 * ARX).to_string(),
        "--out",
        &cert,
    ]);
    ok_at(
        at,
        &[
            "open",
            "--data",
            &path("alice"),
            "--network",
            &network,
            "--certificate",
            &cert,
        ],
    );
    for name in ["bob", "dave"] {
        ok_at(at, &["open", "--data", &path(name), "--network", &network]);
    }

    let pay = |now: u32, to: &str, amount: u64, out: &str| {
        let out = path(out);
        ok_at(
            now,
            &[
                "pay",
                "--data",
                &path("alice"),
                "--network",
                &network,
                "--to",
                to,
                "--amount",
                &(amount * ARX).to_string(),
                "--out",
                &out,
            ],
        );
        out
    };
    let confirm = |now: u32, bundle: &str, who: &[usize], tag: &str| -> Vec<String> {
        who.iter()
            .map(|i| {
                let out = path(&format!("{tag}.c{i}"));
                ok_at(
                    now,
                    &[
                        "witness",
                        "--data",
                        &witnesses[*i],
                        "--network",
                        &network,
                        "--in",
                        bundle,
                        "--out",
                        &out,
                    ],
                );
                out
            })
            .collect()
    };
    let with_confirmations =
        |command: &str, data: &str, bundle: &str, files: &[String]| -> Vec<String> {
            let mut args: Vec<String> = [
                command,
                "--data",
                &path(data),
                "--network",
                &network,
                "--in",
                bundle,
            ]
            .map(String::from)
            .to_vec();
            for f in files {
                args.extend(["--confirmation".into(), f.clone()]);
            }
            args
        };
    let run_ok = |now: u32, args: Vec<String>| {
        ok_at(now, &args.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let run_refused = |now: u32, args: Vec<String>| {
        refused_at(now, &args.iter().map(String::as_str).collect::<Vec<_>>())
    };

    // Epoch 1: Alice pays Bob, settled by three of the four witnesses.
    let to_bob = pay(at, &bob, 30, "to-bob");
    let reason = refused_at(
        at,
        &[
            "witness",
            "--data",
            &witnesses[4],
            "--network",
            &network,
            "--in",
            &to_bob,
            "--out",
            &path("x"),
        ],
    );
    assert!(reason.contains("not a witness of epoch 1"), "{reason}");
    let first = confirm(at, &to_bob, &[0, 1, 2], "bob");
    run_ok(at, with_confirmations("receive", "bob", &to_bob, &first));
    run_ok(at, with_confirmations("settle", "alice", &to_bob, &first));

    // Epoch 2 adds W5. One governance signature is not enough.
    let second = path("epoch2.cert");
    draft(&second, T0 + 1000, Some(&network), &[0, 1, 2, 3, 4]);
    ok(&[
        "roster-sign",
        "--cert",
        &second,
        "--key",
        &path("gov1.key"),
        "--after",
        &network,
    ]);
    let reason = refused(&["roster-add", "--network", &network, "--in", &second]);
    assert!(
        reason.contains("1 valid governance signatures, 2 needed"),
        "{reason}"
    );
    ok(&[
        "roster-sign",
        "--cert",
        &second,
        "--key",
        &path("gov2.key"),
        "--after",
        &network,
    ]);
    assert_eq!(
        ok(&["roster-add", "--network", &network, "--in", &second]),
        "added 2\nlatest 2"
    );
    // Adding it again changes nothing.
    assert_eq!(
        ok(&["roster-add", "--network", &network, "--in", &second]),
        "latest 2"
    );

    // Another device takes the chain from an export.
    let other = path("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::copy(&network, Path::new(&other).join("network.json")).unwrap();
    let other_network = Path::new(&other)
        .join("network.json")
        .to_string_lossy()
        .to_string();
    let export = path("chain.export");
    ok(&["roster-export", "--network", &network, "--out", &export]);
    assert_eq!(
        ok(&["roster-add", "--network", &other_network, "--in", &export]),
        "added 1\nadded 2\nlatest 2"
    );
    assert_eq!(
        std::fs::read(path("roster.chain")).unwrap(),
        std::fs::read(Path::new(&other).join("roster.chain")).unwrap()
    );

    // Before epoch 2 starts, W5 is not yet a witness.
    let shown: serde_json::Value =
        serde_json::from_str(&ok_at(T0 + 500, &["roster-show", "--network", &network])).unwrap();
    assert_eq!(
        (shown["epoch"].as_u64(), shown["latest"].as_u64()),
        (Some(1), Some(2))
    );
    assert_eq!(shown["next_valid_from"], T0 + 1000);

    // During the overlap: the epoch-1 settlement is a valid starting
    // point for W5, which has never seen Alice's account, and three
    // epoch-1 witnesses still make a payment final.
    let during = T0 + 1200;
    let shown: serde_json::Value =
        serde_json::from_str(&ok_at(during, &["roster-show", "--network", &network])).unwrap();
    assert_eq!(shown["epoch"], 2);
    assert_eq!(shown["overlap_until"], T0 + 1500);
    assert_eq!(shown["previous"].as_array().unwrap().len(), 4);
    assert_eq!(shown["index"].as_array().unwrap().len(), 5);
    let to_dave = pay(during, &dave, 10, "to-dave");
    copy_dir(Path::new(&path("dave")), Path::new(&path("dave-late")));
    let old_three = confirm(during, &to_dave, &[0, 1, 2], "dave");
    let all_five = confirm(during, &to_dave, &[0, 1, 2, 3, 4], "dave5");
    run_ok(
        during,
        with_confirmations("receive", "dave", &to_dave, &old_three),
    );
    assert_eq!(
        ok_at(
            during,
            &["balance", "--data", &path("dave"), "--network", &network]
        ),
        (10 * ARX).to_string()
    );
    // The attestation names the epoch.
    let attestation = path("attestation");
    ok_at(
        during,
        &[
            "attest",
            "--data",
            &witnesses[4],
            "--network",
            &network,
            "--in",
            &to_dave,
            "--synced",
            &during.to_string(),
            "--out",
            &attestation,
        ],
    );
    assert_eq!(
        std::fs::read(&attestation).unwrap()[8..12],
        2u32.to_be_bytes()
    );

    // After the overlap the same three epoch-1 confirmations are 30 of
    // 50: they have expired. The epoch-2 confirmations still count.
    let after = T0 + 1600;
    let reason = run_refused(
        after,
        with_confirmations("receive", "dave-late", &to_dave, &old_three),
    );
    assert!(
        reason.contains("not final: confirmed weight 30 of 50"),
        "{reason}"
    );
    run_ok(
        after,
        with_confirmations("receive", "dave-late", &to_dave, &all_five),
    );

    // Alice settles her payment to Dave under epoch 2; her next payment,
    // to a device opened after the overlap, is final with four of five.
    run_ok(
        during,
        with_confirmations("settle", "alice", &to_dave, &all_five),
    );
    let carol = device("carol");
    ok_at(
        after,
        &["open", "--data", &path("carol"), "--network", &network],
    );
    let to_carol = pay(after, &carol, 5, "to-carol");
    let late = confirm(after, &to_carol, &[0, 1, 2, 4], "carol");
    run_ok(
        after,
        with_confirmations("receive", "carol", &to_carol, &late),
    );
    assert_eq!(
        ok_at(
            after,
            &["balance", "--data", &path("carol"), "--network", &network]
        ),
        (5 * ARX).to_string()
    );

    // Once the roster has expired, nothing is final until a new epoch.
    let reason = refused_at(
        T0 + 1_000_001,
        &["balance", "--data", &path("carol"), "--network", &network],
    );
    assert!(reason.contains("expired"), "{reason}");
}

/// Run the interactive cold signer with `input` typed on its keyboard.
fn cold_signer(dir: &str, passphrase_file: &str, input: &str) -> String {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_offline_settlement"))
        .args(["cold-signer", "--dir", dir])
        .env("ARXIA_PASSPHRASE_FILE", passphrase_file)
        .env("ARXIA_KDF_MEMORY_KIB", "1024")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn answer_in(screen: &str) -> String {
    screen
        .lines()
        .find_map(|l| l.split("answer: ").nth(1))
        .unwrap_or_else(|| panic!("no answer in:\n{screen}"))
        .trim()
        .to_string()
}

#[test]
fn a_payment_signed_on_a_cold_signer_settles_and_the_signer_keeps_its_high_water_mark() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);

    // The cold signer: an offline directory with a sealed seed.
    let signer = world.path("signer");
    let pass = world.path("signer.pass");
    std::fs::write(&pass, "cold signer passphrase\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_offline_settlement"))
        .args(["cold-init", "--dir", &signer])
        .env("ARXIA_PASSPHRASE_FILE", &pass)
        .env("ARXIA_KDF_MEMORY_KIB", "1024")
        .output()
        .unwrap();
    assert!(output.status.success());
    let printed = String::from_utf8_lossy(&output.stdout).to_string();
    let mut lines = printed.lines();
    let (code, carol) = (
        lines.next().unwrap().to_string(),
        lines.next().unwrap().to_string(),
    );
    assert_eq!(code.replace('-', "").len(), 55);
    let seed_file = std::fs::read(Path::new(&signer).join("seed.sealed")).unwrap();
    assert_eq!(seed_file.len(), 90);

    // The watch-only device holds no key of Carol's.
    let watch = world.path("watch");
    ok(&["init", "--data", &watch]);
    let w = |args: &[&str]| -> String {
        let mut all = vec![
            args[0],
            "--data",
            &watch,
            "--network",
            &world.network,
            "--account",
            &code,
        ];
        all.extend_from_slice(&args[1..]);
        ok(&all)
    };
    let exchange = |request_args: &[&str]| -> (String, String) {
        let printed = w(request_args);
        let request = printed.lines().next().unwrap().to_string();
        assert_eq!(request.replace('-', "").len(), 85);
        let screen = cold_signer(&signer, &pass, &format!("{request}\ny\n"));
        (request, answer_in(&screen))
    };

    // 1. Open.
    let (request, answer) = exchange(&["watch-request", "--open", "yes"]);
    assert_eq!(answer.replace('-', "").len(), 106);
    let printed = w(&["watch-attach", "--request", &request, "--answer", &answer]);
    assert!(
        printed.starts_with(&format!("signed {carol} 1 ")),
        "{printed}"
    );

    // 2. Alice pays Carol 20; the watch device takes it in, settled.
    let to_carol = world.pay("alice", &carol, 20 * ARX, "alice-to-carol");
    let (confirmations, _) = world.confirm(&to_carol, "carol");
    let mut settle = vec![
        "watch-settle",
        "--data",
        &watch,
        "--network",
        &world.network,
        "--in",
    ];
    let to_carol_s = to_carol.to_string_lossy().to_string();
    settle.push(&to_carol_s);
    for c in &confirmations {
        settle.extend(["--confirmation", c.as_str()]);
    }
    ok(&[
        "ingest",
        "--data",
        &watch,
        "--network",
        &world.network,
        "--in",
        &to_carol_s,
    ]);
    ok(&settle);
    let shown: serde_json::Value = serde_json::from_str(&w(&["watch-show"])).unwrap();
    let incoming = shown["incoming"][0]["hash"].as_str().unwrap().to_string();
    assert_eq!(shown["incoming"][0]["amount"], 20 * ARX);

    // 3. Carol takes it in: a receive block signed on the cold signer.
    let (request, answer) = exchange(&["watch-request", "--receive", &incoming]);
    w(&["watch-attach", "--request", &request, "--answer", &answer]);

    // 4. Carol pays Bob 4: signed cold, confirmed by the witnesses, credited.
    let (pay_request, answer) = exchange(&[
        "watch-request",
        "--to",
        &bob,
        "--amount",
        &(4 * ARX).to_string(),
    ]);
    let bundle = world.path("carol-to-bob");
    w(&[
        "watch-attach",
        "--request",
        &pay_request,
        "--answer",
        &answer,
        "--out",
        &bundle,
    ]);
    let (confirmations, reasons) = world.confirm(Path::new(&bundle), "bob");
    assert_eq!(confirmations.len(), 3, "{reasons:?}");
    world.receive("bob", Path::new(&bundle), &confirmations);
    assert_eq!(world.balance("bob"), 4 * ARX);
    let mut settle = vec![
        "watch-settle",
        "--data",
        &watch,
        "--network",
        &world.network,
        "--in",
        &bundle,
    ];
    for c in &confirmations {
        settle.extend(["--confirmation", c.as_str()]);
    }
    ok(&settle);
    let shown: serde_json::Value = serde_json::from_str(&w(&["watch-show"])).unwrap();
    assert_eq!(
        (
            shown["position"].as_u64(),
            shown["balance"].as_u64(),
            shown["settled_position"].as_u64()
        ),
        (Some(3), Some(16 * ARX), Some(3))
    );
    assert!(shown["incoming"].as_array().unwrap().is_empty());

    // 5. The same request typed again is refused: position 3 is at the mark.
    let screen = cold_signer(&signer, &pass, &format!("{pay_request}\ny\n"));
    assert!(
        screen.contains("refused: position 3 is at or below the high-water mark 3"),
        "{screen}"
    );
    assert!(!screen.contains("answer:"));
    // A mistyped code is caught, and "n" signs nothing.
    let mut typo: Vec<char> = pay_request.chars().collect();
    typo[3] = if typo[3] == 'Z' { 'Y' } else { 'Z' };
    let typo: String = typo.into_iter().collect();
    let screen = cold_signer(&signer, &pass, &format!("{typo}\n"));
    assert!(screen.contains("error:"), "{screen}");
    let next = w(&["watch-request", "--to", &bob, "--amount", "1"]);
    let screen = cold_signer(
        &signer,
        &pass,
        &format!("{}\nn\n", next.lines().next().unwrap()),
    );
    assert!(
        screen.contains("not signed") && !screen.contains("answer:"),
        "{screen}"
    );

    // 6. A signer restored from its seed signs nothing.
    let restored = world.path("restored");
    let output = Command::new(env!("CARGO_BIN_EXE_offline_settlement"))
        .args(["cold-init", "--dir", &restored, "--seed", &"42".repeat(32)])
        .env("ARXIA_PASSPHRASE_FILE", &pass)
        .env("ARXIA_KDF_MEMORY_KIB", "1024")
        .output()
        .unwrap();
    assert!(output.status.success());
    let screen = cold_signer(
        &restored,
        &pass,
        &format!("{}\ny\n", next.lines().next().unwrap()),
    );
    assert!(
        screen.contains("LOCKED") && screen.contains("locked"),
        "{screen}"
    );
}

#[test]
fn post_quantum_epochs_make_hybrid_checkpoints_and_cut_off_ed25519_issuance() {
    // Epoch 1 is Ed25519 only. Epoch 2 gives the four witnesses ML-DSA
    // keys, so confirmations become hybrid, and names two SLH-DSA issuer
    // keys. Epoch 3 sets the cutoff: Ed25519 issuance is refused, and an
    // account issued under Ed25519 pays only if a hybrid checkpoint
    // covers it.
    const T0: u32 = 1_800_000_000;
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name).to_string_lossy().to_string();
    ok(&["authority-init", "--dir", &path("authority")]);
    let witnesses: Vec<String> = (1..=4).map(|i| path(&format!("w{i}"))).collect();
    let keys: Vec<String> = witnesses
        .iter()
        .map(|w| ok(&["init", "--data", w]))
        .collect();
    for (i, w) in witnesses.iter().enumerate() {
        let pq = ok(&["pq-key", "--data", w]);
        assert_eq!(pq.len(), 2 * 1312);
        std::fs::write(path(&format!("w{}.pq", i + 1)), pq).unwrap();
    }
    let governance: Vec<String> = (0..3)
        .map(|i| ok(&["governance-key", "--out", &path(&format!("gov{i}.key"))]))
        .collect();
    let issuers: Vec<String> = (0..2)
        .map(|i| ok(&["governance-key", "--out", &path(&format!("issuer{i}.key"))]))
        .collect();

    let draft = |out: &str, start: u32, after: Option<&str>, pq: bool, cutoff: bool| -> String {
        let start = start.to_string();
        let expires = (T0 + 1_000_000).to_string();
        let mut args: Vec<String> = vec!["roster-draft".into(), "--out".into(), out.into()];
        match after {
            Some(network) => args.extend(["--after".into(), network.into()]),
            None => args.extend(["--network-id".into(), "cd".repeat(32)]),
        }
        args.extend(
            [
                "--valid-from",
                &start,
                "--overlap",
                "100",
                "--expires",
                &expires,
                "--governance-threshold",
                "2",
            ]
            .map(String::from),
        );
        for key in &governance {
            args.extend(["--governance".into(), key.clone()]);
        }
        for (i, key) in keys.iter().enumerate() {
            let mut entry = format!("{key}:10:{:032x}", i + 1);
            if pq {
                entry.push_str(&format!(":@{}", path(&format!("w{}.pq", i + 1))));
            }
            args.extend(["--witness".into(), entry]);
        }
        if pq {
            args.extend([
                "--pq".into(),
                "yes".into(),
                "--issuer-threshold".into(),
                "2".into(),
            ]);
            for key in &issuers {
                args.extend(["--issuer".into(), key.clone()]);
            }
            if cutoff {
                args.extend(["--cutoff".into(), "yes".into()]);
            }
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&args)
    };
    let sign = |cert: &str, after: Option<&str>| {
        for i in [0, 1] {
            let key = path(&format!("gov{i}.key"));
            let mut args = vec!["roster-sign", "--cert", cert, "--key", &key];
            if let Some(network) = after {
                args.extend(["--after", network]);
            }
            ok(&args);
        }
    };

    let genesis = path("epoch1.cert");
    let genesis_hash = draft(&genesis, T0, None, false, false);
    sign(&genesis, None);
    let network = path("network.json");
    ok(&[
        "network",
        "--issuers",
        &path("authority/issuers.json"),
        "--genesis",
        &genesis_hash,
        "--chain",
        "roster.chain",
        "--out",
        &network,
    ]);
    ok(&["roster-add", "--network", &network, "--in", &genesis]);

    let device = |name: &str| ok(&["init", "--data", &path(name)]);
    let certify = |account: &str, amount: u64, out: &str| {
        ok(&[
            "certify",
            "--dir",
            &path("authority"),
            "--account",
            account,
            "--amount",
            &(amount * ARX).to_string(),
            "--out",
            &path(out),
        ]);
        path(out)
    };
    let open = |now: u32, name: &str, certificate: Option<&str>| -> Output {
        let data = path(name);
        let mut args = vec!["open", "--data", &data, "--network", &network];
        if let Some(certificate) = certificate {
            args.extend(["--certificate", certificate]);
        }
        run_at(now, &args)
    };
    let at1 = T0 + 10;
    let (alice, bob, dave, eve) = (
        device("alice"),
        device("bob"),
        device("dave"),
        device("eve"),
    );
    // Alice and Eve are issued under Ed25519, in epoch 1.
    for (name, account, amount) in [("alice", &alice, 100), ("eve", &eve, 50)] {
        let certificate = certify(account, amount, &format!("{name}.cert"));
        assert!(open(at1, name, Some(&certificate)).status.success());
    }
    for name in ["bob", "dave"] {
        assert!(open(at1, name, None).status.success());
    }

    let pay = |now: u32, from: &str, to: &str, amount: u64, out: &str| {
        let out = path(out);
        ok_at(
            now,
            &[
                "pay",
                "--data",
                &path(from),
                "--network",
                &network,
                "--to",
                to,
                "--amount",
                &(amount * ARX).to_string(),
                "--out",
                &out,
                "--bundle",
                "delta",
            ],
        );
        out
    };
    let confirm_one = |now: u32, bundle: &str, i: usize, out: &str| -> Output {
        run_at(
            now,
            &[
                "witness",
                "--data",
                &witnesses[i],
                "--network",
                &network,
                "--in",
                bundle,
                "--out",
                out,
            ],
        )
    };
    let confirm = |now: u32, bundle: &str, tag: &str| -> Vec<String> {
        (0..3)
            .map(|i| {
                let out = path(&format!("{tag}.c{i}"));
                let output = confirm_one(now, bundle, i, &out);
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                out
            })
            .collect()
    };
    let with = |command: &str, data: &str, bundle: &str, files: &[String]| -> Vec<String> {
        let mut args: Vec<String> = [
            command,
            "--data",
            &path(data),
            "--network",
            &network,
            "--in",
            bundle,
        ]
        .map(String::from)
        .to_vec();
        for f in files {
            args.extend(["--confirmation".into(), f.clone()]);
        }
        args
    };
    let run_ok = |now: u32, args: Vec<String>| {
        ok_at(now, &args.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let run_refused = |now: u32, args: Vec<String>| {
        refused_at(now, &args.iter().map(String::as_str).collect::<Vec<_>>())
    };

    // Epoch 1: an Ed25519 confirmation is one 130-byte frame.
    let first = pay(at1, "alice", &bob, 10, "to-bob-1");
    let confirmations = confirm(at1, &first, "e1");
    assert_eq!(std::fs::metadata(&confirmations[0]).unwrap().len(), 130);
    run_ok(at1, with("receive", "bob", &first, &confirmations));
    run_ok(at1, with("settle", "alice", &first, &confirmations));
    // Eve settles one payment too, under Ed25519 only: the witnesses
    // hold her account and its Ed25519 certificate.
    let eve_first = pay(at1, "eve", &bob, 1, "eve-1");
    let confirmations = confirm(at1, &eve_first, "eve1");
    run_ok(at1, with("receive", "bob", &eve_first, &confirmations));
    run_ok(at1, with("settle", "eve", &eve_first, &confirmations));

    // Epoch 2: post-quantum, no cutoff yet.
    let second = path("epoch2.cert");
    draft(&second, T0 + 1000, Some(&network), true, false);
    sign(&second, Some(&network));
    ok(&["roster-add", "--network", &network, "--in", &second]);
    let at2 = T0 + 1200;
    let shown: serde_json::Value =
        serde_json::from_str(&ok_at(at2, &["roster-show", "--network", &network])).unwrap();
    assert_eq!(
        (shown["epoch"].as_u64(), shown["pq"].as_bool()),
        (Some(2), Some(true))
    );
    assert_eq!(shown["cutoff"], false);

    // Confirmations are hybrid now: the Ed25519 frame, then the ML-DSA
    // half in 11 chunks, every frame within one radio packet.
    let second_payment = pay(at2, "alice", &bob, 5, "to-bob-2");
    let hybrid = confirm(at2, &second_payment, "e2");
    assert_eq!(
        std::fs::metadata(&hybrid[0]).unwrap().len(),
        130 + 2484 + 11 * 3
    );
    // Their Ed25519 halves alone are not enough under epoch 2.
    let halves: Vec<String> = hybrid
        .iter()
        .map(|file| {
            let half = format!("{file}.ed");
            std::fs::write(&half, &std::fs::read(file).unwrap()[..130]).unwrap();
            half
        })
        .collect();
    let reason = run_refused(at2, with("receive", "bob", &second_payment, &halves));
    assert!(reason.contains("not final"), "{reason}");
    run_ok(at2, with("receive", "bob", &second_payment, &hybrid));
    // Alice's settled payment is now a hybrid checkpoint of her account.
    run_ok(at2, with("settle", "alice", &second_payment, &hybrid));

    // A post-quantum issuance certificate, signed by both issuers of
    // epoch 2. One signature is not enough.
    let grace = device("grace");
    let pq_certificate = path("grace.pqcert");
    let issuer_key = |i: usize| path(&format!("issuer{i}.key"));
    let pq_certify = |keys: &[String]| -> Output {
        let amount = (40 * ARX).to_string();
        let mut args = vec![
            "pq-certify",
            "--network",
            &network,
            "--epoch",
            "2",
            "--account",
            &grace,
            "--amount",
            &amount,
            "--out",
            &pq_certificate,
        ];
        for key in keys {
            args.extend(["--key", key]);
        }
        run_at(at2, &args)
    };
    let output = pq_certify(&[issuer_key(0)]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("1 valid issuer signatures, 2 required")
    );
    let output = pq_certify(&[issuer_key(0), issuer_key(1)]);
    assert!(output.status.success());
    assert_eq!(std::fs::metadata(&pq_certificate).unwrap().len(), 15_764);

    // Epoch 3: the cutoff.
    let third = path("epoch3.cert");
    draft(&third, T0 + 2000, Some(&network), true, true);
    sign(&third, Some(&network));
    ok(&["roster-add", "--network", &network, "--in", &third]);
    let at3 = T0 + 2200;
    let shown: serde_json::Value =
        serde_json::from_str(&ok_at(at3, &["roster-show", "--network", &network])).unwrap();
    assert_eq!(
        (shown["epoch"].as_u64(), shown["cutoff"].as_bool()),
        (Some(3), Some(true))
    );

    // Alice was issued under Ed25519, but a hybrid checkpoint covers her
    // account: she still pays, starting from that checkpoint.
    let to_dave = pay(at3, "alice", &dave, 7, "to-dave");
    let confirmations = confirm(at3, &to_dave, "e3");
    run_ok(at3, with("receive", "dave", &to_dave, &confirmations));

    // Eve was issued under Ed25519 and settled only under Ed25519: no
    // hybrid checkpoint covers her, so no witness confirms her payment,
    // though every witness holds her account.
    let from_eve = pay(at3, "eve", &dave, 3, "from-eve");
    for i in 0..4 {
        let output = confirm_one(at3, &from_eve, i, &path(&format!("eve.c{i}")));
        assert!(!output.status.success());
        let reason = String::from_utf8_lossy(&output.stderr).to_string();
        // W4 never saw Eve's account, and her Ed25519 checkpoint no
        // longer counts as a starting point: it can't place her block.
        if i < 3 {
            assert!(
                reason.contains("issued under Ed25519 and no hybrid checkpoint covers it"),
                "W{}: {reason}",
                i + 1
            );
        }
    }

    // A new Ed25519 issuance certificate is refused.
    let frank = device("frank");
    let late = certify(&frank, 20, "frank.cert");
    let output = open(at3, "frank", Some(&late));
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("refused after the post-quantum cutoff")
    );

    // A post-quantum one is accepted, travels in chunks with the first
    // payment, and the witnesses confirm that payment.
    assert!(open(at3, "grace", Some(&pq_certificate)).status.success());
    let from_grace = pay(at3, "grace", &dave, 4, "from-grace");
    assert!(std::fs::metadata(&from_grace).unwrap().len() > 15_764);
    let confirmations = confirm(at3, &from_grace, "e4");
    run_ok(at3, with("receive", "dave", &from_grace, &confirmations));
    assert_eq!(
        ok_at(
            at3,
            &["balance", "--data", &path("dave"), "--network", &network]
        ),
        (11 * ARX).to_string()
    );
    // Devices reopen with the post-quantum certificate and hybrid
    // settlements in storage.
    assert_eq!(
        ok_at(
            at3,
            &["balance", "--data", &path("grace"), "--network", &network]
        ),
        (36 * ARX).to_string()
    );
}

#[test]
fn witnesses_certify_a_batch_of_heads_they_hold_and_a_proof_gives_its_tier() {
    // A post-quantum genesis epoch with four witnesses of weight 10.
    // Alice pays Bob; W1-W3 confirm, W4 never sees the payment. A batch
    // of Alice's head is signed by the witnesses that hold it; more than
    // two thirds of the weight certifies it.
    const T0: u32 = 1_800_000_000;
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name).to_string_lossy().to_string();
    ok(&["authority-init", "--dir", &path("authority")]);
    let witnesses: Vec<String> = (1..=4).map(|i| path(&format!("w{i}"))).collect();
    let mut args: Vec<String> = [
        "roster-draft",
        "--out",
        &path("genesis.cert"),
        "--network-id",
        &"ab".repeat(32),
        "--valid-from",
        &T0.to_string(),
        "--overlap",
        "100",
        "--expires",
        &(T0 + 1_000_000).to_string(),
        "--governance-threshold",
        "1",
        "--pq",
        "yes",
    ]
    .map(String::from)
    .to_vec();
    let governance = ok(&["governance-key", "--out", &path("gov.key")]);
    args.extend(["--governance".into(), governance]);
    for (i, w) in witnesses.iter().enumerate() {
        let key = ok(&["init", "--data", w]);
        let pq_file = path(&format!("w{}.pq", i + 1));
        std::fs::write(&pq_file, ok(&["pq-key", "--data", w])).unwrap();
        args.extend([
            "--witness".into(),
            format!("{key}:10:{:032x}:@{pq_file}", i + 1),
        ]);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let genesis_hash = ok(&args);
    ok(&[
        "roster-sign",
        "--cert",
        &path("genesis.cert"),
        "--key",
        &path("gov.key"),
    ]);
    let network = path("network.json");
    ok(&[
        "network",
        "--issuers",
        &path("authority/issuers.json"),
        "--genesis",
        &genesis_hash,
        "--chain",
        "roster.chain",
        "--out",
        &network,
    ]);
    ok(&[
        "roster-add",
        "--network",
        &network,
        "--in",
        &path("genesis.cert"),
    ]);

    let now = T0 + 10;
    let alice = ok(&["init", "--data", &path("alice")]);
    let bob = ok(&["init", "--data", &path("bob")]);
    ok(&[
        "certify",
        "--dir",
        &path("authority"),
        "--account",
        &alice,
        "--amount",
        &(100 * ARX).to_string(),
        "--out",
        &path("alice.cert"),
    ]);
    ok_at(
        now,
        &[
            "open",
            "--data",
            &path("alice"),
            "--network",
            &network,
            "--certificate",
            &path("alice.cert"),
        ],
    );
    ok_at(
        now,
        &["open", "--data", &path("bob"), "--network", &network],
    );
    let bundle = path("pay.bundle");
    ok_at(
        now,
        &[
            "pay",
            "--data",
            &path("alice"),
            "--network",
            &network,
            "--to",
            &bob,
            "--amount",
            &(10 * ARX).to_string(),
            "--out",
            &bundle,
        ],
    );
    for (i, w) in witnesses.iter().take(3).enumerate() {
        ok_at(
            now,
            &[
                "witness",
                "--data",
                w,
                "--network",
                &network,
                "--in",
                &bundle,
                "--out",
                &path(&format!("c{i}")),
            ],
        );
    }
    // `attest` prints the payment's account, position and hash.
    let line = ok_at(
        now,
        &[
            "attest",
            "--data",
            &witnesses[0],
            "--network",
            &network,
            "--in",
            &bundle,
            "--synced",
            &now.to_string(),
            "--out",
            &path("att"),
        ],
    );
    let parts: Vec<&str> = line.split_whitespace().collect();
    let (account, position, hash) = (parts[0], parts[1], parts[2]);
    assert_eq!(account, alice);

    let draft = |leaves_json: String, tag: &str| -> serde_json::Value {
        let json = path(&format!("{tag}.json"));
        std::fs::write(&json, leaves_json).unwrap();
        let printed = ok_at(
            now,
            &[
                "batch-draft",
                "--network",
                &network,
                "--leaves",
                &json,
                "--sequence",
                "1",
                "--out",
                &path(&format!("{tag}.header")),
                "--leaves-out",
                &path(&format!("{tag}.leaves")),
            ],
        );
        serde_json::from_str(&printed).unwrap()
    };
    let leaf = |hash: &str| {
        format!(r#"[{{"account":"{account}","position":{position},"hash":"{hash}"}}]"#)
    };
    let drafted = draft(leaf(hash), "b1");
    assert_eq!(drafted["leaves"], 1);
    let sign = |i: usize, tag: &str| -> Output {
        run_at(
            now,
            &[
                "batch-sign",
                "--data",
                &witnesses[i],
                "--network",
                &network,
                "--header",
                &path(&format!("{tag}.header")),
                "--leaves",
                &path(&format!("{tag}.leaves")),
                "--out",
                &path(&format!("{tag}.s{i}")),
            ],
        )
    };
    for i in 0..3 {
        let output = sign(i, "b1");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            drafted["hash"]
        );
    }
    // W4 never saw the payment, so it does not sign.
    let output = sign(3, "b1");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("holds no block"));

    let certify_with = |signers: &[usize]| -> Output {
        let header = path("b1.header");
        let out = path("b1.cert");
        let mut args = vec![
            "batch-certify",
            "--network",
            &network,
            "--header",
            &header,
            "--out",
            &out,
        ];
        let files: Vec<String> = signers.iter().map(|i| path(&format!("b1.s{i}"))).collect();
        for f in &files {
            args.extend(["--signature", f]);
        }
        run_at(now, &args)
    };
    let weak = certify_with(&[0, 1]);
    assert!(!weak.status.success());
    assert!(String::from_utf8_lossy(&weak.stderr).contains("signed weight 20 of 40"));
    // The same signature twice counts once.
    assert!(!certify_with(&[0, 1, 1]).status.success());
    let certified = certify_with(&[0, 1, 2]);
    assert!(certified.status.success());
    let certified: serde_json::Value = serde_json::from_slice(&certified.stdout).unwrap();
    assert_eq!(certified["signed"], 30);
    assert_eq!(certified["hash"], drafted["hash"]);

    ok_at(
        now,
        &[
            "batch-proof",
            "--network",
            &network,
            "--certificate",
            &path("b1.cert"),
            "--leaves",
            &path("b1.leaves"),
            "--account",
            &alice,
            "--out",
            &path("alice.proof"),
        ],
    );
    let verify = |anchored: &str| -> serde_json::Value {
        let printed = ok_at(
            now,
            &[
                "batch-verify",
                "--network",
                &network,
                "--certificate",
                &path("b1.cert"),
                "--proof",
                &path("alice.proof"),
                "--anchored",
                anchored,
            ],
        );
        serde_json::from_str(&printed).unwrap()
    };
    assert_eq!(verify("no")["tier"], "Batch");
    let anchored = verify("yes");
    assert_eq!(anchored["tier"], "Anchored");
    assert_eq!(anchored["hash"], hash);
    assert_eq!(anchored["header"], drafted["hash"]);

    // Alice's own device holds the block the batch names; Bob's holds no block of hers there.
    let mine = |data: &str| {
        run_at(
            now,
            &[
                "batch-verify",
                "--network",
                &network,
                "--certificate",
                &path("b1.cert"),
                "--proof",
                &path("alice.proof"),
                "--data",
                &path(data),
            ],
        )
    };
    assert!(mine("alice").status.success());
    let other = mine("bob");
    assert!(!other.status.success());
    assert!(String::from_utf8_lossy(&other.stderr).contains("holds no block"));

    // A proof altered in its block hash does not lead to the root.
    let mut proof = std::fs::read(path("alice.proof")).unwrap();
    proof[50] ^= 1;
    std::fs::write(path("forged.proof"), proof).unwrap();
    let reason = refused_at(
        now,
        &[
            "batch-verify",
            "--network",
            &network,
            "--certificate",
            &path("b1.cert"),
            "--proof",
            &path("forged.proof"),
        ],
    );
    assert!(
        reason.contains("does not lead to the batch root"),
        "{reason}"
    );

    // A batch naming a block the witnesses do not hold is not signed.
    draft(leaf(&"00".repeat(32)), "b2");
    let output = sign(0, "b2");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("different block"));

    // Phase 9: the certified batch stands for the block's confirmations.
    // Alice settles her payment, so a delta bundle starts at it, then
    // holds the batch settlement of it; W1-W3 hold the batch with its
    // leaves. Her next payment cites the batch instead of carrying the
    // three hybrid confirmations.
    let confirmations: Vec<String> = (0..3).map(|i| path(&format!("c{i}"))).collect();
    let mut settle = vec![
        "settle".to_string(),
        "--data".into(),
        path("alice"),
        "--network".into(),
        network.clone(),
        "--in".into(),
        bundle.clone(),
    ];
    for c in &confirmations {
        settle.extend(["--confirmation".into(), c.clone()]);
    }
    let settle: Vec<&str> = settle.iter().map(String::as_str).collect();
    ok_at(now, &settle);
    let ingest = |data: &str, extra: &[&str]| -> Output {
        let cert = path("b1.cert");
        let mut args = vec![
            "batch-ingest",
            "--data",
            data,
            "--network",
            &network,
            "--certificate",
            &cert,
        ];
        args.extend_from_slice(extra);
        run_at(now, &args)
    };
    for w in witnesses.iter().take(3) {
        let output = ingest(w, &["--leaves", &path("b1.leaves")]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(shown["pq"], true);
        assert_eq!(shown["settled"], 1);
    }
    let output = ingest(&path("alice"), &["--proof", &path("alice.proof")]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let batched = path("pay2.batched");
    let full = path("pay2.full");
    ok_at(
        now,
        &[
            "pay",
            "--data",
            &path("alice"),
            "--network",
            &network,
            "--to",
            &bob,
            "--amount",
            &(5 * ARX).to_string(),
            "--out",
            &batched,
            "--bundle",
            "delta-batch",
            "--out-full",
            &full,
        ],
    );
    let (batched_len, full_len) = (
        std::fs::metadata(&batched).unwrap().len(),
        std::fs::metadata(&full).unwrap().len(),
    );
    assert!(full_len > 7_500, "full delta bundle {full_len} B");
    assert!(batched_len < 1_000, "batched bundle {batched_len} B");

    let confirm = |i: usize, input: &str, out: &str| -> Output {
        run_at(
            now,
            &[
                "witness",
                "--data",
                &witnesses[i],
                "--network",
                &network,
                "--in",
                input,
                "--out",
                out,
            ],
        )
    };
    for i in 0..3 {
        let output = confirm(i, &batched, &path(&format!("d{i}")));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // W4 holds neither the batch nor the block: it says so, and takes
    // the confirmations form instead.
    let output = confirm(3, &batched, &path("d3"));
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("does not hold"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(confirm(3, &full, &path("d3")).status.success());

    // Bob receives: without the batch he cannot tell Alice's block is
    // final; once he holds the certificate (its own process, so from
    // storage) the batched bundle is enough.
    let receive = || -> Output {
        let mut args: Vec<String> = [
            "receive",
            "--data",
            &path("bob"),
            "--network",
            &network,
            "--in",
            &batched,
        ]
        .map(String::from)
        .to_vec();
        for i in 0..3 {
            args.extend(["--confirmation".into(), path(&format!("d{i}"))]);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run_at(now, &args)
    };
    let output = receive();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not hold"));
    assert!(ingest(&path("bob"), &[]).status.success());
    let output = receive();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let balance = ok_at(
        now,
        &["balance", "--data", &path("bob"), "--network", &network],
    );
    assert_eq!(balance, (5 * ARX).to_string());

    // A reference whose proof was altered is refused, not ignored.
    // The bundle is the settled block's frame (tag 2), the reference's
    // chunk frames (tag 9: tag, length, sequence, then the header hash
    // and the proof, whose leaf is account, position, block hash), the
    // payment. A changed position still names the block, and must fail.
    // (A reference naming a block the bundle does not carry is ignored.)
    let mut bytes = std::fs::read(&batched).unwrap();
    assert_eq!(bytes[0], 2);
    let at = 2 + usize::from(bytes[1]);
    assert_eq!(bytes[at], 9);
    bytes[at + 3 + 32 + 32 + 7] ^= 1;
    std::fs::write(path("pay2.forged"), &bytes).unwrap();
    let output = run_at(
        now,
        &[
            "witness",
            "--data",
            &witnesses[0],
            "--network",
            &network,
            "--in",
            &path("pay2.forged"),
            "--out",
            &path("x"),
        ],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("does not verify"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    println!(
        "delta bundle: {full_len} B with confirmations, {batched_len} B with a batch reference"
    );

    // The payment after that one: Alice settles it with its (hybrid)
    // confirmations, so a plain delta bundle starts there again and
    // carries them. Batched, it still starts at the batch-settled block,
    // and the block after it travels without confirmations.
    let mut settle2 = vec![
        "settle".to_string(),
        "--data".into(),
        path("alice"),
        "--network".into(),
        network.clone(),
        "--in".into(),
        batched.clone(),
    ];
    for i in 0..3 {
        settle2.extend(["--confirmation".into(), path(&format!("d{i}"))]);
    }
    let settle2: Vec<&str> = settle2.iter().map(String::as_str).collect();
    ok_at(now, &settle2);
    let (batched3, full3) = (path("pay3.batched"), path("pay3.full"));
    ok_at(
        now,
        &[
            "pay",
            "--data",
            &path("alice"),
            "--network",
            &network,
            "--to",
            &bob,
            "--amount",
            &(2 * ARX).to_string(),
            "--out",
            &batched3,
            "--bundle",
            "delta-batch",
            "--out-full",
            &full3,
        ],
    );
    let (b3, f3) = (
        std::fs::metadata(&batched3).unwrap().len(),
        std::fs::metadata(&full3).unwrap().len(),
    );
    assert!(f3 > 7_500, "full delta bundle {f3} B");
    assert!(b3 < 1_000, "batched bundle {b3} B");
    let mut third = Vec::new();
    for i in 0..3 {
        let out = path(&format!("e{i}"));
        let output = confirm(i, &batched3, &out);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        third.push(out);
    }
    let mut args: Vec<String> = [
        "receive",
        "--data",
        &path("bob"),
        "--network",
        &network,
        "--in",
        &batched3,
    ]
    .map(String::from)
    .to_vec();
    for f in &third {
        args.extend(["--confirmation".into(), f.clone()]);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    ok_at(now, &args);
    let balance = ok_at(
        now,
        &["balance", "--data", &path("bob"), "--network", &network],
    );
    assert_eq!(balance, (7 * ARX).to_string());
    println!("next payment: {f3} B with confirmations, {b3} B batched");
}
