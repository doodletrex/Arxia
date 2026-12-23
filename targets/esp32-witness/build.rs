//! Links with esp-hal's script, and builds the commissioning data in.
//!
//! `ARXIA_COMMISSION` names a directory written by the bridge's
//! commissioning step (`arxia_rns.mcu_bridge commission`):
//!
//! | file | content |
//! |---|---|
//! | `roster.chain` | the network's roster chain (`roster-export`) |
//! | `genesis` | its genesis hash, 32 bytes |
//! | `issuers` | issuance threshold (1 byte), then the issuer keys, 32 bytes each |
//! | `bridge` | the bridge's Ed25519 public key, 32 bytes |
//! | `up`, `down` | the Reticulum destination hashes of the link, 16 bytes each |
//!
//! Without it the firmware is built in key mode: it makes or loads its
//! seed and prints its public keys, so that a roster can name them.

fn main() {
    println!("cargo:rustc-link-arg=-Tlinkall.x");
    println!("cargo:rerun-if-env-changed=ARXIA_COMMISSION");
    println!("cargo::rustc-check-cfg=cfg(commissioned)");
    if let Ok(dir) = std::env::var("ARXIA_COMMISSION") {
        for file in ["roster.chain", "genesis", "issuers", "bridge", "up", "down"] {
            let path = std::path::Path::new(&dir).join(file);
            assert!(path.exists(), "ARXIA_COMMISSION lacks {}", path.display());
            println!("cargo:rerun-if-changed={}", path.display());
        }
        println!("cargo:rustc-cfg=commissioned");
    }
}
