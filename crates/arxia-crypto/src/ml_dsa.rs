//! ML-DSA-44 (FIPS 204), the post-quantum half of a hybrid witness
//! confirmation.
//!
//! Under a roster that lists ML-DSA keys, a witness confirms a block
//! with two signatures: its Ed25519 signature and an ML-DSA-44
//! signature. A confirmation counts only if both verify, so it stays
//! sound if either scheme is broken, by a quantum computer for Ed25519,
//! or by a flaw found in the newer lattice scheme.
//!
//! ML-DSA-44 is the smallest parameter set (NIST category 2):
//! [`PUBLIC_KEY_LEN`] and [`SIGNATURE_LEN`] bytes, and verifying takes
//! well under a millisecond on a laptop.
//!
//! A key is kept as its 32-byte seed (FIPS 204 `ML-DSA.KeyGen_internal`),
//! from which the full key is expanded when it is used. Signing is the
//! deterministic variant (no added randomness), so it needs no random
//! number generator, and always uses a context string that names the
//! purpose of the signature.

use alloc::vec::Vec;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, SigningKey, VerifyingKey};

/// Algorithm identifier of ML-DSA-44 in Arxia formats, as in the
/// algorithm table of the draft AIP on algorithm identifiers.
pub const ALG_ML_DSA_44: u8 = 0x02;

/// Algorithm identifier of a hybrid Ed25519 + ML-DSA-44 signature, where
/// both must verify.
pub const ALG_HYBRID_ED25519_ML_DSA_44: u8 = 0x81;

/// Length of the seed a key pair is made from: the whole secret key.
pub const SEED_LEN: usize = 32;

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 1312;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 2420;

/// A key, signature or context that is malformed, or a signature that
/// does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaError;

impl core::fmt::Display for MlDsaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ML-DSA key, signature or context is invalid")
    }
}

impl core::error::Error for MlDsaError {}

fn signing_key(seed: &[u8; SEED_LEN]) -> SigningKey<MlDsa44> {
    SigningKey::<MlDsa44>::from_seed(&(*seed).into())
}

/// The public key of the key pair made from `seed`.
pub fn public_key(seed: &[u8; SEED_LEN]) -> Vec<u8> {
    let key = signing_key(seed);
    AsRef::<VerifyingKey<MlDsa44>>::as_ref(&key)
        .encode()
        .to_vec()
}

/// Sign `message` under `context` (at most 255 bytes) with the key made
/// from `seed`. Deterministic: the same inputs give the same signature.
///
/// # Errors
///
/// [`MlDsaError`] if the context is longer than 255 bytes.
pub fn sign(seed: &[u8; SEED_LEN], context: &[u8], message: &[u8]) -> Result<Vec<u8>, MlDsaError> {
    let key = signing_key(seed);
    let signature = key
        .expanded_key()
        .sign_deterministic(message, context)
        .map_err(|_| MlDsaError)?;
    Ok(signature.encode().to_vec())
}

/// An ML-DSA-44 signing key kept expanded, for a signer that signs many
/// times. [`sign`] expands the key from its seed on every call; this does
/// it once. On a microcontroller that matters twice over: the expansion
/// takes 64 ms on an ESP32, and the expanded key is 24.7 KB of heap in one
/// piece, which a fragmented heap may no longer have later on.
pub struct Signer(SigningKey<MlDsa44>);

impl Signer {
    /// Expand the key made from `seed`.
    pub fn new(seed: &[u8; SEED_LEN]) -> Self {
        Self(signing_key(seed))
    }

    /// The public key.
    pub fn public_key(&self) -> Vec<u8> {
        AsRef::<VerifyingKey<MlDsa44>>::as_ref(&self.0)
            .encode()
            .to_vec()
    }

    /// Sign as [`sign`] does, with the expanded key.
    ///
    /// # Errors
    ///
    /// [`MlDsaError`] if the context is longer than 255 bytes.
    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>, MlDsaError> {
        let signature = self
            .0
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|_| MlDsaError)?;
        Ok(signature.encode().to_vec())
    }
}

/// Check a signature on `message` under `context`.
///
/// # Errors
///
/// [`MlDsaError`] if the key or signature has the wrong length or
/// encoding, or the signature does not verify.
pub fn verify(
    public: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), MlDsaError> {
    let public = EncodedVerifyingKey::<MlDsa44>::try_from(public).map_err(|_| MlDsaError)?;
    let key = VerifyingKey::<MlDsa44>::decode(&public);
    let signature = EncodedSignature::<MlDsa44>::try_from(signature).map_err(|_| MlDsaError)?;
    let signature = Signature::<MlDsa44>::decode(&signature).ok_or(MlDsaError)?;
    if key.verify_with_context(message, context, &signature) {
        Ok(())
    } else {
        Err(MlDsaError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expanded_signer_signs_as_the_seed_does() {
        let seed = [3u8; SEED_LEN];
        let signer = Signer::new(&seed);
        assert_eq!(signer.public_key(), public_key(&seed));
        assert_eq!(
            signer.sign(b"ctx", b"m").unwrap(),
            sign(&seed, b"ctx", b"m").unwrap()
        );
    }

    fn seed() -> [u8; SEED_LEN] {
        let mut seed = [0u8; SEED_LEN];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        seed
    }

    #[test]
    fn signs_and_verifies() {
        let public = public_key(&seed());
        assert_eq!(public.len(), PUBLIC_KEY_LEN);
        let signature = sign(&seed(), b"ctx", b"message").unwrap();
        assert_eq!(signature.len(), SIGNATURE_LEN);
        assert!(verify(&public, b"ctx", b"message", &signature).is_ok());
        assert_eq!(sign(&seed(), b"ctx", b"message").unwrap(), signature);
    }

    #[test]
    fn refuses_changes() {
        let public = public_key(&seed());
        let signature = sign(&seed(), b"ctx", b"message").unwrap();
        assert!(verify(&public, b"ctx", b"messagE", &signature).is_err());
        assert!(verify(&public, b"other", b"message", &signature).is_err());
        let mut bad = signature.clone();
        bad[100] ^= 1;
        assert!(verify(&public, b"ctx", b"message", &bad).is_err());
        assert!(verify(&public, b"ctx", b"message", &signature[1..]).is_err());
        assert!(verify(&public[1..], b"ctx", b"message", &signature).is_err());
        let other = public_key(&[7u8; SEED_LEN]);
        assert!(verify(&other, b"ctx", b"message", &signature).is_err());
        assert!(sign(&seed(), &[0u8; 256], b"m").is_err());
    }
}
