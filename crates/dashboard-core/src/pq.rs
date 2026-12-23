//! Post-quantum primitives for the dashboard, matching the estate's `ironstone-coin` crate
//! (`ironstone`) primitives:
//!
//! * **ML-DSA-65** (FIPS 204) — the dashboard's signing identity; signs exported provisioning
//!   documents so a consumer can verify the document came from this console, unmodified.
//! * **ML-KEM-768** (FIPS 203) — seal a provisioning document to a recipient's encapsulation
//!   key; the recipient decapsulates and opens it.
//! * **ChaCha20-Poly1305** — the AEAD inside the sealed envelope, keyed from the KEM shared
//!   secret.
//! * **SHA3-256** — the address derived from the ML-DSA-65 public key (the same construction
//!   the coin uses for its `irst1` addresses; here rendered as `irst1` + hex, not bech32).
//!
//! One 32-byte seed is the whole identity: the ML-DSA-65 signing key is derived from it, and
//! the ML-KEM-768 decapsulation seed is `SHA3-512(seed || "IRST/dashboard/kem/v1")`.

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, Key as AeadKey, KeyInit as AeadKeyInit, Nonce};
use ml_dsa::{
    Generate, KeyExport, KeyInit as DsaKeyInit, Keypair, MlDsa65, Signature, SignatureEncoding,
    Signer, SigningKey, Verifier, VerifyingKey,
};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, TryKeyInit};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use sha3::{Digest, Sha3_256, Sha3_512};

/// Encoded ML-DSA-65 verifying key length.
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Encoded ML-DSA-65 signature length.
pub const SIGNATURE_LEN: usize = 3309;
/// Encoded ML-KEM-768 encapsulation key length.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length.
pub const CIPHERTEXT_LEN: usize = 1088;
/// The identity seed length.
pub const SEED_LEN: usize = 32;

const KEM_TAG: &[u8] = b"IRST/dashboard/kem/v1";
const ADDRESS_TAG: &[u8] = b"IRST/dashboard/address/v1";

#[derive(Debug, thiserror::Error)]
pub enum PqError {
    #[error("seed must be {SEED_LEN} bytes, got {0}")]
    BadSeed(usize),
    #[error("malformed ML-KEM key or ciphertext: {0}")]
    Kem(String),
    #[error("malformed ML-DSA signature: {0}")]
    Signature(String),
    #[error("decryption failed")]
    Aead,
}

/// The dashboard's post-quantum identity: one 32-byte seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqIdentity {
    pub seed: [u8; SEED_LEN],
}

impl PqIdentity {
    /// A fresh identity from the OS RNG (`SigningKey::generate()` uses `getrandom`).
    pub fn generate() -> Self {
        let sk = SigningKey::<MlDsa65>::generate();
        let seed_vec = sk.to_bytes().to_vec();
        let mut seed = [0u8; SEED_LEN];
        let n = seed_vec.len().min(SEED_LEN);
        seed[..n].copy_from_slice(&seed_vec[..n]);
        Self { seed }
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, PqError> {
        let bytes = hex::decode(hex_str.trim()).map_err(|_| PqError::BadSeed(hex_str.len()))?;
        if bytes.len() != SEED_LEN {
            return Err(PqError::BadSeed(bytes.len()));
        }
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&bytes);
        Ok(Self { seed })
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.seed)
    }

    fn signing_key(&self) -> Result<SigningKey<MlDsa65>, PqError> {
        SigningKey::<MlDsa65>::new_from_slice(&self.seed).map_err(|_| PqError::BadSeed(SEED_LEN))
    }

    fn kem_seed(&self) -> [u8; 64] {
        let mut h = Sha3_512::new();
        h.update(self.seed);
        h.update(KEM_TAG);
        let out = h.finalize();
        let mut s = [0u8; 64];
        s.copy_from_slice(&out);
        s
    }

    fn decapsulation_key(&self) -> Result<DecapsulationKey<MlKem768>, PqError> {
        let seed = self.kem_seed();
        // `kem_seed` is always the 64 bytes ML-KEM-768 takes, so the only way to build a
        // `DecapsulationKey` from it is the succeeding one. Kept as a `Result` for the callers.
        let dk = DecapsulationKey::<MlKem768>::new_from_slice(&seed)
            .expect("a 64-byte ML-KEM-768 seed is always accepted");
        Ok(dk)
    }

    /// The ML-DSA-65 verifying (public) key, encoded.
    pub fn verifying_key_bytes(&self) -> Result<Vec<u8>, PqError> {
        Ok(self.signing_key()?.verifying_key().to_bytes().to_vec())
    }

    /// The ML-KEM-768 encapsulation (public) key, encoded.
    pub fn encapsulation_key_bytes(&self) -> Result<Vec<u8>, PqError> {
        let dk = self.decapsulation_key()?;
        Ok(dk.encapsulation_key().to_bytes().to_vec())
    }

    /// `irst1` + hex of `SHA3-256("IRST/dashboard/address/v1" || vk)[..20]`.
    pub fn address(&self) -> Result<String, PqError> {
        let vk = self.verifying_key_bytes()?;
        let mut h = Sha3_256::new();
        h.update(ADDRESS_TAG);
        h.update(&vk);
        let digest = h.finalize();
        Ok(format!("irst1{}", hex::encode(&digest[..20])))
    }

    /// Sign a message with ML-DSA-65, returning the encoded signature.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PqError> {
        let sk = self.signing_key()?;
        let sig: Signature<MlDsa65> = sk.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    /// Seal a message to this identity's own ML-KEM-768 key.
    pub fn seal(&self, message: &[u8]) -> Result<Sealed, PqError> {
        let ek = self.encapsulation_key_bytes()?;
        seal_to(&ek, message)
    }

    /// Open an envelope sealed to this identity.
    pub fn open(&self, sealed: &Sealed) -> Result<Vec<u8>, PqError> {
        let dk = self.decapsulation_key()?;
        open_with(&dk, sealed)
    }
}

/// Verify an ML-DSA-65 signature with an encoded verifying key.
pub fn verify(verifying_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE_LEN {
        return false;
    }
    let Ok(vk) = VerifyingKey::<MlDsa65>::new_from_slice(verifying_key) else {
        return false;
    };
    // Measured 2026-12-23: a 3309-byte all-zero buffer is refused here too, so this branch is
    // reachable and is a `false`, not a panic.
    let Ok(sig) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

/// A sealed envelope: KEM ciphertext, nonce, ciphertext (base64 in JSON dumps).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Sealed {
    pub kem: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Encapsulate to a recipient's ML-KEM-768 encapsulation key and AEAD the plaintext.
pub fn seal_to(recipient_encapsulation_key: &[u8], plaintext: &[u8]) -> Result<Sealed, PqError> {
    let ek = EncapsulationKey::<MlKem768>::new_from_slice(recipient_encapsulation_key)
        .map_err(|_| PqError::Kem("bad encapsulation key".into()))?;
    let (ct, shared) = ek.encapsulate();
    let key_bytes = shared.as_slice();
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(key_bytes));
    let nonce = random_nonce();
    // `encrypt` refuses only a buffer past the AEAD's 2^32-block limit, which an in-memory
    // `&[u8]` cannot reach (it would not have been allocated).
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .expect("a plaintext that fits in memory is within the ChaCha20-Poly1305 limit");
    Ok(Sealed {
        kem: hex::encode(ct.as_slice()),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    })
}

/// Decapsulate with a key and open the AEAD.
pub fn open_with(dk: &DecapsulationKey<MlKem768>, sealed: &Sealed) -> Result<Vec<u8>, PqError> {
    let kem = hex::decode(&sealed.kem).map_err(|_| PqError::Kem("bad ciphertext hex".into()))?;
    if kem.len() != CIPHERTEXT_LEN {
        return Err(PqError::Kem(format!("ciphertext must be {CIPHERTEXT_LEN} bytes")));
    }
    // The length was checked above and that is the only thing the conversion validates.
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(kem.as_slice())
        .expect("CIPHERTEXT_LEN bytes decode to an ML-KEM-768 ciphertext");
    let shared = dk.decapsulate(&ct);
    let nonce = hex::decode(&sealed.nonce).map_err(|_| PqError::Aead)?;
    if nonce.len() != 12 {
        return Err(PqError::Aead);
    }
    let ciphertext = hex::decode(&sealed.ciphertext).map_err(|_| PqError::Aead)?;
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(shared.as_slice()));
    cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
        .map_err(|_| PqError::Aead)
}

/// 12 random bytes from the clock, the pid and a counter — the envelope's nonce uniqueness
/// (the key changes per envelope anyway, because ML-KEM encapsulates fresh each time).
fn random_nonce() -> [u8; 12] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut h = Sha3_256::new();
    h.update(nanos.to_le_bytes());
    h.update(n.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let d = h.finalize();
    let mut out = [0u8; 12];
    out.copy_from_slice(&d[..12]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_fips_parameters() {
        let id = PqIdentity::generate();
        assert_eq!(id.verifying_key_bytes().unwrap().len(), PUBLIC_KEY_LEN);
        assert_eq!(id.encapsulation_key_bytes().unwrap().len(), ENCAPSULATION_KEY_LEN);
        assert_eq!(id.sign(b"hello").unwrap().len(), SIGNATURE_LEN);
        assert!(id.address().unwrap().starts_with("irst1"));
    }

    #[test]
    fn signature_round_trip_and_tamper_detection() {
        let id = PqIdentity::generate();
        let vk = id.verifying_key_bytes().unwrap();
        let msg = b"provisioning document";
        let sig = id.sign(msg).unwrap();
        assert!(verify(&vk, msg, &sig));
        assert!(!verify(&vk, b"provisioning document ", &sig));
        let mut bad = sig.clone();
        bad[0] ^= 0xff;
        assert!(!verify(&vk, msg, &bad));
        assert!(!verify(&vk, msg, &[0u8; 10]));
    }

    #[test]
    fn sealed_envelope_round_trip() {
        let alice = PqIdentity::generate();
        let bob = PqIdentity::generate();
        let ek = bob.encapsulation_key_bytes().unwrap();
        let sealed = seal_to(&ek, b"export document").unwrap();
        assert_eq!(hex::decode(&sealed.kem).unwrap().len(), CIPHERTEXT_LEN);
        let opened = bob.open(&sealed).unwrap();
        assert_eq!(opened, b"export document");
        // Alice cannot open an envelope sealed to Bob
        assert!(alice.open(&sealed).is_err());
    }

    #[test]
    fn malformed_keys_and_envelopes_are_refused_not_padded() {
        let id = PqIdentity::generate();
        let ek = id.encapsulation_key_bytes().unwrap();
        assert!(seal_to(&ek[..10], b"x").is_err(), "a short encapsulation key is refused");
        let sealed = seal_to(&ek, b"x").unwrap();

        let mut short_kem = sealed.clone();
        short_kem.kem = hex::encode([0u8; 4]);
        assert!(id.open(&short_kem).is_err(), "a short KEM ciphertext is refused");

        let mut bad_hex = sealed.clone();
        bad_hex.kem = "zz".into();
        assert!(id.open(&bad_hex).is_err(), "non-hex KEM ciphertext is refused");

        let mut bad_nonce = sealed.clone();
        bad_nonce.nonce = hex::encode([0u8; 4]);
        assert!(id.open(&bad_nonce).is_err(), "a nonce that is not 12 bytes is refused");

        // a garbage verifying key of the right signature length is a `false`, not a panic
        let vk = id.verifying_key_bytes().unwrap();
        assert!(!verify(&[0u8; 16], b"m", &vec![0u8; SIGNATURE_LEN]));
        assert!(!verify(&vk, b"m", &vec![0u8; SIGNATURE_LEN]));
    }

    #[test]
    fn identity_is_deterministic_from_its_seed() {
        let a = PqIdentity::generate();
        let b = PqIdentity::from_hex(&a.to_hex()).unwrap();
        assert_eq!(a.verifying_key_bytes().unwrap(), b.verifying_key_bytes().unwrap());
        assert_eq!(a.encapsulation_key_bytes().unwrap(), b.encapsulation_key_bytes().unwrap());
        assert_eq!(a.address().unwrap(), b.address().unwrap());
        assert!(PqIdentity::from_hex("abcd").is_err());
    }
}
