//! End-to-End Encryption (E2EE) using ChaCha20-Poly1305 AEAD (`ring`).
//! Key is derived deterministically from `(room, password)` via SHA-256 so only peers
//! sharing the exact same room name and password can decrypt or authenticate packets.

use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::digest::{digest, SHA256};
use std::sync::Arc;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

#[derive(Clone)]
pub struct E2eeCipher {
    key: Arc<LessSafeKey>,
}

impl E2eeCipher {
    /// Derive a 256-bit ChaCha20-Poly1305 key from room name and password.
    pub fn from_room_secret(room: &str, password: &str) -> Self {
        let material = format!("nat4punch-e2ee-v1:{}::{}", room, password);
        let hash = digest(&SHA256, material.as_bytes());
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, hash.as_ref())
            .expect("32-byte ChaCha20-Poly1305 key is always valid");
        Self {
            key: Arc::new(LessSafeKey::new(unbound)),
        }
    }

    /// Encrypt `plaintext` with `aad`, returning `[12B random nonce][ciphertext + 16B Poly1305 tag]`.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
        in_out.extend_from_slice(&nonce_bytes);
        in_out.extend_from_slice(plaintext);

        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut in_out[NONCE_LEN..])
            .expect("ChaCha20-Poly1305 encryption failed");
        in_out.extend_from_slice(tag.as_ref());
        in_out
    }

    /// Decrypt `[12B nonce][ciphertext + 16B tag]` with `aad`. Returns `None` if tampered or wrong key.
    pub fn decrypt(&self, aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        if data.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let nonce_bytes: [u8; NONCE_LEN] = data[..NONCE_LEN].try_into().ok()?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = data[NONCE_LEN..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .ok()?;
        Some(plain.to_vec())
    }
}
