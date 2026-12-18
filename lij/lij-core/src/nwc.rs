//! v286 (S50, NWC — cut N1, the engine; DP GO 2026-09-28 17:50 "start on NWC … separate and
//! isolated work"): the pure half of Nostr Wallet Connect (NIP-47) for LiJ.
//!
//! What lives here (no page, no network — the page owns the relay websocket and the UI):
//! - NIP-44 v2 encryption (ChaCha20 + HMAC-SHA256 under HKDF, the padding, base64), gated by the
//!   official test vectors in `testdata/nip44.vectors.json`; ChaCha20 is RFC 8439 written out
//!   below (the engine had no ChaCha20 crate; DP's "no new crate unless told" — none added),
//!   gated by the RFC's own vectors.
//! - Nostr events (NIP-01): the id over the canonical serialization, BIP-340 Schnorr signing and
//!   verification through the secp256k1 the engine already carries.
//! - The connections (one per Nostr app — DP's ruling): the service key pair (secret kept, at
//!   rest under the ledger's encryption, riding the state blob so a restore on the same LSP keeps
//!   them), the client's public key only (NIP-47: the service never stores the client secret),
//!   the connection string handed out once, revoke / expiry / "ended" marks.
//! - The limits (DP's defaults: 5,000 sats per payment, 20,000 sats per rolling day across every
//!   connection, connections expire after 90 days, requests older than 10 minutes dropped), the
//!   paid list they are checked against, and the duplicate check (same payee within 10 minutes,
//!   strongest when the amount matches).
//! - A request's opening: the event verified (kind, signature, author = the connection's client
//!   key, `p` = our service key, created_at within ±10 minutes, the expiration tag), the content
//!   decrypted and parsed; `pay_invoice` checked against the invoice (network, expiry, amount) and
//!   the limits; every refusal carries the NIP-47 error code the reply must use.
//! - The replies (23195, `e` = the request, `p` = the client key), the info event (13194,
//!   `pay_invoice`, encryption `nip44_v2`), and the NIP-42 AUTH event (22242) for the relay.
//!
//! The adapter's relay (nwc.js, cut N2) never sees a key, an invoice, an amount or a payee: only
//! the content is encrypted, and that is all it stores.

use std::str::FromStr;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Parity, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use hkdf::hmac::{Hmac, Mac};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{LijError, LijResult};

/// The store's key — encrypted at rest (tier2_wallet::ENCRYPTED_KEYS) and in the state blob.
pub const NWC_KEY: &str = "lij_nwc";

pub const KIND_INFO: u32 = 13194;
pub const KIND_REQUEST: u32 = 23194;
pub const KIND_RESPONSE: u32 = 23195;
pub const KIND_AUTH: u32 = 22242;
pub const ENCRYPTION: &str = "nip44_v2";
/// v290 (S50, DP's Nostur zap 21:52 — "this wallet speaks NIP-44 v2 only"): the older scheme, NIP-04
/// (AES-256-CBC under the raw ECDH x, base64 with "?iv="), which Nostur and most NWC apps still send.
/// Accepted and answered in kind; NIP-44 stays the wallet's first choice (the info event lists both).
pub const ENCRYPTION_NIP04: &str = "nip04";
pub const ENCRYPTIONS_OFFERED: &str = "nip44_v2 nip04";
/// The one method a LiJ connection offers (the info event's content).
pub const METHODS: &str = "pay_invoice";

// DP's defaults and constants (2026-09-27).
pub const DEFAULT_PER_PAYMENT_SATS: u64 = 5_000;
pub const DEFAULT_PER_DAY_SATS: u64 = 20_000;
pub const DEFAULT_CONNECTION_DAYS: u32 = 90;
pub const DEFAULT_REQUEST_TTL_SECS: u64 = 600;
pub const MAX_CONNECTIONS: usize = 10;
pub const CREATED_AT_SKEW_SECS: u64 = 600;
pub const DUPLICATE_WINDOW_SECS: u64 = 600;
pub const NAME_MAX_CHARS: usize = 40;
const DAY_SECS: u64 = 24 * 3600;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// ChaCha20 (RFC 8439) — 32-byte key, 12-byte nonce, 32-bit counter. NIP-44 starts at counter 0.
// ─────────────────────────────────────────────────────────────────────────────────────────────

#[inline]
fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]); x[d] ^= x[a]; x[d] = x[d].rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]); x[b] ^= x[c]; x[b] = x[b].rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]); x[d] ^= x[a]; x[d] = x[d].rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]); x[b] ^= x[c]; x[b] = x[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[0] = 0x6170_7865; s[1] = 0x3320_646e; s[2] = 0x7962_2d32; s[3] = 0x6b20_6574;
    for i in 0..8 { s[4 + i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]); }
    s[12] = counter;
    for i in 0..3 { s[13 + i] = u32::from_le_bytes([nonce[4 * i], nonce[4 * i + 1], nonce[4 * i + 2], nonce[4 * i + 3]]); }
    let mut w = s;
    for _ in 0..10 {
        qr(&mut w, 0, 4, 8, 12); qr(&mut w, 1, 5, 9, 13); qr(&mut w, 2, 6, 10, 14); qr(&mut w, 3, 7, 11, 15);
        qr(&mut w, 0, 5, 10, 15); qr(&mut w, 1, 6, 11, 12); qr(&mut w, 2, 7, 8, 13); qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&w[i].wrapping_add(s[i]).to_le_bytes());
    }
    out
}

/// XOR `data` with the ChaCha20 keystream (encrypt and decrypt are the same operation).
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let ks = chacha20_block(key, nonce, counter.wrapping_add(i as u32));
        for (b, k) in chunk.iter_mut().zip(ks.iter()) { *b ^= *k; }
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Base64 (RFC 4648, with padding) — NIP-44's payload encoding.
// ─────────────────────────────────────────────────────────────────────────────────────────────

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 4 != 0 { return None; }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    for (ci, chunk) in b.chunks(4).enumerate() {
        let last = ci == b.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) { return None; }
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n <<= 6;
            if i >= 4 - pad { continue; }
            n |= val(c)?;
        }
        out.push((n >> 16) as u8);
        if pad < 2 { out.push((n >> 8) as u8); }
        if pad < 1 { out.push(n as u8); }
    }
    Some(out)
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// NIP-44 v2
// ─────────────────────────────────────────────────────────────────────────────────────────────

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac takes any key length");
    for p in parts { mac.update(p); }
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    d == 0
}

/// The x-only public key for a 32-byte hex string (a Nostr pubkey), lifted to even y.
pub fn pubkey_from_hex(hex32: &str) -> LijResult<PublicKey> {
    let b = hex::decode(hex32).map_err(|_| LijError::Node("nwc: pubkey is not hex".into()))?;
    let x = XOnlyPublicKey::from_slice(&b).map_err(|_| LijError::Node("nwc: pubkey is not a curve point".into()))?;
    Ok(PublicKey::from_x_only_public_key(x, Parity::Even))
}

/// NIP-44 step 1: the conversation key — HKDF-extract(salt "nip44-v2", ikm = x(a·B)). The same
/// for both sides: conv(a, B) == conv(b, A).
pub fn conversation_key(sk: &SecretKey, pk: &PublicKey) -> LijResult<[u8; 32]> {
    Ok(hkdf_extract(b"nip44-v2", &ecdh_x(sk, pk)?))
}

/// The x-coordinate of the ECDH point sk·pk — NIP-44 hashes it (above); NIP-04 uses it raw as the AES key.
pub fn ecdh_x(sk: &SecretKey, pk: &PublicKey) -> LijResult<[u8; 32]> {
    let secp = Secp256k1::new();
    let shared = pk
        .mul_tweak(&secp, &Scalar::from(*sk))
        .map_err(|e| LijError::Node(format!("nwc: ecdh: {e}")))?;
    let mut x = [0u8; 32];
    x.copy_from_slice(&shared.serialize()[1..33]);
    Ok(x)
}

// ── v290: NIP-04 — AES-256-CBC (PKCS#7) under the raw ECDH x; payload = base64(ct) "?iv=" base64(iv) ──
fn aes256_cbc(key: &[u8; 32], iv: &[u8; 16], data: &[u8], encrypt: bool) -> LijResult<Vec<u8>> {
    use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
    let cipher = aes_gcm::aes::Aes256::new(GenericArray::from_slice(key));
    if encrypt {
        let pad = 16 - (data.len() % 16);
        let mut buf = Vec::with_capacity(data.len() + pad);
        buf.extend_from_slice(data);
        buf.extend(std::iter::repeat(pad as u8).take(pad));
        let mut prev = *iv;
        for chunk in buf.chunks_mut(16) {
            for (b, p) in chunk.iter_mut().zip(prev.iter()) { *b ^= p; }
            let block = GenericArray::from_mut_slice(chunk);
            cipher.encrypt_block(block);
            prev.copy_from_slice(chunk);
        }
        Ok(buf)
    } else {
        if data.is_empty() || data.len() % 16 != 0 {
            return Err(LijError::Node("nwc: nip04 ciphertext is not whole blocks".into()));
        }
        let mut buf = data.to_vec();
        let mut prev = *iv;
        for chunk in buf.chunks_mut(16) {
            let this: [u8; 16] = chunk.try_into().expect("16");
            let block = GenericArray::from_mut_slice(chunk);
            cipher.decrypt_block(block);
            for (b, p) in chunk.iter_mut().zip(prev.iter()) { *b ^= p; }
            prev = this;
        }
        let pad = *buf.last().unwrap_or(&0) as usize;
        if pad == 0 || pad > 16 || pad > buf.len() || !buf[buf.len() - pad..].iter().all(|&b| b as usize == pad) {
            return Err(LijError::Node("nwc: nip04 padding is wrong (not our key?)".into()));
        }
        buf.truncate(buf.len() - pad);
        Ok(buf)
    }
}

pub fn nip04_encrypt_with_iv(shared_x: &[u8; 32], iv: &[u8; 16], plaintext: &str) -> LijResult<String> {
    let ct = aes256_cbc(shared_x, iv, plaintext.as_bytes(), true)?;
    Ok(format!("{}?iv={}", base64_encode(&ct), base64_encode(iv)))
}

pub fn nip04_encrypt(shared_x: &[u8; 32], plaintext: &str) -> LijResult<String> {
    let mut iv = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut iv);
    nip04_encrypt_with_iv(shared_x, &iv, plaintext)
}

/// True when a content string has NIP-04's shape (base64 "?iv=" base64).
pub fn looks_nip04(content: &str) -> bool {
    content.contains("?iv=")
}

pub fn nip04_decrypt(shared_x: &[u8; 32], payload: &str) -> LijResult<String> {
    let (ct_b64, iv_b64) = payload.split_once("?iv=").ok_or_else(|| LijError::Node("nwc: nip04 payload has no iv".into()))?;
    let ct = base64_decode(ct_b64.trim()).ok_or_else(|| LijError::Node("nwc: nip04 ciphertext is not base64".into()))?;
    let iv_v = base64_decode(iv_b64.trim()).ok_or_else(|| LijError::Node("nwc: nip04 iv is not base64".into()))?;
    if iv_v.len() != 16 {
        return Err(LijError::Node("nwc: nip04 iv is not 16 bytes".into()));
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_v);
    let plain = aes256_cbc(shared_x, &iv, &ct, false)?;
    String::from_utf8(plain).map_err(|_| LijError::Node("nwc: nip04 plaintext is not UTF-8".into()))
}

/// NIP-44 step 3: chacha_key ‖ chacha_nonce ‖ hmac_key = HKDF-expand(conversation key, nonce, 76).
fn message_keys(conv: &[u8; 32], nonce: &[u8; 32]) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let hk = Hkdf::<Sha256>::from_prk(conv).expect("32-byte prk");
    let mut okm = [0u8; 76];
    hk.expand(nonce, &mut okm).expect("76 bytes is within HKDF's limit");
    let mut ck = [0u8; 32]; ck.copy_from_slice(&okm[0..32]);
    let mut cn = [0u8; 12]; cn.copy_from_slice(&okm[32..44]);
    let mut hk2 = [0u8; 32]; hk2.copy_from_slice(&okm[44..76]);
    (ck, cn, hk2)
}

/// NIP-44's padded length for a plaintext of `len` bytes (1..=65535).
pub fn calc_padded_len(len: usize) -> usize {
    if len <= 32 { return 32; }
    let next_power = 1usize << (((len - 1) as f64).log2().floor() as u32 + 1);
    let chunk = if next_power <= 256 { 32 } else { next_power / 8 };
    chunk * ((len - 1) / chunk + 1)
}

fn pad(plain: &[u8]) -> LijResult<Vec<u8>> {
    let len = plain.len();
    if len == 0 || len > 65535 {
        return Err(LijError::Node("nwc: invalid plaintext length".into()));
    }
    let mut out = Vec::with_capacity(2 + calc_padded_len(len));
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(plain);
    out.resize(2 + calc_padded_len(len), 0);
    Ok(out)
}

fn unpad(padded: &[u8]) -> LijResult<Vec<u8>> {
    if padded.len() < 2 { return Err(LijError::Node("nwc: invalid padding".into())); }
    let len = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    if len == 0 || padded.len() < 2 + len || padded.len() != 2 + calc_padded_len(len) {
        return Err(LijError::Node("nwc: invalid padding".into()));
    }
    Ok(padded[2..2 + len].to_vec())
}

/// Encrypt with a given nonce (the vectors need it); `encrypt` below draws a random one.
pub fn nip44_encrypt_with_nonce(conv: &[u8; 32], nonce: &[u8; 32], plaintext: &str) -> LijResult<String> {
    let (ck, cn, hk) = message_keys(conv, nonce);
    let mut buf = pad(plaintext.as_bytes())?;
    chacha20_xor(&ck, &cn, 0, &mut buf);
    let mac = hmac_sha256(&hk, &[nonce, &buf]);
    let mut payload = Vec::with_capacity(1 + 32 + buf.len() + 32);
    payload.push(2u8);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&buf);
    payload.extend_from_slice(&mac);
    Ok(base64_encode(&payload))
}

pub fn nip44_encrypt(conv: &[u8; 32], plaintext: &str) -> LijResult<String> {
    let mut nonce = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    nip44_encrypt_with_nonce(conv, &nonce, plaintext)
}

pub fn nip44_decrypt(conv: &[u8; 32], payload: &str) -> LijResult<String> {
    if payload.is_empty() || payload.starts_with('#') {
        return Err(LijError::Node("nwc: unknown encryption version".into()));
    }
    if payload.len() < 132 {
        return Err(LijError::Node("nwc: invalid payload length".into()));
    }
    let data = base64_decode(payload).ok_or_else(|| LijError::Node("nwc: invalid base64".into()))?;
    if data.len() < 99 {
        return Err(LijError::Node("nwc: invalid payload length".into()));
    }
    if data[0] != 2 {
        return Err(LijError::Node(format!("nwc: unknown encryption version {}", data[0])));
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&data[1..33]);
    let ct = &data[33..data.len() - 32];
    let mac = &data[data.len() - 32..];
    let (ck, cn, hk) = message_keys(conv, &nonce);
    let want = hmac_sha256(&hk, &[&nonce, ct]);
    if !ct_eq(&want, mac) {
        return Err(LijError::Node("nwc: invalid MAC".into()));
    }
    let mut buf = ct.to_vec();
    chacha20_xor(&ck, &cn, 0, &mut buf);
    let plain = unpad(&buf)?;
    String::from_utf8(plain).map_err(|_| LijError::Node("nwc: plaintext is not UTF-8".into()))
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Nostr events (NIP-01)
// ─────────────────────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

/// The event id: sha256 over `[0, pubkey, created_at, kind, tags, content]` serialized without
/// whitespace (serde_json's escaping is JSON.stringify's — the NIP-01 rule set).
pub fn event_id(pubkey: &str, created_at: u64, kind: u32, tags: &[Vec<String>], content: &str) -> String {
    let ser = serde_json::to_string(&(0u8, pubkey, created_at, kind, tags, content)).expect("serializable");
    sha256::Hash::hash(ser.as_bytes()).to_string()
}

/// Build and sign an event with `sk` (BIP-340 Schnorr, random aux).
pub fn sign_event(sk: &SecretKey, created_at: u64, kind: u32, tags: Vec<Vec<String>>, content: String) -> Event {
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, sk);
    let pubkey = hex::encode(kp.x_only_public_key().0.serialize());
    let id = event_id(&pubkey, created_at, kind, &tags, &content);
    let msg = Message::from_digest(<[u8; 32]>::try_from(hex::decode(&id).expect("hex id")).expect("32 bytes"));
    let mut aux = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut aux);
    let sig = secp.sign_schnorr_with_aux_rand(&msg, &kp, &aux);
    Event { id, pubkey, created_at, kind, tags, content, sig: hex::encode(sig.as_ref()) }
}

/// Verify an event: the id is the hash of its fields and the signature is the author's.
pub fn verify_event(ev: &Event) -> LijResult<()> {
    let id = event_id(&ev.pubkey, ev.created_at, ev.kind, &ev.tags, &ev.content);
    if id != ev.id.to_ascii_lowercase() {
        return Err(LijError::Node("nwc: event id does not match its fields".into()));
    }
    let secp = Secp256k1::new();
    let x = XOnlyPublicKey::from_slice(&hex::decode(&ev.pubkey).map_err(|_| LijError::Node("nwc: event pubkey is not hex".into()))?)
        .map_err(|_| LijError::Node("nwc: event pubkey is not a curve point".into()))?;
    let sig = schnorr::Signature::from_slice(&hex::decode(&ev.sig).map_err(|_| LijError::Node("nwc: event sig is not hex".into()))?)
        .map_err(|_| LijError::Node("nwc: event sig is not 64 bytes".into()))?;
    let msg = Message::from_digest(<[u8; 32]>::try_from(hex::decode(&id).expect("hex id")).expect("32 bytes"));
    secp.verify_schnorr(&sig, &msg, &x).map_err(|_| LijError::Node("nwc: event signature does not verify".into()))
}

fn tag_value<'a>(ev: &'a Event, name: &str) -> Option<&'a str> {
    ev.tags.iter().find(|t| t.len() >= 2 && t[0] == name).map(|t| t[1].as_str())
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Connections, limits, the paid list
// ─────────────────────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Connection {
    pub id: u32,
    /// The app's name as the user typed it (cleaned, ≤ 40 chars).
    pub name: String,
    /// The service secret — the key that decrypts requests and signs replies. v419: it leaves the engine only inside
    /// `instant_set_params` (the message of `lijox.nwc_instant_set`), encrypted to the provider's memory key, and only
    /// while `Store::instant_on` and this connection's `instant` are set. It never crosses to the page.
    pub service_sk: String,
    /// x-only hex — the connection string's path, the `p` tag every request carries.
    pub service_pk: String,
    /// The client's x-only public key — the author of every request, the `p` of every reply.
    pub client_pk: String,
    pub relay: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    #[serde(default)]
    pub last_used_ms: u64,
    /// None while live; "revoked" / "expired" / "switched" once ended (the row stays, greyed).
    #[serde(default)]
    pub ended: Option<String>,
    /// v419: "Answer at once" for this connection — the wallet user's choice, Off until it is turned on. It does
    /// nothing while `Store::instant_on` is off.
    #[serde(default)]
    pub instant: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Limits {
    pub per_payment_sats: u64,
    pub per_day_sats: u64,
    pub connection_days: u32,
    pub request_ttl_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            per_payment_sats: DEFAULT_PER_PAYMENT_SATS,
            per_day_sats: DEFAULT_PER_DAY_SATS,
            connection_days: DEFAULT_CONNECTION_DAYS,
            request_ttl_secs: DEFAULT_REQUEST_TTL_SECS,
        }
    }
}

/// One NWC payment made (the daily total and the duplicate check read this).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Paid {
    pub ts_ms: u64,
    pub conn_id: u32,
    pub msat: u64,
    /// The invoice's payee node key (hex) — the duplicate check's "same payee".
    pub payee: String,
    pub payment_hash: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Store {
    #[serde(default)]
    pub conns: Vec<Connection>,
    #[serde(default)]
    pub limits: Option<Limits>,
    #[serde(default)]
    pub paid: Vec<Paid>,
    #[serde(default)]
    pub next_id: u32,
    /// v419: the wallet user's choice "Let my provider answer zaps for me" (Privacy → Provider). Off by default.
    #[serde(default)]
    pub instant_on: bool,
    /// v419: zaps the provider answered "paid" and this wallet has taken over — to be paid by this wallet, or shown
    /// as not paid / expired. A paid one leaves the list once its provider has been told.
    #[serde(default)]
    pub held: Vec<HeldZap>,
    /// v419: the provider (node key, hex) that has still to be told that the choice is Off (it could not be reached).
    #[serde(default)]
    pub off_pending: Option<String>,
}

// ───────────────────────────────────────────────────────────────────────────────
// v419 (S78 Thu 2026-12-17, DP's rulings of that day and "Go. Build and get it done here." —
// docs/design/nwc/nwc-instant-ok-r6.md, section 6): THE PROVIDER ANSWERS A ZAP AT ONCE — the wallet's half.
// ───────────────────────────────────────────────────────────────────────────────

/// The NWC fee cap (DP 2026-12-17, Q4): the larger of 10 sats and 1% of the amount — for every payment a Nostr app
/// asked for, answered at once or not. The adapter's twin is nwc-instant.js `feeCapMsat`.
pub const FEE_CAP_FLOOR_MSAT: u64 = 10_000;
pub const FEE_CAP_PERCENT: u64 = 1;
pub fn fee_cap_msat(amount_msat: u64) -> u64 {
    core::cmp::max(FEE_CAP_FLOOR_MSAT, amount_msat / 100 * FEE_CAP_PERCENT)
}
/// Closed zaps (not paid, expired) kept for their rows; the oldest go first.
pub const HELD_CLOSED_MAX: usize = 50;
/// An entry of the fee-cap list lives this long at most (a payment's result ends it sooner).
pub const FEE_CAP_ENTRY_MS: u64 = 2 * 3600 * 1000;
pub const FEE_CAP_ENTRIES_MAX: usize = 256;

thread_local! {
    /// THE ENGINE KNOWS AN NWC PAYMENT BY ITS PAYMENT HASH: (payment hash hex, cap in msat, noted at ms). Made when a
    /// `pay_invoice` request is opened and not refused, and when a held zap is handed out to be paid; read where the
    /// route request is built and where a route is handed to the Lightning library. Memory only.
    static FEE_CAPS: std::cell::RefCell<Vec<(String, u64, u64)>> = std::cell::RefCell::new(Vec::new());
}
/// Note the cap for a payment of `amount_msat` on `payment_hash` (hex).
pub fn fee_cap_note(payment_hash_hex: &str, amount_msat: u64, now_ms: u64) {
    let h = payment_hash_hex.to_ascii_lowercase();
    if h.len() != 64 || amount_msat == 0 { return; }
    FEE_CAPS.with(|c| {
        let mut v = c.borrow_mut();
        v.retain(|(x, _, at)| x != &h && now_ms.saturating_sub(*at) < FEE_CAP_ENTRY_MS);
        if v.len() >= FEE_CAP_ENTRIES_MAX { v.remove(0); }
        v.push((h, fee_cap_msat(amount_msat), now_ms));
    });
}
/// The cap noted for this payment hash, if any (and not older than two hours).
pub fn fee_cap_for(payment_hash_hex: &str, now_ms: u64) -> Option<u64> {
    let h = payment_hash_hex.to_ascii_lowercase();
    FEE_CAPS.with(|c| c.borrow().iter().find(|(x, _, at)| x == &h && now_ms.saturating_sub(*at) < FEE_CAP_ENTRY_MS).map(|(_, cap, _)| *cap))
}
/// The payment has its result: its entry goes.
pub fn fee_cap_drop(payment_hash_hex: &str) {
    let h = payment_hash_hex.to_ascii_lowercase();
    FEE_CAPS.with(|c| c.borrow_mut().retain(|(x, _, _)| x != &h));
}
/// The whole fee of a route about to be handed over, against a cap. `paths` holds, for each path (each shard), every
/// hop's `fee_msat` as the Lightning library reads it: a hop's fee, and on the LAST hop the amount delivered. The fee
/// is everything but the last hops' amounts — the provider's own hop included. → Some(fee) when it is above the cap.
pub fn route_fee_over_cap(paths: &[Vec<u64>], cap_msat: u64) -> Option<u64> {
    let fee: u64 = paths.iter().map(|hops| hops.iter().take(hops.len().saturating_sub(1)).fold(0u64, |a, f| a.saturating_add(*f))).fold(0u64, |a, f| a.saturating_add(f));
    if fee > cap_msat { Some(fee) } else { None }
}
/// Does a route answer hold no route (the provider's `no_route` and `fee_over_limit` answers, or anything unreadable)?
pub fn route_answer_is_empty(response_text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(response_text).ok()
        .and_then(|v| v.get("routes").and_then(|r| r.as_array()).map(|a| a.is_empty()))
        .unwrap_or(true)
}
/// The two refusals the fee cap makes, as the page reads them.
pub fn fee_over_cap_code(fee_msat: u64, cap_msat: u64) -> String { format!("nwc_fee_over_cap:{fee_msat}:{cap_msat}") }
pub fn no_route_in_cap_code(cap_msat: u64) -> String { format!("nwc_no_route_in_cap:{cap_msat}") }

/// A zap the provider answered "paid" and this wallet has taken over.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeldZap {
    pub request_id: String,
    pub conn_id: u32,
    pub app: String,
    pub invoice: String,
    pub amount_msat: u64,
    pub payee: String,
    pub payment_hash: String,
    pub taken_ms: u64,
    /// The provider's hold ends here (unix s) — the invoice's expiry, capped by the provider's 60 minutes.
    pub until_s: u64,
    #[serde(default)]
    pub invoice_expires_at: u64,
    /// "waiting" (to be paid) · "paid" · "not_paid" · "expired"
    pub state: String,
    /// Why it was not paid: "limit" · "fee:<fee_msat>:<cap_msat>" · "failed" · "switched" (a change of provider).
    #[serde(default)]
    pub why: Option<String>,
    /// The provider has been told how it ended.
    #[serde(default)]
    pub reported: bool,
}
pub const ZAP_WAITING: &str = "waiting";
pub const ZAP_PAID: &str = "paid";
pub const ZAP_NOT_PAID: &str = "not_paid";
pub const ZAP_EXPIRED: &str = "expired";
pub const WHY_SWITCHED: &str = "switched";

impl HeldZap {
    fn live_at(&self, now_secs: u64) -> bool { self.until_s > now_secs && (self.invoice_expires_at == 0 || self.invoice_expires_at > now_secs) }
    /// May the wallet user try it again? Not after a change of provider, and only while the invoice and the hold live.
    pub fn can_retry(&self, now_secs: u64) -> bool {
        self.state == ZAP_NOT_PAID && self.why.as_deref() != Some(WHY_SWITCHED) && self.live_at(now_secs)
    }
}

pub fn clean_name(name: &str) -> String {
    let s: String = name
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(NAME_MAX_CHARS)
        .collect();
    if s.is_empty() { "App".to_string() } else { s }
}

/// What `add` hands back — the client secret appears here and nowhere else.
#[derive(Clone, Debug, Serialize)]
pub struct Added {
    pub id: u32,
    pub name: String,
    pub service_pk: String,
    pub client_pk: String,
    /// `nostr+walletconnect://<service pk>?relay=<url>&secret=<client secret>` — shown once.
    pub uri: String,
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

impl Store {
    pub fn limits(&self) -> Limits {
        self.limits.clone().unwrap_or_default()
    }

    pub fn live(&self, now_ms: u64) -> impl Iterator<Item = &Connection> {
        self.conns.iter().filter(move |c| c.ended.is_none() && c.expires_ms > now_ms)
    }

    /// A new connection for one app. Random service key pair and client secret; the client
    /// secret is returned in the string and forgotten. Capped at MAX_CONNECTIONS live ones.
    pub fn add(&mut self, name: &str, relay: &str, now_ms: u64) -> LijResult<Added> {
        if self.live(now_ms).count() >= MAX_CONNECTIONS {
            return Err(LijError::Node(format!("NWC: at most {MAX_CONNECTIONS} connections — revoke one first")));
        }
        if !(relay.starts_with("wss://") || relay.starts_with("ws://")) || relay.len() > 200 {
            return Err(LijError::Node("NWC: the relay must be a wss:// address".into()));
        }
        let secp = Secp256k1::new();
        let mut rng = rand::thread_rng();
        let service_sk = SecretKey::new(&mut rng);
        let client_sk = SecretKey::new(&mut rng);
        let service_pk = hex::encode(Keypair::from_secret_key(&secp, &service_sk).x_only_public_key().0.serialize());
        let client_pk = hex::encode(Keypair::from_secret_key(&secp, &client_sk).x_only_public_key().0.serialize());
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        let limits = self.limits();
        let conn = Connection {
            id,
            name: clean_name(name),
            service_sk: hex::encode(service_sk.secret_bytes()),
            service_pk: service_pk.clone(),
            client_pk: client_pk.clone(),
            relay: relay.to_string(),
            created_ms: now_ms,
            expires_ms: now_ms.saturating_add(limits.connection_days as u64 * DAY_SECS * 1000),
            last_used_ms: 0,
            ended: None,
            instant: false,
        };
        let uri = format!(
            "nostr+walletconnect://{}?relay={}&secret={}",
            service_pk,
            url_encode(relay),
            hex::encode(client_sk.secret_bytes())
        );
        self.conns.push(conn.clone());
        Ok(Added { id, name: conn.name, service_pk, client_pk, uri })
    }

    pub fn get(&self, id: u32) -> Option<&Connection> {
        self.conns.iter().find(|c| c.id == id)
    }

    /// The live connection a request is addressed to (its `p` tag = our service key).
    pub fn by_service_pk(&self, service_pk: &str, now_ms: u64) -> Option<&Connection> {
        self.live(now_ms).find(|c| c.service_pk.eq_ignore_ascii_case(service_pk))
    }

    /// Mark a connection ended (revoked by the user, expired, or the LSP switched). The secret
    /// is dropped at once; the row stays so the list can say what happened.
    pub fn end(&mut self, id: u32, reason: &str) -> LijResult<()> {
        let c = self.conns.iter_mut().find(|c| c.id == id).ok_or_else(|| LijError::Node("NWC: no such connection".into()))?;
        if c.ended.is_none() {
            c.ended = Some(reason.to_string());
            c.service_sk = String::new();
        }
        Ok(())
    }

    /// Drop an ended connection's row.
    pub fn forget(&mut self, id: u32) {
        self.conns.retain(|c| !(c.id == id && c.ended.is_some()));
    }

    /// Connections past their expiry are marked "expired" (the LSP drops its registration on its own).
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let mut n = 0;
        for c in self.conns.iter_mut() {
            if c.ended.is_none() && c.expires_ms <= now_ms {
                c.ended = Some("expired".into());
                c.service_sk = String::new();
                n += 1;
            }
        }
        n
    }

    /// Every live connection ended as "switched" — the LSP switch flow (DP: connections are
    /// revoked on a switch; the user re-adds them with the new LSP if it offers NWC).
    pub fn end_all(&mut self, reason: &str) -> usize {
        let mut n = 0;
        for c in self.conns.iter_mut() {
            if c.ended.is_none() {
                c.ended = Some(reason.to_string());
                c.service_sk = String::new();
                n += 1;
            }
        }
        // v419 (DP 2026-12-17, N3): A CHANGE OF PROVIDER — no held zap is paid afterwards. Each one not yet paid is
        // closed as "not paid" with the reason "switched" (one row each, no Retry); the choice goes Off, as a new
        // provider is a new party to trust.
        if reason == WHY_SWITCHED {
            for z in self.held.iter_mut() {
                if z.state == ZAP_WAITING || (z.state == ZAP_NOT_PAID && z.why.as_deref() != Some(WHY_SWITCHED)) {
                    z.state = ZAP_NOT_PAID.into();
                    z.why = Some(WHY_SWITCHED.into());
                    z.reported = false;
                }
            }
            self.instant_on = false;
            self.off_pending = None;
            for c in self.conns.iter_mut() { c.instant = false; }
        }
        n
    }

    // ── v419: answer at once ──

    /// The wallet user's choice. Turning it off notes the provider that has still to be told.
    pub fn set_instant_choice(&mut self, on: bool, provider_pubkey: &str) {
        self.instant_on = on;
        self.off_pending = if on { None } else { Some(provider_pubkey.to_ascii_lowercase()).filter(|p| !p.is_empty()) };
    }
    /// "Answer at once" for one live connection.
    pub fn set_instant_conn(&mut self, id: u32, on: bool) -> LijResult<()> {
        let c = self.conns.iter_mut().find(|c| c.id == id).ok_or_else(|| LijError::Node("NWC: no such connection".into()))?;
        if c.ended.is_some() { return Err(LijError::Node("NWC: this connection has ended".into())); }
        c.instant = on;
        Ok(())
    }
    /// The connections whose keys go to the provider now: the choice is On, the connection is live and switched on.
    pub fn instant_conns(&self, now_ms: u64) -> Vec<&Connection> {
        if !self.instant_on { return Vec::new(); }
        self.live(now_ms).filter(|c| c.instant && !c.service_sk.is_empty()).collect()
    }
    /// A zap the provider answered is taken over: verified as a request of connection `c`, decrypted WHATEVER ITS AGE
    /// (the wallet's "drop requests older than" does not apply — the provider's `until_s` does), and kept. The same
    /// request twice gives the kept one. Its limits are read when it is handed out to be paid, not here.
    pub fn take(&mut self, c: &Connection, ev: &Event, network: bitcoin::Network, now_ms: u64, until_s: u64) -> LijResult<HeldZap> {
        let id = ev.id.to_ascii_lowercase();
        if let Some(z) = self.held.iter().find(|z| z.request_id == id) { return Ok(z.clone()); }
        if ev.kind != KIND_REQUEST { return Err(LijError::Node("nwc: not a request event".into())); }
        if !ev.pubkey.eq_ignore_ascii_case(&c.client_pk) { return Err(LijError::Node("nwc: request is not from this connection's app".into())); }
        match tag_value(ev, "p") {
            Some(p) if p.eq_ignore_ascii_case(&c.service_pk) => {}
            _ => return Err(LijError::Node("nwc: request is not addressed to this connection".into())),
        }
        verify_event(ev)?;
        let sk = secret_of(c)?;
        let client = pubkey_from_hex(&c.client_pk)?;
        let plain = if looks_nip04(&ev.content) { nip04_decrypt(&ecdh_x(&sk, &client)?, &ev.content)? } else { nip44_decrypt(&conversation_key(&sk, &client)?, &ev.content)? };
        let body: serde_json::Value = serde_json::from_str(&plain).map_err(|_| LijError::Node("nwc: request content is not JSON".into()))?;
        if body.get("method").and_then(|m| m.as_str()) != Some("pay_invoice") { return Err(LijError::Node("nwc: an answered request must be pay_invoice".into())); }
        let params = body.get("params").cloned().unwrap_or(serde_json::Value::Null);
        let invoice = params.get("invoice").and_then(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
            .ok_or_else(|| LijError::Node("nwc: the request carries no invoice".into()))?;
        let inv = lightning_invoice::Bolt11Invoice::from_str(&invoice).map_err(|e| LijError::Node(format!("nwc: the invoice does not decode: {e}")))?;
        if inv.network() != network { return Err(LijError::Node("nwc: the invoice is for another network".into())); }
        let amount_msat = inv.amount_milli_satoshis().or_else(|| params.get("amount").and_then(|v| v.as_u64())).filter(|a| *a > 0)
            .ok_or_else(|| LijError::Node("nwc: the invoice names no amount".into()))?;
        let payee = inv.payee_pub_key().copied().unwrap_or_else(|| inv.recover_payee_pub_key());
        let invoice_expires_at = inv.duration_since_epoch().as_secs().saturating_add(inv.expiry_time().as_secs());
        let now_secs = now_ms / 1000;
        let mut z = HeldZap {
            request_id: id, conn_id: c.id, app: c.name.clone(), invoice, amount_msat,
            payee: hex::encode(payee.serialize()), payment_hash: hex::encode(inv.payment_hash().as_ref() as &[u8]),
            taken_ms: now_ms, until_s, invoice_expires_at, state: ZAP_WAITING.into(), why: None, reported: false,
        };
        if !z.live_at(now_secs) { z.state = ZAP_EXPIRED.into(); }
        self.held.push(z.clone());
        self.trim_held();
        Ok(z)
    }
    /// The held zaps that may be paid NOW, oldest first: waiting, the invoice and the hold not passed, inside the
    /// per-payment and per-day limits (each one handed out counts toward the day for the ones after it). A zap past
    /// its time becomes "expired"; one over a limit "not paid" (limit). The fee cap of each one handed out is noted.
    pub fn instant_next(&mut self, now_ms: u64) -> Vec<HeldZap> {
        let now_secs = now_ms / 1000;
        let limits = self.limits();
        let mut today = (self.paid_today_msat(now_ms) + 999) / 1000;
        let mut out = Vec::new();
        for z in self.held.iter_mut() {
            if z.state != ZAP_WAITING { continue; }
            if !z.live_at(now_secs) { z.state = ZAP_EXPIRED.into(); z.reported = false; continue; }
            let sats = (z.amount_msat + 999) / 1000;
            if sats > limits.per_payment_sats || today.saturating_add(sats) > limits.per_day_sats {
                z.state = ZAP_NOT_PAID.into(); z.why = Some("limit".into()); z.reported = false; continue;
            }
            today = today.saturating_add(sats);
            fee_cap_note(&z.payment_hash, z.amount_msat, now_ms);
            out.push(z.clone());
        }
        out
    }
    /// How a held zap's payment ended. Paid: counted in the day's total, once. Not paid: with the reason.
    pub fn instant_result(&mut self, request_id: &str, paid: bool, why: Option<String>, now_ms: u64) -> LijResult<HeldZap> {
        let id = request_id.to_ascii_lowercase();
        let i = self.held.iter().position(|z| z.request_id == id).ok_or_else(|| LijError::Node("NWC: no such held zap".into()))?;
        if self.held[i].state == ZAP_WAITING {
            if paid {
                self.held[i].state = ZAP_PAID.into(); self.held[i].why = None;
                let (conn, msat, payee, hash) = (self.held[i].conn_id, self.held[i].amount_msat, self.held[i].payee.clone(), self.held[i].payment_hash.clone());
                self.record_paid(conn, msat, &payee, &hash, now_ms);
            } else {
                self.held[i].state = ZAP_NOT_PAID.into();
                self.held[i].why = Some(why.unwrap_or_else(|| "failed".into()));
            }
            self.held[i].reported = false;
            fee_cap_drop(&self.held[i].payment_hash);
        }
        Ok(self.held[i].clone())
    }
    /// The provider has been told how this zap ended. A paid one then leaves the list (its row is the payment's own).
    pub fn instant_reported(&mut self, request_id: &str) {
        let id = request_id.to_ascii_lowercase();
        if let Some(z) = self.held.iter_mut().find(|z| z.request_id == id) { z.reported = true; }
        self.held.retain(|z| !(z.state == ZAP_PAID && z.reported));
    }
    /// Retry (the wallet user's tap): a zap that was not paid waits again — never after a change of provider, and
    /// only while its invoice and its hold live.
    pub fn instant_retry(&mut self, request_id: &str, now_ms: u64) -> LijResult<()> {
        let id = request_id.to_ascii_lowercase();
        let z = self.held.iter_mut().find(|z| z.request_id == id).ok_or_else(|| LijError::Node("NWC: no such held zap".into()))?;
        if !z.can_retry(now_ms / 1000) { return Err(LijError::Node("NWC: this zap cannot be tried again".into())); }
        z.state = ZAP_WAITING.into(); z.why = None;
        Ok(())
    }
    /// Dismiss (the wallet user's tap): a closed zap's row goes.
    pub fn instant_dismiss(&mut self, request_id: &str) {
        let id = request_id.to_ascii_lowercase();
        self.held.retain(|z| !(z.request_id == id && (z.state == ZAP_NOT_PAID || z.state == ZAP_EXPIRED)));
    }
    /// The zaps whose end the provider has still to be told: (request id, outcome word of lijox.nwc_instant_done).
    pub fn instant_unreported(&self) -> Vec<(String, &'static str)> {
        self.held.iter().filter(|z| !z.reported && z.state != ZAP_WAITING).map(|z| (z.request_id.clone(), match (z.state.as_str(), z.why.as_deref()) {
            (ZAP_PAID, _) => "paid", (ZAP_EXPIRED, _) => "expired", (_, Some(WHY_SWITCHED)) => "abandoned", _ => "not_paid",
        })).collect()
    }
    /// Waiting zaps past their time become "expired" (read before the rows are drawn). → how many changed.
    pub fn instant_expire(&mut self, now_ms: u64) -> usize {
        let now_secs = now_ms / 1000; let mut n = 0;
        for z in self.held.iter_mut() { if z.state == ZAP_WAITING && !z.live_at(now_secs) { z.state = ZAP_EXPIRED.into(); z.reported = false; n += 1; } }
        n
    }
    fn trim_held(&mut self) {
        let closed = |z: &HeldZap| z.state == ZAP_NOT_PAID || z.state == ZAP_EXPIRED;
        while self.held.iter().filter(|z| closed(z)).count() > HELD_CLOSED_MAX {
            if let Some(i) = self.held.iter().position(closed) { self.held.remove(i); } else { break; }
        }
    }

    pub fn set_limits(&mut self, l: Limits) -> LijResult<()> {
        if l.per_payment_sats == 0 || l.per_day_sats == 0 || l.connection_days == 0 || l.request_ttl_secs == 0 {
            return Err(LijError::Node("NWC: a limit cannot be zero".into()));
        }
        if l.per_payment_sats > l.per_day_sats {
            return Err(LijError::Node("NWC: the per-payment limit cannot exceed the daily limit".into()));
        }
        self.limits = Some(l);
        Ok(())
    }

    /// Sats paid through NWC in the rolling 24 h ending now, all connections together.
    pub fn paid_today_msat(&self, now_ms: u64) -> u64 {
        let since = now_ms.saturating_sub(DAY_SECS * 1000);
        self.paid.iter().filter(|p| p.ts_ms >= since).map(|p| p.msat).sum()
    }

    /// Record a payment made (called once the preimage is in hand). Prunes entries older than a day.
    pub fn record_paid(&mut self, conn_id: u32, msat: u64, payee: &str, payment_hash: &str, now_ms: u64) {
        self.paid.push(Paid { ts_ms: now_ms, conn_id, msat, payee: payee.to_ascii_lowercase(), payment_hash: payment_hash.to_ascii_lowercase() });
        let keep_from = now_ms.saturating_sub(DAY_SECS * 1000);
        self.paid.retain(|p| p.ts_ms >= keep_from);
        if let Some(c) = self.conns.iter_mut().find(|c| c.id == conn_id) { c.last_used_ms = now_ms; }
    }

    /// The duplicate check (DP: flag a second request to the same payee; strongest when the
    /// amount matches too): the most recent NWC payment to `payee` within the window.
    pub fn duplicate(&self, payee: &str, msat: u64, now_ms: u64) -> Option<Duplicate> {
        let since = now_ms.saturating_sub(DUPLICATE_WINDOW_SECS * 1000);
        let p = self
            .paid
            .iter()
            .filter(|p| p.ts_ms >= since && p.payee.eq_ignore_ascii_case(payee))
            .max_by_key(|p| p.ts_ms)?;
        Some(Duplicate {
            ago_secs: now_ms.saturating_sub(p.ts_ms) / 1000,
            msat: p.msat,
            same_amount: p.msat == msat,
            conn_id: p.conn_id,
            app: self.get(p.conn_id).map(|c| c.name.clone()).unwrap_or_default(),
        })
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Duplicate {
    pub ago_secs: u64,
    pub msat: u64,
    pub same_amount: bool,
    pub conn_id: u32,
    pub app: String,
}

pub fn load(storage: &dyn crate::storage::LijStorage) -> LijResult<Store> {
    match storage.get(NWC_KEY)? {
        Some(b) => serde_json::from_slice(&b).map_err(|e| LijError::Storage(format!("nwc store parse: {e}"))),
        None => Ok(Store::default()),
    }
}

pub fn save(storage: &dyn crate::storage::LijStorage, s: &Store) -> LijResult<()> {
    let b = serde_json::to_vec(s).map_err(|e| LijError::Storage(format!("nwc store serialize: {e}")))?;
    storage.set(NWC_KEY, &b)
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// The events a connection makes
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// v419: THE MESSAGE THAT CARRIES THE KEYS — the params of `lijox.nwc_instant_set`: { v: 1, to, from, box }.
/// `box` is NIP-44 v2 (the functions above, gated by the official vectors) under ECDH(`one_time`, the provider's
/// memory key `to`) of { on, conns: [{ service_pk, sk }], limits: { per_payment_sats, per_day_sats, paid_24h_msat },
/// ts }. With the choice Off, or no connection switched on, it says { on: false, conns: [] } — the provider then
/// drops what it holds. THE ONE PLACE A SERVICE SECRET LEAVES THE STORE. → (params, connections carried).
pub fn instant_set_params(store: &Store, provider_key_hex: &str, now_ms: u64) -> LijResult<(serde_json::Value, usize)> {
    let one_time = SecretKey::new(&mut rand::thread_rng());
    instant_set_params_with(store, provider_key_hex, &one_time, now_ms)
}
/// The same with the one-time key given (the tests).
pub fn instant_set_params_with(store: &Store, provider_key_hex: &str, one_time: &SecretKey, now_ms: u64) -> LijResult<(serde_json::Value, usize)> {
    let to = pubkey_from_hex(provider_key_hex)?;
    let conns: Vec<serde_json::Value> = store.instant_conns(now_ms).iter().map(|c| serde_json::json!({ "service_pk": c.service_pk, "sk": c.service_sk })).collect();
    let n = conns.len();
    let limits = store.limits();
    let inner = serde_json::json!({
        "on": n > 0,
        "conns": conns,
        "limits": { "per_payment_sats": limits.per_payment_sats, "per_day_sats": limits.per_day_sats, "paid_24h_msat": store.paid_today_msat(now_ms) },
        "ts": now_ms / 1000,
    }).to_string();
    let secp = Secp256k1::new();
    let from = hex::encode(Keypair::from_secret_key(&secp, one_time).x_only_public_key().0.serialize());
    let boxed = nip44_encrypt(&conversation_key(one_time, &to)?, &inner)?;
    Ok((serde_json::json!({ "v": 1, "to": provider_key_hex.to_ascii_lowercase(), "from": from, "box": boxed }), n))
}

fn secret_of(c: &Connection) -> LijResult<SecretKey> {
    if c.ended.is_some() || c.service_sk.is_empty() {
        return Err(LijError::Node("NWC: this connection has ended".into()));
    }
    SecretKey::from_slice(&hex::decode(&c.service_sk).map_err(|_| LijError::Node("nwc: bad service key".into()))?)
        .map_err(|_| LijError::Node("nwc: bad service key".into()))
}

/// The info event (13194): what this connection offers — `pay_invoice`; NIP-44 v2 first, NIP-04 too (v290).
pub fn info_event(c: &Connection, now_secs: u64) -> LijResult<Event> {
    let sk = secret_of(c)?;
    Ok(sign_event(&sk, now_secs, KIND_INFO, vec![vec!["encryption".into(), ENCRYPTIONS_OFFERED.into()]], METHODS.into()))
}

/// The NIP-42 AUTH event (22242) that proves this connection's service key to the relay.
pub fn auth_event(c: &Connection, relay: &str, challenge: &str, now_secs: u64) -> LijResult<Event> {
    let sk = secret_of(c)?;
    Ok(sign_event(
        &sk,
        now_secs,
        KIND_AUTH,
        vec![vec!["relay".into(), relay.into()], vec!["challenge".into(), challenge.into()]],
        String::new(),
    ))
}

/// A reply (23195) to `request_id`, encrypted to the connection's client key — in the scheme the
/// request came in (`encryption`: "nip44_v2" or "nip04"; anything else reads as NIP-44).
pub fn reply_event(c: &Connection, request_id: &str, content_json: &str, now_secs: u64, encryption: &str) -> LijResult<Event> {
    let sk = secret_of(c)?;
    let client = pubkey_from_hex(&c.client_pk)?;
    let nip04 = encryption == ENCRYPTION_NIP04;
    let content = if nip04 {
        nip04_encrypt(&ecdh_x(&sk, &client)?, content_json)?
    } else {
        nip44_encrypt(&conversation_key(&sk, &client)?, content_json)?
    };
    let mut tags = vec![
        vec!["p".into(), c.client_pk.clone()],
        vec!["e".into(), request_id.to_ascii_lowercase()],
    ];
    if !nip04 { tags.push(vec!["encryption".into(), ENCRYPTION.into()]); }   // NIP-47: the tag names NIP-44; NIP-04 replies carry none
    Ok(sign_event(&sk, now_secs, KIND_RESPONSE, tags, content))
}

/// The reply bodies (NIP-47): a result, or an error with its code.
pub fn result_json(result_type: &str, result: serde_json::Value) -> String {
    serde_json::json!({ "result_type": result_type, "error": null, "result": result }).to_string()
}

pub fn error_json(result_type: &str, code: &str, message: &str) -> String {
    serde_json::json!({ "result_type": result_type, "error": { "code": code, "message": message }, "result": null }).to_string()
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Opening a request
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// A request opened: the connection it belongs to, what it asks, and either the checked
/// payment or the refusal (with the NIP-47 code the reply must carry).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Opened {
    pub conn_id: u32,
    pub app: String,
    pub request_id: String,
    pub client_pk: String,
    pub created_at: u64,
    pub age_secs: u64,
    pub method: String,
    /// v290: the scheme the request came in ("nip44_v2" | "nip04") — the reply goes back the same way.
    pub encryption: String,
    pub invoice: Option<String>,
    /// From the invoice (or the request's `amount` for an amountless invoice).
    pub amount_msat: Option<u64>,
    pub payee: Option<String>,
    pub payment_hash: Option<String>,
    pub description: Option<String>,
    pub invoice_expires_at: Option<u64>,
    /// Set when the request must be refused — the page replies with this code and shows the reason.
    pub refusal: Option<Refusal>,
    pub duplicate: Option<Duplicate>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Refusal {
    pub code: String,
    pub message: String,
}

fn refuse(code: &str, message: impl Into<String>) -> Refusal {
    Refusal { code: code.into(), message: message.into() }
}

/// Verify + decrypt + parse + check a request event for `c`. Errors are for events that are not
/// ours or are malformed (the page drops them); an `Opened` with a `refusal` is a valid request
/// the wallet must answer with that error code.
pub fn open_request(store: &Store, c: &Connection, ev: &Event, network: bitcoin::Network, now_secs: u64) -> LijResult<Opened> {
    if ev.kind != KIND_REQUEST {
        return Err(LijError::Node("nwc: not a request event".into()));
    }
    if !ev.pubkey.eq_ignore_ascii_case(&c.client_pk) {
        return Err(LijError::Node("nwc: request is not from this connection's app".into()));
    }
    match tag_value(ev, "p") {
        Some(p) if p.eq_ignore_ascii_case(&c.service_pk) => {}
        _ => return Err(LijError::Node("nwc: request is not addressed to this connection".into())),
    }
    verify_event(ev)?;
    let limits = store.limits();
    let age = now_secs.saturating_sub(ev.created_at);
    if ev.created_at > now_secs + CREATED_AT_SKEW_SECS {
        return Err(LijError::Node("nwc: request is dated in the future".into()));
    }
    if age > limits.request_ttl_secs {
        return Err(LijError::Node(format!("nwc: request is {age} s old — older than the {} s limit", limits.request_ttl_secs)));
    }
    if let Some(exp) = tag_value(ev, "expiration").and_then(|s| s.parse::<u64>().ok()) {
        if exp <= now_secs {
            return Err(LijError::Node("nwc: request has expired (its expiration tag)".into()));
        }
    }
    let mut opened = Opened {
        conn_id: c.id,
        app: c.name.clone(),
        request_id: ev.id.to_ascii_lowercase(),
        client_pk: c.client_pk.clone(),
        created_at: ev.created_at,
        age_secs: age,
        method: String::new(),
        encryption: ENCRYPTION.into(),
        invoice: None,
        amount_msat: None,
        payee: None,
        payment_hash: None,
        description: None,
        invoice_expires_at: None,
        refusal: None,
        duplicate: None,
    };
    // v290: the scheme — the content's shape decides (NIP-04 carries "?iv="); the tag, when present, must agree
    let nip04 = looks_nip04(&ev.content);
    match tag_value(ev, "encryption") {
        Some(enc) if enc == ENCRYPTION && !nip04 => {}
        Some(enc) if enc == ENCRYPTION_NIP04 && nip04 => {}
        None => {}
        Some(_) => {
            opened.method = "unknown".into();
            opened.refusal = Some(refuse("UNSUPPORTED_ENCRYPTION", "this wallet speaks NIP-44 v2 and NIP-04"));
            return Ok(opened);
        }
    }
    let sk = secret_of(c)?;
    let client = pubkey_from_hex(&c.client_pk)?;
    let plain = if nip04 {
        opened.encryption = ENCRYPTION_NIP04.into();
        nip04_decrypt(&ecdh_x(&sk, &client)?, &ev.content)?
    } else {
        nip44_decrypt(&conversation_key(&sk, &client)?, &ev.content)?
    };
    let body: serde_json::Value = serde_json::from_str(&plain).map_err(|_| LijError::Node("nwc: request content is not JSON".into()))?;
    let method = body.get("method").and_then(|m| m.as_str()).unwrap_or("").to_string();
    opened.method = method.clone();
    match method.as_str() {
        "pay_invoice" => {}
        "get_info" => return Ok(opened),   // answered while open (handoff T3 default); the page builds the result
        _ => {
            opened.refusal = Some(refuse("NOT_IMPLEMENTED", format!("{} is not offered on this connection", if method.is_empty() { "that method" } else { method.as_str() })));
            return Ok(opened);
        }
    }
    let params = body.get("params").cloned().unwrap_or(serde_json::Value::Null);
    let invoice_str = match params.get("invoice").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            opened.refusal = Some(refuse("OTHER", "the request carries no invoice"));
            return Ok(opened);
        }
    };
    opened.invoice = Some(invoice_str.clone());
    let inv = match lightning_invoice::Bolt11Invoice::from_str(&invoice_str) {
        Ok(i) => i,
        Err(e) => {
            opened.refusal = Some(refuse("OTHER", format!("the invoice does not decode: {e}")));
            return Ok(opened);
        }
    };
    let inv_net: bitcoin::Network = inv.network();
    if inv_net != network {
        opened.refusal = Some(refuse("OTHER", format!("the invoice is for {inv_net}, this wallet is on {network}")));
        return Ok(opened);
    }
    let payee = inv.payee_pub_key().copied().unwrap_or_else(|| inv.recover_payee_pub_key());
    opened.payee = Some(hex::encode(payee.serialize()));
    opened.payment_hash = Some(hex::encode(inv.payment_hash().as_ref() as &[u8]));
    opened.description = match inv.description() {
        lightning_invoice::Bolt11InvoiceDescriptionRef::Direct(d) => {
            let s = d.to_string();
            if s.is_empty() { None } else { Some(s.chars().take(200).collect()) }
        }
        _ => None,
    };
    let expires_at = inv.duration_since_epoch().as_secs().saturating_add(inv.expiry_time().as_secs());
    opened.invoice_expires_at = Some(expires_at);
    if expires_at <= now_secs {
        opened.refusal = Some(refuse("OTHER", "the invoice has expired"));
        return Ok(opened);
    }
    let amount_msat = match inv.amount_milli_satoshis() {
        Some(a) => a,
        None => match params.get("amount").and_then(|v| v.as_u64()) {
            Some(a) if a > 0 => a,
            _ => {
                opened.refusal = Some(refuse("OTHER", "the invoice names no amount and the request gives none"));
                return Ok(opened);
            }
        },
    };
    opened.amount_msat = Some(amount_msat);
    let sats = (amount_msat + 999) / 1000;
    if sats > limits.per_payment_sats {
        opened.refusal = Some(refuse("QUOTA_EXCEEDED", format!("{sats} sats is over this wallet's NWC limit of {} sats per payment", limits.per_payment_sats)));
        return Ok(opened);
    }
    let today = (store.paid_today_msat(now_secs * 1000) + 999) / 1000;
    if today.saturating_add(sats) > limits.per_day_sats {
        opened.refusal = Some(refuse("QUOTA_EXCEEDED", format!("{sats} sats would take today's NWC total past {} sats ({today} already paid)", limits.per_day_sats)));
        return Ok(opened);
    }
    opened.duplicate = store.duplicate(opened.payee.as_deref().unwrap_or(""), amount_msat, now_secs * 1000);
    Ok(opened)
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> { hex::decode(s).unwrap() }

    #[test]
    fn chacha20_rfc8439_block_and_cipher_vectors() {
        let key: [u8; 32] = <[u8; 32]>::try_from(h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")).unwrap();
        // §2.3.2 the block function
        let nonce: [u8; 12] = <[u8; 12]>::try_from(h("000000090000004a00000000")).unwrap();
        let block = chacha20_block(&key, &nonce, 1);
        assert_eq!(hex::encode(block), "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
        // §2.4.2 the cipher
        let nonce2: [u8; 12] = <[u8; 12]>::try_from(h("000000000000004a00000000")).unwrap();
        let mut data = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        chacha20_xor(&key, &nonce2, 1, &mut data);
        assert_eq!(hex::encode(&data), "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d");
        // and back
        chacha20_xor(&key, &nonce2, 1, &mut data);
        assert!(data.starts_with(b"Ladies and Gentlemen"));
    }

    #[test]
    fn base64_round_trips_and_rejects_bad_input() {
        for n in 0..70usize {
            let v: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(37)).collect();
            let e = base64_encode(&v);
            assert_eq!(base64_decode(&e).unwrap(), v, "len {n}");
        }
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert_eq!(base64_encode(b"Ma"), "TWE=");
        assert_eq!(base64_encode(b"M"), "TQ==");
        assert!(base64_decode("TWF").is_none());
        assert!(base64_decode("TW=u").is_none());
        assert!(base64_decode("T*Fu").is_none());
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("testdata/nip44.vectors.json")).unwrap()
    }

    #[test]
    fn nip44_official_vectors_valid() {
        let v = vectors();
        let valid = &v["v2"]["valid"];
        // conversation keys
        let mut n = 0;
        for c in valid["get_conversation_key"].as_array().unwrap() {
            let sk = SecretKey::from_slice(&h(c["sec1"].as_str().unwrap())).unwrap();
            let pk = pubkey_from_hex(c["pub2"].as_str().unwrap()).unwrap();
            assert_eq!(hex::encode(conversation_key(&sk, &pk).unwrap()), c["conversation_key"].as_str().unwrap());
            n += 1;
        }
        assert_eq!(n, 35);
        // message keys
        let mk = &valid["get_message_keys"];
        let conv: [u8; 32] = <[u8; 32]>::try_from(h(mk["conversation_key"].as_str().unwrap())).unwrap();
        let mut n = 0;
        for k in mk["keys"].as_array().unwrap() {
            let nonce: [u8; 32] = <[u8; 32]>::try_from(h(k["nonce"].as_str().unwrap())).unwrap();
            let (ck, cn, hk) = message_keys(&conv, &nonce);
            assert_eq!(hex::encode(ck), k["chacha_key"].as_str().unwrap());
            assert_eq!(hex::encode(cn), k["chacha_nonce"].as_str().unwrap());
            assert_eq!(hex::encode(hk), k["hmac_key"].as_str().unwrap());
            n += 1;
        }
        assert_eq!(n, 32);
        // padding
        let mut n = 0;
        for p in valid["calc_padded_len"].as_array().unwrap() {
            let (len, want) = (p[0].as_u64().unwrap() as usize, p[1].as_u64().unwrap() as usize);
            assert_eq!(calc_padded_len(len), want, "len {len}");
            n += 1;
        }
        assert_eq!(n, 24);
        // encrypt / decrypt with the given nonce, both directions, and the key symmetry
        let mut n = 0;
        for e in valid["encrypt_decrypt"].as_array().unwrap() {
            let sk1 = SecretKey::from_slice(&h(e["sec1"].as_str().unwrap())).unwrap();
            let sk2 = SecretKey::from_slice(&h(e["sec2"].as_str().unwrap())).unwrap();
            let secp = Secp256k1::new();
            let pk1 = PublicKey::from_x_only_public_key(Keypair::from_secret_key(&secp, &sk1).x_only_public_key().0, Parity::Even);
            let pk2 = PublicKey::from_x_only_public_key(Keypair::from_secret_key(&secp, &sk2).x_only_public_key().0, Parity::Even);
            let c12 = conversation_key(&sk1, &pk2).unwrap();
            let c21 = conversation_key(&sk2, &pk1).unwrap();
            assert_eq!(c12, c21);
            assert_eq!(hex::encode(c12), e["conversation_key"].as_str().unwrap());
            let nonce: [u8; 32] = <[u8; 32]>::try_from(h(e["nonce"].as_str().unwrap())).unwrap();
            let plain = e["plaintext"].as_str().unwrap();
            let payload = nip44_encrypt_with_nonce(&c12, &nonce, plain).unwrap();
            assert_eq!(payload, e["payload"].as_str().unwrap());
            assert_eq!(nip44_decrypt(&c21, &payload).unwrap(), plain);
            n += 1;
        }
        assert_eq!(n, 10);
        // long messages: sha256 of plaintext and payload
        let mut n = 0;
        for l in valid["encrypt_decrypt_long_msg"].as_array().unwrap() {
            let conv: [u8; 32] = <[u8; 32]>::try_from(h(l["conversation_key"].as_str().unwrap())).unwrap();
            let nonce: [u8; 32] = <[u8; 32]>::try_from(h(l["nonce"].as_str().unwrap())).unwrap();
            let plain = l["pattern"].as_str().unwrap().repeat(l["repeat"].as_u64().unwrap() as usize);
            assert_eq!(sha256::Hash::hash(plain.as_bytes()).to_string(), l["plaintext_sha256"].as_str().unwrap());
            let payload = nip44_encrypt_with_nonce(&conv, &nonce, &plain).unwrap();
            assert_eq!(sha256::Hash::hash(payload.as_bytes()).to_string(), l["payload_sha256"].as_str().unwrap());
            assert_eq!(nip44_decrypt(&conv, &payload).unwrap(), plain);
            n += 1;
        }
        assert_eq!(n, 3);
    }

    #[test]
    fn nip44_official_vectors_invalid() {
        let v = vectors();
        let invalid = &v["v2"]["invalid"];
        let conv = [7u8; 32];
        for len in invalid["encrypt_msg_lengths"].as_array().unwrap() {
            let len = len.as_u64().unwrap() as usize;
            let plain = "x".repeat(len);
            assert!(nip44_encrypt(&conv, &plain).is_err(), "len {len} must be refused");
        }
        let mut n = 0;
        for c in invalid["get_conversation_key"].as_array().unwrap() {
            let sk = SecretKey::from_slice(&h(c["sec1"].as_str().unwrap()));
            let pk = pubkey_from_hex(c["pub2"].as_str().unwrap());
            let ok = match (sk, pk) {
                (Ok(sk), Ok(pk)) => conversation_key(&sk, &pk).is_ok(),
                _ => false,
            };
            assert!(!ok, "{}", c["note"]);
            n += 1;
        }
        assert_eq!(n, 8);
        let mut n = 0;
        for d in invalid["decrypt"].as_array().unwrap() {
            let conv: [u8; 32] = <[u8; 32]>::try_from(h(d["conversation_key"].as_str().unwrap())).unwrap();
            assert!(nip44_decrypt(&conv, d["payload"].as_str().unwrap()).is_err(), "{}", d["note"]);
            n += 1;
        }
        assert_eq!(n, 12);
    }

    #[test]
    fn events_sign_verify_and_reject_tampering() {
        let sk = SecretKey::from_slice(&[3u8; 32]).unwrap();
        let ev = sign_event(&sk, 1_700_000_000, KIND_INFO, vec![vec!["encryption".into(), "nip44_v2".into()]], "pay_invoice".into());
        assert_eq!(ev.pubkey.len(), 64);
        assert_eq!(ev.sig.len(), 128);
        verify_event(&ev).unwrap();
        // NIP-01 serialization check against a known id (computed with JSON.stringify's escaping)
        let id = event_id("aa".repeat(32).as_str(), 1, 1, &[vec!["t".into(), "x\"y\n".into()]], "hi \"there\"\n\\ ünï");
        let ser = "[0,\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",1,1,[[\"t\",\"x\\\"y\\n\"]],\"hi \\\"there\\\"\\n\\\\ ünï\"]";
        assert_eq!(id, sha256::Hash::hash(ser.as_bytes()).to_string());
        let mut bad = ev.clone();
        bad.content = "pay_invoice get_balance".into();
        assert!(verify_event(&bad).is_err(), "changed content → id mismatch");
        let mut bad2 = ev.clone();
        bad2.id = event_id(&bad2.pubkey, bad2.created_at, bad2.kind, &bad2.tags, "other");
        bad2.content = "other".into();
        assert!(verify_event(&bad2).is_err(), "re-hashed but the signature is over the old id");
    }

    fn store_with_conn() -> (Store, Added, SecretKey) {
        let mut s = Store::default();
        let a = s.add("Nostur", "wss://lijox-lsp.example/nwc", 1_000_000).unwrap();
        // the client secret from the string
        let secret = a.uri.split("secret=").nth(1).unwrap().to_string();
        let csk = SecretKey::from_slice(&h(&secret)).unwrap();
        (s, a, csk)
    }

    #[test]
    fn connections_add_string_cap_end_expire_switch() {
        let (mut s, a, csk) = store_with_conn();
        assert_eq!(a.id, 1);
        assert!(a.uri.starts_with(&format!("nostr+walletconnect://{}?relay=wss%3A%2F%2Flijox-lsp.example%2Fnwc&secret=", a.service_pk)));
        // the client key in the store is the public half of the secret handed out
        let secp = Secp256k1::new();
        assert_eq!(hex::encode(Keypair::from_secret_key(&secp, &csk).x_only_public_key().0.serialize()), a.client_pk);
        assert!(!s.get(1).unwrap().service_sk.is_empty());
        assert_eq!(s.get(1).unwrap().expires_ms, 1_000_000 + 90 * 24 * 3600 * 1000);
        assert!(s.by_service_pk(&a.service_pk.to_uppercase(), 2_000_000).is_some());
        // the cap
        for i in 0..9 { s.add(&format!("app{i}"), "wss://r", 1_000_000).unwrap(); }
        assert!(s.add("one too many", "wss://r", 1_000_000).unwrap_err().to_string().contains("at most 10"));
        assert!(s.add("bad relay", "https://r", 1_000_000).is_err());
        // revoke drops the secret, keeps the row, frees a slot
        s.end(1, "revoked").unwrap();
        assert_eq!(s.get(1).unwrap().ended.as_deref(), Some("revoked"));
        assert!(s.get(1).unwrap().service_sk.is_empty());
        assert!(s.by_service_pk(&a.service_pk, 2_000_000).is_none());
        assert!(info_event(s.get(1).unwrap(), 5).is_err(), "an ended connection signs nothing");
        s.add("eleventh", "wss://r", 1_000_000).unwrap();
        s.forget(1);
        assert!(s.get(1).is_none());
        // expiry
        assert_eq!(s.expire(1_000_000 + 91 * 24 * 3600 * 1000), 10);
        assert!(s.conns.iter().all(|c| c.ended.as_deref() == Some("expired")));
        // an LSP switch ends every live one
        let mut t = Store::default();
        t.add("a", "wss://r", 1).unwrap(); t.add("b", "wss://r", 1).unwrap();
        assert_eq!(t.end_all("switched"), 2);
        assert_eq!(t.live(2).count(), 0);
        // limits
        assert!(t.set_limits(Limits { per_payment_sats: 30_000, per_day_sats: 20_000, connection_days: 90, request_ttl_secs: 600 }).is_err());
        assert!(t.set_limits(Limits { per_payment_sats: 0, ..Limits::default() }).is_err());
        t.set_limits(Limits { per_payment_sats: 1_000, per_day_sats: 2_000, connection_days: 30, request_ttl_secs: 120 }).unwrap();
        assert_eq!(t.limits().connection_days, 30);
        assert_eq!(clean_name("  Da\u{0}mus  "), "Damus");
        assert_eq!(clean_name(""), "App");
    }

    /// A client-side request as a Nostr app would build it.
    fn client_request(csk: &SecretKey, service_pk: &str, created_at: u64, body: &str, tags_extra: Vec<Vec<String>>) -> Event {
        let service = pubkey_from_hex(service_pk).unwrap();
        let conv = conversation_key(csk, &service).unwrap();
        let content = nip44_encrypt(&conv, body).unwrap();
        let mut tags = vec![vec!["p".into(), service_pk.to_string()], vec!["encryption".into(), ENCRYPTION.into()]];
        tags.extend(tags_extra);
        sign_event(csk, created_at, KIND_REQUEST, tags, content)
    }

    // a mainnet invoice with an amount (from the LDK test set): 250 msat? — use a fixed known one
    const INVOICE_MAINNET: &str = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh";

    #[test]
    fn nip04_aes_cbc_matches_the_nist_vector_and_round_trips() {
        // NIST SP 800-38A F.2.5 CBC-AES256.Encrypt, block 1 (no padding involved for the first block)
        let key: [u8; 32] = hex::decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").unwrap().try_into().unwrap();
        let iv: [u8; 16] = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap().try_into().unwrap();
        let plain = hex::decode("6bc1bee22e409f96e93d7e117393172a").unwrap();
        let ct = aes256_cbc(&key, &iv, &plain, true).unwrap();
        assert_eq!(hex::encode(&ct[..16]), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        assert_eq!(ct.len(), 32, "one full block of PKCS#7 padding follows a 16-byte plaintext");
        assert_eq!(aes256_cbc(&key, &iv, &ct, false).unwrap(), plain);
        // the four-block vector, whole
        let plain4 = hex::decode("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710").unwrap();
        let ct4 = aes256_cbc(&key, &iv, &plain4, true).unwrap();
        assert_eq!(hex::encode(&ct4[..64]), "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");
        // NIP-04 payload shape and round trip; the raw x is the same from either side
        let secp = Secp256k1::new();
        let a = SecretKey::from_slice(&[3u8; 32]).unwrap();
        let b = SecretKey::from_slice(&[5u8; 32]).unwrap();
        let pa = PublicKey::from_secret_key(&secp, &a);
        let pb = PublicKey::from_secret_key(&secp, &b);
        assert_eq!(ecdh_x(&a, &pb).unwrap(), ecdh_x(&b, &pa).unwrap());
        // the same x feeds NIP-44's conversation key (the vectors gate that path): both derive from one ECDH
        assert_eq!(hkdf_extract(b"nip44-v2", &ecdh_x(&a, &pb).unwrap()), conversation_key(&a, &pb).unwrap());
        let x = ecdh_x(&a, &pb).unwrap();
        let payload = nip04_encrypt_with_iv(&x, &iv, r#"{"method":"pay_invoice","params":{"invoice":"lnbc1…"}}"#).unwrap();
        assert!(payload.ends_with("?iv=AAECAwQFBgcICQoLDA0ODw=="));
        assert!(looks_nip04(&payload) && !looks_nip04("AgAA"));
        assert_eq!(nip04_decrypt(&x, &payload).unwrap(), r#"{"method":"pay_invoice","params":{"invoice":"lnbc1…"}}"#);
        assert!(nip04_decrypt(&x, "AgAA").is_err());
        assert!(nip04_decrypt(&x, "not base64!?iv=AAECAwQFBgcICQoLDA0ODw==").is_err());
    }

    #[test]
    fn open_request_checks_author_target_signature_age_and_method() {
        let (mut s, a, csk) = store_with_conn();
        let c = s.get(1).unwrap().clone();
        let now = 1_700_000_000u64;
        // an unknown method → NOT_IMPLEMENTED (a valid request, answered)
        let ev = client_request(&csk, &a.service_pk, now - 5, r#"{"method":"get_balance","params":{}}"#, vec![]);
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).unwrap();
        assert_eq!(o.method, "get_balance");
        assert_eq!(o.refusal.as_ref().unwrap().code, "NOT_IMPLEMENTED");
        assert_eq!(o.age_secs, 5);
        // get_info passes through for the page to answer
        let ev = client_request(&csk, &a.service_pk, now, r#"{"method":"get_info","params":{}}"#, vec![]);
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).unwrap();
        assert!(o.refusal.is_none()); assert_eq!(o.method, "get_info");
        // too old → dropped (an error, not a reply)
        let ev = client_request(&csk, &a.service_pk, now - 601, r#"{"method":"pay_invoice","params":{}}"#, vec![]);
        assert!(open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).unwrap_err().to_string().contains("old"));
        // expired by its tag → dropped
        let ev = client_request(&csk, &a.service_pk, now - 10, r#"{"method":"pay_invoice","params":{}}"#, vec![vec!["expiration".into(), (now - 1).to_string()]]);
        assert!(open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).is_err());
        // from another key → not ours
        let other = SecretKey::from_slice(&[9u8; 32]).unwrap();
        let ev = client_request(&other, &a.service_pk, now, r#"{"method":"pay_invoice","params":{}}"#, vec![]);
        assert!(open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).is_err());
        // addressed to another service key → not ours
        let other_pk = hex::encode(Keypair::from_secret_key(&Secp256k1::new(), &other).x_only_public_key().0.serialize());
        let ev = client_request(&csk, &other_pk, now, r#"{"method":"pay_invoice","params":{}}"#, vec![]);
        assert!(open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).is_err());
        // a tampered signature
        let mut ev = client_request(&csk, &a.service_pk, now, r#"{"method":"pay_invoice","params":{}}"#, vec![]);
        ev.sig = "00".repeat(64);
        assert!(open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).is_err());
        // an unknown scheme named in the tag → UNSUPPORTED_ENCRYPTION (names both schemes we speak)
        let service = pubkey_from_hex(&a.service_pk).unwrap();
        let conv = conversation_key(&csk, &service).unwrap();
        let ev = sign_event(&csk, now, KIND_REQUEST, vec![vec!["p".into(), a.service_pk.clone()], vec!["encryption".into(), "nip99".into()]], nip44_encrypt(&conv, "{}").unwrap());
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).unwrap();
        assert_eq!(o.refusal.as_ref().unwrap().code, "UNSUPPORTED_ENCRYPTION");
        assert_eq!(o.refusal.as_ref().unwrap().message, "this wallet speaks NIP-44 v2 and NIP-04");
        // v290: no tag + NIP-44 content still opens (the shape decides)
        let ev = sign_event(&csk, now, KIND_REQUEST, vec![vec!["p".into(), a.service_pk.clone()]], nip44_encrypt(&conv, r#"{"method":"get_info"}"#).unwrap());
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).unwrap();
        assert_eq!((o.method.as_str(), o.encryption.as_str(), o.refusal.is_none()), ("get_info", "nip44_v2", true));
        // v290: NIP-04 (as Nostur sends it: no tag, AES-CBC under the raw ECDH x, "?iv=") opens and is answered in kind
        let x = ecdh_x(&csk, &service).unwrap();
        let ev = sign_event(&csk, now, KIND_REQUEST, vec![vec!["p".into(), a.service_pk.clone()]], nip04_encrypt(&x, r#"{"method":"get_info"}"#).unwrap());
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).unwrap();
        assert_eq!((o.method.as_str(), o.encryption.as_str(), o.refusal.is_none()), ("get_info", "nip04", true));
        let reply = reply_event(&c, &o.request_id, &result_json("get_info", serde_json::json!({"alias": "LiJ"})), now + 1, &o.encryption).unwrap();
        verify_event(&reply).unwrap();
        assert_eq!(tag_value(&reply, "encryption"), None, "a NIP-04 reply carries no encryption tag");
        assert!(looks_nip04(&reply.content));
        let v: serde_json::Value = serde_json::from_str(&nip04_decrypt(&x, &reply.content).unwrap()).unwrap();
        assert_eq!(v["result"]["alias"], "LiJ");
        // a NIP-04 body under the wrong key does not open (the padding check)
        let wrong = ecdh_x(&other, &service).unwrap();
        assert!(nip04_decrypt(&wrong, &reply.content).is_err());
        // no invoice → OTHER
        let ev = client_request(&csk, &a.service_pk, now, r#"{"method":"pay_invoice","params":{}}"#, vec![]);
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).unwrap();
        assert_eq!(o.refusal.as_ref().unwrap().code, "OTHER");
        // a real invoice (expired long ago) → OTHER "expired"; its fields are read
        let body = format!(r#"{{"method":"pay_invoice","params":{{"invoice":"{INVOICE_MAINNET}"}}}}"#);
        let ev = client_request(&csk, &a.service_pk, now, &body, vec![]);
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, now).unwrap();
        assert_eq!(o.invoice.as_deref(), Some(INVOICE_MAINNET));
        assert!(o.payee.is_some() && o.payment_hash.is_some());
        assert!(o.refusal.as_ref().unwrap().message.contains("expired"));
        // the same invoice, opened at its own time: 250,000 sats is over the 5,000 limit → QUOTA_EXCEEDED
        let then = 1_496_314_658u64 + 10;
        let ev = client_request(&csk, &a.service_pk, then, &body, vec![]);
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, then).unwrap();
        assert_eq!(o.amount_msat, Some(250_000_000));
        assert_eq!(o.refusal.as_ref().unwrap().code, "QUOTA_EXCEEDED");
        // raise the limits: the request passes, then the daily total catches it
        s.set_limits(Limits { per_payment_sats: 300_000, per_day_sats: 400_000, connection_days: 90, request_ttl_secs: 600 }).unwrap();
        let o = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, then).unwrap();
        assert!(o.refusal.is_none(), "{:?}", o.refusal);
        assert!(o.duplicate.is_none());
        s.record_paid(1, 250_000_000, o.payee.as_deref().unwrap(), o.payment_hash.as_deref().unwrap(), then * 1000);
        // (the invoice expires 60 s after its timestamp — every later open stays inside that)
        let o2 = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, then + 20).unwrap();
        assert_eq!(o2.refusal.as_ref().unwrap().code, "QUOTA_EXCEEDED");
        assert!(o2.refusal.as_ref().unwrap().message.contains("today"));
        // with room again, the duplicate check flags the same payee + amount
        s.set_limits(Limits { per_payment_sats: 300_000, per_day_sats: 900_000, connection_days: 90, request_ttl_secs: 600 }).unwrap();
        let o3 = open_request(&s, &c, &ev, bitcoin::Network::Bitcoin, then + 20).unwrap();
        assert!(o3.refusal.is_none(), "{:?}", o3.refusal);
        let d = o3.duplicate.unwrap();
        assert!(d.same_amount); assert_eq!(d.ago_secs, 20); assert_eq!(d.app, "Nostur");
        assert!(s.get(1).unwrap().last_used_ms == then * 1000);
        // the reply round trip: the app decrypts what the wallet sent
        let reply = reply_event(&c, &o3.request_id, &result_json("pay_invoice", serde_json::json!({"preimage": "ab".repeat(32), "fees_paid": 0})), then + 21, &o3.encryption).unwrap();
        verify_event(&reply).unwrap();
        assert_eq!(reply.kind, KIND_RESPONSE);
        assert_eq!(tag_value(&reply, "p"), Some(a.client_pk.as_str()));
        assert_eq!(tag_value(&reply, "e"), Some(o3.request_id.as_str()));
        let plain = nip44_decrypt(&conv, &reply.content).unwrap();
        let v: serde_json::Value = serde_json::from_str(&plain).unwrap();
        assert_eq!(v["result_type"], "pay_invoice");
        assert_eq!(v["result"]["preimage"], "ab".repeat(32));
        assert!(v["error"].is_null());
        let e = error_json("pay_invoice", "QUOTA_EXCEEDED", "over");
        let ev: serde_json::Value = serde_json::from_str(&e).unwrap();
        assert_eq!(ev["error"]["code"], "QUOTA_EXCEEDED");
        // the info and auth events
        let info = info_event(&c, then).unwrap();
        assert_eq!((info.kind, info.content.as_str()), (KIND_INFO, "pay_invoice"));
        assert_eq!(tag_value(&info, "encryption"), Some("nip44_v2 nip04"));   // v290: both schemes offered
        let auth = auth_event(&c, "wss://lijox-lsp.example/nwc", "abc", then).unwrap();
        assert_eq!(auth.kind, KIND_AUTH);
        assert_eq!(tag_value(&auth, "challenge"), Some("abc"));
        verify_event(&auth).unwrap();
        // the store round-trips through storage
        let st = crate::storage::native_storage::MemoryStorage::new();
        save(&st, &s).unwrap();
        assert_eq!(load(&st).unwrap(), s);
    }
    // ── v419: the provider answers a zap at once — the wallet's half; the NWC fee cap ──

    #[test]
    fn v419_fee_cap_values_list_and_route_fee() {
        assert_eq!(fee_cap_msat(21_000), 10_000);          // 21 sats: the floor of 10 sats
        assert_eq!(fee_cap_msat(1_000_000), 10_000);       // 1,000 sats: 1% is 10 sats
        assert_eq!(fee_cap_msat(1_001_000), 10_010);       // 1,001 sats
        assert_eq!(fee_cap_msat(5_000_000), 50_000);       // 5,000 sats
        // the list: an NWC payment is known by its payment hash; every other payment has no entry
        let h1 = "aa".repeat(32); let h2 = "bb".repeat(32);
        assert_eq!(fee_cap_for(&h1, 1_000), None);
        fee_cap_note(&h1, 5_000_000, 1_000);
        assert_eq!(fee_cap_for(&h1, 2_000), Some(50_000));
        assert_eq!(fee_cap_for(&h1.to_uppercase(), 2_000), Some(50_000));
        assert_eq!(fee_cap_for(&h2, 2_000), None);
        assert_eq!(fee_cap_for(&h1, 1_000 + FEE_CAP_ENTRY_MS), None);                           // two hours
        fee_cap_note(&h1, 21_000, 3_000); assert_eq!(fee_cap_for(&h1, 3_000), Some(10_000));     // noted again: one entry, the new cap
        fee_cap_drop(&h1); assert_eq!(fee_cap_for(&h1, 3_000), None);                           // the payment's result ends it
        fee_cap_note("short", 21_000, 1); fee_cap_note(&h2, 0, 1); assert_eq!(fee_cap_for(&h2, 1), None);
        for i in 0..(FEE_CAP_ENTRIES_MAX + 5) { fee_cap_note(&format!("{:064x}", i), 21_000, 10); }
        assert_eq!(fee_cap_for(&format!("{:064x}", 0), 10), None);                               // the oldest went
        assert_eq!(fee_cap_for(&format!("{:064x}", FEE_CAP_ENTRIES_MAX + 4), 10), Some(10_000));
        // a route's whole fee: every hop but the last hops' amounts — the provider's own hop (the first) included
        assert_eq!(route_fee_over_cap(&[vec![4_000, 6_000, 21_000]], 10_000), None);             // at the cap: it goes
        assert_eq!(route_fee_over_cap(&[vec![4_000, 6_001, 21_000]], 10_000), Some(10_001));     // one millisat above: refused
        assert_eq!(route_fee_over_cap(&[vec![21_000]], 10_000), None);                           // the payee is the provider: no fee
        assert_eq!(route_fee_over_cap(&[vec![3_000, 2_000, 500_000], vec![3_000, 2_001, 500_000]], 10_000), Some(10_001));   // two shards, their fees together
        assert_eq!(route_fee_over_cap(&[vec![3_000, 2_000, 500_000], vec![3_000, 2_000, 500_000]], 10_000), None);
        assert_eq!(route_fee_over_cap(&[], 0), None);
        // a route answer with no route (the provider's two answers, and anything unreadable)
        assert!(route_answer_is_empty(r#"{"ok":false,"error":"no_route","routes":[]}"#));
        assert!(route_answer_is_empty(r#"{"ok":false,"error":"fee_over_limit","routes":[],"fee_msat":3001,"limit_msat":3000}"#));
        assert!(route_answer_is_empty("not json")); assert!(route_answer_is_empty(r#"{"message":"x"}"#));
        assert!(!route_answer_is_empty(r#"{"routes":[{"hops":[]}]}"#));
        assert_eq!(fee_over_cap_code(10_001, 10_000), "nwc_fee_over_cap:10001:10000");
        assert_eq!(no_route_in_cap_code(10_000), "nwc_no_route_in_cap:10000");
    }

    #[test]
    fn v419_held_zaps_take_next_result_retry_and_a_change_of_provider() {
        let (mut s, a, csk) = store_with_conn();
        s.set_limits(Limits { per_payment_sats: 300_000, per_day_sats: 600_000, connection_days: 90, request_ttl_secs: 600 }).unwrap();
        let c = s.get(a.id).unwrap().clone();
        let net = bitcoin::Network::Bitcoin;
        let then: u64 = 1_496_314_658 + 10;   // inside the invoice's 60 s
        let body = format!(r#"{{"method":"pay_invoice","params":{{"invoice":"{}"}}}}"#, INVOICE_MAINNET);
        // a request as old as a provider may hold one: open_request refuses it by its age — take opens it
        let ev = client_request(&csk, &a.service_pk, then - 3_000, &body, vec![]);
        assert!(open_request(&s, &c, &ev, net, then).is_err());
        let z = s.take(&c, &ev, net, then * 1000, then + 40).unwrap();
        assert_eq!((z.state.as_str(), z.amount_msat, z.app.as_str(), z.conn_id), (ZAP_WAITING, 250_000_000, "Nostur", a.id));
        assert_eq!((z.payment_hash.len(), z.payee.len(), z.invoice.as_str()), (64, 66, INVOICE_MAINNET));
        // the same request twice → the kept one
        assert_eq!(s.take(&c, &ev, net, (then + 5) * 1000, then + 40).unwrap(), z);
        assert_eq!(s.held.len(), 1);
        // not this connection's app · a changed request · not pay_invoice: not taken
        let other = SecretKey::from_slice(&[7u8; 32]).unwrap();
        assert!(s.take(&c, &client_request(&other, &a.service_pk, then, &body, vec![]), net, then * 1000, then + 40).is_err());
        let mut bad = client_request(&csk, &a.service_pk, then, &body, vec![]); bad.content.push('A');
        assert!(s.take(&c, &bad, net, then * 1000, then + 40).is_err());
        assert!(s.take(&c, &client_request(&csk, &a.service_pk, then, r#"{"method":"get_info"}"#, vec![]), net, then * 1000, then + 40).is_err());
        assert_eq!(s.held.len(), 1);
        // handed out to be paid, inside the limits; its fee cap noted (1% of 250,000 sats)
        assert_eq!(s.instant_next(then * 1000).len(), 1);
        assert_eq!(fee_cap_for(&z.payment_hash, then * 1000), Some(2_500_000));
        // paid: in the day's total ONCE; the cap's entry gone; the provider told → it leaves the list
        let r = s.instant_result(&z.request_id, true, None, then * 1000).unwrap();
        assert_eq!(r.state, ZAP_PAID); assert_eq!(s.paid_today_msat(then * 1000), 250_000_000);
        s.instant_result(&z.request_id, true, None, then * 1000).unwrap();
        assert_eq!(s.paid_today_msat(then * 1000), 250_000_000);
        assert_eq!(fee_cap_for(&z.payment_hash, then * 1000), None);
        assert_eq!(s.instant_unreported(), vec![(z.request_id.clone(), "paid")]);
        s.instant_reported(&z.request_id); assert!(s.held.is_empty());
        // two more: the first fits the day (500,000 of 600,000), the second would pass it → not paid (limit), Retry open
        let e2 = client_request(&csk, &a.service_pk, then + 1, &body, vec![]);
        let e3 = client_request(&csk, &a.service_pk, then + 2, &body, vec![]);
        s.take(&c, &e2, net, then * 1000, then + 40).unwrap(); s.take(&c, &e3, net, then * 1000, then + 40).unwrap();
        let out = s.instant_next(then * 1000);
        assert_eq!(out.len(), 1); assert_eq!(out[0].request_id, e2.id);
        let z3 = s.held.iter().find(|z| z.request_id == e3.id).unwrap().clone();
        assert_eq!((z3.state.as_str(), z3.why.as_deref()), (ZAP_NOT_PAID, Some("limit")));
        assert!(z3.can_retry(then));
        // not paid by the fee cap, with the two numbers; Retry puts it back in line while the invoice lives
        let r = s.instant_result(&e2.id, false, Some("fee:10001:10000".into()), then * 1000).unwrap();
        assert_eq!((r.state.as_str(), r.why.as_deref()), (ZAP_NOT_PAID, Some("fee:10001:10000")));
        s.instant_retry(&e2.id, then * 1000).unwrap();
        assert_eq!(s.held.iter().find(|z| z.request_id == e2.id).unwrap().state, ZAP_WAITING);
        // past the provider's hold: expired when it would be handed out; no Retry for either
        assert!(s.instant_next((then + 41) * 1000).is_empty());
        assert_eq!(s.held.iter().find(|z| z.request_id == e2.id).unwrap().state, ZAP_EXPIRED);
        assert!(s.instant_retry(&e2.id, (then + 41) * 1000).is_err());
        assert!(s.instant_retry(&e3.id, (then + 41) * 1000).is_err());
        // taken after its time → it lands as expired, WITH ITS AMOUNT
        let e4 = client_request(&csk, &a.service_pk, then + 3, &body, vec![]);
        let z4 = s.take(&c, &e4, net, (then + 100) * 1000, then + 40).unwrap();
        assert_eq!((z4.state.as_str(), z4.amount_msat), (ZAP_EXPIRED, 250_000_000));
        // no reply event exists for a held zap: nothing here makes one (reply_event is the only maker, and it is not called)
        // Dismiss removes a closed one, and only a closed one
        s.instant_dismiss(&e4.id); assert!(!s.held.iter().any(|z| z.request_id == e4.id));
        let e5 = client_request(&csk, &a.service_pk, then + 4, &body, vec![]);
        s.take(&c, &e5, net, then * 1000, then + 40).unwrap();
        s.instant_dismiss(&e5.id); assert!(s.held.iter().any(|z| z.request_id == e5.id));   // waiting: not dismissed
        let mut un = s.instant_unreported(); un.sort();
        let mut want = vec![(e2.id.clone(), "expired"), (e3.id.clone(), "not_paid")]; want.sort();
        assert_eq!(un, want);
        // waiting zaps past their time are read as expired before the rows are drawn
        assert_eq!(s.clone().instant_expire((then + 41) * 1000), 1);
        // A CHANGE OF PROVIDER (N3): the waiting one and the not-paid one both end not paid / switched — no Retry, never
        // handed out again; the expired one stays expired; the choice goes Off; every connection's switch goes Off
        s.set_instant_choice(true, ""); s.set_instant_conn(a.id, true).unwrap();
        // a "revoked" end closes no zap
        let mut s_rev = s.clone(); s_rev.end_all("revoked");
        assert_eq!(s_rev.held.iter().find(|z| z.request_id == e5.id).unwrap().state, ZAP_WAITING); assert!(s_rev.instant_on);
        s.end_all(WHY_SWITCHED);
        let st = |s: &Store, id: &str| { let z = s.held.iter().find(|z| z.request_id == id).unwrap(); (z.state.clone(), z.why.clone()) };
        assert_eq!(st(&s, &e5.id), (ZAP_NOT_PAID.to_string(), Some(WHY_SWITCHED.to_string())));
        assert_eq!(st(&s, &e3.id), (ZAP_NOT_PAID.to_string(), Some(WHY_SWITCHED.to_string())));
        assert_eq!(st(&s, &e2.id).0, ZAP_EXPIRED);
        assert!(!s.instant_on); assert!(s.off_pending.is_none()); assert!(s.conns.iter().all(|c| !c.instant && c.service_sk.is_empty()));
        assert!(s.instant_next(then * 1000).is_empty());
        assert!(!s.held.iter().find(|z| z.request_id == e5.id).unwrap().can_retry(then));
        assert!(s.instant_retry(&e5.id, then * 1000).is_err());
        assert!(s.instant_unreported().contains(&(e5.id.clone(), "abandoned")));
        // the closed ones are kept for their rows, fifty at most
        let mut many = Store::default();
        for i in 0..(HELD_CLOSED_MAX + 3) {
            many.held.push(HeldZap { request_id: format!("{:064x}", i), conn_id: 1, app: "x".into(), invoice: "i".into(), amount_msat: 1, payee: "p".into(), payment_hash: "h".into(), taken_ms: 0, until_s: 0, invoice_expires_at: 0, state: ZAP_EXPIRED.into(), why: None, reported: true });
            many.trim_held();
        }
        assert_eq!(many.held.len(), HELD_CLOSED_MAX); assert_eq!(many.held[0].request_id, format!("{:064x}", 3));
        // an OLDER store (no new field) loads, everything Off and empty; the new one round-trips through storage
        let old = r#"{"conns":[{"id":1,"name":"Nostur","service_sk":"11","service_pk":"22","client_pk":"33","relay":"wss://x/nwc","created_ms":1,"expires_ms":2}],"limits":null,"paid":[],"next_id":2}"#;
        let o: Store = serde_json::from_str(old).unwrap();
        assert!(!o.instant_on && o.held.is_empty() && o.off_pending.is_none() && !o.conns[0].instant);
        let mem = crate::storage::native_storage::MemoryStorage::new();
        save(&mem, &s).unwrap(); assert_eq!(load(&mem).unwrap(), s);
    }

    #[test]
    fn v419_the_keys_message_is_built_for_the_provider_alone() {
        let (mut s, a, _csk) = store_with_conn();
        let b = s.add("Damus", "wss://lijox-lsp.example/nwc", 1_000_000).unwrap();
        let provider_sk = SecretKey::from_slice(&[9u8; 32]).unwrap();
        let secp = Secp256k1::new();
        let provider_pk = hex::encode(Keypair::from_secret_key(&secp, &provider_sk).x_only_public_key().0.serialize());
        assert_eq!(provider_pk, "56b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967");
        let one = SecretKey::from_slice(&[5u8; 32]).unwrap();
        let open = |params: &serde_json::Value| -> serde_json::Value {
            let from = pubkey_from_hex(params["from"].as_str().unwrap()).unwrap();
            serde_json::from_str(&nip44_decrypt(&conversation_key(&provider_sk, &from).unwrap(), params["box"].as_str().unwrap()).unwrap()).unwrap()
        };
        // the choice Off (the default): on false and no key — even with a connection switched on
        s.set_instant_conn(a.id, true).unwrap();
        let (p, n) = instant_set_params_with(&s, &provider_pk, &one, 2_000_000).unwrap();
        let inner = open(&p);
        assert_eq!(n, 0); assert_eq!(inner["on"], false); assert!(inner["conns"].as_array().unwrap().is_empty());
        assert_eq!((p["v"].as_u64(), p["to"].as_str(), p["from"].as_str()), (Some(1), Some(provider_pk.as_str()), Some("62c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f7")));
        // the choice On: ONLY the connection switched on, with its key; the limits and the day's total ride along
        s.set_instant_choice(true, "");
        s.record_paid(a.id, 21_000, "02aa", "cc", 1_900_000);
        let sk_a = s.get(a.id).unwrap().service_sk.clone();
        let (p, n) = instant_set_params_with(&s, &provider_pk, &one, 2_000_000).unwrap();
        let inner = open(&p);
        assert_eq!(n, 1); assert_eq!(inner["on"], true);
        assert_eq!(inner["conns"], serde_json::json!([{ "service_pk": a.service_pk, "sk": sk_a }]));
        assert_eq!(inner["limits"], serde_json::json!({ "per_payment_sats": 5000, "per_day_sats": 20000, "paid_24h_msat": 21000 }));
        assert_eq!(inner["ts"], 2_000);
        // nothing of a key is outside the box, and a stranger's key does not open it
        assert!(!serde_json::json!({ "v": p["v"], "to": p["to"], "from": p["from"] }).to_string().contains(&sk_a));
        assert!(!p["box"].as_str().unwrap().contains(&sk_a));
        let stranger = SecretKey::from_slice(&[8u8; 32]).unwrap();
        assert!(nip44_decrypt(&conversation_key(&stranger, &pubkey_from_hex(p["from"].as_str().unwrap()).unwrap()).unwrap(), p["box"].as_str().unwrap()).is_err());
        // THE ADAPTER'S OWN FORM: a message its nip44.js made for these two keys (adapter 0.155.0) opens here
        let from_adapter = "AgcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH45VdbKwGb+WOmI2nB86YAXh7b3f6DHc3w6KFA/bNrw9XIEKNvaoOTINyOqLz60OmlAVO6sJ9NtqItGV20eBI7aH5l42uJIrMDZaAQ7u5Pz4wKNcEYxkQOAk6v1NclBWrE+we7eox5BUr3wSmEorSx12mjWljFthmNKAiDWoUWTQiSH0CH6lY0E/w5xJ1baHdx/Col/+nV0oBVqrTXuuLdYoBX2xjsXPYQ0E/44Ah1WWiKQBqu8wolAYzYjR5h1TFuzDeHnPlvMqgJdHB+CWJIF/Hmt+a19tdFlrFJI36qOb4heUHLhZbmVIJW06ywISkWDECeOqCUDjF8tOgIr5SGPgaVgvETvseXGY/4eIDl19tr0BXjMF5IN0ovtOA7DcMFS3eqi9JDVazi/laSx4XCrzjMSv9k4YTrM1hBIAczq962fObQFPorib+9ATzxr8C90pmP6i4sOydvohRYlonA7m+";
        let one_pk = pubkey_from_hex("62c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f7").unwrap();
        let got: serde_json::Value = serde_json::from_str(&nip44_decrypt(&conversation_key(&provider_sk, &one_pk).unwrap(), from_adapter).unwrap()).unwrap();
        assert_eq!(got["conns"][0]["sk"], "cd".repeat(32)); assert_eq!(got["limits"]["paid_24h_msat"], 21000); assert_eq!(got["ts"], 2000);
        // and the same text encrypted HERE with the same one-time key and nonce is the adapter's payload, byte for byte
        let text = r#"{"on":true,"conns":[{"service_pk":"abababababababababababababababababababababababababababababababab","sk":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"}],"limits":{"per_payment_sats":5000,"per_day_sats":20000,"paid_24h_msat":21000},"ts":2000}"#;
        let to = pubkey_from_hex(&provider_pk).unwrap();
        assert_eq!(nip44_encrypt_with_nonce(&conversation_key(&one, &to).unwrap(), &[7u8; 32], text).unwrap(), from_adapter);
        // an ended connection's key does not go; the other connection is Off until it is switched on
        s.end(a.id, "revoked").unwrap();
        assert_eq!(instant_set_params_with(&s, &provider_pk, &one, 2_000_000).unwrap().1, 0);
        assert!(s.set_instant_conn(a.id, true).is_err());
        s.set_instant_conn(b.id, true).unwrap();
        assert_eq!(instant_set_params_with(&s, &provider_pk, &one, 2_000_000).unwrap().1, 1);
        // an expired connection's key does not go
        assert_eq!(instant_set_params_with(&s, &provider_pk, &one, 1_000_000 + 91 * 24 * 3600 * 1000).unwrap().1, 0);
        // Off notes the provider still to be told; On clears the note
        s.set_instant_choice(false, "02AB"); assert_eq!(s.off_pending.as_deref(), Some("02ab"));
        assert_eq!(instant_set_params_with(&s, &provider_pk, &one, 2_000_000).unwrap().1, 0);
        s.set_instant_choice(true, "02ab"); assert!(s.off_pending.is_none());
        // a fresh one-time key each time; a provider key that is no key is refused
        let (p1, _) = instant_set_params(&s, &provider_pk, 2_000_000).unwrap(); let (p2, _) = instant_set_params(&s, &provider_pk, 2_000_000).unwrap();
        assert_ne!(p1["from"], p2["from"]); assert_ne!(p1["box"], p2["box"]);
        assert!(instant_set_params(&s, "zz", 1).is_err());
    }

}
