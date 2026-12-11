//! BOLT 12, STEP 2a — THIS WALLET'S OWN OFFER, PAID WHILE THE WALLET IS CLOSED ("BOLT-12 non-async").
//! docs/design/bolt12/step2a-r1.md, -r2.md, -r3.md (sections 3 and 5), -r4.md. Engine v409.
//! STEP 2b (engine v411, docs/design/bolt12/step2b-r2.md and -r3.md; DP 2026-12-09 11:40 "Go on 2b. All the way to the
//! end."): A PAYMENT ON THE CODE OPENS A NEW CHANNEL WHEN THE WALLET HAS NO ROOM FOR IT. The provider holds the payer's
//! payment, opens the channel and sends ITS OWN plain payment on the entry's hash, for the invoice's amount less its
//! opening fee. What this file adds for it: the wallet user's switch and fee limit and the helper's word (`RecvStore`),
//! the fee in the amount check (`decide`, `issued_for`), a payment noted without its entry's number (`Waiting.find`).
//!
//! S76, Wed 2026-12-09 — DP 00:05: "Go on the builds. and release it when done."; 02:22: "Go on next (Build 3). Get it
//! done."
//!
//! THE PARTS. The wallet makes an offer whose signing key is no node's key, and — ahead of time — a STOCK of entries:
//! a payment hash whose secret stays on this phone, with a ready-made hidden payment route `[provider → wallet]` for
//! that hash. The provider's offers helper answers each invoice request with an invoice on the next unused entry,
//! signed with the offer's key. The payment then arrives over the wallet's own route, held by the provider while the
//! wallet is closed, exactly as any other payment to it.
//!
//! This file holds what needs no wallet, no provider and no network to be tested:
//!   1. THE ENTRY'S NUMBER IN THE ROUTE (`entry_tag`, `entry_index`) — the wallet writes the number of an entry into
//!      the hidden route's own data for itself (the payment context's note field); it comes back with the payment, so
//!      the wallet knows which of its derived secrets the payment is for — also a wallet restored from its words.
//!   2. NO NUMBER TWICE (`next_index`) — a payment hash used twice lets a node that saw the first payment's secret take
//!      the second.
//!   3. THE AMOUNT CHECK (`decide`, `issued_for`) — the wallet is the payment's last node and did not make the invoice
//!      (the helper did, for the amount the payer asked). It takes a payment only when at least the invoice's amount
//!      arrived; the amount is read from the helper's record of what it issued.
//!   4. WHAT THE WALLET KEEPS (`RecvStore`) — encrypted at rest (tier2_wallet ENCRYPTED_KEYS). Not in the backup's
//!      list: a restored wallet gets its offer's text and its next number back from the helper, and derives the rest.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{LijError, LijResult};

/// The storage key of `RecvStore`.
pub const RECV_KEY: &str = "lij_offer_recv_v1";
/// Free entries the wallet keeps at the helper (round 1, D4 — a setting of this build).
pub const STOCK: u32 = 30;
/// The wallet hands more when fewer than this are free.
pub const TOP_UP_UNDER: u32 = 20;
/// The life of an entry: its payment secret's and its route's — 30 days.
pub const ENTRY_LIFE_SECS: u32 = 30 * 24 * 3600;
/// Routes for the ask in the offer (round 3, D10): `[provider]` and one `[channel node → provider]`.
pub const ROUTES_FOR_ASK: usize = 2;
/// How often the amount of a waiting payment is asked before the payment is sent back.
pub const TAKE_TRIES: u32 = 3;
/// v411: THE BLOCKS AN ENTRY'S ROUTE STATES FOR ITS LAST HOP — the figure this wallet's single use invoices state
/// (node.rs LIJ_INVOICE_FINAL_CLTV). The library's own figure for a hidden payment route is its least, 42, and its
/// rule for a payment that arrives is "more than 40 blocks ahead": a payment the provider held for a closed wallet
/// for more than a block or two then arrived too late, unless its payer had added blocks of its own (shown in the
/// library copy's lij_offer_jit_tests.rs, tests 3 and 4). With 144 stated a payment may be held 12 hours.
pub const FINAL_BLOCKS: u16 = 144;
/// v411 (D12, DP 2026-12-09 06:51 "Default s/b 10k sats."): the most a new channel's opening fee may take out of ONE
/// payment on this wallet's code, where the wallet user has set no limit of their own.
pub const FEE_LIMIT_DEFAULT_SATS: u64 = 10_000;
/// v411: a plain payment's hash is looked for among this many of the wallet's last entry numbers (a stock is 30).
pub const SEARCH_LAST: u64 = 512;
/// The most taken payments whose note is kept for RECENT.
const PAID_KEPT: usize = 300;

const TAG: &str = "lij1:";

/// Is a payment waiting for its amount check? Set by the event pass, read by the page's tick (one atomic read: the
/// tick costs nothing while nothing waits), settled again after each take.
static WAITS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn waits() -> bool { WAITS.load(std::sync::atomic::Ordering::SeqCst) }
pub fn set_waits(v: bool) { WAITS.store(v, std::sync::atomic::Ordering::SeqCst); }
/// v411: has the provider's helper said, since this start, what it holds for this wallet (its next entry number)?
/// Until it has, a wallet with no entry number of its own (one restored from its words) cannot say whether a plain
/// payment's hash is an entry's: the payment then waits for the helper's record instead of going back.
static HELPER_SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn helper_said() -> bool { HELPER_SAID.load(std::sync::atomic::Ordering::SeqCst) }
pub fn set_helper_said(v: bool) { HELPER_SAID.store(v, std::sync::atomic::Ordering::SeqCst); }
/// A waiting payment's record older than this is dropped when the next one is noted (a payment still pending is
/// handed over again by the library and noted again).
const WAITING_KEPT_SECS: u64 = 2 * 24 * 3600;

/// The entry's number as the route's own data carries it.
pub fn entry_tag(index: u64) -> String { format!("{TAG}{index}") }

/// The entry's number read back from a payment's context note. None for anything that is not exactly what
/// `entry_tag` writes (a payer's own note is never in this field of a route this wallet made: the wallet writes it).
pub fn entry_index(note: Option<&str>) -> Option<u64> {
    let digits = note?.strip_prefix(TAG)?;
    if digits.is_empty() || digits.len() > 20 || !digits.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let n: u64 = digits.parse().ok()?;
    if entry_tag(n) == note? { Some(n) } else { None }
}

/// THE NEXT ENTRY NUMBER. `own` is what this wallet kept (0 for none), `helper_next` what the helper kept for this
/// wallet (0 when it holds nothing: a new provider, or its record is lost). With a helper's number: the higher of the
/// two. Without: the unix time in seconds, or `own` when that is higher — a number above every number this wallet can
/// have handed anywhere before (a stock is 30 entries; numbers grow far slower than one a second).
pub fn next_index(own: u64, helper_next: u64, now_secs: u64) -> u64 {
    if helper_next == 0 { own.max(now_secs) } else { own.max(helper_next) }
}

/// What the helper issued for one entry: the invoice's amount and the payer's note.
/// v411: `jit_fee_msat` — the opening fee of the new channel the invoice was issued for (0: none); `index` — the
/// entry's number as the helper holds it (read for a payment noted without its number).
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Issued {
    pub amount_msat: u64, #[serde(default)] pub note: Option<String>, #[serde(default)] pub at: u64,
    #[serde(default, skip_serializing_if = "is_zero")] pub jit_fee_msat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub index: Option<u64>,
}
fn is_zero(n: &u64) -> bool { *n == 0 }
fn is_false(b: &bool) -> bool { !*b }

/// A payment that arrived on an entry and waits for its amount check.
/// v411: `plain` — it came as the provider's own plain payment (a new channel was opened for it): only such a payment
/// may be under the invoice's amount by the opening fee. `find` — its entry's number is not known yet (`index` is 0):
/// it is read from the helper's record.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Waiting {
    pub amount_msat: u64, pub index: u64, pub at: u64, #[serde(default)] pub tries: u32,
    #[serde(default, skip_serializing_if = "is_false")] pub plain: bool,
    #[serde(default, skip_serializing_if = "is_false")] pub find: bool,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct RecvStore {
    /// The offer's number (0 for a wallet's first; a "new code" would raise it).
    #[serde(default)] pub number: u32,
    /// The provider's node key (hex) the offer was made for; empty when there is no offer.
    #[serde(default)] pub provider: String,
    /// The offer's text; empty when there is none.
    #[serde(default)] pub offer: String,
    /// The next entry number this wallet would use (see `next_index`).
    #[serde(default)] pub next_index: u64,
    /// What the stock at the helper was made from (the channels with the provider and their forwarding figures).
    #[serde(default)] pub made_from: String,
    /// Payments waiting for their amount check, by payment hash (hex).
    #[serde(default)] pub waiting: BTreeMap<String, Waiting>,
    /// Payments taken, by payment hash (hex): the invoice's amount and the payer's note, for RECENT.
    #[serde(default)] pub paid: BTreeMap<String, Issued>,
    /// v410: does this wallet's provider answer a code for an amount and a memo (its helper's own word, read at every
    /// sync — lijox-offers 0.2.0 or higher)? False until a helper says so.
    #[serde(default)] pub codes: bool,
    /// v411: does this wallet's provider open a new channel for a payment on a code (its helper's word, read at every
    /// sync — lijox-offers 0.3.0 with adapter 0.151.0, and the provider's own new-channel setting)?
    #[serde(default, skip_serializing_if = "is_false")] pub jit: bool,
    /// v411: THE WALLET USER'S SWITCH "A payment to my multiple use invoice may open a new channel" — kept as its Off,
    /// so that a wallet that never touched it has it On (step2b-r2.md, the page).
    #[serde(default, skip_serializing_if = "is_false")] pub jit_off: bool,
    /// v411: the wallet user's limit for the opening fee, in sats (0: none set — `FEE_LIMIT_DEFAULT_SATS`).
    #[serde(default, skip_serializing_if = "is_zero")] pub fee_limit_sats: u64,
    /// v412 (BOLT 12 Step 3): does this wallet's provider take a static invoice (its helper's word, read at every
    /// sync — lijox-offers 0.4.0, and the provider's own setting)? False until a helper says so.
    #[serde(default, skip_serializing_if = "is_false")] pub async_offered: bool,
    /// v412: what the static invoice at the helper was made from (`static_made_from`), and when it was handed over.
    #[serde(default, skip_serializing_if = "String::is_empty")] pub static_made_from: String,
    #[serde(default, skip_serializing_if = "is_zero")] pub static_made_at: u64,
}

impl RecvStore {
    /// A payment arrived on entry `index`. True when it was not noted before.
    pub fn note_waiting(&mut self, hash_hex: &str, amount_msat: u64, index: u64, now_secs: u64) -> bool {
        if self.waiting.contains_key(hash_hex) { return false; }
        self.waiting.retain(|_, w| now_secs.saturating_sub(w.at) < WAITING_KEPT_SECS);
        self.waiting.insert(hash_hex.to_string(), Waiting { amount_msat, index, at: now_secs, tries: 0, plain: false, find: false });
        true
    }
    /// v411: THE PROVIDER'S OWN PLAIN PAYMENT arrived on an entry's hash — entry `index`, or None when the number is
    /// to be read from the helper's record. True when it was not noted before.
    pub fn note_waiting_plain(&mut self, hash_hex: &str, amount_msat: u64, index: Option<u64>, now_secs: u64) -> bool {
        if self.waiting.contains_key(hash_hex) { return false; }
        self.waiting.retain(|_, w| now_secs.saturating_sub(w.at) < WAITING_KEPT_SECS);
        self.waiting.insert(hash_hex.to_string(), Waiting { amount_msat, index: index.unwrap_or(0), at: now_secs, tries: 0, plain: true, find: index.is_none() });
        true
    }
    /// v411: may a payment on this wallet's code open a new channel — the provider offers it and the wallet user's
    /// switch is On?
    pub fn jit_open(&self) -> bool { self.jit && !self.jit_off }
    /// v411: the wallet user's limit for the opening fee, in msat.
    pub fn fee_limit_msat(&self) -> u64 { (if self.fee_limit_sats == 0 { FEE_LIMIT_DEFAULT_SATS } else { self.fee_limit_sats }).saturating_mul(1000) }
    /// v411: the most an opening fee may take out of a payment NOW: the limit while the switch is On, nothing while
    /// it is Off.
    pub fn fee_allowed_msat(&self) -> u64 { if self.jit_off { 0 } else { self.fee_limit_msat() } }
    /// v411: the first and one past the last of the entry numbers a plain payment's hash is looked for among — the
    /// wallet's last `SEARCH_LAST`. Empty for a wallet that has no number yet.
    pub fn search_range(&self) -> (u64, u64) { (self.next_index.saturating_sub(SEARCH_LAST), self.next_index) }
    /// v414 (DP 2026-12-10 16:19 "Yes on both"): THE PAYER'S NOTE OF A PAYMENT THAT CAME ON THIS WALLET'S STATIC INVOICE.
    /// Such a payment has no record from the provider's helper (the helper issued nothing for it): its payer's own
    /// request rode inside the payment, and the note is in that request. Called AFTER the payment has been taken; it
    /// decides nothing about the payment. A record is written only when all hold: the note is not one of this
    /// wallet's own entry tags (`entry_index`), it is not blank, and NO record exists for the hash (a record written
    /// by `taken` is never written over). The note is kept as the helper's is: its first 280 letters. true: written.
    pub fn note_async(&mut self, hash_hex: &str, amount_msat: u64, note: Option<&str>, now_secs: u64) -> bool {
        let Some(text) = note else { return false };
        if entry_index(Some(text)).is_some() { return false; }
        let kept: String = text.chars().take(280).collect();
        if kept.trim().is_empty() || self.paid.contains_key(hash_hex) { return false; }
        self.taken(hash_hex, Issued { amount_msat, note: Some(kept), at: now_secs, jit_fee_msat: 0, index: None });
        true
    }
    /// The payment was taken: it waits no more; what was issued for it is kept for RECENT (the oldest go first).
    pub fn taken(&mut self, hash_hex: &str, issued: Issued) {
        self.waiting.remove(hash_hex);
        self.paid.insert(hash_hex.to_string(), issued);
        while self.paid.len() > PAID_KEPT {
            let oldest = self.paid.iter().min_by_key(|(_, i)| i.at).map(|(k, _)| k.clone());
            match oldest { Some(k) => { self.paid.remove(&k); } None => break }
        }
    }
}

pub fn load(storage: &dyn crate::storage::LijStorage) -> LijResult<RecvStore> {
    match storage.get(RECV_KEY)? {
        Some(b) => serde_json::from_slice(&b).map_err(|e| LijError::Storage(format!("the offer's records parse: {e}"))),
        None => Ok(RecvStore::default()),
    }
}

pub fn save(storage: &dyn crate::storage::LijStorage, s: &RecvStore) -> LijResult<()> {
    let b = serde_json::to_vec(s).map_err(|e| LijError::Storage(format!("the offer's records serialize: {e}")))?;
    storage.set(RECV_KEY, &b)
}

/// What to do with a waiting payment.
#[derive(Debug, PartialEq, Clone)]
pub enum Decision {
    /// At least the invoice's amount arrived.
    Take(Issued),
    /// The invoice's amount is not known yet: ask the helper again.
    AskAgain,
    /// The payment goes back to its payer, and why.
    SendBack(&'static str),
}

/// THE AMOUNT CHECK. `issued`: the helper's record for this payment's hash, when it was read. `last`: nothing more
/// will be asked for this payment.
/// v411 — `fee_allowed_msat`: the most a new channel's opening fee may take out of this payment (the wallet user's
/// limit; 0 while their switch is Off). ONLY THE PROVIDER'S OWN PLAIN PAYMENT (`waiting.plain`) MAY BE UNDER THE
/// INVOICE'S AMOUNT, by the fee the helper's record states, and only when that fee is within the limit. A payment
/// that came over the wallet's own route is taken only whole, whatever the record says.
pub fn decide(waiting: &Waiting, issued: Option<&Issued>, last: bool, fee_allowed_msat: u64) -> Decision {
    match issued {
        Some(i) if i.amount_msat == 0 => Decision::SendBack("the invoice's record names no amount"),
        Some(i) => {
            let fee = if waiting.plain { i.jit_fee_msat } else { 0 };
            if fee > fee_allowed_msat { Decision::SendBack("the opening fee is above this wallet's limit") }
            else if waiting.amount_msat.saturating_add(fee) >= i.amount_msat { Decision::Take(i.clone()) }
            else { Decision::SendBack("less than the invoice's amount arrived") }
        }
        None if last => Decision::SendBack("no invoice is known for this payment"),
        None => Decision::AskAgain,
    }
}

/// The helper's record for `hash_hex` out of the body of `lijox.offer_issued` —
/// `{"ok":true,"issued":[{"hash","amount_msat","payer_note","at","jit_fee_msat","index",…}]}`. When several records
/// carry the hash, the one that asks the MOST TO ARRIVE counts — its amount less its opening fee (the wallet never
/// takes less than any invoice issued on that hash asked for).
pub fn issued_for(body_json: &str, hash_hex: &str) -> Option<Issued> {
    let v: serde_json::Value = serde_json::from_str(body_json).ok()?;
    let want = hash_hex.to_ascii_lowercase();
    v.get("issued")?.as_array()?.iter()
        .filter(|r| r.get("hash").and_then(|h| h.as_str()).map(|h| h.eq_ignore_ascii_case(&want)).unwrap_or(false))
        .filter_map(|r| Some(Issued {
            amount_msat: r.get("amount_msat")?.as_u64()?,
            note: r.get("payer_note").and_then(|n| n.as_str()).map(|n| n.chars().take(280).collect::<String>()).filter(|n| !n.trim().is_empty()),
            at: r.get("at").and_then(|a| a.as_u64()).unwrap_or(0),
            jit_fee_msat: r.get("jit_fee_msat").and_then(|a| a.as_u64()).unwrap_or(0),
            index: r.get("index").and_then(|a| a.as_u64()),
        }))
        .max_by_key(|i| (i.amount_msat.saturating_sub(i.jit_fee_msat), i.amount_msat))
}

/// THE OFFER: signed by `signing` (a key derived for it — no node's key), no amount, no description; one route for
/// the ask per secret: the first is `[provider]`, each next is `[via → provider]`. Every route ends AT THE PROVIDER in
/// the form its LND reads (the library copy's `BlindedMessagePath::lij_ending_at`, step2a-r2.md finding A). The chain
/// is named only off mainnet.
pub fn build_offer(
    signing: bitcoin::secp256k1::PublicKey, provider: bitcoin::secp256k1::PublicKey, vias: &[bitcoin::secp256k1::PublicKey],
    path_id: &[u8], secrets: &[bitcoin::secp256k1::SecretKey], network: bitcoin::Network,
) -> Result<lightning::offers::offer::Offer, String> {
    use lightning::blinded_path::message::BlindedMessagePath;
    if secrets.len() != 1 + vias.len() { return Err("one secret is needed for each route".into()); }
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut b = lightning::offers::offer::OfferBuilder::new(signing);
    if network != bitcoin::Network::Bitcoin { b = b.chain(network); }
    b = b.path(BlindedMessagePath::lij_ending_at(&[], provider, path_id, &secrets[0], &secp));
    for (via, secret) in vias.iter().zip(&secrets[1..]) { b = b.path(BlindedMessagePath::lij_ending_at(&[*via], provider, path_id, secret, &secp)); }
    b.build().map_err(|e| format!("the offer could not be built: {e:?}"))
}

// ── v412 (BOLT 12 Step 3 — docs/design/bolt12/step3-r3.md section 2, step3-r5.md): THE STATIC INVOICE ───────────
//
// A wallet makes ONE static invoice for its first code ahead of time, signs it with the code's own key (way 2: the
// key of Step 2a stays), and hands it to its provider's helper. While the wallet is closed and has room, the helper
// hands it to a payer; the payer's side then holds the payment and sends "a payment is waiting" on one of the
// invoice's message routes. Those routes END AT THE PROVIDER'S NODE, as the code's own routes do, and the helper
// knows whose message it is by THE PATH KEY the message arrives with there. The wallet hands those path keys over
// with the invoice.

/// A static invoice is good for 30 days; the wallet makes it again when it is a day old, or when what it was made
/// from changed (`static_made_from`), or when the helper no longer holds one with two days of life left.
pub const STATIC_LIFE_SECS: u32 = 30 * 24 * 3600;
pub const STATIC_REMAKE_SECS: u64 = 24 * 3600;
const STATIC_LEAST_LEFT_SECS: u64 = 2 * 24 * 3600;
/// `offer_key(number, STATIC_ROUTE_WHAT + r)` is the secret of the r-th route for "a payment is waiting" (the code's
/// own routes use 1 + r). The secrets are the same at every making, so a wallet's path keys do not change while its
/// provider and that provider's channel node stay: a payer that holds an earlier static invoice is still known.
pub const STATIC_ROUTE_WHAT: u32 = 16;

/// THE ROUTES FOR "A PAYMENT IS WAITING", each with the path key it arrives with at the provider: `[provider]`, and
/// `[channel node → provider]` for each node in `vias`. `secrets[r]` is route r's one secret.
pub fn waiting_routes(
    provider: bitcoin::secp256k1::PublicKey, vias: &[bitcoin::secp256k1::PublicKey], path_id: &[u8], secrets: &[bitcoin::secp256k1::SecretKey],
) -> Result<Vec<(lightning::blinded_path::message::BlindedMessagePath, bitcoin::secp256k1::PublicKey)>, String> {
    use lightning::blinded_path::message::BlindedMessagePath;
    if secrets.len() != 1 + vias.len() { return Err("one secret is needed for each route".into()); }
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut out = Vec::with_capacity(secrets.len());
    let key_at = |via: &[bitcoin::secp256k1::PublicKey], secret: &bitcoin::secp256k1::SecretKey| BlindedMessagePath::lij_path_key_at_last(via, secret, &secp).map_err(|_| "a route's path key could not be worked out".to_string());
    out.push((BlindedMessagePath::lij_ending_at(&[], provider, path_id, &secrets[0], &secp), key_at(&[], &secrets[0])?));
    for (via, secret) in vias.iter().zip(&secrets[1..]) {
        out.push((BlindedMessagePath::lij_ending_at(&[*via], provider, path_id, secret, &secp), key_at(&[*via], secret)?));
    }
    Ok(out)
}

/// What a static invoice is made from: what the stock is made from (the provider, its usable channels with this
/// wallet and their forwarding figures) and the channel nodes its message routes go through.
pub fn static_made_from(stock_made_from: &str, vias: &[bitcoin::secp256k1::PublicKey]) -> String {
    format!("{}|{}|s1", stock_made_from, vias.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(","))
}

/// Is a new static invoice due? `helper_until`: the end of the one the helper holds for this wallet (0: none).
pub fn static_due(s: &RecvStore, made_from_now: &str, helper_until: u64, now_secs: u64) -> bool {
    s.static_made_from.is_empty() || s.static_made_from != made_from_now
        || now_secs.saturating_sub(s.static_made_at) >= STATIC_REMAKE_SECS
        || helper_until < now_secs.saturating_add(STATIC_LEAST_LEFT_SECS)
}

// ── v410 (docs/design/bolt12/step2a-r6.md): THIS WALLET'S CODES FOR AN AMOUNT AND A MEMO ─────────────────────────
//
// A wallet makes any number of codes and its provider keeps no list of them. Each carries, in its metadata record,
// one byte (the scheme) and a CHECK VALUE over all its other records, made with a key that comes from the code's
// private signing key — which the provider's helper holds since the wallet's first code was registered. The helper
// computes the value again from the records a request carries (offers-core `code_check`). THE COMPUTATION HERE AND
// IN offers-core (`code_make`) MUST GIVE THE SAME BYTES: the test below holds this one against a code the core made.

/// The scheme's byte in front of the check value.
pub const CODE_CHECK_SCHEME: u8 = 1;
/// The description of a code with an amount and no memo (the words a single use invoice gets).
pub const CODE_NO_MEMO: &str = "Lightning in a Jar";

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
    let mut e = HmacEngine::<sha256::Hash>::new(key);
    e.input(msg);
    Hmac::<sha256::Hash>::from_engine(e).to_byte_array()
}

/// The check value of a code signed for by `secret` whose records, WITHOUT its metadata record, are `records`.
pub fn code_check_value(secret: &bitcoin::secp256k1::SecretKey, records: &[u8]) -> [u8; 32] {
    hmac_sha256(&hmac_sha256(&secret.secret_bytes(), b"LiJ-Offer-check-v1"), records)
}

/// This wallet's code for `amount_msat` (0: the payer chooses) and `description` (may be empty when there is no
/// amount): signed for by `secret`'s key — the key of the wallet's first code — and asked over the first code's
/// routes. The same inputs give the same code: nothing in it is random.
pub fn build_code(
    secret: &bitcoin::secp256k1::SecretKey, first: &lightning::offers::offer::Offer, amount_msat: u64, description: &str, network: bitcoin::Network,
) -> Result<lightning::offers::offer::Offer, String> {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let signing = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, secret);
    if first.issuer_signing_pubkey() != Some(signing) { return Err("the private key is not the first code's".into()); }
    if amount_msat > 0 && description.is_empty() { return Err("a code with an amount needs a description".into()); }
    let make = |metadata: Option<Vec<u8>>| -> Result<lightning::offers::offer::Offer, String> {
        let mut b = lightning::offers::offer::OfferBuilder::new(signing);
        if let Some(m) = metadata { b = b.metadata(m).map_err(|e| format!("the code could not be built: {e:?}"))?; }
        if network != bitcoin::Network::Bitcoin { b = b.chain(network); }
        if amount_msat > 0 { b = b.amount_msats(amount_msat); }
        if !description.is_empty() { b = b.description(description.to_string()); }
        for p in first.paths() { b = b.path(p.clone()); }
        b.build().map_err(|e| format!("the code could not be built: {e:?}"))
    };
    let plain = make(None)?;
    let mut metadata = vec![CODE_CHECK_SCHEME];
    metadata.extend_from_slice(&code_check_value(secret, plain.as_ref()));
    make(Some(metadata))
}

/// What a stock was made from, as one line: the provider, then each channel's number for incoming payments with the
/// provider's forwarding figures for it (base msat, parts per million, block delta), sorted. A stock is made again
/// when this line changes.
/// v411: the line ends with the form its entries have — `v2`: the routes state `FINAL_BLOCKS` for the last hop and
/// each entry carries its payment address value. A stock made by v409 or v410 (no such ending) is therefore made
/// again once.
pub fn made_from(provider_hex: &str, channels: &[(u64, u32, u32, u16)]) -> String {
    let mut parts: Vec<String> = channels.iter().map(|(scid, base, ppm, delta)| format!("{scid}:{base}:{ppm}:{delta}")).collect();
    parts.sort();
    format!("{}|{}|v2", provider_hex.to_ascii_lowercase(), parts.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v412_the_routes_for_a_payment_is_waiting_and_when_a_static_invoice_is_due() {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let key = |b: u8| SecretKey::from_slice(&[b; 32]).unwrap();
        let pk = |b: u8| PublicKey::from_secret_key(&secp, &key(b));
        let (provider, via) = (pk(0x22), pk(0x11));
        // one route straight to the provider: its path key there is its first path key, the public key of its secret
        let one = waiting_routes(provider, &[], &[7u8; 16], &[key(0x31)]).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!((one[0].1, one[0].0.blinding_point()), (pk(0x31), pk(0x31)));
        assert_eq!(one[0].0.blinded_hops().len(), 1);
        // two routes: the second goes through the channel node, and its path key at the provider is another key than
        // its first path key (the channel node moves it on)
        let two = waiting_routes(provider, &[via], &[7u8; 16], &[key(0x31), key(0x32)]).unwrap();
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].1, one[0].1, "the same secret gives the same route and the same path key at every making");
        assert_eq!((two[1].0.blinding_point(), two[1].0.blinded_hops().len()), (pk(0x32), 2));
        assert_ne!(two[1].1, pk(0x32));
        assert_ne!(two[1].1, two[0].1);
        assert!(waiting_routes(provider, &[via], &[7u8; 16], &[key(0x31)]).is_err(), "a secret for each route");
        // when one is due
        let from = static_made_from("02ab|700:0:1000:80|v2", &[via]);
        assert_ne!(from, static_made_from("02ab|700:0:1000:80|v2", &[]));
        let mut s = RecvStore::default();
        let now = 1_800_000_000u64;
        assert!(static_due(&s, &from, now + 29 * 86400, now), "never made");
        s.static_made_from = from.clone(); s.static_made_at = now;
        assert!(!static_due(&s, &from, now + 30 * 86400, now + 3600), "made an hour ago from the same, the helper holds it");
        assert!(static_due(&s, &from, now + 30 * 86400, now + 86400), "a day old");
        assert!(static_due(&s, &static_made_from("02ab|701:0:1000:80|v2", &[via]), now + 30 * 86400, now + 3600), "the channel changed");
        assert!(static_due(&s, &from, 0, now + 3600), "the helper holds none");
        assert!(static_due(&s, &from, now + 86400, now + 3600), "the helper's has under two days left");
        // the three new fields are not written while they are empty (a wallet before v412 reads its record back the same)
        let text = serde_json::to_string(&RecvStore::default()).unwrap();
        assert!(!text.contains("static_made") && !text.contains("async_offered"), "{text}");
    }

    #[test]
    fn the_entrys_number_is_read_back_only_from_what_the_wallet_wrote() {
        for n in [0u64, 7, 1_796_800_000, u64::MAX] { assert_eq!(entry_index(Some(&entry_tag(n))), Some(n)); }
        assert_eq!(entry_tag(42), "lij1:42");
        for bad in ["", "lij1:", "lij1:-1", "lij1:+1", "lij1:01", "lij1: 1", "lij1:1 ", "LIJ1:1", "lij2:1", "thanks", "lij1:18446744073709551616", "lij1:1x"] {
            assert_eq!(entry_index(Some(bad)), None, "{bad:?}");
        }
        assert_eq!(entry_index(None), None);
    }

    #[test]
    fn no_number_is_used_twice() {
        // a helper that holds a number for this wallet: the higher of the two
        assert_eq!(next_index(100, 130, 1_796_800_000), 130);
        assert_eq!(next_index(160, 130, 1_796_800_000), 160);
        // a helper that holds nothing (a new provider, a lost record, a wallet's first stock): the time, above all before
        assert_eq!(next_index(0, 0, 1_796_800_000), 1_796_800_000);
        assert_eq!(next_index(160, 0, 1_796_800_000), 1_796_800_000);
        // a wallet whose own number is already above the clock keeps it
        assert_eq!(next_index(1_796_800_030, 0, 1_796_800_000), 1_796_800_030);
        // a wallet restored from an older backup: its own number is behind, the helper's counts
        assert_eq!(next_index(1_796_800_030, 1_796_800_090, 1_796_900_000), 1_796_800_090);
    }

    #[test]
    fn a_payment_is_taken_only_when_at_least_the_invoices_amount_arrived() {
        let w = |amount_msat| Waiting { amount_msat, index: 5, at: 10, tries: 0, ..Default::default() };
        let i = |amount_msat| Issued { amount_msat, note: Some("thanks".into()), at: 9, ..Default::default() };
        // the fee limit plays no part for a payment over the wallet's own route: with 0 allowed and with 10,000 sats
        for allowed in [0u64, 10_000_000] {
            assert_eq!(decide(&w(100_000), Some(&i(100_000)), false, allowed), Decision::Take(i(100_000)));
            assert_eq!(decide(&w(100_001), Some(&i(100_000)), false, allowed), Decision::Take(i(100_000)), "more than asked is taken");
            assert_eq!(decide(&w(1_000), Some(&i(100_000_000)), false, allowed), Decision::SendBack("less than the invoice's amount arrived"), "1 sat on an invoice for 100,000");
            assert_eq!(decide(&w(99_999), Some(&i(100_000)), true, allowed), Decision::SendBack("less than the invoice's amount arrived"));
            assert_eq!(decide(&w(5), Some(&i(0)), false, allowed), Decision::SendBack("the invoice's record names no amount"));
            assert_eq!(decide(&w(100_000), None, false, allowed), Decision::AskAgain);
            assert_eq!(decide(&w(100_000), None, true, allowed), Decision::SendBack("no invoice is known for this payment"));
        }
    }

    /// v411 (step2b-r2.md section 2): the opening fee comes out of what the payer sent.
    #[test]
    fn the_providers_own_payment_may_be_under_the_invoices_amount_by_the_opening_fee_within_the_limit() {
        let plain = |amount_msat| Waiting { amount_msat, index: 5, at: 10, plain: true, ..Default::default() };
        let route = |amount_msat| Waiting { amount_msat, index: 5, at: 10, ..Default::default() };
        let i = |amount_msat, jit_fee_msat| Issued { amount_msat, jit_fee_msat, at: 9, ..Default::default() };
        let limit = 10_000_000;   // 10,000 sats
        // an invoice for 50,000 sats, an opening fee of 1,000 sats: 49,000 arrive and are taken
        assert_eq!(decide(&plain(49_000_000), Some(&i(50_000_000, 1_000_000)), false, limit), Decision::Take(i(50_000_000, 1_000_000)));
        assert_eq!(decide(&plain(50_000_000), Some(&i(50_000_000, 1_000_000)), false, limit), Decision::Take(i(50_000_000, 1_000_000)), "more than the invoice less its fee");
        // one msat under the invoice less its fee goes back
        assert_eq!(decide(&plain(48_999_999), Some(&i(50_000_000, 1_000_000)), false, limit), Decision::SendBack("less than the invoice's amount arrived"));
        // a fee above the wallet user's limit goes back, whatever arrived
        assert_eq!(decide(&plain(39_999_999), Some(&i(50_000_000, 10_000_001)), false, limit), Decision::SendBack("the opening fee is above this wallet's limit"));
        assert_eq!(decide(&plain(50_000_000), Some(&i(50_000_000, 10_000_001)), false, limit), Decision::SendBack("the opening fee is above this wallet's limit"));
        assert_eq!(decide(&plain(40_000_000), Some(&i(50_000_000, 10_000_000)), false, limit), Decision::Take(i(50_000_000, 10_000_000)), "a fee at the limit");
        // the switch Off (nothing allowed): a record that states a fee is refused; one that states none is taken whole
        assert_eq!(decide(&plain(49_000_000), Some(&i(50_000_000, 1_000_000)), false, 0), Decision::SendBack("the opening fee is above this wallet's limit"));
        assert_eq!(decide(&plain(50_000_000), Some(&i(50_000_000, 0)), false, 0), Decision::Take(i(50_000_000, 0)));
        // A PAYMENT OVER THE WALLET'S OWN ROUTE IS NEVER TAKEN SHORT, even when the record states a fee
        assert_eq!(decide(&route(49_000_000), Some(&i(50_000_000, 1_000_000)), false, limit), Decision::SendBack("less than the invoice's amount arrived"));
        assert_eq!(decide(&route(50_000_000), Some(&i(50_000_000, 1_000_000)), false, limit), Decision::Take(i(50_000_000, 1_000_000)));
        // a fee as large as the amount, or larger: nothing need arrive by the record — but it is above any sane
        // limit, and a record of 0 amount is refused before
        assert_eq!(decide(&plain(0), Some(&i(5_000_000, 5_000_000)), false, limit), Decision::Take(i(5_000_000, 5_000_000)));
        assert_eq!(decide(&plain(u64::MAX), Some(&i(5_000_000, u64::MAX)), false, limit), Decision::SendBack("the opening fee is above this wallet's limit"));
    }

    #[test]
    fn the_wallet_users_switch_and_limit() {
        let mut s = RecvStore::default();
        assert!(!s.jit_open(), "nothing until the provider's helper says it offers it");
        s.jit = true;
        assert!(s.jit_open(), "the switch is On for a wallet that never touched it");
        assert_eq!((s.fee_limit_msat(), s.fee_allowed_msat()), (10_000_000, 10_000_000), "10,000 sats where none is set");
        s.fee_limit_sats = 2_500;
        assert_eq!((s.fee_limit_msat(), s.fee_allowed_msat()), (2_500_000, 2_500_000));
        s.jit_off = true;
        assert!(!s.jit_open());
        assert_eq!((s.fee_limit_msat(), s.fee_allowed_msat()), (2_500_000, 0), "Off: no fee may come out of a payment");
        // the entry numbers a plain payment's hash is looked for among
        assert_eq!(s.search_range(), (0, 0), "a wallet with no number has none to look among");
        s.next_index = 100; assert_eq!(s.search_range(), (0, 100));
        s.next_index = 1_796_800_030; assert_eq!(s.search_range(), (1_796_800_030 - SEARCH_LAST, 1_796_800_030));
        // a record written by v410 reads as: the provider's word not known, the switch On, no limit set
        let old: RecvStore = serde_json::from_str(r#"{"offer":"lno1x","codes":true}"#).unwrap();
        assert_eq!((old.jit, old.jit_off, old.fee_limit_sats), (false, false, 0));
        // and what v411 writes for a wallet that set nothing has no new field in it (a v410 engine reads it unchanged)
        let plain = serde_json::to_string(&RecvStore { offer: "lno1x".into(), ..Default::default() }).unwrap();
        assert!(!plain.contains("jit") && !plain.contains("fee_limit"), "{plain}");
    }

    #[test]
    fn the_helpers_record_is_read_for_the_hash_and_the_highest_amount_counts() {
        let h = "ab".repeat(32);
        let body = serde_json::json!({ "ok": true, "issued": [
            { "hash": "cd".repeat(32), "amount_msat": 9, "payer_note": "other", "at": 1 },
            { "hash": h, "amount_msat": 250_000, "payer_note": "two flat whites", "at": 20, "payer": "02aa", "quantity": null },
            { "hash": h.to_uppercase(), "amount_msat": 300_000, "payer_note": null, "at": 21 },
        ] }).to_string();
        assert_eq!(issued_for(&body, &h), Some(Issued { amount_msat: 300_000, note: None, at: 21, ..Default::default() }));
        assert_eq!(issued_for(&body, &"cd".repeat(32)).unwrap().note.as_deref(), Some("other"));
        assert_eq!(issued_for(&body, &"ef".repeat(32)), None);
        assert_eq!(issued_for("not json", &h), None);
        assert_eq!(issued_for(r#"{"ok":false,"error":"offers_helper_down"}"#, &h), None);
        let long = serde_json::json!({ "issued": [{ "hash": h, "amount_msat": 1, "payer_note": "x".repeat(900) }] }).to_string();
        assert_eq!(issued_for(&long, &h).unwrap().note.unwrap().len(), 280);
        let blank = serde_json::json!({ "issued": [{ "hash": h, "amount_msat": 1, "payer_note": "   " }] }).to_string();
        assert_eq!(issued_for(&blank, &h).unwrap().note, None);
        // v411: the opening fee and the entry's number are read; of several records the one that asks the most to arrive counts
        let jit = serde_json::json!({ "issued": [
            { "hash": h, "amount_msat": 50_000_000u64, "jit_fee_msat": 1_000_000, "index": 1_796_800_007u64, "at": 30 },
            { "hash": h, "amount_msat": 49_500_000u64, "at": 31 },
            { "hash": h, "amount_msat": 60_000_000u64, "jit_fee_msat": 20_000_000, "at": 32 },
        ] }).to_string();
        assert_eq!(issued_for(&jit, &h), Some(Issued { amount_msat: 49_500_000, note: None, at: 31, jit_fee_msat: 0, index: None }), "49,500 whole is more to arrive than 50,000 less 1,000 and than 60,000 less 20,000");
        let one = serde_json::json!({ "issued": [{ "hash": h, "amount_msat": 50_000_000u64, "jit_fee_msat": 1_000_000, "index": 1_796_800_007u64, "at": 30 }] }).to_string();
        assert_eq!(issued_for(&one, &h), Some(Issued { amount_msat: 50_000_000, note: None, at: 30, jit_fee_msat: 1_000_000, index: Some(1_796_800_007) }));
        let bad = serde_json::json!({ "issued": [{ "hash": h, "amount_msat": 5, "jit_fee_msat": "x", "index": -1 }] }).to_string();
        assert_eq!(issued_for(&bad, &h), Some(Issued { amount_msat: 5, ..Default::default() }), "figures that are no whole numbers read as none");
    }

    #[test]
    fn v414_the_payers_note_of_a_payment_on_a_static_invoice_is_kept_once_and_never_over_a_record() {
        let mut s = RecvStore::default();
        // no note, a blank one, one of this wallet's own entry tags: nothing is written
        assert!(!s.note_async("aa", 21_000, None, 100));
        assert!(!s.note_async("aa", 21_000, Some("   "), 100));
        assert!(!s.note_async("aa", 21_000, Some(&entry_tag(7)), 100), "an entry's tag is no note");
        assert!(s.paid.is_empty());
        // a note: written, with the amount that arrived, no opening fee, no entry
        assert!(s.note_async("aa", 21_000, Some("two flat whites"), 100));
        assert_eq!(s.paid["aa"], Issued { amount_msat: 21_000, note: Some("two flat whites".into()), at: 100, jit_fee_msat: 0, index: None });
        // a second call for the same payment, with another text: the record stands
        assert!(!s.note_async("aa", 99, Some("something else"), 101));
        assert_eq!(s.paid["aa"].note.as_deref(), Some("two flat whites"));
        // a record the helper's invoice gave (written by `taken`) is never written over
        s.taken("bb", Issued { amount_msat: 5_000, note: Some("from the helper".into()), at: 50, jit_fee_msat: 1_000, index: Some(3) });
        assert!(!s.note_async("bb", 5_000, Some("from the payment"), 102));
        assert_eq!((s.paid["bb"].note.as_deref(), s.paid["bb"].jit_fee_msat, s.paid["bb"].index), (Some("from the helper"), 1_000, Some(3)));
        // a long note: its first 280 letters, whole letters
        let long = "é".repeat(900);
        assert!(s.note_async("cc", 1, Some(&long), 103));
        assert_eq!(s.paid["cc"].note.as_ref().unwrap().chars().count(), 280);
        // a waiting payment of another hash is not touched
        assert!(s.note_waiting("dd", 5_000, 3, 100) && s.note_async("ee", 1, Some("n"), 104) && s.waiting.contains_key("dd"));
    }

    #[test]
    fn the_records_keep_a_waiting_payment_once_and_the_newest_taken_ones() {
        let mut s = RecvStore::default();
        assert!(s.note_waiting("aa", 5_000, 3, 100));
        assert!(!s.note_waiting("aa", 6_000, 3, 101), "the same payment noted once");
        assert!(s.note_waiting("old", 1, 4, 50) && s.note_waiting("new", 1, 5, 50 + WAITING_KEPT_SECS + 60) && !s.waiting.contains_key("old") && !s.waiting.contains_key("aa"), "a record two days old goes when the next payment is noted");
        s.waiting.clear(); assert!(s.note_waiting("aa", 5_000, 3, 100));
        assert_eq!(s.waiting["aa"].amount_msat, 5_000);
        assert!(!s.waiting["aa"].plain && !s.waiting["aa"].find);
        // v411: the provider's own plain payment — with its entry's number, and without (to be read from the helper)
        assert!(s.note_waiting_plain("bb", 7_000, Some(9), 100) && !s.note_waiting_plain("bb", 7_000, Some(9), 101) && !s.note_waiting("bb", 7_000, 9, 101), "noted once, whichever way it came");
        assert_eq!((s.waiting["bb"].index, s.waiting["bb"].plain, s.waiting["bb"].find), (9, true, false));
        assert!(s.note_waiting_plain("cc", 8_000, None, 100));
        assert_eq!((s.waiting["cc"].index, s.waiting["cc"].plain, s.waiting["cc"].find), (0, true, true));
        s.waiting.remove("bb"); s.waiting.remove("cc");
        s.taken("aa", Issued { amount_msat: 5_000, note: Some("n".into()), at: 100, ..Default::default() });
        assert!(s.waiting.is_empty() && s.paid["aa"].note.as_deref() == Some("n"));
        for k in 0..(PAID_KEPT as u64 + 5) { s.taken(&format!("h{k}"), Issued { amount_msat: 1, note: None, at: 200 + k, ..Default::default() }); }
        assert_eq!(s.paid.len(), PAID_KEPT);
        assert!(!s.paid.contains_key("aa") && s.paid.contains_key(&format!("h{}", PAID_KEPT + 4)), "the oldest went first");
        // what is kept reads back as it was written; an older, shorter record still loads
        let back: RecvStore = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        let old: RecvStore = serde_json::from_str(r#"{"offer":"lno1x"}"#).unwrap();
        assert_eq!((old.offer.as_str(), old.next_index, old.waiting.len()), ("lno1x", 0, 0));
    }

    #[test]
    fn the_offer_has_its_own_key_two_routes_that_end_at_the_provider_and_no_amount() {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        use lightning::blinded_path::IntroductionNode;
        let secp = Secp256k1::new();
        let sk = |b: u8| SecretKey::from_slice(&[b; 32]).unwrap();
        let pk = |b: u8| PublicKey::from_secret_key(&secp, &sk(b));
        let (signing, provider, via) = (pk(7), pk(0x21), pk(0x31));
        let offer = build_offer(signing, provider, &[via], &[9u8; 16], &[sk(0x41), sk(0x42)], bitcoin::Network::Bitcoin).unwrap();
        let firsts: Vec<PublicKey> = offer.paths().iter().map(|p| match p.introduction_node() { IntroductionNode::NodeId(n) => *n, _ => panic!("a first node by channel number") }).collect();
        assert_eq!(firsts, vec![provider, via], "[provider], then [channel node → provider]");
        assert_eq!(offer.paths().iter().map(|p| p.blinded_hops().len()).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(offer.issuer_signing_pubkey(), Some(signing));
        assert!(offer.amount().is_none() && offer.description().is_none() && offer.absolute_expiry().is_none());
        // the same inputs give the same text (a wallet's offer does not change from one start to the next)
        let text = offer.to_string();
        assert_eq!(text, build_offer(signing, provider, &[via], &[9u8; 16], &[sk(0x41), sk(0x42)], bitcoin::Network::Bitcoin).unwrap().to_string());
        assert!(text.len() > 600 && text.len() < 680, "about 640 letters with two routes: {}", text.len());
        // the wallet's own reader of an offer (the payer's side) takes it: payable, both first nodes named
        let facts = crate::offers::read_offer(&text, bitcoin::Network::Bitcoin, 1_800_000_000);
        assert!(facts.payable, "{:?}", facts.why_not);
        assert_eq!(facts.first_nodes, vec![provider.to_string(), via.to_string()]);
        // with no channel node of the provider's known: the one route
        let one = build_offer(signing, provider, &[], &[9u8; 16], &[sk(0x41)], bitcoin::Network::Bitcoin).unwrap();
        assert_eq!(one.paths().len(), 1);
        assert!(build_offer(signing, provider, &[via], &[9u8; 16], &[sk(0x41)], bitcoin::Network::Bitcoin).is_err(), "a route without its secret");
        // off mainnet the chain is named, and a mainnet wallet's reader refuses it
        let signet = build_offer(signing, provider, &[], &[9u8; 16], &[sk(0x41)], bitcoin::Network::Signet).unwrap().to_string();
        assert!(!crate::offers::read_offer(&signet, bitcoin::Network::Bitcoin, 1_800_000_000).payable);
        assert!(crate::offers::read_offer(&signet, bitcoin::Network::Signet, 1_800_000_000).payable);
    }

    #[test]
    fn a_stock_is_made_again_when_what_it_was_made_from_changes() {
        let a = made_from("02AB", &[(700, 0, 1000, 80), (500, 1000, 2500, 144)]);
        assert_eq!(a, "02ab|500:1000:2500:144,700:0:1000:80|v2");
        assert_eq!(a, made_from("02ab", &[(500, 1000, 2500, 144), (700, 0, 1000, 80)]), "the order of the channels does not matter");
        assert_ne!(a, made_from("02ab", &[(500, 1000, 2600, 144), (700, 0, 1000, 80)]), "a fee figure moved");
        assert_ne!(a, made_from("02ab", &[(700, 0, 1000, 80)]), "a channel is gone");
        assert_ne!(a, made_from("03ab", &[(500, 1000, 2500, 144), (700, 0, 1000, 80)]), "another provider");
        // v411: a stock made by v409 or v410 was noted without the ending — it is made again once
        assert_ne!(a, "02ab|500:1000:2500:144,700:0:1000:80");
        // a wallet with no channel (its code is paid by a new channel): the line is not empty, and a channel changes it
        assert_eq!(made_from("02ab", &[]), "02ab||v2");
        assert_ne!(made_from("02ab", &[]), made_from("02ab", &[(700, 0, 1000, 80)]));
    }
    /// v410: a code for an amount and a memo. THE BYTES ARE THE CORE'S: `FIRST` and `CODE` are a first code and the
    /// code offers-core 0.2.0 made from it (`code_make`, the key of 32 bytes 0x5A, 300,000 msat, "two flat whites" —
    /// lijox-offers test/fixtures.json, made by the core's own tests). The helper checks a request with that
    /// computation; a wallet whose bytes differed would get no answer.
    #[test]
    fn a_code_for_an_amount_is_the_one_the_helpers_core_makes() {
        use lightning::offers::offer::{Amount, Offer};
        const FIRST: &str = "lno1zrhqxne4t0wt0nq27u5w70xwh9s4myrgfw6m9jjlskdtpu9hqsr4sud2qg789twmfl0sntu57ry56llf9gux5lnse79pmpv3vwrtkff4c7cmzqsrgr308wcktr7udqwlwt3tahdarjzpzcada0k6987v9j3qsvpzhmusqvux5pzyh244235jku9gpxe2fa659yd9jdcfpx3c2m6rlaaxfs7qw8smz759m4kaae6r9hmn7jxlpsh0rclyq265pw4vdg4cfc9ew2djx2w7sjq007ks24px07jw4hc8nj5vn058jqpj7ldldxd4wagasq5ku6xy258wfc2lyv4vg3426qd2fd07563v84r68q455kk65mx0c6q8dwwwjrgpyqa3zcss98z4xrjrsh4ug8x6lqjhahu69w40s5r2gzv3qvs3umkh8qss8mt8";
        const CODE: &str = "lno1qsssr3qkqdypn0g24fpslc2t666dpfuyd46m8deuu094sxqjw9vwred4pqpsfylqpg8hgam0ypnxcct5ypmks6t5v4e3pmsrfu64hh9hes90w2808n8tjc2ajp5yhddjef0ctx4s7zmsgp6cwx4qy0rj4hd5lhcf4720pj2d0l5j5wr20ecvlzsaskgk8p4my56u0vd3qgp5pchnhvt93lwxs80h9c47mk73epq3vwk7hmdznlxzegsgxq3ta7gqxwr2q3zt4264g6ftwz5qnv4y7a2zjxjexuysngu9dapl77nyc0q8rcd302za6mw7uapjmaelfr0scth3u0jq9d2qh2kx52uyuzuh9xer980gfq8hltg92sn8lf82muree2xfh6reqqe00klknx6hw5wcq2twdrz92rhyu90jx2kyg64dqx4ykhl2dgkr63ars262ttd2dn8udqrkh88fp5qjqwc3vggzn32npepct67yrnd0sft7m7dzh2hc2p4ypxgsxgg7dmtnsggra4ns";
        const OPEN: &str = "lno1qssszv6c7ztwwkdgzg0lnvu4tuvp8vxn2luusjz7u43e06vg94njde04pgykgmmwv96xjmmwwvgwuq60x4daed7vptmj3meue6ukzhvsdp9mtvk2t7ze4v8skuzqwkr34gprcu4dmd8a7zd0jncvjntlay4rs6n7wr8c58v9j93cdwe9xhrmrvgzqdqw9uamzev0m35pmaew90kah5wggytr4h47mg5lesk2yzpsy2l0jqpns6sygja2k42xj2ms4qym9f8h2s535kfhpyy68pt0g0lh5exrcpc7rvt6shwkmhh8gvklw06gmuxzau0ruspt2s96434zhp8qh9efkgefm6zgpal66p25yel6f6klq7w23jd7s7gqxtmaha5ek4m4rkqzjmngc32sae8ptu3j43zx4tgp4f94l6n29s750guzkjj6m2nvelrgqa4ee6gdqysrkytzzq5u25cwgwz7h3qumtuz2lklng4647zsdfqfjypjz8nw6uuzzqldvu";
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[0x5A; 32]).unwrap();
        let first: Offer = FIRST.parse().unwrap();
        let code = build_code(&secret, &first, 300_000, "two flat whites", bitcoin::Network::Bitcoin).unwrap();
        assert_eq!(code.to_string(), CODE, "the engine's bytes are the core's");
        assert_eq!(code.amount(), Some(Amount::Bitcoin { amount_msats: 300_000 }));
        assert_eq!(code.description().map(|d| d.to_string()), Some("two flat whites".to_string()));
        assert_eq!(code.issuer_signing_pubkey(), first.issuer_signing_pubkey());
        assert_eq!(code.paths(), first.paths());
        assert_eq!(code.metadata().map(|m| (m.len(), m[0])), Some((33, CODE_CHECK_SCHEME)));
        // a memo and no amount
        assert_eq!(build_code(&secret, &first, 0, "donations", bitcoin::Network::Bitcoin).unwrap().to_string(), OPEN);
        // the same inputs, the same code; another amount or memo, another code
        assert_eq!(build_code(&secret, &first, 300_000, "two flat whites", bitcoin::Network::Bitcoin).unwrap().to_string(), CODE);
        assert_ne!(build_code(&secret, &first, 300_001, "two flat whites", bitcoin::Network::Bitcoin).unwrap().to_string(), CODE);
        assert_ne!(build_code(&secret, &first, 300_000, "two flat white", bitcoin::Network::Bitcoin).unwrap().to_string(), CODE);
        // refused in words
        assert!(build_code(&secret, &first, 5_000, "", bitcoin::Network::Bitcoin).is_err());
        assert!(build_code(&bitcoin::secp256k1::SecretKey::from_slice(&[0x5C; 32]).unwrap(), &first, 5_000, "x", bitcoin::Network::Bitcoin).is_err());
    }

}
