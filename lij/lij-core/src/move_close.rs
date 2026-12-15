//! move_close.rs — v397 (S73, DP 2026-11-27 22:51 "agreed on all six"; 2026-11-28 00:51 "build and finish the Way 2
//! as we designed"; 11:13 "Go with Way 2." — docs/design/balance-transfer/balance-transfer-r4.md and -r5.md):
//! WAY 2 OF A CHANGE OF PROVIDER — THE OLD CHANNEL'S COOPERATIVE CLOSE PAYS THE NEW CHANNEL'S FUNDING.
//!
//! One transaction. The wallet opens a channel with the new provider that no transaction of the wallet's own funds
//! (as a channel a Mix pool pays for: `open_pool_channel`'s steps). The channel's funding script becomes the address
//! the old channel's cooperative close pays the wallet's balance to. So the closing transaction of the old channel
//! IS the funding transaction of the new one, and nothing returns on-chain.
//!
//! The order that keeps the money safe (round 4 §3):
//!   1. the new channel is opened; its funding script is known                                   (opening → named)
//!   2. the old channel's close is asked for, paying that script                                 (named)
//!   3. the wallet is asked to sign the closing transaction. It does NOT sign: it notes the transaction — its id
//!      and the output that pays the script — and holds its signature                            (held)
//!   4. that output is handed to the new channel as its funding; the new provider signs the wallet's first
//!      commitment transaction                                                                   (signed)
//!   5. the channel manager is written with that signature                                       (saved)
//!   6. the page pushes the Black start kit when that is on, then says "release"                 (released)
//!   7. only now the wallet signs the closing transaction — the one it noted, no other           → one confirmation
//!
//! Before step 7 the closing transaction cannot exist (it needs the wallet's signature), so until the new channel is
//! saved nothing has moved. After step 7 the wallet holds a signed commitment transaction of the new channel.
//!
//! THE RULE AT THE SIGNATURE (`CloseGuard::judge`) is what makes the order hold whatever the rest of the engine
//! does: a closing transaction is signed only when the wallet's output pays an address of the 12 words — or the
//! funding script on the record, with the amount to the sat, the record released, and the transaction the one first
//! seen. Anything else is not signed. A signature held back longer than the library's own patience (two of its
//! timer ticks) ends in the wallet's own close by force, by the library (round 5, finding 2).
//!
//! The record is ONE (a wallet moves one channel at a time, to one provider). It is kept in storage so a reload in
//! the middle goes on from where it was. Nothing in this file sends a message or touches a channel: node.rs does.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Address, Network, Script, ScriptBuf, Txid};
use serde::{Deserialize, Serialize};

use crate::{
    error::{LijError, LijResult},
    lsp::LspInfo,
    persisted_counter::PersistedCounter,
    storage::LijStorage,
};

/// The storage key of the one record.
pub const KEY_MOVE_CLOSE: &str = "lij_move_close_v1";

/// From the first sight of the closing transaction to the release, at most this long: then the move is ended in
/// order. (The library's own patience with a withheld closing signature is two of its timer ticks — 60 to 120
/// seconds in this engine — after which it closes the old channel by force; steps 4 to 6 must fit well inside one.)
pub const HOLD_DEADLINE_SECS: u64 = 30;

/// A record that has not ended after this long is over (a phone put away in the middle).
pub const RECORD_LIFE_SECS: u64 = 24 * 3600;

/// How far past the address counter the rule looks for "an address of the 12 words" at once.
const WORDS_GAP: u32 = 100;
/// … and how far it looks before it says no: the receive addresses the wallet's widest scan covers
/// (`tier2::branch_width(CHAIN_RECEIVE, 2500)`). A wallet restored with a counter that stands lower than the address
/// an open channel fixed at its opening long ago must still sign that channel's close; an address past this width
/// would be one no scan of the wallet's finds.
const WORDS_DEEP: u32 = 2500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The new channel is asked for; its funding script is not known yet.
    Opening,
    /// The funding script is known and the old channel's close, paying it, is asked for.
    Named,
    /// The wallet was asked to sign the closing transaction, noted it and holds its signature.
    Held,
    /// The new provider signed the first commitment transaction of the new channel.
    Signed,
    /// The channel manager is written with that signature.
    Saved,
    /// The wallet may sign the closing transaction it noted.
    Released,
    /// The new channel is open (the closing transaction has its confirmation).
    Done,
    /// The move ended without the transaction; `failed_why` says why.
    Failed,
}

/// The one record of a move by way 2.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MoveClose {
    /// The provider the wallet moves to, as the page checked it.
    pub new_provider: LspInfo,
    /// The provider of the old channel (pubkey, hex).
    pub old_provider: String,
    /// The old channel (hex).
    pub old_channel_id: String,
    /// The wallet's balance in the old channel in whole sats: the size of the new channel, to the sat.
    pub amount_sats: u64,
    /// The new channel's opening on this page (`LijNode::pool_channels`).
    pub nonce: u32,
    /// The new channel (hex): its temporary id until the funding is set.
    #[serde(default)]
    pub new_channel_id: Option<String>,
    /// The new channel's funding script (hex): where the closing transaction pays the wallet's balance.
    #[serde(default)]
    pub funding_script: Option<String>,
    /// The closing transaction as first seen at the signature: its id and the output that pays the script.
    #[serde(default)]
    pub promised_txid: Option<String>,
    #[serde(default)]
    pub promised_vout: Option<u32>,
    /// v399: the old channel was opened by this wallet, which then pays its closing fee — this figure, in whole sats,
    /// fixed before the close is asked for (`lightning::ln::channelmanager::lij_fixed_close_fee`). `amount_sats` is
    /// the balance less this fee. `None`: the provider opened the old channel and pays its closing fee.
    #[serde(default)]
    pub closing_fee_sats: Option<u64>,
    pub state: State,
    #[serde(default)]
    pub failed_why: Option<String>,
    /// When the move began, and when the signature was first held (unix seconds).
    pub began_unix: u64,
    #[serde(default)]
    pub held_unix: Option<u64>,
    /// v416 (F2): this move's own request for the old channel's close, paying the new channel's funding script, was
    /// taken by the library (step 2 returned Ok). Only then is the old channel one that can no longer close
    /// cooperatively; a channel that is shutting down for another reason (a close its provider began, to an address of
    /// the 12 words) is not this move's to end.
    #[serde(default)]
    pub close_asked: bool,
}

impl MoveClose {
    /// Still going: not done, not failed, not older than a record's life.
    pub fn is_live(&self, now_unix: u64) -> bool {
        !matches!(self.state, State::Done | State::Failed) && now_unix.saturating_sub(self.began_unix) < RECORD_LIFE_SECS
    }
    /// The hold has lasted longer than it may: from the first sight of the closing transaction until the release.
    pub fn hold_overdue(&self, now_unix: u64) -> bool {
        matches!(self.state, State::Held | State::Signed | State::Saved)
            && self.held_unix.map(|h| now_unix.saturating_sub(h) > HOLD_DEADLINE_SECS).unwrap_or(false)
    }
    /// One step forward only, never back and never out of an end state. Answers whether the state changed.
    pub fn advance(&mut self, to: State) -> bool {
        let rank = |s: State| match s {
            State::Opening => 0, State::Named => 1, State::Held => 2, State::Signed => 3, State::Saved => 4, State::Released => 5, State::Done => 6, State::Failed => 7,
        };
        if matches!(self.state, State::Done | State::Failed) || rank(to) <= rank(self.state) { return false; }
        // nothing is released that is not saved; nothing is saved that is not signed
        if to == State::Released && self.state != State::Saved { return false; }
        if to == State::Saved && self.state != State::Signed { return false; }
        self.state = to;
        true
    }
    pub fn fail(&mut self, why: &str) -> bool {
        if matches!(self.state, State::Done | State::Failed) { return false; }
        self.state = State::Failed;
        self.failed_why = Some(why.to_string());
        true
    }
}

pub fn load(storage: &dyn LijStorage) -> Option<MoveClose> {
    match storage.get(KEY_MOVE_CLOSE) {
        Ok(Some(bytes)) => serde_json::from_slice(&bytes).ok(),
        _ => None,
    }
}

pub fn save(storage: &dyn LijStorage, r: &MoveClose) -> LijResult<()> {
    let json = serde_json::to_vec(r).map_err(|e| LijError::Storage(format!("move-close record serialize: {e}")))?;
    storage.set(KEY_MOVE_CLOSE, &json)
}

pub fn clear(storage: &dyn LijStorage) -> LijResult<()> {
    storage.delete(KEY_MOVE_CLOSE)
}

/// v398 (DP 2026-11-28 21:40 "with one instruction by the wallet user it should move all automatically"): THE MOVES
/// THAT WAIT FOR THEIR CONFIRMATION. A wallet with several channels moves them one after the other; each move is the
/// one record above while the wallet's signature is at stake, and steps aside into this list once its old channel is
/// closed — its closing transaction signed by both sides and on its way. Kept there until its new channel is open.
/// v399: the size, in virtual bytes, the closing fee of a wallet-opened channel is reckoned with: the closing
/// transaction with two 34-byte output scripts (the new channel's funding script and a taproot address of the provider) is
/// 770 weight units (`Channel::get_closing_transaction_weight`: 204 + 222 + 172 + 172); with a 22-byte script on the
/// provider's side it is 722. The fee is fixed in sats, so a smaller transaction only pays a slightly higher rate.
pub const OWN_CLOSE_VBYTES: u64 = 193;
/// v399: the fixed closing fee for a rate, in whole sats.
pub fn own_close_fee_sats(sat_per_vb: u64) -> u64 { sat_per_vb.saturating_mul(OWN_CLOSE_VBYTES) }

pub const KEY_MOVE_CLOSE_PAST: &str = "lij_move_close_past_v1";

pub fn load_past(storage: &dyn LijStorage) -> Vec<MoveClose> {
    match storage.get(KEY_MOVE_CLOSE_PAST) {
        Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or_default(),
        _ => Vec::new(),
    }
}

pub fn save_past(storage: &dyn LijStorage, past: &[MoveClose]) -> LijResult<()> {
    if past.is_empty() { return storage.delete(KEY_MOVE_CLOSE_PAST); }
    let json = serde_json::to_vec(past).map_err(|e| LijError::Storage(format!("move-close list serialize: {e}")))?;
    storage.set(KEY_MOVE_CLOSE_PAST, &json)
}

/// The record for the page (`null` when none).
pub fn status_json(r: Option<&MoveClose>, now_unix: u64) -> String {
    match r {
        None => "null".into(),
        Some(r) => serde_json::json!({
            "new_provider": r.new_provider.pubkey,
            "new_provider_name": r.new_provider.name,
            "old_provider": r.old_provider,
            "old_channel_id": r.old_channel_id,
            "amount_sats": r.amount_sats,
            "new_channel_id": r.new_channel_id,
            "funding_script": r.funding_script,
            "promised_txid": r.promised_txid,
            "promised_vout": r.promised_vout,
            "closing_fee_sats": r.closing_fee_sats,
            "state": r.state,
            "failed_why": r.failed_why,
            "began_unix": r.began_unix,
            "held_unix": r.held_unix,
            "live": r.is_live(now_unix),
            "hold_deadline_secs": HOLD_DEADLINE_SECS,
        }).to_string(),
    }
}

// ── v416 (F2): A MOVE THAT STOPPED AFTER THE OLD CHANNEL'S CLOSE WAS ASKED FOR ─────────────────────────────────────────
//
// (S78 Mon 2026-12-14 — docs/design/balance-transfer/balance-transfer-r6.md, F2; DP 2026-12-12 "Agreed, as the fallback
// for a stop between close asked and signed"; 12-14 18:35 "Do all of the LSP switch and channel close fixes in one
// go, F1 through F7", 20:02 "carry on to the end".)
//
// Once the old channel's close is asked for, paying the new channel's funding script, that channel can only end in
// two ways: the move's own transaction, or a close by force. When the move stops before the release, the first is
// over (the rule forgets the move and never signs for that script). Until v415 the library then closed the channel by
// force itself after two of its timer ticks, with THIS WALLET's transaction: the wallet's money waits the channel's
// delay (a day to two weeks). The provider's transaction pays the wallet at once, to an address of the 12 words.
//
// So from v416: the engine closes the old channel on this phone WITHOUT PUBLISHING (the wallet keeps its signed
// transaction and its watch of the channel), writes the record below, and the page asks the old provider to close
// that one channel. The wallet publishes its own transaction only when the provider has not closed in the set time.
// Nothing here applies to a released move (its closing transaction may exist).

/// The storage key of the list of stops.
pub const KEY_MOVE_STOPS: &str = "lij_move_stops_v1";
/// How long the old provider has to close the channel after it was asked, before the wallet publishes its own
/// transaction.
pub const STOP_WAIT_SECS: u64 = 600;
/// A stop the page never asked the provider about (the phone was put away): in each session the page gets this long
/// to ask before the engine acts on it.
pub const STOP_ASK_ROOM_SECS: u64 = 120;
/// A stop whose close is in a block is kept this long for the page, then put away.
pub const STOP_KEEP_SECS: u64 = 14 * 24 * 3600;

/// One old channel closed on this phone without publishing, after its move stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveStop {
    /// The old channel (hex) and its provider (pubkey, hex).
    pub channel_id: String,
    pub provider: String,
    /// The channel's funding output, `<txid>:<index>`: what the provider is asked to close, and what is watched.
    pub funding_txo: String,
    /// This wallet's side of the channel when it stopped, in whole sats.
    pub sats: u64,
    /// Why the move stopped (the move's own words).
    pub why: String,
    pub stopped_unix: u64,
    /// The page asked the old provider to close the channel, and the provider took the request.
    #[serde(default)]
    pub asked_unix: Option<u64>,
    /// The page asked and the provider did not take the request (an older adapter, a refusal, no answer).
    #[serde(default)]
    pub ask_failed: bool,
    /// The wallet published its own transaction (the last time it did).
    #[serde(default)]
    pub published_unix: Option<u64>,
    /// The transaction that spent the funding output, once one is seen; and whether it is in a block.
    #[serde(default)]
    pub spent_by: Option<String>,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub confirmed_unix: Option<u64>,
}

/// What the wallet does about a stop at one look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopStep {
    /// Nothing: the provider still has time, or a transaction that closes the channel is already seen.
    Wait,
    /// The wallet publishes its own transaction now.
    Publish,
}

impl MoveStop {
    /// The moment from which the wallet publishes its own transaction, while nobody has closed the channel.
    /// `session_began_unix`: when this session's watch of the stops began. `chain_read`: whether the look could read
    /// the chain at all (when it could not, a transaction of the provider's may be there unseen: one more wait).
    pub fn publish_from(&self, session_began_unix: u64, chain_read: bool) -> u64 {
        let blind = if chain_read { 0 } else { STOP_WAIT_SECS };
        if let Some(p) = self.published_unix {
            // published, and still nothing spends the funding output: once more after the same wait
            return p.saturating_add(STOP_WAIT_SECS);
        }
        if self.ask_failed {
            // the provider will not close it: nothing to wait for
            return self.stopped_unix;
        }
        match self.asked_unix {
            Some(a) => a.saturating_add(STOP_WAIT_SECS).saturating_add(blind),
            // nobody asked yet: the wait from the stop, and never before the page had its room to ask in this session
            None => self.stopped_unix.saturating_add(STOP_WAIT_SECS).max(session_began_unix.saturating_add(STOP_ASK_ROOM_SECS)).saturating_add(blind),
        }
    }
    /// One look. `spent`: a transaction that spends the funding output is seen (in the mempool or in a block).
    pub fn step(&self, now_unix: u64, session_began_unix: u64, chain_read: bool, spent: bool) -> StopStep {
        if self.confirmed || spent { return StopStep::Wait; }
        if now_unix >= self.publish_from(session_began_unix, chain_read) { StopStep::Publish } else { StopStep::Wait }
    }
    /// Put away: its close has been in a block for `STOP_KEEP_SECS`.
    pub fn is_over(&self, now_unix: u64) -> bool {
        self.confirmed && now_unix.saturating_sub(self.confirmed_unix.unwrap_or(self.stopped_unix)) >= STOP_KEEP_SECS
    }
}

pub fn load_stops(storage: &dyn LijStorage) -> Vec<MoveStop> {
    match storage.get(KEY_MOVE_STOPS) {
        Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or_default(),
        _ => Vec::new(),
    }
}

pub fn save_stops(storage: &dyn LijStorage, stops: &[MoveStop]) -> LijResult<()> {
    if stops.is_empty() { return storage.delete(KEY_MOVE_STOPS); }
    let json = serde_json::to_vec(stops).map_err(|e| LijError::Storage(format!("move-stop list serialize: {e}")))?;
    storage.set(KEY_MOVE_STOPS, &json)
}

/// Add a stop (one record for a channel; a second stop of the same channel changes nothing).
pub fn add_stop(storage: &dyn LijStorage, stop: MoveStop) -> LijResult<bool> {
    let mut list = load_stops(storage);
    if list.iter().any(|s| s.channel_id.eq_ignore_ascii_case(&stop.channel_id)) { return Ok(false); }
    list.push(stop);
    save_stops(storage, &list)?;
    Ok(true)
}

/// The page's word after it asked the old provider: taken (`ok`) or not. Answers whether a record was changed.
/// A word for a channel that has no record, or whose close is already seen, changes nothing; "taken" is never
/// written over a publication, and "not taken" never over "taken" (a later try that fails does not undo an ask the
/// provider took).
pub fn note_asked(storage: &dyn LijStorage, channel_id_hex: &str, ok: bool, now_unix: u64) -> LijResult<bool> {
    let mut list = load_stops(storage);
    let Some(s) = list.iter_mut().find(|s| s.channel_id.eq_ignore_ascii_case(channel_id_hex)) else { return Ok(false) };
    if s.confirmed || s.spent_by.is_some() { return Ok(false); }
    let changed = if ok {
        if s.asked_unix.is_some() { false } else { s.asked_unix = Some(now_unix); s.ask_failed = false; true }
    } else if s.asked_unix.is_some() || s.ask_failed { false } else { s.ask_failed = true; true };
    if changed { save_stops(storage, &list)?; }
    Ok(changed)
}

/// The stops for the page: `[]` when none.
pub fn stops_json(stops: &[MoveStop], now_unix: u64, session_began_unix: u64) -> String {
    serde_json::Value::Array(stops.iter().map(|s| serde_json::json!({
        "channel_id": s.channel_id,
        "provider": s.provider,
        "funding_txo": s.funding_txo,
        "sats": s.sats,
        "why": s.why,
        "stopped_unix": s.stopped_unix,
        "asked_unix": s.asked_unix,
        "ask_failed": s.ask_failed,
        "published_unix": s.published_unix,
        "spent_by": s.spent_by,
        "confirmed": s.confirmed,
        // when the wallet publishes its own transaction, if nobody closes the channel before (null once one is seen)
        "publish_from_unix": if s.confirmed || s.spent_by.is_some() { None } else { Some(s.publish_from(session_began_unix, true)) },
        "wait_secs": STOP_WAIT_SECS,
        "now_unix": now_unix,
    })).collect()).to_string()
}

// ── THE RULE AT THE SIGNATURE ────────────────────────────────────────────────────────────────────────────────────

/// What the rule says of one closing transaction the wallet is asked to sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Sign it.
    Sign,
    /// Do not sign it now; it may be signed later (the move's transaction, noted, not yet released).
    Hold(&'static str),
    /// Do not sign it.
    Refuse(&'static str),
}

/// The move as the rule holds it in memory (node.rs keeps it level with the stored record).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardMove {
    pub funding_script: ScriptBuf,
    pub amount_sats: u64,
    /// The closing transaction first seen: its id and the output that pays the script.
    pub promised: Option<(Txid, u32)>,
    pub released: bool,
    /// How many closing transactions were turned away while this move was on record.
    pub refused: u32,
}

struct WordsCache {
    upto: u32,
    scripts: HashSet<ScriptBuf>,
}

/// The rule, shared by every channel signer of the wallet.
pub struct CloseGuard {
    /// m/84h/{coin}h/0h/0 — the branch every address of the wallet's own comes from.
    xpriv: Xpriv,
    network: Network,
    counter: Arc<PersistedCounter>,
    words: Mutex<WordsCache>,
    mv: Mutex<Option<GuardMove>>,
}

impl CloseGuard {
    pub fn new(xpriv: Xpriv, network: Network, counter: Arc<PersistedCounter>) -> Self {
        Self { xpriv, network, counter, words: Mutex::new(WordsCache { upto: 0, scripts: HashSet::new() }), mv: Mutex::new(None) }
    }

    /// True when `script` is a receive address of the 12 words: one of the numbers the wallet has given out and a
    /// little past them — and, before the answer is no, any number its widest scan covers.
    pub fn is_of_the_words(&self, script: &Script) -> bool {
        let near = match self.counter.peek() { Ok(n) => n.saturating_add(WORDS_GAP), Err(_) => WORDS_GAP };
        let mut c = match self.words.lock() { Ok(c) => c, Err(_) => return false };
        for want in [near, near.max(WORDS_DEEP)] {
            if c.upto < want {
                let secp = Secp256k1::new();
                for i in c.upto..want {
                    let Ok(cn) = ChildNumber::from_normal_idx(i) else { return false };
                    let Ok(child) = self.xpriv.derive_priv(&secp, &DerivationPath::from(vec![cn])) else { return false };
                    let pk = bitcoin::PublicKey::new(child.private_key.public_key(&secp));
                    c.scripts.insert(Address::p2wpkh(&bitcoin::CompressedPublicKey(pk.inner), self.network).script_pubkey());
                }
                c.upto = want;
            }
            if c.scripts.contains(script) { return true; }
        }
        false
    }

    /// Put a move on record for the rule (begin; or a reload in the middle).
    pub fn set_move(&self, funding_script: ScriptBuf, amount_sats: u64, promised: Option<(Txid, u32)>, released: bool) {
        if let Ok(mut g) = self.mv.lock() { *g = Some(GuardMove { funding_script, amount_sats, promised, released, refused: 0 }); }
    }

    /// The move is over for the rule: its funding script is a foreign script again, never signed for.
    pub fn clear_move(&self) {
        if let Ok(mut g) = self.mv.lock() { *g = None; }
    }

    pub fn snapshot(&self) -> Option<GuardMove> {
        self.mv.lock().ok().and_then(|g| g.clone())
    }

    /// Step 6: the wallet may sign the transaction it noted. False when there is no move or nothing was noted.
    pub fn release(&self) -> bool {
        match self.mv.lock() {
            Ok(mut g) => match g.as_mut() { Some(m) if m.promised.is_some() => { m.released = true; true } _ => false },
            Err(_) => false,
        }
    }

    /// THE RULE. `script` and `value_sat` are the wallet's own output of the closing transaction (`value_sat` 0: the
    /// transaction has no output for the wallet); `txid` is the transaction's id; `vout` the output that pays
    /// `script` with `value_sat`, when the transaction has one.
    pub fn judge(&self, script: &Script, value_sat: u64, txid: Txid, vout: Option<u32>) -> Verdict {
        if let Ok(mut g) = self.mv.lock() {
            if let Some(m) = g.as_mut() {
                if m.funding_script.as_script() == script {
                    if value_sat != m.amount_sats { m.refused += 1; return Verdict::Refuse("it pays the new channel an amount that is not the move's"); }
                    let Some(vout) = vout else { m.refused += 1; return Verdict::Refuse("it has no output that pays the new channel"); };
                    return match m.promised {
                        None => { m.promised = Some((txid, vout)); Verdict::Hold("the move's closing transaction, seen for the first time: noted, not signed") }
                        Some((t, v)) if t != txid || v != vout => { m.refused += 1; Verdict::Refuse("it is not the closing transaction first seen: the new channel is made for that one") }
                        Some(_) if m.released => Verdict::Sign,
                        Some(_) => Verdict::Hold("the move's closing transaction: the new channel is not saved and released yet"),
                    };
                }
            }
        } else {
            return Verdict::Refuse("the rule's own state could not be read");
        }
        if value_sat == 0 { return Verdict::Sign; }   // nothing of the wallet's is paid anywhere by this transaction
        if self.is_of_the_words(script) { Verdict::Sign } else { Verdict::Refuse("the wallet's output does not pay an address of this wallet") }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::native_storage::MemoryStorage;
    use bitcoin::hashes::Hash;

    fn guard(counter_at: u32) -> (CloseGuard, Xpriv) {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Bitcoin, &[7u8; 32]).unwrap();
        let path: DerivationPath = "m/84h/0h/0h/0".parse().unwrap();
        let x = master.derive_priv(&secp, &path).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let counter = Arc::new(PersistedCounter::new(storage).unwrap());
        counter.raise_floor(counter_at).unwrap();
        (CloseGuard::new(x, Network::Bitcoin, counter), x)
    }
    fn addr(x: &Xpriv, i: u32) -> ScriptBuf {
        let secp = Secp256k1::new();
        let c = x.derive_priv(&secp, &DerivationPath::from(vec![ChildNumber::from_normal_idx(i).unwrap()])).unwrap();
        Address::p2wpkh(&bitcoin::CompressedPublicKey(c.private_key.public_key(&secp)), Network::Bitcoin).script_pubkey()
    }
    fn txid(b: u8) -> Txid { Txid::from_byte_array([b; 32]) }
    fn funding() -> ScriptBuf { ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([9u8; 32])) }
    fn lsp() -> LspInfo {
        serde_json::from_value(serde_json::json!({
            "name": "New provider", "pubkey": "02".to_string() + &"ab".repeat(32), "endpoint": "https://new.example",
            "fee_ppm": 1000, "fee_base_sats": 0, "channel_open_fee_sats": 100,
            "max_channel_size_sats": 2000000, "uptime": 99, "supports_jit": true
        })).expect("a provider record as the registry serves it")
    }
    fn rec() -> MoveClose {
        MoveClose { new_provider: lsp(), old_provider: "03".to_string() + &"cd".repeat(32), old_channel_id: "11".repeat(32), amount_sats: 40_000, nonce: 1,
            new_channel_id: None, funding_script: None, promised_txid: None, promised_vout: None, closing_fee_sats: None, state: State::Opening, failed_why: None, began_unix: 1_000, held_unix: None, close_asked: false }
    }

    #[test]
    fn v397_an_ordinary_close_to_an_address_of_the_words_is_signed_and_any_other_script_is_not() {
        let (g, x) = guard(12);
        // every number given out so far, the next ones the wallet would give, and the edge of the look-ahead
        for i in [0u32, 5, 11, 12, 12 + WORDS_GAP - 1] { assert_eq!(g.judge(&addr(&x, i), 25_000, txid(1), Some(0)), Verdict::Sign, "address #{i}"); }
        // a counter that stands LOWER than an address given out long ago (a restore): every address the widest scan covers is still the wallet's
        for i in [12 + WORDS_GAP, 900, WORDS_DEEP - 1] { assert_eq!(g.judge(&addr(&x, i), 25_000, txid(1), Some(0)), Verdict::Sign, "address #{i}"); }
        assert!(matches!(g.judge(&addr(&x, WORDS_DEEP), 25_000, txid(1), Some(0)), Verdict::Refuse(_)), "past what any scan of the wallet's covers");
        // a script of somebody else's: a pay-to-script, and an address from other words
        assert!(matches!(g.judge(&funding(), 25_000, txid(1), Some(0)), Verdict::Refuse(_)));
        let other = Xpriv::new_master(Network::Bitcoin, &[8u8; 32]).unwrap();
        assert!(matches!(g.judge(&addr(&other, 0), 25_000, txid(1), Some(0)), Verdict::Refuse(_)));
        // a closing transaction with no output for the wallet pays nothing of the wallet's anywhere
        assert_eq!(g.judge(&funding(), 0, txid(1), None), Verdict::Sign);
    }

    #[test]
    fn v397_the_counter_moving_on_is_followed() {
        let (g, x) = guard(3);
        assert!(matches!(g.judge(&addr(&x, WORDS_DEEP + 60), 1_000, txid(1), Some(0)), Verdict::Refuse(_)));
        g.counter.raise_floor(WORDS_DEEP + 10).unwrap();
        assert_eq!(g.judge(&addr(&x, WORDS_DEEP + 60), 1_000, txid(1), Some(0)), Verdict::Sign, "a wallet that has given out more than the scan's width: the counter leads");
    }

    #[test]
    fn v397_the_moves_transaction_is_noted_at_first_sight_held_until_released_and_only_it_is_signed() {
        let (g, x) = guard(4);
        g.set_move(funding(), 40_000, None, false);
        // the wrong amount, to the sat — one sat less, one sat more
        assert!(matches!(g.judge(&funding(), 39_999, txid(1), Some(1)), Verdict::Refuse(_)));
        assert!(matches!(g.judge(&funding(), 40_001, txid(1), Some(1)), Verdict::Refuse(_)));
        assert_eq!(g.snapshot().unwrap().promised, None, "a refused transaction is not noted");
        // first sight: noted, not signed
        assert!(matches!(g.judge(&funding(), 40_000, txid(1), Some(1)), Verdict::Hold(_)));
        assert_eq!(g.snapshot().unwrap().promised, Some((txid(1), 1)));
        // asked again before the release: still held
        assert!(matches!(g.judge(&funding(), 40_000, txid(1), Some(1)), Verdict::Hold(_)));
        // a second transaction that pays the same script the same amount (another fee on the provider's side): never
        assert!(matches!(g.judge(&funding(), 40_000, txid(2), Some(1)), Verdict::Refuse(_)));
        assert!(matches!(g.judge(&funding(), 40_000, txid(1), Some(0)), Verdict::Refuse(_)), "the same id, another output");
        // released: the noted one is signed; the other one still is not
        assert!(g.release());
        assert_eq!(g.judge(&funding(), 40_000, txid(1), Some(1)), Verdict::Sign);
        assert!(matches!(g.judge(&funding(), 40_000, txid(2), Some(1)), Verdict::Refuse(_)));
        assert_eq!(g.snapshot().unwrap().refused, 5);
        // meanwhile another channel's ordinary close, to an address of the words, is signed as ever
        assert_eq!(g.judge(&addr(&x, 2), 7_000, txid(3), Some(0)), Verdict::Sign);
        // the move over: the funding script is a foreign script again
        g.clear_move();
        assert!(matches!(g.judge(&funding(), 40_000, txid(1), Some(1)), Verdict::Refuse(_)));
    }

    #[test]
    fn v397_nothing_is_released_that_was_not_noted_and_a_reload_goes_on_from_the_record() {
        let (g, _x) = guard(4);
        assert!(!g.release(), "no move");
        g.set_move(funding(), 40_000, None, false);
        assert!(!g.release(), "nothing noted yet");
        // a reload after the hold, before the release: the record's transaction is the one, and it is still held
        g.set_move(funding(), 40_000, Some((txid(1), 1)), false);
        assert!(matches!(g.judge(&funding(), 40_000, txid(1), Some(1)), Verdict::Hold(_)));
        assert!(matches!(g.judge(&funding(), 40_000, txid(2), Some(1)), Verdict::Refuse(_)));
        // a reload after the release: signed
        g.set_move(funding(), 40_000, Some((txid(1), 1)), true);
        assert_eq!(g.judge(&funding(), 40_000, txid(1), Some(1)), Verdict::Sign);
    }

    #[test]
    fn v399_the_closing_fee_of_a_channel_the_wallet_opened() {
        // the figure for a rate: the closing transaction reckoned at 193 virtual bytes
        assert_eq!(OWN_CLOSE_VBYTES, 193);
        assert_eq!((own_close_fee_sats(1), own_close_fee_sats(10), own_close_fee_sats(500)), (193, 1_930, 96_500));
        assert_eq!(own_close_fee_sats(u64::MAX), u64::MAX, "no overflow");
        // the record keeps the fee: the library's registry is in memory only, and the engine gives the fee back to it
        // after a reload from here
        let s = MemoryStorage::new();
        let mut r = rec();
        r.amount_sats = 40_000 - 1_930;   // the balance less the fee: what the closing transaction pays, to the sat
        r.closing_fee_sats = Some(1_930);
        save(&s, &r).unwrap();
        let back = load(&s).unwrap();
        assert_eq!((back.closing_fee_sats, back.amount_sats), (Some(1_930), 38_070));
        assert!(status_json(Some(&back), 2_000).contains("\"closing_fee_sats\":1930"));
        // the rule at the signature is asked with that amount: the output of the close at the fixed fee is signed, an
        // output at any other fee is a different amount and is not
        let (g, _) = guard(0);
        g.set_move(funding(), back.amount_sats, None, false);
        assert!(matches!(g.judge(&funding(), 38_070, txid(1), Some(0)), Verdict::Hold(_)), "seen for the first time: noted, not signed");
        assert!(g.release());
        assert_eq!(g.judge(&funding(), 38_070, txid(1), Some(0)), Verdict::Sign);
        assert!(matches!(g.judge(&funding(), 40_000 - 1_500, txid(2), Some(0)), Verdict::Refuse(_)), "the close at another fee pays another amount: never signed");
        // a record from before v399 has no fee: the provider opened that channel and pays
        let mut old: serde_json::Value = serde_json::to_value(&rec()).unwrap();
        old.as_object_mut().unwrap().remove("closing_fee_sats");
        let old: MoveClose = serde_json::from_value(old).unwrap();
        assert_eq!(old.closing_fee_sats, None);
        assert!(status_json(Some(&old), 2_000).contains("\"closing_fee_sats\":null"));
    }

    #[test]
    fn v397_the_record_goes_forward_only_and_is_kept() {
        let mut r = rec();
        assert!(!r.advance(State::Released), "not released before it is saved");
        assert!(r.advance(State::Named));
        assert!(r.advance(State::Held));
        r.held_unix = Some(2_000);
        assert!(!r.advance(State::Saved), "not saved before the new provider signed");
        assert!(!r.advance(State::Named), "never back");
        assert!(!r.hold_overdue(2_000 + HOLD_DEADLINE_SECS));
        assert!(r.hold_overdue(2_001 + HOLD_DEADLINE_SECS));
        assert!(r.advance(State::Signed));
        assert!(r.hold_overdue(2_001 + HOLD_DEADLINE_SECS), "signed but not saved is still inside the hold");
        assert!(r.advance(State::Saved));
        assert!(r.hold_overdue(2_001 + HOLD_DEADLINE_SECS), "saved but not released is still inside the hold: the library's patience runs on");
        assert!(r.advance(State::Released));
        assert!(!r.hold_overdue(9_999_999), "released: the hold is over");
        assert!(r.is_live(3_000));
        assert!(r.advance(State::Done));
        assert!(!r.is_live(3_000));
        assert!(!r.fail("late"), "a finished move does not fail");
        let mut f = rec();
        assert!(f.fail("the new provider refused the channel"));
        assert!(!f.advance(State::Named), "nothing after an end");
        assert!(!rec().is_live(1_000 + RECORD_LIFE_SECS));
        let s = MemoryStorage::new();
        assert!(load(&s).is_none());
        save(&s, &r).unwrap();
        let back = load(&s).unwrap();
        assert_eq!((back.state, back.amount_sats, back.held_unix), (State::Done, 40_000, Some(2_000)));
        assert!(status_json(Some(&back), 3_000).contains("\"state\":\"done\""));
        clear(&s).unwrap();
        assert!(load(&s).is_none());
        assert_eq!(status_json(None, 0), "null");
        // v398: the moves that wait for their confirmation — a list beside the one record
        assert!(load_past(&s).is_empty());
        let mut a = rec(); a.old_channel_id = "aa".repeat(32); a.state = State::Released;
        let mut b = rec(); b.old_channel_id = "bb".repeat(32); b.state = State::Released;
        save_past(&s, &[a, b]).unwrap();
        let past = load_past(&s);
        assert_eq!(past.iter().map(|m| m.old_channel_id.clone()).collect::<Vec<_>>(), vec!["aa".repeat(32), "bb".repeat(32)]);
        assert!(load(&s).is_none(), "the list is not the record");
        save_past(&s, &[]).unwrap();
        assert!(load_past(&s).is_empty());
    }

    fn stop() -> MoveStop {
        MoveStop { channel_id: "c1".repeat(32), provider: format!("02{}", "ab".repeat(32)), funding_txo: format!("{}:1", "f0".repeat(32)), sats: 40_000,
            why: "the new provider did not sign".into(), stopped_unix: 10_000, asked_unix: None, ask_failed: false, published_unix: None, spent_by: None, confirmed: false, confirmed_unix: None }
    }

    #[test]
    fn v416_a_stopped_move_waits_for_the_provider_and_then_publishes() {
        use StopStep::*;
        assert_eq!((STOP_WAIT_SECS, STOP_ASK_ROOM_SECS), (600, 120));
        // ASKED, and the provider took the request at 10 020: the wallet waits ten minutes from the ask, then publishes
        let mut s = stop();
        s.asked_unix = Some(10_020);
        assert_eq!(s.publish_from(10_000, true), 10_620);
        assert_eq!(s.step(10_021, 10_000, true, false), Wait);
        assert_eq!(s.step(10_619, 10_000, true, false), Wait, "one second before the ten minutes: nothing is published");
        assert_eq!(s.step(10_620, 10_000, true, false), Publish);
        // … a transaction that spends the funding output is seen (the provider's, in the mempool): NEVER published, however late
        assert_eq!(s.step(10_620, 10_000, true, true), Wait);
        assert_eq!(s.step(99_999_999, 10_000, true, true), Wait);
        // … the chain could not be read at the look: one more wait before the wallet publishes blind
        assert_eq!(s.step(10_620, 10_000, false, false), Wait);
        assert_eq!(s.step(11_219, 10_000, false, false), Wait);
        assert_eq!(s.step(11_220, 10_000, false, false), Publish);
        // THE PROVIDER DID NOT TAKE THE REQUEST (an older adapter, a refusal, no answer): nothing to wait for
        let mut f = stop();
        f.ask_failed = true;
        assert_eq!(f.step(10_001, 10_000, true, false), Publish);
        assert_eq!(f.step(10_001, 10_000, false, false), Publish, "the provider said no: the chain's answer is not waited for");
        assert_eq!(f.step(10_001, 10_000, true, true), Wait, "… but a close that is seen is never published over");
        // NOBODY ASKED (the phone was put away at the stop): ten minutes from the stop …
        let n = stop();
        assert_eq!(n.step(10_599, 10_000, true, false), Wait);
        assert_eq!(n.step(10_600, 10_000, true, false), Publish);
        // … and in a later session never before the page had its two minutes to ask
        assert_eq!(n.publish_from(50_000, true), 50_120);
        assert_eq!(n.step(50_001, 50_000, true, false), Wait, "a start hours later: the page asks first");
        assert_eq!(n.step(50_119, 50_000, true, false), Wait);
        assert_eq!(n.step(50_120, 50_000, true, false), Publish);
        // … and when the page then asks, the ten minutes run from the ask
        let mut late = stop();
        late.asked_unix = Some(50_030);
        assert_eq!(late.step(50_120, 50_000, true, false), Wait);
        assert_eq!(late.step(50_630, 50_000, true, false), Publish);
        // PUBLISHED, and still nothing spends the funding output: once more after the same wait, not before
        let mut p = stop();
        p.asked_unix = Some(10_020);
        p.published_unix = Some(10_625);
        assert_eq!(p.step(10_700, 10_000, true, false), Wait);
        assert_eq!(p.step(11_224, 10_000, true, false), Wait);
        assert_eq!(p.step(11_225, 10_000, true, false), Publish);
        // a close in a block: nothing more, ever; put away after two weeks
        let mut c = stop();
        c.confirmed = true; c.confirmed_unix = Some(11_000); c.spent_by = Some("aa".repeat(32));
        assert_eq!(c.step(99_999_999, 10_000, true, false), Wait);
        assert!(!c.is_over(11_000 + STOP_KEEP_SECS - 1));
        assert!(c.is_over(11_000 + STOP_KEEP_SECS));
        assert!(!stop().is_over(99_999_999), "a stop whose close is not in a block is never put away");
    }

    #[test]
    fn v416_the_list_of_stops_is_kept_and_the_pages_word_is_noted_once() {
        let st = MemoryStorage::new();
        assert!(load_stops(&st).is_empty());
        assert_eq!(stops_json(&load_stops(&st), 0, 0), "[]");
        assert!(add_stop(&st, stop()).unwrap());
        assert!(!add_stop(&st, stop()).unwrap(), "one record for a channel");
        let mut other = stop(); other.channel_id = "c2".repeat(32);
        assert!(add_stop(&st, other).unwrap());
        assert_eq!(load_stops(&st).len(), 2);
        // a word for a channel with no record changes nothing
        assert!(!note_asked(&st, &"ee".repeat(32), true, 10_050).unwrap());
        // "not taken" first, then a try the provider takes: the ask stands and the failure is forgotten
        assert!(note_asked(&st, &"c1".repeat(32), false, 10_010).unwrap());
        assert!(load_stops(&st)[0].ask_failed);
        assert!(!note_asked(&st, &"c1".repeat(32), false, 10_011).unwrap(), "said once");
        assert!(note_asked(&st, &"C1".repeat(32), true, 10_050).unwrap(), "the channel id in either case");
        let s = load_stops(&st)[0].clone();
        assert_eq!((s.asked_unix, s.ask_failed), (Some(10_050), false));
        // "taken" stands: a later word does not move the time, and a later failure does not undo it
        assert!(!note_asked(&st, &"c1".repeat(32), true, 10_400).unwrap());
        assert!(!note_asked(&st, &"c1".repeat(32), false, 10_401).unwrap());
        assert_eq!(load_stops(&st)[0].asked_unix, Some(10_050));
        // a close that is seen: the page's word changes nothing more
        let mut list = load_stops(&st);
        list[1].spent_by = Some("aa".repeat(32));
        save_stops(&st, &list).unwrap();
        assert!(!note_asked(&st, &"c2".repeat(32), false, 10_500).unwrap());
        assert!(!load_stops(&st)[1].ask_failed);
        // for the page
        let j: serde_json::Value = serde_json::from_str(&stops_json(&load_stops(&st), 10_100, 10_000)).unwrap();
        assert_eq!(j[0]["publish_from_unix"], 10_650);
        assert_eq!(j[0]["funding_txo"], format!("{}:1", "f0".repeat(32)));
        assert_eq!(j[0]["sats"], 40_000);
        assert_eq!(j[0]["wait_secs"], 600);
        assert!(j[1]["publish_from_unix"].is_null(), "a close that is seen: no publication is ahead");
        // a record written before a field existed still reads
        let mut old: serde_json::Value = serde_json::to_value(&stop()).unwrap();
        for k in ["asked_unix", "ask_failed", "published_unix", "spent_by", "confirmed", "confirmed_unix"] { old.as_object_mut().unwrap().remove(k); }
        let old: MoveStop = serde_json::from_value(old).unwrap();
        assert_eq!(old, stop());
        save_stops(&st, &[]).unwrap();
        assert!(load_stops(&st).is_empty());
        // the move's own record: "this move asked for the close" is kept, and a record from before v416 reads as not asked
        let mut r = rec();
        assert!(!r.close_asked);
        r.close_asked = true;
        save(&st, &r).unwrap();
        assert!(load(&st).unwrap().close_asked);
        let mut old: serde_json::Value = serde_json::to_value(&rec()).unwrap();
        old.as_object_mut().unwrap().remove("close_asked");
        assert!(!serde_json::from_value::<MoveClose>(old).unwrap().close_asked);
    }
}
