// closed_channel_log.rs
// Persistent log of closed channels, stored in localStorage.
//
// Used by:
//   - background_tick (8c.2): appends a record when Event::ChannelClosed fires
//   - Channel Management UI (8d): displays the closed-channels list
//   - Future onchain watch (8c.2b): polls funding_txo to find closing tx
//
// Storage: a single localStorage key holds a JSON array of records.
// Append-only — we do not delete records (user retains a complete history
// for tax / audit / privacy reasons). User can clear via dev tools if needed.
//
// Per-record cost: ~300 bytes JSON. localStorage typically allows 5-10 MB,
// so we can store ~30,000 records before any size concern. In practice users
// will have < 100 records over the wallet's lifetime.
//
// Resolution of closing txid + destination address:
//   The Event::ChannelClosed payload from LDK does NOT include the closing
//   txid. We persist the channel_funding_txo so the closing tx can be
//   located later via the independent path (8c.2b — onchain watch). The
//   destination address is recoverable via the same path: scan the closing
//   tx outputs and match against known BIP84 / m/525h addresses. Stored
//   separately when 8c.2b resolves them.

use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::{
    error::{LijError, LijResult},
    storage::LijStorage,
};

/// localStorage key for the closed-channel log.
pub const KEY_CLOSED_CHANNELS: &str = "lij_closed_channels";

/// How a channel was closed, from LiJ's perspective.
/// Maps from LDK's ClosureReason + our outstanding_close_attempts state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloseKind {
    /// User cooperatively closed (or LSP cooperatively closed and we
    /// auto-accepted). Funds at BIP84 destination, BlueWallet recovers.
    Cooperative,
    /// User force-closed (or counterparty force-closed).
    ///
    /// to_remote address depends on the channel's commitment type — both
    /// share the m/525h/0/0/0/n derivation but differ in script wrapping:
    ///   - STATIC_REMOTE_KEY (LSPS1, non-zero-conf):
    ///       P2WPKH(payment_point), 42-char address.
    ///       BlueWallet custom-path (m/525'/0/0, BIP84) recovers.
    ///   - ANCHORS (LSPS2, all zero-conf JIT):
    ///       P2WSH(<payment_point> CHECKSIGVERIFY 1 CSV), 62-char address.
    ///       NOT BlueWallet-recoverable — needs descriptor sweep
    ///       (Sparrow miniscript wsh(and_v(v:pk(K),older(1)))) or
    ///       LiJ recover_anchor tool, with nSequence>=1.
    /// closed_channel_watcher scans both variants automatically.
    Force,
    /// LDK reported a closure type we don't categorize as either of the
    /// above (e.g. FundingTimedOut, DisconnectedPeer pre-funding).
    /// No funds at risk in these cases.
    Other,
}

/// A single record of a closed channel.
/// JSON-serialized in localStorage. Forward compatible — new fields added as
/// Option<T> so older records deserialize cleanly.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClosedChannelRecord {
    /// Hex-encoded LDK channel_id (32 bytes → 64 hex chars).
    pub channel_id_hex: String,
    /// Hex-encoded counterparty pubkey. Used to group records by LSP in UI.
    /// Optional because some closure reasons (e.g. DisconnectedPeer pre-funding)
    /// may not have a counterparty resolved.
    pub counterparty_pubkey_hex: Option<String>,
    /// Plain-language description of the close reason. Survived from LDK's
    /// ClosureReason via Display, plus our user-/LSP-initiated context.
    pub reason_description: String,
    /// Categorized for UI grouping and recovery hints.
    pub kind: CloseKind,
    /// Unix seconds when the close event arrived (NOT when it was initiated).
    pub closed_at_unix_secs: u64,
    /// Channel capacity in satoshis, if LDK reported it (None for very old
    /// LDK serialization formats).
    pub channel_capacity_sats: Option<u64>,
    /// v178: whether the channel was terminus-pinned (to_remote pays m/84
    /// directly — closes DELIVER rather than sweep). Option for backward
    /// deserialization of pre-v178 records (None = unknown/legacy).
    #[serde(default)]
    pub terminus_pinned: Option<bool>,
    /// v274 (S48, DP — the Sendable book): our unspendable reserve on this channel, in sats, as LDK
    /// last reported it while the channel lived (cached by get_channels). Fixed for the channel's
    /// life; the page's per-channel Sendable walk needs it after the channel is gone. None for
    /// records written before v274 or for a channel never listed before it closed.
    #[serde(default)]
    pub our_reserve_sats: Option<u64>,
    /// v277 (S48, DP 2026-09-22 — "the number the books need when a channel closes"): what this
    /// wallet owned on the channel at the moment it closed, in msat — LDK's last local balance from
    /// Event::ChannelClosed (the one figure the close row and the Lightning book use, for every
    /// kind of close, recorded by the engine rather than caught by the page on the way down).
    /// For records written before v277 the watcher backfills it from the closing transaction when
    /// the close was the counterparty's commitment or a cooperative close: our output plus the fee
    /// when this wallet funded the channel (the funder pays the close fee). None when unknown.
    #[serde(default)]
    pub our_owned_msat_at_close: Option<u64>,
    /// v277: the backfill above was attempted against a fetched closing tx (whatever it found), so
    /// the watcher does not fetch the same tx on every round.
    #[serde(default)]
    pub owned_backfill_done: bool,
    /// v278: the backfill rule's version that produced the value (2 = "we funded" read from the
    /// scanner's history as well as the node's funding record — v277's rule missed a funding the
    /// node never noted, and stored our output without the fee: the 724-sat gap on 2026-09-23).
    /// A backfilled record below the current version is redone once.
    #[serde(default)]
    pub owned_backfill_ver: Option<u8>,
    /// v334 (S59, DP 2026-10-14 "Mixing from onchain into a lightning channel doesn't [show in RECENT]"): a Mix pool's
    /// exit funded this channel (the UCID bit at ChannelClosed). RECENT draws the "moved to Lightning" line of such a
    /// channel from the channel records themselves — the pool's exit pays no address of the wallet's, so the chain
    /// walk never sees it and no ChannelOpen row exists. None for records written before v334.
    #[serde(default)]
    pub pool_funded: Option<bool>,
    /// v397 (way 2 of a change of provider): the closing transaction of the channel with the provider left funded
    /// this channel. None for records written before v397.
    #[serde(default)]
    pub move_funded: Option<bool>,
    /// v397 (way 2): this channel's cooperative close paid the wallet's balance into that channel (hex id) — its
    /// closing transaction is that channel's funding transaction, and nothing returned on-chain.
    #[serde(default)]
    pub moved_into: Option<String>,
    /// v397 (DP 2026-11-28 15:29 "The four additions are good"): how this side's closing address came to be — true: it
    /// was fixed when the channel was opened (a channel from before engine v395); false: it was chosen when the close
    /// began. None: not known (a record from before v397, or a channel never listed while it lived).
    #[serde(default)]
    pub close_address_fixed_at_open: Option<bool>,
    /// v397: the receive number of the address the close paid (m/84h/…/0/N), learned when the wallet's on-chain scan
    /// holds the closing transaction's coin.
    #[serde(default)]
    pub close_address_index: Option<u32>,
    /// v334: the block the funding was in, as last listed while the channel lived (the short channel id's height) —
    /// the line's place among the payments once the channel is gone. None when never confirmed while listed.
    #[serde(default)]
    pub funding_height: Option<u32>,
    /// Hex-encoded funding outpoint (txid:vout). Used to locate the
    /// closing tx via onchain watch (8c.2b).
    pub funding_txo_hex: Option<String>,
    /// Resolved closing txid, if onchain watch has located it.
    /// None until 8c.2b finds the tx that spent funding_txo_hex.
    pub closing_txid_hex: Option<String>,
    /// Destination address where funds will/did land. Resolved by onchain
    /// watch in 8c.2b. Format depends on close kind and (for Force)
    /// the channel's commitment type:
    ///   - Cooperative: P2WPKH at m/84'/0'/0'/0/n (42 chars)
    ///   - Force, STATIC_REMOTE_KEY: P2WPKH at m/525'/0/0/0/n (42 chars)
    ///   - Force, ANCHORS:           P2WSH-anchor at m/525'/0/0/0/n
    ///       (62 chars; script = <K> CHECKSIGVERIFY 1 CSV)
    /// None until resolved.
    pub destination_address: Option<String>,
    /// Resolved sweep txid — the tx that spent our to_local output of the
    /// closing tx (the force-close CSV sweep to BIP84). Resolved by the
    /// background sweep walker: the outspend of the closing-tx output paying
    /// `destination_address`. None until that sweep confirms; stays None for
    /// cooperative closes (which pay BIP84 directly, with no separate sweep).
    /// Forward-compatible Option (older records deserialize to None).
    pub sweep_txid_hex: Option<String>,
    /// v407 (S76, DP 2026-12-08 "the wrong sweepID fix—do that in the next engine build"): the version of the rule
    /// under which `sweep_txid_hex` was recorded, or under which a recorded id was checked again
    /// (closed_channel_watcher::look_for_sweep). None on every record written before v407: such a record's id is
    /// checked once against the rule and taken away when it does not hold — on 2026-12-07 a field record carried the
    /// PROVIDER's transaction (moving the provider's own output of the close) as this wallet's sweep.
    #[serde(default)]
    pub sweep_rule_ver: Option<u8>,
    /// S45: raw hex of the cooperative closing transaction THIS wallet signed
    /// and broadcast (taken from the broadcaster's ring at ChannelClosed time),
    /// so a restart can hold LDK's commitment broadcast and rebroadcast this.
    #[serde(default)]
    pub coop_close_tx_hex: Option<String>,
    /// S45: txid of the latest holder commitment at close time (monitor's
    /// read-only escape export). The watcher compares the CONFIRMED spend to
    /// it and relabels a cooperative record that lost the race as Force.
    #[serde(default)]
    pub holder_commitment_txid_hex: Option<String>,
    /// S45: true once a spend of the funding output has CONFIRMED. Before that
    /// `closing_txid_hex` is the INTENDED closing tx (seen in the mempool);
    /// after, the ACTUAL one.
    #[serde(default)]
    pub closing_confirmed: bool,
    /// S45: chain tip when the close was recorded; the hold's 144-block
    /// ceiling counts from here.
    #[serde(default)]
    pub close_seen_height: Option<u32>,
    /// S45: the wallet released the hold (ceiling or mempool eviction) and
    /// broadcast the holder commitment itself.
    #[serde(default)]
    pub hold_released: bool,
    /// S45: txid of the CPFP child the wallet broadcast to pull a slow
    /// cooperative close in (spends the coop tx's output to our address).
    #[serde(default)]
    pub cpfp_txid_hex: Option<String>,
    /// S45: tip at the last CPFP attempt (success or failure) — retries are
    /// spaced, never per tick.
    #[serde(default)]
    pub cpfp_last_height: Option<u32>,
}

/// Append-only log of closed channels.
/// v278: the current backfill rule's version.
pub const OWNED_BACKFILL_VER: u8 = 2;

/// v407: the current version of the rule that says which transaction is a close's sweep.
pub const SWEEP_RULE_VER: u8 = 1;

/// v278: does this record want the owned-at-close backfill? Only a record with a closing tx that
/// is not our own commitment; either never given a figure, or given one by an older backfill rule.
/// A figure recorded from the close event itself (not `owned_backfill_done`) is never touched.
pub fn backfill_wanted(r: &ClosedChannelRecord) -> bool {
    if r.closing_txid_hex.is_none() { return false; }
    if r.holder_commitment_txid_hex.is_some() && r.holder_commitment_txid_hex.as_deref() == r.closing_txid_hex.as_deref() { return false; }
    if r.our_owned_msat_at_close.is_none() { return r.owned_backfill_ver != Some(OWNED_BACKFILL_VER); }
    r.owned_backfill_done && r.owned_backfill_ver != Some(OWNED_BACKFILL_VER)
}

pub struct ClosedChannelLog {
    storage: Arc<dyn LijStorage>,
}

impl ClosedChannelLog {
    pub fn new(storage: Arc<dyn LijStorage>) -> Self {
        Self { storage }
    }

    /// Append a record to the log. Reads the current array, appends, writes
    /// back. Not concurrency-safe across multiple ClosedChannelLog instances —
    /// but that doesn't happen in our architecture (single instance per node).
    pub fn append(&self, record: ClosedChannelRecord) -> LijResult<()> {
        let mut records = self.list()?;
        records.push(record);
        let json = serde_json::to_string(&records)
            .map_err(|e| LijError::Storage(format!("Closed log serialize: {e}")))?;
        self.storage.set(KEY_CLOSED_CHANNELS, json.as_bytes())?;
        Ok(())
    }

    /// Read all records. Returns empty vec if no records yet or if storage
    /// returned None.
    pub fn list(&self) -> LijResult<Vec<ClosedChannelRecord>> {
        match self.storage.get(KEY_CLOSED_CHANNELS)? {
            Some(bytes) => {
                let s = std::str::from_utf8(&bytes).map_err(|e| {
                    LijError::Storage(format!("Closed log not valid UTF-8: {e}"))
                })?;
                serde_json::from_str(s)
                    .map_err(|e| LijError::Storage(format!("Closed log parse: {e}")))
            }
            None => Ok(Vec::new()),
        }
    }

    /// Closing txids of every logged close — used to tag on-chain receives that
    /// are capacity returning from a channel close. Best-effort: returns an
    /// empty set on any storage/parse miss so tagging never blocks a sync.
    pub fn closing_txids(storage: &dyn LijStorage) -> std::collections::HashSet<String> {
        let mut set = std::collections::HashSet::new();
        if let Ok(Some(bytes)) = storage.get(KEY_CLOSED_CHANNELS) {
            if let Ok(s) = std::str::from_utf8(&bytes) {
                if let Ok(records) = serde_json::from_str::<Vec<ClosedChannelRecord>>(s) {
                    for r in records {
                        if let Some(t) = r.closing_txid_hex {
                            set.insert(t);
                        }
                    }
                }
            }
        }
        set
    }

    /// v271 (running totals): the funding TXIDS of every closed channel on record — the
    /// scanner's re-tag list for ChannelOpen rows (see tier2_wallet::Tier2View::funding_txids).
    pub fn funding_txids(storage: &dyn LijStorage) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(Some(bytes)) = storage.get(KEY_CLOSED_CHANNELS) {
            if let Ok(s) = std::str::from_utf8(&bytes) {
                if let Ok(records) = serde_json::from_str::<Vec<ClosedChannelRecord>>(s) {
                    for r in records {
                        if let Some(f) = r.funding_txo_hex {
                            let txid = f.split(':').next().unwrap_or("").to_string();
                            if !txid.is_empty() { out.push(txid); }
                        }
                    }
                }
            }
        }
        out
    }

    /// v180: funding outpoints ("txid:vout") of records that are still BLIND —
    /// closed, but with no closing txid recorded. These are healable from the
    /// chain: whatever spent the funding outpoint IS the closing tx.
    pub fn blind_funding_txos(storage: &dyn LijStorage) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(Some(bytes)) = storage.get(KEY_CLOSED_CHANNELS) {
            if let Ok(s) = std::str::from_utf8(&bytes) {
                if let Ok(records) = serde_json::from_str::<Vec<ClosedChannelRecord>>(s) {
                    for r in records {
                        if r.closing_txid_hex.is_none() {
                            if let Some(txo) = r.funding_txo_hex {
                                out.push(txo);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// v180: storage-level heal (no Arc needed — mirrors closing_txids' idiom)
    /// so the tier2 sync can fill a blind record's closing txid. None-only fill;
    /// never overwrites a value the close watcher already set.
    pub fn heal_closing_txid(
        storage: &dyn LijStorage,
        funding_txo: &str,
        closing_txid: &str,
    ) -> bool {
        if let Ok(Some(bytes)) = storage.get(KEY_CLOSED_CHANNELS) {
            if let Ok(s) = std::str::from_utf8(&bytes) {
                if let Ok(mut records) = serde_json::from_str::<Vec<ClosedChannelRecord>>(s) {
                    let mut changed = false;
                    for r in records.iter_mut() {
                        if r.funding_txo_hex.as_deref() == Some(funding_txo)
                            && r.closing_txid_hex.is_none()
                        {
                            r.closing_txid_hex = Some(closing_txid.to_string());
                            changed = true;
                        }
                    }
                    if changed {
                        if let Ok(json) = serde_json::to_string(&records) {
                            let _ = storage.set(KEY_CLOSED_CHANNELS, json.as_bytes());
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Update an existing record by channel_id_hex. Used by onchain watch
    /// (8c.2b) to fill in closing_txid and destination_address once
    /// resolved on-chain. Returns Ok(true) if updated, Ok(false) if no
    /// matching record found.
    /// v179: fill a record's closing_txid_hex by funding outpoint
    /// ("txid:vout"), ONLY when currently unset — the funding-spend walker
    /// calls this on every pass where it knows the spending txid, so records
    /// created blind (wallet offline through the mempool window; LSP force
    /// close) heal as soon as the walker runs. Never overwrites a value the
    /// close watcher already set. Returns true when a record was updated.
    pub fn set_closing_txid_by_funding_txo(
        &self,
        funding_txo: &str,
        closing_txid: &str,
    ) -> LijResult<bool> {
        let mut records = self.list()?;
        let idx = records.iter().position(|r| {
            r.funding_txo_hex.as_deref() == Some(funding_txo) && r.closing_txid_hex.is_none()
        });
        match idx {
            Some(i) => {
                records[i].closing_txid_hex = Some(closing_txid.to_string());
                let json = serde_json::to_string(&records)
                    .map_err(|e| LijError::Storage(format!("Closed log serialize: {e}")))?;
                self.storage.set(KEY_CLOSED_CHANNELS, json.as_bytes())?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// v243 (S46): engine v241/v242 filed EVERY closure as Force (a bare-name pattern
    /// on LDK 0.1's struct variant became a catch-all). Records whose stored LDK reason
    /// text names a cooperative closure are re-labelled Cooperative, once, at boot.
    /// Returns how many were changed.
    pub fn relabel_misfiled_cooperative(&self) -> LijResult<usize> {
        let mut records = self.list()?;
        let mut changed = 0usize;
        for r in records.iter_mut() {
            let coop = r.reason_description.contains("CooperativeClosure")
                || r.reason_description.contains("CoopClosed");
            if coop && !matches!(r.kind, CloseKind::Cooperative) {
                r.kind = CloseKind::Cooperative;
                changed += 1;
            }
        }
        if changed > 0 {
            let json = serde_json::to_string(&records)
                .map_err(|e| LijError::Storage(format!("Closed log serialize: {e}")))?;
            self.storage.set(KEY_CLOSED_CHANNELS, json.as_bytes())?;
        }
        Ok(changed)
    }

    /// v397 (DP 2026-11-28 15:29 "The four additions are good" — the first): THE RECORD FOLLOWS THE COIN SCAN. The
    /// record's "the close is in a block" was set only by the closed-channel watcher, on its own turn; the wallet's
    /// on-chain list reads the coin scan. For a while the two disagreed: the coin was in a block and CHANNELS still said
    /// "confirming…". After every scan, a record whose closing transaction paid a coin the scan holds IN A BLOCK is
    /// marked confirmed at once, and learns the receive number of the address it paid. `coins`: (txid, receive number,
    /// block height) of the scan's coins on the receive branch. Answers how many records changed.
    pub fn follow_the_scan(&self, coins: &[(String, u32, u32)]) -> LijResult<usize> {
        let mut changed = 0usize;
        for r in self.list()? {
            let Some(t) = r.closing_txid_hex.as_deref() else { continue };
            let Some((_, index, _)) = coins.iter().find(|(txid, _, height)| *height > 0 && txid.eq_ignore_ascii_case(t)) else { continue };
            if r.closing_confirmed && r.close_address_index == Some(*index) { continue; }
            let index = *index;
            self.update_by_channel_id(&r.channel_id_hex, |x| { x.closing_confirmed = true; x.close_address_index = Some(index); })?;
            changed += 1;
        }
        Ok(changed)
    }

    pub fn update_by_channel_id(
        &self,
        channel_id_hex: &str,
        f: impl FnOnce(&mut ClosedChannelRecord),
    ) -> LijResult<bool> {
        let mut records = self.list()?;
        let idx = records
            .iter()
            .position(|r| r.channel_id_hex == channel_id_hex);
        match idx {
            Some(i) => {
                f(&mut records[i]);
                let json = serde_json::to_string(&records)
                    .map_err(|e| LijError::Storage(format!("Closed log serialize: {e}")))?;
                self.storage.set(KEY_CLOSED_CHANNELS, json.as_bytes())?;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

/// v407: a record for tests here and in closed_channel_watcher (a cooperative close, nothing resolved yet).
#[cfg(test)]
pub(crate) fn record_for_tests() -> ClosedChannelRecord {
    ClosedChannelRecord {
        channel_id_hex: "a".repeat(64),
        counterparty_pubkey_hex: Some("b".repeat(66)),
        reason_description: "user-initiated cooperative close".into(),
        kind: CloseKind::Cooperative,
        closed_at_unix_secs: 1_700_000_000,
        channel_capacity_sats: Some(100_000),
        terminus_pinned: None,
        our_reserve_sats: None,
        our_owned_msat_at_close: None,
        owned_backfill_done: false,
        owned_backfill_ver: None,
        pool_funded: None,
        move_funded: None,
        moved_into: None,
        close_address_fixed_at_open: None,
        close_address_index: None,
        funding_height: None,
        funding_txo_hex: Some("c".repeat(64) + ":0"),
        closing_txid_hex: None,
        destination_address: None,
        sweep_txid_hex: None,
        sweep_rule_ver: None,
        coop_close_tx_hex: None,
        holder_commitment_txid_hex: None,
        closing_confirmed: false,
        close_seen_height: None,
        hold_released: false,
        cpfp_txid_hex: None,
        cpfp_last_height: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    use crate::storage::native_storage::MemoryStorage;

    #[test]
    fn v277_owned_at_close_is_optional_and_round_trips() {
        let mut r = sample_record();
        let legacy = serde_json::to_string(&r).unwrap().replace(",\"our_owned_msat_at_close\":null", "").replace(",\"owned_backfill_done\":false", "").replace(",\"owned_backfill_ver\":null", "");
        let back: ClosedChannelRecord = serde_json::from_str(&legacy).expect("a pre-v277 record parses");
        assert_eq!(back.our_owned_msat_at_close, None);
        assert!(!back.owned_backfill_done);
        r.our_owned_msat_at_close = Some(35_000_000);
        r.owned_backfill_done = true;
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"our_owned_msat_at_close\":35000000"));
        let back: ClosedChannelRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.our_owned_msat_at_close, Some(35_000_000));
        assert!(back.owned_backfill_done);
        assert_eq!(back.owned_backfill_ver, None);
        // v278: a v277 backfill (done, no version) is redone; a v278 one (version 2) is not; an event-recorded
        // figure (not done) is never touched; no closing tx or our own commitment → never
        assert!(!super::backfill_wanted(&back), "no closing tx on the sample: nothing to read");
        r.closing_txid_hex = Some("cc".into());
        assert!(super::backfill_wanted(&r));
        r.holder_commitment_txid_hex = Some("cc".into());
        assert!(!super::backfill_wanted(&r), "our own commitment is never backfilled");
        r.holder_commitment_txid_hex = Some("hh".into());
        r.owned_backfill_ver = Some(2);
        assert!(!super::backfill_wanted(&r));
        r.owned_backfill_done = false; r.owned_backfill_ver = None;
        assert!(!super::backfill_wanted(&r));
        r.our_owned_msat_at_close = None;
        assert!(super::backfill_wanted(&r));
        r.closing_txid_hex = None;
        assert!(!super::backfill_wanted(&r));
    }

    fn sample_record() -> ClosedChannelRecord { super::record_for_tests() }

    #[test]
    fn v407_a_record_from_before_reads_with_no_sweep_rule_version() {
        let mut r = sample_record();
        r.sweep_txid_hex = Some("84".repeat(32));
        let before = serde_json::to_string(&r).unwrap().replace(",\"sweep_rule_ver\":null", "");
        assert!(!before.contains("sweep_rule_ver"), "the bytes a wallet before v407 holds");
        let back: ClosedChannelRecord = serde_json::from_str(&before).unwrap();
        assert_eq!(back.sweep_rule_ver, None);
        assert_eq!(back.sweep_txid_hex, Some("84".repeat(32)), "the id is kept until the rule has looked at it");
        r.sweep_rule_ver = Some(SWEEP_RULE_VER);
        let again: ClosedChannelRecord = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(again.sweep_rule_ver, Some(1));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn fresh_log_returns_empty() {
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let log = ClosedChannelLog::new(storage);
        assert_eq!(log.list().unwrap().len(), 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    /// v397: the record follows the coin scan — a close whose coin the scan holds in a block is confirmed at once and
    /// learns its address number; a coin not yet in a block changes nothing; a record of another transaction (a close by
    /// force: its coin comes by a sweep with another id) is left to the watcher.
    #[test]
    fn v397_the_record_follows_the_coin_scan() {
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let log = ClosedChannelLog::new(storage);
        let mut a = sample_record(); a.channel_id_hex = "a".repeat(64); a.closing_txid_hex = Some("11".repeat(32)); a.closing_confirmed = false;
        let mut b = sample_record(); b.channel_id_hex = "b".repeat(64); b.closing_txid_hex = Some("22".repeat(32)); b.closing_confirmed = false;
        let mut c = sample_record(); c.channel_id_hex = "c".repeat(64); c.closing_txid_hex = Some("33".repeat(32)); c.closing_confirmed = false;
        let mut d = sample_record(); d.channel_id_hex = "d".repeat(64); d.closing_txid_hex = None; d.closing_confirmed = false;
        for r in [a, b, c, d] { log.append(r).unwrap(); }
        // the scan: A's coin in block 900,000 at receive number 41 (the id in upper case, as some explorers give it);
        // B's coin seen but in no block; nothing of C's or D's
        let coins = vec![("11".repeat(32).to_uppercase(), 41u32, 900_000u32), ("22".repeat(32), 42, 0), ("99".repeat(32), 7, 899_000)];
        assert_eq!(log.follow_the_scan(&coins).unwrap(), 1);
        let by = |id: &str| log.list().unwrap().into_iter().find(|r| r.channel_id_hex == id.repeat(64)).unwrap();
        assert_eq!((by("a").closing_confirmed, by("a").close_address_index), (true, Some(41)));
        assert_eq!((by("b").closing_confirmed, by("b").close_address_index), (false, None), "seen, not in a block: still waiting");
        assert_eq!((by("c").closing_confirmed, by("d").closing_confirmed), (false, false));
        assert_eq!(log.follow_the_scan(&coins).unwrap(), 0, "a second scan with nothing new changes nothing");
        // B's coin reaches a block
        assert_eq!(log.follow_the_scan(&[("22".repeat(32), 42, 900_001)]).unwrap(), 1);
        assert_eq!((by("b").closing_confirmed, by("b").close_address_index), (true, Some(42)));
        // a record written before v397 reads back with the two new facts unknown
        let old: ClosedChannelRecord = serde_json::from_value({ let mut v = serde_json::to_value(sample_record()).unwrap(); v.as_object_mut().unwrap().remove("close_address_fixed_at_open"); v.as_object_mut().unwrap().remove("close_address_index"); v.as_object_mut().unwrap().remove("moved_into"); v.as_object_mut().unwrap().remove("move_funded"); v }).unwrap();
        assert_eq!((old.close_address_fixed_at_open, old.close_address_index, old.moved_into, old.move_funded), (None, None, None, None));
    }

    #[test]
    fn append_and_read_roundtrip() {
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let log = ClosedChannelLog::new(storage);
        log.append(sample_record()).unwrap();
        let records = log.list().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, CloseKind::Cooperative);
        assert_eq!(records[0].channel_capacity_sats, Some(100_000));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn multiple_appends_preserve_order() {
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let log = ClosedChannelLog::new(storage);
        for i in 0..5 {
            let mut r = sample_record();
            r.channel_id_hex = format!("{:0>64}", i);
            r.closed_at_unix_secs = 1_700_000_000 + i;
            log.append(r).unwrap();
        }
        let records = log.list().unwrap();
        assert_eq!(records.len(), 5);
        for (i, r) in records.iter().enumerate() {
            assert_eq!(r.closed_at_unix_secs, 1_700_000_000 + i as u64);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn update_by_channel_id_modifies_record() {
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let log = ClosedChannelLog::new(storage);
        log.append(sample_record()).unwrap();

        let updated = log
            .update_by_channel_id(&"a".repeat(64), |r| {
                r.closing_txid_hex = Some("d".repeat(64));
                r.destination_address = Some("bc1qexample".into());
            })
            .unwrap();
        assert!(updated);

        let records = log.list().unwrap();
        assert_eq!(records[0].closing_txid_hex.as_deref(), Some(&*"d".repeat(64)));
        assert_eq!(records[0].destination_address.as_deref(), Some("bc1qexample"));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn update_by_channel_id_returns_false_when_not_found() {
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let log = ClosedChannelLog::new(storage);
        log.append(sample_record()).unwrap();
        let updated = log
            .update_by_channel_id("nonexistent", |r| {
                r.closing_txid_hex = Some("x".into());
            })
            .unwrap();
        assert!(!updated);
    }
}
