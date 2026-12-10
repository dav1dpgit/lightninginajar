#![allow(deprecated)]

// closed_channel_watcher.rs
// Background polling watcher that resolves closing_txid_hex and
// destination_address for ClosedChannelRecord entries.
//
// Invoked from background_tick at 60s intervals via spawn_local. For each
// pending record (where closing_txid_hex is None), the watcher:
//   1. Parses funding_txo_hex into (funding_txid, vout)
//   2. Queries Esplora /tx/{funding_txid}/outspends to find what spent vout
//   3. If spent: parses the spending tx outputs and matches against the
//      wallet's BIP84 (m/84'/{coin}h/0'/0/n) and m/525h/0/0/0/n derivation
//      chains to identify the destination address. The m/525h chain is
//      checked under TWO output forms — P2WPKH (STATIC_REMOTE_KEY commit
//      type, e.g. LSPS1) AND P2WSH-anchor wrapping
//      (<pubkey> CHECKSIGVERIFY 1 CSV, anchor commit type, e.g. LSPS2 JIT) —
//      so the same scan catches force-closes of either commitment variant.
//   4. Updates the ClosedChannelRecord via log.update_by_channel_id
//
// Cadence per record: at most once per 60 seconds. Per-record poll state
// (last_polled, consecutive_failures) lives in-memory only — restart
// re-polls all pending records once and stabilizes.
//
// Failure handling: silent (log only). Each pending record gets up to
// MAX_CONSECUTIVE_FAILURES failures before backing off to once-per-hour.
// Eventually consistent — the record stays in the log forever, the
// watcher will eventually find the closing tx if it ever appears
// on-chain via independent path.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bitcoin::{
    bip32::{ChildNumber, DerivationPath, ExtendedPrivKey},
    blockdata::{opcodes, script::Builder},
    secp256k1::Secp256k1,
    Address, Network,
};

use crate::{
    closed_channel_log::{ClosedChannelLog, ClosedChannelRecord, CloseKind},
    error::{LijError, LijResult},
    independent::{EsploraTx, IndependentClient},
    key::RootKey,
};

/// Minimum seconds between polls for a single record under normal operation.
pub const POLL_INTERVAL_SECS: u64 = 60;

/// After this many consecutive failures, back off to BACKOFF_INTERVAL_SECS.
pub const MAX_CONSECUTIVE_FAILURES: u32 = 5;

/// Backoff cadence for records that have repeatedly failed to resolve.
pub const BACKOFF_INTERVAL_SECS: u64 = 3600;

/// In-memory state about a record's polling history.
#[derive(Clone, Debug, Default)]
struct PollState {
    last_polled_unix_secs: u64,
    consecutive_failures: u32,
}

/// Closed-channel watcher. Cloneable across spawn_local calls.
///
/// **Deprecated as of v0.2.0**: superseded by `lightning::util::sweep::OutputSweeper`
/// wired into `LijNode` (see `crate::sweeper`). The OutputSweeper consumes
/// `Event::SpendableOutputs` directly from `ChainMonitor` and sweeps to
/// BIP84 destinations at `m/84'/0'/0'/0/n` without needing the on-chain
/// address-walk this watcher performs.
///
/// Kept compiling for one release cycle as a safety net for any pre-v0.2.0
/// channel state that may still resolve via the m/525 chain. Scheduled for
/// removal in v0.3.0 once Phase 1c (seed-only recovery via LSP registry)
/// covers the offline-recovery scenarios this watcher previously addressed.
#[derive(Clone)]
#[deprecated(
    since = "0.2.0",
    note = "Replaced by lightning::util::sweep::OutputSweeper (see crate::sweeper). \
            Will be removed in v0.3.0 after Phase 1c lands."
)]
pub struct ClosedChannelWatcher {
    poll_state: Arc<Mutex<HashMap<String, PollState>>>,
    /// v407: confirmed transactions that spend an output of a close and were read and found NOT to be this wallet's
    /// sweep (the provider moving its own output, say). Kept while the wallet runs so each is read once, not every
    /// minute. A confirmed transaction does not change, so the answer does not either.
    not_our_sweep: Arc<Mutex<std::collections::HashSet<String>>>,
}

impl ClosedChannelWatcher {
    pub fn new() -> Self {
        Self {
            poll_state: Arc::new(Mutex::new(HashMap::new())),
            not_our_sweep: Arc::new(Mutex::new(std::collections::HashSet::new())),
        }
    }

    /// Poll all pending records once. Records that were polled in the last
    /// POLL_INTERVAL_SECS (or BACKOFF_INTERVAL_SECS for failing records) are
    /// skipped.
    ///
    /// `current_counter` is the SignerProvider's current counter value —
    /// used as the upper bound for address-matching index walks.
    pub async fn poll_pending_closes(
        &self,
        log: ClosedChannelLog,
        independent: Arc<IndependentClient>,
        root_key: &RootKey,
        network: Network,
        current_counter: u32,
        now_unix_secs: u64,
        funded_by_us: &std::collections::HashSet<String>,   // v277: funding txids this wallet paid for (the view's record)
    ) -> LijResult<()> {
        let records = log.list()?;
        // v277 (S48, DP): the backfill of "what we owned at the close" for records written before
        // the engine recorded it — from the closing transaction, once per record, when that
        // transaction was the counterparty's commitment or a cooperative close (our output is a
        // plain address of ours): our output, plus the close fee when this wallet funded the
        // channel (the funder pays it). Our own commitment is left alone (its to_local is a
        // script, swept later; the engine records new ones from the event anyway).
        let backfill: Vec<ClosedChannelRecord> = records
            .iter()
            .filter(|r| crate::closed_channel_log::backfill_wanted(r))   // v278: never a figure from the event; a v277 backfill is redone once
            .cloned()
            .collect();
        if !backfill.is_empty() {
            let shutdown_xpriv = root_key.shutdown_xpriv()?;
            let static_remotekey_xpriv = root_key.static_remotekey_xpriv()?;
            let table = build_address_table(&shutdown_xpriv, &static_remotekey_xpriv, current_counter, network)?;
            for r in backfill {
                let ctx = match r.closing_txid_hex.as_deref() { Some(t) => t.to_string(), None => continue };
                let tx = match independent.fetch_tx(&ctx).await { Ok(t) => t, Err(_) => continue };   // the quorum's next round retries
                let ours: u64 = tx.vouts.iter().filter(|v| table.match_script(&v.scriptpubkey, network).is_some()).map(|v| v.value).sum();
                let funding_txid = r.funding_txo_hex.as_deref().and_then(|f| f.split(':').next()).unwrap_or("").to_string();
                let we_funded = funded_by_us.contains(&funding_txid);
                let owned = if ours > 0 { Some((ours + if we_funded { tx.fee } else { 0 }) * 1000) } else { None };
                log::info!("closed_channel_watcher: v277 backfill {} → owned_at_close={:?} (our outputs {} sats, fee {} sats, funded by us: {})",
                    &r.channel_id_hex[..16.min(r.channel_id_hex.len())], owned, ours, tx.fee, we_funded);
                let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| {
                    if owned.is_some() || rec.our_owned_msat_at_close.is_none() { rec.our_owned_msat_at_close = owned; }   // v278: a redo may correct a v277 value
                    rec.owned_backfill_done = true;
                    rec.owned_backfill_ver = Some(crate::closed_channel_log::OWNED_BACKFILL_VER);
                });
            }
        }
        let pending: Vec<ClosedChannelRecord> = records
            .into_iter()
            // S45: keep polling until a spend has CONFIRMED — a txid seen in the
            // mempool is the INTENDED close; the confirmed one is the ACTUAL close
            // and may differ (a commitment overtaking a cooperative tx).
            .filter(|r| (r.closing_txid_hex.is_none() || !r.closing_confirmed) && r.funding_txo_hex.is_some())
            .collect();

        if pending.is_empty() {
            return Ok(());
        }

        // Pre-derive both xprivs and the per-index addresses up to current
        // counter. Reused for every record being polled in this round.
        let shutdown_xpriv = root_key.shutdown_xpriv()?;
        let static_remotekey_xpriv = root_key.static_remotekey_xpriv()?;
        let address_table = build_address_table(
            &shutdown_xpriv,
            &static_remotekey_xpriv,
            current_counter,
            network,
        )?;

        for record in pending {
            // Skip if recently polled
            if !self.should_poll(&record.channel_id_hex, now_unix_secs) {
                continue;
            }

            self.set_polled(&record.channel_id_hex, now_unix_secs);

            let result = self
                .resolve_record(&record, &independent, &address_table, &log, network)
                .await;

            match result {
                Ok(()) => self.clear_failures(&record.channel_id_hex),
                Err(e) => {
                    let failures = self.increment_failures(&record.channel_id_hex);
                    if failures <= MAX_CONSECUTIVE_FAILURES {
                        log::warn!(
                            "closed_channel_watcher: poll failed for {}: {} (failure {}/{})",
                            record.channel_id_hex,
                            e,
                            failures,
                            MAX_CONSECUTIVE_FAILURES
                        );
                    }
                    // After MAX_CONSECUTIVE_FAILURES, log.warn is suppressed.
                    // The record stays pending; next poll attempt happens
                    // after BACKOFF_INTERVAL_SECS.
                }
            }
        }

        Ok(())
    }

    /// Resolve a single record. Returns Ok if either:
    ///   - Resolution succeeded (record updated)
    ///   - The funding output has not been spent yet (no error, just pending)
    /// Returns Err for actual failures (network, parse, etc).
    async fn resolve_record(
        &self,
        record: &ClosedChannelRecord,
        independent: &Arc<IndependentClient>,
        address_table: &AddressTable,
        log: &ClosedChannelLog,
        network: Network,
    ) -> LijResult<()> {
        let funding_txo_hex = record.funding_txo_hex.as_ref().ok_or_else(|| {
            LijError::Storage("Record has no funding_txo_hex".into())
        })?;

        let (funding_txid, funding_vout) = parse_outpoint(funding_txo_hex)?;

        // Query outspends for the funding tx
        let outspends = independent
            .fetch_tx_outspends(&funding_txid)
            .await?;

        let spend_info = outspends
            .into_iter()
            .nth(funding_vout as usize)
            .ok_or_else(|| {
                LijError::Lsp(format!(
                    "outspends array shorter than funding vout index {}",
                    funding_vout
                ))
            })?;

        if !spend_info.spent {
            // Funding output not yet spent — closing tx hasn't confirmed.
            return Ok(());
        }

        let spending_txid = spend_info.txid.ok_or_else(|| {
            LijError::Lsp("outspends reports spent=true but no txid".into())
        })?;
        // S45: mempool spend = intended; confirmed spend = actual.
        let confirmed = spend_info.status.as_ref().map(|s| s.confirmed).unwrap_or(false);
        // A cooperative record whose CONFIRMED spend is not the tx it intended
        // lost the race to a commitment.
        let lost_race = confirmed
            && matches!(record.kind, CloseKind::Cooperative)
            && record
                .closing_txid_hex
                .as_deref()
                .map(|t| t != spending_txid.as_str())
                .unwrap_or(false);

        // Fetch the spending tx so we can read its outputs.
        let spending_tx = independent.fetch_tx(&spending_txid).await?;

        // Walk outputs and find the one that matches our derivation chains.
        let mut matched_address: Option<String> = None;
        for vout in &spending_tx.vouts {
            if let Some(addr) = address_table.match_script(&vout.scriptpubkey, network) {
                matched_address = Some(addr);
                break;
            }
        }

        // S45: is the confirmed close OUR commitment? Exact when the record
        // carries the holder commitment txid (v233+). For older records under
        // Terminus the shape decides: the LSP's commitment pays our side to
        // m/84 directly (an address of ours matches), ours pays through the
        // timelocked script (nothing matches).
        let ours_commitment = confirmed
            && (record.holder_commitment_txid_hex.as_deref() == Some(spending_txid.as_str())
                || (lost_race && matched_address.is_none()));

        let final_destination = matched_address
            .unwrap_or_else(|| "unmatched - check on-chain".to_string());

        // v407: the sweep is NOT looked for here any more. Until v406 this place took, when the wallet's own
        // transaction had closed the channel, the first output of it that matches none of the wallet's addresses AND
        // is spent, and recorded its spender as "the sweep". At this moment — the close just confirmed — the wallet's
        // own output cannot have been spent (it waits its blocks), so a spent output here is somebody else's: on
        // 2026-12-07 a field record carried the provider's transaction, moving the provider's own output, as this
        // wallet's sweep, while the wallet's own output stood unspent. resolve_sweeps (below) finds the sweep by
        // one rule and puts such a record right.

        log.update_by_channel_id(&record.channel_id_hex, |r| {
            r.closing_txid_hex = Some(spending_txid.clone());
            r.closing_confirmed = confirmed;
            if r.destination_address.is_none() || confirmed {
                r.destination_address = Some(final_destination.clone());
            }
            if ours_commitment && !matches!(r.kind, CloseKind::Force) {
                r.kind = CloseKind::Force;
                r.reason_description = format!(
                    "force close from this wallet: the cooperative close did not confirm and the wallet's commitment took its place (was: {})",
                    r.reason_description
                );
            }
        })?;

        log::info!(
            "closed_channel_watcher: {} {} → closing_txid={} confirmed={} ours_commitment={} dest={}",
            if confirmed { "resolved" } else { "pending" },
            record.channel_id_hex, spending_txid, confirmed, ours_commitment, final_destination
        );

        Ok(())
    }

    /// v407 (S76, DP 2026-12-08 "the wrong sweepID fix—do that in the next engine build"): THE SWEEP OF A CLOSE, BY
    /// ONE RULE. Looks at every record `sweep_look_wanted` names: reads the closing transaction and what spent its
    /// outputs, reads each confirmed spender once, and lets `look_for_sweep` answer. A sweep found is recorded; a
    /// recorded id that the rule does not bear out is taken away (and found again, rightly, when the real sweep
    /// confirms). A failed read leaves the record as it is for the next minute.
    pub async fn resolve_sweeps(
        &self,
        log: ClosedChannelLog,
        independent: Arc<IndependentClient>,
        root_key: &RootKey,
        network: Network,
        current_counter: u32,
    ) -> LijResult<()> {
        let records = log.list()?;
        if !records.iter().any(|r| r.closing_txid_hex.is_some() && matches!(r.kind, CloseKind::Force)
            && (r.sweep_txid_hex.is_none() || r.sweep_rule_ver != Some(crate::closed_channel_log::SWEEP_RULE_VER))) {
            return Ok(());   // nothing that could want a look: no keys derived, nothing asked
        }
        let table = build_address_table(&root_key.shutdown_xpriv()?, &root_key.static_remotekey_xpriv()?, current_counter, network)?;
        for r in records.iter().filter(|r| sweep_look_wanted(r, &table)) {
            let closing_txid = match r.closing_txid_hex.as_deref() { Some(t) => t.to_string(), None => continue };
            let short = &r.channel_id_hex[..16.min(r.channel_id_hex.len())];
            // a record with an id from before the rule, whose close paid the wallet's on-chain address directly:
            // there is no sweep, so the id is not one (it was the wallet user's own later spend of that coin)
            if !sweep_expected(r, &table) {
                let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| {
                    rec.sweep_txid_hex = None;
                    rec.sweep_rule_ver = Some(crate::closed_channel_log::SWEEP_RULE_VER);
                });
                log::info!("closed_channel_watcher: v407 {} — the close paid this wallet's on-chain address directly; the recorded sweep id {} taken away", short, r.sweep_txid_hex.as_deref().unwrap_or("-"));
                continue;
            }
            let closing = match independent.fetch_tx(&closing_txid).await { Ok(t) => t, Err(_) => continue };
            let outspends = match independent.fetch_tx_outspends(&closing_txid).await { Ok(o) => o, Err(_) => continue };
            let mut spenders: HashMap<String, EsploraTx> = HashMap::new();
            let mut answer = SweepLook::NotYet;
            let mut read_failed = false;
            for _round in 0..2 {
                let not_ours = self.not_our_sweep.lock().unwrap().clone();
                answer = look_for_sweep(&closing, &outspends, &spenders, &not_ours, &table);
                let to_read = match &answer { SweepLook::Read(v) => v.clone(), _ => break };
                for txid in to_read {
                    match independent.fetch_tx(&txid).await {
                        Ok(tx) => {
                            if !pays_onchain_address(&tx, &table) { self.not_our_sweep.lock().unwrap().insert(txid.clone()); }
                            spenders.insert(txid, tx);
                        }
                        Err(_) => { read_failed = true; }
                    }
                }
                if read_failed { break; }
            }
            if read_failed || matches!(answer, SweepLook::Read(_)) { continue; }   // the next minute asks again
            match sweep_change(r, &answer) {
                SweepChange::Record(txid) => {
                    let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| {
                        rec.sweep_txid_hex = Some(txid.clone());
                        rec.sweep_rule_ver = Some(crate::closed_channel_log::SWEEP_RULE_VER);
                    });
                    log::info!("closed_channel_watcher: v407 {} sweep_txid={} (was {})", short, txid, r.sweep_txid_hex.as_deref().unwrap_or("-"));
                }
                SweepChange::TakeAway => {
                    let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| {
                        rec.sweep_txid_hex = None;
                        rec.sweep_rule_ver = Some(crate::closed_channel_log::SWEEP_RULE_VER);
                    });
                    log::info!("closed_channel_watcher: v407 {} — the recorded sweep id {} is not this wallet's sweep; taken away", short, r.sweep_txid_hex.as_deref().unwrap_or("-"));
                }
                SweepChange::Nothing => {}
            }
        }
        Ok(())
    }

    fn should_poll(&self, channel_id_hex: &str, now: u64) -> bool {
        let state = self.poll_state.lock().unwrap();
        match state.get(channel_id_hex) {
            None => true,
            Some(ps) => {
                let interval = if ps.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                    BACKOFF_INTERVAL_SECS
                } else {
                    POLL_INTERVAL_SECS
                };
                now.saturating_sub(ps.last_polled_unix_secs) >= interval
            }
        }
    }

    fn set_polled(&self, channel_id_hex: &str, now: u64) {
        let mut state = self.poll_state.lock().unwrap();
        let entry = state
            .entry(channel_id_hex.to_string())
            .or_default();
        entry.last_polled_unix_secs = now;
    }

    fn increment_failures(&self, channel_id_hex: &str) -> u32 {
        let mut state = self.poll_state.lock().unwrap();
        let entry = state
            .entry(channel_id_hex.to_string())
            .or_default();
        entry.consecutive_failures += 1;
        entry.consecutive_failures
    }

    fn clear_failures(&self, channel_id_hex: &str) {
        let mut state = self.poll_state.lock().unwrap();
        if let Some(entry) = state.get_mut(channel_id_hex) {
            entry.consecutive_failures = 0;
        }
    }
}

impl Default for ClosedChannelWatcher {
    fn default() -> Self {
        Self::new()
    }
}

// ── Address matching ────────────────────────────────────────────────────────

/// Pre-computed table mapping P2WPKH scriptpubkey hex → (path_kind, index, address).
/// Built once per poll round to avoid re-deriving for every output of every
/// closing tx of every record.
struct AddressTable {
    /// Map from script pubkey hex (40 hex chars: OP_0 + 20-byte hash) to address.
    by_script_hex: HashMap<String, String>,
    /// v407: the scripts, and the addresses, of the wallet's on-chain balance itself — m/84'/coin'/0'/0/n, where a
    /// cooperative close, a pinned channel's close by the provider AND every sweep pay. An output on one of these has
    /// arrived; an output on anything else (the m/525 forms, the wallet's own timelocked script) still needs a sweep.
    onchain_script_hex: std::collections::HashSet<String>,
    onchain_address: std::collections::HashSet<String>,
}

impl AddressTable {
    fn match_script(&self, script_hex: &str, _network: Network) -> Option<String> {
        self.by_script_hex.get(script_hex).cloned()
    }
    /// v407: is this script an address of the wallet's on-chain balance (m/84)?
    fn is_onchain_script(&self, script_hex: &str) -> bool {
        self.onchain_script_hex.contains(script_hex)
    }
    /// v407: is this address one of the wallet's on-chain balance (m/84)?
    fn is_onchain_address(&self, address: &str) -> bool {
        self.onchain_address.contains(address)
    }
}

// ── v407: the sweep of a close, by one rule ─────────────────────────────────

/// v407: THE RULE. A transaction is this wallet's sweep of a close when BOTH hold:
///   (a) it is CONFIRMED and spends an output of the closing transaction that is NOT an address of the wallet's
///       on-chain balance — an output that had not arrived yet: the wallet's own timelocked script (its own
///       transaction closed the channel) or an m/525 form (the provider's transaction, a channel that is not pinned);
///   (b) it PAYS an address of the wallet's on-chain balance — the only place the wallet's sweeper pays.
/// (a) alone was the rule until v406 and takes the provider's move of its own output for the sweep; an output that
/// already sits on the wallet's on-chain address was the old second walker's, and takes the wallet user's own later
/// spend of that coin for it.
///
/// What one look says:
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SweepLook {
    /// this confirmed transaction is the wallet's sweep
    Found(String),
    /// these confirmed spenders have to be read before the rule can answer
    Read(Vec<String>),
    /// no confirmed transaction that spends such an output is the wallet's sweep (yet)
    NotYet,
}

/// v407: does this transaction pay an address of the wallet's on-chain balance?
fn pays_onchain_address(tx: &EsploraTx, table: &AddressTable) -> bool {
    tx.vouts.iter().any(|v| table.is_onchain_script(&v.scriptpubkey))
}

/// v407: one look at a close — the closing transaction, what spent each of its outputs, the spenders read so far,
/// and the spenders known not to be this wallet's. No reading is done here.
pub(crate) fn look_for_sweep(
    closing: &EsploraTx,
    outspends: &[crate::independent::EsploraOutspend],
    spenders: &HashMap<String, EsploraTx>,
    not_ours: &std::collections::HashSet<String>,
    table: &AddressTable,
) -> SweepLook {
    let mut to_read: Vec<String> = Vec::new();
    for (i, vout) in closing.vouts.iter().enumerate() {
        if table.is_onchain_script(&vout.scriptpubkey) { continue; }   // arrived with the close: its spender is no sweep
        let sp = match outspends.get(i) { Some(s) => s, None => continue };
        if !sp.spent || !sp.status.as_ref().map(|st| st.confirmed).unwrap_or(false) { continue; }   // unspent, or not in a block yet
        let txid = match sp.txid.as_ref() { Some(t) => t, None => continue };
        if not_ours.contains(txid) { continue; }
        match spenders.get(txid) {
            Some(tx) if pays_onchain_address(tx, table) => return SweepLook::Found(txid.clone()),
            Some(_) => {}   // read, and it pays no address of ours
            None => { if !to_read.contains(txid) { to_read.push(txid.clone()); } }
        }
    }
    if to_read.is_empty() { SweepLook::NotYet } else { SweepLook::Read(to_read) }
}

/// v407: can this close have a sweep at all? Yes when the wallet's own transaction closed the channel (its output is
/// a timelocked script the sweeper moves), and when the provider's transaction paid an m/525 form (a channel that is
/// not pinned). No when the close paid the wallet's on-chain address directly — the record's destination is one.
/// A destination that is no address of the wallet's (the "unmatched" mark) is the wallet's own transaction.
fn sweep_expected(r: &ClosedChannelRecord, table: &AddressTable) -> bool {
    let own = r.holder_commitment_txid_hex.is_some() && r.holder_commitment_txid_hex.as_deref() == r.closing_txid_hex.as_deref();
    if own { return true; }
    match r.destination_address.as_deref() {
        Some(d) => !table.is_onchain_address(d),
        None => false,   // the close is not resolved yet; the poll comes first
    }
}

/// v407: does the watcher look at this record this minute? A close by force with a closing transaction, and either
/// no sweep recorded where one can come, or an id recorded before the rule (checked once).
fn sweep_look_wanted(r: &ClosedChannelRecord, table: &AddressTable) -> bool {
    if r.closing_txid_hex.is_none() || !matches!(r.kind, CloseKind::Force) { return false; }
    let under_rule = r.sweep_rule_ver == Some(crate::closed_channel_log::SWEEP_RULE_VER);
    match r.sweep_txid_hex {
        Some(_) => !under_rule,
        None => sweep_expected(r, table),
    }
}

/// v407: what a look changes on the record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SweepChange { Record(String), TakeAway, Nothing }

pub(crate) fn sweep_change(r: &ClosedChannelRecord, look: &SweepLook) -> SweepChange {
    let under_rule = r.sweep_rule_ver == Some(crate::closed_channel_log::SWEEP_RULE_VER);
    match look {
        SweepLook::Found(txid) => {
            if under_rule && r.sweep_txid_hex.as_deref() == Some(txid.as_str()) { SweepChange::Nothing } else { SweepChange::Record(txid.clone()) }
        }
        // an id from before the rule that the rule does not bear out is taken away; the look goes on each minute
        SweepLook::NotYet => if r.sweep_txid_hex.is_some() && !under_rule { SweepChange::TakeAway } else { SweepChange::Nothing },
        SweepLook::Read(_) => SweepChange::Nothing,
    }
}

fn build_address_table(
    shutdown_xpriv: &ExtendedPrivKey,
    static_remotekey_xpriv: &ExtendedPrivKey,
    max_index: u32,
    network: Network,
) -> LijResult<AddressTable> {
    let secp = Secp256k1::new();
    let mut by_script_hex = HashMap::new();
    let mut onchain_script_hex = std::collections::HashSet::new();
    let mut onchain_address = std::collections::HashSet::new();

    for n in 0..=max_index {
        // BIP84 cooperative path
        let coop_child = shutdown_xpriv
            .derive_priv(
                &secp,
                &DerivationPath::from(vec![ChildNumber::from_normal_idx(n)
                    .map_err(|e| LijError::Key(format!("Bad child {n}: {e}")))?]),
            )
            .map_err(|e| LijError::Key(format!("coop derive {n}: {e}")))?;
        let coop_pubkey = bitcoin::PublicKey::new(coop_child.private_key.public_key(&secp));
        let coop_address = Address::p2wpkh(&bitcoin::CompressedPublicKey(coop_pubkey.inner), network);
        let coop_script_hex = hex::encode(coop_address.script_pubkey().as_bytes());
        onchain_script_hex.insert(coop_script_hex.clone());   // v407
        onchain_address.insert(coop_address.to_string());
        by_script_hex.insert(coop_script_hex, coop_address.to_string());

        // m/525h force-close path — P2WPKH variant (STATIC_REMOTE_KEY channels, e.g. LSPS1)
        let fc_child = static_remotekey_xpriv
            .derive_priv(
                &secp,
                &DerivationPath::from(vec![ChildNumber::from_normal_idx(n)
                    .map_err(|e| LijError::Key(format!("Bad child {n}: {e}")))?]),
            )
            .map_err(|e| LijError::Key(format!("fc derive {n}: {e}")))?;
        let fc_pubkey = bitcoin::PublicKey::new(fc_child.private_key.public_key(&secp));
        let fc_address = Address::p2wpkh(&bitcoin::CompressedPublicKey(fc_pubkey.inner), network);
        let fc_script_hex = hex::encode(fc_address.script_pubkey().as_bytes());
        by_script_hex.insert(fc_script_hex, fc_address.to_string());

        // m/525h force-close path — P2WSH-anchor variant (ANCHORS channels, e.g. LSPS2)
        //
        // Same private key as the P2WPKH variant above, but the to_remote
        // output on an ANCHORS commitment is wrapped behind a witness script:
        //
        //   <payment_point> OP_CHECKSIGVERIFY 1 OP_CSV
        //
        // and then P2WSH'd. See BOLT 3 (option_anchors_zero_fee_htlc_tx).
        // We scan for both variants so the watcher detects either commit type
        // without needing to know which was used per-channel. Cheap insurance:
        // one extra address per index, no risk of collision since P2WPKH and
        // P2WSH script hashes can't coincide.
        let anchor_redeem = Builder::new()
            .push_slice(fc_pubkey.inner.serialize())
            .push_opcode(opcodes::all::OP_CHECKSIGVERIFY)
            .push_int(1)
            .push_opcode(opcodes::all::OP_CSV)
            .into_script();
        let fc_anchor_address = Address::p2wsh(&anchor_redeem, network);
        let fc_anchor_script_hex = hex::encode(fc_anchor_address.script_pubkey().as_bytes());
        by_script_hex.insert(fc_anchor_script_hex, fc_anchor_address.to_string());
    }

    Ok(AddressTable { by_script_hex, onchain_script_hex, onchain_address })
}

/// v407, for node.rs's test: is this script one of the on-chain balance's, with the table built to this index?
#[cfg(test)]
pub(crate) fn is_onchain_script_for(root: &RootKey, network: Network, max_index: u32, script_hex: &str) -> bool {
    build_address_table(&root.shutdown_xpriv().unwrap(), &root.static_remotekey_xpriv().unwrap(), max_index, network).unwrap().is_onchain_script(script_hex)
}

// ── Outpoint parsing ────────────────────────────────────────────────────────

fn parse_outpoint(outpoint_hex: &str) -> LijResult<(String, u32)> {
    let mut parts = outpoint_hex.split(':');
    let txid = parts
        .next()
        .ok_or_else(|| LijError::Storage("Empty outpoint".into()))?
        .to_string();
    let vout_str = parts
        .next()
        .ok_or_else(|| LijError::Storage("Outpoint missing vout".into()))?;
    let vout: u32 = vout_str
        .parse()
        .map_err(|e| LijError::Storage(format!("Bad vout: {e}")))?;
    Ok((txid, vout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bip39::Mnemonic;

    fn test_root() -> RootKey {
        let mnemonic: Mnemonic =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
                .parse()
                .unwrap();
        RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap()
    }

    #[test]
    fn parse_outpoint_works() {
        let (txid, vout) = parse_outpoint("abc123:5").unwrap();
        assert_eq!(txid, "abc123");
        assert_eq!(vout, 5);
    }

    #[test]
    fn parse_outpoint_rejects_bad_vout() {
        assert!(parse_outpoint("abc123:notanumber").is_err());
    }

    #[test]
    fn parse_outpoint_rejects_no_separator() {
        assert!(parse_outpoint("abc123").is_err());
    }

    #[test]
    fn address_table_includes_known_pinned_address() {
        let root = test_root();
        let shutdown_xpriv = root.shutdown_xpriv().unwrap();
        let static_remotekey_xpriv = root.static_remotekey_xpriv().unwrap();
        let table = build_address_table(
            &shutdown_xpriv,
            &static_remotekey_xpriv,
            5,
            Network::Bitcoin,
        )
        .unwrap();

        // Known coop address at index 0 (verified against BlueWallet)
        let coop_addr_0 = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
        let coop_script = bitcoin::Address::from_str(coop_addr_0)
            .unwrap()
            .require_network(Network::Bitcoin)
            .unwrap()
            .script_pubkey();
        let coop_script_hex = hex::encode(coop_script.as_bytes());
        let matched = table.match_script(&coop_script_hex, Network::Bitcoin);
        assert_eq!(matched.as_deref(), Some(coop_addr_0));

        // Known fc address at index 0
        let fc_addr_0 = "bc1qrffjk8zt6uqsv376pfeqkz524llh425m96neru";
        let fc_script = bitcoin::Address::from_str(fc_addr_0)
            .unwrap()
            .require_network(Network::Bitcoin)
            .unwrap()
            .script_pubkey();
        let fc_script_hex = hex::encode(fc_script.as_bytes());
        let matched = table.match_script(&fc_script_hex, Network::Bitcoin);
        assert_eq!(matched.as_deref(), Some(fc_addr_0));
    }

    #[test]
    fn address_table_returns_none_for_unknown_script() {
        let root = test_root();
        let shutdown_xpriv = root.shutdown_xpriv().unwrap();
        let static_remotekey_xpriv = root.static_remotekey_xpriv().unwrap();
        let table = build_address_table(
            &shutdown_xpriv,
            &static_remotekey_xpriv,
            5,
            Network::Bitcoin,
        )
        .unwrap();
        // Random unrelated script
        let unrelated_hex = "0014000102030405060708090a0b0c0d0e0f1011121314";
        assert_eq!(table.match_script(unrelated_hex, Network::Bitcoin), None);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn watcher_should_poll_initially() {
        let watcher = ClosedChannelWatcher::new();
        assert!(watcher.should_poll("abc", 1000));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn watcher_skips_recently_polled() {
        let watcher = ClosedChannelWatcher::new();
        watcher.set_polled("abc", 1000);
        assert!(!watcher.should_poll("abc", 1030)); // 30s < 60s interval
        assert!(watcher.should_poll("abc", 1061)); // 61s > 60s interval
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn watcher_backs_off_after_max_failures() {
        let watcher = ClosedChannelWatcher::new();
        watcher.set_polled("abc", 1000);
        for _ in 0..MAX_CONSECUTIVE_FAILURES {
            watcher.increment_failures("abc");
        }
        // Within backoff window — should NOT poll
        assert!(!watcher.should_poll("abc", 1000 + POLL_INTERVAL_SECS + 1));
        // After backoff interval — should poll
        assert!(watcher.should_poll("abc", 1000 + BACKOFF_INTERVAL_SECS + 1));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn watcher_clear_failures_resets_to_normal_cadence() {
        let watcher = ClosedChannelWatcher::new();
        watcher.set_polled("abc", 1000);
        for _ in 0..MAX_CONSECUTIVE_FAILURES {
            watcher.increment_failures("abc");
        }
        watcher.clear_failures("abc");
        // Should be back to normal POLL_INTERVAL_SECS
        assert!(watcher.should_poll("abc", 1000 + POLL_INTERVAL_SECS + 1));
    }

    // ── v407: the sweep of a close, by one rule ─────────────────────────────────────────────────────────────────
    // The field case of 2026-12-07, with made-up ids, scripts and amounts: the wallet's own transaction closed a
    // channel with two outputs — one on the wallet's timelocked script (unspent for a week) and one to the
    // provider, which the provider moved three blocks on with a transaction of its own to an address of its own.
    // The record carried that transaction of the provider as "sweep_txid".
    use crate::independent::{EsploraOutspend, EsploraTxStatus, EsploraTxVout};
    use std::collections::HashSet;

    const CLOSE: &str = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
    const PROVIDERS_MOVE: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
    const REAL_SWEEP: &str = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
    // scripts that are nobody's in the table: the wallet's timelocked script, the provider's two addresses
    const TIMELOCKED: &str = "0020d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
    const PROVIDER_P2WPKH: &str = "0014e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5";
    const PROVIDER_P2TR: &str = "5120f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6";

    fn table() -> AddressTable {
        let root = test_root();
        build_address_table(&root.shutdown_xpriv().unwrap(), &root.static_remotekey_xpriv().unwrap(), 5, Network::Bitcoin).unwrap()
    }
    /// the script of the wallet's on-chain address m/84'/0'/0'/0/n, and of the m/525 P2WPKH form at n
    fn onchain_script(n: u32) -> String {
        let secp = Secp256k1::new();
        let k = test_root().shutdown_xpriv().unwrap().derive_priv(&secp, &DerivationPath::from(vec![ChildNumber::from_normal_idx(n).unwrap()])).unwrap();
        let pk = bitcoin::PublicKey::new(k.private_key.public_key(&secp));
        hex::encode(Address::p2wpkh(&bitcoin::CompressedPublicKey(pk.inner), Network::Bitcoin).script_pubkey().as_bytes())
    }
    fn m525_script(n: u32) -> String {
        let secp = Secp256k1::new();
        let k = test_root().static_remotekey_xpriv().unwrap().derive_priv(&secp, &DerivationPath::from(vec![ChildNumber::from_normal_idx(n).unwrap()])).unwrap();
        let pk = bitcoin::PublicKey::new(k.private_key.public_key(&secp));
        hex::encode(Address::p2wpkh(&bitcoin::CompressedPublicKey(pk.inner), Network::Bitcoin).script_pubkey().as_bytes())
    }
    fn tx(txid: &str, outs: &[(&str, u64)]) -> EsploraTx {
        EsploraTx { txid: txid.into(), vouts: outs.iter().map(|(s, v)| EsploraTxVout { scriptpubkey: s.to_string(), value: *v, script_type: String::new(), address: None }).collect(),
            vins: vec![], fee: 0, weight: 0, confirmed: true, block_height: Some(900_121), block_time: None }
    }
    fn unspent() -> EsploraOutspend { EsploraOutspend { spent: false, txid: None, vin: None, status: None } }
    fn spent_by(txid: &str, confirmed: bool) -> EsploraOutspend {
        EsploraOutspend { spent: true, txid: Some(txid.into()), vin: Some(0), status: Some(EsploraTxStatus { confirmed, block_height: if confirmed { Some(900_124) } else { None }, block_hash: None }) }
    }
    fn none() -> HashSet<String> { HashSet::new() }
    fn field_close() -> EsploraTx { tx(CLOSE, &[(TIMELOCKED, 40_000), (PROVIDER_P2WPKH, 55_000)]) }
    fn read(txs: &[EsploraTx]) -> HashMap<String, EsploraTx> { txs.iter().map(|t| (t.txid.clone(), t.clone())).collect() }

    #[test]
    fn v407_the_field_case_the_providers_move_is_not_this_wallets_sweep() {
        let t = table();
        let outspends = vec![unspent(), spent_by(PROVIDERS_MOVE, true)];
        // first look: the spender has to be read
        assert_eq!(look_for_sweep(&field_close(), &outspends, &HashMap::new(), &none(), &t), SweepLook::Read(vec![PROVIDERS_MOVE.to_string()]));
        // read: it pays the provider's own address — not the sweep (until v406 it was recorded as one)
        let providers = tx(PROVIDERS_MOVE, &[(PROVIDER_P2TR, 54_800)]);
        assert!(!pays_onchain_address(&providers, &t));
        assert_eq!(look_for_sweep(&field_close(), &outspends, &read(&[providers]), &none(), &t), SweepLook::NotYet);
        // remembered as not ours: the next minute it is not read again
        let remembered: HashSet<String> = [PROVIDERS_MOVE.to_string()].into_iter().collect();
        assert_eq!(look_for_sweep(&field_close(), &outspends, &HashMap::new(), &remembered, &t), SweepLook::NotYet);
    }

    #[test]
    fn v407_the_real_sweep_is_found_once_it_is_in_a_block() {
        let t = table();
        let sweep = tx(REAL_SWEEP, &[(&onchain_script(3), 39_600)]);
        let remembered: HashSet<String> = [PROVIDERS_MOVE.to_string()].into_iter().collect();
        // sent, not in a block yet: nothing is read, nothing recorded (a transaction that waits can still be replaced)
        let waiting = vec![spent_by(REAL_SWEEP, false), spent_by(PROVIDERS_MOVE, true)];
        assert_eq!(look_for_sweep(&field_close(), &waiting, &HashMap::new(), &remembered, &t), SweepLook::NotYet);
        // in a block: read, then found
        let landed = vec![spent_by(REAL_SWEEP, true), spent_by(PROVIDERS_MOVE, true)];
        assert_eq!(look_for_sweep(&field_close(), &landed, &HashMap::new(), &remembered, &t), SweepLook::Read(vec![REAL_SWEEP.to_string()]));
        assert_eq!(look_for_sweep(&field_close(), &landed, &read(&[sweep.clone()]), &remembered, &t), SweepLook::Found(REAL_SWEEP.to_string()));
        // and with nothing remembered, both spenders read in one go, whatever their order among the outputs
        let providers = tx(PROVIDERS_MOVE, &[(PROVIDER_P2TR, 54_800)]);
        assert_eq!(look_for_sweep(&field_close(), &landed, &HashMap::new(), &none(), &t), SweepLook::Read(vec![REAL_SWEEP.to_string(), PROVIDERS_MOVE.to_string()]));
        assert_eq!(look_for_sweep(&field_close(), &landed, &read(&[sweep.clone(), providers.clone()]), &none(), &t), SweepLook::Found(REAL_SWEEP.to_string()));
        let swapped = tx(CLOSE, &[(PROVIDER_P2WPKH, 55_000), (TIMELOCKED, 40_000)]);
        let landed_swapped = vec![spent_by(PROVIDERS_MOVE, true), spent_by(REAL_SWEEP, true)];
        assert_eq!(look_for_sweep(&swapped, &landed_swapped, &read(&[sweep, providers]), &none(), &t), SweepLook::Found(REAL_SWEEP.to_string()));
    }

    #[test]
    fn v407_a_coin_that_arrived_with_the_close_has_no_sweep_whatever_spends_it_later() {
        // the provider's transaction on a pinned channel: the wallet's money sits on its on-chain address at once.
        // Weeks on the wallet user spends that coin, with change back to another on-chain address of the wallet —
        // a transaction that "spends an output of the close and pays an address of ours", and is no sweep.
        let t = table();
        let close = tx(CLOSE, &[(&onchain_script(2), 80_000), (PROVIDER_P2WPKH, 14_000)]);
        let users_spend = tx(REAL_SWEEP, &[(PROVIDER_P2TR, 50_000), (&onchain_script(4), 29_500)]);
        let outspends = vec![spent_by(REAL_SWEEP, true), unspent()];
        assert_eq!(look_for_sweep(&close, &outspends, &HashMap::new(), &none(), &t), SweepLook::NotYet, "not even read");
        assert_eq!(look_for_sweep(&close, &outspends, &read(&[users_spend]), &none(), &t), SweepLook::NotYet);
    }

    #[test]
    fn v407_an_m525_output_is_swept_like_the_timelocked_one() {
        // the provider's transaction on a channel that is not pinned: the wallet's money sits on an m/525 form and
        // the wallet's sweeper moves it to the on-chain balance
        let t = table();
        let close = tx(CLOSE, &[(&m525_script(1), 70_000), (PROVIDER_P2WPKH, 24_000)]);
        let sweep = tx(REAL_SWEEP, &[(&onchain_script(0), 69_700)]);
        let outspends = vec![spent_by(REAL_SWEEP, true), unspent()];
        assert_eq!(look_for_sweep(&close, &outspends, &read(&[sweep]), &none(), &t), SweepLook::Found(REAL_SWEEP.to_string()));
    }

    fn force_record(holder_is_close: bool, dest: Option<&str>, sweep: Option<&str>, ver: Option<u8>) -> ClosedChannelRecord {
        let mut r = crate::closed_channel_log::record_for_tests();
        r.kind = CloseKind::Force;
        r.closing_txid_hex = Some(CLOSE.into());
        r.closing_confirmed = true;
        r.holder_commitment_txid_hex = Some(if holder_is_close { CLOSE.to_string() } else { "ab".repeat(32) });
        r.destination_address = dest.map(|d| d.to_string());
        r.sweep_txid_hex = sweep.map(|s| s.to_string());
        r.sweep_rule_ver = ver;
        r
    }

    #[test]
    fn v407_which_records_are_looked_at() {
        let t = table();
        let onchain_addr = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";   // m/84'/0'/0'/0/0 of the test words
        let m525_addr = "bc1qrffjk8zt6uqsv376pfeqkz524llh425m96neru";      // m/525'/0/0/0/0
        assert!(t.is_onchain_address(onchain_addr) && !t.is_onchain_address(m525_addr) && t.is_onchain_script(&onchain_script(0)) && !t.is_onchain_script(&m525_script(0)));
        // the wallet's own transaction closed it: looked at every minute until the sweep is recorded under the rule
        let own = force_record(true, Some("unmatched - check on-chain"), None, None);
        assert!(sweep_expected(&own, &t) && sweep_look_wanted(&own, &t));
        assert!(sweep_look_wanted(&force_record(true, Some("unmatched - check on-chain"), None, Some(1)), &t), "still none after a look: looked at again");
        assert!(!sweep_look_wanted(&force_record(true, Some("unmatched - check on-chain"), Some(REAL_SWEEP), Some(1)), &t), "recorded under the rule: done");
        // THE FIELD RECORD: an id from before the rule — looked at
        assert!(sweep_look_wanted(&force_record(true, Some("unmatched - check on-chain"), Some(PROVIDERS_MOVE), None), &t));
        // a record from before the holder's id was kept, destination unmatched: the wallet's own transaction
        let mut old = force_record(false, Some("unmatched - check on-chain"), None, None); old.holder_commitment_txid_hex = None;
        assert!(sweep_expected(&old, &t) && sweep_look_wanted(&old, &t));
        // the provider's transaction, pinned channel — paid the on-chain address directly: NEVER asked about …
        let delivered = force_record(false, Some(onchain_addr), None, None);
        assert!(!sweep_expected(&delivered, &t) && !sweep_look_wanted(&delivered, &t));
        // … unless it carries an id from before the rule: looked at once (and the id taken away without a read)
        let delivered_old_id = force_record(false, Some(onchain_addr), Some(REAL_SWEEP), None);
        assert!(!sweep_expected(&delivered_old_id, &t) && sweep_look_wanted(&delivered_old_id, &t));
        // the provider's transaction, channel not pinned — an m/525 form: a sweep comes
        assert!(sweep_look_wanted(&force_record(false, Some(m525_addr), None, None), &t));
        // never: a cooperative close; a close with no closing transaction yet; a close not resolved
        let mut coop = force_record(true, Some(onchain_addr), None, None); coop.kind = CloseKind::Cooperative;
        assert!(!sweep_look_wanted(&coop, &t));
        let mut no_tx = force_record(true, None, None, None); no_tx.closing_txid_hex = None;
        assert!(!sweep_look_wanted(&no_tx, &t));
        assert!(!sweep_look_wanted(&force_record(false, None, None, None), &t));
    }

    #[test]
    fn v407_what_a_look_changes_on_the_record() {
        let field = force_record(true, Some("unmatched - check on-chain"), Some(PROVIDERS_MOVE), None);
        // the field record before the real sweep lands: the wrong id is taken away
        assert_eq!(sweep_change(&field, &SweepLook::NotYet), SweepChange::TakeAway);
        // … and if the real sweep has landed by the first look: replaced in one step
        assert_eq!(sweep_change(&field, &SweepLook::Found(REAL_SWEEP.into())), SweepChange::Record(REAL_SWEEP.into()));
        // a reading still owed changes nothing
        assert_eq!(sweep_change(&field, &SweepLook::Read(vec![REAL_SWEEP.into()])), SweepChange::Nothing);
        // no id, nothing found: nothing written (no write every minute)
        assert_eq!(sweep_change(&force_record(true, None, None, None), &SweepLook::NotYet), SweepChange::Nothing);
        assert_eq!(sweep_change(&force_record(true, None, None, Some(1)), &SweepLook::NotYet), SweepChange::Nothing);
        // found: recorded
        assert_eq!(sweep_change(&force_record(true, None, None, Some(1)), &SweepLook::Found(REAL_SWEEP.into())), SweepChange::Record(REAL_SWEEP.into()));
        // an id from before the rule that the rule bears out: kept, and marked as under the rule
        assert_eq!(sweep_change(&force_record(false, None, Some(REAL_SWEEP), None), &SweepLook::Found(REAL_SWEEP.into())), SweepChange::Record(REAL_SWEEP.into()));
        // an id under the rule is never taken away by a later look
        assert_eq!(sweep_change(&force_record(true, None, Some(REAL_SWEEP), Some(1)), &SweepLook::NotYet), SweepChange::Nothing);
        assert_eq!(sweep_change(&force_record(true, None, Some(REAL_SWEEP), Some(1)), &SweepLook::Found(REAL_SWEEP.into())), SweepChange::Nothing);
    }

    use std::str::FromStr;
}
