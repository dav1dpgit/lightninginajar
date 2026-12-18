// node.rs — LDK 0.0.123 verified API
// ChannelManager fully wired for invoice creation and payment sending.

use std::sync::{Arc, Mutex};
#[cfg(target_arch = "wasm32")]
use wasm_timer::SystemTime;

use bitcoin::{
    block::{Header, Version as BlockVersion},
    consensus::deserialize as consensus_deserialize,
    hash_types::TxMerkleNode,
    hashes::{Hash, sha256},
    pow::CompactTarget,
    BlockHash, Network,
};
use lightning::{
    chain::{
        BestBlock, Confirm, Watch,
        chainmonitor::ChainMonitor,
        chaininterface::{BroadcasterInterface, FeeEstimator},
        channelmonitor::ChannelMonitor,
    },
    events::EventsProvider,
    ln::{
        channelmanager::{ChainParameters, ChannelManager, ChannelManagerReadArgs, Retry},
        peer_handler::{IgnoringMessageHandler, PeerManager},
    },
    routing::{
        gossip::NetworkGraph,
        router::DefaultRouter,
        scoring::{
            ProbabilisticScorer,
            ProbabilisticScoringDecayParameters,
            ProbabilisticScoringFeeParameters,
        },
    },
    ln::types::ChannelId,
    sign::KeysManager,
    util::{
        config::UserConfig,
        logger::{Logger, Level, Record},
        ser::{ReadableArgs, Writeable},
    },
};
use lightning::routing::router::{Route, RouteHop, Path};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;
use lightning::types::features::{NodeFeatures, ChannelFeatures};

/// v195 (S30): wallet-storage key for the LNURLp preimage pool (JSON map
/// hash_hex -> preimage_hex). Never leaves the device.
const KEY_LNURLP_PREIMAGES: &str = "lij_lnurlp_preimages";
/// v229: the next derivation index for seed-derived LNURLp preimages.
const KEY_LNURLP_NEXT_INDEX: &str = "lij_lnurlp_next_index";
/// v280 (S49, DP GO — Push Key): the pushes this wallet made (hash → PushOut), the next push
/// derivation index, and the pushes this wallet accepted from a link (hash → PushIn). All three
/// ride in the state blob; an accepted push's KEY lives in the LNURLp pool (hash → preimage) so
/// the one claim path finds it when the provider's delivery lands.
/// v403: the look at the waiting parts runs once in this many of the page's one-second ticks.
pub const PARTS_LOOK_EVERY_TICKS: u64 = 5;
const KEY_SENT_LOG: &str = "lij_sent_log";                    // v386: the end of each sent payment (sent_log.rs), keyed by payment hash
const KEY_PUSH_OUT: &str = "lij_push_out";
const KEY_PUSH_NEXT_INDEX: &str = "lij_push_next_index";
const KEY_PUSH_IN: &str = "lij_push_in";
const KEY_ONCHAIN_PAY: &str = "lij_onchain_pay";               // v361: the on-chain pays (Lightning pays on-chain), keyed by H
const KEY_ONCHAIN_PAY_NEXT_INDEX: &str = "lij_onchain_pay_next_index";
/// v229 (DP: "decades"): how long a registered static-address hash stays
/// valid in the wallet's own engine — 30 years. The same number is handed
/// to the LSP as `expires`, so the two sides can never disagree again.
/// v247 (S46): the final CLTV delta on every invoice this wallet mints. LDK 0.2.6 raised its
/// claim buffer (CLTV_CLAIM_BUFFER 18 → 36 blocks), so the least a wallet will ACCEPT is now
/// 42; the 24 carried over from 0.0.123 made every invoice unpayable by a payer that honours
/// it (LND, WoS, the chit rail) while LiJ senders, which use 144 regardless, hid it
/// (2026-09-12, chit spend: FAILURE_REASON_INCORRECT_PAYMENT_DETAILS ×2). 144 is what the
/// engine already puts on its own routes and what the LSP's LNURL hold invoices carry.
const LIJ_INVOICE_FINAL_CLTV: u64 = 144;
const LNURLP_HASH_EXPIRY_SECS: u32 = 946_080_000;
/// v229: how far the claim path searches derived indices when the local
/// cache lacks a hash (a restore, a wiped pool): ~25 ms of hashing in WASM.
const LNURLP_DERIVE_SEARCH_BOUND: u32 = 8192;
/// v224 (S41, DP RULED): the user's EXPLICIT provider choice — a full LspInfo
/// snapshot, so a registry outage cannot strand boot. Written ONLY by
/// wallet.switch_lsp (a user action). Distinct from KEY_LSP_CONFIG, which is
/// "last connected" and gets overwritten by every boot's selection — the very
/// record that could not serve as memory of a choice.
const KEY_CHOSEN_LSP: &str = "lij_chosen_lsp";
use lightning_invoice::{
    Bolt11Invoice, Currency, InvoiceBuilder,
    RouteHint, RouteHintHop, RoutingFees,
};

use crate::{
    broadcaster::LijBroadcaster,
    chain_filter::LijChainFilter,
    cooperative_chain_bridge::CooperativeChainBridge,
    cooperative_chain_handler::CooperativeChainHandler,
    fee_estimator::LijFeeEstimator,
    http_stub::StubEsploraHttp,
    independent::IndependentClient,
    cold_start::ColdStartOrchestrator,
    sync_state::{require_can_receive, require_can_send, SyncState, SyncStateTracker},
    error::{LijError, LijResult},
    key::RootKey,
    lsp::{ActiveLsp, LspClient, LspInfo},
    peer::{build_message_handler, ephemeral_bytes, LijPeerManagerType, LijSocketDescriptor},
    persist::{
        self, LijChannelMonitorPersister, CHANNEL_MANAGER_KEY, MONITOR_KEY_PREFIX,
    },
    close_attempt::{CloseAttemptKind, CloseAttemptRecord},
    closed_channel_log::{ClosedChannelLog, ClosedChannelRecord, CloseKind},
    persisted_counter::PersistedCounter,
    signer::LijSignerProvider,
    storage::{LijStorage, KEY_LSP_CONFIG},
    types::{Balance, ChannelInfo, InvoiceResult, InvoiceWithJitResult, InvoiceJitInfo, PaymentResult, WalletConfig},
};

/// Ceiling knob for cooperative-close fee negotiation, applied as
/// `ChannelConfig.force_close_avoidance_max_fee_satoshis` on every channel we
/// configure. The wallet (when it is the funder, and thus pays the close fee)
/// will accept a negotiated coop-close fee up to `NonAnchorChannelFee + this`;
/// anything higher is rejected and the close falls back to a force close. This
/// bounds a devious LSP from griefing the funder by negotiating an inflated
/// close fee (the fee is burned to miners, not paid to the LSP).
///
/// v75: RAISED from 250 to 3000. The 250 ceiling (v41) was far too tight — two
/// independent nodes (LiJ vs the LSP's LND) routinely disagree on a closing-tx
/// fee by more than 250 sats just from honest fee-estimator divergence, so
/// normal cooperative closes were being rejected and force-closed. That trade
/// was backwards: avoiding a few hundred sats of *miner* fee (which the LSP
/// never receives) cost us a force close + CSV lock + fragile sweep recovery.
/// At 3000 we strongly prefer a clean coop close (funds land directly at the
/// m/84 shutdown script, no CSV, no sweep). A devious LSP still can't profit —
/// the worst it can do is make us overpay miners up to this cap, which is far
/// cheaper than a force close. LDK's default is 1000; we sit above it on
/// purpose. Ignored by LDK on channels where the LSP is the funder.
const COOP_CLOSE_MAX_FEE_OVERAGE_SAT: u64 = 3000;

/// v391 (S72 Wed 2026-11-25, DP 20:56 "Agreed with all. Go." after his 2,267-sat Lightning payment was refused by
/// his own channel): THE CAP ON SMALL PAYMENTS IN FLIGHT. A payment below the channel's dust line cannot be claimed
/// on-chain; LDK caps the total of such payments in flight at (the fee estimate, sat per 1000 weight) × this number,
/// in millisats. LDK's default is 10,000: at the fee floor that is 2,530 sats against a dust line of about 2,503, and
/// LDK also counts the channel's own commitment fee above the estimate against the cap (channel.rs "excess_feerate").
/// With no room for one more payment of dust-line size, LDK reports that size as the channel's minimum and refuses
/// every smaller payment — a 21-sat one too. 50,000 gives about 12,650 sats at the fee floor.
pub const DUST_EXPOSURE_FEERATE_MULTIPLIER: u64 = 50_000;

/// v391: does EVERY one of the wallet's usable channels want more than `amount_msat` for its next payment? → the
/// smallest of their minimums. `minimums`: each usable channel's next_outbound_htlc_minimum_msat. None: at least one
/// channel takes the amount, or there is no usable channel (that is another refusal, said elsewhere).
pub fn own_minimum_refuses(amount_msat: u64, minimums: &[u64]) -> Option<u64> {
    let least = *minimums.iter().min()?;
    if minimums.iter().all(|m| *m > amount_msat) { Some(least) } else { None }
}

/// v391: is `amount_msat` below `minimum_msat` even with a route's fees on top of it? (The first hop carries the
/// amount plus the fees of the hops after it; before a route is known, 1 % and 10 sats is taken as more than any
/// route to a payment this small will add.) Only then is a send refused before a route is asked for.
pub fn clearly_below_minimum(amount_msat: u64, minimum_msat: u64) -> bool {
    amount_msat.saturating_add(amount_msat / 100).saturating_add(10_000) < minimum_msat
}

#[cfg(test)]
mod v391_own_minimum_tests {
    use super::{clearly_below_minimum, own_minimum_refuses, DUST_EXPOSURE_FEERATE_MULTIPLIER};

    #[test]
    fn v391_the_payment_of_2026_11_25_is_named_as_the_channels_own_refusal() {
        // 2,267 sats against a channel whose next minimum LDK reported as 2,503,000 msat
        assert_eq!(own_minimum_refuses(2_267_000, &[2_503_000]), Some(2_503_000));
        assert!(clearly_below_minimum(2_267_000, 2_503_000));
        // a 21-sat payment in the same state
        assert_eq!(own_minimum_refuses(21_000, &[2_503_000]), Some(2_503_000));
        assert!(clearly_below_minimum(21_000, 2_503_000));
    }

    #[test]
    fn v391_one_channel_that_takes_the_amount_is_enough() {
        assert_eq!(own_minimum_refuses(2_267_000, &[2_503_000, 1_000]), None);
        assert_eq!(own_minimum_refuses(2_503_000, &[2_503_000]), None);   // the minimum itself is sent
        assert_eq!(own_minimum_refuses(21_000, &[1_000]), None);          // the usual state: the provider's own small minimum
        assert_eq!(own_minimum_refuses(21_000, &[]), None);               // no usable channel is another refusal
        assert_eq!(own_minimum_refuses(500, &[2_503_000, 3_000_000]), Some(2_503_000));   // the smallest of the minimums is the one named
    }

    #[test]
    fn v391_an_amount_within_a_routes_fees_of_the_minimum_is_left_to_ldk() {
        assert!(!clearly_below_minimum(2_500_000, 2_503_000));   // 3 sats short: the fees of the hops after may carry it over
        assert!(!clearly_below_minimum(2_470_000, 2_503_000));   // 1 % and 10 sats reach it
        assert!(clearly_below_minimum(2_400_000, 2_503_000));
        assert!(!clearly_below_minimum(u64::MAX, 1));            // no overflow
    }

    #[test]
    fn v391_the_cap_at_the_fee_floor() {
        // LDK: cap in msat = the limiting fee rate (sat per 1000 weight) × the multiplier (channel.rs get_max_dust_htlc_exposure_msat)
        assert_eq!(253u64 * DUST_EXPOSURE_FEERATE_MULTIPLIER, 12_650_000);
        assert_eq!(253u64 * 10_000, 2_530_000);   // LDK's default: 27 sats above one payment of 2,503 sats
    }
}

// ── Logger ────────────────────────────────────────────────────────────────────

pub struct LijLogger;
impl Logger for LijLogger {
    fn log(&self, record: Record) {
        match record.level {
            Level::Error => log::error!("[LDK] {}", record.args),
            Level::Warn  => log::warn!("[LDK] {}", record.args),
            Level::Info  => log::info!("[LDK] {}", record.args),
            _            => log::debug!("[LDK] {}", record.args),
        }
    }
}

// ── Chain interfaces ──────────────────────────────────────────────────────────

// NoopBroadcaster removed in Phase 4 step 1 — replaced by LijBroadcaster
// (see broadcaster.rs). Cooperative + independent paths wired in steps 4 & 5.

// StaticFeeEstimator removed in Phase 4 step 2 — replaced by LijFeeEstimator
// (see fee_estimator.rs). Cooperative + independent paths wired in steps 4 & 5.

// ── Concrete LDK types ────────────────────────────────────────────────────────

pub type DynLogger      = Arc<dyn Logger + Send + Sync>;
pub type DynBroadcaster = Arc<dyn BroadcasterInterface + Send + Sync>;
pub type DynFeeEst      = Arc<dyn FeeEstimator + Send + Sync>;
type DynFilter      = Arc<dyn lightning::chain::Filter + Send + Sync>;

type LijNetworkGraph = Arc<NetworkGraph<DynLogger>>;

type LijChainMonitor = ChainMonitor<
    crate::signer::LijChannelSigner,
    DynFilter,
    DynBroadcaster,
    DynFeeEst,
    DynLogger,
    Arc<LijChannelMonitorPersister>,
    Arc<KeysManager>,   // 0.2: the monitor needs an entropy source
>;

/// 0.2: the ChannelManager takes a MessageRouter (onion-message routing for BOLT 12 /
/// async payments).
/// v405, BOLT 12 STAGE 0 (docs/design/bolt12/stage0-r1.md, -r2.md): the router is our own. The library's default
/// sends an onion message straight to the destination's first node; a LiJ wallet connects to its provider only, so
/// a message for any other node goes through the provider. It is asked only when an onion message is made — which
/// happens only with the BOLT 12 test switch on.
type LijMessageRouter = Arc<crate::offers_stage0::ViaProviderRouter<
    LijNetworkGraph, DynLogger, Arc<KeysManager>,
>>;

/// v405, BOLT 12 STAGE 0: the library's onion messenger. It stands in the peer manager's onion-message slot behind
/// offers_stage0::OnionSlot (to v407 a switch stood there and it was "ignore" when off; v408 took the switch out). Offers go to the channel
/// manager through the test's recorder; async payments, DNS names and custom onion messages stay "ignore".
pub type LijOnionMessenger = lightning::onion_message::messenger::OnionMessenger<
    Arc<KeysManager>,
    Arc<KeysManager>,
    DynLogger,
    Arc<LijChannelManager>,
    LijMessageRouter,
    Arc<crate::offers_stage0::Stage0Offers<Arc<LijChannelManager>>>,
    Arc<IgnoringMessageHandler>,
    Arc<IgnoringMessageHandler>,
    Arc<IgnoringMessageHandler>,
>;

type LijRouter = Arc<DefaultRouter<
    LijNetworkGraph,
    DynLogger,
    Arc<KeysManager>,
    Arc<Mutex<ProbabilisticScorer<LijNetworkGraph, DynLogger>>>,
    ProbabilisticScoringFeeParameters,
    ProbabilisticScorer<LijNetworkGraph, DynLogger>,
>>;

pub type LijChannelManager = ChannelManager<
    Arc<LijChainMonitor>,
    DynBroadcaster,
    Arc<KeysManager>,
    Arc<KeysManager>,
    Arc<LijSignerProvider>,
    DynFeeEst,
    LijRouter,
    LijMessageRouter,
    DynLogger,
>;

/// 0.2 replacement for `lightning_invoice::payment::payment_parameters_from_invoice`
/// (the helper moved into rust-lightning and changed shape). Same tuple as before.
fn payment_parameters_from_invoice(
    invoice: &Bolt11Invoice,
) -> Result<(lightning::types::payment::PaymentHash, lightning::ln::channelmanager::RecipientOnionFields, lightning::routing::router::RouteParameters), ()> {
    use lightning::routing::router::{PaymentParameters, RouteParameters};
    use lightning::ln::channelmanager::RecipientOnionFields;
    use bitcoin::hashes::Hash;
    let amt_msat = invoice.amount_milli_satoshis().ok_or(())?;
    let payment_hash = lightning::types::payment::PaymentHash(invoice.payment_hash().to_byte_array());
    let recipient_onion = RecipientOnionFields::secret_only(*invoice.payment_secret());
    let params = PaymentParameters::from_bolt11_invoice(invoice);
    let route_params = RouteParameters::from_payment_params_and_value(params, amt_msat);
    Ok((payment_hash, recipient_onion, route_params))
}

// ── SpendableOutputs diagnostic log (temp) ──────────────────────────────────
// Records every SpendableOutputDescriptor as it arrives at the event handler —
// INCLUDING ones excluded from the sweeper by the v128 exclude_static_outputs
// rule — so we can confirm what variant + destination an anchors coop close
// emits (the m/525 P2WSH-anchor exclusion diagnosis). WASM is single-threaded,
// so a thread_local ring buffer is safe and avoids threading a field through
// the Node constructor. Remove with the rest of the temp diagnostics.
thread_local! {
    static SPENDABLE_OUTPUTS_LOG: std::cell::RefCell<Vec<String>> =
        std::cell::RefCell::new(Vec::new());
    // Companion log: every ChannelClosed event + force-close invocation, with
    // timestamps, so we can see the SEQUENCE for a channel (e.g. did a coop
    // ChannelClosed fire AND a force close, and in what order?). Resolves the
    // contradiction where the record says LocallyInitiatedCooperativeClosure but
    // a force-close-shaped tx confirmed on-chain. Temp; remove with the rest.
    static CLOSE_EVENT_LOG: std::cell::RefCell<Vec<String>> =
        std::cell::RefCell::new(Vec::new());
}

pub fn spendable_log_record(line: String) {
    SPENDABLE_OUTPUTS_LOG.with(|l| {
        let mut v = l.borrow_mut();
        v.push(line);
        // Cap so it can't grow unbounded; keep the most recent 50.
        let len = v.len();
        if len > 50 { v.drain(0..len - 50); }
    });
}

pub fn spendable_log_dump() -> Vec<String> {
    SPENDABLE_OUTPUTS_LOG.with(|l| l.borrow().clone())
}

pub fn close_event_record(line: String) {
    CLOSE_EVENT_LOG.with(|l| {
        let mut v = l.borrow_mut();
        v.push(line);
        let len = v.len();
        if len > 50 { v.drain(0..len - 50); }
    });
}

pub fn close_event_dump() -> Vec<String> {
    CLOSE_EVENT_LOG.with(|l| l.borrow().clone())
}

// v149 TEMP diagnostic helpers: read a SpendableOutputDescriptor's output value
// and a short kind label. Remove with the spend-attempt diagnostic.
fn descriptor_value_sats(d: &lightning::sign::SpendableOutputDescriptor) -> u64 {
    use lightning::sign::SpendableOutputDescriptor as SOD;
    match d {
        SOD::StaticOutput { output, .. } => output.value.to_sat(),
        SOD::DelayedPaymentOutput(o) => o.output.value.to_sat(),
        SOD::StaticPaymentOutput(o) => o.output.value.to_sat(),
    }
}
fn descriptor_kind(d: &lightning::sign::SpendableOutputDescriptor) -> &'static str {
    use lightning::sign::SpendableOutputDescriptor as SOD;
    match d {
        SOD::StaticOutput { .. } => "StaticOutput",
        SOD::DelayedPaymentOutput(_) => "DelayedPaymentOutput",
        SOD::StaticPaymentOutput(_) => "StaticPaymentOutput",
    }
}

// ── Node ──────────────────────────────────────────────────────────────────────

/// v213 (DP: "evil-LSP reserve"): the reserve the WALLET USER demands the LSP
/// maintain on its side, in proportional millionths — the user's priced
/// distrust of a business counterparty. Applied to NEW channels only (BOLT2:
/// fixed at handshake). ppm 0 rides LDK's MIN_THEIR_CHAN_RESERVE_SATOSHIS
/// clamp = exactly 1,000 sats on any channel. Default 10_000 ppm = 1%.
/// Page persists the choice and re-applies at boot (quorum pattern).
/// v214 (DP): default = 0 ppm — LDK's MIN_THEIR_CHAN_RESERVE clamp makes that
/// exactly 1,000 sats on any channel, matching the dial's shipped default.
/// Engine and page now agree with no boot-apply dependency.
pub static LSP_RESERVE_PPM: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

// ── v216 (S36, O6 fee headroom → exact-fee, DP GREEN) ────────────────────────
// The 2% blanket shave is retired. These statics carry the LIVE-SEEN LSP
// first-hop fee policy (fee_base_msat, fee_proportional_millionths), cached
// from every route-build response that passes through the wallet — the scan-
// time quote and the send path both feed it. Until the first sighting the
// UNSEEN defaults are deliberately conservative (base 1,000 msat, 0.1% ppm —
// still ~20× tighter than the old 2%); the first quote replaces them.
pub static LSP_FEE_BASE_MSAT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static LSP_FEE_PPM: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static LSP_FEE_SEEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// O6 fee-rate race margin (sats), user-dialable (page persists + boot-applies;
/// WALLET → Controls). Subtracted ONCE, at the aggregate, inside
/// max_sendable_sats — covers a fee-policy move between quote and dispatch.
/// Default 10; dial down to Zero (exact) is honest when the policy is pinned.
pub static FEE_MARGIN_SATS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(10);
/// v312 (S57, DP 2026-10-07 17:55, ruling (a)): this wallet takes only channels its 12 words can recover — static remote
/// key, no anchors. The last refused inbound open (unix ms, its funding sats), read by the page (anchors_refused_json)
/// so a receive that fails on it says why, in plain sight.
pub static ANCHORS_REFUSED_AT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static ANCHORS_REFUSED_SATS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// v363 (wallet trusts LSP — crate::jit_funding, THE WATCH): sats this wallet owns in inbound zero-conf channels whose
/// funding transaction nobody has seen (books and quorum) for WATCH_FLOOR_MS — a provider that took the payment and has
/// not published. 0 = nothing to say. The page reads them (jit_funding_watch_json) for the health pane's row; the tape
/// gets a line every 30 s while it holds. JIT_NEVER_FUNDED_DROPS counts the channels dropped under the rule since load.
pub static JIT_UNPUBLISHED_SATS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static JIT_UNPUBLISHED_CHANNELS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static JIT_UNPUBLISHED_SINCE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static JIT_NEVER_FUNDED_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// v312: a channel type the wallet's recovery promise covers — static remote key and no anchors of either kind (the
/// m/84 pin needs a plain to_remote; an anchors to_remote is a P2WSH with a CSV the 12 words alone cannot spend).
pub fn channel_type_words_recoverable(ct: &lightning::types::features::ChannelTypeFeatures) -> bool {
    ct.supports_static_remote_key()
        && !ct.supports_anchors_zero_fee_htlc_tx()
        && !ct.supports_anchors_nonzero_fee_htlc_tx()
}

/// The policy in force right now: live-seen values, else the unseen defaults.
pub fn lsp_fee_policy_now() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    if LSP_FEE_SEEN.load(Relaxed) {
        (LSP_FEE_BASE_MSAT.load(Relaxed), LSP_FEE_PPM.load(Relaxed))
    } else {
        (1_000, 1_000)
    }
}

/// Record a sighted LSP first-hop policy (from lsp_first_hop_policy in any
/// route-build response). Every sighting refreshes the cache.
pub fn record_lsp_fee_policy(base_msat: u64, ppm: u64) {
    use std::sync::atomic::Ordering::Relaxed;
    LSP_FEE_BASE_MSAT.store(base_msat, Relaxed);
    LSP_FEE_PPM.store(ppm.min(1_000_000), Relaxed);
    LSP_FEE_SEEN.store(true, Relaxed);
    log::info!("[O6-fee] LSP first-hop policy recorded: base={} msat, ppm={}", base_msat, ppm);
}

/// v216 THE ONE LAW (replaces every ×98/100 site — change NOTHING here
/// without changing max_sendable_sats + mpp_plan + the ExceedsTotal fallback
/// together): the largest amount DELIVERABLE through a capacity of cap_msat
/// once the LSP forward fee rides on top —
///   amt + base + amt·ppm/1e6 ≤ cap  ⇒  amt = (cap − base)·1e6/(1e6 + ppm)
/// u128 interim so a multi-BTC cap cannot overflow.
pub fn fee_adjusted_deliverable_msat(cap_msat: u64) -> u64 {
    let (base, ppm) = lsp_fee_policy_now();
    if cap_msat <= base { return 0; }
    (((cap_msat - base) as u128) * 1_000_000u128 / (1_000_000u128 + ppm as u128)) as u64
}

/// v216: the exact sender-side fee for delivering `amount_msat` (self-hop on
/// amount + downstream fees), given `downstream_fees_msat` from LND's
/// QueryRoutes total (0 on the common one-hop/synth path). Ceil'd to msat.
pub fn quote_self_hop_fee_msat(amount_msat: u64, downstream_fees_msat: u64) -> u64 {
    let (base, ppm) = lsp_fee_policy_now();
    let forwarded = (amount_msat as u128) + (downstream_fees_msat as u128);
    let prop = (forwarded * ppm as u128 + 999_999) / 1_000_000;
    (base as u128 + prop) as u64
}

/// v216: parse a /v1/route/build response for quoting — records any
/// lsp_first_hop_policy sighting, reads routes[0].total_fees_msat (LND emits
/// int64s as strings), and returns the TOTAL sender fee in msat for
/// delivering amount_msat: downstream + self-hop-on-(amount+downstream).
/// BOLT 12 STEP 1 (docs/design/bolt12/step1-r2.md, section 3 — DP 2026-12-08 06:51 "Fold it in now and test it
/// well."): THE ONE READING OF WHAT IS TO BE PAID. Every send function that parsed the invoice text at its top now
/// reads it here. For an invoice (BOLT 11) each answer below is the expression that function held before, moved
/// here unchanged (`the_one_reading_tests` holds each against the old expression). For the handle of an offer's
/// invoice (`offerpay:<request id>`, crate::offers) the answers describe the payment in its OPEN FORM: a plain
/// payment to the FIRST NODE of the chosen hidden route, of the amount that must arrive there.
pub(crate) enum PayText {
    Invoice(Box<lightning_invoice::Bolt11Invoice>),
    Offer(Box<crate::offers::OfferPay>),
}

/// Read the text a send function was handed: the handle of an offer's invoice, else an invoice. A handle whose
/// invoice is not paid (none kept, paid before, expired, …) refuses with "offer:<code>".
pub(crate) fn pay_text(text: &str) -> LijResult<PayText> {
    if let Some(view) = crate::offers::pay_view(text, crate::storage::now_ms() / 1000) {
        return view.map(|of| PayText::Offer(Box::new(of))).map_err(LijError::Payment);
    }
    let invoice = text.trim().parse::<lightning_invoice::Bolt11Invoice>()
        .map_err(|e| LijError::Payment(format!("Invalid invoice: {:?}", e)))?;
    Ok(PayText::Invoice(Box::new(invoice)))
}

impl PayText {
    /// The payment hash and what the payee's onion carries.
    pub(crate) fn identity(&self) -> LijResult<(lightning::types::payment::PaymentHash, lightning::ln::channelmanager::RecipientOnionFields)> {
        match self {
            // v194 (S29) / v187 (S27): payment_parameters_from_invoice ERRORS on amountless invoices, and only the
            // identity pair is used. Amount-ful invoices take the ORIGINAL call; amountless constructs the same pair.
            PayText::Invoice(invoice) => if invoice.amount_milli_satoshis().is_some() {
                let (h, o, _route_params) =
                    payment_parameters_from_invoice(invoice)
                    .map_err(|e| LijError::Payment(format!("Invoice params error: {:?}", e)))?;
                Ok((h, o))
            } else {
                use bitcoin::hashes::Hash as _;
                Ok((
                    lightning::types::payment::PaymentHash(invoice.payment_hash().to_byte_array()),
                    lightning::ln::channelmanager::RecipientOnionFields::secret_only(
                        *invoice.payment_secret(),
                    ),
                ))
            },
            // the hidden route carries what the payee needs: the onion's own fields are empty (the library's own form)
            PayText::Offer(of) => Ok((of.payment_hash, lightning::ln::channelmanager::RecipientOnionFields::spontaneous_empty())),
        }
    }
    pub(crate) fn payment_hash_bytes(&self) -> [u8; 32] {
        match self {
            PayText::Invoice(invoice) => { use bitcoin::hashes::Hash as _; invoice.payment_hash().to_byte_array() }
            PayText::Offer(of) => of.payment_hash.0,
        }
    }
    /// What must arrive at the destination: the invoice's own amount (None for an open invoice); for an offer the
    /// payee's amount and the hidden route's fee on it.
    pub(crate) fn amount_msat(&self) -> Option<u64> {
        match self {
            PayText::Invoice(invoice) => invoice.amount_milli_satoshis(),
            PayText::Offer(of) => Some(of.must_arrive_msat),
        }
    }
    /// The destination: the invoice's payee; for an offer the hidden route's first node.
    pub(crate) fn dest_pubkey_hex(&self) -> String {
        match self {
            PayText::Invoice(invoice) => hex::encode(invoice.recover_payee_pub_key().serialize()),
            PayText::Offer(of) => hex::encode(of.first_node.serialize()),
        }
    }
    /// The final block delta: the invoice's; for an offer the hidden route's and the wallet's added blocks.
    pub(crate) fn final_cltv_delta(&self) -> u32 {
        match self {
            PayText::Invoice(invoice) => invoice.min_final_cltv_expiry_delta() as u32,
            PayText::Offer(of) => of.final_cltv_delta,
        }
    }
    /// The route hints for the provider's route call, in LND's form. An offer has none: its first node is public.
    pub(crate) fn route_hints_json(&self) -> Vec<serde_json::Value> {
        match self {
            PayText::Invoice(invoice) => invoice.route_hints().iter().map(|hint| {
                serde_json::json!({
                    "hop_hints": hint.0.iter().map(|hop| {
                        serde_json::json!({
                            "node_id": hex::encode(hop.src_node_id.serialize()),
                            "chan_id": hop.short_channel_id.to_string(),
                            "fee_base_msat": hop.fees.base_msat,
                            "fee_proportional_millionths": hop.fees.proportional_millionths,
                            "cltv_expiry_delta": hop.cltv_expiry_delta as u32,
                        })
                    }).collect::<Vec<_>>(),
                })
            }).collect(),
            PayText::Offer(_) => Vec::new(),
        }
    }
    /// May the payment be made in shards.
    pub(crate) fn supports_mpp(&self) -> bool {
        match self {
            PayText::Invoice(invoice) => invoice.features()
                .map(|f| f.supports_basic_mpp())
                .unwrap_or(false),
            PayText::Offer(of) => of.supports_mpp,
        }
    }
    pub(crate) fn offer(&self) -> Option<&crate::offers::OfferPay> {
        match self { PayText::Offer(of) => Some(of), PayText::Invoice(_) => None }
    }
    /// The total a shard plan is made for, over `channels` usable channels: the amount itself; for an offer with
    /// the room each further shard's base fee needs (crate::offers::plan_total_msat — the hidden end does not
    /// spend the room).
    pub(crate) fn plan_total_msat(&self, amount_msat: u64, channels: usize) -> LijResult<u64> {
        match self {
            PayText::Invoice(_) => Ok(amount_msat),
            PayText::Offer(of) => crate::offers::plan_total_msat(of.payee_msat, of.hidden.payinfo.fee_base_msat, of.hidden.payinfo.fee_proportional_millionths, channels)
                .ok_or_else(|| LijError::Payment(crate::offers::refusal("amount_above_maximum"))),
        }
    }
}

/// BOLT 12 Step 1: what Review shows for an offer's invoice, from what the fee quote worked out for the open form.
/// In: the amount the quote was made for (what must arrive at the hidden route's first node) and the open route's
/// fee. Out: (the payee's amount, the open route's fee and the hidden route's fee). Any other text: unchanged.
pub fn offer_quote_view(text: &str, amount_msat: u64, fee_msat: u64) -> (u64, u64) {
    match crate::offers::pay_view(text, crate::storage::now_ms() / 1000) {
        Some(Ok(of)) => (of.payee_msat, fee_msat.saturating_add(of.must_arrive_msat.saturating_sub(of.payee_msat))),
        _ => (amount_msat, fee_msat),
    }
}

/// v216: invoice amount in msat — invoice-fixed, else the override (sats),
/// else an error naming the open-invoice case. Core-side so lij-wasm needs
/// no lightning-invoice dependency of its own.
/// BOLT 12 Step 1: for the handle of an offer's invoice, the amount that must arrive at the hidden route's first node.
pub fn invoice_amount_msat(bolt11: &str, amount_sats_override: Option<u64>) -> Result<u64, crate::error::LijError> {
    if let Some(view) = crate::offers::pay_view(bolt11, crate::storage::now_ms() / 1000) {
        return view.map(|of| of.must_arrive_msat).map_err(crate::error::LijError::Payment);
    }
    let inv = bolt11.trim().parse::<lightning_invoice::Bolt11Invoice>()
        .map_err(|e| crate::error::LijError::Payment(format!("invoice decode: {:?}", e)))?;
    match inv.amount_milli_satoshis() {
        Some(m) => Ok(m),
        None => amount_sats_override
            .map(|s| s.saturating_mul(1000))
            .ok_or_else(|| crate::error::LijError::Payment(
                "open invoice — amount_sats_override required".into())),
    }
}

/// S45 (DP): the route-build request for a PUBKEY destination (no invoice) —
/// the same body prepare_lsp_route_request builds from a bolt11, minus the
/// hints. Lets Max price a route to another LSP's node before any invoice
/// exists (an LNURL address served by that LSP). Returns (url, body).
pub fn prepare_route_quote_to_pubkey(dest_pubkey_hex: &str, route_endpoint: &str, amount_sats: u64) -> LijResult<(String, String)> {
    let pk = dest_pubkey_hex.trim().to_lowercase();
    if pk.len() != 66 || !pk.chars().all(|c| c.is_ascii_hexdigit()) || !(pk.starts_with("02") || pk.starts_with("03")) {
        return Err(LijError::Payment("destination must be a 33-byte hex node key".into()));
    }
    if amount_sats == 0 {
        return Err(LijError::Payment("amount must be positive".into()));
    }
    let url = format!("{}/v1/route/build", route_endpoint.trim_end_matches('/'));
    let body = serde_json::json!({
        "destination": pk,
        "amount_sat": amount_sats,
        "route_hints": [],
    }).to_string();
    Ok((url, body))
}

pub fn quote_total_fee_msat_from_response(response_text: &str, amount_msat: u64) -> u64 {    let parsed: Option<serde_json::Value> = serde_json::from_str(response_text).ok();
    let mut downstream: u64 = 0;
    if let Some(v) = parsed.as_ref() {
        if let Some(policy) = v.get("lsp_first_hop_policy") {
            let base = policy.get("fee_base_msat").and_then(|x| x.as_str()).and_then(|s| s.parse().ok());
            let ppm = policy.get("fee_proportional_millionths").and_then(|x| x.as_u64());
            if let (Some(b), Some(p)) = (base, ppm) { record_lsp_fee_policy(b, p); }
        }
        downstream = v.get("routes")
            .and_then(|r| r.get(0))
            .and_then(|r0| r0.get("total_fees_msat"))
            .and_then(|f| f.as_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
    }
    downstream + quote_self_hop_fee_msat(amount_msat, downstream)
}

/// v219 (DEFECT B): realm-global socket-id sequence — see next_socket_id().
static NEXT_SOCKET_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// v389 (F2b): a socket number from the same realm-global sequence, taken without a wallet — the check connection is
/// opened beside the wallet, not through it (check_conn.rs).
pub fn next_socket_id_global() -> u64 {
    NEXT_SOCKET_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// v273 (S48, DP): one claimed inbound payment — the exact msat, the counterparty's skim, and the
/// HTLCs that made it up as `(channel id hex, value msat)` (several for an MPP receive).
#[derive(Clone, Debug)]
pub struct ClaimedRecord {
    pub msat: u64,
    pub skim_msat: u64,
    pub parts: Vec<(String, u64)>,
}

/// v295 (S52, DP "yes 1-4"): the page's "the app is in front again" signal, set without the wallet lock
/// (note_foreground's try_lock is skipped whenever a sync holds the wallet); the tick takes it.
pub static STREAM_CHECK_WANTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn request_stream_check() {
    STREAM_CHECK_WANTED.store(true, std::sync::atomic::Ordering::Release);
}

/// v295 (S52): the tick's watch over the provider's chain stream (see background_tick, the stream block).
#[derive(Default)]
pub struct StreamWatch {
    /// Wall clock of the previous tick (ms); a gap of 2 minutes or more = the page was frozen (iOS hides it).
    pub last_tick_ms: std::sync::atomic::AtomicU64,
    /// A checked ask in flight: when it was sent (ms; 0 = none) and the stream's message count then.
    pub ask_ms: std::sync::atomic::AtomicU64,
    pub ask_msgs: std::sync::atomic::AtomicU64,
    /// Since when the independent sources' tip has been above the stream's (ms; 0 = not behind).
    pub behind_since_ms: std::sync::atomic::AtomicU64,
    /// The last checked ask (ms) — checks at most once a minute.
    pub last_check_ms: std::sync::atomic::AtomicU64,
    /// The last time a silent connection was dropped (ms) — at most once a minute.
    pub last_drop_ms: std::sync::atomic::AtomicU64,
}

pub struct LijNode {
    pub config: WalletConfig,
    /// v295 (S52): the chain stream's watch.
    pub stream_watch: StreamWatch,
    pub network: Network,
    /// v249: tick_count of the last stream-loss re-subscribe (throttle, 60 s); 0 = none.
    pub last_resubscribe_tick: std::sync::atomic::AtomicU64,
    root_key: Arc<RootKey>,
    active_lsp: Option<ActiveLsp>,
    /// v349 (S61, Step A): the wallet's Reach preference (lsp::ROUTE_PREF_*), handed in from the page's config at init
    /// and applied in connect_lsp — the one place a provider's door is chosen; relink_active_lsp moves to another door.
    route_pref: String,
    /// v349: what the last connect decided about doors, for the page's card (e.g. why no provider was connected).
    route_note: Option<String>,
    keys_manager: Arc<KeysManager>,
    signer_provider: Arc<LijSignerProvider>,
    outstanding_close_attempts: Arc<Mutex<std::collections::HashMap<ChannelId, CloseAttemptRecord>>>,
    /// v178 (close-awareness): funding outpoints ("txid:vout") the walker has
    /// seen spent by a still-UNCONFIRMED tx, mapped to the spending txid.
    /// Written by check_funding_outpoints_for_spends; read by get_channels to
    /// surface "closing — in the mempool" to the display layer. Entries clear
    /// when the spend confirms (eviction takes over) or evaporates (RBF).
    funding_spend_sightings: Arc<Mutex<std::collections::HashMap<String, String>>>,
    /// v8: Per-payment outcome tracking for Phase 10b retry mechanism.
    /// Populated by the event handler when PaymentSent / PaymentPathFailed / PaymentFailed
    /// events fire. Keyed by PaymentId (not PaymentHash) so retries with a
    /// freshly-generated PaymentId can be distinguished from prior attempts'
    /// outcomes (PaymentHash is constant across retries of the same invoice).
    /// Drained by send_payment_with_retries after each attempt.
    payment_outcomes: Arc<Mutex<std::collections::HashMap<lightning::ln::channelmanager::PaymentId, PaymentOutcome>>>,
    /// v206: hashes of inbound payments the engine has actually CLAIMED this
    /// session (PaymentClaimed fired) -> sats. The frontend ledger completes a
    /// pending receive only when its payment_hash appears here, replacing the
    /// unsound balance-delta heuristic that could fabricate "received" rows from
    /// a resync balance blip. In-memory / per-session by design.
    /// v273 (S48, DP): the record keeps the claim in msat, the counterparty's skim (0 unless
    /// underpaying HTLCs are accepted) and the HTLCs' channels with their msat — the page's
    /// ledger records the exact amount and, for the Sendable book, which channel took it.
    claimed_payments: Arc<Mutex<std::collections::HashMap<String, ClaimedRecord>>>,
    /// v274 (S48, DP — the Sendable book): the channel(s) each SETTLED outbound payment left by —
    /// payment hash hex → [(channel id hex, msat over that channel = the part's value + its fees)],
    /// one entry per successful path (PaymentPathSuccessful; several for an MPP send). In-memory /
    /// per-session, like claimed_payments; LDK replays the events at relaunch.
    sent_parts: Arc<Mutex<std::collections::HashMap<String, Vec<(String, u64)>>>>,
    /// v274: our reserve per channel id hex as last listed — written into the closed-channel record
    /// at ChannelClosed (the channel is gone from list_channels by then).
    chan_reserves: Arc<Mutex<std::collections::HashMap<String, u64>>>,
    /// v334: the funding's block height per channel id hex as last listed (from the short channel id) — written into
    /// the closed-channel record at ChannelClosed, when the channel is gone from list_channels.
    chan_funding_heights: Arc<Mutex<std::collections::HashMap<String, u32>>>,
    /// v397: for every listed channel not yet closing, whether this side's closing address was fixed at the opening —
    /// kept for the channel's closed record (the fact is gone from the library once a close begins).
    chan_close_addr_fixed: Arc<Mutex<std::collections::HashMap<String, bool>>>,
    /// v267 (S47, DP): self-funded opens whose funding tx could not be built this session —
    /// `(temp channel id hex, channel value sats, reason, ms)`. The page's open-retry loop reads
    /// them to stop retrying an open that will fail the same way again, and to clear its
    /// "moving to Lightning" marks. In-memory / per-session, like claimed_payments.
    open_failures: Arc<Mutex<Vec<(String, u64, String, u64)>>>,
    /// Phase 1b (Mix, v0.10 §6.2 — S58 step 11b): the channels a Mix pool funds, by the open's nonce — what the pool
    /// machine needs of each (the funding script, the counterparty's signature, a close) while the attempt runs.
    /// In memory: a channel outlives the page in the manager; this map is only the attempt's view of it.
    pool_channels: Arc<Mutex<std::collections::HashMap<u32, PoolChannel>>>,
    /// Pool channels this wallet dropped itself (a stop before the coin signature; a coin spent elsewhere) — their
    /// ChannelClosed is a dropped open, never filed as a close.
    pool_drops: Arc<Mutex<std::collections::HashSet<ChannelId>>>,
    /// v363 (wallet trusts LSP, crate::jit_funding): JIT channels whose funding the provider never published, dropped
    /// under the rule — by the funding outpoint "txid:vout". Persisted (NEVER_FUNDED_KEY); loaded at boot; the
    /// ChannelClosed handler files no close for them, every monitor reader skips them, and `restore` archives their
    /// monitor keys before loading.
    never_funded: Arc<Mutex<std::collections::HashMap<String, crate::jit_funding::NeverFunded>>>,
    /// v403 (crate::parts_wait): the incomplete payments in parts this wallet holds, with the time each was first seen.
    /// Read from storage at the start (the time must outlive a restart), written on every change.
    parts_wait: Arc<Mutex<crate::parts_wait::Book>>,
    /// v403: the unix second since which a channel has been usable without a break in this run; None while none is.
    parts_linked_since: Arc<Mutex<Option<u64>>>,
    /// v364: the audit's drop decisions (channel id, counterparty, outpoint key), made in the async block on the
    /// provider's answer and CARRIED OUT by the next synchronous tick on a FRESH view — never on the view taken before
    /// the HTTP round trip (the review, finding 6).
    jit_audit_drops: Arc<Mutex<Vec<(ChannelId, bitcoin::secp256k1::PublicKey, String)>>>,
    #[allow(deprecated)]
    closed_channel_watcher: crate::closed_channel_watcher::ClosedChannelWatcher,
    network_graph: LijNetworkGraph,
    scorer: Arc<Mutex<ProbabilisticScorer<LijNetworkGraph, DynLogger>>>,
    storage: Arc<dyn LijStorage>,
    chain_monitor: Option<Arc<LijChainMonitor>>,
    /// LDK's [`lightning::util::sweep::OutputSweeper`], wired to sweep all
    /// `SpendableOutputDescriptor`s emitted by ChannelMonitor to BIP84
    /// destinations at `m/84'/0'/0'/0/n`. Set during `restore()` or
    /// `init_channel_manager()` (immediately after chain_monitor). `None`
    /// before init completes. Event hookup lands in sub-step 2.3.
    output_sweeper: Option<Arc<crate::sweeper::LijOutputSweeper>>,
    channel_manager: Option<Arc<LijChannelManager>>,
    peer_manager: Option<Arc<LijPeerManagerType>>,
    /// v405, BOLT 12 STAGE 0: set with the peer manager, and ONLY when the BOLT 12 test switch was on then.
    onion_messenger: Option<Arc<LijOnionMessenger>>,
    broadcaster: Arc<LijBroadcaster>,
    fee_estimator: Arc<LijFeeEstimator>,
    chain_filter: Arc<LijChainFilter>,
    cooperative_chain: Arc<CooperativeChainHandler>,
    cooperative_bridge: Arc<CooperativeChainBridge>,
    chain_coordinator: Arc<Mutex<crate::chain_coordinator::ChainCoordinator>>,
    independent: Arc<IndependentClient>,
    sync_state: Arc<SyncStateTracker>,
    cold_start: Arc<ColdStartOrchestrator>,
    last_independent_fetch_tick: std::sync::atomic::AtomicU64,
    /// FLAP FIX: false until the funding-outpoint reconcile has completed one
    /// full pass (every live funding outpoint definitively queried against the
    /// Esplora quorum, every confirmed spend evicted). While false,
    /// background_tick runs the spend-walker eagerly so a channel the LSP
    /// force-closed while we were offline is evicted before LDK's reestablish
    /// loop can flap the peer. After first success we drop to maintenance cadence.
    #[allow(dead_code)]
    funding_reconcile_done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Guards against launching overlapping reconcile passes while a slow or
    /// rate-limited (429) Esplora query is still in flight.
    #[allow(dead_code)]
    funding_reconcile_inflight: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// FLAP FIX: consecutive incomplete reconcile passes. After
    /// EAGER_FAIL_THRESHOLD, the eager cadence widens (see background_tick) so a
    /// persistently rate-limited (429) Esplora isn't hammered every 3 ticks.
    #[allow(dead_code)]
    funding_reconcile_failures: std::sync::Arc<std::sync::atomic::AtomicU32>,
    /// AUTO-BACKUP: set true whenever channel state is persisted. The frontend's
    /// slow backup tick snapshots + pushes the encrypted state to enabled sinks
    /// and clears it. Cleared at snapshot time, so any change during the push
    /// re-dirties it; re-set on push failure to retry next tick.
    backup_dirty: std::sync::Arc<crate::storage::DirtyFlag>,   // v359: mirrored in storage (lij:backup_pending)
    /// S21 item 2: flipped by the monitor persister on every monitor write so
    /// the tick persists the manager promptly (never trails a commitment).
    manager_dirty: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// v309: the hash of the manager bytes last saved — the cloud copy is marked out of date only when they change
    last_cm_hash: std::sync::Mutex<Option<[u8; 32]>>,
    /// S21 item 2: monotonic stamp shared with the monitor persister.
    persist_seq: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// S21 item 2: set at load when stamps show the manager stale vs monitors.
    persist_skew: std::sync::atomic::AtomicBool,
    /// DIAGNOSTICS: increments once per spend-walk pass (bumped in
    /// background_tick after each `check_funding_outpoints_for_spends`). The
    /// frontend reads this via `diagnostics_json` to confirm the background
    /// loop is actually running on the device — notably on iOS, where Safari
    /// throttles/suspends background JS. A stale seq while the wallet is
    /// foregrounded means the loop is suspended.
    walk_seq: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Tick of the last funding-spend walk we committed to. The cadence gate
    /// fires when `tick_count - walk_last_tick >= interval`, which self-corrects
    /// across skipped/throttled ticks instead of relying on an exact modulo
    /// window a backgrounded tab will silently miss.
    walk_last_tick: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Set by note_foreground() so the next background_tick forces a walk
    /// regardless of cadence phase (re-scan the instant the app is foregrounded).
    funding_walk_force: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// D-1 (JIT safety): true only while the app is foreground. The
    /// OpenChannelRequest handler refuses inbound JIT opens when this is false,
    /// so a backgrounded/offline wallet never accepts a channel it can't claim
    /// into. Set by note_foreground(), cleared by note_background(); defaults
    /// false so a cold start won't accept until the frontend signals foreground.
    accepting_channels: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// v8: Per-payment outcome recorded by LDK event handler.
/// Used by send_payment_with_retries to detect failure, extract the failed
/// channel edge, and decide whether to retry with that edge excluded.
#[derive(Debug, Clone)]
pub enum PaymentOutcome {
    /// PaymentSent fired — payment succeeded end-to-end.
    Sent {
        preimage_hex: Option<String>,
        fee_paid_msat: Option<u64>,
    },
    /// PaymentPathFailed fired — this attempt's path failed, but the payment
    /// itself may still be retryable. `failed_pair` is the (from, to) pubkey
    /// pair of the failed channel edge, ready to be passed to the adapter's
    /// `ignored_pairs` parameter on the next /v1/route/build call.
    PathFailed {
        failed_scid: Option<u64>,
        failed_from_pubkey: Option<Vec<u8>>, // 33-byte compressed
        failed_to_pubkey: Option<Vec<u8>>,   // 33-byte compressed
        is_permanent: bool,
        /// v353 (S63, pathfinding r9 §3a/§3b): the msat the failed channel was asked to carry (the sum of the
        /// hop fees from that hop to the end — LDK's RouteHop.fee_msat is the amount at the last hop) — what the
        /// routing report hands the provider as `fail_amt_msat`; None when the failed scid was not on the path.
        failed_amount_msat: Option<u64>,
        /// v353 (§3b): every hop of the try — (pubkey hex, scid, msat forwarded over that hop's channel) — so the
        /// tape and the report name the whole route, not the one failed channel.
        path_hops: Vec<(String, u64, u64)>,
    },
    /// PaymentFailed fired — payment is terminally failed, retries exhausted
    /// from LDK's perspective (which is always immediately for us since we use
    /// Retry::Attempts(0)).
    Failed {
        reason: String,
    },
}

/// v8: Extract (from_pubkey, to_pubkey) compressed bytes for the failed channel
/// edge in a PaymentPathFailed event, given the route path and the failed scid.
/// Returns None if the scid isn't found in the path (shouldn't happen but is
/// handled defensively).
/// v353 (S63, §3b): the hops of a path as (pubkey hex, scid, msat carried over that hop's channel) — the amount over
/// hop i's channel is the sum of fee_msat from hop i to the end (LDK keeps the final amount in the last hop's fee_msat).
pub fn path_hop_records(path: &lightning::routing::router::Path) -> Vec<(String, u64, u64)> {
    let n = path.hops.len();
    (0..n).map(|i| {
        let carried: u64 = path.hops[i..].iter().map(|h| h.fee_msat).sum();
        (hex::encode(path.hops[i].pubkey.serialize()), path.hops[i].short_channel_id, carried)
    }).collect()
}

/// v353: the msat the failed channel was asked to carry (see path_hop_records).
fn failed_amount_on_path(path: &lightning::routing::router::Path, failed_scid: u64) -> Option<u64> {
    path.hops.iter().position(|h| h.short_channel_id == failed_scid)
        .map(|i| path.hops[i..].iter().map(|h| h.fee_msat).sum())
}

fn extract_failed_pair_from_path(
    path: &lightning::routing::router::Path,
    failed_scid: u64,
) -> Option<(Vec<u8>, Vec<u8>)> {
    // Each hop.short_channel_id is the channel USED TO REACH hop.pubkey.
    // So the channel goes from hop[i-1].pubkey (or self, if i=0) to hop[i].pubkey.
    // We don't have self's pubkey here, so for i=0 we return None and let the
    // caller decide (self→LSP channel shouldn't be excluded anyway).
    for (i, hop) in path.hops.iter().enumerate() {
        if hop.short_channel_id == failed_scid {
            if i == 0 {
                // Failed channel is wallet→LSP — can't exclude, that's our only outbound.
                return None;
            }
            let from = path.hops[i - 1].pubkey.serialize().to_vec();
            let to = hop.pubkey.serialize().to_vec();
            return Some((from, to));
        }
    }
    None
}

/// v8: Output of prepare_lsp_route_request, consumed by apply_lsp_route_and_send
/// (after an HTTP fetch between them). Carries everything the apply step needs
/// to build and submit the HTLC, plus the payment_hash so the caller can later
/// poll payment_outcomes for the result.
///
/// Lives across the await boundary in send_payment_with_retries — all fields
/// are Send + 'static (RecipientOnionFields, PaymentId, PaymentHash are all
/// plain data; no references back into the Node).
#[cfg(target_arch = "wasm32")]
pub struct LspRoutePreparation {
    /// URL for the adapter's /v1/route/build endpoint.
    pub url: String,
    /// Serialized JSON body to POST.
    pub request_body: String,
    /// PaymentHash extracted from the invoice — also the key for the outcome map.
    pub payment_hash: lightning::types::payment::PaymentHash,
    /// Recipient onion fields needed by cm.send_payment_with_route.
    pub recipient_onion: lightning::ln::channelmanager::RecipientOnionFields,
    /// LDK PaymentId — used to correlate the HTLC with PaymentSent / PaymentFailed.
    pub payment_id: lightning::ln::channelmanager::PaymentId,
    /// Final CLTV delta from the invoice (passed to parse_lnd_route_response).
    pub final_cltv_delta: u32,
    /// Amount in msat from the invoice — for logging.
    pub amount_msat: u64,
    /// Destination pubkey hex — for logging.
    pub dest_pubkey_hex: String,
    /// BOLT 12 Step 1: Some when this is a payment of an offer's invoice — the route is then given its hidden end
    /// directly before it is handed to the library (apply_lsp_route_and_send). None for an invoice.
    pub offer: Option<crate::offers::OfferPay>,
}

/// MPP (v158): one shard of a multipath payment — which wallet→LSP channel
/// carries it (`scid`) and how many msat it delivers toward the destination.
#[derive(Debug, Clone, PartialEq)]
pub struct MppPart {
    pub scid: u64,
    pub part_msat: u64,
}

/// MPP (v158): the routing strategy chosen for a send, decided up front from the
/// invoice amount and the wallet's channel topology.
///   - `Single`        : amount fits the largest single channel → existing path.
///   - `Multi(parts)`  : split across channels (greedy largest-first).
///   - `NoMppSupport`  : split needed but the recipient's invoice lacks
///                       basic_mpp → cannot split.
///   - `ExceedsTotal`  : amount exceeds the wallet's total sendable.
#[derive(Debug, Clone)]
pub enum MppDecision {
    Single,
    Multi(Vec<MppPart>),
    NoMppSupport,
    ExceedsTotal { sendable_msat: u64 },
}


/// The single keys every backup (cloud copy, device file) carries besides the channel manager, the monitors and the
/// sweeper's state. v311 (S57, DP 2026-10-07 "Agreed", the recovery recheck item 4): the closed-channel log joins them —
/// a restore while a cooperative close is still unconfirmed must carry its coop hold (lij_coop_hold reads the log), or
/// LDK may broadcast its commitment over the cooperative close (the 2026-09-03 incident); the closed history and the
/// saved cooperative-close transaction come along too. Older copies without it still load (the key is simply absent).
/// v323 (S58, Mix step 7 — spec v0.10 §9 rule 2): the Mix's attempt records ride every backup taken while one is
/// unsettled (sealed, the same ciphertext); the key is deleted once none is left, so a later backup carries no trace.
pub const BUNDLE_SINGLE_KEYS: [&str; 17] = [
    crate::tier2_wallet::VIEW_KEY,
    crate::tier2_wallet::PENDING_KEY,
    crate::tier2_wallet::MARKS_KEY,   // v281 (S50, coin control): freezes and notes ride the blob too
    crate::persisted_counter::KEY_NEXT_CHANNEL_INDEX,
    crate::persisted_counter::KEY_COUNTER_UPWARD_RATCHET,
    KEY_LNURLP_PREIMAGES,
    KEY_LNURLP_NEXT_INDEX,   // v229
    KEY_PUSH_OUT,            // v280: the pushes made, accepted, and the next index ride too
    KEY_PUSH_NEXT_INDEX,
    KEY_PUSH_IN,
    KEY_ONCHAIN_PAY,         // v361: the on-chain pays and their next index ride too (a restore mid-payment keeps its release key's index)
    KEY_ONCHAIN_PAY_NEXT_INDEX,
    crate::nwc::NWC_KEY,     // v286 (S50, NWC): the connections (service secrets, encrypted at rest) and limits ride too
    crate::closed_channel_log::KEY_CLOSED_CHANNELS,   // v311: the closed-channel log and its coop hold
    crate::tatara::records::RECORDS_KEY,              // v323: the Mix's unsettled attempt records
    crate::subscriptions::SUBS_KEY,                   // S71: the subscriptions (the agreements, what was paid) — a restore then syncs each before Pay
    crate::subs_seller::SELLER_KEY,                   // S71: a seller's plans, subscribers and the next selling-hash index
];

#[cfg(test)]
mod v311_bundle_tests {
    #[test]
    fn v311_the_closed_channel_log_rides_every_backup() {
        assert!(super::BUNDLE_SINGLE_KEYS.contains(&crate::closed_channel_log::KEY_CLOSED_CHANNELS),
            "a restore during an unconfirmed cooperative close needs the coop hold the closed-channel log carries");
        let mut seen = std::collections::HashSet::new();
        for k in super::BUNDLE_SINGLE_KEYS.iter() { assert!(seen.insert(*k), "key {k} listed twice"); }
    }
}

/// v366: the amounts a split send to the provider itself carries. The plan (mpp_plan) rounds the total UP to whole
/// sats; an internal payment has no forwarding hop to absorb that, so the excess (under one sat) comes off ONE
/// part and the parts sum to the invoice's exact millisats. An invoice without an amount, or a plan that is not
/// above the invoice, leaves the parts as planned.
/// v367 (S68, the Session's review of v366): the excess comes off the LARGEST part, not the last. The last part can
/// be as small as one sat, and a part cut to under a sat is below a channel's HTLC minimum — LDK would refuse the
/// whole send. The largest part always has the room. (Only if it could not cover the excess — a plan far above the
/// invoice, which mpp_plan does not make — do the other parts give way, largest first.)
pub(crate) fn mpp_internal_part_amounts(planned_msat: &[u64], invoice_msat: Option<u64>) -> Vec<u64> {
    let mut out: Vec<u64> = planned_msat.to_vec();
    let sum: u64 = out.iter().sum();
    if let Some(inv) = invoice_msat {
        if sum > inv {
            let mut excess = sum - inv;
            let mut order: Vec<usize> = (0..out.len()).collect();
            order.sort_by(|&x, &y| out[y].cmp(&out[x]).then(x.cmp(&y)));
            for i in order {
                let a = &mut out[i];
                if excess == 0 { break; }
                let cut = excess.min(*a);
                *a -= cut;
                excess -= cut;
            }
        }
    }
    out
}

/// v371: a route answered for whole sats, a payment of `exact_msat`. `fees` mirrors the path's hops (LDK's form: each
/// hop's fee, the LAST entry the amount delivered). When the payment is under one sat above what the route delivers,
/// the last entry becomes the exact amount and every hop before it gets one more millisat. Anything else (equal, a
/// route that delivers more, a gap of a sat or more — not this rounding) is left alone. True when changed.
pub(crate) fn route_apply_exact_msat(fees: &mut [u64], exact_msat: u64) -> bool {
    let n = fees.len();
    if n == 0 { return false; }
    let last = fees[n - 1];
    if exact_msat <= last || exact_msat - last >= 1000 { return false; }
    fees[n - 1] = exact_msat;
    for f in fees[..n - 1].iter_mut() { *f += 1; }
    true
}

#[cfg(test)]
mod v402_event_pass_order_tests {
    /// v402: in the event pass the waiting HTLCs are processed BEFORE the events are read, and again at the end,
    /// after the claims and the fail-backs. This test reads the source: it keeps the two calls where they are. What
    /// the order DOES is played with the library's own test tools (patches/lightning/src/ln/lij_claim_same_pass_tests.rs).
    #[test]
    fn v402_the_waiting_htlcs_are_processed_before_the_events_are_read_and_again_at_the_end() {
        let src = include_str!("node.rs");
        // (the needle is in two pieces so that this test's own text is not what is found)
        let start = src.find(concat!("pub fn process_channel_", "events(&self) -> LijResult<bool> {")).expect("the event pass");
        let rest = &src[start..];
        let body = &rest[..rest.find("\n    }\n").expect("the end of the event pass")];
        let forwards: Vec<usize> = body.match_indices(concat!("cm.process_pending_htlc_", "forwards();")).map(|(i, _)| i).collect();
        assert_eq!(forwards.len(), 2, "two calls: one before the events are read, one at the end");
        let events = body.find("cm.process_pending_events(").expect("the events are read");
        let claim = body.find("cm.claim_funds(").expect("the claims");
        let fail = body.find("cm.fail_htlc_backwards(").expect("the fail-backs");
        assert!(forwards[0] < events, "the first call comes before the events are read");
        assert!(events < claim && claim < fail && fail < forwards[1], "the last call comes after the claims and the fail-backs");
    }
}

#[cfg(test)]
mod v371_exact_msat_tests {
    use super::route_apply_exact_msat as f;
    #[test]
    fn v371_the_dropped_part_of_a_sat_goes_onto_the_last_hop() {
        // DP's send: the invoice 4,493,506 msat, the route answered for 4,493 sats, one hop beyond the provider
        let mut one = vec![4_493_000u64];
        assert!(f(&mut one, 4_493_506));
        assert_eq!(one, vec![4_493_506]);
        // a longer route: the hops before the last get one more millisat of fee each
        let mut three = vec![1_200u64, 450, 4_493_000];
        assert!(f(&mut three, 4_493_999));
        assert_eq!(three, vec![1_201, 451, 4_493_999]);
    }
    #[test]
    fn v371_everything_else_is_left_alone() {
        let mut whole = vec![300u64, 5_000_000];
        assert!(!f(&mut whole, 5_000_000), "a whole-sat payment: nothing to add");
        assert_eq!(whole, vec![300, 5_000_000]);
        let mut more = vec![5_000_000u64];
        assert!(!f(&mut more, 4_999_500), "the route delivers more than the payment: untouched");
        let mut gap = vec![5_000_000u64];
        assert!(!f(&mut gap, 5_001_000), "a gap of a whole sat is not this rounding");
        assert_eq!(gap, vec![5_000_000]);
        assert!(!f(&mut [], 1));
    }
}

/// v403 (S74, DP 2026-12-02 17:08 "Do all A, B, C and D all together now … Go"; the wallet repo's
/// docs/design/payments-in-parts/, A and B): A CHANNEL OF THE WALLET'S TO ITS PROVIDER, AS A PART OF A PAYMENT MEETS IT.
/// `room_msat`: the most its next HTLC may carry — LDK's own next_outbound_htlc_limit_msat (never above
/// outbound_capacity_msat; the split's plan reads the smaller of the two, which is this figure). `min_msat`: the least
/// — next_outbound_htlc_minimum_msat. These are the two figures LDK's send_htlc itself refuses an HTLC by
/// ("Cannot send more than our next-HTLC maximum", "Cannot send less than our next-HTLC minimum").
#[derive(Debug, Clone, PartialEq)]
pub struct ChanRoom {
    /// The id the split's plan uses for it: the channel's own id, or its alias while it has none.
    pub scid: u64,
    pub alias: Option<u64>,
    pub room_msat: u64,
    pub min_msat: u64,
}
impl ChanRoom {
    pub fn is(&self, scid: u64) -> bool { self.scid == scid || self.alias == Some(scid) }
}

/// v403: ONE PART WITH ITS ROUTE KNOWN. `part_msat`: what it delivers. `need_msat`: what the wallet's own HTLC of it
/// carries on the channel `scid` — the part and every fee of its route.
#[derive(Debug, Clone, PartialEq)]
pub struct PartNeed {
    pub scid: u64,
    pub part_msat: u64,
    pub need_msat: u64,
}

/// v403 (A): why a part cannot leave the wallet.
#[derive(Debug, Clone, PartialEq)]
pub enum PartStop {
    /// The parts on this channel need more than its next HTLC may carry (`need_msat`: all of them together).
    Over { scid: u64, need_msat: u64, room_msat: u64 },
    /// A part on this channel is below the least the channel sends right now.
    Under { scid: u64, need_msat: u64, min_msat: u64 },
    /// No usable channel of the wallet's has this id.
    NoChannel { scid: u64 },
}

/// v403 (A): THE PARTS THAT CANNOT LEAVE THE WALLET. Empty: every part can.
/// THE FIELD CASE (2026-12-02): 120,000 sats from a wallet on one provider to a wallet on another, split 99,880 +
/// 20,120. The plan sizes a part with room for ONE forwarding fee (fee_adjusted_deliverable_msat: the wallet's own
/// provider's); the route crossed a second provider with a fee of its own, so the first part's HTLC had to carry
/// 100,079,859 msat on a channel whose next HTLC could carry about 99,980,000. LDK refused that one HTLC and sent the
/// other; the second part waited at the receiving wallet for a rest that never came. A payment in parts of which one
/// part cannot leave is not sent at all.
pub fn mpp_parts_that_cannot_leave(needs: &[PartNeed], rooms: &[ChanRoom]) -> Vec<PartStop> {
    let mut out: Vec<PartStop> = Vec::new();
    let mut seen: Vec<u64> = Vec::new();
    for n in needs {
        let room = match rooms.iter().find(|r| r.is(n.scid)) {
            Some(r) => r,
            None => { out.push(PartStop::NoChannel { scid: n.scid }); continue; }
        };
        if n.need_msat < room.min_msat {
            out.push(PartStop::Under { scid: room.scid, need_msat: n.need_msat, min_msat: room.min_msat });
        }
        if seen.contains(&room.scid) { continue; }
        seen.push(room.scid);
        // several parts on one channel (the receiver's sizes, v368): each is an HTLC of its own on it, and what
        // they carry together cannot be more than the next one alone may
        let all: u64 = needs.iter().filter(|m| room.is(m.scid)).map(|m| m.need_msat).fold(0u64, |a, b| a.saturating_add(b));
        if all > room.room_msat {
            out.push(PartStop::Over { scid: room.scid, need_msat: all, room_msat: room.room_msat });
        }
    }
    out
}

/// v403 (B): the check of a set of parts once their routes' fees are known.
#[derive(Debug, Clone, PartialEq)]
pub enum MppFeeFit {
    /// Every part can leave: send the parts as they are.
    Fits,
    /// Re-sized parts — the same total, to the sat. Their routes are asked again and the check is made again.
    /// `most_msat`: the most that fits for this payee by the same reckoning (the wallet user's fee margin taken off).
    Refit { parts: Vec<MppPart>, most_msat: u64 },
    /// It cannot be made to fit. `sendable_msat`: the most that does, for this payee, with these fees — 0 where
    /// this rule cannot say (several parts on one channel: sizes the receiving wallet's provider gave).
    Exceeds { sendable_msat: u64 },
}

/// v403 (B): kept free on each channel when a part is re-sized — two sats, against the rounding of fees hop by hop.
pub const MPP_FEE_MARGIN_MSAT: u64 = 2_000;
/// v403 (B): re-sizing rounds at most; a payment that still does not fit after them is refused whole.
pub const MPP_FEE_REFITS_MAX: u32 = 2;
/// LDK's ceiling for the parts of one payment (as mpp_refit_parts).
const MPP_PARTS_MAX: usize = 10;

/// v403 (B): THE PARTS RE-SIZED WITH ALL THE FEES OF THEIR ROUTE.
/// Nothing is changed when every part can leave (mpp_parts_that_cannot_leave). Otherwise, with one part per channel
/// (the plan's own shape):
/// THE FEES. What a route costs is read from the routes just answered: the RATE from the largest part (its fee ÷
/// its amount — a base fee weighs least on the largest), and for each part its BASE, what its fee is above that
/// rate. A channel with a part delivers at most (room − margin − its part's base) ÷ (1 + rate); a channel without
/// one, the same with the largest base seen. Whole sats.
/// THE LAYING. A part over its channel's most is cut to it; a part under its channel's least is taken off. What
/// was taken off goes first to the channels that still carry a part, the one with the most room left first, then to
/// channels without a part, the roomiest first; a channel whose least is more than what is left to lay gets its
/// least, the difference taken from the largest part that can spare it. A part that could leave as it was is never
/// made smaller except for that. If it cannot all be laid, the payment does not fit, and the most that does is
/// named (the wallet user's own fee margin taken off, as the "can send" figure).
/// The total of the parts is unchanged, to the sat (v161). The routes are asked again for the new sizes and this
/// check is made again by the caller; mpp_parts_that_cannot_leave stands before the send whatever this estimated.
pub fn mpp_refit_for_fees(needs: &[PartNeed], rooms: &[ChanRoom], user_margin_sats: u64) -> MppFeeFit {
    if mpp_parts_that_cannot_leave(needs, rooms).is_empty() { return MppFeeFit::Fits; }
    // several parts on one channel: sizes the receiving wallet's provider gave (v368) — not re-sized here
    for (i, n) in needs.iter().enumerate() {
        if needs.iter().skip(i + 1).any(|m| m.scid == n.scid || rooms.iter().any(|r| r.is(n.scid) && r.is(m.scid))) {
            return MppFeeFit::Exceeds { sendable_msat: 0 };
        }
    }
    let big = match needs.iter().max_by(|a, b| a.part_msat.cmp(&b.part_msat).then(b.scid.cmp(&a.scid))) {
        Some(b) if b.part_msat > 0 => b,
        _ => return MppFeeFit::Exceeds { sendable_msat: 0 },
    };
    let fee_of = |n: &PartNeed| -> u128 { n.need_msat.saturating_sub(n.part_msat) as u128 };
    // the rate, as two whole numbers: rate_fee ÷ rate_part
    let (rate_part, rate_fee) = (big.part_msat as u128, fee_of(big));
    let base_of = |n: &PartNeed| -> u128 { fee_of(n).saturating_sub(n.part_msat as u128 * rate_fee / rate_part) };
    let base_most: u128 = needs.iter().map(|n| base_of(n)).max().unwrap_or(0);
    let most_sats = |room_msat: u64, base: u128| -> u64 {
        let off = MPP_FEE_MARGIN_MSAT as u128 + base;
        if (room_msat as u128) <= off { return 0; }
        ((room_msat as u128 - off) * rate_part / (rate_part + rate_fee) / 1000) as u64
    };
    let least_sats = |min_msat: u64| -> u64 { ((min_msat + 999) / 1000).max(1) };

    struct Lay { scid: u64, lo: u64, hi: u64, sats: u64, had_part: bool }
    let mut lays: Vec<Lay> = Vec::new();
    let total_sats: u64 = needs.iter().map(|n| n.part_msat / 1000).sum();
    for n in needs {
        let have = n.part_msat / 1000;
        let (lo, mut hi, leaves) = match rooms.iter().find(|r| r.is(n.scid)) {
            Some(r) => (least_sats(r.min_msat), most_sats(r.room_msat, base_of(n)), n.need_msat >= r.min_msat && n.need_msat <= r.room_msat),
            None => (1, 0, false),
        };
        if leaves { hi = hi.max(have); }
        if hi < lo { hi = 0; }
        let sats = if leaves { have } else if have > hi { hi } else if have < lo { 0 } else { have };
        lays.push(Lay { scid: n.scid, lo, hi, sats, had_part: true });
    }
    let mut empty: Vec<Lay> = rooms.iter()
        .filter(|r| !needs.iter().any(|n| r.is(n.scid)))
        .map(|r| { let (lo, hi) = (least_sats(r.min_msat), most_sats(r.room_msat, base_most)); Lay { scid: r.scid, lo, hi: if hi < lo { 0 } else { hi }, sats: 0, had_part: false } })
        .collect();
    empty.sort_by(|a, b| b.hi.cmp(&a.hi).then(a.scid.cmp(&b.scid)));
    lays.extend(empty);

    let most_all: u64 = lays.iter().map(|l| l.hi).sum();
    let most_msat = most_all.saturating_sub(user_margin_sats).saturating_mul(1000);
    let mut spill: u64 = total_sats - lays.iter().map(|l| l.sats).sum::<u64>();

    // first the channels that still carry a part — the one with the most room left first
    let mut order: Vec<usize> = (0..lays.len()).filter(|&i| lays[i].sats > 0).collect();
    order.sort_by(|&i, &j| (lays[j].hi - lays[j].sats).cmp(&(lays[i].hi - lays[i].sats)).then(lays[i].scid.cmp(&lays[j].scid)));
    for i in order {
        if spill == 0 { break; }
        let take = spill.min(lays[i].hi - lays[i].sats);
        lays[i].sats += take; spill -= take;
    }
    // then the channels without one (a part taken off its channel among them), in their order
    for i in 0..lays.len() {
        if spill == 0 { break; }
        if lays[i].sats > 0 || lays[i].hi == 0 { continue; }
        let mut take = spill.min(lays[i].hi);
        if take < lays[i].lo {
            // its least is more than what is left to lay: the difference comes from the largest part that can spare it
            let short = lays[i].lo - take;
            let giver = (0..lays.len())
                .filter(|&j| j != i && lays[j].sats >= lays[j].lo.saturating_add(short))
                .max_by(|&a, &b| lays[a].sats.cmp(&lays[b].sats).then(lays[b].scid.cmp(&lays[a].scid)));
            match giver {
                Some(j) => { lays[j].sats -= short; spill += short; take = lays[i].lo; }
                None => continue,
            }
        }
        lays[i].sats = take; spill -= take;
    }
    if spill > 0 { return MppFeeFit::Exceeds { sendable_msat: most_msat }; }
    let parts: Vec<MppPart> = lays.iter().filter(|l| l.sats > 0).map(|l| MppPart { scid: l.scid, part_msat: l.sats * 1000 }).collect();
    if parts.is_empty() || parts.len() > MPP_PARTS_MAX { return MppFeeFit::Exceeds { sendable_msat: most_msat }; }
    debug_assert_eq!(parts.iter().map(|p| p.part_msat / 1000).sum::<u64>(), total_sats);
    debug_assert!(lays.iter().all(|l| l.had_part || l.sats == 0 || l.sats >= l.lo));
    MppFeeFit::Refit { parts, most_msat }
}

/// v403 (A, D): the words when a payment in parts does not fit — nothing was sent.
pub const MPP_DOES_NOT_FIT: &str = "this payment does not fit your channels once every fee on the way is counted \u{2014} nothing was sent";
/// v403 (A, D): … when a part of it is below the least one of the wallet's channels sends right now.
pub const MPP_PART_TOO_SMALL: &str = "one part of this payment is smaller than your channel sends right now \u{2014} nothing was sent";
/// v403 (A, D): … when a channel a part was planned on is not usable at the moment of sending.
pub const MPP_CHANNEL_NOT_READY: &str = "one of your channels was not ready for its part of this payment \u{2014} nothing was sent";

/// v403 (A, D): the words for the parts that cannot leave (mpp_parts_that_cannot_leave) — the first that applies.
pub fn mpp_stop_words(stops: &[PartStop]) -> &'static str {
    if stops.iter().any(|s| matches!(s, PartStop::Over { .. })) { MPP_DOES_NOT_FIT }
    else if stops.iter().any(|s| matches!(s, PartStop::Under { .. })) { MPP_PART_TOO_SMALL }
    else { MPP_CHANNEL_NOT_READY }
}

/// v403: what a built path of a payment in parts needs of the wallet's channel — read from the very path that is
/// sent. The first hop is the wallet's own channel; LDK's HTLC on it carries the path's fees and its final value.
pub fn mpp_need_of_path(path: &Path) -> PartNeed {
    PartNeed {
        scid: path.hops.first().map(|h| h.short_channel_id).unwrap_or(0),
        part_msat: path.final_value_msat(),
        need_msat: path.fee_msat().saturating_add(path.final_value_msat()),
    }
}

/// v403 (B): what the split send did with the parts and their routes.
pub enum MppSend {
    /// Handed to LDK as one payment (`success`), or refused whole before anything left (`success` false, `error`).
    Sent(PaymentResult, lightning::ln::channelmanager::PaymentId),
    /// Nothing sent: the parts re-sized for the fees of their routes. Ask the routes again with these.
    Refit(Vec<MppPart>),
    /// Nothing sent: it does not fit the wallet's channels with every fee counted. 0: no figure to name.
    DoesNotFit { sendable_msat: u64 },
}

#[cfg(test)]
mod v403_parts_fit_tests {
    use super::*;

    /// What a part needs on the wallet's channel: the fees of the forwarding nodes after the provider, last first
    /// (each on the amount it forwards), then the provider's own fee on the sum — as build_mpp_path adds them.
    fn need(part_msat: u64, after_provider: &[(u64, u64)], provider: (u64, u64)) -> u64 {
        let mut amt = part_msat;
        for (base, ppm) in after_provider { amt += base + amt * ppm / 1_000_000; }
        amt + provider.0 + amt * provider.1 / 1_000_000
    }
    fn needs_of(parts: &[MppPart], after: &[(u64, u64)], prov: (u64, u64)) -> Vec<PartNeed> {
        parts.iter().map(|p| PartNeed { scid: p.scid, part_msat: p.part_msat, need_msat: need(p.part_msat, after, prov) }).collect()
    }
    fn room(scid: u64, room_msat: u64) -> ChanRoom { ChanRoom { scid, alias: None, room_msat, min_msat: 1_000 } }
    fn part(scid: u64, sats: u64) -> MppPart { MppPart { scid, part_msat: sats * 1000 } }
    fn total(parts: &[MppPart]) -> u64 { parts.iter().map(|p| p.part_msat).sum() }
    /// The engine's loop: check, re-size, ask the routes again — MPP_FEE_REFITS_MAX rounds at most.
    fn settle(mut parts: Vec<MppPart>, rooms: &[ChanRoom], after: &[(u64, u64)], prov: (u64, u64)) -> Result<(Vec<MppPart>, u32), MppFeeFit> {
        let mut rounds = 0;
        loop {
            match mpp_refit_for_fees(&needs_of(&parts, after, prov), rooms, 0) {
                MppFeeFit::Fits => return Ok((parts, rounds)),
                MppFeeFit::Refit { parts: p, most_msat } => {
                    if rounds >= MPP_FEE_REFITS_MAX { return Err(MppFeeFit::Refit { parts: p, most_msat }); }
                    rounds += 1; parts = p;
                }
                e => return Err(e),
            }
        }
    }
    fn all_leave(parts: &[MppPart], rooms: &[ChanRoom], after: &[(u64, u64)], prov: (u64, u64)) {
        let stops = mpp_parts_that_cannot_leave(&needs_of(parts, after, prov), rooms);
        assert!(stops.is_empty(), "{:?} of {:?}", stops, parts);
    }
    /// The plan as mpp_plan lays it: largest channel first, each to its one-fee size (the provider's own fee).
    fn plan(total_sats: u64, rooms: &[ChanRoom], own: (u64, u64)) -> Option<Vec<MppPart>> {
        let fill = |r: u64| (r.saturating_sub(own.0) as u128 * 1_000_000 / (1_000_000 + own.1 as u128) / 1000) as u64;
        let mut by_size: Vec<&ChanRoom> = rooms.iter().collect();
        by_size.sort_by(|a, b| b.room_msat.cmp(&a.room_msat));
        let (mut left, mut out) = (total_sats, Vec::new());
        for r in by_size { let take = left.min(fill(r.room_msat)); if take > 0 { out.push(part(r.scid, take)); left -= take; } }
        if left == 0 { Some(out) } else { None }
    }
    // the sending wallet of 2026-12-02: four channels to its provider. The largest's room is read back from the plan
    // it made (99,880 sats delivered with one fee of 1000 ppm: about 99,980 sats); the others from the provider's own
    // list of that hour, less the same share.
    const A: u64 = 5;   // made-up channel ids, in the order of size the real ones had among the four
    const B: u64 = 6;
    const C: u64 = 3;
    const D: u64 = 4;
    fn field_rooms() -> Vec<ChanRoom> { vec![room(A, 99_980_000), room(B, 75_585_000), room(C, 51_731_000), room(D, 50_000_000)] }
    const UM: &[(u64, u64)] = &[(0, 1000)];   // the second provider's fee on the way: 1000 ppm, no base
    const OWN: (u64, u64) = (0, 1000);        // the wallet's own provider's

    #[test]
    fn the_field_case_in_the_wallets_own_figures() {
        // the sending wallet's own record of the two parts: "fwd_msat=99979880 lsp_fee_msat=99979" · "fwd_msat=20140120 lsp_fee_msat=20140"
        assert_eq!(need(99_880_000, UM, OWN), 99_979_880 + 99_979);
        assert_eq!(need(20_120_000, UM, OWN), 20_140_120 + 20_140);
        assert_eq!(plan(120_000, &field_rooms(), OWN).unwrap(), vec![part(A, 99_880), part(B, 20_120)], "the plan of that send");
        let n = needs_of(&[part(A, 99_880), part(B, 20_120)], UM, OWN);
        assert_eq!(mpp_parts_that_cannot_leave(&n, &field_rooms()), vec![PartStop::Over { scid: A, need_msat: 100_079_859, room_msat: 99_980_000 }],
            "part 1 is over its channel by 99,859 msat; part 2 can leave — and did, alone");
        assert_eq!(mpp_stop_words(&mpp_parts_that_cannot_leave(&n, &field_rooms())), MPP_DOES_NOT_FIT);
    }

    #[test]
    fn the_120_000_of_the_field_case_is_re_sized_once_and_then_fits() {
        let first = vec![part(A, 99_880), part(B, 20_120)];
        let refit = match mpp_refit_for_fees(&needs_of(&first, UM, OWN), &field_rooms(), 0) { MppFeeFit::Refit { parts, .. } => parts, o => panic!("{:?}", o) };
        assert_eq!(refit, vec![part(A, 99_778), part(B, 20_222)]);
        assert_eq!(total(&refit), 120_000_000, "the invoice's amount, to the sat");
        let n2 = needs_of(&refit, UM, OWN);
        assert!(n2[0].need_msat <= 99_980_000 && n2[0].need_msat > 99_970_000, "part 1 now needs {} msat of 99,980,000", n2[0].need_msat);
        assert_eq!(mpp_refit_for_fees(&n2, &field_rooms(), 0), MppFeeFit::Fits);
        assert_eq!(settle(first, &field_rooms(), UM, OWN).unwrap().1, 1, "one round");
    }

    #[test]
    fn the_125_000_of_the_field_case_too() {
        let (parts, rounds) = settle(plan(125_000, &field_rooms(), OWN).unwrap(), &field_rooms(), UM, OWN).unwrap();
        assert_eq!((total(&parts), rounds), (125_000_000, 1));
        assert_eq!(parts, vec![part(A, 99_778), part(B, 25_222)]);
    }

    #[test]
    fn a_payment_whose_parts_fit_is_left_exactly_as_it_is() {
        // between two wallets of ONE provider there is one fee: the plan's own sizes fit, and nothing is touched
        let p = plan(120_000, &field_rooms(), OWN).unwrap();
        assert_eq!(mpp_refit_for_fees(&needs_of(&p, &[], OWN), &field_rooms(), 0), MppFeeFit::Fits);
        assert_eq!(settle(p.clone(), &field_rooms(), &[], OWN).unwrap(), (p, 0));
        // and every amount the plan can lay over these channels, 250 sats apart
        let mut t = 100_000u64;
        while let Some(p) = plan(t, &field_rooms(), OWN) { assert_eq!(mpp_refit_for_fees(&needs_of(&p, &[], OWN), &field_rooms(), 0), MppFeeFit::Fits, "{} sats", t); t += 250; }
        assert!(t > 276_000, "the sweep reached the most the plan lays: {}", t);
    }

    #[test]
    fn what_is_taken_off_goes_to_a_channel_without_a_part_when_those_with_one_are_full() {
        // the plan fills A and B to their one-fee sizes; with two fees both are over; C takes what comes off
        let rooms = field_rooms();
        let p = plan(175_388, &rooms, OWN).unwrap();
        assert_eq!(p.len(), 2, "{:?}", p);
        let (parts, rounds) = settle(p, &rooms, UM, OWN).unwrap();
        assert_eq!(total(&parts), 175_388_000);
        assert_eq!((parts.len(), parts[2].scid), (3, C), "a third part, on the roomiest channel without one: {:?}", parts);
        assert!(rounds <= MPP_FEE_REFITS_MAX);
        all_leave(&parts, &rooms, UM, OWN);
    }

    #[test]
    fn a_payment_that_cannot_fit_is_refused_with_the_most_that_does() {
        // every channel filled to its one-fee size: with two fees there is nowhere to lay what comes off
        let rooms = field_rooms();
        let mut t = 277_500u64;
        let p = loop { if let Some(p) = plan(t, &rooms, OWN) { break p; } t -= 1; };
        assert_eq!(p.len(), 4);
        let asked = total(&p);
        let most = match mpp_refit_for_fees(&needs_of(&p, UM, OWN), &rooms, 0) { MppFeeFit::Exceeds { sendable_msat } => sendable_msat, o => panic!("{:?}", o) };
        assert!(most < asked && most > asked - 600_000, "asked {} msat, the most that fits {} msat", asked, most);
        // the named figure is itself sendable: a payment of it, planned the same way, settles
        let (parts, _) = settle(plan(most / 1000, &rooms, OWN).unwrap(), &rooms, UM, OWN).expect("the named figure must fit");
        assert_eq!(total(&parts), most);
        all_leave(&parts, &rooms, UM, OWN);
        // the wallet user's own fee margin comes off the figure, as it does off "can send"
        assert_eq!(mpp_refit_for_fees(&needs_of(&p, UM, OWN), &rooms, 50), MppFeeFit::Exceeds { sendable_msat: most - 50_000 });
    }

    #[test]
    fn base_fees_on_the_way_settle_within_the_rounds() {
        // a second provider with a base fee of 1 sat and 1500 ppm, the wallet's own with 1 sat and 1000 ppm
        let (after, own): (&[(u64, u64)], (u64, u64)) = (&[(1_000, 1500)], (1_000, 1000));
        for t in [101_000u64, 120_000, 150_000, 175_000, 200_000, 250_000, 270_000] {
            let (parts, rounds) = settle(plan(t, &field_rooms(), own).unwrap(), &field_rooms(), after, own).unwrap_or_else(|e| panic!("{} sats: {:?}", t, e));
            assert_eq!(total(&parts), t * 1000);
            assert!(rounds <= MPP_FEE_REFITS_MAX, "{} sats took {} rounds", t, rounds);
            assert!(parts.iter().all(|p| p.part_msat % 1000 == 0), "whole sats");
            all_leave(&parts, &field_rooms(), after, own);
        }
    }

    #[test]
    fn a_very_small_part_with_a_base_fee_does_not_shrink_the_other_channels() {
        // 5 sats over the largest channel's one-fee size: the second part is 5 sats, and with a base fee of 1 sat at
        // each of two providers its fee is 40 % of it. The rate is read from the LARGEST part, so the 5-sat part's
        // base is its own and the other channels keep their room.
        let (after, own): (&[(u64, u64)], (u64, u64)) = (&[(1_000, 1000)], (1_000, 1000));
        let rooms = field_rooms();
        let p = plan(99_884, &rooms, own).unwrap();
        assert_eq!(p, vec![part(A, 99_879), part(B, 5)]);
        assert_eq!(need(5_000, after, own), 7_011, "5 sats need 7.011 on the channel");
        let (parts, rounds) = settle(p, &rooms, after, own).unwrap();
        assert_eq!((total(&parts), parts.len()), (99_884_000, 2));
        assert!(parts[0].part_msat > 99_770_000, "the large part gives up only its own overshoot: {:?}", parts);
        assert!(rounds <= MPP_FEE_REFITS_MAX);
        all_leave(&parts, &rooms, after, own);
    }

    #[test]
    fn every_amount_from_the_largest_channel_up_settles_or_is_refused_whole() {
        // a sweep, 250 sats apart, with three forwarding nodes after the provider: no amount ends half-sized
        let after: &[(u64, u64)] = &[(0, 1000), (1_000, 300), (0, 2500)];
        let rooms = field_rooms();
        let (mut fits, mut refused, mut t) = (0, 0, 99_000u64);
        while let Some(p) = plan(t, &rooms, OWN) {
            match settle(p, &rooms, after, OWN) {
                Ok((parts, _)) => { fits += 1; assert_eq!(total(&parts), t * 1000); all_leave(&parts, &rooms, after, OWN); }
                Err(MppFeeFit::Exceeds { sendable_msat }) => { refused += 1; assert!(sendable_msat / 1000 < t, "{} sats refused, {} named", t, sendable_msat / 1000); }
                Err(o) => panic!("{} sats did not settle in the rounds: {:?}", t, o),
            }
            t += 250;
        }
        assert!(fits > 600 && refused > 0, "{} settled, {} refused", fits, refused);
    }

    #[test]
    fn a_channel_with_no_room_left_takes_nothing() {
        let rooms = vec![room(A, 99_980_000), room(B, 1_500)];   // B: under the margin
        match mpp_refit_for_fees(&needs_of(&[part(A, 99_880)], UM, OWN), &rooms, 0) {
            MppFeeFit::Exceeds { sendable_msat } => assert_eq!(sendable_msat, 99_778_000),
            o => panic!("{:?}", o),
        }
    }

    #[test]
    fn a_part_below_the_least_its_channel_sends_is_raised_to_it() {
        // B sends nothing below 2,503 sats right now (LDK's rule for small payments in flight, v391); the plan put
        // 120 sats on it. One provider on the way: the large part could leave, the small one could not.
        let rooms = vec![room(A, 99_980_000), ChanRoom { scid: B, alias: None, room_msat: 75_585_000, min_msat: 2_503_000 }];
        let p = vec![part(A, 99_880), part(B, 120)];
        let n = needs_of(&p, &[], OWN);
        assert_eq!(mpp_parts_that_cannot_leave(&n, &rooms), vec![PartStop::Under { scid: B, need_msat: 120_120, min_msat: 2_503_000 }]);
        assert_eq!(mpp_stop_words(&mpp_parts_that_cannot_leave(&n, &rooms)), MPP_PART_TOO_SMALL);
        let (parts, rounds) = settle(p, &rooms, &[], OWN).unwrap();
        assert_eq!(parts, vec![part(A, 97_497), part(B, 2_503)]);
        assert_eq!((total(&parts), rounds), (100_000_000, 1));
        // with no part large enough to give the difference, it is refused whole
        let rooms2 = vec![ChanRoom { scid: A, alias: None, room_msat: 3_000_000, min_msat: 2_503_000 }, ChanRoom { scid: B, alias: None, room_msat: 75_585_000, min_msat: 2_503_000 }];
        assert!(matches!(mpp_refit_for_fees(&needs_of(&[part(A, 2_900), part(B, 120)], &[], OWN), &rooms2, 0), MppFeeFit::Exceeds { .. }));
    }

    #[test]
    fn several_parts_on_one_channel_are_counted_together_and_not_re_sized() {
        // the receiving wallet's sizes over one channel of ours (v368): 269,029 + 150,973 on channel 7
        let p = vec![part(7, 269_029), part(7, 150_973)];
        let wide = vec![room(7, 600_000_000)];
        assert_eq!(mpp_refit_for_fees(&needs_of(&p, UM, OWN), &wide, 0), MppFeeFit::Fits);
        let tight = vec![room(7, 420_500_000), room(8, 90_000_000)];   // enough for the parts, not for their fees
        let stops = mpp_parts_that_cannot_leave(&needs_of(&p, UM, OWN), &tight);
        assert_eq!(stops, vec![PartStop::Over { scid: 7, need_msat: need(269_029_000, UM, OWN) + need(150_973_000, UM, OWN), room_msat: 420_500_000 }]);
        assert_eq!(mpp_refit_for_fees(&needs_of(&p, UM, OWN), &tight, 0), MppFeeFit::Exceeds { sendable_msat: 0 });
    }

    #[test]
    fn a_part_on_a_channel_that_is_gone_stops_the_set_and_a_channel_is_known_by_its_alias() {
        let rooms = vec![ChanRoom { scid: A, alias: Some(77), room_msat: 99_980_000, min_msat: 1_000 }];
        assert!(mpp_parts_that_cannot_leave(&[PartNeed { scid: 77, part_msat: 50_000_000, need_msat: 50_100_000 }], &rooms).is_empty());
        let stops = mpp_parts_that_cannot_leave(&[PartNeed { scid: 77, part_msat: 50_000_000, need_msat: 50_100_000 }, PartNeed { scid: 9, part_msat: 1_000_000, need_msat: 1_002_000 }], &rooms);
        assert_eq!(stops, vec![PartStop::NoChannel { scid: 9 }]);
        assert_eq!(mpp_stop_words(&stops), MPP_CHANNEL_NOT_READY);
        // its sats are laid on the channel that is there
        match mpp_refit_for_fees(&[PartNeed { scid: 77, part_msat: 50_000_000, need_msat: 50_100_000 }, PartNeed { scid: 9, part_msat: 1_000_000, need_msat: 1_002_000 }], &rooms, 0) {
            MppFeeFit::Refit { parts, .. } => assert_eq!(parts, vec![part(77, 51_000)]),
            o => panic!("{:?}", o),
        }
    }

    #[test]
    fn what_a_built_path_needs_is_read_from_the_path() {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        let pk = PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[7u8; 32]).unwrap());
        let hop = |scid: u64, fee_msat: u64| RouteHop { pubkey: pk, node_features: NodeFeatures::empty(), short_channel_id: scid,
            channel_features: ChannelFeatures::empty(), fee_msat, cltv_expiry_delta: 80, maybe_announced_channel: false };
        // the first part of the field case as build_mpp_path made it: the wallet's hop carries its provider's fee,
        // the next the second provider's, the last the part itself
        let path = Path { hops: vec![hop(A, 99_979), hop(111, 99_880), hop(222, 99_880_000)], blinded_tail: None };
        assert_eq!(mpp_need_of_path(&path), PartNeed { scid: A, part_msat: 99_880_000, need_msat: 100_079_859 });
    }

    #[test]
    fn the_words_and_the_figures_the_design_names() {
        assert_eq!((MPP_FEE_MARGIN_MSAT, MPP_FEE_REFITS_MAX), (2_000, 2));
        assert_eq!(MPP_DOES_NOT_FIT, "this payment does not fit your channels once every fee on the way is counted — nothing was sent");
        assert!(MPP_PART_TOO_SMALL.ends_with("nothing was sent") && MPP_CHANNEL_NOT_READY.ends_with("nothing was sent"));
    }
}

/// v370: does one piece carry this amount? `largest` is the largest channel's per-HTLC ceiling, `largest_after_fee`
/// the most it delivers once the provider's forwarding fee rides on top. With one channel, or for a payment to the
/// provider itself, the old rule stands (amount ≤ ceiling). With several channels and a forwarded payment, the fee
/// must fit too — otherwise the split takes it.
pub(crate) fn mpp_single_fits(amount_msat: u64, largest: u64, largest_after_fee: u64, channels: usize, internal: bool) -> bool {
    if amount_msat > largest { return false; }
    if channels <= 1 || internal { return true; }
    amount_msat <= largest_after_fee
}

#[cfg(test)]
mod v370_single_fits_tests {
    use super::mpp_single_fits as f;
    #[test]
    fn v370_the_band_between_the_ceiling_less_its_fee_and_the_ceiling() {
        // a 210,000-sat ceiling at 0.1 %: it delivers 209,790 sats in one piece
        let (cap, after) = (210_000_000u64, 209_790_209u64);
        assert!(f(209_790_000, cap, after, 2, false), "under the fee-adjusted ceiling: one piece");
        assert!(!f(209_900_000, cap, after, 2, false), "inside the band with a second channel: the split takes it (v369 sent one piece, refused at submission)");
        assert!(!f(210_000_000, cap, after, 3, false));
        assert!(!f(210_000_001, cap, after, 2, false), "over the ceiling: the split, as before");
    }
    #[test]
    fn v370_one_channel_and_payments_to_the_provider_are_unchanged() {
        let (cap, after) = (210_000_000u64, 209_790_209u64);
        assert!(f(209_900_000, cap, after, 1, false), "one channel: nothing to split over — the single path, as before");
        assert!(f(210_000_000, cap, after, 2, true), "to the provider itself: no forwarding fee, the whole ceiling");
        assert!(!f(210_000_001, cap, after, 2, true));
        assert!(!f(1, 0, 0, 0, false), "no channel");
    }
}

/// v368 (S68 Wed 2026-11-11, DP 21:46 "Go with the engine build now" — his field find: a 420,002-sat invoice of
/// a wallet whose two channels had 269,029 sats of room at most, "LND returned no routes"): THE PARTS THAT FIT BOTH
/// ENDS. The provider (adapter 0.127.1) answers a route request no one channel of the receiving wallet can carry with
/// `parts_sats` — sizes that each fit one of that wallet's channels. This lays those sizes over THIS wallet's own
/// channels (`sender` = (scid, usable sats), as mpp_plan reads them): each receiving part goes whole onto the channel
/// with the most left, and is cut further only when no channel of ours has that much left — a piece of a part still
/// fits the channel the part was sized for. The parts sum to `total_sats` exactly. One sat short (a route request
/// rounds a part-sat invoice down) goes onto the smallest receiving part; the provider's sizes keep 1,000 sats back.
pub(crate) fn mpp_refit_parts(receiver_parts_sats: &[u64], sender: &[(u64, u64)], total_sats: u64) -> Result<Vec<MppPart>, String> {
    const MAX_PARTS: usize = 10;   // LDK's ceiling for one payment
    let mut recv: Vec<u64> = receiver_parts_sats.iter().copied().filter(|p| *p > 0).collect();
    if recv.len() < 2 { return Err("refit: fewer than two parts in the provider's answer".into()); }
    let sum: u64 = recv.iter().sum();
    if sum + 1 == total_sats {
        if let Some(m) = recv.iter_mut().min() { *m += 1; }
    } else if sum != total_sats {
        return Err(format!("refit: the provider's parts sum to {} sats, the payment is {} sats", sum, total_sats));
    }
    recv.sort_by(|a, b| b.cmp(a));
    let mut left: Vec<(u64, u64)> = sender.iter().copied().filter(|(_, s)| *s > 0).collect();
    if left.iter().map(|(_, s)| *s).sum::<u64>() < total_sats {
        return Err(format!("exceeds_total: {} sats exceeds sendable {} sats", total_sats, left.iter().map(|(_, s)| *s).sum::<u64>()));
    }
    let mut out: Vec<MppPart> = Vec::new();
    for part in recv {
        let mut need = part;
        while need > 0 {
            let i = match (0..left.len()).max_by(|&x, &y| left[x].1.cmp(&left[y].1).then(y.cmp(&x))) {
                Some(i) if left[i].1 > 0 => i,
                _ => return Err("refit: no channel of ours has room left".into()),
            };
            let take = need.min(left[i].1);
            out.push(MppPart { scid: left[i].0, part_msat: take * 1000 });
            left[i].1 -= take;
            need -= take;
            if out.len() > MAX_PARTS { return Err(format!("refit: more than {} parts needed", MAX_PARTS)); }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod v368_refit_tests {
    use super::mpp_refit_parts as f;
    fn amounts(v: &[super::MppPart]) -> Vec<(u64, u64)> { v.iter().map(|p| (p.scid, p.part_msat / 1000)).collect() }
    #[test]
    fn v368_one_sender_channel_carries_both_receiving_parts() {
        // DP's case: the sender has one channel with the room; the receiver's channels take 269,029 + 150,973
        let got = f(&[269_029, 150_973], &[(7, 600_000)], 420_002).unwrap();
        assert_eq!(amounts(&got), vec![(7, 269_029), (7, 150_973)]);
    }
    #[test]
    fn v368_two_sender_channels_each_part_on_the_channel_with_the_most_left() {
        let got = f(&[150_973, 269_029], &[(1, 300_000), (2, 200_000)], 420_002).unwrap();
        assert_eq!(amounts(&got), vec![(1, 269_029), (2, 150_973)]);
        assert_eq!(got.iter().map(|p| p.part_msat).sum::<u64>(), 420_002_000);
    }
    #[test]
    fn v368_a_receiving_part_larger_than_any_sender_channel_is_cut_and_still_sums() {
        // sender 200,000 + 150,000 + 100,000; receiver parts 269,029 + 150,973
        let got = f(&[269_029, 150_973], &[(1, 200_000), (2, 150_000), (3, 100_000)], 420_002).unwrap();
        assert_eq!(amounts(&got), vec![(1, 200_000), (2, 69_029), (3, 100_000), (2, 50_973)]);
        assert_eq!(got.iter().map(|p| p.part_msat).sum::<u64>(), 420_002_000);
        // every piece is at most the receiving part it was cut from
        assert!(got.iter().all(|p| p.part_msat / 1000 <= 269_029));
    }
    #[test]
    fn v368_one_sat_short_goes_onto_the_smallest_part_any_other_mismatch_is_refused() {
        let got = f(&[269_029, 150_973], &[(7, 600_000)], 420_003).unwrap();
        assert_eq!(amounts(&got), vec![(7, 269_029), (7, 150_974)]);
        assert!(f(&[269_029, 150_973], &[(7, 600_000)], 420_010).is_err());
        assert!(f(&[269_029, 150_973], &[(7, 600_000)], 420_001).is_err());
    }
    #[test]
    fn v368_refused_when_we_cannot_send_that_much_or_the_answer_is_not_a_split() {
        assert!(f(&[269_029, 150_973], &[(7, 400_000)], 420_002).unwrap_err().contains("exceeds_total"));
        assert!(f(&[420_002], &[(7, 600_000)], 420_002).is_err());
        assert!(f(&[], &[(7, 600_000)], 0).is_err());
    }
}

#[cfg(test)]
mod v366_internal_split_tests {
    use super::mpp_internal_part_amounts as f;
    #[test]
    fn v366_whole_sat_invoice_parts_unchanged() {
        assert_eq!(f(&[516_485_000, 3_515_000], Some(520_000_000)), vec![516_485_000, 3_515_000]);
    }
    #[test]
    fn v367_sub_sat_invoice_the_largest_part_trimmed_to_the_exact_millisats() {
        let got = f(&[400_000_000, 120_001_000], Some(520_000_250));
        assert_eq!(got, vec![399_999_250, 120_001_000]);
        assert_eq!(got.iter().sum::<u64>(), 520_000_250);
        // the largest part gives way wherever it sits in the plan
        assert_eq!(f(&[3_000, 900_000, 5_000], Some(907_400)), vec![3_000, 899_400, 5_000]);
    }
    #[test]
    fn v367_a_one_sat_last_part_is_never_cut_below_a_sat() {
        // v366 cut the last part: [519_999_000, 1_000] against 519_999_250 left a 250-msat part, under the HTLC minimum
        let got = f(&[519_999_000, 1_000], Some(519_999_250));
        assert_eq!(got, vec![519_998_250, 1_000]);
        assert!(got.iter().all(|a| *a >= 1_000));
    }
    #[test]
    fn v366_no_amount_or_plan_below_the_invoice_left_as_planned() {
        assert_eq!(f(&[1_000, 2_000], None), vec![1_000, 2_000]);
        assert_eq!(f(&[1_000, 2_000], Some(5_000)), vec![1_000, 2_000]);
    }
    #[test]
    fn v367_a_plan_far_above_the_invoice_parts_give_way_largest_first() {
        assert_eq!(f(&[10_000, 300], Some(9_900)), vec![9_600, 300]);
        assert_eq!(f(&[500, 300], Some(200)), vec![0, 200]);
    }
}

#[cfg(test)]
mod v312_anchors_tests {
    use lightning::types::features::ChannelTypeFeatures;
    #[test]
    fn v312_only_static_remote_key_without_anchors_is_taken() {
        assert!(super::channel_type_words_recoverable(&ChannelTypeFeatures::only_static_remote_key()),
            "a static-remote-key channel pays the wallet's m/84 on a close: taken");
        assert!(!super::channel_type_words_recoverable(&ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies()),
            "zero-fee-HTLC anchors (stock LND's zero-conf JIT): refused");
        let mut nonzero = ChannelTypeFeatures::only_static_remote_key();
        nonzero.set_anchors_nonzero_fee_htlc_tx_required();
        assert!(!super::channel_type_words_recoverable(&nonzero), "the older anchors kind: refused");
        assert!(!super::channel_type_words_recoverable(&ChannelTypeFeatures::empty()), "legacy (no static remote key): refused");
    }
}

impl LijNode {
    pub async fn new(
        root_key: RootKey,
        config: WalletConfig,
        storage: Arc<dyn LijStorage>,
    ) -> LijResult<Self> {
        let network = parse_network(&config.network)?;
        let root_key = Arc::new(root_key);
        let seed = root_key.lightning_node_key()?.private_key.secret_bytes();
        let ts = current_time_secs();
        let keys_manager = Arc::new(KeysManager::new(&seed, ts, (ts * 1000) as u32, false /* 0.2 v2_remote_key_derivation: LiJ pins to_remote to m/84 itself; the old derivation keeps existing channels' keys */));
        let counter = PersistedCounter::new(storage.clone())?;
        let signer_provider = Arc::new(LijSignerProvider::new(
            keys_manager.clone(),
            root_key.shutdown_xpriv()?,
            counter,
            network,
        ));
        let logger: DynLogger = Arc::new(LijLogger);
        let network_graph = Arc::new(NetworkGraph::new(network, logger.clone()));
        let scorer = Arc::new(Mutex::new(ProbabilisticScorer::new(
            ProbabilisticScoringDecayParameters::default(),
            network_graph.clone(),
            logger.clone(),
        )));
        let broadcaster = Arc::new(LijBroadcaster::new());
        let fee_estimator = Arc::new(LijFeeEstimator::new());
        // v182 (S25, the 510): boot-seed the fee cache from the last
        // persisted quote — a prior between the live sources and the
        // relay floor. Live sources overrule it the moment they land.
        if let Ok(Some(bytes)) = storage.get("fee_quote_v1") {
            if let Ok(q) = serde_json::from_slice::<crate::fee_estimator::FeeQuote>(&bytes) {
                fee_estimator.seed_persisted(q);
            }
        }
        let chain_filter = Arc::new(LijChainFilter::new());
        let cooperative_chain = Arc::new(CooperativeChainHandler::new());
        let independent = Arc::new(IndependentClient::with_defaults(Arc::new(StubEsploraHttp::new())));
        broadcaster.set_independent(independent.clone());
        fee_estimator.set_independent(independent.clone());
        let sync_state = Arc::new(SyncStateTracker::new());
        let cold_start = Arc::new(ColdStartOrchestrator::new());
        let cooperative_bridge = CooperativeChainBridge::new(
            cooperative_chain.clone(),
            chain_filter.clone(),
            fee_estimator.clone(),
            broadcaster.clone(),
        );

        let chain_coordinator = Arc::new(Mutex::new(
            crate::chain_coordinator::ChainCoordinator::new(
                0,
                bitcoin::BlockHash::all_zeros(),
            )
        ));

        let mut node = Self {
            config, network, root_key, active_lsp: None,
            route_pref: crate::lsp::ROUTE_PREF_DIRECT_FIRST.to_string(), route_note: None,   // v349
            last_resubscribe_tick: std::sync::atomic::AtomicU64::new(0),   // v249
            stream_watch: StreamWatch::default(),   // v295
            keys_manager, signer_provider,
            outstanding_close_attempts: Arc::new(Mutex::new(std::collections::HashMap::new())),
            funding_spend_sightings: Arc::new(Mutex::new(std::collections::HashMap::new())),
            payment_outcomes: Arc::new(Mutex::new(std::collections::HashMap::new())),
            claimed_payments: Arc::new(Mutex::new(std::collections::HashMap::new())),
            sent_parts: Arc::new(Mutex::new(std::collections::HashMap::new())),
            chan_reserves: Arc::new(Mutex::new(std::collections::HashMap::new())),
            chan_funding_heights: Arc::new(Mutex::new(std::collections::HashMap::new())),
            chan_close_addr_fixed: Arc::new(Mutex::new(std::collections::HashMap::new())),
            open_failures: Arc::new(Mutex::new(Vec::new())),
            pool_channels: Arc::new(Mutex::new(std::collections::HashMap::new())),
            pool_drops: Arc::new(Mutex::new(std::collections::HashSet::new())),
            never_funded: Arc::new(Mutex::new(crate::jit_funding::load_never_funded(&*storage))),   // v363
            parts_wait: Arc::new(Mutex::new(crate::parts_wait::load(&*storage))),   // v403
            parts_linked_since: Arc::new(Mutex::new(None)),   // v403
            jit_audit_drops: Arc::new(Mutex::new(Vec::new())),   // v364
            #[allow(deprecated)]
            closed_channel_watcher: crate::closed_channel_watcher::ClosedChannelWatcher::new(),
            network_graph, scorer, storage,
            chain_monitor: None,
            output_sweeper: None,
            channel_manager: None,
            peer_manager: None,
            onion_messenger: None,
            broadcaster,
            fee_estimator,
            chain_filter,
            cooperative_chain,
            cooperative_bridge,
            chain_coordinator,
            independent,
            sync_state,
            cold_start,
            last_independent_fetch_tick: std::sync::atomic::AtomicU64::new(0),
            funding_reconcile_done: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            funding_reconcile_inflight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            funding_reconcile_failures: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            walk_seq: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            walk_last_tick: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            funding_walk_force: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            accepting_channels: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            backup_dirty: std::sync::Arc::new(crate::storage::DirtyFlag::new(false)),
            manager_dirty: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            last_cm_hash: std::sync::Mutex::new(None),
            persist_seq: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            persist_skew: std::sync::atomic::AtomicBool::new(false),
        };
        node.init_channel_manager()?;
        node.init_peer_manager()?;
        node.hydrate_chain_coordinator()?;
        Ok(node)
    }

    /// Restore a previously persisted node from storage.
    ///
    /// Reads encrypted ChannelMonitor blobs and the ChannelManager blob,
    /// rehydrates them via `ChannelManagerReadArgs`, then re-watches each
    /// monitor in the freshly built ChainMonitor. Falls back to `Self::new`
    /// if no persisted state is found (first-run or post-clear).
    pub async fn restore(
        root_key: RootKey,
        config: WalletConfig,
        storage: Arc<dyn LijStorage>,
    ) -> LijResult<Self> {
        // v364 (the review, finding 5): a boot that archived the monitor of a never-funded JIT channel and then could
        // not load the manager (the manager still held the channel — the tab died between the drop and the manager's
        // save) puts that monitor back and loads once more, instead of a wallet that will not start.
        let again = root_key.clone();
        match Self::restore_inner(root_key, config.clone(), storage.clone()).await {
            Ok(n) => Ok(n),
            Err(e) => {
                if crate::jit_funding::unarchive_after_failed_load(&*storage, MONITOR_KEY_PREFIX, persist::ARCHIVED_MONITOR_KEY_PREFIX) {
                    log::error!("restore: the first load failed ({e}) right after archiving never-funded monitors — they are back; loading again");
                    Self::restore_inner(again, config, storage).await
                } else {
                    Err(e)
                }
            }
        }
    }

    async fn restore_inner(
        root_key: RootKey,
        config: WalletConfig,
        storage: Arc<dyn LijStorage>,
    ) -> LijResult<Self> {
        let cm_blob_opt = storage.get(CHANNEL_MANAGER_KEY)?;
        let mut monitor_keys = storage.list_with_prefix(MONITOR_KEY_PREFIX)?;
        // v363 (wallet trusts LSP): a JIT channel the wallet dropped as never funded (crate::jit_funding) keeps a
        // monitor LDK would load again — it holds a 0-sat balance for good, so LDK's own archiving never takes it.
        // Its storage key is archived HERE, before the load (in-session archiving races the persister's writes); the
        // manager no longer has the channel (it was force-closed without a broadcast and persisted after), so an
        // absent monitor is allowed. Marked `archived` once done; the map keeps the record.
        {
            let mut nf = crate::jit_funding::load_never_funded(&*storage);
            let mut changed = false;
            let mut archived_now: Vec<String> = Vec::new();
            for (op_key, rec) in nf.iter_mut() {
                // v364: only an entry whose force close is DONE and whose manager was saved without the channel
                // (`closed`) loses its monitor here; any other entry keeps it — the manager may still hold the channel
                if !rec.closed { continue; }
                let active_key = format!("{MONITOR_KEY_PREFIX}{op_key}");
                if let Some(pos) = monitor_keys.iter().position(|k| k == &active_key) {
                    let archived_key = format!("{}{op_key}", persist::ARCHIVED_MONITOR_KEY_PREFIX);
                    match storage.get(&active_key)? {
                        Some(blob) => {
                            storage.set(&archived_key, &blob)?;
                            archived_now.push(op_key.clone());
                            crate::jit_funding::note_archived_this_boot(&*storage, &archived_now);   // before the active key goes
                            storage.delete(&active_key)?;
                            log::warn!("restore: never-funded JIT channel {} (funding {op_key}) — its monitor archived at boot: {active_key} -> {archived_key}", rec.channel_id);
                        }
                        None => {}
                    }
                    monitor_keys.remove(pos);
                    if !rec.archived { rec.archived = true; changed = true; }
                } else if !rec.archived {
                    rec.archived = true; changed = true;   // nothing left to archive (never written, or archived already)
                }
            }
            if changed { crate::jit_funding::save_never_funded(&*storage, &nf); }
        }

        if cm_blob_opt.is_none() && monitor_keys.is_empty() {
            log::info!("restore: no persisted state — creating fresh node");
            return Self::new(root_key, config, storage).await;
        }
        if cm_blob_opt.is_none() {
            return Err(LijError::Storage(format!(
                "restore: {} monitor(s) present but no ChannelManager blob",
                monitor_keys.len()
            )));
        }
        log::info!(
            "restore: rehydrating {} monitor(s) + ChannelManager",
            monitor_keys.len(),
        );

        let network = parse_network(&config.network)?;
        let root_key = Arc::new(root_key);
        let enc_key = root_key.encryption_key();
        let seed = root_key.lightning_node_key()?.private_key.secret_bytes();
        let ts = current_time_secs();
        let keys_manager = Arc::new(KeysManager::new(&seed, ts, (ts * 1000) as u32, false /* 0.2 v2_remote_key_derivation: LiJ pins to_remote to m/84 itself; the old derivation keeps existing channels' keys */));
        let counter = PersistedCounter::new(storage.clone())?;
        let signer_provider = Arc::new(LijSignerProvider::new(
            keys_manager.clone(),
            root_key.shutdown_xpriv()?,
            counter,
            network,
        ));

        let logger: DynLogger = Arc::new(LijLogger);
        let network_graph: LijNetworkGraph = Arc::new(NetworkGraph::new(network, logger.clone()));
        let scorer = Arc::new(Mutex::new(ProbabilisticScorer::new(
            ProbabilisticScoringDecayParameters::default(),
            network_graph.clone(),
            logger.clone(),
        )));
        let broadcaster_typed = Arc::new(LijBroadcaster::new());
        let broadcaster: DynBroadcaster = broadcaster_typed.clone();
        let fee_estimator_typed = Arc::new(LijFeeEstimator::new());
        // v182 (S25, the 510): boot-seed the fee cache from the last
        // persisted quote — a prior between the live sources and the
        // relay floor. Live sources overrule it the moment they land.
        if let Ok(Some(bytes)) = storage.get("fee_quote_v1") {
            if let Ok(q) = serde_json::from_slice::<crate::fee_estimator::FeeQuote>(&bytes) {
                fee_estimator_typed.seed_persisted(q);
            }
        }
        let fee_estimator: DynFeeEst = fee_estimator_typed.clone();
        let chain_filter_typed = Arc::new(LijChainFilter::new());
        let chain_filter: DynFilter = chain_filter_typed.clone();
        let cooperative_chain = Arc::new(CooperativeChainHandler::new());
        let independent = Arc::new(IndependentClient::with_defaults(Arc::new(StubEsploraHttp::new())));
        broadcaster_typed.set_independent(independent.clone());
        fee_estimator_typed.set_independent(independent.clone());
        let sync_state = Arc::new(SyncStateTracker::new());
        let cold_start = Arc::new(ColdStartOrchestrator::new());
        let cooperative_bridge = CooperativeChainBridge::new(
            cooperative_chain.clone(),
            chain_filter_typed.clone(),
            fee_estimator_typed.clone(),
            broadcaster_typed.clone(),
        );
        // Shared with the node struct below so monitor persists (the
        // per-commitment, security-critical writes) flag the cloud backup dirty.
        let backup_dirty = std::sync::Arc::new(crate::storage::DirtyFlag::with_storage(storage.clone()));   // v359: starts as the mirror says
        // S21 item 2: manager-dirty + stamp counter, shared with the persister.
        let manager_dirty = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let persist_seq = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let persister = Arc::new(LijChannelMonitorPersister::new(
            storage.clone(),
            enc_key,
            backup_dirty.clone(),
            manager_dirty.clone(),
            persist_seq.clone(),
        ).with_tower(Self::tower_queue(storage.clone(), enc_key, fee_estimator_typed.clone(), signer_provider.clone(), keys_manager.clone())));
        let chain_monitor: Arc<LijChainMonitor> = Arc::new(ChainMonitor::new(
            Some(chain_filter.clone()),
            broadcaster.clone(),
            logger.clone(),
            fee_estimator.clone(),
            persister,
            keys_manager.clone(),                                   // 0.2: entropy source
            lightning::sign::NodeSigner::get_peer_storage_key(&*keys_manager),   // 0.2: peer-storage key
        ));
        // OutputSweeper: restores from persisted KVStore state if present,
        // otherwise initializes fresh against BestBlock::from_network. Event
        // hookup (ChannelMonitor::Event::SpendableOutputs → sweeper) is wired
        // separately in background_tick (sub-step 2.3).
        let output_sweeper = crate::sweeper::build_output_sweeper(
            storage.clone(),
            broadcaster_typed.clone(),
            fee_estimator_typed.clone(),
            keys_manager.clone(),
            signer_provider.clone(),
            logger.clone(),
            network,
        )?;
        let router: LijRouter = Arc::new(DefaultRouter::new(
            network_graph.clone(),
            logger.clone(),
            keys_manager.clone(),
            scorer.clone(),
            ProbabilisticScoringFeeParameters::default(),
        ));

        // Decrypt + deserialize each ChannelMonitor.
        // v346: the blobs read first, so the progress sink (crate::progress — the Offline room's "channel 3 of 18 · 17 %")
        // knows the bytes in all before the first decrypt; each step pauses for the page to paint.
        let cm_ct = cm_blob_opt.expect("checked above");
        let mut blobs: Vec<(&String, Vec<u8>)> = Vec::with_capacity(monitor_keys.len());
        for key in &monitor_keys {
            let ct = storage.get(key)?.ok_or_else(|| {
                LijError::Storage(format!("monitor key {key} disappeared mid-restore"))
            })?;
            blobs.push((key, ct));
        }
        let total_bytes: u64 = blobs.iter().map(|(_, ct)| ct.len() as u64).sum::<u64>() + cm_ct.len() as u64;
        let mut done_bytes: u64 = 0;
        let mut monitors: Vec<(BlockHash, ChannelMonitor<crate::signer::LijChannelSigner>)> =
            Vec::with_capacity(monitor_keys.len());
        for (key, ct) in &blobs {
            crate::progress::step("channels", done_bytes, total_bytes).await;
            let pt = persist::decrypt(&enc_key, ct).map_err(|e| {
                LijError::Storage(format!("monitor decrypt failed for {key}: {e}"))
            })?;
            let mut cursor = std::io::Cursor::new(&pt);
            let read = <(BlockHash, ChannelMonitor<crate::signer::LijChannelSigner>)>::read(
                &mut cursor,
                (&*keys_manager, &*signer_provider),
            )
            .map_err(|e| {
                LijError::Storage(format!("monitor deser failed for {key}: {:?}", e))
            })?;
            monitors.push(read);
            done_bytes += ct.len() as u64;
        }

        // Decrypt + deserialize ChannelManager via ChannelManagerReadArgs.
        crate::progress::step("manager", done_bytes, total_bytes).await;   // v346
        let cm_pt = persist::decrypt(&enc_key, &cm_ct)
            .map_err(|e| LijError::Storage(format!("CM decrypt: {e}")))?;
        let user_config = {
            let mut c = UserConfig::default();
            // Step C.2: minimum_depth=1 for fast UX. Reorg risk at depth 1 is
            // minimal on modern Bitcoin; channel funds are not at risk on
            // reorg, only channel state (which can be re-established). Matches
            // the channelpolicy daemon on LiJ-Node which sets min_accept_depth=1
            // for wallet-class peers. Both directions now converge at 1 conf.
            c.channel_handshake_config.minimum_depth = 1;
            c.channel_handshake_config.commit_upfront_shutdown_pubkey = false;   // v395 (DP 2026-11-26 13:50, 2026-11-27 15:38): THE CLOSING ADDRESS IS CHOSEN AT THE CLOSE — no address is fixed in a new channel at its opening; when a cooperative close begins LDK asks the signer (signer.rs get_shutdown_scriptpubkey: the next address of the 12 words, the same counter). Channels open before v395 keep the address fixed at their opening. Tests: the LDK copy's lij_close_script_tests.rs; signer.rs v395_…
            c.channel_handshake_config.their_channel_reserve_proportional_millionths = LSP_RESERVE_PPM.load(std::sync::atomic::Ordering::Relaxed); // v213 evil-LSP reserve dial
            // JIT receive: the LSP forwards the full net amount as a SINGLE
            // inbound HTLC. LDK's default inbound in-flight cap is 10% of
            // channel capacity, which rejects any JIT receive above ~10% of the
            // (payment+buffer) channel (e.g. a 17,001-sat receive over a 67,001
            // channel: cap 6,700 < 17,001 -> HTLC never traverses, LSP strands
            // an empty channel, payer times out). Raise to 100% so a single
            // HTLC up to the full channel value is accepted. Inbound-only; no
            // sender risk (we only claim with the preimage). Matches Phoenix/
            // Breez. Affects newly accepted channels only.
            c.channel_handshake_config.max_inbound_htlc_value_in_flight_percent_of_channel = 100;
            // Bound coop-close fee a devious LSP could negotiate (v41).
            c.channel_config.force_close_avoidance_max_fee_satoshis = COOP_CLOSE_MAX_FEE_OVERAGE_SAT;
            c.channel_config.max_dust_htlc_exposure = lightning::util::config::MaxDustHTLCExposure::FeeRateMultiplier(DUST_EXPOSURE_FEERATE_MULTIPLIER);   // v391: the cap on small payments in flight (new channels; open ones in apply_dust_cap_to_open_channels)
            // Phase F-2 (LSPS2): zero-conf channels per LND require ANCHORS
            // commitment type, which LDK refuses by default. Flip the flag so
            // LDK will negotiate anchors_zero_fee_htlc_tx when proposed. Note:
            // anchor outputs (330 sats each side) lock briefly in commitment
            // outputs. On force-close they'd require on-chain fee-bumping to
            // sweep — currently handled manually via OutputSweeper backlog
            // (item #8). Acceptable tradeoff for zero-conf JIT receive.
            c.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
            log::info!("[Phase F-2 diag] restore-path UserConfig.negotiate_anchors_zero_fee_htlc_tx = {}", c.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx);
            // Phase F-3 (LSPS2): zero-conf channels require option_scid_alias per
            // BOLT-2 ("If option_zeroconf is negotiated, the sender MUST set
            // option_scid_alias to negotiated/required"). LDK advertises the
            // scid_alias feature only when negotiate_scid_privacy is true; the
            // flag name is misleading — it controls advertisement of both
            // option_scid_alias and the privacy mode built on top of it.
            c.channel_handshake_config.negotiate_scid_privacy = true;
            log::info!("[Phase F-2 diag] restore-path UserConfig.negotiate_scid_privacy = {}", c.channel_handshake_config.negotiate_scid_privacy);
            // Phase E (LSPS2): manually_accept_inbound_channels=true gates
            // every inbound open through Event::OpenChannelRequest, where
            // we accept only zero-conf private channels from the active LSP.
            // Without this, LDK auto-accepts all conformant channels — which
            // would let any peer open inbound (and we'd reject browser-wallet
            // unfriendly defaults like announced channels at handshake time).
            c.manually_accept_inbound_channels = true;
            // v405, BOLT 12 STAGE 0: an invoice that comes back for an offer is handed to the engine
            // (Event::InvoiceReceived) and is NOT paid by the library. Stage 0 only records it; paying is Step 1.
            // No wallet asks an offer for anything unless the BOLT 12 test switch is on.
            c.manually_handle_bolt12_invoices = true;
            // ldk-0.2 phase 4: a splice changes a channel's funding outpoint, and the escape kit,
            // recover-close, the registry records, the chain coordinator's watch set and the
            // adapter's lease all key on it. Inbound splices stay REJECTED (LDK's default,
            // stated here on purpose) until docs/ldk-0.2-splice-readiness.md is worked off.
            c.reject_inbound_splices = true;
            c
        };
        // Phase F-3 diagnostic: log what LDK considers its supported channel_type
        // features given our UserConfig. Cross-reference with what LND sends in
        // open_channel (enable LND PEER=debug logging to capture LND's side).
        // Diagnostic-only — no behavioral change.
        let monitor_refs: Vec<&ChannelMonitor<crate::signer::LijChannelSigner>> =
            monitors.iter().map(|(_, m)| m).collect();   // 0.2: read args take shared refs
        let message_router: LijMessageRouter = Arc::new(
            crate::offers_stage0::ViaProviderRouter::new(network_graph.clone(), keys_manager.clone(), crate::offers_stage0::log()),
        );
        let read_args = ChannelManagerReadArgs::new(
            keys_manager.clone(),
            keys_manager.clone(),
            signer_provider.clone(),
            fee_estimator.clone(),
            chain_monitor.clone(),
            broadcaster.clone(),
            router.clone(),
            message_router,   // 0.2
            logger.clone(),
            user_config,
            monitor_refs,
        );
        // S45: register pending cooperative closes so LDK's startup rule (a
        // monitor whose channel is missing from the manager → broadcast the holder
        // commitment) HOLDS for them instead of double-spending the cooperative
        // transaction still waiting in the mempool. Must precede the manager read.
        {
            let clog = ClosedChannelLog::new(storage.clone());
            if let Ok(records) = clog.list() {
                for r in records.iter().filter(|r| {
                    matches!(r.kind, CloseKind::Cooperative)
                        && r.coop_close_tx_hex.is_some()
                        && !r.closing_confirmed
                        && !r.hold_released
                }) {
                    if let Some(txid) = r
                        .funding_txo_hex
                        .as_deref()
                        .and_then(|f| f.split(':').next())
                        .and_then(|t| t.parse::<bitcoin::Txid>().ok())
                    {
                        lightning::chain::channelmonitor::lij_coop_hold::insert(&txid);
                        log::info!(
                            "restore: holding LDK's commitment broadcast for {} — cooperative close {} pending",
                            &r.channel_id_hex[..12.min(r.channel_id_hex.len())],
                            r.closing_txid_hex.as_deref().unwrap_or("?")
                        );
                    }
                }
            }
        }
        let mut cursor = std::io::Cursor::new(&cm_pt);
        let (_block_hash, channel_manager): (BlockHash, LijChannelManager) =
            ReadableArgs::read(&mut cursor, read_args)
                .map_err(|e| LijError::Storage(format!("CM deser failed: {:?}", e)))?;
        let channel_manager = Arc::new(channel_manager);
        crate::jit_funding::clear_archived_this_boot(&*storage);   // v364: the manager loaded — nothing to put back
        {
            // v364: entries left `closed: false` — the drop was cut short somewhere. Channel still in the manager → the
            // drop never took: the entry goes (the audit may make the decision again, freshly); channel gone → the force
            // close happened and the manager was saved without it: `closed`, archived at the next boot.
            let mut nf = crate::jit_funding::load_never_funded(&*storage);
            let open_ids: std::collections::HashSet<String> = channel_manager.list_channels().iter().map(|c| hex::encode(c.channel_id.0)).collect();
            let mut changed = false;
            let keys: Vec<String> = nf.iter().filter(|(_, r)| !r.closed).map(|(k, _)| k.clone()).collect();
            for k in keys {
                let still_open = nf.get(&k).map(|r| open_ids.contains(&r.channel_id)).unwrap_or(false);
                if still_open {
                    log::warn!("restore: never-funded entry for funding {k} — the manager still holds the channel; the drop never completed, the entry is removed (the audit judges again)");
                    nf.remove(&k); changed = true;
                } else if let Some(r) = nf.get_mut(&k) {
                    log::info!("restore: never-funded entry for funding {k} — the channel is gone from the manager; marked closed (its monitor is archived at the next start)");
                    r.closed = true; changed = true;
                }
            }
            if changed { crate::jit_funding::save_never_funded(&*storage, &nf); }
        }

        // v243 (S46): re-label closures v241/v242 mis-filed as Force (one pass, idempotent).
        match crate::closed_channel_log::ClosedChannelLog::new(storage.clone()).relabel_misfiled_cooperative() {
            Ok(n) if n > 0 => log::info!("closed-history: {n} cooperative closure(s) re-labelled (v241/v242 mis-filing)"),
            Ok(_) => {}
            Err(e) => log::warn!("closed-history relabel skipped: {e}"),
        }

        // Re-watch each monitor in the chain monitor (consumes the monitor).
        for (_block_hash, monitor) in monitors {
            let channel_id = monitor.channel_id();   // 0.2: watch_channel is keyed by channel id
            chain_monitor
                .watch_channel(channel_id, monitor)
                .map_err(|e| LijError::Storage(format!("watch_channel failed: {:?}", e)))?;
        }

        log::info!(
            "restore: ChannelManager has {} channel(s)",
            channel_manager.list_channels().len()
        );

        // v399: a move by way 2 of a channel this wallet opened — the library holds its fixed closing fee again BEFORE
        // any message of that channel is handled (the library's registry is in memory only; the record is the wallet's)
        if let Some(m) = crate::move_close::load(&*storage) {
            use crate::move_close::State;
            if let (Some(fee), Ok(id)) = (m.closing_fee_sats, parse_channel_id_hex(&m.old_channel_id)) {
                if matches!(m.state, State::Named | State::Held | State::Signed | State::Saved | State::Released) {
                    lightning::ln::channelmanager::lij_fixed_close_fee::insert(&id, fee);
                    log::info!("[move-close] the library holds the fixed closing fee again after a reload: {fee} sats for channel {}", m.old_channel_id);
                }
            }
        }

        let chain_coordinator = Arc::new(Mutex::new(
            crate::chain_coordinator::ChainCoordinator::new(
                0,
                bitcoin::BlockHash::all_zeros(),
            )
        ));
        // Hydrate from existing channels — protects each channel's funding-tx
        // confirmation against accidental unconfirm by independent observations.
        {
            let mut hydration: Vec<(bitcoin::Txid, u32, u32)> = Vec::new();
            for ch in channel_manager.list_channels() {
                if let Some(scid) = ch.short_channel_id {
                    let height = (scid >> 40) as u32;
                    let tx_index = ((scid >> 16) & 0xFFFFFF) as u32;
                    if let Some(funding) = ch.funding_txo {
                        hydration.push((funding.txid, height, tx_index));
                    }
                }
            }
            chain_coordinator
                .lock()
                .expect("ChainCoordinator mutex poisoned at hydration")
                .hydrate_from_channels(hydration);
        }

        let mut node = Self {
            config,
            network,
            last_resubscribe_tick: std::sync::atomic::AtomicU64::new(0),   // v249
            stream_watch: StreamWatch::default(),   // v295
            root_key,
            active_lsp: None,
            route_pref: crate::lsp::ROUTE_PREF_DIRECT_FIRST.to_string(), route_note: None,   // v349
            keys_manager,
            signer_provider,
            outstanding_close_attempts: Arc::new(Mutex::new(std::collections::HashMap::new())),
            funding_spend_sightings: Arc::new(Mutex::new(std::collections::HashMap::new())),
            payment_outcomes: Arc::new(Mutex::new(std::collections::HashMap::new())),
            claimed_payments: Arc::new(Mutex::new(std::collections::HashMap::new())),
            sent_parts: Arc::new(Mutex::new(std::collections::HashMap::new())),
            chan_reserves: Arc::new(Mutex::new(std::collections::HashMap::new())),
            chan_funding_heights: Arc::new(Mutex::new(std::collections::HashMap::new())),
            chan_close_addr_fixed: Arc::new(Mutex::new(std::collections::HashMap::new())),
            open_failures: Arc::new(Mutex::new(Vec::new())),
            pool_channels: Arc::new(Mutex::new(std::collections::HashMap::new())),
            pool_drops: Arc::new(Mutex::new(std::collections::HashSet::new())),
            never_funded: Arc::new(Mutex::new(crate::jit_funding::load_never_funded(&*storage))),   // v363
            parts_wait: Arc::new(Mutex::new(crate::parts_wait::load(&*storage))),   // v403
            parts_linked_since: Arc::new(Mutex::new(None)),   // v403
            jit_audit_drops: Arc::new(Mutex::new(Vec::new())),   // v364
            #[allow(deprecated)]
            closed_channel_watcher: crate::closed_channel_watcher::ClosedChannelWatcher::new(),
            network_graph,
            scorer,
            storage,
            chain_monitor: Some(chain_monitor),
            output_sweeper: Some(output_sweeper),
            channel_manager: Some(channel_manager),
            peer_manager: None,
            onion_messenger: None,
            broadcaster: broadcaster_typed,
            fee_estimator: fee_estimator_typed,
            chain_filter: chain_filter_typed,
            cooperative_chain: cooperative_chain.clone(),
            cooperative_bridge,
            chain_coordinator,
            independent,
            sync_state,
            cold_start,
            last_independent_fetch_tick: std::sync::atomic::AtomicU64::new(0),
            funding_reconcile_done: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            funding_reconcile_inflight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            funding_reconcile_failures: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            walk_seq: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            walk_last_tick: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            funding_walk_force: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            accepting_channels: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            backup_dirty,
            manager_dirty,
            last_cm_hash: std::sync::Mutex::new(None),
            persist_seq,
            persist_skew: std::sync::atomic::AtomicBool::new(false),
        };
        node.init_peer_manager()?;
        crate::progress::step("ready", total_bytes, total_bytes).await;   // v346
        Ok(node)
    }

    /// Hydrate the chain coordinator from existing channels' SCID-encoded
    /// confirmation data. Protects each existing channel's funding-tx
    /// confirmation against accidental unconfirm by independent observations.
    /// Called from `new()` after init (no-op for fresh wallets) and from
    /// `restore()` inline (when channels are loaded).
    fn hydrate_chain_coordinator(&self) -> LijResult<()> {
        let cm = match self.channel_manager.as_ref() {
            Some(cm) => cm,
            None => return Ok(()),
        };
        let mut hydration: Vec<(bitcoin::Txid, u32, u32)> = Vec::new();
        for ch in cm.list_channels() {
            if let Some(scid) = ch.short_channel_id {
                let height = (scid >> 40) as u32;
                let tx_index = ((scid >> 16) & 0xFFFFFF) as u32;
                if let Some(funding) = ch.funding_txo {
                    hydration.push((funding.txid, height, tx_index));
                }
            }
        }
        let mut coord = self.chain_coordinator.lock()
            .map_err(|e| LijError::Node(format!("Coordinator lock poisoned: {e}")))?;
        coord.hydrate_from_channels(hydration);
        Ok(())
    }

    fn init_channel_manager(&mut self) -> LijResult<()> {
        let logger: DynLogger           = Arc::new(LijLogger);
        let broadcaster: DynBroadcaster = self.broadcaster.clone();
        let fee_estimator: DynFeeEst    = self.fee_estimator.clone();
        let chain_filter: DynFilter     = self.chain_filter.clone();
        // S21 item 2: load-time skew detect. mon > cm at load means an
        // interrupted save left the manager stale — LDK will protectively FC
        // (the SAFE direction; the reverse would be critical). Surface it
        // honestly instead of letting the close be silent. The counter
        // reseeds at max so stamps stay monotonic across restarts.
        let seq_cm = self.storage.get(persist::SEQ_CM_KEY).ok().flatten()
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .map(u64::from_be_bytes).unwrap_or(0);
        let seq_mon = self.storage.get(persist::SEQ_MON_KEY).ok().flatten()
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .map(u64::from_be_bytes).unwrap_or(0);
        if seq_mon > seq_cm {
            log::warn!("[PERSIST-SKEW] monitor stamp {seq_mon} > manager stamp {seq_cm} at load — interrupted save; a protective force-close may follow");
            self.persist_skew.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.persist_seq.store(seq_cm.max(seq_mon), std::sync::atomic::Ordering::Relaxed);
        let persister = Arc::new(LijChannelMonitorPersister::new(
            self.storage.clone(),
            self.root_key.encryption_key(),
            self.backup_dirty.clone(),
            self.manager_dirty.clone(),
            self.persist_seq.clone(),
        ).with_tower(Self::tower_queue(self.storage.clone(), self.root_key.encryption_key(), self.fee_estimator.clone(), self.signer_provider.clone(), self.keys_manager.clone())));

        let chain_monitor: Arc<LijChainMonitor> = Arc::new(ChainMonitor::new(
            Some(chain_filter), broadcaster.clone(), logger.clone(), fee_estimator.clone(), persister,
            self.keys_manager.clone(),                                          // 0.2: entropy source
            lightning::sign::NodeSigner::get_peer_storage_key(&*self.keys_manager),   // 0.2: peer-storage key
        ));
        self.chain_monitor = Some(chain_monitor.clone());

        // OutputSweeper: restores from persisted KVStore state if present,
        // otherwise initializes fresh against BestBlock::from_network. See
        // crate::sweeper::build_output_sweeper for details. Event hookup
        // (ChannelMonitor::Event::SpendableOutputs → sweeper) is wired
        // separately in background_tick (sub-step 2.3).
        let output_sweeper = crate::sweeper::build_output_sweeper(
            self.storage.clone(),
            self.broadcaster.clone(),
            self.fee_estimator.clone(),
            self.keys_manager.clone(),
            self.signer_provider.clone(),
            logger.clone(),
            self.network,
        )?;
        self.output_sweeper = Some(output_sweeper);

        let router: LijRouter = Arc::new(DefaultRouter::new(
            self.network_graph.clone(),
            logger.clone(),
            self.keys_manager.clone(),
            self.scorer.clone(),
            ProbabilisticScoringFeeParameters::default(),
        ));

        let best_block = BestBlock::from_network(self.network);
        let chain_params = ChainParameters { network: self.network, best_block };

        let message_router: LijMessageRouter = Arc::new(
            crate::offers_stage0::ViaProviderRouter::new(self.network_graph.clone(), self.keys_manager.clone(), crate::offers_stage0::log()),
        );
        let cm = ChannelManager::new(
            fee_estimator,
            chain_monitor,
            broadcaster,
            router,
            message_router,   // 0.2
            logger,
            self.keys_manager.clone(),
            self.keys_manager.clone(),
            self.signer_provider.clone(),
            {
                let mut config = UserConfig::default();
                // Step C.2: minimum_depth=1 for fast UX. Reorg risk at depth 1
                // is minimal on modern Bitcoin; channel funds are not at risk
                // on reorg, only channel state (which can be re-established).
                // Matches the channelpolicy daemon on LiJ-Node which sets
                // min_accept_depth=1 for wallet-class peers. Step C.4 will
                // delete the synthetic-tip block in background_tick now that
                // depth=1 makes it provably unnecessary.
                config.channel_handshake_config.minimum_depth = 1;
                config.channel_handshake_config.commit_upfront_shutdown_pubkey = false;   // v395: as in the restore path — the closing address is chosen at the close
                config.channel_handshake_config.their_channel_reserve_proportional_millionths = LSP_RESERVE_PPM.load(std::sync::atomic::Ordering::Relaxed); // v213 evil-LSP reserve dial
                // JIT receive single-HTLC fix — see restore-path comment.
                // Raise inbound in-flight cap from LDK default 10% to 100% so a
                // full-net-amount JIT HTLC is accepted (inbound-only; safe).
                config.channel_handshake_config.max_inbound_htlc_value_in_flight_percent_of_channel = 100;
                // Bound coop-close fee a devious LSP could negotiate (v41).
                config.channel_config.force_close_avoidance_max_fee_satoshis = COOP_CLOSE_MAX_FEE_OVERAGE_SAT;
                config.channel_config.max_dust_htlc_exposure = lightning::util::config::MaxDustHTLCExposure::FeeRateMultiplier(DUST_EXPOSURE_FEERATE_MULTIPLIER);   // v391: the cap on small payments in flight (new channels; open ones in apply_dust_cap_to_open_channels)
                // Phase F-2 (LSPS2): see restore-path config — anchors required
                // for zero-conf JIT receive.
                config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = true;
                log::info!("[Phase F-2 diag] create-path UserConfig.negotiate_anchors_zero_fee_htlc_tx = {}", config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx);
                // Phase F-3 (LSPS2): see restore-path comment — required for
                // option_zeroconf per BOLT-2.
                config.channel_handshake_config.negotiate_scid_privacy = true;
                log::info!("[Phase F-2 diag] create-path UserConfig.negotiate_scid_privacy = {}", config.channel_handshake_config.negotiate_scid_privacy);
                // Phase E (LSPS2): see restore-path config — same reasoning.
                config.manually_accept_inbound_channels = true;
                config.manually_handle_bolt12_invoices = true;   // v405, BOLT 12 STAGE 0 — see the restore path
                config.reject_inbound_splices = true;   // ldk-0.2 phase 4 — see the restore-path note
                // Phase F-3 diagnostic: see restore-path block.
                config
            },
            chain_params,
            current_time_secs() as u32,
        );

        self.channel_manager = Some(Arc::new(cm));
        log::info!("ChannelManager ready");
        Ok(())
    }

    fn init_peer_manager(&mut self) -> LijResult<()> {
        let channel_manager = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager must be initialized before PeerManager".into()))?
            .clone();

        let logger: DynLogger = Arc::new(LijLogger);
        let ignoring = Arc::new(IgnoringMessageHandler {});

        // v405, BOLT 12 STAGE 0: the onion messenger, behind the switch (read here, once). Its router is the channel
        // manager's own kind (a new one over the same graph); the channel manager answers offers messages through
        // the test's recorder. v408 (S76 Wed 2026-12-09, DP 00:05): the switch is gone — the slot is the messenger in every wallet.
        let onion_messenger: Arc<LijOnionMessenger> = Arc::new(lightning::onion_message::messenger::OnionMessenger::new(
            self.keys_manager.clone(),
            self.keys_manager.clone(),
            logger.clone(),
            channel_manager.clone(),
            Arc::new(crate::offers_stage0::ViaProviderRouter::new(self.network_graph.clone(), self.keys_manager.clone(), crate::offers_stage0::log())),
            Arc::new(crate::offers_stage0::Stage0Offers::new(channel_manager.clone(), crate::offers_stage0::log())),
            Arc::clone(&ignoring),
            Arc::clone(&ignoring),
            Arc::clone(&ignoring),
        ));
        self.onion_messenger = Some(onion_messenger.clone());
        // v412 (BOLT 12 Step 3, way 2 — DP 2026-12-09 17:49 "Way 2 sounds good."): the library is told THIS WALLET'S
        // OWN SIGNING KEYS for its multiple use invoices (numbers 0 to 7, the ones offer_recv_adopt knows), at every
        // start and before any payment can arrive. An async payment whose request names a code signed by one of them
        // is then taken (the one changed place of the library, ln/channelmanager.rs, the AsyncBolt12Offer arm).
        channel_manager.lij_set_own_offer_keys((0u32..8).map(|n| self.offer_recv_signing(n).1).collect());
        let switched = Arc::new(crate::offers_stage0::OnionSlot::new(onion_messenger));

        let message_handler = build_message_handler(channel_manager, ignoring, switched, self.cooperative_chain.clone());

        let peer_manager = PeerManager::new(
            message_handler,
            current_time_secs() as u32,
            &ephemeral_bytes(),
            logger,
            self.keys_manager.clone(),
        );

        self.peer_manager = Some(Arc::new(peer_manager));
        log::info!("PeerManager ready");
        Ok(())
    }

    // ── Peer management ───────────────────────────────────────────────────────

    /// v221 (device-file import): read-only accessors for the import path.
    pub fn storage_ref(&self) -> &dyn LijStorage { self.storage.as_ref() }

    // ── v372 (S69): LIJOX watch duty W2 — the wallet's side of the tower (tower.rs) ──────────────────────────────
    /// What the monitor persister feeds: the next-block fee rate (the urgent rate the wallet already keeps), one
    /// address of the wallet's own per channel (the BIP84 receive chain the closes pay to), 16 random bytes.
    fn tower_queue(
        storage: Arc<dyn LijStorage>, enc_key: [u8; 32], fee: Arc<LijFeeEstimator>,
        signer_provider: Arc<LijSignerProvider>, keys_manager: Arc<KeysManager>,
    ) -> Arc<crate::tower::TowerQueue> {
        use lightning::chain::chaininterface::{ConfirmationTarget, FeeEstimator};
        use lightning::sign::{EntropySource, SignerProvider};
        Arc::new(crate::tower::TowerQueue::new(
            storage, enc_key,
            Arc::new(move || fee.get_est_sat_per_1000_weight(ConfirmationTarget::UrgentOnChainSweep)),
            Arc::new(move || signer_provider.get_destination_script([0u8; 32]).ok()),
            Arc::new(move || { let r = keys_manager.get_secure_random_bytes(); let mut g = [0u8; 16]; g.copy_from_slice(&r[..16]); g }),
        ))
    }
    pub fn tower_set_on(&self, on: bool) -> LijResult<()> { crate::tower::set_on(self.storage.as_ref(), on) }
    pub fn tower_summary_json(&self) -> LijResult<String> { crate::tower::summary(self.storage.as_ref()) }
    /// The next put for that tower, or "null" when nothing waits for it.
    pub fn tower_put_request_json(&self, tower_id_hex: &str, now_s: u64) -> LijResult<String> {
        Ok(crate::tower::put_request(self.storage.as_ref(), &self.root_key, tower_id_hex, now_s)?.unwrap_or_else(|| "null".to_string()))
    }
    pub fn tower_put_ack(&self, ids_json: &str, chan: &str, tower_id_hex: &str, now_s: u64) -> LijResult<()> {
        let ids: Vec<String> = serde_json::from_str(ids_json).map_err(|e| LijError::Node(format!("tower: ids {e}")))?;
        crate::tower::put_ack(self.storage.as_ref(), &ids, chan, tower_id_hex, now_s)
    }
    /// v373: the towers a channel's items go to (a JSON list of node keys, two at most). → the picks as kept (JSON).
    pub fn tower_set_picks(&self, chan: &str, picks_json: &str) -> LijResult<String> {
        let picks: Vec<String> = serde_json::from_str(picks_json).map_err(|e| LijError::Node(format!("tower: picks {e}")))?;
        let kept = crate::tower::set_picks(self.storage.as_ref(), chan, &picks)?;
        serde_json::to_string(&kept).map_err(|e| LijError::Node(format!("tower: encode {e}")))
    }
    /// The next drop for that tower, or "null".
    pub fn tower_drop_request_json(&self, tower_id_hex: &str, now_s: u64) -> LijResult<String> {
        Ok(crate::tower::drop_request(self.storage.as_ref(), &self.root_key, tower_id_hex, now_s)?.unwrap_or_else(|| "null".to_string()))
    }
    pub fn tower_drop_ack(&self, chan: &str, tower_id_hex: &str) -> LijResult<()> { crate::tower::drop_ack(self.storage.as_ref(), chan, tower_id_hex) }
    pub fn tower_status_request_json(&self, tower_id_hex: &str, now_s: u64) -> LijResult<String> { crate::tower::status_request(self.storage.as_ref(), &self.root_key, tower_id_hex, now_s) }
    /// v374: the voucher (tower.rs) — this wallet's voucher key, what its provider answered, and what is held.
    pub fn tower_voucher_key(&self) -> LijResult<String> { crate::tower::voucher_pubkey(&self.root_key) }
    pub fn tower_voucher_set(&self, issuer_hex: &str, issuer_sig: &str) -> LijResult<()> { crate::tower::voucher_set(self.storage.as_ref(), &self.root_key, issuer_hex, issuer_sig) }
    pub fn tower_voucher_json(&self) -> LijResult<String> { crate::tower::voucher_json(self.storage.as_ref(), &self.root_key) }
    pub fn root_key_ref(&self) -> &RootKey { self.root_key.as_ref() }

    /// Allocate a new socket id. Called by lij-wasm when opening a new WebSocket.
    /// v219 (DEFECT B, F1 root-kill): REALM-GLOBAL, not per-instance. The old
    /// per-node counter restarted at 1 on every wallet construction while
    /// lij-wasm's WS_MAP static outlives instances — a second construction in
    /// one page load (boot-retry paths) collided with the first instance's
    /// live entries and dropped closures whose socket events were still in
    /// flight: the "closure invoked recursively or after being dropped" boot
    /// throw (lij_wasm.js:1893). A process-static sequence makes collision
    /// impossible by construction; LDK needs only per-PeerManager uniqueness,
    /// which global uniqueness satisfies.
    pub fn next_socket_id(&self) -> u64 {
        NEXT_SOCKET_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    pub fn signer_provider(&self) -> &Arc<crate::signer::LijSignerProvider> {
    &self.signer_provider
}

    /// Access the OutputSweeper. `None` only during the narrow window before
    /// init_channel_manager() or restore() completes. After init the
    /// sweeper is the destination for SpendableOutputDescriptor events and
    /// builds + broadcasts sweep transactions to BIP84 destinations at
    /// m/84'/0'/0'/0/n. Used by background_tick (sub-step 2.3) and by any
    /// future seed-only recovery code that wants to inject descriptors
    /// directly (Phase 1c).
    pub fn output_sweeper(&self) -> Option<&Arc<crate::sweeper::LijOutputSweeper>> {
        self.output_sweeper.as_ref()
    }

    /// Convert the optional OutputSweeper Arc into the `Option<&dyn Confirm>`
    /// shape that `PendingLdkAction::apply` expects. Used at every call site
    /// where chain coordinator actions get applied to LDK, so the sweeper
    /// receives `transactions_confirmed` / `best_block_updated` /
    /// `transaction_unconfirmed` notifications in lockstep with chain_monitor
    /// and channel_manager. Without these notifications the sweeper's
    /// `regenerate_spend_if_necessary` never fires and no sweep tx is built.
    fn output_sweeper_as_confirm(&self) -> Option<&dyn lightning::chain::Confirm> {
        self.output_sweeper
            .as_ref()
            .map(|s| s.as_ref() as &dyn lightning::chain::Confirm)
    }

    /// v406: ask the sweeper for the spend of every output that is due (crate::sweeper::ask_sweep) — called by
    /// background_tick every 30 ticks. `true` when the library ran to its end; a refusal is logged, never a stop.
    pub fn sweep_due_outputs(&self) -> bool {
        match self.output_sweeper.as_ref() {
            Some(s) => match crate::sweeper::ask_sweep(s) {
                Ok(()) => true,
                Err(why) => { log::warn!("[sweep] v406: asked, not done: {why}"); false }
            },
            None => false,
        }
    }

    /// v102: how many tracked sweeper outputs are still awaiting their first
    /// confirmation (status "sweeping")? The Tier-2 sync uses this to decide
    /// whether the sweeper-confirmation reconcile is worth a block fetch — it is
    /// a no-op on the overwhelmingly common path (no closes maturing).
    pub fn sweeper_pending_first_count(&self) -> usize {
        self.output_sweeper
            .as_ref()
            .map(|s| {
                s.tracked_spendable_outputs()
                    .iter()
                    .filter(|o| {
                        matches!(
                            o.status,
                            lightning::util::sweep::OutputSpendStatus::PendingFirstConfirmation { .. }
                        )
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    /// TEMP diagnostic: why aren't matured sweeps broadcasting? Returns JSON with
    /// the broadcaster queue depth + recorded broadcast failures (did a sweep get
    /// enqueued and hard-fail?), and the sweeper's INTERNAL best-block height
    /// (if it's behind the real tip, matured outputs won't trigger). Plus a
    /// per-tracked-output dump of status + maturity vs the sweeper's own height.
    /// Remove with the other temp diagnostics.
    pub fn sweeper_broadcast_diag(&self, real_tip: u32) -> String {
        let queue_depth = self.broadcaster.queue_depth();
        let failures = self.broadcaster.peek_failures();
        let fail_json: Vec<String> = failures.iter().map(|f| format!(
            "{{\"txid\":\"{}\",\"attempts\":{},\"error\":\"{}\"}}",
            f.txid_hex, f.attempts,
            f.last_error.replace('\\', "\\\\").replace('"', "\\\"")
        )).collect();

        let (sweeper_height, outs_json): (i64, Vec<String>) = match self.output_sweeper.as_ref() {
            Some(s) => {
                let h = s.current_best_block().height as i64;
                let outs = s.tracked_spendable_outputs().iter().map(|o| {
                    use lightning::util::sweep::OutputSpendStatus as St;
                    let (status, delay): (&str, i64) = match &o.status {
                        St::PendingInitialBroadcast { delayed_until_height } =>
                            ("pending_broadcast", delayed_until_height.map(|x| x as i64).unwrap_or(-1)),
                        St::PendingFirstConfirmation { .. } => ("sweeping", -1),
                        St::PendingThresholdConfirmations { .. } => ("confirming", -1),
                    };
                    format!("{{\"status\":\"{}\",\"delayed_until_height\":{}}}", status, delay)
                }).collect::<Vec<_>>();
                (h, outs)
            }
            None => (-1, vec![]),
        };

        format!(
            "{{\"real_tip\":{},\"sweeper_height\":{},\"sweeper_behind_by\":{},\"queue_depth\":{},\"failures\":[{}],\"tracked\":[{}]}}",
            real_tip, sweeper_height,
            if sweeper_height >= 0 { real_tip as i64 - sweeper_height } else { -1 },
            queue_depth, fail_json.join(","), outs_json.join(",")
        )
    }

    /// v149 TEMP diagnostic: faithfully REPLICATE the OutputSweeper's internal
    /// spend_outputs() to find why matured sweeps fail (spend_outputs returns a
    /// bare Err(()) -> regenerate_spend_if_necessary returns None -> nothing
    /// broadcast, nothing queued, no failure recorded). Mirrors sweep.rs
    /// spend_outputs line-for-line, but split into steps with full detail:
    ///   1. fee rate (OutputSpendingFee) — is the 3x-fast multiplier too high?
    ///   2. change-destination script (m/84) — does derivation succeed?
    ///   3. the spend itself — try ALL matured descriptors batched (faithful to
    ///      the sweeper), then if that fails, EACH individually to isolate which
    ///      output the signer can't spend.
    /// Reports total sats vs fee so the small-output-vs-fee hypothesis is testable.
    pub fn sweeper_spend_attempt_diag(&self, real_tip: u32) -> String {
        use lightning::chain::chaininterface::{ConfirmationTarget, FeeEstimator};
        use lightning::sign::{OutputSpender, ChangeDestinationSourceSync};   // 0.2: the Sync flavour
        use lightning::util::sweep::OutputSpendStatus as St;

        let sweeper = match self.output_sweeper.as_ref() {
            Some(s) => s,
            None => return "{\"err\":\"no sweeper\"}".to_string(),
        };
        let fee_rate = self.fee_estimator.get_est_sat_per_1000_weight(ConfirmationTarget::OutputSpendingFee);

        // Change-destination script (step 2). LijChangeDestinationSource wraps the
        // signer_provider; call the same path it uses.
        let change_src = crate::sweeper::LijChangeDestinationSource::new(self.signer_provider.clone());
        let (change_ok, change_spk) = match change_src.get_change_destination_script() {
            Ok(spk) => (true, hex::encode(spk.as_bytes())),
            Err(()) => (false, String::new()),
        };

        // Collect matured (filter-passing) descriptors: not confirmed, not delayed.
        let tracked = sweeper.tracked_spendable_outputs();
        let mut matured: Vec<&lightning::sign::SpendableOutputDescriptor> = Vec::new();
        let mut total_sats: u64 = 0;
        let mut per_desc: Vec<String> = Vec::new();
        for o in tracked.iter() {
            let is_pending = matches!(o.status, St::PendingInitialBroadcast { .. });
            let delayed = match &o.status {
                St::PendingInitialBroadcast { delayed_until_height } =>
                    delayed_until_height.map_or(false, |h| real_tip < h),
                _ => false,
            };
            let val = descriptor_value_sats(&o.descriptor);
            let kind = descriptor_kind(&o.descriptor);
            if is_pending && !delayed {
                matured.push(&o.descriptor);
                total_sats += val;
            }
            per_desc.push(format!(
                "{{\"kind\":\"{}\",\"sats\":{},\"pending\":{},\"delayed\":{}}}",
                kind, val, is_pending, delayed
            ));
        }

        let cur_height = real_tip;
        let locktime = Some(bitcoin::blockdata::locktime::absolute::LockTime::from_height(cur_height)
            .unwrap_or(bitcoin::blockdata::locktime::absolute::LockTime::ZERO));
        let secp = bitcoin::secp256k1::Secp256k1::new();

        // Step 3a: batched spend of ALL matured descriptors (what the sweeper does).
        let change_spk_buf = match change_src.get_change_destination_script() {
            Ok(s) => Some(s),
            Err(()) => None,
        };
        let mut batched_result = String::from("\"skipped (no change script)\"");
        let mut individual: Vec<String> = Vec::new();
        if let Some(spk) = change_spk_buf.clone() {
            let batched = self.keys_manager.spend_spendable_outputs(
                &matured, Vec::new(), spk, fee_rate, locktime, &secp,
            );
            batched_result = match &batched {
                Ok(tx) => format!("\"OK txid={} vbytes~={}\"", tx.txid(), tx.vsize()),
                Err(()) => "\"ERR (signer rejected the batch)\"".to_string(),
            };
            // Step 3b: if batched failed, isolate per-descriptor.
            if batched.is_err() {
                for o in tracked.iter() {
                    if !matches!(o.status, St::PendingInitialBroadcast { delayed_until_height } if delayed_until_height.map_or(true, |h| real_tip >= h)) {
                        continue;
                    }
                    if let Some(spk2) = change_spk_buf.clone() {
                        let one = [&o.descriptor];
                        let r = self.keys_manager.spend_spendable_outputs(
                            &one, Vec::new(), spk2, fee_rate, locktime, &secp,
                        );
                        individual.push(format!(
                            "{{\"kind\":\"{}\",\"sats\":{},\"result\":\"{}\"}}",
                            descriptor_kind(&o.descriptor),
                            descriptor_value_sats(&o.descriptor),
                            match r { Ok(tx) => format!("OK txid={}", tx.txid()), Err(()) => "ERR".to_string() }
                        ));
                    }
                }
            }
        }

        format!(
            "{{\"fee_rate_sat_per_kw\":{},\"fee_rate_sat_per_vb_approx\":{:.2},\"matured_count\":{},\"matured_total_sats\":{},\"change_script_ok\":{},\"change_spk\":\"{}\",\"batched_spend\":{},\"per_descriptor\":[{}],\"individual_spend\":[{}]}}",
            fee_rate, (fee_rate as f64) / 250.0, matured.len(), total_sats,
            change_ok, change_spk, batched_result,
            per_desc.join(","), individual.join(",")
        )
    }

    /// v102: hand the OutputSweeper the REAL confirmed sweep txs (fetched from the
    /// blocks the Tier-2 scan already covers) so it advances sweeping -> confirming.
    ///
    /// Why this is needed: the sweeper rebuilds each unconfirmed sweep every block
    /// (locktime = current height -> new txid each time), so its own
    /// `latest_spending_tx` drifts away from the tx that actually confirmed and it
    /// never recognizes its sweep landing — it sits at "sweeping" forever while the
    /// scan independently records the swept output into spendable (a double-count
    /// in the maturing alert). Feeding the real confirmed tx fixes this at the
    /// source: `is_spent_in()` matches each tx to the source descriptor it spends
    /// (NOT by txid or value), so the right tracked output advances and any
    /// non-sweep txs fed alongside (genuine receives/change) match nothing and are
    /// harmless. Synthetic header mirrors the cooperative-tip pattern (Confirm has
    /// no chain-order assertion; the caller's txid filter against the validated
    /// view is the integrity guard). Caller passes txs sorted by height ascending.
    /// Returns how many txs were fed.
    pub fn reconcile_sweeper_confirmations(&self, txs: &[(u32, bitcoin::Transaction)]) -> usize {
        let confirm = match self.output_sweeper_as_confirm() {
            Some(c) => c,
            None => return 0,
        };
        for (height, tx) in txs {
            let merkle_root = TxMerkleNode::from_byte_array(tx.txid().to_byte_array());
            let header = Header {
                version: BlockVersion::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root,
                time: 0,
                bits: CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            };
            let tx_refs: Vec<(usize, &bitcoin::Transaction)> = vec![(0usize, tx)];
            confirm.transactions_confirmed(&header, &tx_refs, *height);
        }
        if !txs.is_empty() {
            log::info!(
                "reconcile_sweeper_confirmations: fed {} confirmed tx(s) to the sweeper",
                txs.len()
            );
        }
        txs.len()
    }

    pub fn storage_clone(&self) -> Arc<dyn LijStorage> {
    self.storage.clone()
}

    /// Access the PeerManager. Used by lij-wasm to invoke read_event, timer_tick,
    /// and process_events when WebSocket callbacks fire.
    pub fn peer_manager(&self) -> LijResult<Arc<LijPeerManagerType>> {
        self.peer_manager.as_ref()
            .cloned()
            .ok_or_else(|| LijError::Node("PeerManager not initialized".into()))
    }

    /// Initiate an outbound connection to a Lightning peer.
    /// Called after a WebSocket is opened; returns the first bytes to send
    /// (Noise handshake act one). lij-wasm writes these to the WebSocket.
    pub fn new_outbound_connection(
        &self,
        peer_pubkey: bitcoin::secp256k1::PublicKey,
        socket_id: u64,
    ) -> LijResult<Vec<u8>> {
        let pm = self.peer_manager()?;
        let descriptor = LijSocketDescriptor::new(socket_id);

        // remote_network_address=None: browser behind NAT, no public address to announce
        pm.new_outbound_connection(peer_pubkey, descriptor, None)
            .map_err(|e| LijError::Node(format!("new_outbound_connection: {:?}", e)))
    }

    /// Phase 1c-write: build a [`ChannelRecord`] for a newly-ready channel and
    /// fire-and-forget upload it to the active LSP's registry.
    ///
    /// Called from the `Event::ChannelReady` arm in `background_tick`'s event
    /// closure. Silently no-ops when:
    ///   - No active LSP is set (rare — wallet has never connected to one).
    ///   - The channel isn't found in `list_channels()` (race with close).
    ///   - The funding outpoint isn't yet known (extremely rare; would mean
    ///     `ChannelReady` fired before funding TX confirmed, which the LDK
    ///     state machine doesn't permit).
    ///   - `chain_monitor` doesn't have a matching `ChannelMonitor`.
    ///
    /// Logs at WARN level for each of these so operators can spot a wallet
    /// running without registry coverage. Step 3 of Phase 1c-write will add
    /// a KV-backed retry queue so transient HTTP failures (LSP down) don't
    /// lose the upload.
    /// Register a Web Push wake subscription for offline-receive (D-1 2c).
    /// Signs the `push-subscribe` challenge with the node identity key (same
    /// auth as the channel registry) and POSTs to the active LSP. Awaitable so
    /// the frontend learns success/failure.
    pub async fn register_push_subscription(&self, subscription_json: &str) -> LijResult<()> {
        let endpoint = match self.active_lsp.as_ref() {
            Some(lsp) => lsp.info.endpoint.clone(),
            None => {
                return Err(crate::error::LijError::Lsp(
                    "no active LSP — cannot register push subscription".into(),
                ));
            }
        };
        crate::registry_client::register_push_subscription(
            &self.keys_manager,
            &endpoint,
            subscription_json,
        )
        .await
    }

    fn upload_channel_record_for_ready(&self, channel_id: ChannelId) {
        // Active LSP endpoint (the only place we know to POST to).
        let endpoint = match self.active_lsp.as_ref() {
            Some(lsp) => lsp.info.endpoint.clone(),
            None => {
                log::warn!(
                    "Registry: ChannelReady fired but no active LSP — skipping upload for {:?}",
                    channel_id
                );
                return;
            }
        };

        let cm = match self.channel_manager.as_ref() {
            Some(cm) => cm,
            None => {
                log::warn!("Registry: ChannelManager not initialized — skipping upload");
                return;
            }
        };
        let chain_monitor = match self.chain_monitor.as_ref() {
            Some(cm) => cm,
            None => {
                log::warn!("Registry: ChainMonitor not initialized — skipping upload");
                return;
            }
        };

        // Find the channel in the live list.
        let details = match cm.list_channels().into_iter().find(|d| d.channel_id == channel_id) {
            Some(d) => d,
            None => {
                log::warn!(
                    "Registry: channel {:?} not in list_channels() at ChannelReady — skipping",
                    channel_id
                );
                return;
            }
        };

        let funding_outpoint = match details.funding_txo {
            Some(o) => o,
            None => {
                log::warn!(
                    "Registry: channel {:?} has no funding_txo at ChannelReady — skipping",
                    channel_id
                );
                return;
            }
        };
        // v394 (the balance transfer): the record goes to the provider the channel is WITH. During a move that is the
        // provider this wallet is moving to; its channel's record is not handed to the provider in use.
        let endpoint = match self.move_target_live() {
            Some(t) if crate::move_target::is_target(Some(&t), &hex::encode(details.counterparty.node_id.serialize())) => t.info.endpoint.clone(),
            _ => endpoint,
        };
        // v397 (way 2): the same for the channel the old channel's close paid for — its record goes to the provider the
        // wallet moved to, whether or not the page has made that provider the one in use yet
        let endpoint = match crate::move_close::load(&*self.storage).into_iter().chain(crate::move_close::load_past(&*self.storage)).find(|m| m.new_provider.pubkey.eq_ignore_ascii_case(&hex::encode(details.counterparty.node_id.serialize()))) {
            Some(m) => m.new_provider.endpoint.clone(),   // v398: the move in hand, or one that waits for its confirmation
            None => endpoint,
        };

        // commit_type from negotiated channel_type. Anchors (either flavor) = ANCHORS;
        // else legacy static_remote_key. Mirrors the LSP-side hardcoded "ANCHORS"
        // for current LSPS2 channels but stays correct if LSPS1 (STATIC_REMOTE_KEY)
        // ever ships.
        let commit_type = match details.channel_type.as_ref() {
            Some(ct) if ct.requires_anchors_zero_fee_htlc_tx()
                     || ct.requires_anchors_nonzero_fee_htlc_tx() => "ANCHORS",
            Some(_) => "STATIC_REMOTE_KEY",
            None => {
                // Should be impossible for a Ready channel — but if it happens,
                // default to ANCHORS (current LSPS2 norm) and log.
                log::warn!(
                    "Registry: channel {:?} has no channel_type at ChannelReady — defaulting to ANCHORS",
                    channel_id
                );
                "ANCHORS"
            }
        };

        // channel_keys_id read via our LDK patch (see channelmonitor.rs:1450).
        // The upstream `do_signer_call` API is #[cfg(test)] gated and not
        // usable from production code.
        let channel_keys_id: [u8; 32] = match chain_monitor.get_monitor(channel_id) {   // 0.2: by channel id
            Ok(monitor) => monitor.channel_keys_id(),
            Err(()) => {
                log::warn!(
                    "Registry: no ChannelMonitor for {:?} (funding {:?}) — skipping upload",
                    channel_id, funding_outpoint
                );
                return;
            }
        };

        let record = crate::registry_client::ChannelRecord {
            channel_id: hex::encode(channel_id.0),
            // Display-format txid (big-endian, matches Esplora and explorers).
            // Phase 1c-recover will look up the funding TX in chain APIs using
            // this string so it MUST be the display format, not raw bytes.
            funding_txid: funding_outpoint.txid.to_string(),
            funding_vout: funding_outpoint.index as u32,
            channel_value_sat: details.channel_value_satoshis,
            commit_type: commit_type.to_string(),
            channel_keys_id_hex: hex::encode(channel_keys_id),
            close_height: None,
            closing_txid: None,
        };

        log::info!(
            "Registry: scheduling upload — channel_id={} funding={}:{} value={} type={}",
            record.channel_id, record.funding_txid, record.funding_vout,
            record.channel_value_sat, record.commit_type
        );

        // Phase 1c-write Step 3: persist to KV BEFORE attempting upload. If
        // the wallet crashes mid-upload or the LSP returns an error, the
        // record stays in storage and process_registry_retries() will retry
        // on the next 30-second tick. On successful upload we delete the KV
        // entry from inside the spawned future.
        let pending_key = format!("{}{}", Self::REGISTRY_PENDING_PREFIX, record.channel_id);
        let record_bytes = match serde_json::to_vec(&record) {
            Ok(b) => b,
            Err(e) => {
                log::error!("Registry: serialize for KV failed: {e} — upload skipped");
                return;
            }
        };
        if let Err(e) = self.storage.set(&pending_key, &record_bytes) {
            log::error!("Registry: KV persist of pending entry failed: {e} — upload skipped");
            return;
        }

        // Fire-and-forget the async upload. KeysManager is cloned (Arc), so
        // the future is 'static. wasm32 only — native test builds skip.
        #[cfg(target_arch = "wasm32")]
        {
            let km = self.keys_manager.clone();
            let storage = self.storage.clone();
            crate::perf::spawn("upload_channel_record_for_ready", async move {
                match crate::registry_client::upload_channel_record(
                    &km, &endpoint, &record,
                ).await {
                    Ok(()) => {
                        log::info!("Registry: upload OK channel_id={}", record.channel_id);
                        if let Err(e) = storage.delete(&pending_key) {
                            log::warn!(
                                "Registry: failed to clear pending KV after success: {e} \
                                 — retry will re-upload (idempotent at LSP)"
                            );
                        }
                    }
                    Err(e) => {
                        log::warn!(
                            "Registry: upload FAIL channel_id={} — {} (will retry every 30s)",
                            record.channel_id, e
                        );
                    }
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            // Native target (test builds): no async runtime / no spawn_local.
            // Touch the variables to silence unused-variable warnings.
            let _ = (endpoint, record, pending_key);
        }
    }

    /// KV key prefix for pending registry uploads. Phase 1c-write Step 3.
    const REGISTRY_PENDING_PREFIX: &'static str = "lij_registry_pending:";

    /// Phase 1c-write Step 3: drain the pending registry-upload queue.
    ///
    /// Called every 30 seconds from `background_tick`. Enumerates KV entries
    /// with the `lij_registry_pending:` prefix, parses each as a
    /// [`ChannelRecord`], and spawns an upload attempt. Successful uploads
    /// delete the KV entry from inside the spawned future. Failures stay
    /// queued for the next 30-second tick.
    ///
    /// Silently returns if no active LSP (e.g. wallet running cold without
    /// having connected yet) — the queue stays intact for when an LSP gets
    /// configured.
    ///
    /// The LSP's POST endpoint is idempotent (upsert by channel_id), so
    /// concurrent retries from this path and `upload_channel_record_for_ready`
    /// are harmless. Worst case: a duplicate upload that the LSP echoes back
    /// with `replaced: true`.
    fn process_registry_retries(&self) {
        let endpoint = match self.active_lsp.as_ref() {
            Some(lsp) => lsp.info.endpoint.clone(),
            None => return,
        };
        // v394 (the balance transfer): while a move is named the queue waits. A queued record may belong to the provider
        // this wallet is moving to, and the provider in use is not handed another provider's channel record. A move's
        // record ends within a day (move_target::MOVE_LIFE_MS), and at once when that provider becomes the one in use.
        if self.move_target_live().is_some() {
            return;
        }

        let keys = match self.storage.list_with_prefix(Self::REGISTRY_PENDING_PREFIX) {
            Ok(k) => k,
            Err(e) => {
                log::warn!("Registry retry: list_with_prefix failed: {e}");
                return;
            }
        };

        if keys.is_empty() {
            return;
        }

        log::info!("Registry retry: {} pending upload(s) to drain", keys.len());

        for key in keys {
            let bytes = match self.storage.get(&key) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    // Race: entry vanished between list and get. Harmless.
                    continue;
                }
                Err(e) => {
                    log::warn!("Registry retry: get '{}' failed: {e}", key);
                    continue;
                }
            };
            let record: crate::registry_client::ChannelRecord =
                match serde_json::from_slice(&bytes) {
                    Ok(r) => r,
                    Err(e) => {
                        // Bad entry. Delete it so it doesn't poison every
                        // retry tick. The wallet will never get that channel
                        // into the registry now, but the original upload
                        // already failed too — same loss either way, just
                        // not amplified into a persistent error.
                        log::warn!(
                            "Registry retry: parse '{}' failed: {e} — deleting bad entry",
                            key
                        );
                        let _ = self.storage.delete(&key);
                        continue;
                    }
                };

            #[cfg(target_arch = "wasm32")]
            {
                let km = self.keys_manager.clone();
                let storage = self.storage.clone();
                let endpoint = endpoint.clone();
                let key = key.clone();
                crate::perf::spawn("process_registry_retries", async move {
                    match crate::registry_client::upload_channel_record(
                        &km, &endpoint, &record,
                    ).await {
                        Ok(()) => {
                            log::info!(
                                "Registry retry: OK channel_id={}", record.channel_id
                            );
                            if let Err(e) = storage.delete(&key) {
                                log::warn!(
                                    "Registry retry: clear KV after success failed: {e}"
                                );
                            }
                        }
                        Err(e) => {
                            log::debug!(
                                "Registry retry: FAIL channel_id={} — {} (stays queued)",
                                record.channel_id, e
                            );
                        }
                    }
                });
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                let _ = (endpoint.clone(), record, key);
            }
        }
    }

    /// v227 (S43, DP GO — same-LSP speed): the ChannelManager EVENT PASS,
    /// extracted VERBATIM from background_tick (it ran only on the 1-second
    /// tick, so a receiver's claim and a sender's "paid" each waited up to a
    /// second — and a just-arrived HTLC waited for process_pending_htlc_forwards
    /// on one tick and its PaymentClaimable on the next). background_tick still
    /// calls it every tick; lij-wasm also runs it on the turn after inbound
    /// bytes. Returns whether any event was seen (the tick folds that into its
    /// persistence decision; an early caller flags manager_dirty instead).
    /// v402: the waiting HTLCs are processed at the START of the pass as well as
    /// at its end, so a payment that has just arrived is claimed by the same pass
    /// (see the call below).
    pub fn process_channel_events(&self) -> LijResult<bool> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let _perf = crate::perf::step_scope("lightning: handle events");   // v379
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        let event_seen = AtomicBool::new(false);
        // Collect preimages from PaymentClaimable events so we can call
        // claim_funds() AFTER the closure exits (can't re-borrow cm inside it).
        let preimages_to_claim: std::sync::Mutex<Vec<lightning::types::payment::PaymentPreimage>> =
            std::sync::Mutex::new(Vec::new());
        // v228: hashes we provably hold no preimage for — failed back after the
        // closure so the sender learns in a second instead of after expiry.
        let hashes_to_fail: std::sync::Mutex<Vec<lightning::types::payment::PaymentHash>> =
            std::sync::Mutex::new(Vec::new());
        // v402 (S74 Wed 2026-12-02, DP 08:49 "What is your proposal for engine v402", 09:39 "Go."): THE WAITING HTLCs
        // ARE ALSO PROCESSED BEFORE THE EVENTS ARE READ. The library makes a received payment's PaymentClaimable while
        // it processes the waiting HTLCs. This pass read the events first and processed the HTLCs last, so a payment
        // that had just arrived got its PaymentClaimable at the END of the pass that followed its bytes and was
        // claimed only by the NEXT pass -- the next inbound bytes or the 1-second tick. Seen on four payments between
        // his two phones (the receiving wallet's console tape against its provider's journal, 2026-12-02): the
        // payment lay 0.42, 0.15, 0.89 and 0.21 s in the wallet before it was claimed. With this call the
        // PaymentClaimable is made first and the SAME pass claims the payment (or fails it back). The order in which
        // events are handled is as before: the library puts a new event behind the events already waiting. No
        // persistence step is moved: an early pass could already follow an early pass with no tick between them.
        // The call at the end STAYS: it sends back what this pass fails and does all it did before. Played with the
        // library's own test tools, old order against new, in patches/lightning/src/ln/lij_claim_same_pass_tests.rs
        // (a payment, a payment the wallet fails back, a payment over a channel just opened without confirmations).
        cm.process_pending_htlc_forwards();
        cm.process_pending_events(&|event| -> Result<(), lightning::events::ReplayEvent> {
            log::info!("[Event] {:?}", event);
            event_seen.store(true, Ordering::Relaxed);
            match event {
                lightning::events::Event::PaymentClaimable { payment_hash, amount_msat, purpose, .. } => {
                    log::info!(
                        "PaymentClaimable: hash={:?} amount_msat={}",
                        payment_hash, amount_msat
                    );
                    // BOLT 12 (DP 2026-12-08 07:09, the hold test read incomplete in the Record): the Record's line
                    if self.onion_messenger.is_some() && matches!(purpose, lightning::events::PaymentPurpose::Bolt12OfferPayment { .. }) {
                        crate::offers_stage0::log().line(format!("a Lightning payment for an invoice this wallet gave for its offer arrived: {} msat (payment hash {}…)",
                            amount_msat, &hex::encode(payment_hash.0)[..12]));
                    }
                    // Extract preimage from purpose
                    match purpose {
                        lightning::events::PaymentPurpose::Bolt11InvoicePayment { payment_preimage: Some(preimage), .. }
                        | lightning::events::PaymentPurpose::Bolt12OfferPayment { payment_preimage: Some(preimage), .. }
                        | lightning::events::PaymentPurpose::Bolt12RefundPayment { payment_preimage: Some(preimage), .. }
                        | lightning::events::PaymentPurpose::SpontaneousPayment(preimage) => {
                            // v397 (way 2): while the old channel's closing transaction is being made the wallet's balance
                            // in it must not change by a sat — the new channel is opened for exactly that amount. A
                            // payment that arrives then goes back; its sender can send it again a moment later.
                            if self.move_close_freezes_receiving() {
                                log::warn!("[move-close] a payment of {amount_msat} msat arrived while the move's closing transaction is being made — it is sent back");
                                hashes_to_fail.lock().unwrap().push(payment_hash);
                            } else {
                                preimages_to_claim.lock().unwrap().push(preimage);
                            }
                        }
                        // v409, BOLT 12 STEP 2a (docs/design/bolt12/step2a-r3.md 3 and 5.6): a payment for an invoice the
                        // provider's offers helper issued on one of THIS WALLET'S OWN entries — the route's own data
                        // carries the entry's number (offers_recv.rs). The wallet is this payment's last node and did
                        // not make the invoice, so it is neither taken nor sent back in this pass: it WAITS for its
                        // amount check (offer_recv_take, driven by the page as the Subscriptions' take is). While a
                        // move's closing transaction is being made it goes back, as in the arms above and below.
                        lightning::events::PaymentPurpose::Bolt12OfferPayment { payment_preimage: None, ref payment_context, .. }
                            if crate::offers_recv::entry_index(payment_context.invoice_request.payer_note_truncated.as_ref().map(|n| n.0.as_str())).is_some() =>
                        {
                            if self.move_close_freezes_receiving() {
                                log::warn!("[move-close] a payment of {amount_msat} msat arrived on this wallet's offer while the move's closing transaction is being made — it is sent back");
                                hashes_to_fail.lock().unwrap().push(payment_hash);
                            } else if let Some(index) = crate::offers_recv::entry_index(payment_context.invoice_request.payer_note_truncated.as_ref().map(|n| n.0.as_str())) {
                                self.offer_recv_note_waiting(&hex::encode(payment_hash.0), amount_msat, index);
                            }
                        }
                        _ => {
                            // v195 (S30): LNURLp held-claim pool — for_hash
                            // payments carry no preimage in `purpose`; ours
                            // live in wallet storage. Look up, claim, burn.
                            let hash_hex = hex::encode(payment_hash.0);
                            // v228: a readable pool that lacks the hash means the
                            // preimage lives on another device (a restore without
                            // it) or was burned — fail back now. An unreadable pool
                            // keeps holding: the next pass will look again.
                            let pool_checked = self.lnurlp_load_pool_checked();
                            let pool_readable = pool_checked.is_some();
                            let mut pool = pool_checked.unwrap_or_default();
                            // v394 (the balance transfer): the move's own payment is taken only when at least the amount
                            // agreed before the send arrives. Less goes back — and this wallet's own payment, which is
                            // the same hash on its way out through the old provider, returns with it.
                            let move_too_little = match self.move_target_live() {
                                Some(t) => match crate::move_target::take_rule(&t, &hash_hex, amount_msat) {
                                    crate::move_target::Take::TooLittle => {
                                        log::warn!(
                                            "[move] the move's payment arrived as {} msat, under the {} msat agreed before the send — it is sent back; this wallet's own payment returns with it",
                                            amount_msat, t.min_msat
                                        );
                                        self.move_target_note(None, Some(amount_msat));
                                        true
                                    }
                                    crate::move_target::Take::Take => {
                                        log::info!(
                                            "[move] the move's payment arrived: {} msat (at least {} msat was agreed) — taking it",
                                            amount_msat, t.min_msat
                                        );
                                        self.move_target_note(Some(amount_msat), None);
                                        false
                                    }
                                    crate::move_target::Take::NotTheMove => false,
                                },
                                None => false,
                            };
                            let move_close_frozen = self.move_close_freezes_receiving();   // v397 (way 2): as above
                            if move_close_frozen { log::warn!("[move-close] a payment of {amount_msat} msat arrived while the move's closing transaction is being made — it is sent back"); }
                            if move_too_little || move_close_frozen {
                                hashes_to_fail.lock().unwrap().push(payment_hash);
                            } else if let Some(pre_hex) = pool.remove(&hash_hex) {
                                match hex::decode(&pre_hex) {
                                    Ok(bytes) if bytes.len() == 32 => {
                                        let mut arr = [0u8; 32];
                                        arr.copy_from_slice(&bytes);
                                        log::info!(
                                            "LNURLp pool claim: hash={} — preimage found, claiming",
                                            hash_hex
                                        );
                                        preimages_to_claim
                                            .lock()
                                            .unwrap()
                                            .push(lightning::types::payment::PaymentPreimage(arr));
                                        self.lnurlp_save_pool(&pool);
                                    }
                                    _ => log::warn!(
                                        "LNURLp pool entry for {} is malformed — cannot claim",
                                        hash_hex
                                    ),
                                }
                            } else if let Some((idx, pre)) = self.lnurlp_derive_search(&hash_hex) {
                                // v229: not in the cache but ours by derivation — a
                                // restore, a wiped pool, or a pre-v229 cache miss.
                                log::info!(
                                    "LNURLp derived claim: hash={} index={} — claiming and caching",
                                    hash_hex, idx
                                );
                                preimages_to_claim
                                    .lock()
                                    .unwrap()
                                    .push(lightning::types::payment::PaymentPreimage(pre));
                                if idx.saturating_add(1) > self.lnurlp_next_index() {
                                    self.lnurlp_set_next_index(idx.saturating_add(1));
                                }
                            } else if let Some((idx, _)) = self.subs_seller_derive_search(&hash_hex) {
                                // S71 (Subscriptions, format §13): a SELLING hash. It is HELD, not taken: the page
                                // reads the invoice's description from the provider and subs_seller_take takes it
                                // only with a known subscriber's tag for an unpaid number — else it goes back.
                                log::info!("PaymentClaimable on selling hash {} (index {}) — held for its subscription tag check", &hash_hex[..16], idx);
                                self.subs_seller_note_waiting(&hash_hex, amount_msat);
                            } else if let Some(index) = self.offer_recv_plain_search(&hash_hex) {
                                // v411, BOLT 12 STEP 2b (docs/design/bolt12/step2b-r2.md section 3, "THE CLAIM" — DP
                                // 2026-12-09 11:40 "Go on 2b. All the way to the end."): THE ONE BRANCH ADDED TO THIS
                                // ARM. The provider's own plain payment on the hash of one of THIS WALLET'S OWN
                                // entries: a payment on the wallet's code had no room, the provider opened a channel
                                // and sent this for the invoice's amount less its opening fee. It is neither taken
                                // nor sent back here: it WAITS for its amount check (offer_recv_take), as a payment
                                // over the wallet's own route does. Reached only after every search above found
                                // nothing and before the payment would go back; the move's two refusals above stand
                                // before it. `index` None: a wallet restored from its words that its provider's
                                // helper has not answered yet — the entry's number is read from the helper's record.
                                self.offer_recv_note_waiting_plain(&hash_hex, amount_msat, index);
                            } else if pool_readable {
                                log::warn!(
                                    "PaymentClaimable for {} but this device holds no preimage and derivation finds none — failing back so the sender is not left hanging",
                                    hash_hex
                                );
                                hashes_to_fail.lock().unwrap().push(payment_hash);
                            } else {
                                log::warn!(
                                    "PaymentClaimable received but the preimage pool could not be read — holding; will look again"
                                );
                            }
                        }
                    }
                }
                lightning::events::Event::PaymentClaimed { payment_hash, amount_msat, htlcs, purpose, .. } => {
                    log::info!(
                        "PaymentClaimed: hash={:?} amount_msat={} — funds settled into balance",
                        payment_hash, amount_msat
                    );
                    // v206: record the claimed hash so the frontend ledger can
                    // complete the matching pending receive authoritatively
                    // (replaces the unsound balance-delta heuristic).
                    // v273: in msat, with the skim and the HTLCs' channels.
                    let skim_msat: u64 = htlcs.iter().map(|h| h.counterparty_skimmed_fee_msat).sum();
                    let parts: Vec<(String, u64)> = htlcs.iter().map(|h| (hex::encode(h.channel_id.0), h.value_msat)).collect();
                    self.claimed_payments
                        .lock()
                        .unwrap()
                        .insert(hex::encode(payment_hash.0), ClaimedRecord { msat: amount_msat, skim_msat, parts });
                    self.subs_seller_claimed(&hex::encode(payment_hash.0), amount_msat);   // S71: a subscriber's payment the phone decided to take is now the seller's
                    // v414 (DP 2026-12-10 16:19): the payer's note of a payment that came on this wallet's STATIC invoice —
                    // read here, where the payment HAS BEEN TAKEN and nothing about it is decided any more. The arm
                    // that takes a payment or sends it back (PaymentClaimable, above) is not changed.
                    if let lightning::events::PaymentPurpose::Bolt12OfferPayment { ref payment_context, .. } = purpose {
                        self.offer_recv_keep_payer_note(&hex::encode(payment_hash.0), amount_msat, payment_context.invoice_request.payer_note_truncated.as_ref().map(|n| n.0.as_str()));
                    }
                }
                lightning::events::Event::PaymentPathSuccessful { payment_hash, path, .. } => {
                    // v274: which of our channels this part left by, and how much crossed it (the
                    // part's value plus every hop's fee — all of it leaves our first hop). The
                    // first hop's scid may be the channel's real scid or one of its aliases.
                    if let (Some(hash), Some(cm)) = (payment_hash, self.channel_manager.as_ref()) {
                        if let Some(first) = path.hops.first() {
                            let scid = first.short_channel_id;
                            let cid = cm.list_channels().iter().find(|c| {
                                c.short_channel_id == Some(scid) || c.outbound_scid_alias == Some(scid) || c.inbound_scid_alias == Some(scid)
                            }).map(|c| hex::encode(c.channel_id.0));
                            if let Some(cid) = cid {
                                let over = path.final_value_msat() + path.fee_msat();
                                self.sent_parts.lock().unwrap().entry(hex::encode(hash.0)).or_default().push((cid, over));
                            } else {
                                log::warn!("PaymentPathSuccessful: first hop scid {} matches no channel", scid);
                            }
                        }
                    }
                }
                lightning::events::Event::PaymentSent { payment_id, payment_hash, fee_paid_msat, payment_preimage, .. } => {
                    log::info!(
                        "PaymentSent: id={:?} hash={:?} fee_paid_msat={:?}",
                        payment_id, payment_hash, fee_paid_msat
                    );
                    // BOLT 12 Step 1: an offer's invoice is one payment — the kept invoice with this hash is marked paid
                    if crate::offers::asks().mark_paid(&payment_hash.0) {
                        crate::offers_stage0::log().line(format!("Step 1: the Lightning payment of an offer's invoice is sent (payment hash {}…)", &hex::encode(payment_hash.0)[..12]));
                    }
                    // v8: record outcome for send_payment_with_retries polling.
                    // Keyed by payment_id — every attempt has a fresh PaymentId.
                    if let Some(pid) = payment_id {
                        let preimage_hex = hex::encode(payment_preimage.0);
                        self.payment_outcomes.lock().unwrap().insert(
                            pid,
                            PaymentOutcome::Sent {
                                preimage_hex: Some(preimage_hex),
                                fee_paid_msat,
                            },
                        );
                    }
                    self.sent_log_record(&hex::encode(payment_hash.0), "sent", Some(hex::encode(payment_preimage.0)), fee_paid_msat, None);   // v386: written down now, whoever is watching
                    self.push_latch(&hex::encode(payment_hash.0), true);   // v280: a push whose key was brought
                    self.onchain_pay_latch(&hex::encode(payment_hash.0), true);   // v361: A or B of an on-chain pay settled
                    self.subs_latch(&hex::encode(payment_hash.0), &hex::encode(payment_preimage.0), fee_paid_msat);   // S71: a subscription's payment completed — the preimage is its receipt
                }
                lightning::events::Event::PaymentPathFailed {
                    payment_id,
                    payment_hash,
                    payment_failed_permanently,
                    failure: _,
                    path,
                    short_channel_id,
                    ..
                } => {
                    log::warn!(
                        "PaymentPathFailed: id={:?} hash={:?} scid={:?} permanent={} path_len={}",
                        payment_id, payment_hash, short_channel_id,
                        payment_failed_permanently, path.hops.len()
                    );
                    // v8: extract failed channel pair for retry exclusion
                    let failed_pair = short_channel_id
                        .and_then(|scid| extract_failed_pair_from_path(&path, scid));
                    let (failed_from, failed_to) = match failed_pair {
                        Some((f, t)) => (Some(f), Some(t)),
                        None => (None, None),
                    };
                    // v353 (S63, §3b): the whole try on the tape — every hop as pubkey:scid:msat — beside LDK's own
                    // Onion Error line, so the next failure can be read from the box alone
                    let hops = path_hop_records(&path);
                    let failed_amount_msat = short_channel_id.and_then(|scid| failed_amount_on_path(&path, scid));
                    log::warn!("[route] try failed: hops=[{}] failed_scid={:?} failed_msat={:?} permanent={}",
                        hops.iter().map(|(pk, scid, a)| format!("{}:{}:{}", &pk[..8.min(pk.len())], scid, a)).collect::<Vec<_>>().join(" -> "),
                        short_channel_id, failed_amount_msat, payment_failed_permanently);
                    // Only record if no terminal outcome already there (Sent or
                    // Failed). PathFailed is non-terminal — record only on a
                    // vacant slot so a later Sent for the same id wins.
                    if let Some(pid) = payment_id {
                        let mut map = self.payment_outcomes.lock().unwrap();
                        if !map.contains_key(&pid) {
                            map.insert(
                                pid,
                                PaymentOutcome::PathFailed {
                                    failed_scid: short_channel_id,
                                    failed_from_pubkey: failed_from,
                                    failed_to_pubkey: failed_to,
                                    is_permanent: payment_failed_permanently,
                                    failed_amount_msat,
                                    path_hops: hops,
                                },
                            );
                        }
                    }
                }
                lightning::events::Event::PaymentFailed { payment_id, payment_hash, reason, .. } => {
                    log::warn!(
                        "PaymentFailed: id={:?} hash={:?} reason={:?}",
                        payment_id, payment_hash, reason
                    );
                    // v9: preserve PathFailed when reason is RetriesExhausted.
                    // LDK's internal retry budget (Retry::Attempts(0) for our
                    // routed sends) being "exhausted" does NOT mean the payment
                    // is terminally unrecoverable — our outer
                    // send_payment_with_retries loop should still try with the
                    // failed pair excluded. Overwriting PathFailed with
                    // Failed{RetriesExhausted} loses the exclusion data and
                    // forces the retry loop to bail after one attempt. Only
                    // overwrite for genuinely terminal reasons (PaymentExpired,
                    // UserAbandoned, UnexpectedError, etc).
                    let reason_str = format!("{:?}", reason);
                    let mut map = self.payment_outcomes.lock().unwrap();
                    let preserve_path_failed = reason_str.contains("RetriesExhausted")
                        && matches!(map.get(&payment_id), Some(PaymentOutcome::PathFailed { .. }));
                    if !preserve_path_failed {
                        map.insert(
                            payment_id,
                            PaymentOutcome::Failed { reason: reason_str },
                        );
                    }
                    drop(map);
                    if let Some(h) = payment_hash { self.sent_log_record(&hex::encode(h.0), "failed", None, None, Some(format!("{:?}", reason))); }   // v386: written down now, whoever is watching
                    if let Some(h) = payment_hash { self.push_latch(&hex::encode(h.0), false); }   // v280: a push nobody opened, or voided — back with the sender
                    if let Some(h) = payment_hash { self.onchain_pay_latch(&hex::encode(h.0), false); }   // v361: A or B of an on-chain pay came back
                }
                // Outbound channel we initiated (open_channel_to_lsp). LDK has
                // negotiated and now needs the funding transaction. We build +
                // sign it from the Tier-2 on-chain view and hand it back; LDK
                // broadcasts it once it has the counterparty's commitment — we
                // must NOT broadcast it ourselves. The funding fee rate (sat/kw)
                // is carried in the low 32 bits of user_channel_id.
                lightning::events::Event::FundingGenerationReady {
                    temporary_channel_id,
                    counterparty_node_id,
                    channel_value_satoshis,
                    output_script,
                    user_channel_id,
                } => {
                    let fee_rate_sat_per_kw = (user_channel_id & 0xFFFF_FFFF) as u32;
                    log::info!(
                        "[Event] FundingGenerationReady: fund {} sat to peer {}… (fee {} sat/kw, temp_chan {:?})",
                        channel_value_satoshis,
                        &hex::encode(counterparty_node_id.serialize())[..16],
                        fee_rate_sat_per_kw,
                        temporary_channel_id
                    );
                    if user_channel_id & UCID_POOL_FUNDED_BIT != 0 {
                        // Phase 1b (§6.2.1): a Mix pool funds this channel — no transaction here; the funding script is
                        // the member's payout, kept for the pool machine (fund_pool_channel hands LDK the exit's outpoint)
                        let nonce = ((user_channel_id >> 32) & 0xFFFF_FFFF) as u32;
                        if let Ok(mut m) = self.pool_channels.lock() {
                            match m.get_mut(&nonce) {
                                Some(pc) => {
                                    pc.script = Some(hex::encode(output_script.as_bytes()));
                                    pc.channel_id = hex::encode(temporary_channel_id.0);
                                    log::info!("[mix] pool channel #{nonce}: the funding script is ready ({} sats; the pool's exit will fund it)", channel_value_satoshis);
                                }
                                None => log::warn!("[mix] FundingGenerationReady for a pool channel this page does not know (#{nonce})"),
                            }
                        }
                        return Ok(());
                    }
                    let t2_store = crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key());   // v263: the view is encrypted at rest (v256)
                    // v282 (S50, coin control): the chosen coins parked by open_channel_to_lsp_with, by this open's nonce
                    let open_nonce = ((user_channel_id >> 32) & 0xFFFF_FFFF) as u32;
                    let pins = crate::channel_open::take_pins(open_nonce);
                    if let Some(p) = pins.as_ref() { log::info!("[Event] FundingGenerationReady: {} chosen coin(s) for this open", p.len()); }
                    match crate::channel_open::build_funding_tx_with(
                        &*self.root_key,
                        &t2_store,
                        self.network,
                        output_script,
                        channel_value_satoshis,
                        fee_rate_sat_per_kw,
                        pins.as_deref(),
                    ) {
                        Ok(funding) => {
                            let funding_txid = funding.tx.txid().to_string();
                            let fee_sats = funding.fee_sats;
                            let spent = funding.spent_outpoints.clone();
                            // Build #4: keep the raw bytes — LDK take()s the
                            // tx at broadcast; this copy backs
                            // rebroadcast-until-seen.
                            let raw_hex = hex::encode(bitcoin::consensus::encode::serialize(&funding.tx));
                            log::info!(
                                "Funding tx built: {} input(s), fee {} sat, change {} sat — handing to LDK (it will broadcast)",
                                funding.inputs, funding.fee_sats, funding.change_sats
                            );
                            match cm.funding_transaction_generated(
                                temporary_channel_id,
                                counterparty_node_id,
                                funding.tx,
                            ) {
                                Ok(()) => {
                                    // Reflect the open immediately: reserve the
                                    // inputs (spendable drops now) and show an
                                    // "Adding Lightning capacity" pending row.
                                    // Written to the dedicated pending key so the
                                    // on-chain sync can't clobber it; reconciled
                                    // when Tier-2 sees it confirmed.
                                    let delta = -((channel_value_satoshis as i64)
                                        + (fee_sats as i64));
                                    let n_reserved = spent.len();
                                    match crate::tier2_wallet::record_pending(
                                        &*self.storage,
                                        crate::tier2_wallet::PendingTx {
                                            txid: funding_txid.clone(),
                                            spent_outpoints: spent,
                                            delta_sats: delta,
                                            direction: crate::tier2_wallet::TxDirection::Sent,
                                            kind: crate::tier2_wallet::TxKind::ChannelOpen,
                                            created_at_ms: crate::tier2_wallet::now_ms(),
                                            change_outpoint: funding.change_outpoint.clone(),
                                            change_value_sats: funding.change_sats,
                                            change_index: funding.change_index,
                                            broadcast_seen: false,
                                            raw_tx_hex: Some(raw_hex.clone()),
                                            // v166 (#29-4b): bump metadata is a
                                            // plain-send concept; a funding tx is
                                            // the LSP's to replace, never ours.
                                            dest_addr: None,
                                            dest_sats: None,
                                            fee_sats: None,
                                            fee_rate_sat_per_kw: None,
                                            dests: Vec::new(),
                                        },
                                    ) {
                                        Ok(()) => log::info!(
                                            "Recorded pending ChannelOpen txid={} delta={} reserving {} input(s)",
                                            funding_txid, delta, n_reserved
                                        ),
                                        Err(e) => log::error!(
                                            "record pending ChannelOpen failed (txid={}): {}",
                                            funding_txid, e
                                        ),
                                    }
                                }
                                Err(e) => {
                                    log::error!("funding_transaction_generated failed: {:?}", e)
                                }
                            }
                        }
                        Err(e) => {
                            // v267 (S47, DP's tape: "insufficient funds … have 81,652, need 81,793"): the
                            // half-opened channel used to be left to LDK's unfunded-channel timeout; until
                            // then get_channels listed it and the page painted "moving to Lightning" for an
                            // open that had already failed. Close it now (no funds moved, no funding txo, so
                            // the ChannelClosed handler files no close) and record the failure for the page.
                            log::error!("Failed to build funding tx for outbound channel: {e}");
                            let reason = e.to_string();
                            if let Some(cm) = self.channel_manager.as_ref() {
                                match cm.force_close_without_broadcasting_txn(
                                    &temporary_channel_id,
                                    &counterparty_node_id,
                                    format!("LiJ: funding tx not built ({reason})"),
                                ) {
                                    Ok(()) => log::info!("unfunded channel {:?} closed after the failed funding build", temporary_channel_id),
                                    Err(e2) => log::warn!("closing the unfunded channel {:?} failed: {e2:?}", temporary_channel_id),
                                }
                            }
                            if let Ok(mut f) = self.open_failures.lock() {
                                f.push((hex::encode(temporary_channel_id.0), channel_value_satoshis, reason, current_time_secs() * 1000));
                                if f.len() > 20 { f.remove(0); }
                            }
                        }
                    }
                }
                // Phase E (LSPS2): with manually_accept_inbound_channels=true,
                // every inbound open hits this handler. Accept zero-conf channels
                // from the active LSP only; reject everyone else.
                lightning::events::Event::OpenChannelRequest {
                    temporary_channel_id,
                    counterparty_node_id,
                    funding_satoshis,
                    channel_negotiation_type,
                    channel_type,
                    ..
                } => {
                    // 0.2: push_msat moved into channel_negotiation_type (dual-funded opens carry none)
                    let push_msat = match channel_negotiation_type {
                        lightning::events::InboundChannelFunds::PushMsat(m) => m,
                        lightning::events::InboundChannelFunds::DualFunded => 0,
                    };
                    let counterparty_hex = hex::encode(counterparty_node_id.serialize());
                    let active_lsp_pubkey = self.active_lsp
                        .as_ref()
                        .map(|lsp| lsp.info.pubkey.to_lowercase());

                    let is_active_lsp = active_lsp_pubkey
                        .as_ref()
                        .map(|pk| pk == &counterparty_hex.to_lowercase())
                        .unwrap_or(false);
                    // v394 (the balance transfer — docs/design/balance-transfer/balance-transfer-r2.md): for the length of a
                    // move, the provider this wallet is moving to is treated as the provider in use is. Its channel is
                    // taken or refused by the SAME three rules below; no other peer's channel ever is. From here on
                    // `is_active_lsp` reads "the provider in use, or the provider this wallet is moving to".
                    let is_move_target = !is_active_lsp
                        && crate::move_target::is_target(self.move_target_live().as_ref(), &counterparty_hex);
                    if is_move_target {
                        log::info!(
                            "[move] OpenChannelRequest from {}… — the provider this wallet is moving to (funding={} sat): judged as a channel from the provider in use",
                            &counterparty_hex[..16], funding_satoshis
                        );
                    }
                    let is_active_lsp = is_active_lsp || is_move_target;

                    if is_active_lsp && !channel_type_words_recoverable(&channel_type) {
                        // v312 (S57, DP 2026-10-07 17:55, ruling (a)): LiJ takes only channels its 12 words can recover.
                        // An anchors open (a stock-LND provider's zero-conf JIT) is refused; the payer sees a failed
                        // payment and this wallet's page says why (anchors_refused_json).
                        log::warn!(
                            "[anchors] OpenChannelRequest from active LSP {}…: REFUSED — channel type {:?} is not static remote key without anchors; this wallet takes only channels its 12 words can recover (funding={} sat)",
                            &counterparty_hex[..16], channel_type, funding_satoshis
                        );
                        ANCHORS_REFUSED_AT_MS.store(current_time_secs() * 1000, std::sync::atomic::Ordering::Relaxed);
                        ANCHORS_REFUSED_SATS.store(funding_satoshis, std::sync::atomic::Ordering::Relaxed);
                        if let Some(ref cm) = self.channel_manager {
                            let _ = cm.force_close_broadcasting_latest_txn(
                                &temporary_channel_id,
                                &counterparty_node_id,
                                "LiJ: this wallet takes only static-remote-key channels without anchors".to_string(),
                            );
                        }
                    } else if is_active_lsp && !self.accepting_channels.load(std::sync::atomic::Ordering::Relaxed) {
                        // D-1: app is backgrounded/offline, so we can't reliably claim
                        // the JIT HTLC. Refuse the open rather than leave an empty
                        // channel; the sender just sees a normal payment failure.
                        log::warn!(
                            "OpenChannelRequest from active LSP {}…: REJECTING — app not foreground (D-1 gate)",
                            &counterparty_hex[..16]
                        );
                        if let Some(ref cm) = self.channel_manager {
                            let _ = cm.force_close_broadcasting_latest_txn(
                                &temporary_channel_id,
                                &counterparty_node_id,
                                "LiJ: funding could not be completed".to_string(),   // 0.2: error message to the peer
                            );
                        }
                    } else if is_active_lsp {
                        log::info!(
                            "OpenChannelRequest from active LSP {}…: accepting as 0-conf private (funding={} sat push={} msat)",
                            &counterparty_hex[..16], funding_satoshis, push_msat
                        );
                        if let Some(ref cm) = self.channel_manager {
                            // Terminus v2 (Session 23): in manual-accept mode,
                            // keys generation runs INSIDE the accept call with
                            // the user_channel_id we pass here — and the event
                            // carries the PROPOSED channel_type. Truth-driven
                            // marking: request the m/84 pin iff the type is
                            // non-anchors (a pinned point inside an anchors
                            // P2WSH would break the descriptor sweep). Today's
                            // LND proposes anchors, so JIT channels stay
                            // unmarked/unchanged until the patched LND at the
                            // desk proposes STATIC_REMOTE_KEY — at which point
                            // inbound pins turn on with zero further code.
                            let non_anchors =
                                !channel_type.supports_anchors_zero_fee_htlc_tx();
                            let ucid: u128 = if non_anchors {
                                log::info!(
                                    "[terminus] inbound open is NON-ANCHORS — requesting m/84 pin"
                                );
                                crate::signer::UCID_TERMINUS_PIN_BIT
                            } else {
                                log::info!(
                                    "[terminus] inbound open proposes ANCHORS — no pin (sweeper world)"
                                );
                                0u128
                            };
                            match cm.accept_inbound_channel_from_trusted_peer_0conf(
                                &temporary_channel_id,
                                &counterparty_node_id,
                                ucid,
                                None,   // 0.2: no per-channel config overrides
                            ) {
                                Ok(()) => log::info!(
                                    "Accepted 0-conf channel from LSP (temp_chan={:?})",
                                    temporary_channel_id
                                ),
                                Err(e) => log::error!(
                                    "Accept 0-conf failed (temp_chan={:?}): {:?}",
                                    temporary_channel_id, e
                                ),
                            }
                        } else {
                            log::error!("OpenChannelRequest: no channel_manager — cannot accept");
                        }
                    } else {
                        log::warn!(
                            "OpenChannelRequest from non-LSP peer {}…: rejecting (active_lsp={:?})",
                            &counterparty_hex[..16],
                            active_lsp_pubkey.as_ref().map(|p| &p[..16])
                        );
                        if let Some(ref cm) = self.channel_manager {
                            // Use same signature as existing force_close path at line ~2106.
                            // For an unaccepted channel there's no funding tx to broadcast — this
                            // just sends an error_channel message to the peer.
                            let _ = cm.force_close_broadcasting_latest_txn(
                                &temporary_channel_id,
                                &counterparty_node_id,
                                "LiJ: funding could not be completed".to_string(),   // 0.2: error message to the peer
                            );
                        }
                    }
                }
                lightning::events::Event::ChannelReady { channel_id, counterparty_node_id, user_channel_id, .. } => {
                    if user_channel_id & UCID_POOL_FUNDED_BIT != 0 {
                        // Phase 1b: the pool's exit reached the chain — the channel is open
                        let nonce = ((user_channel_id >> 32) & 0xFFFF_FFFF) as u32;
                        if let Ok(mut m) = self.pool_channels.lock() { if let Some(pc) = m.get_mut(&nonce) { pc.ready = true; } }
                        log::info!("[mix] pool channel #{nonce} is open: {:?}", channel_id);
                    }
                    log::info!(
                        "ChannelReady: channel_id={:?} counterparty={}",
                        channel_id, counterparty_node_id
                    );
                    // Phase 1c-write Step 1+2: upload signed record to LSP
                    // registry so Phase 1c-recover has data to recover from.
                    // Fire-and-forget; transient failure retry lands in Step 3.
                    self.upload_channel_record_for_ready(channel_id);
                }
                lightning::events::Event::ChannelClosed {
                    channel_id,
                    reason,
                    counterparty_node_id,
                    channel_capacity_sats,
                    channel_funding_txo,
                    user_channel_id,
                    last_local_balance_msat,   // v277: what we owned at the close, LDK's own figure
                    ..
                } => {
                    // Phase 1c-write Step 1+2 SCOPE: we intentionally do NOT
                    // re-upload here. The event doesn't carry closing_txid or
                    // close_height (those need chain-spend observation), so a
                    // re-write would add no information vs the record already
                    // posted on ChannelReady. A follow-up that watches the
                    // closing TX confirm and then updates the registry with
                    // close_height + closing_txid is its own self-contained
                    // piece — tracked as a Step-3+ followup.
                    let channel_id_hex = hex::encode(channel_id.0);
                    log::warn!(
                        "ChannelClosed: channel_id={} reason={:?}",
                        channel_id_hex, reason
                    );
                    if user_channel_id & UCID_POOL_FUNDED_BIT != 0 {
                        // Phase 1b: the attempt's view of the channel learns of the close (the page stops the attempt
                        // if it still runs); a channel this wallet dropped itself (a stop before the coin signature,
                        // a coin spent elsewhere — pool_drops) or one never funded is a dropped open, not a close
                        let nonce = ((user_channel_id >> 32) & 0xFFFF_FFFF) as u32;
                        if let Ok(mut m) = self.pool_channels.lock() {
                            if let Some(pc) = m.get_mut(&nonce) { if pc.closed.is_none() { pc.closed = Some(format!("{reason:?}")); } }
                        }
                        let ours = self.pool_drops.lock().map(|d| d.contains(&channel_id)).unwrap_or(false);
                        if ours || channel_funding_txo.is_none() {
                            log::info!("[mix] pool channel #{nonce} dropped before its funding reached the chain ({}) — no funds moved; not a close", if ours { "by this wallet" } else { "never funded" });
                            return Ok(());
                        }
                    }
                    // v363 (wallet trusts LSP): a JIT channel dropped as never funded (crate::jit_funding) — the
                    // provider held the funding back and abandoned the channel; this wallet owned nothing in it. Not a
                    // close: no record, no row (the force close without a broadcast spends a funding that does not exist).
                    if self.never_funded.lock().map(|m| m.values().any(|r| r.channel_id == channel_id_hex)).unwrap_or(false) {
                        log::info!("ChannelClosed for never-funded JIT channel {} ({:?}) — the provider never published its funding; nothing was owned in it; not a close", channel_id_hex, reason);
                        return Ok(());
                    }
                    // TEMP diagnostic: record the ChannelClosed event with reason +
                    // timestamp so the close SEQUENCE for a channel is visible.
                    close_event_record(format!(
                        "{{\"ts\":{},\"event\":\"ChannelClosed\",\"channel\":\"{}\",\"reason\":\"{:?}\"}}",
                        current_time_secs(), channel_id_hex, reason
                    ));

                    // Look up our outstanding attempt record (if any) to
                    // distinguish user-initiated from LSP-initiated closes.
                    let attempt = {
                        let mut attempts = self.outstanding_close_attempts.lock().unwrap();
                        attempts.remove(&channel_id)
                    };

                    // Categorize by combining LDK's reason with our attempt record.
                    use lightning::events::ClosureReason::*;
                    let kind = match (&reason, &attempt) {
                        // We force-closed.
                        // v243 (S46): HolderForceClosed became a struct variant in LDK 0.1, so the
                        // bare name here was a CATCH-ALL BINDING in v241/v242 — every closure
                        // (the cooperative ones included) was filed as Force. `{ .. }` restores
                        // the variant match.
                        (HolderForceClosed { .. }, Some(a)) if a.kind == CloseAttemptKind::Force => {
                            CloseKind::Force
                        }
                        // We force-closed without an attempt record (restart loss).
                        (HolderForceClosed { .. }, _) => CloseKind::Force,
                        // Counterparty force-closed (their commitment hit chain).
                        (CounterpartyForceClosed { .. }, _) => CloseKind::Force,
                        (CommitmentTxConfirmed, _) => CloseKind::Force,
                        // Cooperative close — either side initiated.
                        (LocallyInitiatedCooperativeClosure, _) => CloseKind::Cooperative,
                        (CounterpartyInitiatedCooperativeClosure, _) => {
                            CloseKind::Cooperative
                        }
                        (LegacyCooperativeClosure, _) => CloseKind::Cooperative,
                        (CounterpartyCoopClosedUnfundedChannel, _) => {
                            CloseKind::Cooperative
                        }
                        // v232 (S43, DP): a ProcessingError closure IS a force-close — LDK
                        // force-closes the channel on it (the 0a80ac8d case). Filed as
                        // Other, the page's close-inbound bridge skipped it and the
                        // returning sats had no mempool row.
                        (ProcessingError { .. }, _) => CloseKind::Force,
                        // Closures where no funds are at risk (pre-funding etc).
                        _ => CloseKind::Other,
                    };

                    let counterparty_pubkey_hex = counterparty_node_id
                        .as_ref()
                        .map(|pk| hex::encode(pk.serialize()))
                        .or_else(|| attempt.as_ref().map(|a| a.counterparty_pubkey_hex.clone()));

                    let funding_txo_hex = channel_funding_txo.as_ref().map(|outpoint| {
                        format!("{}:{}", outpoint.txid, outpoint.index)
                    });

                    let reason_description = match attempt.as_ref() {
                        Some(a) => format!(
                            "{}-initiated {}: LDK reason {:?}",
                            "user", a.kind.description(), reason
                        ),
                        None => format!("LSP-initiated or external: LDK reason {:?}", reason),
                    };

                    // A channel that never had a funding tx — e.g. an open the
                    // peer rejected (below-min size, see the retry/force-close
                    // storm in logs) — is a FAILED OPEN, not a close. No funds
                    // ever moved on-chain. Recording it would create a phantom
                    // "Force close · Pending" row, so skip closed-history.
                    if channel_funding_txo.is_none() {
                        log::info!(
                            "ChannelClosed with no funding txo (open never funded, no funds moved) — not recording as a close: {}",
                            channel_id_hex
                        );
                    } else {
                        // S45: capture what the record needs to survive a restart and to be
                        // relabelled truthfully later — the cooperative closing tx we just
                        // broadcast (from the broadcaster's ring, by its funding input) and the
                        // txid of our latest holder commitment (the monitor is still present).
                        let (coop_close_tx_hex, holder_commitment_txid_hex) = {
                            let mut coop: Option<String> = None;
                            let mut holder: Option<String> = None;
                            if let Some(outpoint) = channel_funding_txo.as_ref() {
                                if matches!(kind, CloseKind::Cooperative) {
                                    coop = self
                                        .broadcaster
                                        .recent_spending(&outpoint.txid.to_string(), outpoint.index as u32)
                                        .map(|raw| hex::encode(raw));
                                }
                                if let Some(cm) = self.chain_monitor.as_ref() {
                                    if let Ok(monitor) = cm.get_monitor(channel_id) {   // 0.2: by channel id
                                        let logger = std::sync::Arc::new(LijLogger);
                                        let (txs, _to_local, _delay) = monitor.lij_export_escape(&logger);
                                        holder = txs.first().map(|t| t.txid().to_string());
                                    }
                                }
                            }
                            (coop, holder)
                        };
                        let close_seen_height = self
                            .chain_coordinator
                            .lock()
                            .map(|c| c.tip_height())
                            .ok()
                            .filter(|h| *h > 0);
                        if matches!(kind, CloseKind::Cooperative) {
                            log::info!(
                                "ChannelClosed: cooperative — coop tx captured={} holder_commitment={}",
                                coop_close_tx_hex.is_some(),
                                holder_commitment_txid_hex.as_deref().unwrap_or("?")
                            );
                        }
                        let record = ClosedChannelRecord {
                            channel_id_hex: channel_id_hex.clone(),
                            counterparty_pubkey_hex,
                            reason_description,
                            kind,
                            closed_at_unix_secs: current_time_secs(),
                            channel_capacity_sats,
                            funding_txo_hex,
                            closing_txid_hex: None,
                            destination_address: None,
                            sweep_txid_hex: None,
                            sweep_rule_ver: None,   // v407: set when the watcher's rule records or re-checks the sweep id
                            coop_close_tx_hex,
                            holder_commitment_txid_hex,
                            closing_confirmed: false,
                            close_seen_height,
                            hold_released: false,
                            cpfp_txid_hex: None,
                            cpfp_last_height: None,
                            // v178: closes of pinned channels DELIVER to m/84
                            // directly (no sweep) — closed-history copy keys
                            // off this.
                            terminus_pinned: Some(
                                (user_channel_id & crate::signer::UCID_TERMINUS_PIN_BIT) != 0,
                            ),
                            our_reserve_sats: self.chan_reserves.lock().ok().and_then(|m| m.get(&channel_id_hex).cloned()),   // v274
                            our_owned_msat_at_close: last_local_balance_msat,   // v277: the books' one figure for this close
                            owned_backfill_done: false,   // v278: "done" means a backfill produced the value; the event's figure is never redone
                            owned_backfill_ver: None,
                            moved_into: crate::move_close::load(&*self.storage)
                                .filter(|m| m.old_channel_id.eq_ignore_ascii_case(&channel_id_hex) && matches!(kind, CloseKind::Cooperative)
                                    && matches!(m.state, crate::move_close::State::Released | crate::move_close::State::Done))
                                .and_then(|m| m.new_channel_id),   // v397: way 2 — this close paid the wallet's balance into that channel; nothing returned on-chain
                            close_address_fixed_at_open: self.chan_close_addr_fixed.lock().ok().and_then(|m| m.get(&channel_id_hex).cloned()),   // v397: fixed at the opening, or chosen at the close
                            close_address_index: None,   // v397: learned when the on-chain scan holds the close's coin (follow_the_scan)
                            move_funded: Some((user_channel_id & UCID_MOVE_FUNDED_BIT) != 0),   // v397: way 2 — the closing transaction of the channel with the provider left funded it
                            pool_funded: Some((user_channel_id & UCID_POOL_FUNDED_BIT) != 0),   // v334: a Mix pool's exit funded it — RECENT's "moved to Lightning" line outlives the pool record
                            funding_height: self.chan_funding_heights.lock().ok().and_then(|m| m.get(&channel_id_hex).cloned()),   // v334
                        };
                        let log = ClosedChannelLog::new(self.storage.clone());
                        if let Err(e) = log.append(record) {
                            log::error!(
                                "Failed to persist closed-channel record for {}: {}",
                                channel_id_hex, e
                            );
                        } else {
                            log::info!("Closed-channel record persisted: {}", channel_id_hex);
                        }
                    }
                }
                lightning::events::Event::FundingTxBroadcastSafe { channel_id, user_channel_id, funding_txo, former_temporary_channel_id, .. } => {
                    // Phase 1b (§6.2.3): the provider signed the first commitment of a pool channel — the manager is
                    // written right after this event loop (event_seen); pool_channels_mark_saved then says so
                    if user_channel_id & UCID_POOL_FUNDED_BIT != 0 {
                        let nonce = ((user_channel_id >> 32) & 0xFFFF_FFFF) as u32;
                        if let Ok(mut m) = self.pool_channels.lock() {
                            if let Some(pc) = m.get_mut(&nonce) {
                                pc.signed = true;
                                pc.channel_id = hex::encode(channel_id.0);
                                pc.funding = Some((funding_txo.txid.to_string(), funding_txo.vout));
                            }
                        }
                        log::info!("[mix] pool channel #{nonce}: the provider's signature is in (was {:?}; funding {}:{})", former_temporary_channel_id, funding_txo.txid, funding_txo.vout);
                    } else {
                        log::info!("[Event] FundingTxBroadcastSafe for {:?} (not a pool channel; LDK broadcasts wallet-funded opens itself)", channel_id);
                    }
                }
                // v405, BOLT 12 STAGE 0: the invoice that came back for an offer this wallet asked (a test call). The
                // library has checked it against the request it sent (the signature, the payer's own data). Stage 0
                // records it and gives the payment up — nothing is paid.
                lightning::events::Event::InvoiceReceived { payment_id, invoice, .. } => {
                    let firsts: Vec<String> = invoice.payment_paths().iter().map(|p| match p.introduction_node() {
                        lightning::blinded_path::IntroductionNode::NodeId(pk) => format!("{}…", crate::offers_stage0::short(pk)),
                        lightning::blinded_path::IntroductionNode::DirectedShortChannelId(..) => "a channel number".to_string(),
                    }).collect();
                    crate::offers_stage0::log().line(format!(
                        "THE INVOICE IS BACK AND CHECKED (request {}…): {} msat, signed by {}…, {} payment route(s), first node(s) [{}], good for {} s.",
                        &hex::encode(payment_id.0)[..12], invoice.amount_msats(), crate::offers_stage0::short(&invoice.signing_pubkey()),
                        firsts.len(), firsts.join(", "), invoice.relative_expiry().as_secs()
                    ));
                    // Step 1 (prepared): an invoice for a request made by `offer_ask` is kept for Review and Send. The
                    // library's own entry is given up either way — this wallet pays by a route it builds itself.
                    let provider = self.active_lsp.as_ref()
                        .and_then(|a| hex::decode(&a.info.pubkey).ok())
                        .and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok());
                    if crate::offers::asks().invoice_back(&payment_id.0, invoice.clone(), provider.as_ref()) {
                        crate::offers_stage0::log().line(format!("the invoice of request {}… is kept for Review", &hex::encode(payment_id.0)[..12]));
                    }
                    cm.abandon_payment(payment_id);
                }
                _ => {
                    // Other events logged generically above; no specific action needed.
                }
            }
            Ok(())
        });
        // Now claim any payments outside the event-handling closure.
        for preimage in preimages_to_claim.into_inner().unwrap() {
            log::info!("Claiming preimage {:?}", preimage);
            cm.claim_funds(preimage);
        }
        // v228: give the unclaimable ones back at once.
        for hash in hashes_to_fail.into_inner().unwrap() {
            log::warn!("Failing back unclaimable HTLC {}", hex::encode(hash.0));
            cm.fail_htlc_backwards(&hash);
        }
        cm.process_pending_htlc_forwards();
        Ok(event_seen.load(Ordering::Relaxed))
    }

    /// v227: an early event pass (after inbound bytes) that saw events marks the
    /// manager dirty so the next tick's persistence fires as if the tick had
    /// seen them itself.
    /// v379 (S71, the finer Performance report): where an outgoing payment's HTLC stands on this wallet's own
    /// channel — 0 handed to the channel and not yet taken by the provider, 1 taken (both sides hold it; the provider
    /// can pass it on), 2 the provider's answer has arrived (paid or refused) and is being closed out. None when no
    /// channel holds an HTLC with this payment hash. Read-only.
    pub fn outbound_htlc_stage(&self, payment_hash_hex: &str) -> Option<u8> {
        use lightning::ln::channel_state::OutboundHTLCStateDetails as S;
        let cm = self.channel_manager.as_ref()?;
        let mut best: Option<u8> = None;
        for c in cm.list_channels() {
            for h in c.pending_outbound_htlcs.iter() {
                if hex::encode(h.payment_hash.0) != payment_hash_hex { continue; }
                let st = match h.state {
                    Some(S::AwaitingRemoteRevokeToAdd) | None => 0u8,
                    Some(S::Committed) => 1,
                    Some(S::AwaitingRemoteRevokeToRemoveSuccess) | Some(S::AwaitingRemoteRevokeToRemoveFailure) => 2,
                };
                best = Some(best.map_or(st, |b| b.min(st)));   // a payment in parts: as far as its slowest part
            }
        }
        best
    }

    pub fn mark_manager_dirty(&self) {
        self.manager_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// v227 (S43, speed): write queued outbound messages NOW. Until v227 a
    /// freshly dispatched HTLC (update_add_htlc) sat in LDK's queue until the
    /// next process_events — inbound bytes, a disconnect, or the 1-second tick
    /// (avg 0.5 s of pure wait on every send). Same call the tick makes; the
    /// v197 pump_peer does this for channel opens.
    pub fn pump_outbound(&self) {
        let _perf = crate::perf::step_scope("lightning: send messages out");   // v379
        if let Ok(pm) = self.peer_manager() {
            pm.process_events();
        }
    }

    /// Full background tick — call every second from JS.
    /// Handles peer keepalives (every 10s), channel state (every 60s),
    /// event draining (every tick), HTLC forwarding (every tick),
    /// and ChannelManager persistence (after events + every 10s safety net).
    /// v391: OPEN CHANNELS TAKE THE CAP TOO. A channel keeps the settings it was opened with; this gives every channel
    /// whose cap differs the engine's own (DUST_EXPOSURE_FEERATE_MULTIPLIER). Nothing else of a channel's settings is
    /// touched. → how many channels were changed. Run at the first tick and once a minute; where nothing differs it
    /// only reads the list.
    pub fn apply_dust_cap_to_open_channels(&self) -> usize {
        let cm = match self.channel_manager.as_ref() { Some(c) => c, None => return 0 };
        let want = lightning::util::config::MaxDustHTLCExposure::FeeRateMultiplier(DUST_EXPOSURE_FEERATE_MULTIPLIER);
        let mut changed = 0usize;
        for ch in cm.list_channels() {
            if ch.config.map(|c| c.max_dust_htlc_exposure) == Some(want) { continue; }
            let update = lightning::util::config::ChannelConfigUpdate { max_dust_htlc_exposure_msat: Some(want), ..Default::default() };
            match cm.update_partial_channel_config(&ch.counterparty.node_id, &[ch.channel_id], &update) {
                Ok(()) => { changed += 1; log::info!("v391: channel {} takes the cap on small payments in flight (the fee estimate × {})", ch.channel_id, DUST_EXPOSURE_FEERATE_MULTIPLIER); }
                Err(e) => log::warn!("v391: channel {} did not take the new cap on small payments in flight: {:?}", ch.channel_id, e),
            }
        }
        changed
    }

    /// v391: the smallest payment the wallet's own channels will send right now, when EVERY usable channel wants more
    /// than `amount_msat` (own_minimum_refuses). None: the amount is not below every channel's minimum.
    pub fn own_channel_minimum_over(&self, amount_msat: u64) -> Option<u64> {
        let cm = self.channel_manager.as_ref()?;
        let mins: Vec<u64> = cm.list_usable_channels().iter().map(|c| c.next_outbound_htlc_minimum_msat).collect();
        own_minimum_refuses(amount_msat, &mins)
    }

    /// v391: LDK's own words for a send it refused at once — with the refusal NAMED when the wallet's own channel
    /// would not send an amount this small. LDK answers that case with "RouteNotFound" (its router is asked again
    /// without the channel and finds nothing); the page then said "no route to the recipient".
    /// `first_hop_msat`: what the wallet's channel was asked to carry (the smallest part of the route).
    fn name_send_refusal(&self, first_hop_msat: u64, ldk: String) -> String {
        match self.own_channel_minimum_over(first_hop_msat) {
            Some(min) => format!("own_channel_minimum:{} — the wallet's own channel sends no payment below this right now ({})", min, ldk),
            None => ldk,
        }
    }

    pub fn background_tick(&self, tick_count: u64) -> LijResult<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        if tick_count <= 1 || tick_count % 60 == 0 { let _ = self.apply_dust_cap_to_open_channels(); }   // v391
        if tick_count % PARTS_LOOK_EVERY_TICKS == 0 { self.parts_look(); }   // v403: before the event pass, so a return it asks for goes out with this tick's pass

        let pm = self.peer_manager()?;
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        // v227 (S43, speed): the event pass lives in process_channel_events
        // (extracted verbatim; also run right after inbound bytes). The
        // persistence decision at the end of this tick reads event_seen exactly
        // as before.
        let event_seen = AtomicBool::new(self.process_channel_events()?);

        // Drain ChainMonitor events. Event::SpendableOutputs originates here
        // (from ChannelMonitor; ChainMonitor aggregates and exposes via
        // EventsProvider). Without this drain, SpendableOutputs events stay
        // queued forever and no force-close residue ever gets swept. This
        // call closes the latent gap that existed prior to v0.2.0.
        if let Some(chain_monitor) = self.chain_monitor.as_ref() {
            let sweeper_opt = self.output_sweeper.as_ref();
            chain_monitor.process_pending_events(&|event| -> Result<(), lightning::events::ReplayEvent> {
                match event {
                    lightning::events::Event::SpendableOutputs { outputs, channel_id } => {
                        log::info!(
                            "[Event/ChainMonitor] SpendableOutputs from channel {:?}: {} descriptor(s)",
                            channel_id, outputs.len()
                        );
                        // TEMP diagnostic: record each descriptor's variant + value +
                        // destination script BEFORE tracking (outputs is consumed below).
                        // Confirms whether an anchors coop close emits a StaticOutput
                        // paying the m/525 P2WSH (which v128 wrongly excludes) vs m/84.
                        {
                            use lightning::sign::SpendableOutputDescriptor as SOD;
                            let cid_hex = channel_id.as_ref().map(|c| hex::encode(c.0)).unwrap_or_default();
                            let now = current_time_secs();
                            for d in outputs.iter() {
                                let (variant, value, spk) = match d {
                                    SOD::StaticOutput { output, .. } =>
                                        ("StaticOutput", output.value.to_sat(), hex::encode(output.script_pubkey.as_bytes())),
                                    SOD::DelayedPaymentOutput(x) =>
                                        ("DelayedPaymentOutput", x.output.value.to_sat(), hex::encode(x.output.script_pubkey.as_bytes())),
                                    SOD::StaticPaymentOutput(x) =>
                                        ("StaticPaymentOutput", x.output.value.to_sat(), hex::encode(x.output.script_pubkey.as_bytes())),
                                };
                                // excluded = StaticOutput under the current v128 rule.
                                let excluded = matches!(d, SOD::StaticOutput { .. });
                                spendable_log_record(format!(
                                    "{{\"ts\":{},\"channel\":\"{}\",\"variant\":\"{}\",\"value_sats\":{},\"dest_spk\":\"{}\",\"excluded_by_v128\":{}}}",
                                    now, cid_hex, variant, value, spk, excluded
                                ));
                            }
                        }
                        match sweeper_opt {
                            Some(sweeper) => {
                                // Terminus v2 (Session 23, S6): a MARKED channel's
                                // StaticPaymentOutput is the pinned to_remote — a
                                // plain P2WPKH on the seed's m/84 tree, ALREADY
                                // spendable by any BIP84 wallet and already inside
                                // the tier2 watch window (the pin index came from
                                // the shared counter, which the scan frontier
                                // covers). Tracking it would repeat the v128
                                // StaticOutput failure: the sweeper cannot spend
                                // it (KeysManager re-derives the ORIGINAL HKDF
                                // payment key, not the pin) and would error-loop.
                                // Filter it out; it is home. Belt-and-braces: a
                                // marked descriptor that is NOT plain P2WPKH
                                // should be impossible (marking requires
                                // non-anchors) — log loudly and still track it
                                // so nothing silently strands.
                                let outputs: Vec<_> = outputs
                                    .into_iter()
                                    .filter(|d| {
                                        use lightning::sign::SpendableOutputDescriptor as SOD;
                                        if let SOD::StaticPaymentOutput(x) = d {
                                            if crate::signer::keys_id_has_terminus_marker(
                                                x.channel_keys_id,
                                            ) {
                                                if x.output.script_pubkey.is_p2wpkh() {
                                                    log::info!(
                                                        "[terminus] pinned to_remote already home at m/84 — {} sats, no sweep needed",
                                                        x.output.value.to_sat()
                                                    );
                                                    return false; // drop: already home
                                                }
                                                log::error!(
                                                    "[terminus] marked StaticPaymentOutput is NOT plain P2WPKH ({} sats) — \
                                                     invariant breach, tracking for visibility",
                                                    x.output.value.to_sat()
                                                );
                                            }
                                        }
                                        true
                                    })
                                    .collect();
                                if outputs.is_empty() {
                                    // Nothing left to track — all descriptors in this
                                    // event were pinned outputs already home.
                                } else
                                if sweeper
                                    .track_spendable_outputs(
                                        outputs,
                                        channel_id,
                                        // v128: exclude StaticOutput descriptors. Per the vendored
                                        // LDK get_spendable_outputs (channelmonitor.rs ~4380/4410),
                                        // StaticOutput is emitted ONLY for shutdown_script (coop
                                        // to_local) and destination_script — both already at an
                                        // address WE control (m/84), spendable with no sweep. The
                                        // confirmed on-chain scanner finds them as normal UTXOs.
                                        // Tracking them (the old `false`) put cooperative closes into
                                        // the sweeper's pending_broadcast database forever — there is
                                        // no sweep to broadcast — surfacing as a permanent phantom
                                        // "withdrawal from N closes · in the mempool" alert. Force
                                        // outputs that DO need sweeping are distinct variants and
                                        // still tracked: DelayedPaymentOutput (force to_local, CSV)
                                        // and StaticPaymentOutput (static-remote to_remote).
                                        /*exclude_static_outputs=*/ true,
                                        /*delay_until_height=*/ None,
                                    )
                                    .is_err()
                                {
                                    // OutputSweeper returns Err only on persistence failure.
                                    // The outputs are NOT tracked — they will be re-emitted
                                    // on a subsequent event drain (LDK keeps them until
                                    // explicitly acked), so this is recoverable but loud.
                                    log::error!(
                                        "OutputSweeper::track_spendable_outputs persistence failure — \
                                         outputs not tracked; will retry on next event drain"
                                    );
                                }
                            }
                            None => {
                                // Should be unreachable post-init. If it fires, something
                                // re-entered background_tick before init_channel_manager
                                // finished. Loud error so we catch it in dev.
                                log::error!(
                                    "[Event/ChainMonitor] SpendableOutputs received but \
                                     OutputSweeper not initialized — funds may be at risk if \
                                     this persists. Outputs lost from this event drain."
                                );
                            }
                        }
                    }
                    other => {
                        // Other events from ChainMonitor are rare; log and ignore. The
                        // event spec evolves with LDK versions, so a forward-compatible
                        // ignore is correct here rather than a hard match.
                        log::debug!("[Event/ChainMonitor] {:?} (no handler)", other);
                    }
                }
                Ok(())
            });
        }

        // v406: every 30 seconds the sweeper is asked to build and send the spend of every output that is due. Since
        // the move to library 0.2 nothing else makes it do so (crate::sweeper::ask_sweep has the whole account). It
        // stands after the drain above, so an output handed over by this tick's events is among those asked for.
        if crate::sweeper::sweep_ask_due(tick_count) {
            self.sweep_due_outputs();
        }

        // Every 10 seconds: peer keepalive
        if tick_count % 10 == 0 {
            pm.timer_tick_occurred();
            // v405, BOLT 12 STAGE 0 (only with the test switch on — the field is None otherwise): the onion
            // messenger's own timer (it drops what waited too long) and its events (the only one expected here is "a
            // connection is needed", which this wallet cannot make — it is recorded and nothing is done).
            if let Some(om) = self.onion_messenger.as_ref() {
                use lightning::events::EventsProvider;
                use lightning::ln::msgs::OnionMessageHandler;
                om.timer_tick_occurred();
                om.process_pending_events(&|event: lightning::events::Event| -> Result<(), lightning::events::ReplayEvent> {
                    crate::offers_stage0::log().line(format!("the onion messenger's event: {}", match &event {
                        lightning::events::Event::ConnectionNeeded { node_id, .. } => format!("a connection to {}… is asked for (this wallet connects to its provider only)", crate::offers_stage0::short(node_id)),
                        _ => "another kind".to_string(),
                    }));
                    Ok(())
                });
            }
        }

        // Phase 1c-write Step 3: every 30 seconds, retry any registry uploads
        // that are still pending in localStorage (LSP was down, network blip,
        // wallet crashed mid-upload, etc.). POST is idempotent at the LSP
        // (upsert by channel_id), so concurrent retries from this path and
        // upload_channel_record_for_ready are harmless. Successful retries
        // delete the KV entry; failures stay queued for the next attempt.
        if tick_count % 30 == 0 {
            self.process_registry_retries();
        }

        // Every 60 seconds: channel state maintenance
        if tick_count % 60 == 0 {
            cm.timer_tick_occurred();
        }

        // Always pump outbound message queue
        pm.process_events();

        // Process cooperative chain inbound messages and forward new chain-filter
        // registrations to the LSP. Both are sync — no spawn_local needed.
        self.cooperative_bridge.process_inbound_tick(tick_count);
        self.jit_abandons_tick();   // v363: the provider's "that channel was never funded" — judged by THE RULE, then acted on
        self.move_close_tick();   // v397: way 2 — the move's record goes one step on when its condition is met
        self.cooperative_bridge.process_new_registrations_tick();

        // Phase 3.7.L: Sync the chain coordinator's bridge_observed_tip from
        // the cooperative bridge state populated by process_inbound_tick above.
        // Verification-only — no LDK action produced. This makes the
        // independent-vs-bridge comparison meaningful and stops the WARN spam
        // when the independent path observes a tip while the coordinator's
        // bridge tip was still default. Coord's monotonic floor handles
        // repeat-observations cleanly.
        // S30 (v198): seed the coordinator's monotonic floor from LDK's own
        // persisted best block BEFORE bridge tips land — a reload while a
        // 1-conf channel is live must never hand LDK a regressed tip (the
        // "Locked at 1 confs, now have 0 confs" force-close). Idempotent
        // every tick; the seed itself happens once per boot.
        if let Some(cm) = self.channel_manager.as_ref() {
            let bb = cm.current_best_block();
            if let Ok(mut coord) = self.chain_coordinator.lock() {
                coord.seed_floor(bb.height, bb.block_hash);
            }
        }
        if let (Some(coop_height), Some(coop_hash)) = (
            self.cooperative_bridge.cooperative_block_height(),
            self.cooperative_bridge.cooperative_block_hash(),
        ) {
            match self.chain_coordinator.lock() {
                Ok(mut coord) => coord.ingest_bridge_tip_observed(coop_height, coop_hash),
                Err(_) => log::warn!(
                    "chain_coordinator: lock poisoned during bridge_observed_tip ingest"
                ),
            }
        }

        // If we have a target LSP but haven't received its ChainDataBundle yet,
        // check whether the BOLT peer connection has come up since the last
        // attempt. LDK silently drops custom messages enqueued for not-yet-
        // connected peers, so the initial send_subscribe call in connect_lsp
        // typically vanishes — we have to re-issue once the peer is actually
        // in PeerManager's connected-peers map. v113: checked EVERY tick until
        // subscribed — the old %5 throttle made tick 5 the first eligible
        // re-issue, costing ~4s of every cold boot (lsp/chain dots amber).
        // The check is a cheap list_peers scan; it only SENDS once the peer is
        // actually connected, and it self-terminates when the ChainDataBundle
        // arrives and dispatch() sets subscribed=true — worst case a couple of
        // duplicate subscribe messages during the one-RTT bundle window.
        // v249 (S46, DP — the stale-tip cause): three reasons to (re)subscribe, one send:
        //   (a) never subscribed (the original rule, every tick until the bundle lands);
        //   (b) the handler saw the LSP peer connect or disconnect since the last tick — the
        //       LSP's bridge forgets a subscriber whose sends failed while the wallet slept,
        //       and a reconnect never re-subscribed (mark_disconnected was dead code);
        //   (c) the stream has been silent for 20 minutes while the peer is connected — a
        //       block arrives every ~10 min on average, so silence that long is a lost
        //       stream (an adapter restart also empties its subscriber list); a needless
        //       re-subscribe costs one bundle. (b) and (c) send at most once per 60 s.
        // v295 (S52, DP "yes 1-4" — the CHAIN tile stayed blocks behind after the iPhone woke): four more rules.
        //   (1) a (re)connect ALWAYS re-subscribes (a new socket starts with no subscription at the provider) — the
        //       60-tick throttle no longer applies to it — and a request that cannot be sent yet (the peer not yet
        //       connected) is put back, never dropped (v249's take() lost it whenever the throttle or a missing
        //       peer stopped the send, leaving only the 20-minute rule);
        //   (2) the app in front again (the page's signal, set lock-free) or a tick gap of 2 minutes (the page was
        //       frozen) → ask at once — a CHECKED ask;
        //   (3) a checked ask with no chain message within 5 s on a connection that still looks up → the socket is
        //       dead underneath: drop it now (at most once a minute); the page's monitor reconnects within 5 s and
        //       the reconnect re-subscribes by (1) — instead of waiting for LDK's keep-alive ping (every 10 s, a
        //       peer that has not answered the last one is dropped on the next: 10-20 s) to notice;
        //   (4) the independent sources' tip above the stream's for a minute → a checked ask (DP's "tighter
        //       re-subscribe rule"). Checked asks: at most once a minute.
        let sw = &self.stream_watch;
        let now = crate::tier2_wallet::now_ms();
        let prev_tick = sw.last_tick_ms.swap(now, std::sync::atomic::Ordering::Relaxed);
        let woke = prev_tick != 0 && now.saturating_sub(prev_tick) >= 120_000;
        let fg = STREAM_CHECK_WANTED.swap(false, std::sync::atomic::Ordering::AcqRel) || woke;
        let not_subscribed = !self.cooperative_bridge.cooperative_subscribed();
        let reconnect_flag = self.cooperative_bridge.take_resubscribe_wanted();
        let silence = self.cooperative_bridge.cooperative_silence_secs().unwrap_or(0);
        let stale = !not_subscribed && silence >= 1200;
        let last_rs = self.last_resubscribe_tick.load(std::sync::atomic::Ordering::Relaxed);
        let throttled = last_rs != 0 && tick_count.saturating_sub(last_rs) < 60;
        let behind = match (self.independent_block_height(), self.cooperative_bridge.cooperative_block_height()) {
            (Some(ind), Some(coop)) => ind > coop,
            _ => false,
        };
        let ev = stream_behind_due(&sw.behind_since_ms, behind, now);
        let last_check = sw.last_check_ms.load(std::sync::atomic::Ordering::Relaxed);
        let check = !not_subscribed && (fg || ev) && !(last_check != 0 && now.saturating_sub(last_check) < 60_000);
        if not_subscribed || reconnect_flag || check || (stale && !throttled) {
            let mut sent = false;
            if let Some(lsp_pubkey) = self.cooperative_bridge.target_lsp() {
                let peer_connected = pm.list_peers().iter()
                    .any(|p| p.counterparty_node_id == lsp_pubkey);
                if peer_connected {
                    let why = if not_subscribed { "cooperative not subscribed" }
                        else if reconnect_flag { "LSP peer reconnected" }
                        else if fg { if woke { "woke after a frozen page" } else { "app in front again" } }
                        else if ev { "independent tip ahead of the stream for a minute" }
                        else { "cooperative stream silent" };
                    log::info!(
                        "background_tick: peer {} connected, {} ({} s since the last chain message) — re-issuing SubscribeChainData",
                        lsp_pubkey, why, silence
                    );
                    if let Err(e) = self.cooperative_bridge.send_subscribe(lsp_pubkey) {
                        log::warn!("background_tick: send_subscribe retry failed: {}", e);
                    }
                    sent = true;
                    if !not_subscribed { self.last_resubscribe_tick.store(tick_count.max(1), std::sync::atomic::Ordering::Relaxed); }
                    if check && !reconnect_flag {
                        // (3) arm the answer deadline — a fresh socket's own subscribe is never second-guessed
                        sw.last_check_ms.store(now, std::sync::atomic::Ordering::Relaxed);
                        sw.ask_ms.store(now.max(1), std::sync::atomic::Ordering::Relaxed);
                        sw.ask_msgs.store(self.cooperative_bridge.cooperative_message_count(), std::sync::atomic::Ordering::Relaxed);
                        sw.behind_since_ms.store(0, std::sync::atomic::Ordering::Relaxed);
                    } else if reconnect_flag {
                        sw.ask_ms.store(0, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            if reconnect_flag && !sent { self.cooperative_bridge.want_resubscribe(); }   // (1) kept until it can be sent
        }
        // (3) the answer deadline
        let ask = sw.ask_ms.load(std::sync::atomic::Ordering::Relaxed);
        if ask != 0 && now.saturating_sub(ask) >= 5_000 {
            sw.ask_ms.store(0, std::sync::atomic::Ordering::Relaxed);
            let answered = self.cooperative_bridge.cooperative_message_count() != sw.ask_msgs.load(std::sync::atomic::Ordering::Relaxed);
            let last_drop = sw.last_drop_ms.load(std::sync::atomic::Ordering::Relaxed);
            if !answered && (last_drop == 0 || now.saturating_sub(last_drop) >= 60_000) {
                if let Some(lsp_pubkey) = self.cooperative_bridge.target_lsp() {
                    if pm.list_peers().iter().any(|p| p.counterparty_node_id == lsp_pubkey) {
                        log::warn!(
                            "background_tick: no chain message from {} within 5 s of the check — the connection is dead underneath; dropping it (the monitor reconnects and the reconnect re-subscribes)",
                            lsp_pubkey
                        );
                        sw.last_drop_ms.store(now, std::sync::atomic::Ordering::Relaxed);
                        pm.disconnect_by_node_id(lsp_pubkey);
                    }
                }
            }
        }

        // v231 (S43, DP field 2026-09-02): TIP BEFORE CONFIRMATIONS. This block moved up from
        // below the Step-8c drain. Until v231 each tick handed LDK the LSP's confirmations first
        // and the tip second, and persisted right after a confirmation; a funding confirmed in
        // block M was therefore saved next to a newest block M-1 whenever the app closed within
        // the next ten seconds. LDK's transactions_confirmed re-checks every channel against
        // its stored best block, so the next boot's replay of an older funding block found
        // 0 confirmations for that channel and force-closed it. Order now: tip, then only the
        // confirmations at or below it; the rest wait in the bridge for the tip to arrive.
        if let (Some(coop_height), Some(chain_monitor), Some(cm)) = (
            self.cooperative_bridge.cooperative_block_height(),
            self.chain_monitor.as_ref(),
            self.channel_manager.as_ref(),
        ) {
            let ldk_current_tip = cm.current_best_block().height;
            if coop_height > ldk_current_tip {
                // Synthetic header. LDK uses header.block_hash() for its
                // stored BestBlock hash. The real tip_blockhash from the
                // bundle cannot be reconstructed into a header that
                // hashes to that value (would require the real block's
                // PoW), so LDK records a synthetic hash. The coordinator's
                // tip_hash field stores the real bundle hash for event
                // and audit purposes. Height is what drives LDK behavior;
                // hash mismatch is harmless because no reorg path at our
                // level uses LDK's stored hash for comparison.
                let coop_header = Header {
                    version: BlockVersion::TWO,
                    prev_blockhash: BlockHash::all_zeros(),
                    merkle_root: TxMerkleNode::all_zeros(),
                    time: 0,
                    bits: CompactTarget::from_consensus(0x207fffff),
                    nonce: 0,
                };
                // Prefer the real bundle hash for the coordinator's
                // record-keeping. Falls back to synthetic header hash if
                // the bridge somehow has height-without-hash (defensive;
                // bridge stores both together so should not occur).
                let coop_hash = self.cooperative_bridge
                    .cooperative_block_hash()
                    .unwrap_or_else(|| coop_header.block_hash());
                let coop_action = {
                    let mut coord = self.chain_coordinator.lock()
                        .map_err(|e| LijError::Node(format!(
                            "Coordinator lock poisoned (cooperative tip): {e}"
                        )))?;
                    coord.ingest_bridge_tip(coop_height, coop_hash, coop_header)
                };
                if !coop_action.is_none() {
                    log::info!(
                        "background_tick: cooperative tip ingested -- LDK best_block {} -> {} (+{} blocks)",
                        ldk_current_tip, coop_height, coop_height - ldk_current_tip
                    );
                    coop_action.apply(&**chain_monitor, &**cm, self.output_sweeper_as_confirm());
                    // v231 (S43, DP field 2026-09-02): the tip advance is persisted at the end of THIS
                    // tick (manager_dirty), so LDK's newest block and a funding's block can never be saved
                    // one apart — the state that made the next boot's replay force-close 0a80ac8d.
                    self.manager_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                } else {
                    // Coordinator monotonic guard rejected. Possible if a
                    // future independent-tip ingestion path already
                    // advanced coord past coop_height while LDK lagged.
                    // Edge case; LDK does not advance this tick, will
                    // retry next.
                    log::debug!(
                        "background_tick: cooperative tip {} dropped by coordinator monotonic guard",
                        coop_height
                    );
                }
            }
            // Quiet on the common no-advance path. Frontend status panel
            // surfaces the wallet's notion of cooperative tip vs LDK tip.
        }

        // Step 8c: drain pending FundingTxConfirmed and route into LDK's
        // Confirm trait via transactions_confirmed. Synthetic header (i.e.
        // a fabricated Header struct) is used because the cooperative path
        // does not carry full block headers; LDK only needs a header it
        // can hash for BestBlock bookkeeping, not a valid-PoW header.
        let mut pending = self.cooperative_bridge.take_pending_confirmations();
        // Sort pending by confirmed_at_height ascending so transactions_confirmed
        // calls reach LDK in monotonic block-height order, as LDK's Confirm
        // trait expects. Out-of-order replays (e.g. cooperative bridge cache
        // after wallet reconnect with multiple pending channels) would
        // otherwise trigger spurious reorgs that force-close healthy
        // channels with "Funding transaction was un-confirmed".
        pending.sort_by_key(|c| c.confirmed_at_height);
        // v231: a confirmation from a block ABOVE the tip the coordinator has accepted waits
        // in the bridge until the tip reaches it — LDK never records a transaction in a block
        // newer than the newest block it knows.
        {
            let tip_now = self.chain_coordinator.lock().map(|c| c.tip_height()).unwrap_or(0);
            let (ready, held): (Vec<_>, Vec<_>) = pending.into_iter().partition(|c| c.confirmed_at_height <= tip_now);
            if !held.is_empty() {
                log::info!("background_tick: holding {} confirmation(s) above tip {} until the tip arrives", held.len(), tip_now);
                self.cooperative_bridge.requeue_pending_confirmations(held);
            }
            pending = ready;
        }
        if !pending.is_empty() {
            let chain_monitor = self.chain_monitor.as_ref().ok_or_else(||
                LijError::Node("ChainMonitor not initialized".into())
            )?;
            for confirmed in pending {
                use bitcoin::consensus::encode::deserialize as consensus_deserialize;
                let tx: bitcoin::Transaction = match consensus_deserialize(&confirmed.raw_tx_bytes) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "background_tick: pending FundingTxConfirmed re-parse failed (already validated by bridge?): {}",
                            e
                        );
                        continue;
                    }
                };
                let txid = tx.txid();
                log::info!(
                    "background_tick: routing cooperative FundingTxConfirmed txid={} to LDK at height {}",
                    txid, confirmed.confirmed_at_height
                );
                let merkle_root = TxMerkleNode::from_byte_array(txid.to_byte_array());
                let conf_header = Header {
                    version: BlockVersion::TWO,
                    prev_blockhash: BlockHash::all_zeros(),
                    merkle_root,
                    time: 0,
                    bits: CompactTarget::from_consensus(0x207fffff),
                    nonce: 0,
                };
                // Step 3.6 (SCID fix): use real tx position from cooperative
                // bridge instead of hardcoded 0. LDK uses tx_index to compute
                // the channel's on-chain SCID; with the placeholder 0, the
                // SCID didn't match LSP's view and route hints failed.
                // Phase 3.7.B — route bridge confirmation through ChainCoordinator.
                // Lock held only for synchronous internal state update; LDK call
                // happens lock-free via PendingLdkAction::apply.
                let conf_action = {
                    let mut coord = self.chain_coordinator.lock()
                        .map_err(|e| LijError::Node(format!("Coordinator lock poisoned: {e}")))?;
                    coord.ingest_bridge_conf(crate::chain_coordinator::BridgeConfirmation {
                        txid,
                        height: confirmed.confirmed_at_height,
                        block_hash: conf_header.block_hash(),
                        tx_index: confirmed.tx_index as u32,
                        raw_tx: confirmed.raw_tx_bytes.clone(),
                        block_header: conf_header,
                        confirmations: confirmed.confirmations,
                    })
                };
                conf_action.apply(&**chain_monitor, &**cm, self.output_sweeper_as_confirm());

                // Step C.4: synthetic-tip emission removed. ChannelReady
                // now fires after the transactions_confirmed call above
                // lands, on the next cooperative-tip ingestion below
                // (Phase 3.9.A), with minimum_depth=1 from Step C.2 --
                // no synthetic jump to funding_height + 6 needed.
            }
            // Persist channel manager since channel state advanced.
            self.persist_channel_manager()?;
        }

        // Phase 3.9.A (+ Step C.4): ingest cooperative chain tip into LDK.
        //
        // Sole driver of LDK's BestBlock advancement. Keeps LDK aligned
        // with the real chain head for ChannelReady (with minimum_depth=1
        // from Step C.2), HTLC math, CLTV expiry checks, sweep timing,
        // and confirmation-depth tracking. The synthetic-tip-per-
        // confirmation emission that previously handled fast ChannelReady
        // by jumping LDK to funding_height+6 was removed in Step C.4
        // once minimum_depth=1 made the jump unnecessary.
        //
        // Without this path, LDK's BestBlock would stay frozen at whatever
        // height transactions_confirmed last reported -- typically the
        // most recent funding_height across all channels -- far behind
        // the real chain head on a wallet with established channels.
        // That would cause CLTV computations to underflow on outgoing
        // HTLCs and manifest as expiry_too_soon failures at intermediate
        // hops.
        //
        // Runs every tick. Cheap on the no-advance path: tuple destructure
        // plus one comparison. Header construction and coordinator lock
        // only happen when there is actual advancement to do. Monotonic
        // guard in coord.ingest_bridge_tip drops stale heights silently.
        //
        // Defensive: skips silently if cooperative tip, chain_monitor, or
        // channel_manager is not yet initialized. These can be absent
        // during cold-start and should not generate spurious errors.

        // ── Sweeper-tip floor (belt-and-suspenders) ──────────────────────────
        // The "missed starting block" failures (which previously forced a manual
        // sweep-block restart) happen when the OutputSweeper's best_block is left
        // behind the real chain — e.g. on a restored state the sweeper inits at
        // BestBlock::from_network and, if the cooperative-tip advance path above
        // has a gap or never delivers an early update, its delayed_until_height /
        // maturity math is computed against a stale tip, so it never starts (or
        // mis-times) a sweep. This guard makes that unrecoverable-by-design state
        // impossible: every tick, if the sweeper is behind the authoritative
        // height we already hold (the same coop tip LDK uses), drive
        // best_block_updated to catch it up. Idempotent and cheap on the
        // no-lag path (one height read + compare); the sweeper's own
        // best_block_updated_internal is monotonic so a redundant call is a
        // no-op. This is independent of the LDK coop-advance above: even if that
        // path is skipped (monotonic guard, missing handles), the sweeper still
        // gets floored here.
        if let (Some(sweeper), Some(authoritative_height)) = (
            self.output_sweeper(),
            self.cooperative_bridge.cooperative_block_height(),
        ) {
            let sweeper_height = sweeper.current_best_block().height;
            if authoritative_height > sweeper_height {
                let floor_header = Header {
                    version: BlockVersion::TWO,
                    prev_blockhash: BlockHash::all_zeros(),
                    merkle_root: TxMerkleNode::all_zeros(),
                    time: 0,
                    bits: CompactTarget::from_consensus(0x207fffff),
                    nonce: 0,
                };
                use lightning::chain::Confirm;
                sweeper.best_block_updated(&floor_header, authoritative_height);
                log::info!(
                    "background_tick: sweeper-tip floor advanced sweeper {} -> {} (+{} blocks) [belt-and-suspenders]",
                    sweeper_height, authoritative_height, authoritative_height - sweeper_height
                );
            }
        }

        // ── v185 sweep-memo release (Session 27) ────────────────────────
        // The signer pins ONE m/84 destination across a pending sweep's
        // per-block rebroadcasts (LijSignerProvider::sweep_destination_
        // script). Release it the moment nothing can rebroadcast to it —
        // no tracked output pending broadcast or first confirmation — so
        // a LATER sweep epoch can never fund the same address twice (the
        // binding per-epoch rule; docs/session27.md privacy analysis).
        // O(n_tracked) once per tick, only when a sweeper exists.
        if let Some(sweeper) = self.output_sweeper() {
            use lightning::util::sweep::OutputSpendStatus as SwSt;
            let any_rebroadcastable =
                sweeper.tracked_spendable_outputs().iter().any(|o| {
                    matches!(
                        o.status,
                        SwSt::PendingInitialBroadcast { .. }
                            | SwSt::PendingFirstConfirmation { .. }
                    )
                });
            if !any_rebroadcastable {
                self.signer_provider.clear_sweep_memo();
            }
        }

        // Cold-start orchestrator: read cache state, decide sync transitions.
        self.cold_start.tick(
            tick_count,
            &self.sync_state,
            self.cooperative_bridge.cooperative_subscribed(),
            self.cooperative_bridge.cooperative_block_height(),
            &self.independent,
        );

        // Fire independent fetch periodically so the orchestrator has fresh
        // data to read on its next tick. Cadence: every 5 ticks (5 seconds)
        // until Ready, then every 30 ticks (30s) once Ready. Per design doc §3.
        //
        // TODO(scale): The current cadence works for development but does not
        // scale. At 10k active wallets, the 30s post-Ready cadence puts ~333
        // requests/sec on each healthy Esplora endpoint — above free public
        // Esplora rate limits. Before public launch:
        //   1. Jitter the polling window (±50% randomization) so wallets
        //      don't hit the same boundary simultaneously.
        //   2. Apply success-backoff: after 3 consecutive fetches return
        //      identical heights, slow to 60s or 120s. Chain blocks come
        //      every ~10 minutes; we're polling far faster than necessary.
        //   3. Skip independent polling when cooperative path has produced
        //      a fresh BlockHeightUpdate within the cadence window — the
        //      data is redundant.
        //   4. Stand up own LIJOX-served Esplora endpoint as the primary
        //      so traffic doesn't hit Blockstream/mempool.space at all
        //      under nominal conditions.
        let last_fetch = self.last_independent_fetch_tick.load(std::sync::atomic::Ordering::Relaxed);
        let cadence = if matches!(self.sync_state.current(), crate::sync_state::SyncState::Ready) { 30 } else { 5 };
        // v113: the first fetch fires on the FIRST tick (last_fetch == 0 is
        // the never-fetched sentinel) — the cadence math previously delayed
        // the boot's first quorum round to tick 5, holding the quorum dot and
        // the LSP dot's speed-sample gate amber for ~4s of every cold start.
        // Steady-state cadences (5s pre-Ready / 30s Ready) are unchanged.
        if last_fetch == 0 || tick_count.saturating_sub(last_fetch) >= cadence {
            self.last_independent_fetch_tick.store(tick_count, std::sync::atomic::Ordering::Relaxed);
            #[cfg(target_arch = "wasm32")]
            {
                let independent = self.independent.clone();
                let cold_start = self.cold_start.clone();
                // Phase 3.7.C - verify-only telemetry: coordinator never
                // produces LDK actions from independent data.
                let chain_coordinator = self.chain_coordinator.clone();
                // v226 (S43, speed item 0): the FIRST endpoint to answer marks
                // the round queried (independent.rs early report), so the next
                // tick can go Ready on one source agreeing with the LSP's feed
                // (the v225 floor) instead of waiting for the slowest endpoint.
                // Idempotent: the post-round mark below still runs.
                {
                    let cs = cold_start.clone();
                    independent.set_first_height_hook(Arc::new(move |h: u32| cs.mark_independent_queried(Some(h))));
                }
                crate::perf::spawn("background_tick#1", async move {
                    match independent.fetch_tip_height().await {
                        Ok(height) => {
                            log::debug!("independent: fetch_tip_height returned {}", height);
                            cold_start.mark_independent_queried(Some(height));
                            match independent.fetch_tip_hash().await {
                                Ok(hash) => {
                                    if let Ok(mut coord) = chain_coordinator.lock() {
                                        coord.ingest_independent_tip(height, hash);
                                    } else {
                                        log::warn!("chain_coordinator: lock poisoned during independent tip ingest");
                                    }
                                }
                                Err(e) => {
                                    log::debug!("independent: fetch_tip_hash failed (telemetry skipped): {}", e);
                                }
                            }
                        }
                        Err(e) => {
                            log::debug!("independent: fetch_tip_height failed: {}", e);
                            cold_start.mark_independent_queried(None);
                        }
                    }
                });
            }
        }

        // Refresh the cooperative fee cache from the bridge's latest quote.
        // KEYSTONE FIX: refresh_cooperative() had only ever been called from
        // tests, so in production the FeeEstimator's cooperative cache was never
        // populated — get_est_sat_per_1000_weight fell through to
        // FeeQuote::floor(), pinning EVERY LDK fee (sweeps, closes, anchor CPFP)
        // at ~1 sat/vB regardless of the real market rate the bridge already had.
        // That is why matured sweeps went out at the floor and LND bounced them
        // with "insufficient fee". BridgeFeeSource::fetch is a local read of
        // last_fee_quote (no network), so this is cheap to run every tick; once
        // the bridge has a quote, OutputSpendingFee becomes fast*3 and the next
        // sweep rebuild clears LND's relay floor.
        #[cfg(target_arch = "wasm32")]
        {
            let fe = self.fee_estimator.clone();
            crate::perf::spawn("background_tick#2", async move {
                if let Err(e) = fe.refresh_cooperative(tick_count).await {
                    log::warn!("fee_estimator refresh_cooperative: {e}");
                }
            });
        }

        // v182: persist the fee quote when it changes — the next boot's
        // prior. Change-gated so storage writes (which ride the KV
        // auto-backup) happen on market movement only.
        if let Some(q) = self.fee_estimator.snapshot_if_changed() {
            match serde_json::to_vec(&q) {
                Ok(json) => {
                    if let Err(e) = self.storage.set("fee_quote_v1", &json) {
                        log::warn!("fee quote persist: {e}");
                    }
                }
                Err(e) => log::warn!("fee quote serialize: {e}"),
            }
        }

        // Drain broadcast queue asynchronously — fire-and-forget.
        // process_queue handles its own errors; we don't await because
        // background_tick must remain sync for the JS caller.
        #[cfg(target_arch = "wasm32")]
        {
            let bc = self.broadcaster.clone();
            crate::perf::spawn("background_tick#3", async move {
                if let Err(e) = bc.process_queue().await {
                    log::warn!("broadcaster process_queue: {e}");
                }
            });
        }

        // Closed-channel watcher: every 60 ticks, poll pending closes
        // for onchain resolution of closing_txid_hex and destination_address.
        // Watcher itself enforces per-record cadence (60s normal,
        // backoff after max failures). spawn_local — fire-and-forget.
        #[cfg(target_arch = "wasm32")]
        if tick_count % 60 == 0 {
            let watcher = self.closed_channel_watcher.clone();
            let storage = self.storage.clone();
            let independent = self.independent.clone();
            let root_key = self.root_key.clone();
            let network = self.network;
            let counter = match self.signer_provider.peek_counter() {
                Ok(c) => c,
                Err(e) => {
                    log::warn!("closed_channel_watcher: peek_counter failed: {e}");
                    0
                }
            };
            let now = current_time_secs();
            // v277/v278: for the owned-at-close backfill — "this wallet funded it" is the node's funding record OR the
            // scanner's own history (a ChannelOpen the wallet paid for); v277 read only the former and missed a funding the
            // node never noted (the abandoned channel), storing our output without the fee (the 724-sat gap).
            let funded_by_us: std::collections::HashSet<String> = crate::tier2_wallet::load_view(&*storage)
                .map(|v| {
                    let mut s = v.funding_txids.clone();
                    for h in crate::tier2_wallet::derive_history(&v) {
                        if h.kind == crate::tier2_wallet::TxKind::ChannelOpen && h.delta_sats < 0 { s.insert(h.txid.clone()); }
                    }
                    s
                })
                .unwrap_or_default();
            crate::perf::spawn("background_tick#4", async move {
                let sweep_log = crate::closed_channel_log::ClosedChannelLog::new(storage.clone());   // v407
                let log = crate::closed_channel_log::ClosedChannelLog::new(storage);
                if let Err(e) = watcher
                    .poll_pending_closes(log, independent.clone(), &root_key, network, counter, now, &funded_by_us)
                    .await
                {
                    log::warn!("closed_channel_watcher poll failed: {e}");
                }
                // v407: the sweep of a close, by one rule (closed_channel_watcher::look_for_sweep). It follows the
                // poll above in the same task, so a close resolved this minute is looked at this minute.
                if let Err(e) = watcher.resolve_sweeps(sweep_log, independent, &root_key, network, counter).await {
                    log::warn!("closed_channel_watcher sweep look failed: {e}");
                }
            });
        }

        // v407: the walker that stood here ("Sweep-tx surfacing", task background_tick#5) is gone. It took whatever
        // spent the output paying the record's destination address as the sweep. For a close by this wallet's own
        // transaction that address is never known (the output is a timelocked script; the record says "unmatched"), so
        // it passed every such record by; for a close by the provider's transaction on a pinned channel the
        // destination is the wallet's on-chain address itself, so it would record the wallet user's own later spend of
        // that coin as "the sweep" (read in the code; no field record of it has been seen), and it asked the outside
        // sources about every such record every minute until then. The sweep is now found by the watcher's one rule
        // (closed_channel_watcher::resolve_sweeps, called above).

        // Funding-outpoint spend walker. FLAP FIX (2026-06-02): formerly ran
        // first at tick 30 then every 600 ticks (~10 min), which left a cold
        // start reestablishing a channel the LSP force-closed while we were
        // offline — LND can't summarize it, tears down the peer, and we flap on
        // a ~10s loop until the walker finally ran. Now we run EAGERLY (every
        // EAGER_INTERVAL ticks) until the first full reconcile pass completes,
        // then drop to MAINTENANCE_INTERVAL. If Esplora keeps failing (429), the
        // cadence widens to EAGER_BACKOFF_INTERVAL after EAGER_FAIL_THRESHOLD
        // incomplete passes so we don't hammer it — mirrors
        // closed_channel_watcher's MAX_FAILURES -> slow-down. The in-flight
        // guard prevents overlapping passes. Cooperative bridge has no
        // `ClosingTxObserved`, so this is still the only path to learn of an
        // offline force-close.
        #[cfg(target_arch = "wasm32")]
        {
            const EAGER_INTERVAL: u64 = 3;
            const EAGER_BACKOFF_INTERVAL: u64 = 30;
            const EAGER_FAIL_THRESHOLD: u32 = 5;
            const MAINTENANCE_INTERVAL: u64 = 180;

            let reconcile_done = self.funding_reconcile_done.load(Ordering::Relaxed);
            let failures = self.funding_reconcile_failures.load(Ordering::Relaxed);
            let interval = if reconcile_done {
                MAINTENANCE_INTERVAL
            } else if failures >= EAGER_FAIL_THRESHOLD {
                EAGER_BACKOFF_INTERVAL
            } else {
                EAGER_INTERVAL
            };
            let forced = self.funding_walk_force.swap(false, Ordering::AcqRel);
            let last = self.walk_last_tick.load(Ordering::Relaxed);
            let due = forced
                || (tick_count >= EAGER_INTERVAL
                    && tick_count.saturating_sub(last) >= interval);

            // Prune fully-resolved closed monitors (all outputs claimed past
            // ANTI_REORG_DELAY) so the closed-monitor count drops instead of
            // lingering forever. v223 (S39): UNGATED from reconcile_done —
            // is_fully_resolved() demands empty claimables + funding spend
            // seen + LDK's 4032-block threshold, all monitor-internal facts,
            // so the call is safe regardless of walk completeness. Gating it
            // also delayed the latch of balances_empty_height (the four-week
            // clock STARTS at the first post-resolution archive attempt), so
            // walk starvation stacked ON TOP of the threshold. `due` keeps
            // the cadence cheap. Pre-maturity closes are NOT fully resolved,
            // so this can't archive funds still owed to us.
            if due {
                if let Some(cm) = self.chain_monitor.as_ref() {
                    cm.archive_fully_resolved_channel_monitors();
                }
            }

            if due
                && self
                    .funding_reconcile_inflight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                self.walk_last_tick.store(tick_count, Ordering::Relaxed);
                match (self.channel_manager.as_ref(), self.chain_monitor.as_ref()) {
                    (Some(cm_ref), Some(chain_monitor_ref)) => {
                        let cm_clone = cm_ref.clone();
                        let chain_monitor_clone = chain_monitor_ref.clone();
                        let chain_coordinator_clone = self.chain_coordinator.clone();
                        let independent_clone = self.independent.clone();
                        let sightings_clone = self.funding_spend_sightings.clone();
                        let storage_clone = self.storage.clone();
                        let done_flag = self.funding_reconcile_done.clone();
                        let inflight_flag = self.funding_reconcile_inflight.clone();
                        let failures_flag = self.funding_reconcile_failures.clone();
                        let walk_seq_flag = self.walk_seq.clone();
                        crate::perf::spawn("background_tick#6", async move {
                            let complete = check_funding_outpoints_for_spends(
                                cm_clone,
                                chain_monitor_clone,
                                chain_coordinator_clone,
                                independent_clone,
                                sightings_clone,
                                storage_clone,
                            )
                            .await;
                            if complete {
                                done_flag.store(true, Ordering::Relaxed);
                                failures_flag.store(0, Ordering::Relaxed);
                            } else {
                                failures_flag.fetch_add(1, Ordering::Relaxed);
                            }
                            walk_seq_flag.fetch_add(1, Ordering::Relaxed);
                            inflight_flag.store(false, Ordering::Relaxed);
                        });
                    }
                    _ => {
                        // cm/chain_monitor not ready yet — release the guard so a
                        // later tick can retry.
                        self.funding_reconcile_inflight.store(false, Ordering::Relaxed);
                        log::debug!(
                            "[funding_spend_check] cm/chain_monitor not yet initialized at tick {tick_count} -- skipping"
                        );
                    }
                }
            }
        }


        // Build #4 (open-broadcast regression): the sweeper's regeneration
        // property, ported to opens — rebroadcast-until-seen for pending
        // ChannelOpen txs, plus release of dead pre-fix records. Network I/O
        // runs off-lock in a spawned task.
        // v186 (S27, alert-family fix 2): LIVE FUNDING-CONFIRMATION HEAL.
        // The cooperative bridge is the only live funding-conf feed; when
        // any link drops, a pending channel sits not-ready until a reload
        // replays cold-start's independent reconcile. This block IS that
        // reconcile, live: for channels LDK reports not-ready, probe the
        // quorum's merkle-proof (confirmed?, height, REAL pos — SCID needs
        // it, Step 3.6). Raw tx from the v166 PendingTx record, quorum
        // fallback. Coordinator ingest is idempotent; bridge stays
        // primary; no-op when nothing is pending. Sweeper handle None
        // (funding confs don't concern it). CM persistence rides the next
        // event-driven persist; a pre-persist reload just replays today's
        // cold-start heal.
        // v189 (S29): STALE-INTENT SWEEP — with ZERO channels, an
        // LDK-'pending' outbound is unresolvable by definition; abandon it
        // so the UI's ghost rows die at the root instead of on a timer.
        // (The with-channels >4h case is root-killed by the frontend via
        // abandon_payment_by_id at retirement.)
        // v192 (S29): CANCELLED-OPEN SWEEP — DP ruling on vocabulary:
        // "cancelled — funds never left." A channel with zero
        // confirmations that never became ready, whose funding txid is
        // tracked by NOTHING on-chain (absent from confirmed history AND
        // pending records), is a dead attempt: real fresh opens always
        // hold a pending record, confirmed ones live in history, and
        // zero-conf JIT channels are ready immediately. Discard without
        // broadcasting — the funding never existed, so there is nothing
        // on-chain to close, no timelock, no sweep.
        // v277 (S48, DP 2026-09-22 23:37 — "fix the proof, don't delete the janitor"): the sweep
        // keeps its job (a zombie open's value would otherwise sit on the Lightning face for
        // 2016 blocks) and loses its false premise. v257's "not in the pending list ⇒ never on
        // chain" abandoned a REAL funded channel on 2026-09-22: the scanner had confirmed the
        // funding (the record left the pending list) tens of seconds before the LSP's node
        // reported the block, LDK still counted zero, and the channel was thrown away without a
        // close. The proof now lives in crate::cancelled_open — the confirmed history is read
        // again, the chain-server quorum must say DEFINITIVELY that it has never seen the tx
        // (a 404, not a failure), and it must have looked that way at every check for two hours;
        // the clock is persisted so a reload does not restart it. The LSP's open-intent records
        // play no part here (DP's note): only the wallet's own books, LDK and the quorum.
        #[cfg(target_arch = "wasm32")]
        if tick_count % 30 == 29 {
            if let Some(cm) = self.channel_manager.clone() {
                let storage = self.storage.clone();
                let indep = self.independent.clone();
                let pending: std::collections::HashSet<String> =
                    crate::tier2_wallet::load_pending(&*storage).iter().map(|p| p.txid.clone()).collect();
                let history: std::collections::HashSet<String> = crate::tier2_wallet::load_view(&*storage)
                    .map(|v| crate::tier2_wallet::derive_history(&v).into_iter().map(|h| h.txid).collect())
                    .unwrap_or_default();
                let mut candidates: Vec<(lightning::ln::types::ChannelId, bitcoin::secp256k1::PublicKey, String)> = Vec::new();
                // v363 (wallet trusts LSP — crate::jit_funding §6.3/§6.4): INBOUND zero-conf channels whose funding
                // the wallet's books do not know. THE PROVIDER IS ASKED (GET /v1/jit-funding/status — adapter 0.124.0+;
                // an older adapter answers nothing and nothing happens), never the mempools: a 1 sat/vB funding can be
                // evicted from every server's mempool for hours while it exists — the v277 lesson, "fix the proof".
                // (a) the AUDIT: nothing owned, no HTLC, and the provider says ABANDONED — the message never came (the
                //     wallet was away): the same drop as the message's, under the same rule, at once;
                // (b) the WATCH: sats owned — the provider says it is still HOLDING the funding 30 min after the claim, or
                //     says ABANDONED about a channel this wallet owns sats in — said out loud (tape + the page's health
                //     row); nothing is dropped. A funding the quorum has not seen gets a soft note only.
                let mut inbound: Vec<(lightning::ln::types::ChannelId, bitcoin::secp256k1::PublicKey, String, u32, crate::jit_funding::ChannelView)> = Vec::new();
                for c in cm.list_channels() {
                    if !c.is_outbound && c.is_channel_ready && c.confirmations_required == Some(0) && c.confirmations.unwrap_or(0) == 0 {
                        if let Some(f) = c.funding_txo {
                            let view = self.jit_channel_view(&c, &pending, &history);
                            if !view.funding_known_to_books {
                                inbound.push((c.channel_id, c.counterparty.node_id, f.txid.to_string(), f.index as u32, view));
                            }
                        }
                        continue;
                    }
                    // v193 (S29) — DP ruling "harden for outbound now": the untracked-test only
                    // proves death for spends WE authored; inbound is outside the sweep's
                    // jurisdiction. A channel with no funding yet is LDK's own timer's business.
                    if !c.is_outbound || c.is_channel_ready || c.confirmations.unwrap_or(0) > 0 {
                        continue;
                    }
                    if let Some(f) = c.funding_txo {
                        candidates.push((c.channel_id, c.counterparty.node_id, f.txid.to_string()));
                    }
                }
                let audit_drops = self.jit_audit_drops.clone();   // v364: decisions only; the tick carries them out on a fresh view
                let provider = self.active_lsp.as_ref().and_then(|l| match (&l.info.route_endpoint, &l.info.route_macaroon) {
                    (Some(e), Some(m)) => Some((e.trim_end_matches('/').to_string(), m.clone())),
                    _ => None,
                });
                // v364 (the review, finding 6): the active provider is asked about ITS channels only — its answer rules
                // over no other provider's channel
                let active_lsp_hex = self.active_lsp.as_ref().map(|l| l.info.pubkey.to_lowercase());
                // v394 (the balance transfer): a channel opened by the provider this wallet is moving to is asked about AT
                // THAT PROVIDER — each provider is still asked about its own channels only
                let move_provider = self.move_target_live().and_then(|t| match (&t.info.route_endpoint, &t.info.route_macaroon) {
                    (Some(e), Some(m)) => Some((t.info.pubkey.to_lowercase(), e.trim_end_matches('/').to_string(), m.clone())),
                    _ => None,
                });
                let our_pubkey_hex = hex::encode(cm.get_our_node_id().serialize());
                crate::perf::spawn("background_tick#7", async move {
                    use crate::cancelled_open::{load_dead_map, save_dead_map, verdict, Verdict, ABANDON_MESSAGE};
                    let mut map = load_dead_map(&*storage);
                    let now = crate::tier2_wallet::now_ms();
                    let mut changed = false;
                    let live: std::collections::HashSet<String> = candidates.iter().map(|c| c.2.clone()).chain(inbound.iter().map(|c| c.2.clone())).collect();
                    let before = map.len();
                    map.retain(|k, _| live.contains(k));   // a channel that left the list takes its clock with it
                    if map.len() != before { changed = true; }
                    // v363: the inbound channels — the audit and the watch (the provider is asked; the quorum only notes)
                    let mut unpublished_sats: u64 = 0; let mut unpublished_n: u64 = 0; let mut unpublished_since: u64 = 0;
                    for (chan_id, peer, ftx, vout, view) in inbound {
                        let short = &ftx[..16.min(ftx.len())];
                        let op_key = crate::jit_funding::outpoint_key(&ftx, vout);
                        let peer_hex = hex::encode(peer.serialize()).to_lowercase();
                        let peer_is_active_lsp = active_lsp_hex.as_deref() == Some(peer_hex.as_str());
                        let status = match (&provider, peer_is_active_lsp, &move_provider) {
                            (Some((endpoint, mac)), true, _) => crate::jit_funding::fetch_funding_status(endpoint, mac, &our_pubkey_hex, &op_key).await,
                            (_, false, Some((mpk, endpoint, mac))) if *mpk == peer_hex => crate::jit_funding::fetch_funding_status(endpoint, mac, &our_pubkey_hex, &op_key).await,   // v394
                            _ => None,
                        };
                        let nothing_owned = crate::jit_funding::refuse_reason_channel(&view).is_none();
                        match status.as_deref() {
                            // the provider's record says the channel will never be funded: abandoned by it, cancelled (its open
                            // never completed on its side), or lost (orphan — LND no longer has it)
                            Some("abandoned") | Some("cancelled") | Some("orphan") if nothing_owned => {
                                log::warn!("[jit-trust] AUDIT: the provider's record for channel {} (funding {short}…) says {} and this wallet owns nothing in it, no payment pending — the message never came (this wallet was away); the drop is queued for the next tick, which judges the channel again as it stands then", hex::encode(chan_id.0), status.as_deref().unwrap_or("?"));
                                if let Ok(mut q) = audit_drops.lock() { if !q.iter().any(|(id, _, _)| *id == chan_id) { q.push((chan_id, peer, op_key.clone())); } }
                                map.remove(&ftx); changed = true;
                                continue;
                            }
                            Some("abandoned") | Some("cancelled") | Some("orphan") => {
                                // the provider's record says the funding will never be published, yet this wallet OWNS SATS in the
                                // channel — it cannot take them back off-chain, and the funding it never published is its loss;
                                // this wallet keeps every record
                                unpublished_sats += view.our_claimable_sats; unpublished_n += 1;
                                let t0 = match map.get(&ftx) { Some(t) => *t, None => { map.insert(ftx.clone(), now); changed = true; now } };
                                if unpublished_since == 0 || t0 < unpublished_since { unpublished_since = t0; }
                                log::error!("[jit-trust] THE WATCH: the provider's record says channel {} (funding {short}…) is {} while this wallet owns {} sats in it — the funding was never published; this wallet keeps the channel and its records (the provider owes it)", hex::encode(chan_id.0), status.as_deref().unwrap_or("?"), view.our_claimable_sats);
                            }
                            Some("held") | Some("paid") | Some("funded") if crate::jit_funding::watch_applies(&view) => {
                                let t0 = match map.get(&ftx) { Some(t) => *t, None => { map.insert(ftx.clone(), now); changed = true; now } };
                                let age = now.saturating_sub(t0);
                                if age >= crate::jit_funding::WATCH_FLOOR_MS {
                                    unpublished_sats += view.our_claimable_sats; unpublished_n += 1;
                                    if unpublished_since == 0 || t0 < unpublished_since { unpublished_since = t0; }
                                    log::warn!("[jit-trust] THE WATCH: this wallet owns {} sats in channel {} and the provider says it is still holding the funding transaction ({short}…) {} min after the claim — it has not published it", view.our_claimable_sats, hex::encode(chan_id.0), age / 60_000);
                                }
                            }
                            Some("published") | Some("confirmed") => { if map.remove(&ftx).is_some() { changed = true; } }
                            _ => {
                                // the provider has no record (an older adapter, a channel opened the old way, or unreachable):
                                // only a soft note when the chain servers have not seen the funding either — never a drop
                                if crate::jit_funding::watch_applies(&view) {
                                    if let Some(false) = indep.tx_known(&ftx).await {
                                        let t0 = match map.get(&ftx) { Some(t) => *t, None => { map.insert(ftx.clone(), now); changed = true; now } };
                                        let age = now.saturating_sub(t0);
                                        if age >= crate::jit_funding::WATCH_FLOOR_MS && age / 1000 % 600 < 30 {
                                            log::warn!("[jit-trust] note: none of the chain servers this wallet asks has seen the funding {short}… of channel {} ({} sats owned) for {} min — a low-fee funding can leave their mempools; the provider has no record to ask", hex::encode(chan_id.0), view.our_claimable_sats, age / 60_000);
                                        }
                                    } else if map.remove(&ftx).is_some() { changed = true; }
                                }
                            }
                        }
                    }
                    JIT_UNPUBLISHED_SATS.store(unpublished_sats, std::sync::atomic::Ordering::Relaxed);
                    JIT_UNPUBLISHED_CHANNELS.store(unpublished_n, std::sync::atomic::Ordering::Relaxed);
                    JIT_UNPUBLISHED_SINCE_MS.store(unpublished_since, std::sync::atomic::Ordering::Relaxed);
                    for (chan_id, peer, ftx) in candidates {
                        let in_pending = pending.contains(&ftx);
                        let in_history = history.contains(&ftx);
                        let quorum_knows = if in_pending || in_history { Some(true) } else { indep.tx_known(&ftx).await };
                        let short = &ftx[..16.min(ftx.len())];
                        match verdict(in_pending, in_history, quorum_knows, map.get(&ftx).copied(), now) {
                            Verdict::Alive => {
                                if map.remove(&ftx).is_some() { changed = true; log::info!("[CONFLICT-AUDIT] funding {short}… is known again — the clock is cleared"); }
                            }
                            Verdict::Unknown => {}
                            Verdict::Watching => {
                                if !map.contains_key(&ftx) {
                                    map.insert(ftx.clone(), now); changed = true;
                                    log::warn!("[CONFLICT-AUDIT] funding {short}… unknown to the books and the quorum — watching; discarded only if still unknown after two hours");
                                }
                            }
                            Verdict::Dead => {
                                log::warn!("[CONFLICT-AUDIT] cancelled unfunded open {short}… — unknown to the books and the quorum for two hours; funding never reached the chain; funds never left");
                                let _ = cm.force_close_without_broadcasting_txn(&chan_id, &peer, ABANDON_MESSAGE.to_string());
                                map.remove(&ftx); changed = true;
                            }
                        }
                    }
                    if changed { save_dead_map(&*storage, &map); }
                });
            }
        }

        #[cfg(target_arch = "wasm32")]
        if tick_count % 30 == 23 {
            if let Some(cm) = self.channel_manager.as_ref() {
                if cm.list_channels().is_empty() {
                    use lightning::ln::channelmanager::RecentPaymentDetails as RPD;
                    for p in cm.list_recent_payments() {
                        if let RPD::Pending { payment_id, payment_hash, .. } = p {
                            log::info!(
                                "[stale-intent] zero-channel abandon {} (hash {})",
                                hex::encode(payment_id.0),
                                hex::encode(payment_hash.0)
                            );
                            cm.abandon_payment(payment_id);
                        }
                    }
                }
            }
        }

        #[cfg(target_arch = "wasm32")]
        if tick_count % 30 == 17 {
            if let (Some(chain_monitor), Some(cm_arc)) =
                (self.chain_monitor.clone(), self.channel_manager.clone())
            {
                let pending_fundings: Vec<String> = cm_arc
                    .list_channels()
                    .iter()
                    .filter(|c| !c.is_channel_ready)
                    .filter_map(|c| c.funding_txo.map(|o| o.txid.to_string()))
                    .collect();
                if !pending_fundings.is_empty() {
                    let indep = self.independent.clone();
                    let storage = self.storage.clone();
                    let coordinator = self.chain_coordinator.clone();
                    crate::perf::spawn("background_tick#8", async move {
                        for txid_str in pending_fundings.into_iter().take(4) {
                            let (height, pos) = match indep.fetch_tx_merkle_pos(&txid_str).await {
                                Ok(v) => v,
                                Err(_) => continue, // unconfirmed / quorum down — retry next round
                            };
                            let parsed_txid: bitcoin::Txid = match txid_str.parse() {
                                Ok(t) => t,
                                Err(_) => continue,
                            };
                            let raw_tx: Vec<u8> = {
                                let from_record = crate::tier2_wallet::load_pending(&*storage)
                                    .into_iter()
                                    .find(|p| p.txid == txid_str)
                                    .and_then(|p| p.raw_tx_hex)
                                    .and_then(|h| hex::decode(h).ok());
                                match from_record {
                                    Some(b) => b,
                                    None => match indep.fetch_tx_hex(&txid_str).await {
                                        Ok(b) => b,
                                        Err(_) => continue,
                                    },
                                }
                            };
                            let merkle_root = TxMerkleNode::from_byte_array(parsed_txid.to_byte_array());
                            let heal_header = Header {
                                version: BlockVersion::TWO,
                                prev_blockhash: BlockHash::all_zeros(),
                                merkle_root,
                                time: 0,
                                bits: CompactTarget::from_consensus(0x207fffff),
                                nonce: 0,
                            };
                            let action = {
                                let mut coord = match coordinator.lock() {
                                    Ok(c) => c,
                                    Err(_) => continue,
                                };
                                coord.ingest_independent_confirmation(
                                    crate::chain_coordinator::IndependentConfirmation {
                                        txid: parsed_txid,
                                        height,
                                        block_hash: heal_header.block_hash(),
                                        tx_index: pos,
                                        raw_tx,
                                        block_header: heal_header,
                                        reason: format!(
                                            "live funding heal: bridge FundingTxConfirmed missing for {} (merkle pos {})",
                                            txid_str, pos
                                        ),
                                        // v401 (S73): a funding. Above the library's newest block it waits (the
                                        // coordinator's rule); this heal comes round again every 30 ticks.
                                        opens_channel: true,
                                        library_best: Some(cm_arc.current_best_block().height),
                                    },
                                )
                            };
                            if action.is_none() {
                                log::info!(
                                    "[funding_heal] pending funding {} at height {} pos {} -- not handed over now (already on record, or above the library's newest block {})",
                                    txid_str, height, pos, cm_arc.current_best_block().height
                                );
                                continue;
                            }
                            log::info!(
                                "[funding_heal] independent confirmation for pending funding {} at height {} pos {} — routing to LDK",
                                txid_str, height, pos
                            );
                            action.apply(&*chain_monitor, &*cm_arc, None);
                        }
                    });
                }
            }
        }

        // v185: OPEN-AUDIT is wasm-only (spawn_local + quorum fetch); the
        // native test lane resurrected by CI exposed it as an un-gated
        // E0433. Gated, not rewritten — behavior on wasm32 is unchanged.
        // S45: cooperative-close hold maintenance — confirm, keep, rebroadcast,
        // or release (ceiling / eviction → the wallet broadcasts the commitment).
        #[cfg(target_arch = "wasm32")]
        if tick_count % 30 == 19 {
            let storage = self.storage.clone();
            let indep = self.independent.clone();
            let bc = self.broadcaster.clone();
            let fee = self.fee_estimator.clone();
            let cm = self.chain_monitor.clone();
            let tip = self.chain_coordinator.lock().map(|c| c.tip_height()).unwrap_or(0);
            let root_key = self.root_key.clone();
            let network = self.network;
            let counter = self.signer_provider.peek_counter().unwrap_or(0);
            crate::perf::spawn("background_tick#9", async move {
                coop_hold_maintain(storage, indep, bc, fee, cm, tip, root_key, network, counter).await;
            });
        }
        // v416 (F2): the watch of the stopped moves' old channels — the provider's close is seen, or after the set time
        // the wallet publishes its own transaction (move_stop_maintain)
        #[cfg(target_arch = "wasm32")]
        if tick_count % 30 == 11 {
            use std::sync::atomic::Ordering as O;
            let began = match MOVE_STOP_SESSION_BEGAN.load(O::Relaxed) { 0 => { let n = current_time_secs(); MOVE_STOP_SESSION_BEGAN.store(n, O::Relaxed); n } b => b };
            if !crate::move_close::load_stops(&*self.storage).is_empty() && !MOVE_STOP_BUSY.swap(true, O::Relaxed) {
                let storage = self.storage.clone();
                let indep = self.independent.clone();
                let bc = self.broadcaster.clone();
                let fee = self.fee_estimator.clone();
                let cm = self.chain_monitor.clone();
                crate::perf::spawn("background_tick#11", async move {
                    move_stop_maintain(storage, indep, bc, fee, cm, began).await;
                    MOVE_STOP_BUSY.store(false, O::Relaxed);
                });
            }
        }
        #[cfg(target_arch = "wasm32")]
        if tick_count % 30 == 7 {
            let storage = self.storage.clone();
            let indep = self.independent.clone();
            let bc = self.broadcaster.clone();
            let live_funding_txids: Vec<String> = self
                .channel_manager
                .as_ref()
                .map(|cm| cm.list_channels().iter()
                    .filter_map(|c| c.funding_txo.map(|o| o.txid.to_string()))
                    .collect())
                .unwrap_or_default();
            crate::perf::spawn("background_tick#10", async move {
                let pending = crate::tier2_wallet::load_pending(&*storage);
                let now = crate::tier2_wallet::now_ms();
                for p in pending.iter().filter(|p| {
                    matches!(p.kind, crate::tier2_wallet::TxKind::ChannelOpen)
                        && !p.broadcast_seen
                }) {
                    let age_s = now.saturating_sub(p.created_at_ms) / 1000;
                    if age_s < 60 {
                        continue;
                    }
                    let short = &p.txid[..16.min(p.txid.len())];
                    if indep.fetch_tx(&p.txid).await.is_ok() {
                        log::info!("[OPEN-AUDIT] funding {short}… visible to the quorum — marking seen");
                        let _ = crate::tier2_wallet::mark_broadcast_seen(&*storage, &p.txid);
                        continue;
                    }
                    if let Some(hex_raw) = &p.raw_tx_hex {
                        if let Ok(bytes) = hex::decode(hex_raw) {
                            if let Ok(tx) = bitcoin::consensus::encode::deserialize::<bitcoin::Transaction>(&bytes) {
                                log::warn!("[OPEN-AUDIT] funding {short}… unseen after {age_s}s — rebroadcasting");
                                bc.broadcast_transactions(&[&tx]);
                                continue;
                            }
                        }
                    }
                    // Pre-fix record (no bytes): once its channel is gone and
                    // it has aged out, release the reservation it holds.
                    if age_s > 3600 && !live_funding_txids.contains(&p.txid) {
                        log::warn!("[OPEN-AUDIT] dead open {short}… (no bytes, no channel, {age_s}s) — releasing reserved inputs");
                        let _ = crate::tier2_wallet::remove_pending_by_txid(&*storage, &p.txid);
                    }
                }
            });
        }

        // Persist ChannelManager after any event fires, whenever a monitor
        // write flagged it dirty (S21 item 2 — the manager on disk must never
        // trail a commitment across a force-quit), and every 10s as a safety
        // net. ChannelMonitors persist on every update via the
        // chainmonitor::Persist trait.
        let cm_dirty = self.manager_dirty.swap(false, Ordering::Relaxed);
        if event_seen.load(Ordering::Relaxed) || cm_dirty || tick_count % 10 == 0 {
            match self.persist_channel_manager() {
                Ok(()) => self.pool_channels_mark_saved(),   // Phase 1b (§6.3.3): a signed pool channel is saved once the manager is written
                Err(e) => {
                    log::warn!("ChannelManager persist failed: {e}");
                    if cm_dirty {
                        // Don't drop dirtiness on a failed write.
                        self.manager_dirty.store(true, Ordering::Relaxed);
                    }
                }
            }
        }

        Ok(())
    }

    /// Access the currently active LSP, if any.
    pub fn active_lsp(&self) -> Option<&ActiveLsp> {
        self.active_lsp.as_ref()
    }

    /// v352 (S63): the node key's signer, for proofs made outside the wallet lock (lnurlp_auth).
    pub fn keys_manager_arc(&self) -> Arc<KeysManager> {
        self.keys_manager.clone()
    }

    /// Access the Worker URL from config (used for HTTP calls that go through the proxy).
    pub fn worker_url(&self) -> &str {
        &self.config.worker_url
    }

    /// List currently connected peers by hex pubkey.
    /// v249: LDK's current best-block height (what outgoing HTLC expiries are built from).
    pub fn ldk_best_block_height(&self) -> Option<u32> {
        self.channel_manager.as_ref().map(|cm| cm.current_best_block().height)
    }

    pub fn list_peers(&self) -> LijResult<Vec<String>> {
        let pm = self.peer_manager()?;
        Ok(pm.list_peers()
            .into_iter()
            .map(|p| hex::encode(p.counterparty_node_id.serialize()))
            .collect())
    }

    // ── Phase 1b (Mix, v0.10 §6.2 — S58 step 11b): channels a pool's exit funds ────────────────────────────────────

    /// §6.2.1: open a channel of exactly `amount_sats` with the active provider, to be funded by a Mix pool's exit —
    /// static remote key, no anchors, private, as every wallet-opened channel (Terminus pin); the UCID carries the
    /// pool bit and a fresh nonce (a new channel per attempt, §6.3.5). Answers the nonce; the funding script comes with
    /// FundingGenerationReady (`pool_channel_json`).
    pub fn open_pool_channel(&self, amount_sats: u64) -> LijResult<u32> {
        let lsp = self.active_lsp().ok_or_else(|| LijError::Lsp("No active LSP — select one first".into()))?;
        let pubkey = lsp.info.pubkey.clone();
        self.open_outside_funded_channel(&pubkey, amount_sats, 0)
    }

    /// v397: the opening itself, for any connected peer — the provider in use (a Mix pool's exit funds the channel) or
    /// the provider the wallet moves to by way 2 (the old channel's closing transaction funds it; `extra_bits` then
    /// carries UCID_MOVE_FUNDED_BIT). The same channel in every other respect.
    fn open_outside_funded_channel(&self, peer_pubkey_hex: &str, amount_sats: u64, extra_bits: u128) -> LijResult<u32> {
        let nonce = self.open_outside_funded_channel_inner(peer_pubkey_hex, amount_sats, extra_bits)?;
        if extra_bits & UCID_MOVE_FUNDED_BIT != 0 { MOVE_NONCE_THIS_RUN.store(nonce, std::sync::atomic::Ordering::Relaxed); }
        Ok(nonce)
    }

    fn open_outside_funded_channel_inner(&self, peer_pubkey_hex: &str, amount_sats: u64, extra_bits: u128) -> LijResult<u32> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static POOL_NONCE: AtomicU32 = AtomicU32::new(1);
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let lsp_pubkey = <bitcoin::secp256k1::PublicKey as std::str::FromStr>::from_str(peer_pubkey_hex)
            .map_err(|e| LijError::Lsp(format!("bad LSP pubkey {peer_pubkey_hex}: {e}")))?;
        let connected = self.list_peers()?.iter().any(|p| p.eq_ignore_ascii_case(peer_pubkey_hex));
        if !connected {
            return Err(LijError::Node("not connected to the provider — the channel cannot be opened".into()));
        }
        let nonce = POOL_NONCE.fetch_add(1, Ordering::Relaxed);
        let user_channel_id: u128 = crate::signer::UCID_TERMINUS_PIN_BIT | UCID_POOL_FUNDED_BIT | extra_bits | ((nonce as u128) << 32);
        let mut config = UserConfig::default();
        config.channel_handshake_config.minimum_depth = 1;
        config.channel_handshake_config.commit_upfront_shutdown_pubkey = false;   // v395: as in the restore path (this is the open a pool pays for — Mix, From → Channel)
        config.channel_config.force_close_avoidance_max_fee_satoshis = COOP_CLOSE_MAX_FEE_OVERAGE_SAT;
        config.channel_config.max_dust_htlc_exposure = lightning::util::config::MaxDustHTLCExposure::FeeRateMultiplier(DUST_EXPOSURE_FEERATE_MULTIPLIER);   // v391: the cap on small payments in flight (new channels; open ones in apply_dust_cap_to_open_channels)
        config.channel_handshake_config.their_channel_reserve_proportional_millionths = LSP_RESERVE_PPM.load(std::sync::atomic::Ordering::Relaxed);
        config.channel_handshake_config.max_inbound_htlc_value_in_flight_percent_of_channel = 100;
        config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = false;   // §6.4: no anchor
        config.channel_handshake_config.negotiate_scid_privacy = true;
        config.channel_handshake_config.announce_for_forwarding = false;
        let temp = cm.create_channel(lsp_pubkey, amount_sats, 0, user_channel_id, None, Some(config))
            .map_err(|e| LijError::Node(format!("the channel for the pool could not be opened: {e:?}")))?;
        if let Ok(mut m) = self.pool_channels.lock() {
            m.insert(nonce, PoolChannel { nonce, value_sats: amount_sats, channel_id: hex::encode(temp.0), ..Default::default() });
        }
        log::info!("[mix] pool channel #{nonce} opening with the provider: {} sats, temp {:?}", amount_sats, temp);
        Ok(nonce)
    }

    /// The attempt's view of a pool channel (PoolChannel as JSON), or "null".
    pub fn pool_channel_json(&self, nonce: u32) -> String {
        self.pool_channels.lock().ok().and_then(|m| m.get(&nonce).cloned()).and_then(|pc| serde_json::to_string(&pc).ok()).unwrap_or_else(|| "null".into())
    }

    /// §6.2.2: the pool machine checked the exit that pays this channel (its script, the size, the output) — hand LDK
    /// that outpoint. LDK then sends funding_created; the provider's signature comes back as FundingTxBroadcastSafe.
    pub fn fund_pool_channel(&self, nonce: u32, txid: &str, vout: u32) -> LijResult<()> {
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let (temp_hex, value) = {
            let m = self.pool_channels.lock().map_err(|_| LijError::Node("pool channels".into()))?;
            let pc = m.get(&nonce).ok_or_else(|| LijError::Node(format!("no pool channel #{nonce} on this page")))?;
            if pc.script.is_none() { return Err(LijError::Node("the channel's funding script is not ready yet".into())); }
            if pc.funding.is_some() { return Ok(()); }   // handed already
            (pc.channel_id.clone(), pc.value_sats)
        };
        let temp = parse_channel_id_hex(&temp_hex)?;
        let txid_p: bitcoin::Txid = txid.parse().map_err(|_| LijError::InvalidArgument("the exit's txid".into()))?;
        let counterparty = cm.list_channels().into_iter().find(|c| c.channel_id == temp).map(|c| c.counterparty.node_id)
            .ok_or_else(|| LijError::Node("the pool channel is no longer open on this wallet".into()))?;
        cm.unsafe_manual_funding_transaction_generated(temp, counterparty, lightning::chain::transaction::OutPoint { txid: txid_p, index: vout as u16 })
            .map_err(|e| LijError::Node(format!("LDK refused the pool's funding outpoint: {e:?}")))?;
        if let Ok(mut m) = self.pool_channels.lock() { if let Some(pc) = m.get_mut(&nonce) { pc.funding = Some((txid.to_string(), vout)); } }
        log::info!("[mix] pool channel #{nonce}: the exit {txid}:{vout} ({value} sats) handed to LDK as the funding");
        Ok(())
    }

    /// After the manager is written: every signed pool channel is saved (§6.3.3).
    fn pool_channels_mark_saved(&self) {
        if let Ok(mut m) = self.pool_channels.lock() {
            for pc in m.values_mut() { if pc.signed && !pc.saved { pc.saved = true; log::info!("[mix] pool channel #{}: saved with the provider's signature", pc.nonce); } }
        }
    }

    /// §6.2.4: a stop before the coin signature — the half-open channel is dropped (closed without broadcasting;
    /// nothing moved; LDK tells the provider). Answers whether a channel was there to drop.
    pub fn drop_pool_channel(&self, nonce: u32, why: &str) -> LijResult<bool> {
        let id_hex = match self.pool_channels.lock().ok().and_then(|m| m.get(&nonce).map(|pc| pc.channel_id.clone())) { Some(h) => h, None => return Ok(false) };
        let dropped = self.drop_pool_channel_by_id(&id_hex, why)?;
        if let Ok(mut m) = self.pool_channels.lock() { if let Some(pc) = m.get_mut(&nonce) { pc.closed = Some(why.to_string()); } }
        Ok(dropped)
    }

    /// §6.3.4: a pool channel whose funding can never reach the chain (a stop before the signature; the coin spent
    /// elsewhere, 6 deep — records::duty) is closed without broadcasting. A channel that is already open is never
    /// touched here (false).
    pub fn drop_pool_channel_by_id(&self, channel_id_hex: &str, why: &str) -> LijResult<bool> {
        let channel_id = parse_channel_id_hex(channel_id_hex)?;
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let Some(c) = cm.list_channels().into_iter().find(|c| c.channel_id == channel_id) else { return Ok(false) };
        if c.user_channel_id & UCID_POOL_FUNDED_BIT == 0 { return Err(LijError::Node("not a pool channel".into())); }
        if c.is_channel_ready || c.confirmations.unwrap_or(0) > 0 { return Ok(false); }
        if let Ok(mut d) = self.pool_drops.lock() { d.insert(channel_id); }
        // v416 (F5, DP 2026-12-12: "one never-funded list for JIT, Mix and Way 2, carried in the kit"): a pool channel
        // whose funding output is already named (a monitor may be written) goes on the list JIT keeps, so its monitor
        // leaves the kit, the balances and the sweeps and is archived at the next start. Until v415 such a channel
        // stayed in every Black start kit: nothing on the chain can show a funding that never existed as spent. Every
        // caller of this function holds the proof that the funding can never reach the chain (this phone never signed
        // the transaction; or its coin went elsewhere, six blocks deep). A channel with no funding output named has no
        // monitor: dropped as before.
        if let Some(txo) = c.funding_txo {
            let op_key = crate::jit_funding::outpoint_key(&txo.txid.to_string(), txo.index as u32);
            return self.pool_drop_never_funded(&channel_id, &c.counterparty.node_id, &op_key, why);
        }
        cm.force_close_without_broadcasting_txn(&channel_id, &c.counterparty.node_id, format!("LiJ: pool channel dropped ({why})"))
            .map_err(|e| LijError::Node(format!("the pool channel could not be dropped: {e:?}")))?;
        log::info!("[mix] pool channel {channel_id_hex} dropped: {why}");
        Ok(true)
    }

    /// v416 (F5): the drop of a pool channel (Mix, or the new channel of a move) whose funding output is named — the
    /// steps of `jit_drop_never_funded`, in the same order: the list's entry FIRST, then the close without publishing,
    /// then the manager saved without the channel, and only then the entry marked `closed` (the state in which its
    /// monitor is hidden and may be archived at a start). A close that fails takes the entry off again and is an
    /// error, as before v416.
    fn pool_drop_never_funded(&self, channel_id: &ChannelId, counterparty: &bitcoin::secp256k1::PublicKey, op_key: &str, why: &str) -> LijResult<bool> {
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let channel_id_hex = hex::encode(channel_id.0);
        {
            let mut m = self.never_funded.lock().map_err(|_| LijError::Node("the never-funded list could not be read".into()))?;
            m.insert(op_key.to_string(), crate::jit_funding::NeverFunded {
                channel_id: channel_id_hex.clone(),
                counterparty: hex::encode(counterparty.serialize()),
                at_ms: current_time_secs() * 1000,
                how: "pool".to_string(),
                archived: false,
                closed: false,
            });
            crate::jit_funding::save_never_funded(&*self.storage, &m);
        }
        match cm.force_close_without_broadcasting_txn(channel_id, counterparty, format!("LiJ: pool channel dropped ({why})")) {
            Ok(()) => {
                let saved = self.persist_channel_manager();
                if let Ok(mut m) = self.never_funded.lock() {
                    if let Some(r) = m.get_mut(op_key) { r.closed = saved.is_ok(); }
                    crate::jit_funding::save_never_funded(&*self.storage, &m);
                }
                match saved {
                    Ok(()) => log::info!("[mix] pool channel {channel_id_hex} (funding {op_key}) dropped: {why} — on the never-funded list; the manager is saved without it; its monitor leaves the kit and is archived at the next start"),
                    Err(e) => log::error!("[mix] pool channel {channel_id_hex} (funding {op_key}) dropped ({why}) but the manager could not be saved ({e}) — the entry stays open; the next start reconciles it"),
                }
                Ok(true)
            }
            Err(e) => {
                if let Ok(mut m) = self.never_funded.lock() { m.remove(op_key); crate::jit_funding::save_never_funded(&*self.storage, &m); }
                Err(LijError::Node(format!("the pool channel could not be dropped: {e:?}")))
            }
        }
    }

    /// Open an outbound channel to the active LSP, funded from our on-chain
    /// (Tier-2) balance. Initiates the BOLT2 handshake via `create_channel`;
    /// the funding transaction is built + submitted asynchronously when LDK
    /// emits `FundingGenerationReady` (drained in `background_tick`).
    ///
    /// `fee_rate_sat_per_vb` is the on-chain fee rate for the funding tx; it is
    /// converted to sat/kw and carried to the funding step encoded in the low
    /// 32 bits of `user_channel_id` (the high bits hold a per-open nonce, so the
    /// id is always non-zero and never aliases the JIT inbound path, id = 0).
    ///
    /// Returns a small status JSON immediately. Requires an active LSP peer
    /// connection (the wallet maintains one for JIT).
    pub fn open_channel_to_lsp(
        &self,
        amount_sats: u64,
        fee_rate_sat_per_vb: f64,
    ) -> LijResult<String> {
        self.open_channel_to_lsp_with(amount_sats, fee_rate_sat_per_vb, None)
    }

    /// v282 (S50, coin control cut 3): the same open, funded from EXACTLY the chosen coins
    /// (`pins`); they are parked under this open's nonce until FundingGenerationReady.
    pub fn open_channel_to_lsp_with(
        &self,
        amount_sats: u64,
        fee_rate_sat_per_vb: f64,
        pins: Option<Vec<(String, u32)>>,
    ) -> LijResult<String> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static OPEN_NONCE: AtomicU32 = AtomicU32::new(1);

        let cm = self
            .channel_manager
            .as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let lsp = self
            .active_lsp()
            .ok_or_else(|| LijError::Lsp("No active LSP — select one first".into()))?;
        let lsp_pubkey =
            <bitcoin::secp256k1::PublicKey as std::str::FromStr>::from_str(&lsp.info.pubkey)
                .map_err(|e| LijError::Lsp(format!("bad LSP pubkey {}: {e}", lsp.info.pubkey)))?;

        // create_channel requires an active peer connection to the LSP.
        let connected = self
            .list_peers()?
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&lsp.info.pubkey));
        if !connected {
            return Err(LijError::Node(
                "not connected to the LSP peer yet — wait for the connection, then retry".into(),
            ));
        }

        // sat/vB -> sat/kw (1 vbyte = 4 weight units; sat/kw = sat/vB * 250).
        let fee_rate_sat_per_kw = ((fee_rate_sat_per_vb * 250.0).round() as u32).max(250);
        let nonce = OPEN_NONCE.fetch_add(1, Ordering::Relaxed) as u128;
        // Terminus v2 (Session 23, S5): this open proposes a no-anchors
        // commitment (below), so the channel qualifies for the m/84
        // payment_point pin — request it via the UCID high bit. Fee rate
        // stays in the low 32 bits (FundingGenerationReady reads them);
        // nonce in bits 32..96. Explicit-type negotiation is
        // take-it-or-leave-it, so a marked outbound channel can never
        // silently end up anchors.
        let user_channel_id: u128 = crate::signer::UCID_TERMINUS_PIN_BIT
            | (nonce << 32)
            | (fee_rate_sat_per_kw as u128);
        if let Some(p) = pins {
            // v282: the chosen coins wait for the event under this open's nonce
            crate::channel_open::park_pins(nonce as u32, p);
        }

        let mut config = UserConfig::default();
        config.channel_handshake_config.minimum_depth = 1;
        config.channel_handshake_config.commit_upfront_shutdown_pubkey = false;   // v395: as in the restore path (this is the open the wallet's own coins pay for)
        config.channel_config.force_close_avoidance_max_fee_satoshis = COOP_CLOSE_MAX_FEE_OVERAGE_SAT; // v41 coop-close fee ceiling
        config.channel_config.max_dust_htlc_exposure = lightning::util::config::MaxDustHTLCExposure::FeeRateMultiplier(DUST_EXPOSURE_FEERATE_MULTIPLIER);   // v391: the cap on small payments in flight (new channels; open ones in apply_dust_cap_to_open_channels)
        config.channel_handshake_config.their_channel_reserve_proportional_millionths = LSP_RESERVE_PPM.load(std::sync::atomic::Ordering::Relaxed); // v213 evil-LSP reserve dial
        // Accept a single inbound HTLC up to full channel value (LDK default is
        // 10%) so large LSPS1 receives over wallet-opened channels also work.
        config.channel_handshake_config.max_inbound_htlc_value_in_flight_percent_of_channel = 100;
        // Terminus v2 (Session 23, S5): wallet-initiated opens default to
        // NO-ANCHORS / static-remotekey — with the pinned payment_point,
        // an LSP force-close pays a plain m/84 P2WPKH any BIP84 wallet
        // reads. Anchors ("fee-boost insurance on emergency exits, never
        // money") becomes per-channel OPT-IN; its UX toggle ships in a
        // later page build. NODE-level anchors support (init features)
        // stays ON so inbound JIT keeps negotiating exactly as today
        // until the patched LND lands at the desk.
        config.channel_handshake_config.negotiate_anchors_zero_fee_htlc_tx = false;
        config.channel_handshake_config.negotiate_scid_privacy = true;
        // Private / non-routing: do not announce the channel to the gossip network.
        config.channel_handshake_config.announce_for_forwarding = false;

        cm.create_channel(lsp_pubkey, amount_sats, 0, user_channel_id, None, Some(config))
            .map(|chan_id| {
                log::info!(
                    "create_channel -> LSP ok: temp_chan={:?} value={amount_sats} sat fee={fee_rate_sat_per_kw} sat/kw",
                    chan_id
                );
                format!("{{\"status\":\"opening\",\"channel_value_sats\":{amount_sats}}}")
            })
            .map_err(|e| LijError::Node(format!("create_channel failed: {e:?}")))
    }

    // ── LSP ───────────────────────────────────────────────────────────────────

    /// v349: the Reach preference (lsp::clean_route_pref keeps it one of the three words). Set before any connect.
    pub fn set_route_pref(&mut self, pref: &str) {
        self.route_pref = crate::lsp::clean_route_pref(pref).to_string();
    }
    pub fn route_pref(&self) -> &str { &self.route_pref }
    /// v349: what the last connect decided about doors (None = nothing to say).
    pub fn route_note(&self) -> Option<&str> { self.route_note.as_deref() }

    pub async fn connect_lsp(&mut self, lsp: LspInfo) -> LijResult<()> {
        // v349 (S61, Step A): the door is chosen HERE, for every path that connects a provider (boot ladder, switch,
        // restore). A record whose doors the preference forbids is not connected and no call is made to it — the page
        // reads route_note and shows the provider as unreachable by the user's own setting.
        let lsp = match crate::lsp::pick_route(&lsp, &self.route_pref) {
            Some(applied) => {
                self.route_note = Some(format!("{} reached {} ({})", lsp.name, applied.reach.as_deref().unwrap_or("by its only door, reach not stated"), applied.endpoint));
                applied
            }
            None => {
                let note = format!("no door into {} is allowed by your Reach setting ({}): the provider is not connected and nothing was sent to it", lsp.name, self.route_pref);
                log::warn!("connect_lsp: {note}");
                self.route_note = Some(note.clone());
                return Err(LijError::Lsp(note));
            }
        };
        log::info!("Connecting to LSP: {} at {} (reach {})", lsp.name, lsp.endpoint, lsp.reach.as_deref().unwrap_or("?"));
        let client = LspClient::new(lsp.clone());
        if !client.health_check().await {
            return Err(LijError::Lsp(format!("LSP {} unreachable", lsp.name)));
        }
        // Parse LSP pubkey for cooperative chain-data subscribe.
        let lsp_pubkey_bytes = hex::decode(&lsp.pubkey)
            .map_err(|e| LijError::Lsp(format!("LSP pubkey hex decode: {e}")))?;
        let lsp_pubkey = bitcoin::secp256k1::PublicKey::from_slice(&lsp_pubkey_bytes)
            .map_err(|e| LijError::Lsp(format!("LSP pubkey parse: {e}")))?;
        // v394 (the balance transfer): the provider this wallet was moving to becomes the provider in use — the move's
        // record has done its work and goes
        if crate::move_target::is_target(crate::move_target::load(&*self.storage).as_ref(), &lsp.pubkey) {
            let _ = crate::move_target::clear(&*self.storage);
            log::info!("[move] {} is now the provider in use — the move's record is cleared", lsp.name);
        }
        self.active_lsp = Some(ActiveLsp { info: lsp, channel_ids: vec![] });
        let json = serde_json::to_vec(self.active_lsp.as_ref().unwrap())
            .map_err(|e| LijError::Storage(format!("LSP serialize: {e}")))?;
        self.storage.set(KEY_LSP_CONFIG, &json)?;
        // Send initial cooperative chain-data subscribe.
        if let Err(e) = self.cooperative_bridge.send_subscribe(lsp_pubkey) {
            log::warn!("cooperative subscribe failed (non-fatal): {e}");
        }
        log::info!("LSP connected and persisted");
        Ok(())
    }

    pub async fn switch_lsp(&mut self, new_lsp: LspInfo) -> LijResult<()> {
        self.connect_lsp(new_lsp).await
    }

    // ── v394: the provider this wallet is moving to (crate::move_target) ─────────────────────────────────────────────

    /// The move record, when one is named and still live.
    pub fn move_target_live(&self) -> Option<crate::move_target::MoveTarget> {
        crate::move_target::load_live(&*self.storage, crate::tier2_wallet::now_ms())
    }

    /// Name the provider this wallet is moving to, with the move's payment hash and the least this wallet takes on
    /// it. Replaces a record already there (one move at a time). Nothing else changes: the provider in use stays,
    /// no payment is sent, no channel is touched.
    pub fn move_target_set(&self, info: LspInfo, payment_hash: &str, min_msat: u64) -> LijResult<()> {
        let active = self.active_lsp.as_ref().map(|a| a.info.pubkey.clone());
        crate::move_target::validate(&info, payment_hash, min_msat, active.as_deref())?;
        let t = crate::move_target::MoveTarget {
            info,
            payment_hash: payment_hash.to_lowercase(),
            min_msat,
            set_at_ms: crate::tier2_wallet::now_ms(),
            arrived_msat: None,
            refused_msat: None,
        };
        crate::move_target::save(&*self.storage, &t)?;
        log::info!(
            "[move] named: moving to {} ({}…), hash {}…, at least {} msat",
            t.info.name, &t.info.pubkey[..16], &t.payment_hash[..16], t.min_msat
        );
        Ok(())
    }

    /// End the move's record (the move is done, or it was given up). Safe when none is stored.
    pub fn move_target_clear(&self) -> LijResult<()> {
        if crate::move_target::load(&*self.storage).is_some() {
            log::info!("[move] the move's record is cleared");
        }
        crate::move_target::clear(&*self.storage)
    }

    /// The move's record for the page (`null` when none) — see move_target::status_json.
    pub fn move_json(&self) -> String {
        crate::move_target::status_json(crate::move_target::load(&*self.storage).as_ref(), crate::tier2_wallet::now_ms())
    }

    // ── v397: WAY 2 — the old channel's cooperative close pays the new channel's funding (crate::move_close) ───────────

    /// v397: after an on-chain scan — the closed-channel records follow what the scan holds (ClosedChannelLog::follow_the_scan).
    pub fn closed_records_follow_the_scan(&self, view: &crate::tier2_wallet::Tier2View) -> LijResult<usize> {
        let coins: Vec<(String, u32, u32)> = view.utxos.iter().filter(|u| u.chain == crate::tier2::CHAIN_RECEIVE).map(|u| (u.txid.clone(), u.index, u.height)).collect();
        ClosedChannelLog::new(self.storage.clone()).follow_the_scan(&coins)
    }

    /// The record for the page (`null` when none).
    pub fn move_close_json(&self) -> String {
        crate::move_close::status_json(crate::move_close::load(&*self.storage).as_ref(), current_time_secs())
    }

    /// BEGIN (steps 1 and 2 follow by themselves, in the tick). `new_provider` is the provider the wallet moves to —
    /// the wallet must be connected to it; `old_channel_id_hex` the channel to move. Refused, with the reason, unless:
    /// no other move by way 2 is going; the old channel is usable, was opened by its provider (step one of the build;
    /// a channel the wallet opened is step two), has no payment in flight, is not closing, and its closing address was
    /// not fixed at its opening (a channel from before engine v395 keeps that address for life). The amount is the
    /// wallet's balance in the old channel in whole sats — reserve included: that is what its cooperative close pays.
    pub fn move_close_begin(&self, new_provider: LspInfo, old_channel_id_hex: &str) -> LijResult<String> {
        self.move_close_begin_inner(new_provider, old_channel_id_hex, None)
    }

    /// v399 — THE SAME FOR A CHANNEL THIS WALLET OPENED. The wallet pays that channel's closing fee, so the fee is
    /// fixed here, in whole sats, before anything is opened or closed: the new channel's size is the balance less this
    /// fee, to the sat, and the library signs the closing transaction at this fee and no other
    /// (`lij_fixed_close_fee`). Between one and `CLOSE_RATE_MAX_SAT_VB` sats per virtual byte of
    /// `move_close::OWN_CLOSE_VBYTES`.
    pub fn move_close_begin_own(&self, new_provider: LspInfo, old_channel_id_hex: &str, closing_fee_sats: u64) -> LijResult<String> {
        let (lo, hi) = (crate::move_close::own_close_fee_sats(1), crate::move_close::own_close_fee_sats(CLOSE_RATE_MAX_SAT_VB as u64));
        if closing_fee_sats < lo || closing_fee_sats > hi { return Err(LijError::Node(format!("the closing fee must be between {lo} and {hi} sats"))); }
        self.move_close_begin_inner(new_provider, old_channel_id_hex, Some(closing_fee_sats))
    }

    fn move_close_begin_inner(&self, new_provider: LspInfo, old_channel_id_hex: &str, own_fee_sats: Option<u64>) -> LijResult<String> {
        let now = current_time_secs();
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        if let Some(r) = crate::move_close::load(&*self.storage) {
            if r.state == crate::move_close::State::Released {
                // v398 (several channels, one after the other on one instruction): the move before this one may still wait
                // for its confirmation. It steps aside for the next only when nothing more can be asked of this wallet's
                // signature for it: its old channel is off the list, AND that close is on record as the cooperative close
                // that paid the new channel (`moved_into`, written when the close was seen).
                let old_gone = parse_channel_id_hex(&r.old_channel_id).map(|id| !cm.list_channels().iter().any(|c| c.channel_id == id)).unwrap_or(false);
                let recorded = ClosedChannelLog::new(self.storage.clone()).list().map(|l| l.iter().any(|c| c.channel_id_hex.eq_ignore_ascii_case(&r.old_channel_id) && c.moved_into.is_some())).unwrap_or(false);
                if !(old_gone && recorded) { return Err(LijError::Node("the move before this one has not finished closing its channel yet — try again in a moment".into())); }
                let mut past = crate::move_close::load_past(&*self.storage);
                past.push(r.clone());
                crate::move_close::save_past(&*self.storage, &past)?;
                crate::move_close::clear(&*self.storage)?;   // it is in the list now, and only there
                self.signer_provider.close_guard().clear_move();
                if let Ok(id) = parse_channel_id_hex(&r.old_channel_id) { lightning::ln::channelmanager::lij_fixed_close_fee::remove(&id); }   // v399: that channel is closed
                log::info!("[move-close] the move of {} waits for its confirmation in the list ({} there); the next move may begin", r.old_channel_id, past.len());
            } else if r.is_live(now) {
                return Err(LijError::Node("a move is already going — one channel at a time".into()));
            }
        }
        let old_id = parse_channel_id_hex(old_channel_id_hex)?;
        let c = cm.list_channels().into_iter().find(|c| c.channel_id == old_id)
            .ok_or_else(|| LijError::Node("that channel is not open on this wallet".into()))?;
        let old_provider = hex::encode(c.counterparty.node_id.serialize());
        if old_provider.eq_ignore_ascii_case(&new_provider.pubkey) { return Err(LijError::Node("that channel is already with this provider".into())); }
        if !c.is_usable { return Err(LijError::Node("the channel is not usable right now (is its provider connected?)".into())); }
        // v399: who pays the old channel's closing fee decides which begin this is
        match (c.is_outbound, own_fee_sats) {
            (true, None) => return Err(LijError::Node("this wallet opened that channel itself — its closing fee must be fixed first (move_close_begin_own)".into())),
            (false, Some(_)) => return Err(LijError::Node("the provider opened that channel and pays its closing fee — no fee is fixed for it".into())),
            _ => {}
        }
        if !matches!(c.channel_shutdown_state, None | Some(lightning::ln::channel_state::ChannelShutdownState::NotShuttingDown)) { return Err(LijError::Node("the channel is already closing".into())); }
        if c.lij_shutdown_script_set { return Err(LijError::Node("the closing address of that channel was fixed when it was opened (a channel from before engine v395) — it cannot pay a new channel".into())); }
        if !c.pending_inbound_htlcs.is_empty() || !c.pending_outbound_htlcs.is_empty() { return Err(LijError::Node("a payment is in flight on that channel — wait for it to end".into())); }
        let owned_sats = c.lij_value_to_self_msat / 1000;
        if owned_sats <= own_fee_sats.unwrap_or(0) { return Err(LijError::Node(if own_fee_sats.is_some() { "the closing fee is more than this wallet has in that channel" } else { "nothing of this wallet's is in that channel" }.into())); }
        let amount_sats = owned_sats - own_fee_sats.unwrap_or(0);   // what the closing transaction pays the wallet, to the sat
        let nonce = self.open_outside_funded_channel(&new_provider.pubkey, amount_sats, UCID_MOVE_FUNDED_BIT)?;
        let rec = crate::move_close::MoveClose {
            new_provider, old_provider, old_channel_id: old_channel_id_hex.to_lowercase(), amount_sats, nonce,
            new_channel_id: None, funding_script: None, promised_txid: None, promised_vout: None, closing_fee_sats: own_fee_sats,
            state: crate::move_close::State::Opening, failed_why: None, began_unix: now, held_unix: None, close_asked: false,
        };
        crate::move_close::save(&*self.storage, &rec)?;
        log::info!("[move-close] begun: channel {} ({} sats{}, with {}…) into a new channel with {} ({}…), opening #{nonce}",
            rec.old_channel_id, amount_sats, own_fee_sats.map(|f| format!(" after this wallet's closing fee of {f} sats")).unwrap_or_default(), &rec.old_provider[..16], rec.new_provider.name, &rec.new_provider.pubkey[..16]);
        Ok(self.move_close_json())
    }

    /// From the begin of a move by way 2 to the release the wallet takes no payment: its balance in the old channel is
    /// the new channel's size, to the sat. (After the release the old channel is closed; nothing can arrive on it.)
    fn move_close_freezes_receiving(&self) -> bool {
        use crate::move_close::State;
        crate::move_close::load(&*self.storage).map(|r| r.is_live(current_time_secs()) && matches!(r.state, State::Opening | State::Named | State::Held | State::Signed | State::Saved)).unwrap_or(false)
    }

    /// STEP 6, the page's word (after the Black start kit is pushed, when that is on): the wallet may sign the closing
    /// transaction it noted. Only from "saved".
    pub fn move_close_release(&self) -> LijResult<String> {
        let mut r = crate::move_close::load(&*self.storage).ok_or_else(|| LijError::Node("no move is on record".into()))?;
        if r.state == crate::move_close::State::Released { return Ok(self.move_close_json()); }
        if r.state != crate::move_close::State::Saved { return Err(LijError::Node(format!("the new channel is not saved yet (the move is at {:?})", r.state))); }
        if !self.signer_provider.close_guard().release() { return Err(LijError::Node("the closing transaction was not noted on this page — reload and try again".into())); }
        r.advance(crate::move_close::State::Released);
        crate::move_close::save(&*self.storage, &r)?;
        log::info!("[move-close] RELEASED: the wallet signs closing transaction {} now", r.promised_txid.as_deref().unwrap_or("?"));
        self.move_close_unblock(&r);
        Ok(self.move_close_json())
    }

    /// Give the move up. Before the release nothing has moved: the unfunded new channel is dropped and the rule
    /// forgets the move — a close of the old channel that is already under way then cannot be signed for the new
    /// channel's script, and ends by the library's own close by force after two of its timer ticks (round 5,
    /// finding 2). After the release there is nothing to give up: the transaction may be on its way.
    pub fn move_close_abandon(&self, why: &str) -> LijResult<String> {
        let mut r = crate::move_close::load(&*self.storage).ok_or_else(|| LijError::Node("no move is on record".into()))?;
        if matches!(r.state, crate::move_close::State::Released | crate::move_close::State::Done) { return Err(LijError::Node("the move is past the point where it can be given up".into())); }
        self.move_close_end(&mut r, why);
        Ok(self.move_close_json())
    }

    /// The orderly end before the release.
    fn move_close_end(&self, r: &mut crate::move_close::MoveClose, why: &str) {
        // after the release the closing transaction may exist: the new channel is its only spender for the wallet and is
        // never dropped here (move_close_tick ends a released move only on proof that another transaction spent the
        // old channel)
        if matches!(r.state, crate::move_close::State::Released | crate::move_close::State::Done) { return; }
        if !r.fail(why) { return; }
        self.signer_provider.close_guard().clear_move();
        if let Ok(id) = parse_channel_id_hex(&r.old_channel_id) { lightning::ln::channelmanager::lij_fixed_close_fee::remove(&id); }   // v399
        // v416 (F2): an old channel whose close was already asked for is closed here WITHOUT PUBLISHING; the page asks
        // the old provider to close it, and the wallet publishes its own transaction only after the set time
        let stopped = self.move_stop_begin(r, why);
        // the new channel, never funded, is dropped: by its opening number when the move was begun on this page; else —
        // after a reload — by its id, and only a channel that carries the move's own mark
        let this_run = r.nonce != 0 && MOVE_NONCE_THIS_RUN.load(std::sync::atomic::Ordering::Relaxed) == r.nonce;
        let mut dropped = if this_run { self.drop_pool_channel(r.nonce, why).unwrap_or(false) } else { false };
        if !dropped {
            if let (Some(id_hex), Some(cm)) = (r.new_channel_id.clone(), self.channel_manager.as_ref()) {
                let marked = parse_channel_id_hex(&id_hex).ok().and_then(|id| cm.list_channels().into_iter().find(|c| c.channel_id == id)).map(|c| c.user_channel_id & UCID_MOVE_FUNDED_BIT != 0).unwrap_or(false);
                if marked { dropped = self.drop_pool_channel_by_id(&id_hex, why).unwrap_or(false); }
            }
        }
        log::info!("[move-close] the new channel {}", if dropped { "is dropped (it was never funded)" } else { "was not there to drop" });
        if let Err(e) = crate::move_close::save(&*self.storage, r) { log::warn!("[move-close] the record could not be written: {e}"); }
        log::warn!("[move-close] ENDED without the transaction — {why}. The old channel {}: {}", r.old_channel_id,
            if stopped { "its close was already asked for: it is closed on this phone without publishing, its provider is asked to close it, and the wallet publishes its own transaction only if the provider has not closed it in ten minutes (v416)" }
            else if r.funding_script.is_some() && r.state == crate::move_close::State::Failed { "if its close was already asked for, it is not signed for the new channel and ends by the wallet's own close by force" } else { "untouched" });
    }

    /// v416 (F2 — docs/design/balance-transfer/balance-transfer-r6.md; `move_close::MoveStop`): THE OLD CHANNEL OF A
    /// MOVE THAT STOPPED. Only a channel whose close THIS MOVE asked for (`close_asked` on its record; it is shutting
    /// down, for a script the rule will never sign again) and that carries no payment: it is closed on this phone WITHOUT PUBLISHING — the
    /// wallet keeps its signed transaction and its watch of the channel — and a record is written. A channel that is
    /// not shutting down is untouched and stays open, as before. Answers whether the channel was closed this way.
    /// The record is written FIRST: a reload between the record and the close finds a channel the library still
    /// holds and ends in its own time, as before v416, and a record that sees that close.
    fn move_stop_begin(&self, r: &crate::move_close::MoveClose, why: &str) -> bool {
        // only a close THIS MOVE asked for: a channel that is shutting down for another reason — a cooperative close its
        // provider began, which pays an address of the 12 words and which the rule signs — is left to finish
        if !r.close_asked { return false; }
        let Some(cm) = self.channel_manager.as_ref() else { return false };
        let Ok(id) = parse_channel_id_hex(&r.old_channel_id) else { return false };
        let Some(c) = cm.list_channels().into_iter().find(|c| c.channel_id == id) else { return false };
        if matches!(c.channel_shutdown_state, None | Some(lightning::ln::channel_state::ChannelShutdownState::NotShuttingDown)) { return false; }
        let Some(txo) = c.funding_txo else { return false };
        if !c.pending_inbound_htlcs.is_empty() || !c.pending_outbound_htlcs.is_empty() {
            log::warn!("[move-close] F2: the old channel {} carries a payment — it is left to the library, as before v416", r.old_channel_id);
            return false;
        }
        let stop = crate::move_close::MoveStop {
            channel_id: r.old_channel_id.clone(),
            provider: hex::encode(c.counterparty.node_id.serialize()),
            funding_txo: format!("{}:{}", txo.txid, txo.index),
            sats: c.lij_value_to_self_msat / 1000,
            why: why.to_string(),
            stopped_unix: current_time_secs(),
            asked_unix: None, ask_failed: false, published_unix: None, spent_by: None, confirmed: false, confirmed_unix: None,
        };
        match crate::move_close::add_stop(&*self.storage, stop) {
            Ok(_) => {}
            Err(e) => { log::warn!("[move-close] F2: the stop's record could not be written ({e}) — the old channel is left to the library, as before v416"); return false; }
        }
        match cm.force_close_without_broadcasting_txn(&id, &c.counterparty.node_id, "LiJ: the move to another provider stopped; this channel is closed and its provider is asked to close it".to_string()) {
            Ok(()) => {
                self.manager_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                log::warn!("[move-close] F2: the old channel {} (funding {}:{}) is closed on this phone WITHOUT PUBLISHING — {} sats on this wallet's side; its provider is asked to close it", r.old_channel_id, txo.txid, txo.index, c.lij_value_to_self_msat / 1000);
                true
            }
            Err(e) => {
                // the library keeps the channel and ends it in its own time, as before v416: no record of a stop
                let mut list = crate::move_close::load_stops(&*self.storage);
                list.retain(|s| !s.channel_id.eq_ignore_ascii_case(&r.old_channel_id));
                let _ = crate::move_close::save_stops(&*self.storage, &list);
                log::warn!("[move-close] F2: the old channel {} could not be closed without publishing ({e:?}) — it is left to the library, as before v416", r.old_channel_id);
                false
            }
        }
    }

    /// v416 (F2): the stops for the page — `[]` when none, else one entry for each old channel closed on this phone
    /// without publishing: `{"channel_id","provider","funding_txo","sats","why","stopped_unix","asked_unix",
    /// "ask_failed","published_unix","spent_by","confirmed","publish_from_unix","wait_secs","now_unix"}`.
    pub fn move_stops_json(&self) -> String {
        let now = current_time_secs();
        let began = match MOVE_STOP_SESSION_BEGAN.load(std::sync::atomic::Ordering::Relaxed) { 0 => now, b => b };
        crate::move_close::stops_json(&crate::move_close::load_stops(&*self.storage), now, began)
    }

    /// v416 (F2): the page's word after it asked the old provider to close the channel — taken (`ok`: the ten minutes
    /// run from now) or not (the wallet publishes its own transaction at its next look). Answers the stops.
    pub fn move_stop_asked(&self, channel_id_hex: &str, ok: bool) -> LijResult<String> {
        let changed = crate::move_close::note_asked(&*self.storage, channel_id_hex, ok, current_time_secs())?;
        if changed { log::info!("[move-close] F2: the old provider {} the request to close {}", if ok { "took" } else { "did NOT take" }, channel_id_hex); }
        Ok(self.move_stops_json())
    }

    /// Tell the library the signer may be asked again for the old channel's closing signature.
    fn move_close_unblock(&self, r: &crate::move_close::MoveClose) {
        let Some(cm) = self.channel_manager.as_ref() else { return };
        let (Ok(id), Ok(pk)) = (parse_channel_id_hex(&r.old_channel_id), <bitcoin::secp256k1::PublicKey as std::str::FromStr>::from_str(&r.old_provider)) else { return };
        cm.signer_unblocked(Some((pk, id)));
        self.manager_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// v398: the moves that wait for their confirmation (`move_close::load_past`). One leaves the list when its new
    /// channel is open; or on proof that another transaction spent its old channel, in a block, six blocks ago — only
    /// then can the new channel's funding never come to exist, and the new channel is dropped; or a day after its new
    /// channel left this wallet's list some other way.
    fn move_close_past_tick(&self) {
        let past = crate::move_close::load_past(&*self.storage);
        if past.is_empty() { return; }
        let Some(cm) = self.channel_manager.as_ref() else { return };
        let chans = cm.list_channels();
        let closed = ClosedChannelLog::new(self.storage.clone()).list().unwrap_or_default();
        let tip = self.ldk_best_block_height();
        let now = current_time_secs();
        let mut keep = Vec::new();
        let n = past.len();
        for r in past {
            let new_id = r.new_channel_id.as_deref().and_then(|h| parse_channel_id_hex(h).ok());
            let listed = new_id.and_then(|id| chans.iter().find(|c| c.channel_id == id));
            if listed.map(|c| c.is_channel_ready).unwrap_or(false) {
                log::info!("[move-close] DONE: the new channel {} is open (the move of {})", r.new_channel_id.as_deref().unwrap_or("?"), r.old_channel_id);
                continue;
            }
            let other_spend = closed.iter().find(|c| c.channel_id_hex.eq_ignore_ascii_case(&r.old_channel_id))
                .and_then(|c| if c.closing_confirmed && c.close_seen_height.zip(tip).map(|(h, t)| t.saturating_sub(h) >= 6).unwrap_or(false) { c.closing_txid_hex.clone() } else { None })
                .filter(|t| r.promised_txid.as_deref().map(|p| !p.eq_ignore_ascii_case(t)).unwrap_or(false));
            if let Some(t) = other_spend {
                let dropped = r.new_channel_id.clone().map(|id| self.drop_pool_channel_by_id(&id, "the old channel was closed by another transaction").unwrap_or(false)).unwrap_or(false);
                log::warn!("[move-close] ENDED after the release: transaction {t} spent the old channel {}, not the promised {}; the new channel {}", r.old_channel_id, r.promised_txid.as_deref().unwrap_or("?"), if dropped { "is dropped" } else { "was not there to drop" });
                continue;
            }
            if listed.is_none() && now.saturating_sub(r.began_unix) > crate::move_close::RECORD_LIFE_SECS { continue; }
            keep.push(r);
        }
        if keep.len() != n { if let Err(e) = crate::move_close::save_past(&*self.storage, &keep) { log::warn!("[move-close] the list could not be written: {e}"); } }
    }

    /// The move's record goes one step on when its condition is met. Called every tick; cheap when there is no move.
    fn move_close_tick(&self) {
        self.move_close_past_tick();
        let Some(mut r) = crate::move_close::load(&*self.storage) else { return };
        use crate::move_close::State;
        let now = current_time_secs();
        if matches!(r.state, State::Done | State::Failed) { return; }
        let guard = self.signer_provider.close_guard().clone();
        // a reload in the middle: the rule learns the move again from the record (its funding script is a foreign
        // script to the rule until then — never signed for)
        if guard.snapshot().is_none() {
            if let Some(script) = r.funding_script.as_deref().and_then(|h| hex::decode(h).ok()).map(bitcoin::ScriptBuf::from_bytes) {
                let promised = match (r.promised_txid.as_deref().and_then(|t| t.parse::<bitcoin::Txid>().ok()), r.promised_vout) { (Some(t), Some(v)) => Some((t, v)), _ => None };
                guard.set_move(script, r.amount_sats, promised, r.state == State::Released);
                log::info!("[move-close] the rule holds the move again after a reload (state {:?})", r.state);
                if r.state == State::Released { self.move_close_unblock(&r); }
            }
        }
        if !r.is_live(now) && r.state != State::Released { self.move_close_end(&mut r, "the move was not finished within a day"); return; }
        let this_run = r.nonce != 0 && MOVE_NONCE_THIS_RUN.load(std::sync::atomic::Ordering::Relaxed) == r.nonce;
        let pc = if this_run { self.pool_channels.lock().ok().and_then(|m| m.get(&r.nonce).cloned()) } else { None };
        let mut changed = false;
        match r.state {
            State::Opening => {
                match pc {
                    // a reload before the funding script was known: the half-open channel is gone with the page
                    None => { self.move_close_end(&mut r, "the wallet was reloaded before the new channel was named"); return; }
                    Some(pc) if pc.closed.is_some() => { self.move_close_end(&mut r, &format!("the new provider did not take the channel ({})", pc.closed.unwrap_or_default())); return; }
                    Some(pc) if pc.script.is_none() => {
                        if now.saturating_sub(r.began_unix) > 60 { self.move_close_end(&mut r, "the new provider did not answer the opening of the channel within a minute — nothing was closed"); }
                        return;
                    }
                    Some(pc) => if let Some(script_hex) = pc.script.clone() {
                        // the old channel once more, as it stands now: the amount to the sat, nothing in flight. A balance that
                        // changed since the move began ends the move here, with the old channel untouched.
                        let still = self.channel_manager.as_ref().and_then(|cm| parse_channel_id_hex(&r.old_channel_id).ok().and_then(|id| cm.list_channels().into_iter().find(|c| c.channel_id == id)));
                        match still {
                            None => { self.move_close_end(&mut r, "the old channel is no longer open"); return; }
                            Some(c) if !c.is_usable => { if now.saturating_sub(r.began_unix) > 120 { self.move_close_end(&mut r, "the old provider was not reachable for two minutes"); } return; }
                            Some(c) if c.lij_value_to_self_msat / 1000 != r.amount_sats + r.closing_fee_sats.unwrap_or(0) || !c.pending_inbound_htlcs.is_empty() || !c.pending_outbound_htlcs.is_empty() => {
                                self.move_close_end(&mut r, "the balance of the old channel changed before its close was asked for — nothing was closed"); return;
                            }
                            Some(_) => {}
                        }
                        // STEP 2: the close of the old channel, paying the new channel's funding script
                        let Some(script) = hex::decode(&script_hex).ok().map(bitcoin::ScriptBuf::from_bytes) else { self.move_close_end(&mut r, "the new channel's funding script could not be read"); return; };
                        let shutdown = match lightning::ln::script::ShutdownScript::try_from(script.clone()) { Ok(s) => s, Err(_) => { self.move_close_end(&mut r, "the new channel's funding script cannot be a closing address"); return; } };
                        guard.set_move(script, r.amount_sats, None, false);
                        r.funding_script = Some(script_hex);
                        r.new_channel_id = Some(pc.channel_id.clone());
                        r.advance(State::Named);
                        // the record first, then the close: a reload between the two finds "named" with no close under way
                        if let Err(e) = crate::move_close::save(&*self.storage, &r) { self.move_close_end(&mut r, &format!("the record could not be written: {e}")); return; }
                        let asked = (|| -> LijResult<()> {
                            let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
                            let id = parse_channel_id_hex(&r.old_channel_id)?;
                            let pk = <bitcoin::secp256k1::PublicKey as std::str::FromStr>::from_str(&r.old_provider).map_err(|e| LijError::Node(format!("the old provider's key: {e}")))?;
                            // v399: a channel this wallet opened — the library signs its close at this fee and no other
                            if let Some(fee) = r.closing_fee_sats { lightning::ln::channelmanager::lij_fixed_close_fee::insert(&id, fee); }
                            if let Ok(mut attempts) = self.outstanding_close_attempts.lock() {
                                attempts.insert(id, CloseAttemptRecord { kind: CloseAttemptKind::Cooperative, started_at_unix_secs: now, counterparty_pubkey_hex: r.old_provider.clone() });
                            }
                            cm.close_channel_with_feerate_and_script(&id, &pk, None, Some(shutdown)).map_err(|e| LijError::Node(format!("{e:?}")))
                        })();
                        match asked {
                            Ok(()) => {
                                log::info!("[move-close] NAMED: the close of {} is asked for, paying the new channel's funding script ({} sats)", r.old_channel_id, r.amount_sats);
                                // v416 (F2): on the record BEFORE the manager is written with the shutdown — a stop from here on finds an
                                // old channel that this move itself made unable to close cooperatively (move_stop_begin)
                                r.close_asked = true;
                                if let Err(e) = crate::move_close::save(&*self.storage, &r) { log::warn!("[move-close] the record could not be written: {e}"); }
                                self.manager_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(e) => { self.move_close_end(&mut r, &format!("the old channel's close could not be asked for: {e}")); return; }
                        }
                    },
                }
            }
            State::Named => {
                // STEP 3 happened inside the signer: the transaction is noted there
                if let Some((txid, vout)) = guard.snapshot().and_then(|m| m.promised) {
                    r.promised_txid = Some(txid.to_string());
                    r.promised_vout = Some(vout);
                    r.held_unix = Some(now);
                    r.advance(State::Held);
                    if let Err(e) = crate::move_close::save(&*self.storage, &r) { self.move_close_end(&mut r, &format!("the record could not be written: {e}")); return; }
                    // STEP 4: that output is the new channel's funding
                    match self.fund_pool_channel(r.nonce, &txid.to_string(), vout) {
                        Ok(()) => log::info!("[move-close] HELD: closing transaction {txid} noted, its output {vout} handed to the new channel as its funding; the wallet's signature waits"),
                        Err(e) => { self.move_close_end(&mut r, &format!("the new channel did not take its funding: {e}")); return; }
                    }
                } else if pc.as_ref().map(|p| p.closed.is_some()).unwrap_or(true) {
                    self.move_close_end(&mut r, "the new channel was closed before the old channel's closing transaction was seen"); return;
                } else if now.saturating_sub(r.began_unix) > 300 {
                    self.move_close_end(&mut r, "the old provider did not come to the closing transaction within five minutes"); return;
                }
            }
            State::Held | State::Signed => {
                match pc {
                    None => { self.move_close_end(&mut r, "the wallet was reloaded before the new channel was saved"); return; }
                    Some(pc) if pc.closed.is_some() => { self.move_close_end(&mut r, &format!("the new provider gave the channel up ({})", pc.closed.unwrap_or_default())); return; }
                    Some(pc) => {
                        if pc.signed && r.state == State::Held { changed |= r.advance(State::Signed); r.new_channel_id = Some(pc.channel_id.clone()); log::info!("[move-close] SIGNED: the new provider signed the new channel's first commitment transaction"); }
                        if pc.saved && r.state == State::Signed { changed |= r.advance(State::Saved); log::info!("[move-close] SAVED: the channel manager is written with it — the page may release"); }
                    }
                }
                if r.hold_overdue(now) { self.move_close_end(&mut r, "the new channel was not signed and saved within 30 seconds of the closing transaction"); return; }
            }
            // the page's word is waited for (move_close_release) — inside the same 30 seconds: the library's own patience
            // with a withheld closing signature is two of its timer ticks, then it closes the old channel by force
            State::Saved => { if r.hold_overdue(now) { self.move_close_end(&mut r, "the release did not come within 30 seconds of the closing transaction"); return; } }
            State::Released => {
                // proof that the promised transaction can never be: the old channel's funding was spent, in a block, by
                // ANOTHER transaction (a close by force after all). Only then is a released move ended and the new
                // channel — whose funding can no longer come to exist — dropped.
                let other_spend = crate::closed_channel_log::ClosedChannelLog::new(self.storage.clone()).list().ok()
                    .and_then(|l| l.into_iter().find(|c| c.channel_id_hex.eq_ignore_ascii_case(&r.old_channel_id)))
                    // … and six blocks have passed since the close was seen: no shallow re-ordering of blocks can bring the promised transaction back
                    .and_then(|c| if c.closing_confirmed && c.close_seen_height.zip(self.ldk_best_block_height()).map(|(h, tip)| tip.saturating_sub(h) >= 6).unwrap_or(false) { c.closing_txid_hex } else { None })
                    .filter(|t| r.promised_txid.as_deref().map(|p| !p.eq_ignore_ascii_case(t)).unwrap_or(false));
                if let Some(t) = other_spend {
                    r.state = State::Failed;
                    r.failed_why = Some(format!("after the release the old channel was closed by another transaction ({t}) — the new channel was never funded"));
                    guard.clear_move();
                    let dropped = r.new_channel_id.clone().map(|id| self.drop_pool_channel_by_id(&id, "the old channel was closed by another transaction").unwrap_or(false)).unwrap_or(false);
                    if let Err(e) = crate::move_close::save(&*self.storage, &r) { log::warn!("[move-close] the record could not be written: {e}"); }
                    log::warn!("[move-close] ENDED after the release: transaction {t} spent the old channel, not the promised {}; the new channel {}", r.promised_txid.as_deref().unwrap_or("?"), if dropped { "is dropped" } else { "was not there to drop" });
                    return;
                }
                if pc.as_ref().map(|p| p.ready).unwrap_or(false) {
                    changed |= r.advance(State::Done);
                    guard.clear_move();
                    log::info!("[move-close] DONE: the new channel {} is open", r.new_channel_id.as_deref().unwrap_or("?"));
                } else if pc.is_none() {
                    // a reload after the release: the page's own view of the opening is gone; the channel itself says
                    let ready = r.new_channel_id.as_deref().and_then(|h| parse_channel_id_hex(h).ok()).and_then(|id| self.channel_manager.as_ref().and_then(|cm| cm.list_channels().into_iter().find(|c| c.channel_id == id))).map(|c| c.is_channel_ready).unwrap_or(false);
                    if ready { changed |= r.advance(State::Done); guard.clear_move(); log::info!("[move-close] DONE: the new channel is open"); }
                }
            }
            State::Done | State::Failed => {}
        }
        if changed { if let Err(e) = crate::move_close::save(&*self.storage, &r) { log::warn!("[move-close] the record could not be written: {e}"); } }
    }

    /// Write down what arrived on the move's hash: taken (`arrived`) or sent back as too little (`refused`).
    fn move_target_note(&self, arrived: Option<u64>, refused: Option<u64>) {
        if let Some(mut t) = crate::move_target::load(&*self.storage) {
            if arrived.is_some() { t.arrived_msat = arrived; }
            if refused.is_some() { t.refused_msat = refused; }
            if let Err(e) = crate::move_target::save(&*self.storage, &t) {
                log::warn!("[move] the note of what arrived could not be written: {e}");
            }
        }
    }

    /// v349 (S61, Step A): move the active provider to another of ITS OWN doors — the one whose `endpoint` is given
    /// (it must be in the stored record's `routes` and allowed by the preference). The three addresses are swapped in
    /// `active.info`, the record is persisted, and the Lightning peer link is dropped so the page's monitor reconnects
    /// to the new `wss_url`. No registry read, no health check (the page calls this when the door in use has failed
    /// and the new one is its next choice; a dead new door fails the next call in plain sight). Answers the record.
    pub fn relink_active_lsp(&mut self, endpoint: &str) -> LijResult<LspInfo> {
        let cur = self.active_lsp.as_ref().map(|a| a.info.clone()).ok_or_else(|| LijError::Lsp("No active LSP — nothing to relink".into()))?;
        let want = endpoint.trim().trim_end_matches('/');
        let route = crate::lsp::allowed_routes(&cur, &self.route_pref).into_iter().find(|r| r.endpoint.trim_end_matches('/') == want)
            .ok_or_else(|| LijError::Lsp(format!("{want} is not a door of {} your Reach setting allows", cur.name)))?;
        let applied = crate::lsp::apply_route(&cur, &route);
        let moved = applied.endpoint != cur.endpoint || applied.wss_url != cur.wss_url;
        let channel_ids = self.active_lsp.as_ref().map(|a| a.channel_ids.clone()).unwrap_or_default();
        self.active_lsp = Some(ActiveLsp { info: applied.clone(), channel_ids });
        if let Ok(json) = serde_json::to_vec(self.active_lsp.as_ref().unwrap()) { let _ = self.storage.set(KEY_LSP_CONFIG, &json); }
        self.route_note = Some(format!("{} relinked to its {} door ({})", applied.name, applied.reach.as_deref().unwrap_or("?"), applied.endpoint));
        if moved {
            if let (Ok(pm), Ok(pk)) = (self.peer_manager(), hex::decode(&applied.pubkey).map_err(|_| ()).and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).map_err(|_| ()))) {
                if pm.list_peers().iter().any(|p| p.counterparty_node_id == pk) {
                    log::info!("relink_active_lsp: dropping the peer link to {} so the monitor reconnects at {}", applied.name, applied.wss_url.as_deref().unwrap_or("?"));
                    pm.disconnect_by_node_id(pk);
                }
            }
        }
        Ok(applied)
    }

    /// v224: persist the user's explicit provider choice. Only
    /// wallet.switch_lsp calls this — boot selection reads, never writes.
    pub fn persist_chosen_lsp(&self, lsp: &LspInfo) -> LijResult<()> {
        let json = serde_json::to_vec(lsp)
            .map_err(|e| LijError::Storage(format!("chosen-lsp serialize: {e}")))?;
        self.storage.set(KEY_CHOSEN_LSP, &json)
    }

    /// v224: the user's persisted explicit choice, if any.
    pub fn load_chosen_lsp(&self) -> Option<LspInfo> {
        match self.storage.get(KEY_CHOSEN_LSP) {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).ok(),
            _ => None,
        }
    }

    // ── Balance ───────────────────────────────────────────────────────────────

    pub fn get_balance(&self) -> LijResult<Balance> {
        let lightning_sats = self.channel_manager.as_ref().map(|cm| {
            cm.list_usable_channels().iter()
                .map(|c| c.outbound_capacity_msat / 1000)
                .sum::<u64>()
        }).unwrap_or(0);
        Ok(Balance {
            lightning_sats,
            onchain_sats: 0,
            pending_inbound_sats: 0,
            pending_outbound_sats: 0,
        })
    }

    // ── Invoice ───────────────────────────────────────────────────────────────

    // Step 3.6 (route hints fix): rewritten to manually construct route
    // hints from list_usable_channels() and build the invoice via
    // InvoiceBuilder. LDK's auto-route-hint helper filters out our
    // private channel because LSP hasn't sent us a channel_update
    // (counterparty.forwarding_info is None). We supply LiJ-Node's
    // confirmed default LND fees as fallback.
    // ── LNURLp hash pool (v195, S30 — "held-claim" static receive) ──────
    // The wallet pre-generates preimages LOCALLY, registers only the HASHES
    // (plus LDK payment_secrets) with the LSP, and claims incoming HTLCs
    // locked to those hashes when they arrive. Preimages persist in wallet
    // storage and NEVER leave the device: the LSP literally cannot claim
    // what it holds. Design ledgered docs/session30.md (Option 1).
    fn lnurlp_load_pool(&self) -> std::collections::HashMap<String, String> {
        self.lnurlp_load_pool_checked().unwrap_or_default()
    }

    /// v228: the same load, but honest about failure — `None` when storage
    /// could not be read or the pool did not parse, `Some(empty)` when there
    /// simply is no pool yet. The claim path uses this to tell "I truly do not
    /// hold this preimage" (fail the HTLC back at once) from "I could not look"
    /// (keep holding; the next pass retries).
    fn lnurlp_load_pool_checked(&self) -> Option<std::collections::HashMap<String, String>> {
        match self.storage.get(KEY_LNURLP_PREIMAGES) {
            Ok(Some(bytes)) => {
                let s = std::str::from_utf8(&bytes).ok()?;
                serde_json::from_str(s).ok()
            }
            Ok(None) => Some(std::collections::HashMap::new()),
            Err(_) => None,
        }
    }

    /// v229: the stored next index (0 when absent).
    fn lnurlp_next_index(&self) -> u32 {
        match self.storage.get(KEY_LNURLP_NEXT_INDEX) {
            Ok(Some(b)) => std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<u32>().ok()).unwrap_or(0),
            _ => 0,
        }
    }

    fn lnurlp_set_next_index(&self, next: u32) {
        if let Err(e) = self.storage.set(KEY_LNURLP_NEXT_INDEX, next.to_string().as_bytes()) {
            log::error!("LNURLp next-index persist failed: {e}");
        }
    }

    /// v229: find the derived index whose hash is `hash_hex`, searching
    /// 0..bound. Used when the local cache lacks a preimage (restore, wiped
    /// pool). Returns (index, preimage).
    fn lnurlp_derive_search(&self, hash_hex: &str) -> Option<(u32, [u8; 32])> {
        use bitcoin::hashes::Hash as _;
        let bound = self.lnurlp_next_index().saturating_add(1024).max(LNURLP_DERIVE_SEARCH_BOUND);
        for i in 0..bound {
            let pre = self.root_key.lnurlp_preimage(i);
            let h = bitcoin::hashes::sha256::Hash::hash(&pre);
            if hex::encode(h.to_byte_array()) == hash_hex {
                return Some((i, pre));
            }
        }
        None
    }

    fn lnurlp_save_pool(&self, m: &std::collections::HashMap<String, String>) {
        match serde_json::to_string(m) {
            Ok(json) => {
                if let Err(e) = self.storage.set(KEY_LNURLP_PREIMAGES, json.as_bytes()) {
                    log::error!("LNURLp pool persist failed: {e}");
                }
            }
            Err(e) => log::error!("LNURLp pool serialize failed: {e}"),
        }
    }

    /// Generate `count` fresh (preimage, hash, payment_secret) triples,
    /// persist the preimages, register the hashes with LDK
    /// (create_inbound_payment_for_hash, any-amount, 30-day expiry), and
    /// return JSON `[{hash, secret}]` for LSP registration. Preimages are
    /// NOT in the return value by design.
    /// v229 (S43, DP — the robust design): preimages are DERIVED from the
    /// master key by index (RootKey::lnurlp_preimage), never random; the local
    /// pool is only a cache. Each hash is registered in this engine for
    /// LNURLP_HASH_EXPIRY_SECS (30 years) and the same `expires` (unix s) is
    /// handed to the LSP in the JSON, so the LSP retires what this engine
    /// would refuse. `start_hint` is the LSP's own `next_index` for this name
    /// (the page passes it from the register probe) so a wallet restored from
    /// its words continues the sequence instead of re-offering hashes the LSP
    /// already holds. Returns JSON `[{hash, secret, expires, index}]`.
    pub fn lnurlp_prepare_hashes(&self, count: u32, start_hint: Option<u32>) -> LijResult<String> {
        use bitcoin::hashes::Hash as _;
        let n = count.clamp(1, 50);
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let mut pool = self.lnurlp_load_pool();
        let mut next = self.lnurlp_next_index().max(start_hint.unwrap_or(0));
        let expires = current_time_secs().saturating_add(LNURLP_HASH_EXPIRY_SECS as u64);
        let mut out: Vec<serde_json::Value> = Vec::new();
        for _ in 0..n {
            let index = next;
            next = next.saturating_add(1);
            let pre: [u8; 32] = self.root_key.lnurlp_preimage(index);
            let hash = bitcoin::hashes::sha256::Hash::hash(&pre);
            let payment_hash = lightning::types::payment::PaymentHash(hash.to_byte_array());
            let secret = cm
                .create_inbound_payment_for_hash(payment_hash, None, LNURLP_HASH_EXPIRY_SECS, None)
                .map_err(|()| {
                    LijError::Invoice("create_inbound_payment_for_hash failed".into())
                })?;
            let hash_hex = hex::encode(payment_hash.0);
            pool.insert(hash_hex.clone(), hex::encode(pre));
            out.push(serde_json::json!({
                "hash": hash_hex,
                "secret": hex::encode(secret.0),
                "expires": expires,
                "index": index,
            }));
        }
        self.lnurlp_set_next_index(next);
        self.lnurlp_save_pool(&pool);
        log::info!("LNURLp pool: prepared {} derived hash(es) (indices up to {}); cache size now {}", n, next.saturating_sub(1), pool.len());
        Ok(serde_json::to_string(&out).unwrap_or_else(|_| "[]".into()))
    }

    // ── S71 (DP 2026-11-19 14:47 "Go on all subscription work"): LIJOX SUBSCRIPTIONS — the engine's wiring ────────────
    // The format is subscriptions.rs (the paying wallet) and subs_seller.rs (a wallet user who sells); this is where
    // they meet the wallet's state and LDK. Both stores are encrypted at rest and ride every backup.
    fn subs_storage(&self) -> crate::storage::EncryptedKeys<&dyn LijStorage> {
        crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key())
    }

    /// A latch from the event pass: the payment on this hash completed. If it is a subscription's, its record is paid
    /// and keeps the preimage (the receipt). Idempotent; other hashes are ignored.
    fn subs_latch(&self, payment_hash_hex: &str, preimage_hex: &str, fee_msat: Option<u64>) {
        let st = self.subs_storage();
        let mut s = match crate::subscriptions::load(&st) { Ok(s) => s, Err(e) => { log::error!("[subs] the records could not be read at a completed payment: {e}"); return; } };
        if !s.sending().iter().any(|(_, h, _)| h == payment_hash_hex) { return; }
        if s.settle_payment(payment_hash_hex, preimage_hex, fee_msat, current_time_secs()) {
            log::info!("[subs] payment {}… completed — recorded as paid", &payment_hash_hex[..16.min(payment_hash_hex.len())]);
            if let Err(e) = crate::subscriptions::save(&st, &s) { log::error!("[subs] the paid record could not be written: {e}"); }
        }
    }

    /// The subscriptions, with LDK's word folded in for every payment the records show on its way:
    ///   - LDK lists the payment as fulfilled (the latch missed it) → paid;
    ///   - LDK still holds it (pending, or abandoned with a part not yet back), or `in_run` says the send loop is still
    ///     trying → it stays on its way;
    ///   - neither, and its invoice has run out → it came back: the number may be sent again.
    /// A payment never started cannot start once its invoice has run out, so "LDK does not know it" is only read as
    /// "came back" after that time. Housekeeping (subscriptions::Store::tidy) runs here too.
    pub fn subs_reconciled(&self, in_run: &dyn Fn(&str) -> bool) -> LijResult<crate::subscriptions::Store> {
        use lightning::ln::channelmanager::RecentPaymentDetails as RPD;
        let st = self.subs_storage();
        let mut s = crate::subscriptions::load(&st)?;
        let now = current_time_secs();
        let mut changed = s.tidy(now);
        let sending = s.sending();
        if let (false, Some(cm)) = (sending.is_empty(), self.channel_manager.as_ref()) {
            let (mut held, mut fulfilled) = (std::collections::HashSet::new(), std::collections::HashSet::new());
            for p in cm.list_recent_payments() {
                match p {
                    RPD::Pending { payment_hash, .. } | RPD::Abandoned { payment_hash, .. } => { held.insert(hex::encode(payment_hash.0)); }
                    RPD::Fulfilled { payment_hash: Some(h), .. } => { fulfilled.insert(hex::encode(h.0)); }
                    _ => {}
                }
            }
            for (_, hash, expires_at) in sending {
                if fulfilled.contains(&hash) { changed |= s.settle_payment(&hash, "", None, now); }
                else if held.contains(&hash) || in_run(&hash) {}
                else if now > expires_at.saturating_add(60) {
                    log::info!("[subs] payment {}… is not with LDK and its invoice has run out — it came back", &hash[..16.min(hash.len())]);
                    changed |= s.fail_payment(&hash);
                }
            }
        }
        if changed { crate::subscriptions::save(&st, &s)?; }
        Ok(s)
    }

    /// The page reports that a send ended without paying. The record is turned back at once only when LDK holds
    /// nothing on that hash and the send loop is over; otherwise it stays on its way (and `subs_reconciled` decides).
    pub fn subs_pay_failed(&self, payment_hash_hex: &str, in_run: &dyn Fn(&str) -> bool) -> LijResult<bool> {
        use lightning::ln::channelmanager::RecentPaymentDetails as RPD;
        let h = payment_hash_hex.trim().to_ascii_lowercase();
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let with_ldk = cm.list_recent_payments().iter().any(|p| match p {
            RPD::Pending { payment_hash, .. } | RPD::Abandoned { payment_hash, .. } => hex::encode(payment_hash.0) == h,
            RPD::Fulfilled { payment_hash: Some(ph), .. } => hex::encode(ph.0) == h,
            _ => false,
        });
        if with_ldk || in_run(&h) { return Ok(false); }
        let st = self.subs_storage();
        let mut s = crate::subscriptions::load(&st)?;
        let turned = s.fail_payment(&h);
        if turned { crate::subscriptions::save(&st, &s)?; }
        Ok(turned)
    }

    /// The selling hash at `hash_hex`, by derivation: (index, preimage). Searched a little past the next index, so a
    /// restored wallet finds the hashes it registered before.
    fn subs_seller_derive_search(&self, hash_hex: &str) -> Option<(u32, [u8; 32])> {
        use bitcoin::hashes::Hash as _;
        let next = crate::subs_seller::load(&self.subs_storage()).map(|s| s.next_index).unwrap_or(0);
        for i in 0..next.saturating_add(256).max(512) {
            let pre = self.root_key.subs_seller_preimage(i);
            if hex::encode(bitcoin::hashes::sha256::Hash::hash(&pre).to_byte_array()) == hash_hex { return Some((i, pre)); }
        }
        None
    }

    fn subs_seller_note_waiting(&self, hash_hex: &str, amount_msat: u64) {
        let st = self.subs_storage();
        match crate::subs_seller::load(&st) {
            Ok(mut s) => { if s.note_waiting(hash_hex, amount_msat, current_time_secs()) { if let Err(e) = crate::subs_seller::save(&st, &s) { log::error!("[subs-seller] a waiting payment could not be written: {e}"); } } }
            Err(e) => log::error!("[subs-seller] the records could not be read at an arriving payment (it stays held; LDK sends it back at its timelock): {e}"),
        }
    }

    /// A latch from the event pass: LDK claimed the payment on this hash. If the phone had decided to take it, the
    /// record is written now. Other hashes are ignored.
    fn subs_seller_claimed(&self, payment_hash_hex: &str, amount_msat: u64) {
        let st = self.subs_storage();
        let Ok(mut s) = crate::subs_seller::load(&st) else { return };
        if let Some(r) = s.claimed(payment_hash_hex, amount_msat, current_time_secs()) {
            log::info!("[subs-seller] payment {} of a subscriber to {} taken: {} msat received of {} msat paid", r.n, r.plan_id, r.received_msat, r.invoice_msat);
            if let Err(e) = crate::subs_seller::save(&st, &s) { log::error!("[subs-seller] the taken payment could not be written: {e}"); }
        }
    }

    /// `count` new selling hashes for the provider (the address path's way, lnurlp_prepare_hashes, under the selling
    /// derivation): each is registered with LDK as an inbound payment and SIGNED with the selling key — the `hash_sig`
    /// a paying wallet checks, so the provider can refuse or delay a payment and cannot collect it. `start_hint` is
    /// the provider's own next index for this wallet's selling name. JSON `[{hash, secret, expires, index, sig}]`.
    pub fn subs_seller_prepare_hashes(&self, count: u32, start_hint: Option<u32>) -> LijResult<String> {
        use bitcoin::hashes::Hash as _;
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let st = self.subs_storage();
        let mut s = crate::subs_seller::load(&st)?;
        let seller_sk = self.root_key.subs_seller_key();
        let mut next = s.next_index.max(start_hint.unwrap_or(0));
        let expires = current_time_secs().saturating_add(LNURLP_HASH_EXPIRY_SECS as u64);
        let mut out: Vec<serde_json::Value> = Vec::new();
        for _ in 0..count.clamp(1, 50) {
            let index = next;
            next = next.saturating_add(1);
            let hash = bitcoin::hashes::sha256::Hash::hash(&self.root_key.subs_seller_preimage(index));
            let payment_hash = lightning::types::payment::PaymentHash(hash.to_byte_array());
            let secret = cm.create_inbound_payment_for_hash(payment_hash, None, LNURLP_HASH_EXPIRY_SECS, None)
                .map_err(|()| LijError::Invoice("create_inbound_payment_for_hash failed".into()))?;
            let hash_hex = hex::encode(payment_hash.0);
            out.push(serde_json::json!({ "hash": hash_hex, "secret": hex::encode(secret.0), "expires": expires, "index": index,
                "sig": crate::subscriptions::seller_sign_hash(&seller_sk, &hash_hex)? }));
        }
        s.next_index = next;
        crate::subs_seller::save(&st, &s)?;
        log::info!("[subs-seller] prepared {} selling hash(es), indices up to {}", out.len(), next.saturating_sub(1));
        Ok(serde_json::to_string(&out).unwrap_or_else(|_| "[]".into()))
    }

    /// THE SELLER'S DECISION on a payment held on a selling hash. `description` and `invoice_msat` are what the
    /// provider says the invoice on that hash was (the page read them, GET /lnurl/note). Taken → LDK claims it with
    /// the derived preimage; refused → it is sent back to the payer now. A tag that matches no subscriber the phone
    /// knows is `ask_again` (the page fetches the subscribers once more) unless `last`, when it is sent back.
    /// JSON {taken, plan_id?, sub_key?, n?, invoice_msat?, ask_again?, sent_back?, why?}.
    pub fn subs_seller_take(&self, hash_hex: &str, description: Option<&str>, invoice_msat: u64, last: bool) -> LijResult<String> {
        use crate::subs_seller::Decision;
        let h = hash_hex.trim().to_ascii_lowercase();
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let st = self.subs_storage();
        let mut s = crate::subs_seller::load(&st)?;
        let out = match s.decide(&self.root_key.subs_seller_key(), &h, description, invoice_msat) {
            Decision::Take { plan_id, sub_key, n, invoice_msat } => {
                let (_, pre) = self.subs_seller_derive_search(&h).ok_or_else(|| LijError::Invoice("this hash is not one of the wallet's selling hashes".into()))?;
                // the mark is written BEFORE the claim: from here the number counts as paid, so a second payment for
                // it is refused even if this phone stops between the two lines
                s.claiming(&h, &plan_id, &sub_key, n, invoice_msat);
                crate::subs_seller::save(&st, &s)?;
                cm.claim_funds(lightning::types::payment::PaymentPreimage(pre));
                log::info!("[subs-seller] taking payment {n} of a subscriber to {plan_id} (hash {}…)", &h[..16.min(h.len())]);
                serde_json::json!({ "taken": true, "plan_id": plan_id, "sub_key": sub_key, "n": n, "invoice_msat": invoice_msat })
            }
            Decision::AskAgain(why) if !last => serde_json::json!({ "taken": false, "ask_again": true, "why": why }),
            Decision::AskAgain(why) | Decision::Refuse(why) => {
                if s.gone(&h) {
                    let mut b = [0u8; 32];
                    if hex::decode_to_slice(&h, &mut b).is_ok() { cm.fail_htlc_backwards(&lightning::types::payment::PaymentHash(b)); }
                    crate::subs_seller::save(&st, &s)?;
                    log::warn!("[subs-seller] payment on selling hash {}… NOT taken — sent back to the payer: {why}", &h[..16.min(h.len())]);
                }
                serde_json::json!({ "taken": false, "sent_back": true, "why": why })
            }
        };
        cm.process_pending_htlc_forwards();
        Ok(out.to_string())
    }

    // ── v280 (S49, DP GO 2026-09-25 — Push Key, step A) ───────────────────────────────────────
    // The sender: a (preimage, hash) pair derived from the seed by index; the provider mints a hold
    // invoice for the hash, this wallet pays it (push_lock in lij-wasm dispatches and returns — the
    // HTLC then sits in this wallet's channel for the window), and the record follows LDK's word on
    // the payment: taken (PaymentSent — the key was brought), returned (PaymentFailed — nobody did,
    // or the sender voided it). The recipient: a link's key is verified against its hash, the hash
    // is registered as an inbound for the window, and the key goes into the LNURLp pool so the
    // claim path claims the provider's delivery with it. Records and keys ride in the state blob.
    // ── v403: the parts of a payment that wait for the rest (parts_wait.rs) ──
    /// One look (every PARTS_LOOK_EVERY_TICKS ticks of the page): what the library holds incomplete, the time, and
    /// whether a channel is usable go to the rule; what it names is returned through the library's own steps
    /// (`lij_fail_incomplete_mpp` — the third tick's reason). Never in the way of the tick: a lock that cannot be
    /// had, or a book that cannot be written, is logged and the tick goes on.
    fn parts_look(&self) {
        let cm = match self.channel_manager.as_ref() { Some(c) => c, None => return };
        let now = current_time_secs();
        let usable = cm.list_channels().iter().any(|c| c.is_usable);
        let linked_since = match self.parts_linked_since.lock() {
            Ok(mut l) => { if !usable { *l = None; } else if l.is_none() { *l = Some(now); } *l }
            Err(_) => return,
        };
        let held: Vec<(String, u64, u64, usize)> = cm.lij_incomplete_mpp().into_iter()
            .map(|(h, got, total, parts)| (hex::encode(h.0), got, total, parts)).collect();
        let mut book = match self.parts_wait.lock() { Ok(b) => b, Err(_) => return };
        if held.is_empty() && book.is_empty() { return; }   // the usual case: nothing waits, nothing is read or written
        let found = crate::parts_wait::look(&mut book, &held, now, linked_since);
        for hash_hex in &found.send_back {
            let mut h = [0u8; 32];
            if hex::decode_to_slice(hash_hex, &mut h).is_err() { continue; }
            let w = book.get(hash_hex).cloned();
            if cm.lij_fail_incomplete_mpp(&lightning::types::payment::PaymentHash(h)) {
                if let Some(w) = w {
                    log::warn!("[parts] returned to the sender: {} — {} of {} msat had arrived in {} part(s), first seen {} s ago; the rest did not come",
                        &hash_hex[..16], w.got_msat, w.total_msat, w.parts, now.saturating_sub(w.first_seen));
                }
            }
        }
        if found.changed { crate::parts_wait::save(&*self.storage, &book); }
    }
    /// For the page: the payments of which a part has arrived and the rest has not —
    /// `[{"hash","got_msat","total_msat","parts","first_seen"}]`, the oldest first.
    pub fn parts_waiting_json(&self) -> String {
        match self.parts_wait.lock() { Ok(b) => crate::parts_wait::to_json(&b), Err(_) => "[]".to_string() }
    }

    // ── v386: the end of every sent payment (sent_log.rs) ──
    fn sent_log_load(&self) -> std::collections::HashMap<String, crate::sent_log::SentEnd> {
        match self.storage.get(KEY_SENT_LOG) {
            Ok(Some(b)) => std::str::from_utf8(&b).ok().and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default(),
            _ => Default::default(),
        }
    }
    /// Called from the event handler when LDK says a sent payment is paid or has failed for good. Never in the way of
    /// the event: a record that cannot be saved is logged and the event goes on.
    fn sent_log_record(&self, payment_hash_hex: &str, state: &str, preimage: Option<String>, fee_msat: Option<u64>, reason: Option<String>) {
        let mut m = self.sent_log_load();
        let end = crate::sent_log::SentEnd { state: state.to_string(), at: current_time_secs(), preimage, fee_msat, reason: reason.map(|r| r.chars().take(40).collect()) };
        if crate::sent_log::record(&mut m, payment_hash_hex, end) {
            match serde_json::to_string(&m) {
                Ok(j) => { if let Err(e) = self.storage.set(KEY_SENT_LOG, j.as_bytes()) { log::error!("sent log persist failed: {e}"); } }
                Err(e) => log::error!("sent log serialize failed: {e}"),
            }
        }
    }
    /// For the page: the ends of this wallet's sent payments as written down, newest first —
    /// `[{"hash","state":"sent"|"failed","at",("preimage","fee_msat")|("reason")}]`.
    pub fn sent_outcomes_json(&self) -> String {
        crate::sent_log::to_json(&self.sent_log_load())
    }

    fn push_load_out(&self) -> std::collections::HashMap<String, crate::push::PushOut> {
        match self.storage.get(KEY_PUSH_OUT) {
            Ok(Some(b)) => std::str::from_utf8(&b).ok().and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default(),
            _ => Default::default(),
        }
    }
    fn push_save_out(&self, m: &std::collections::HashMap<String, crate::push::PushOut>) {
        match serde_json::to_string(m) {
            Ok(j) => { if let Err(e) = self.storage.set(KEY_PUSH_OUT, j.as_bytes()) { log::error!("push out persist failed: {e}"); } }
            Err(e) => log::error!("push out serialize failed: {e}"),
        }
    }
    fn push_load_in(&self) -> std::collections::HashMap<String, crate::push::PushIn> {
        match self.storage.get(KEY_PUSH_IN) {
            Ok(Some(b)) => std::str::from_utf8(&b).ok().and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default(),
            _ => Default::default(),
        }
    }
    fn push_save_in(&self, m: &std::collections::HashMap<String, crate::push::PushIn>) {
        match serde_json::to_string(m) {
            Ok(j) => { if let Err(e) = self.storage.set(KEY_PUSH_IN, j.as_bytes()) { log::error!("push in persist failed: {e}"); } }
            Err(e) => log::error!("push in serialize failed: {e}"),
        }
    }
    fn push_next_index(&self) -> u32 {
        match self.storage.get(KEY_PUSH_NEXT_INDEX) {
            Ok(Some(b)) => std::str::from_utf8(&b).ok().and_then(|t| t.trim().parse::<u32>().ok()).unwrap_or(0),
            _ => 0,
        }
    }

    /// The sender's first step: derive the pair at the next index, record the push as `prepared`,
    /// and hand the page what it needs to register the hash with the provider and, once the lock
    /// is paid, build the link. JSON: {index, hash, preimage, amount_sats, expiry, fragment}.
    pub fn push_prepare(&self, amount_sats: u64, window_secs: u64, lsp_pubkey_hex: &str) -> LijResult<String> {
        if amount_sats == 0 { return Err(LijError::Invoice("a push needs an amount".into())); }
        let lsp = lsp_pubkey_hex.trim().to_ascii_lowercase();
        if lsp.len() != 66 || !lsp.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(LijError::Invoice("the provider's key is malformed".into())); }
        let window = crate::push::clamp_window_secs(window_secs);
        let now = current_time_secs();
        let expiry = now.saturating_add(window);
        let index = self.push_next_index();
        let pre = self.root_key.push_preimage(index);
        let hash_hex = hex::encode(crate::push::hash_of(&pre));
        let mut out = self.push_load_out();
        out.insert(hash_hex.clone(), crate::push::PushOut {
            index, hash: hash_hex.clone(), amount_sats, expiry, created: now, lsp: lsp.clone(),
            status: "prepared".into(), payment_id: None, updated: now,
        });
        self.push_save_out(&out);
        if let Err(e) = self.storage.set(KEY_PUSH_NEXT_INDEX, index.saturating_add(1).to_string().as_bytes()) {
            log::error!("push next-index persist failed: {e}");
        }
        let fragment = crate::push::build_fragment(amount_sats, expiry, &lsp, &pre);
        log::info!("[push] prepared index={} hash={} amount={} sats window={}s", index, &hash_hex[..16], amount_sats, window);
        Ok(serde_json::json!({
            "index": index, "hash": hash_hex, "preimage": hex::encode(pre),
            "amount_sats": amount_sats, "expiry": expiry, "window_secs": window, "fragment": fragment,
        }).to_string())
    }

    /// The page reports the lock's dispatch (payment_id) or a void; taken/returned come from LDK.
    pub fn push_mark(&self, hash_hex: &str, status: &str, payment_id: Option<&str>) -> LijResult<()> {
        let h = hash_hex.trim().to_ascii_lowercase();
        let mut out = self.push_load_out();
        let rec = out.get_mut(&h).ok_or_else(|| LijError::Invoice("no such push".into()))?;
        match status {
            "locked" | "void" | "prepared" => {}
            _ => return Err(LijError::Invoice(format!("push_mark does not set '{status}' — LDK does"))),
        }
        rec.status = status.to_string();
        if let Some(p) = payment_id { rec.payment_id = Some(p.to_string()); }
        rec.updated = current_time_secs();
        self.push_save_out(&out);
        Ok(())
    }

    /// A latch from the event pass: the lock's payment settled (the key was brought) or failed back
    /// (nobody brought it in time, or the sender voided it). Idempotent; other hashes are ignored.
    fn push_latch(&self, payment_hash_hex: &str, taken: bool) {
        let mut out = self.push_load_out();
        if let Some(rec) = out.get_mut(payment_hash_hex) {
            let next = if taken { "taken" } else if rec.status == "void" { "void" } else { "returned" };
            if rec.status != next {
                log::info!("[push] {} → {}", &payment_hash_hex[..16], next);
                rec.status = next.to_string();
                rec.updated = current_time_secs();
                self.push_save_out(&out);
            }
        }
    }

    /// Every push this wallet made, newest first, with LDK's current word folded in for the ones
    /// still open (a fulfilled or abandoned payment the latch has not yet seen).
    pub fn push_out_json(&self) -> String {
        use lightning::ln::channelmanager::RecentPaymentDetails as RPD;
        let mut out = self.push_load_out();
        let mut changed = false;
        if let Some(cm) = self.channel_manager.as_ref() {
            for p in cm.list_recent_payments() {
                let (h, taken) = match p {
                    RPD::Fulfilled { payment_hash: Some(h), .. } => (hex::encode(h.0), true),
                    RPD::Abandoned { payment_hash, .. } => (hex::encode(payment_hash.0), false),
                    _ => continue,
                };
                if let Some(rec) = out.get_mut(&h) {
                    if rec.status == "locked" || rec.status == "prepared" || (rec.status == "void" && taken) {
                        rec.status = (if taken { "taken" } else if rec.status == "void" { "void" } else { "returned" }).to_string();
                        rec.updated = current_time_secs(); changed = true;
                    }
                }
            }
        }
        if changed { self.push_save_out(&out); }
        let mut v: Vec<&crate::push::PushOut> = out.values().collect();
        v.sort_by(|a, b| b.created.cmp(&a.created));
        serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())
    }

    /// "Copy link" later: the key re-derived from the record's index (never stored), checked
    /// against the hash before it is handed out.
    pub fn push_out_preimage(&self, hash_hex: &str) -> LijResult<String> {
        let h = hash_hex.trim().to_ascii_lowercase();
        let out = self.push_load_out();
        let rec = out.get(&h).ok_or_else(|| LijError::Invoice("no such push".into()))?;
        let pre = self.root_key.push_preimage(rec.index);
        if hex::encode(crate::push::hash_of(&pre)) != h { return Err(LijError::Invoice("the record's index does not derive its hash".into())); }
        Ok(hex::encode(pre))
    }

    /// The recipient: a link's key against its hash; the hash registered as an inbound for the
    /// window (plus an hour of slack); the key into the LNURLp pool so the claim path claims the
    /// provider's delivery with it. JSON: {hash, secret, expires, amount_sats}. The page then
    /// registers (hash, secret) with THIS wallet's provider — the B-10 rail — and asks the holding
    /// provider to deliver.
    pub fn push_accept(&self, fragment: &str) -> LijResult<String> {
        let link = crate::push::parse_fragment(fragment).map_err(LijError::Invoice)?;
        let now = current_time_secs();
        if link.expiry <= now { return Err(LijError::Invoice("this Push Key has expired — the sats went back to the sender".into())); }
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let payment_hash = lightning::types::payment::PaymentHash({ let mut a = [0u8; 32]; a.copy_from_slice(&hex::decode(&link.hash_hex).map_err(|_| LijError::Invoice("hash".into()))?); a });
        let life = (link.expiry - now).saturating_add(3600).min(u32::MAX as u64) as u32;
        let secret = cm
            .create_inbound_payment_for_hash(payment_hash, None, life, None)
            .map_err(|()| LijError::Invoice("create_inbound_payment_for_hash failed (already registered?)".into()))?;
        let mut pool = self.lnurlp_load_pool();
        pool.insert(link.hash_hex.clone(), hex::encode(link.preimage));
        self.lnurlp_save_pool(&pool);
        let mut inn = self.push_load_in();
        inn.insert(link.hash_hex.clone(), crate::push::PushIn {
            hash: link.hash_hex.clone(), amount_sats: link.amount_sats, expiry: link.expiry, accepted: now,
            lsp: link.lsp_prefix.clone(), status: "accepted".into(), updated: now,
        });
        self.push_save_in(&inn);
        log::info!("[push] accepted hash={} amount={} sats from provider {}… (expires in {}s)", &link.hash_hex[..16], link.amount_sats, link.lsp_prefix, link.expiry - now);
        Ok(serde_json::json!({
            "hash": link.hash_hex, "secret": hex::encode(secret.0), "expires": link.expiry,
            "amount_sats": link.amount_sats, "lsp_prefix": link.lsp_prefix,
        }).to_string())
    }

    /// Every push this wallet accepted, newest first; `claimed` once the delivery was claimed.
    /// v320 (S57, DP 2026-10-08 22:53 — the self-claimed Push Key): the claim is proven DURABLY by the preimage
    /// pool, not only by this session's PaymentClaimed. push_accept puts the key into the LNURLp pool under its
    /// hash; the claim (and nothing else) takes it out. So an accepted push whose hash is no longer in a readable
    /// pool was claimed by this wallet — on this phone, in an earlier session, or before a restore (the pool and
    /// the accepted list both ride the backup blob). An unreadable pool proves nothing; the status stands.
    pub fn push_in_json(&self) -> String {
        let mut inn = self.push_load_in();
        let claimed = self.claimed_payments.lock().unwrap();
        let pool = self.lnurlp_load_pool_checked();
        let mut changed = false;
        for (h, rec) in inn.iter_mut() {
            let by_event = claimed.contains_key(h);
            let by_pool = rec.status == "accepted" && pool.as_ref().map(|p| !p.contains_key(h)).unwrap_or(false);
            if rec.status != "claimed" && (by_event || by_pool) { rec.status = "claimed".into(); rec.updated = current_time_secs(); changed = true; }
        }
        drop(claimed);
        if changed { self.push_save_in(&inn); }
        let mut v: Vec<&crate::push::PushIn> = inn.values().collect();
        v.sort_by(|a, b| b.accepted.cmp(&a.accepted));
        serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())
    }

    // ── v361 (S66, DP 23:12 "Go on Phase 1" — LIGHTNING PAYS ON-CHAIN, the wallet's records; design v0.6) ──
    // The pure half (script, release, checks) is `onchain_pay.rs`. Here: the records (keyed by H, in the state blob),
    // the index that derives each payment's secret and release key, the quote's checks, the provider's lock report
    // checked against H/W/L/T, the block-filter walk's hand-over events read into the states, the release built and
    // signed (the wasm layer broadcasts it), the status the page paints, the leg the Black start kit carries.
    fn onchain_pay_load(&self) -> std::collections::HashMap<String, crate::onchain_pay::OnchainPayRecord> {
        match self.storage.get(KEY_ONCHAIN_PAY) {
            Ok(Some(b)) => std::str::from_utf8(&b).ok().and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default(),
            _ => Default::default(),
        }
    }
    fn onchain_pay_save(&self, m: &std::collections::HashMap<String, crate::onchain_pay::OnchainPayRecord>) {
        match serde_json::to_string(m) {
            Ok(j) => { if let Err(e) = self.storage.set(KEY_ONCHAIN_PAY, j.as_bytes()) { log::error!("onchain-pay persist failed: {e}"); } }
            Err(e) => log::error!("onchain-pay serialize failed: {e}"),
        }
    }
    fn onchain_pay_next_index(&self) -> u32 {
        match self.storage.get(KEY_ONCHAIN_PAY_NEXT_INDEX) {
            Ok(Some(b)) => std::str::from_utf8(&b).ok().and_then(|t| t.trim().parse::<u32>().ok()).unwrap_or(0),
            _ => 0,
        }
    }
    fn onchain_pay_w(&self, index: u32) -> LijResult<[u8; 33]> {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let k = self.root_key.onchain_pay_release_key(index)?;
        Ok(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &k).serialize())
    }
    fn onchain_pay_key33(hex_s: &str, what: &str) -> LijResult<[u8; 33]> {
        let b = hex::decode(hex_s.trim()).map_err(|_| LijError::Invoice(format!("{what} is not hex")))?;
        if b.len() != 33 || !(b[0] == 2 || b[0] == 3) { return Err(LijError::Invoice(format!("{what} must be a 33-byte compressed key"))); }
        Ok(b.try_into().unwrap())
    }
    fn onchain_pay_hash32(hex_s: &str) -> LijResult<[u8; 32]> {
        let b = hex::decode(hex_s.trim()).map_err(|_| LijError::Invoice("hash is not hex".into()))?;
        if b.len() != 32 { return Err(LijError::Invoice("hash must be 32 bytes".into())); }
        Ok(b.try_into().unwrap())
    }
    fn onchain_pay_recipient_spk(&self, address: &str) -> LijResult<bitcoin::ScriptBuf> {
        let a = address.trim().parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map_err(|e| LijError::Invoice(format!("the recipient's address does not parse: {e}")))?;
        let a = a.require_network(self.network).map_err(|_| LijError::Invoice("the recipient's address is for another network".into()))?;
        Ok(a.script_pubkey())
    }

    /// Step 1: the next index → H (the secret's hash) and W (the release key), so the page can ask the provider for
    /// a quote. Nothing is recorded yet; the index moves on (a quote refused leaves a gap, which is harmless).
    /// JSON: {index, hash, release_pubkey}.
    pub fn onchain_pay_prepare(&self, recipient_address: &str) -> LijResult<String> {
        self.onchain_pay_recipient_spk(recipient_address)?;   // refused here rather than after two payments
        let index = self.onchain_pay_next_index();
        let secret = self.root_key.onchain_pay_secret(index);
        let hash = hex::encode(crate::onchain_pay::hash_of(&secret));
        let w = self.onchain_pay_w(index)?;
        if let Err(e) = self.storage.set(KEY_ONCHAIN_PAY_NEXT_INDEX, index.saturating_add(1).to_string().as_bytes()) {
            log::error!("onchain-pay next-index persist failed: {e}");
        }
        Ok(serde_json::json!({ "index": index, "hash": hash, "release_pubkey": hex::encode(w) }).to_string())
    }

    /// Step 2: the provider's quote, checked, becomes the record (state `quoted`). The checks (v0.6 §3 step 2): B's
    /// bolt11 carries H and exactly amount + release fee + reserve; A's carries its own hash and exactly the provider's
    /// fee + the lock's miner fee; both are the provider's; L is a key; the windows are the agreed ones (refund_blocks
    /// at least 100, stop_release_blocks at least 6, B's expiry at least refund_blocks + 40). `quote_json` is the
    /// provider's answer as it came; the rest is what the page asked for.
    pub fn onchain_pay_record_quote(
        &self, index: u32, quote_json: &str, recipient_address: &str, amount_sats: u64, release_fee_sats: u64, reserve_sats: u64,
        provider_pubkey_hex: &str, endpoint: &str, reserve_index: u32,
    ) -> LijResult<String> {
        use std::str::FromStr;
        let q: serde_json::Value = serde_json::from_str(quote_json).map_err(|_| LijError::Invoice("the quote is not JSON".into()))?;
        let g = |k: &str| q.get(k).cloned().unwrap_or(serde_json::Value::Null);
        let gu = |k: &str| g(k).as_u64();
        self.onchain_pay_recipient_spk(recipient_address)?;
        if amount_sats == 0 { return Err(LijError::Invoice("an on-chain pay needs an amount".into())); }
        let secret = self.root_key.onchain_pay_secret(index);
        let hash = hex::encode(crate::onchain_pay::hash_of(&secret));
        if g("payment_hash").as_str().map(|s| s.to_ascii_lowercase()) != Some(hash.clone()) { return Err(LijError::Invoice("the quote is for another hash".into())); }
        let w = self.onchain_pay_w(index)?;
        let provider = provider_pubkey_hex.trim().to_ascii_lowercase();
        let provider_key = Self::onchain_pay_key33(&provider, "the provider's key")?;
        let l_hex = g("L").as_str().unwrap_or("").to_ascii_lowercase();
        Self::onchain_pay_key33(&l_hex, "the provider's take-back key L")?;
        let lock_sats = amount_sats.saturating_add(release_fee_sats).saturating_add(reserve_sats);
        let provider_fee_sats = gu("provider_fee_sats").ok_or_else(|| LijError::Invoice("the quote has no provider_fee_sats".into()))?;
        let lock_fee_sats = gu("lock_fee_sats").ok_or_else(|| LijError::Invoice("the quote has no lock_fee_sats".into()))?;
        if gu("lock_sats") != Some(lock_sats) { return Err(LijError::Invoice("the quote's lock is not amount + release fee + reserve".into())); }
        let refund_blocks = gu("refund_blocks").unwrap_or(0) as u32;
        let stop_release_blocks = gu("stop_release_blocks").unwrap_or(0) as u32;
        let b_expiry_blocks = gu("b_expiry_blocks").unwrap_or(0) as u32;
        if refund_blocks < 100 || refund_blocks > 1_000 { return Err(LijError::Invoice(format!("the provider's take-back window ({refund_blocks} blocks) is outside 100..1000"))); }
        if stop_release_blocks < 6 || stop_release_blocks >= refund_blocks { return Err(LijError::Invoice("the provider's stop-release margin is not sane".into())); }
        if b_expiry_blocks < refund_blocks.saturating_add(40) { return Err(LijError::Invoice("payment B would expire before the take-back block".into())); }
        let a = g("a"); let b = g("b");
        let a_bolt11 = a.get("bolt11").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let b_bolt11 = b.get("bolt11").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let a_inv = lightning_invoice::Bolt11Invoice::from_str(&a_bolt11).map_err(|e| LijError::Invoice(format!("payment A's invoice does not parse: {e}")))?;
        let b_inv = lightning_invoice::Bolt11Invoice::from_str(&b_bolt11).map_err(|e| LijError::Invoice(format!("payment B's invoice does not parse: {e}")))?;
        if hex::encode(b_inv.payment_hash().to_byte_array()) != hash { return Err(LijError::Invoice("payment B is not under this wallet's hash".into())); }
        if b_inv.amount_milli_satoshis() != Some(lock_sats * 1000) { return Err(LijError::Invoice("payment B's amount is not the lock's".into())); }
        if a_inv.amount_milli_satoshis() != Some((provider_fee_sats + lock_fee_sats) * 1000) { return Err(LijError::Invoice("payment A's amount is not fee + lock fee".into())); }
        let a_hash = hex::encode(a_inv.payment_hash().to_byte_array());
        if a_hash == hash { return Err(LijError::Invoice("payment A must have its own hash".into())); }
        for (inv, name) in [(&a_inv, "A"), (&b_inv, "B")] {
            let payee = inv.payee_pub_key().cloned().unwrap_or_else(|| inv.recover_payee_pub_key());
            if payee.serialize() != provider_key { return Err(LijError::Invoice(format!("payment {name} is not the provider's"))); }
            if inv.network() != self.network.into() { return Err(LijError::Invoice(format!("payment {name} is for another network"))); }
        }
        if (b_inv.min_final_cltv_expiry_delta() as u32) < b_expiry_blocks.saturating_sub(2) { return Err(LijError::Invoice("payment B's expiry is shorter than the quote says".into())); }
        if provider_fee_sats > amount_sats / 10 + 10_000 { return Err(LijError::Invoice("the provider's fee is out of all proportion".into())); }
        let mut recs = self.onchain_pay_load();
        if recs.get(&hash).map(|r| r.is_open()).unwrap_or(false) { return Err(LijError::Invoice("a payment with this hash is already open".into())); }
        let now = current_time_secs();
        let rec = crate::onchain_pay::OnchainPayRecord {
            index, hash: hash.clone(), state: "quoted".into(), provider: provider.clone(), endpoint: endpoint.trim().to_string(),
            recipient: recipient_address.trim().to_string(), amount_sats, release_fee_sats, reserve_sats, lock_sats, provider_fee_sats, lock_fee_sats,
            a_hash, a_bolt11, b_bolt11, l_pubkey: l_hex, w_pubkey: hex::encode(w), refund_blocks, stop_release_blocks, reserve_index,
            created: now, updated: now, t: None, lock_block: None, handover_address: None, lock_txid: None, lock_vout: None,
            lock_seen_txid: None, lock_seen_height: None, release_txid: None, release_hex: None, release_rate_sat_vb: None, release_height: None,
            a_payment_id: None, b_payment_id: None, ended: None, end_reason: None, paid_block: None, walk_from: None,
            // v362: the provider's exact rates when it sends them (adapter 0.122.0) — the lock's, and its six-block suggestion for the release
            lock_rate_sat_kvb: gu("lock_rate_sat_kvb"), release_rate_suggested_sat_kvb: gu("release_rate_sat_kvb"),
            release_rate_sat_kvb: None, release_hex_fast: None, release_txid_fast: None, released_at_block: None, release_replacements: 0,
        };
        recs.insert(hash.clone(), rec.clone());
        self.onchain_pay_save(&recs);
        log::info!("[onchain-pay] quoted index={} hash={} {} sats to {} (lock {}, A {}) via {}…", index, &hash[..16], amount_sats, &rec.recipient, lock_sats, provider_fee_sats + lock_fee_sats, &provider[..16]);
        Ok(serde_json::to_string(&rec).unwrap_or_default())
    }

    /// The page's marks: `paying` (both payments dispatched; their ids), `failed` (a send failed before anything was
    /// held — ended), `returned` (the provider ended it before the lock — ended). LDK's own word (settled, failed back)
    /// comes through the latch; the chain's word through the walk's events.
    pub fn onchain_pay_mark(&self, hash_hex: &str, state: &str, a_payment_id: Option<&str>, b_payment_id: Option<&str>, reason: Option<&str>) -> LijResult<()> {
        let h = hash_hex.trim().to_ascii_lowercase();
        let mut recs = self.onchain_pay_load();
        let rec = recs.get_mut(&h).ok_or_else(|| LijError::Invoice("no such on-chain pay".into()))?;
        let now = current_time_secs();
        match state {
            "paying" => {
                if rec.state != "quoted" && rec.state != "paying" { return Err(LijError::Invoice(format!("cannot mark paying from '{}'", rec.state))); }
                rec.state = "paying".into();
                if let Some(p) = a_payment_id { rec.a_payment_id = Some(p.to_string()); }
                if let Some(p) = b_payment_id { rec.b_payment_id = Some(p.to_string()); }
                if rec.paid_block.is_none() { rec.paid_block = self.ldk_best_block_height(); }
            }
            "failed" | "returned" => {
                if !rec.is_open() { return Err(LijError::Invoice(format!("already ended ({})", rec.state))); }
                if rec.state == "lock_seen" || rec.state == "released" { return Err(LijError::Invoice("the lock is on the chain — it ends by release or take-back, not by a mark".into())); }
                rec.state = state.into(); rec.ended = Some(now); rec.end_reason = reason.map(|s| s.to_string());
            }
            _ => return Err(LijError::Invoice(format!("onchain_pay_mark does not set '{state}'"))),
        }
        rec.updated = now;
        self.onchain_pay_save(&recs);
        Ok(())
    }

    /// The provider's word that the lock went (v0.6 §3 step 6), checked before it is believed: the address it names
    /// must be the one H, W, L and T make, and T must sit inside the agreed bounds. `report_json` is the record as the
    /// provider's status route gives it ({T, handover_address, lock_txids, lock_vout, lock_block, state}). On success the
    /// record turns `locked` and its hand-over script joins the block-filter walk; the walk is asked to re-read from
    /// the lock's block in case it already passed it.
    pub fn onchain_pay_lock_report(&self, hash_hex: &str, report_json: &str) -> LijResult<String> {
        let h = hash_hex.trim().to_ascii_lowercase();
        let r: serde_json::Value = serde_json::from_str(report_json).map_err(|_| LijError::Invoice("the report is not JSON".into()))?;
        let mut recs = self.onchain_pay_load();
        let rec = recs.get_mut(&h).ok_or_else(|| LijError::Invoice("no such on-chain pay".into()))?;
        if !(rec.state == "paying" || rec.state == "quoted" || rec.state == "locked") { return Ok(serde_json::to_string(rec).unwrap_or_default()); }
        let t = r.get("T").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let lock_block = r.get("lock_block").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let address = r.get("handover_address").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let txids: Vec<String> = r.get("lock_txids").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase())).collect()).unwrap_or_default();
        let vout = r.get("lock_vout").and_then(|v| v.as_u64()).map(|v| v as u32);
        if t == 0 || lock_block == 0 || address.is_empty() || txids.is_empty() { return Err(LijError::Invoice("the lock report is incomplete".into())); }
        let hb = Self::onchain_pay_hash32(&rec.hash)?;
        let w = Self::onchain_pay_key33(&rec.w_pubkey, "W")?;
        let l = Self::onchain_pay_key33(&rec.l_pubkey, "L")?;
        // T's bounds are anchored on the lock's block (LDK's own height at paying time can lag the chain; the bounds are
        // sanity, not safety — the wallet's safety is the address check below and its own tip at release time):
        // T within [lock_block + refund_blocks − 4, lock_block + B's expiry − 40], B's expiry as quoted (≥ refund + 40)
        let b_expiry = rec.refund_blocks.saturating_add(40).max(200);
        crate::onchain_pay::check_lock_report(&hb, &w, &l, t, lock_block, rec.refund_blocks, lock_block, b_expiry, &address, self.network)?;
        let was = rec.state.clone();
        rec.t = Some(t); rec.lock_block = Some(lock_block); rec.handover_address = Some(address.clone()); rec.lock_txid = txids.last().cloned(); rec.lock_vout = vout;
        if was != "locked" { rec.state = "locked".into(); rec.walk_from = Some(lock_block); }
        rec.updated = current_time_secs();
        let out = serde_json::to_string(rec).unwrap_or_default();
        self.onchain_pay_save(&recs);
        let last = txids.last().cloned().unwrap_or_default();
        log::info!("[onchain-pay] {} locked at {} by {}…:{:?}, T = {} (block {})", &h[..16], address, &last[..16.min(last.len())], vout, t, lock_block);
        Ok(out)
    }

    /// One past the highest change index any on-chain pay reserved (so two payments never share a reserve address).
    pub fn onchain_pay_reserve_floor(&self) -> u32 {
        self.onchain_pay_load().values().map(|r| r.reserve_index.saturating_add(1)).max().unwrap_or(0)
    }
    /// The hand-over scripts of the open records that have a lock (for the block-filter walk: tier2::CHAIN_HANDOVER).
    pub fn onchain_pay_extras(&self) -> Vec<(u32, bitcoin::ScriptBuf)> {
        let recs = self.onchain_pay_load();
        let mut out = Vec::new();
        for rec in recs.values().filter(|r| r.is_open() && r.t.is_some()) {
            let (Ok(hb), Ok(w), Ok(l)) = (Self::onchain_pay_hash32(&rec.hash), Self::onchain_pay_key33(&rec.w_pubkey, "W"), Self::onchain_pay_key33(&rec.l_pubkey, "L")) else { continue };
            let script = crate::onchain_pay::handover_script(&hb, &w, &l, rec.t.unwrap_or(0));
            out.push((rec.index, bitcoin::ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::hash(script.as_bytes()))));
        }
        out
    }
    /// The lowest block the walk must re-read so a lock it may already have passed is seen (once per lock report).
    pub fn onchain_pay_rewalk_from(&self) -> Option<u32> {
        self.onchain_pay_load().values().filter(|r| r.is_open()).filter_map(|r| r.walk_from).min()
    }
    pub fn onchain_pay_rewalk_done(&self) {
        let mut recs = self.onchain_pay_load();
        let mut changed = false;
        for r in recs.values_mut() { if r.walk_from.is_some() { r.walk_from = None; changed = true; } }
        if changed { self.onchain_pay_save(&recs); }
    }

    /// The walk's events (Tier2View.handover) read into the states: a hand-over output seen in a block with the lock's
    /// amount → `lock_seen` (this wallet's own eyes on the lock: the outpoint the release spends); spent with the secret
    /// → `done`; spent without it → `taken_back` (the provider's take-back at T; B comes back by the latch). `tip` is
    /// the walk's top. Returns how many records changed.
    pub fn onchain_pay_note_events(&self, events: &[crate::tier2_wallet::HandoverEvent], tip: u32) -> usize {
        let mut recs = self.onchain_pay_load();
        let mut changed = 0usize;
        let now = current_time_secs();
        for rec in recs.values_mut().filter(|r| r.is_open() && r.t.is_some()) {
            for ev in events.iter().filter(|e| e.index == rec.index) {
                if ev.value_sats != rec.lock_sats { log::warn!("[onchain-pay] {}: a hand-over output of {} sats (the lock is {}) — ignored", &rec.hash[..16], ev.value_sats, rec.lock_sats); continue; }
                if rec.state == "locked" || (rec.state == "lock_seen" && rec.lock_seen_txid.as_deref() != Some(ev.txid.as_str())) {
                    rec.state = "lock_seen".into(); rec.lock_seen_txid = Some(ev.txid.clone()); rec.lock_vout = Some(ev.vout); rec.lock_seen_height = Some(ev.height); rec.updated = now; rec.walk_from = None; changed += 1;
                    log::info!("[onchain-pay] {}: the lock {}…:{} is in block {} ({} sats) — the release may go until block {}", &rec.hash[..16], &ev.txid[..16], ev.vout, ev.height, ev.value_sats, rec.stop_release_block().unwrap_or(0));
                }
                if let Some(spent) = ev.spent_txid.as_ref() {
                    let secret_hex = hex::encode(self.root_key.onchain_pay_secret(rec.index));
                    if ev.spent_secret_hex.as_deref() == Some(secret_hex.as_str()) {
                        if rec.state != "done" { rec.state = "done".into(); rec.release_txid = Some(spent.clone()); rec.release_height = ev.spent_height; rec.ended = Some(now); rec.end_reason = Some("the recipient was paid".into()); rec.updated = now; changed += 1;
                            log::info!("[onchain-pay] {}: the release {}… is in block {} — done", &rec.hash[..16], &spent[..16], ev.spent_height.unwrap_or(0)); }
                    } else if rec.state != "taken_back" {
                        rec.state = "taken_back".into(); rec.ended = Some(now); rec.end_reason = Some(format!("the provider took its coins back ({}…); payment B returns", &spent[..16])); rec.updated = now; changed += 1;
                        log::warn!("[onchain-pay] {}: the hand-over output was spent by {}… without the secret — taken back", &rec.hash[..16], &spent[..16]);
                    }
                }
            }
            // a lock reported but never seen by the stop block: nothing to release; the take-back ends it at T
            if rec.state == "locked" && rec.stop_release_block().map(|s| tip > s).unwrap_or(false) {
                log::warn!("[onchain-pay] {}: the lock was never seen on the chain by block {} — waiting for the take-back", &rec.hash[..16], tip);
            }
        }
        if changed > 0 { self.onchain_pay_save(&recs); }
        changed
    }

    /// THE RELEASE (v0.6 §3 step 7): from the lock the walk saw to the recipient, the unused reserve back to the
    /// change chain at the record's index, signed by W, the secret in the witness. Only while the lock is seen
    /// (`lock_seen`, or `released` for a faster replacement) and the tip is below the stop block. `rate_sat_vb` 0 =
    /// the quoted release fee over the release's size. Returns {hash, txid, hex, rate_sat_vb, fee_sats, reserve_returned_sats};
    /// the wasm layer broadcasts and marks `released` (onchain_pay_mark_released) — nothing is marked here.
    pub fn onchain_pay_release(&self, hash_hex: &str, rate_sat_vb: u64, tip: u32) -> LijResult<String> {   // the v361 door: a whole sat/vB
        self.onchain_pay_release_kvb(hash_hex, rate_sat_vb.saturating_mul(1000), tip)
    }
    /// v362 (Phase 2 — fractional rates; Phase 3 — the speed-up): the rate in sat per KILO-vbyte (1.2 sat/vB = 1200); 0 =
    /// the quoted release fee over the release's size. Builds the release AND its fast copy at twice the rate (the whole
    /// reserve when the reserve is one release fee — the Black start page's "send the faster one"); both in the answer
    /// (`hex`, `txid`, `hex_fast`, `txid_fast`), with `rate_sat_kvb`. On a `released` record this is the REPLACEMENT the
    /// page's speed-up asks for: the same lock, the same recipient output, a higher fee from the reserve.
    pub fn onchain_pay_release_kvb(&self, hash_hex: &str, rate_sat_kvb: u64, tip: u32) -> LijResult<String> {
        use std::str::FromStr;
        let h = hash_hex.trim().to_ascii_lowercase();
        let recs = self.onchain_pay_load();
        let rec = recs.get(&h).ok_or_else(|| LijError::Invoice("no such on-chain pay".into()))?;
        if !(rec.state == "lock_seen" || rec.state == "released") { return Err(LijError::Invoice(format!("the lock is not on the chain yet ({})", rec.state))); }
        let stop = rec.stop_release_block().unwrap_or(0);
        if tip >= stop { return Err(LijError::Invoice(format!("too late to release: block {tip} is at or past the stop block {stop} — the provider takes its coins back at {}; payment B returns", rec.t.unwrap_or(0)))); }
        let hb = Self::onchain_pay_hash32(&rec.hash)?;
        let w = Self::onchain_pay_key33(&rec.w_pubkey, "W")?;
        let l = Self::onchain_pay_key33(&rec.l_pubkey, "L")?;
        let script = crate::onchain_pay::handover_script(&hb, &w, &l, rec.t.unwrap_or(0));
        let w_key = self.root_key.onchain_pay_release_key(rec.index)?;
        if self.onchain_pay_w(rec.index)? != w { return Err(LijError::Node("the record's W is not this index's release key".into())); }
        let secret = self.root_key.onchain_pay_secret(rec.index);
        if hex::encode(crate::onchain_pay::hash_of(&secret)) != rec.hash { return Err(LijError::Node("the record's index does not derive its hash".into())); }
        let txid = rec.lock_seen_txid.clone().ok_or_else(|| LijError::Invoice("the lock has no txid".into()))?;
        let vout = rec.lock_vout.ok_or_else(|| LijError::Invoice("the lock has no vout".into()))?;
        let lock = bitcoin::OutPoint::new(bitcoin::Txid::from_str(&txid).map_err(|_| LijError::Invoice("the lock's txid is malformed".into()))?, vout);
        let recipient_spk = self.onchain_pay_recipient_spk(&rec.recipient)?;
        let reserve_spk = crate::tier2::change_spk_at(&self.root_key, rec.reserve_index, self.network)?;
        let vb = crate::onchain_pay::release_vbytes(script.len(), recipient_spk.len(), true);
        let rate = if rate_sat_kvb == 0 { (rec.release_fee_sats * 1000 / vb.max(1)).max(crate::onchain_pay::MIN_RATE_SAT_KVB) } else { rate_sat_kvb.max(crate::onchain_pay::MIN_RATE_SAT_KVB) };
        let tx = crate::onchain_pay::build_release(lock, rec.lock_sats, &script, &w_key, &secret, &recipient_spk, rec.amount_sats, &reserve_spk, rate)?;
        let out_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        let reserve_returned = tx.output.get(1).map(|o| o.value.to_sat()).unwrap_or(0);
        // the fast copy: twice the rate — with the reserve one release fee, the reserve output is gone and the fee is the whole rest
        let fast = crate::onchain_pay::build_release(lock, rec.lock_sats, &script, &w_key, &secret, &recipient_spk, rec.amount_sats, &reserve_spk, rate.saturating_mul(2)).ok();
        let fast_fee = fast.as_ref().map(|t| rec.lock_sats - t.output.iter().map(|o| o.value.to_sat()).sum::<u64>());
        Ok(serde_json::json!({
            "hash": rec.hash, "txid": tx.compute_txid().to_string(), "hex": hex::encode(bitcoin::consensus::serialize(&tx)),
            "rate_sat_vb": (rate + 999) / 1000, "rate_sat_kvb": rate, "fee_sats": rec.lock_sats - out_sum, "reserve_returned_sats": reserve_returned, "stop_release_block": stop,
            "txid_fast": fast.as_ref().map(|t| t.compute_txid().to_string()), "hex_fast": fast.as_ref().map(|t| hex::encode(bitcoin::consensus::serialize(t))), "fee_fast_sats": fast_fee,
            "replacement": rec.state == "released", "released_at_block": rec.released_at_block, "release_replacements": rec.release_replacements,
        }).to_string())
    }
    /// The release went out (the wasm layer broadcast it): `released`, with the txid, the hex (the kit carries it) and the rate.
    pub fn onchain_pay_mark_released(&self, hash_hex: &str, txid: &str, hex_s: &str, rate_sat_vb: u64) -> LijResult<()> {
        let h = hash_hex.trim().to_ascii_lowercase();
        let mut recs = self.onchain_pay_load();
        let rec = recs.get_mut(&h).ok_or_else(|| LijError::Invoice("no such on-chain pay".into()))?;
        if !(rec.state == "lock_seen" || rec.state == "released") { return Err(LijError::Invoice(format!("not releasable ({})", rec.state))); }
        rec.state = "released".into(); rec.release_txid = Some(txid.to_ascii_lowercase()); rec.release_hex = Some(hex_s.to_ascii_lowercase()); rec.release_rate_sat_vb = Some(rate_sat_vb); rec.updated = current_time_secs();
        self.onchain_pay_save(&recs);
        log::info!("[onchain-pay] {}: RELEASED by {}… at {} sat/vB", &h[..16], &txid[..16.min(txid.len())], rate_sat_vb);
        Ok(())
    }
    /// v362: the release (or its replacement) went out — the rate in sat/kvB, the fast copy kept for the kit, the block the
    /// first release went out at, the replacement count. A second call on a `released` record is a replacement.
    pub fn onchain_pay_mark_released_v2(&self, hash_hex: &str, txid: &str, hex_s: &str, rate_sat_kvb: u64, hex_fast: Option<&str>, txid_fast: Option<&str>, tip: u32) -> LijResult<()> {
        let h = hash_hex.trim().to_ascii_lowercase();
        let mut recs = self.onchain_pay_load();
        let rec = recs.get_mut(&h).ok_or_else(|| LijError::Invoice("no such on-chain pay".into()))?;
        if !(rec.state == "lock_seen" || rec.state == "released") { return Err(LijError::Invoice(format!("not releasable ({})", rec.state))); }
        let replacement = rec.state == "released";
        if replacement { rec.release_replacements = rec.release_replacements.saturating_add(1); } else { rec.released_at_block = Some(tip); rec.release_replacements = 0; }
        rec.state = "released".into(); rec.release_txid = Some(txid.to_ascii_lowercase()); rec.release_hex = Some(hex_s.to_ascii_lowercase());
        rec.release_rate_sat_kvb = Some(rate_sat_kvb); rec.release_rate_sat_vb = Some((rate_sat_kvb + 999) / 1000);
        rec.release_hex_fast = hex_fast.map(|s| s.to_ascii_lowercase()); rec.release_txid_fast = txid_fast.map(|s| s.to_ascii_lowercase());
        rec.updated = current_time_secs();
        self.onchain_pay_save(&recs);
        log::info!("[onchain-pay] {}: {} by {}… at {} sat/kvB (block {tip})", &h[..16], if replacement { "RELEASE REPLACED" } else { "RELEASED" }, &txid[..16.min(txid.len())], rate_sat_kvb);
        Ok(())
    }

    /// LDK's word on A and B: B settled (the provider collected it with the secret the release published) → `done`;
    /// B failed back → `returned` before the lock, `taken_back` after; A failed back before the lock → `returned`.
    fn onchain_pay_latch(&self, payment_hash_hex: &str, settled: bool) {
        let mut recs = self.onchain_pay_load();
        let now = current_time_secs();
        let mut changed = false;
        for rec in recs.values_mut().filter(|r| r.is_open()) {
            let is_b = rec.hash == payment_hash_hex; let is_a = rec.a_hash == payment_hash_hex;
            if !is_a && !is_b { continue; }
            if is_b && settled {
                if rec.state != "done" { rec.state = "done".into(); rec.ended = Some(now); rec.end_reason = Some("the recipient was paid; the provider collected payment B".into()); changed = true; }
            } else if !settled {
                let after_lock = rec.t.is_some();
                if is_b || (is_a && !after_lock) {
                    let next = if after_lock { "taken_back" } else { "returned" };
                    if rec.state != next { rec.state = next.into(); rec.ended = Some(now); rec.end_reason = Some(if is_b { "payment B came back".into() } else { "payment A came back before the lock".into() }); changed = true; }
                }
            }
            if changed { rec.updated = now; log::info!("[onchain-pay] {} → {} (LDK: {} {})", &rec.hash[..16], rec.state, if is_b { "B" } else { "A" }, if settled { "settled" } else { "failed back" }); }
        }
        if changed { self.onchain_pay_save(&recs); }
    }

    /// One record, as JSON (the wasm's pay step reads A's and B's invoices from here — never from the page).
    pub fn onchain_pay_record_json(&self, hash_hex: &str) -> LijResult<String> {
        let h = hash_hex.trim().to_ascii_lowercase();
        let recs = self.onchain_pay_load();
        let rec = recs.get(&h).ok_or_else(|| LijError::Invoice("no such on-chain pay".into()))?;
        serde_json::to_string(rec).map_err(|e| LijError::Node(format!("record: {e}")))
    }

    /// Every on-chain pay, newest first, with LDK's current word folded in for the open ones.
    pub fn onchain_pay_status_json(&self) -> String {
        use lightning::ln::channelmanager::RecentPaymentDetails as RPD;
        if let Some(cm) = self.channel_manager.as_ref() {
            for p in cm.list_recent_payments() {
                match p {
                    RPD::Fulfilled { payment_hash: Some(h), .. } => self.onchain_pay_latch(&hex::encode(h.0), true),
                    RPD::Abandoned { payment_hash, .. } => self.onchain_pay_latch(&hex::encode(payment_hash.0), false),
                    _ => {}
                }
            }
        }
        let recs = self.onchain_pay_load();
        let mut v: Vec<&crate::onchain_pay::OnchainPayRecord> = recs.values().collect();
        v.sort_by(|a, b| (b.created, b.index).cmp(&(a.created, a.index)));   // newest first; the index breaks a same-second tie
        serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())
    }

    /// The Black start kit's leg (v0.6 §10): the open on-chain pays — what is locked where, the stop block, and the
    /// signed release when one went out (so /recover can send it again). No new signing: a phone lost before the
    /// release never releases; the provider takes its coins back at T and payment B returns to the Lightning balance
    /// (its in-flight HTLC is already an `htlcs` leg of the channel's entry).
    fn onchain_pay_kit_leg(&self) -> Vec<serde_json::Value> {
        let recs = self.onchain_pay_load();
        let mut v: Vec<&crate::onchain_pay::OnchainPayRecord> = recs.values().filter(|r| r.is_open()).collect();
        v.sort_by(|a, b| (a.created, a.index).cmp(&(b.created, b.index)));
        v.into_iter().map(|r| serde_json::json!({
            "hash": r.hash, "state": r.state, "amount_sats": r.amount_sats, "recipient": r.recipient, "lock_sats": r.lock_sats,
            "handover_address": r.handover_address, "lock_txid": r.lock_seen_txid.clone().or(r.lock_txid.clone()), "lock_vout": r.lock_vout,
            "t": r.t, "stop_release_block": r.stop_release_block(), "release_txid": r.release_txid, "release_hex": r.release_hex,
            "release_txid_fast": r.release_txid_fast, "release_hex_fast": r.release_hex_fast,   // v362: the copy at twice the rate — the whole reserve
            "provider": r.provider, "created": r.created,
        })).collect()
    }

    pub fn create_invoice(
        &self,
        amount_sats: Option<u64>,
        memo: &str,
        expiry_seconds: u64,
    ) -> LijResult<InvoiceResult> {
        require_can_receive(self.sync_state.current())?;
        log::info!("Creating invoice: {:?} sats, memo={}", amount_sats, memo);
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        let amt_msat = amount_sats.map(|s| s * 1000);

        let (payment_hash, payment_secret) = cm
            .create_inbound_payment(amt_msat, expiry_seconds as u32, None)
            .map_err(|()| LijError::Invoice("create_inbound_payment failed".into()))?;

        // v168: capture the secret (hex) before it is moved into the builder.
        // Registered with the LSP out-of-band (hash-keyed) for trampoline
        // settles of held forwards.
        let payment_secret_hex = hex::encode(payment_secret.0);

        let currency = match self.network {
            Network::Bitcoin => Currency::Bitcoin,
            Network::Testnet => Currency::BitcoinTestnet,
            Network::Signet  => Currency::Signet,
            Network::Regtest => Currency::Regtest,
            _                => Currency::Bitcoin,
        };

        let duration_since_epoch = std::time::Duration::from_secs(current_time_secs());

        // LSP fallback fees if counterparty.forwarding_info is None.
        // Verified from `lncli feereport` on the provider's node: LiJ-Node uses LND
        // defaults (1 sat base, 1 ppm, 80 blocks CLTV delta).
        let lsp_default_fee_base_msat: u32     = 1000;
        let lsp_default_fee_proportional: u32  = 1;
        let lsp_default_cltv_expiry_delta: u16 = 80;

        let route_hints: Vec<RouteHint> = cm.list_usable_channels().into_iter()
            .filter(|ch| !ch.is_announced)
            .filter(|ch| ch.inbound_capacity_msat >= amt_msat.unwrap_or(0))
            .filter_map(|ch| {
                let scid = ch.inbound_scid_alias.or(ch.short_channel_id)?;
                let (fee_base, fee_ppm, cltv_delta) = ch.counterparty.forwarding_info
                    .as_ref()
                    .map(|f| (f.fee_base_msat, f.fee_proportional_millionths, f.cltv_expiry_delta))
                    .unwrap_or((
                        lsp_default_fee_base_msat,
                        lsp_default_fee_proportional,
                        lsp_default_cltv_expiry_delta,
                    ));
                Some(RouteHint(vec![RouteHintHop {
                    src_node_id: ch.counterparty.node_id,
                    short_channel_id: scid,
                    fees: RoutingFees {
                        base_msat: fee_base,
                        proportional_millionths: fee_ppm,
                    },
                    cltv_expiry_delta: cltv_delta,
                    htlc_minimum_msat: None,
                    htlc_maximum_msat: None,
                }]))
            })
            .collect();

        log::info!("Built {} route hint(s) for invoice", route_hints.len());

        let payment_hash_obj = sha256::Hash::from_slice(&payment_hash.0)
            .map_err(|e| LijError::Invoice(format!("payment_hash hash: {:?}", e)))?;

        let mut builder = InvoiceBuilder::new(currency)
            .description(memo.to_string())
            .duration_since_epoch(duration_since_epoch)
            .payee_pub_key(cm.get_our_node_id())
            .payment_hash(payment_hash_obj)
            .payment_secret(payment_secret)
            .basic_mpp()
            .min_final_cltv_expiry_delta(LIJ_INVOICE_FINAL_CLTV)
            .expiry_time(std::time::Duration::from_secs(expiry_seconds));

        if let Some(amt) = amt_msat {
            builder = builder.amount_milli_satoshis(amt);
        }
        for hint in route_hints {
            builder = builder.private_route(hint);
        }

        let raw_invoice = builder.build_raw()
            .map_err(|e| LijError::Invoice(format!("build_raw: {:?}", e)))?;

        // Sign by directly hashing+signing the &Message that LDK provides.
        // Avoids needing bech32::ToBase32 trait (would require adding
        // bech32 to Cargo.toml as a direct dep).
        let secret_key = self.keys_manager.get_node_secret_key();
        let signed_raw = raw_invoice
            .sign::<_, ()>(|message| {
                let secp = bitcoin::secp256k1::Secp256k1::signing_only();
                Ok(secp.sign_ecdsa_recoverable(message, &secret_key))
            })
            .map_err(|_| LijError::Invoice("sign failed".into()))?;

        let invoice = Bolt11Invoice::from_signed(signed_raw)
            .map_err(|e| LijError::Invoice(format!("from_signed: {:?}", e)))?;

        let bolt11 = invoice.to_string();
        let payment_hash_hex = hex::encode(&invoice.payment_hash()[..]);
        self.persist_channel_manager()?;
        log::info!("Invoice created: {}…", &bolt11[..30.min(bolt11.len())]);
        Ok(InvoiceResult { bolt11, payment_hash: payment_hash_hex, amount_sats, expiry_seconds, payment_secret: payment_secret_hex })
    }

    /// v0.16 Phase C: Build a Lightning invoice with an LSPS2 JIT channel
    /// route_hint, using a promise the caller already obtained from the LSP.
    ///
    /// SYNCHRONOUS — caller must have already called the LSP's get_info and
    /// /lsps2/buy before invoking this. Splitting the flow this way lets the
    /// WASM layer hold the wallet mutex only during this sync build, not
    /// across the network round-trips. Matches the v8 send-path discipline
    /// that fixed mutex_no_threads panics on long fetches.
    ///
    /// The invoice's sole route_hint uses:
    ///   - src_node_id      = LSP pubkey from the buy response
    ///   - short_channel_id = JIT alias from the buy response (16 hex → u64)
    ///   - fees             = from get_info (base_fee_msat, fee_ppm)
    ///   - cltv_expiry_delta = 80 (LiJ-Node LND policy. TODO: surface in get_info.)
    ///
    /// When the payer's HTLC arrives at the LSP carrying this SCID, Phase D's
    /// htlc-interceptor will recognize the promise, open a zero-conf channel
    /// to this wallet, and forward the HTLC over it.
    pub fn build_invoice_with_jit_promise(
        &self,
        amount_sats: u64,
        memo: &str,
        expiry_seconds: u64,
        info: &crate::lsps2::Lsps2GetInfoResponse,
        buy: crate::lsps2::Lsps2BuyResponse,
    ) -> LijResult<InvoiceWithJitResult> {
        require_can_receive(self.sync_state.current())?;
        log::info!(
            "Building JIT invoice: {} sats, memo={}, scid={}",
            amount_sats, memo, buy.jit_channel_scid
        );

        // Validate payment size is within LSP's range (cheap; sub-microsecond).
        let amount_msat = amount_sats * 1000;
        let min_msat = info.min_payment_size_msat_u64()?;
        let max_msat = info.max_payment_size_msat_u64()?;
        if amount_msat < min_msat {
            return Err(LijError::Lsp(format!(
                "JIT payment too small: {} msat (LSP minimum {})", amount_msat, min_msat
            )));
        }
        if amount_msat > max_msat {
            return Err(LijError::Lsp(format!(
                "JIT payment too large: {} msat (LSP maximum {})", amount_msat, max_msat
            )));
        }

        // Parse SCID alias (16 hex chars → u64) and LSP pubkey.
        let jit_scid_u64 = u64::from_str_radix(&buy.jit_channel_scid, 16)
            .map_err(|e| LijError::Invoice(format!("Invalid jit_channel_scid hex: {e}")))?;
        let lsp_pubkey_bytes = hex::decode(&buy.lsp_pubkey)
            .map_err(|e| LijError::Invoice(format!("Invalid lsp_pubkey hex: {e}")))?;
        let lsp_pubkey = bitcoin::secp256k1::PublicKey::from_slice(&lsp_pubkey_bytes)
            .map_err(|e| LijError::Invoice(format!("Invalid lsp_pubkey: {e}")))?;

        // JIT (channel-opening) invoice: the LSP's compensation is the one-time
        // channel-open fee (buy.fee_msat), collected by INFLATING the invoice
        // amount (see amount_milli_satoshis below) and deducted by the LSP from
        // the forwarded HTLC. The route_hint therefore charges ZERO routing fee:
        // if it also charged the ongoing base/ppm, that spread would be taken on
        // top of the open-fee deduction, so the forward would land BELOW what
        // create_inbound_payment expects -> the wallet rejects as underpayment.
        // (Ongoing per-payment routing fees apply to LATER receives over the
        // established channel via create_invoice -- not to this opening payment.)
        // If channel_open_fee_sats is ever 0 (collect-via-flow model), gross ==
        // net, nothing is deducted, and this still settles cleanly.
        let jit_hint_base_msat: u32 = 0;
        let jit_hint_ppm: u32 = 0;
        let cltv_expiry_delta: u16 = 80;  // LiJ-Node LND policy. TODO: surface in get_info.

        let jit_hint = RouteHint(vec![RouteHintHop {
            src_node_id: lsp_pubkey,
            short_channel_id: jit_scid_u64,
            fees: RoutingFees {
                base_msat: jit_hint_base_msat,
                proportional_millionths: jit_hint_ppm,
            },
            cltv_expiry_delta,
            htlc_minimum_msat: None,
            htlc_maximum_msat: None,
        }]);

        log::info!(
            "JIT route_hint: scid={} lsp_pubkey={}... base={} ppm={} cltv={} (open fee charged via invoice inflation, not the route hint)",
            buy.jit_channel_scid, &buy.lsp_pubkey[..16], jit_hint_base_msat, jit_hint_ppm, cltv_expiry_delta
        );

        // Build the invoice — pattern mirrors create_invoice() above.
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        // v217 (S36, O5 full balance availability): the payer-funds-the-floor
        // prefund rides INSIDE the expected amount — the three coupled numbers
        // (buy payment_size, this expected amount, the registered secret total)
        // all equal amount + prefund, so the adapter's completeness gross, its
        // final-hop mpp total, and LDK's claim check agree to the msat. The
        // forward (gross − open_fee) then settles EXACTLY at net_expected.
        let prefund_msat = buy.prefund_msat_u64();
        let net_expected_msat = amount_msat.saturating_add(prefund_msat);
        let (payment_hash, payment_secret) = cm
            .create_inbound_payment(Some(net_expected_msat), expiry_seconds as u32, None)
            .map_err(|()| LijError::Invoice("create_inbound_payment failed".into()))?;

        let currency = match self.network {
            Network::Bitcoin => Currency::Bitcoin,
            Network::Testnet => Currency::BitcoinTestnet,
            Network::Signet  => Currency::Signet,
            Network::Regtest => Currency::Regtest,
            _                => Currency::Bitcoin,
        };

        let duration_since_epoch = std::time::Duration::from_secs(current_time_secs());
        let payment_hash_obj = sha256::Hash::from_slice(&payment_hash.0)
            .map_err(|e| LijError::Invoice(format!("payment_hash hash: {:?}", e)))?;

        // Capture the payment_secret (hex) before it is moved into the builder.
        // Sent to the LSP out-of-band via /lsps2/register_secret (Option B) so it
        // can rebuild the final hop in sendToRouteV2. NOT the preimage.
        let payment_secret_hex = hex::encode(payment_secret.0);

        // Inflate the invoice by the LSP's one-time channel-open fee so the PAYER
        // covers it and the wallet still receives the full requested amount.
        // amount_msat (net) was registered as the create_inbound_payment minimum
        // above; the LSP deducts open_fee_msat from the forward, so the net
        // forward of (gross - open_fee) == amount_msat and settles exactly.
        let open_fee_msat = buy.fee_msat_u64()?;
        // v217 (O5): gross = amount + prefund + open fee — the payer funds the
        // floor; the 400 lands on the USER'S side and leaves with them at close.
        let gross_msat = net_expected_msat.saturating_add(open_fee_msat);
        log::info!("JIT invoice math (O5): requested={} + prefund={} + open_fee={} = gross={} msat",
            amount_msat, prefund_msat, open_fee_msat, gross_msat);

        let builder = InvoiceBuilder::new(currency)
            .description(memo.to_string())
            .duration_since_epoch(duration_since_epoch)
            .payee_pub_key(cm.get_our_node_id())
            .payment_hash(payment_hash_obj)
            .payment_secret(payment_secret)
            .basic_mpp()
            .min_final_cltv_expiry_delta(LIJ_INVOICE_FINAL_CLTV)
            .expiry_time(std::time::Duration::from_secs(expiry_seconds))
            .amount_milli_satoshis(gross_msat)
            .private_route(jit_hint);

        let raw_invoice = builder.build_raw()
            .map_err(|e| LijError::Invoice(format!("build_raw: {:?}", e)))?;

        let secret_key = self.keys_manager.get_node_secret_key();
        let signed_raw = raw_invoice
            .sign::<_, ()>(|message| {
                let secp = bitcoin::secp256k1::Secp256k1::signing_only();
                Ok(secp.sign_ecdsa_recoverable(message, &secret_key))
            })
            .map_err(|_| LijError::Invoice("sign failed".into()))?;

        let invoice = Bolt11Invoice::from_signed(signed_raw)
            .map_err(|e| LijError::Invoice(format!("from_signed: {:?}", e)))?;

        let bolt11 = invoice.to_string();
        let payment_hash_hex = hex::encode(&invoice.payment_hash()[..]);
        self.persist_channel_manager()?;
        log::info!("JIT invoice created: {}…", &bolt11[..30.min(bolt11.len())]);

        Ok(InvoiceWithJitResult {
            invoice: InvoiceResult {
                payment_secret: payment_secret_hex.clone(),
                bolt11,
                payment_hash: payment_hash_hex,
                amount_sats: Some(amount_sats),
                expiry_seconds,
            },
            jit: InvoiceJitInfo {
                jit_channel_scid:   buy.jit_channel_scid,
                lsp_pubkey:         buy.lsp_pubkey,
                fee_msat:           buy.fee_msat,
                prefund_msat:       buy.prefund_msat.clone().unwrap_or_else(|| "0".into()),   // v217 (O5)
                promise_expires_at: buy.promise_expires_at,
                human_summary:      buy.human_summary,
            },
            payment_secret_hex,
        })
    }

    /// v188 (S27): OPEN-AMOUNT JIT invoice — the zero-amount sibling of
    /// build_invoice_with_jit_promise. Differences, each deliberate:
    ///   - no payment-size validation (there is no size; the adapter's
    ///     per-shard floor + ceiling env govern at forward time);
    ///   - create_inbound_payment(None): LDK claims WHATEVER total the
    ///     payer's final hop declares — which the adapter sets to
    ///     (observed sum − fee) at quiescence flush, so the deduction can
    ///     never break claim equality (design final v2);
    ///   - NO invoice inflation (nothing to inflate); the LSP's
    ///     compensation is the variable deduction, priced to senders via
    ///     the route hint: base=0, ppm = info.variable.fee_ppm;
    ///   - amountless InvoiceBuilder — basic_mpp KEPT (essential: this
    ///     whole arc exists so zero-amount invoices can shard).
    /// Fixed-mode builder above is byte-untouched (prime directive).
    pub fn build_open_invoice_with_jit_promise(
        &self,
        memo: &str,
        expiry_seconds: u64,
        info: &crate::lsps2::Lsps2GetInfoResponse,
        buy: crate::lsps2::Lsps2BuyResponse,
    ) -> LijResult<InvoiceWithJitResult> {
        require_can_receive(self.sync_state.current())?;

        let variable = info.variable.as_ref()
            .filter(|v| v.enabled)
            .ok_or_else(|| LijError::Lsp(
                "This LSP does not support open-amount JIT invoices yet — \
                 enter an amount, or wait for the LSP to enable variable mode".into()))?;

        log::info!(
            "Building OPEN JIT invoice (zero-amount): memo={}, scid={}, hint ppm={} (variable mode)",
            memo, buy.jit_channel_scid, variable.fee_ppm
        );

        let jit_scid_u64 = u64::from_str_radix(&buy.jit_channel_scid, 16)
            .map_err(|e| LijError::Invoice(format!("Invalid jit_channel_scid hex: {e}")))?;
        let lsp_pubkey_bytes = hex::decode(&buy.lsp_pubkey)
            .map_err(|e| LijError::Invoice(format!("Invalid lsp_pubkey hex: {e}")))?;
        let lsp_pubkey = bitcoin::secp256k1::PublicKey::from_slice(&lsp_pubkey_bytes)
            .map_err(|e| LijError::Invoice(format!("Invalid lsp_pubkey: {e}")))?;

        // Variable-mode hint: senders price the LSP's deduction as an
        // ordinary routing fee. base=0 (a per-shard base would multiply by
        // shard count); min_fee is enforced adapter-side at flush — safe
        // with an amountless claim (see doc above).
        let cltv_expiry_delta: u16 = 80;  // LiJ-Node LND policy, same as fixed.
        let ppm_u32: u32 = u32::try_from(variable.fee_ppm)
            .map_err(|_| LijError::Lsp("variable.fee_ppm exceeds u32".into()))?;
        let jit_hint = RouteHint(vec![RouteHintHop {
            src_node_id: lsp_pubkey,
            short_channel_id: jit_scid_u64,
            fees: RoutingFees {
                base_msat: 0,
                proportional_millionths: ppm_u32,
            },
            cltv_expiry_delta,
            htlc_minimum_msat: None,
            htlc_maximum_msat: None,
        }]);

        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        let (payment_hash, payment_secret) = cm
            .create_inbound_payment(None, expiry_seconds as u32, None)
            .map_err(|()| LijError::Invoice("create_inbound_payment failed".into()))?;

        let currency = match self.network {
            Network::Bitcoin => Currency::Bitcoin,
            Network::Testnet => Currency::BitcoinTestnet,
            Network::Signet  => Currency::Signet,
            Network::Regtest => Currency::Regtest,
            _                => Currency::Bitcoin,
        };

        let duration_since_epoch = std::time::Duration::from_secs(current_time_secs());
        let payment_hash_obj = sha256::Hash::from_slice(&payment_hash.0)
            .map_err(|e| LijError::Invoice(format!("payment_hash hash: {:?}", e)))?;

        // Registered out-of-band via /lsps2/register_secret with total_msat=0
        // — the VARIABLE SENTINEL. The adapter fills the real total at flush.
        let payment_secret_hex = hex::encode(payment_secret.0);

        let builder = InvoiceBuilder::new(currency)
            .description(memo.to_string())
            .duration_since_epoch(duration_since_epoch)
            .payee_pub_key(cm.get_our_node_id())
            .payment_hash(payment_hash_obj)
            .payment_secret(payment_secret)
            .basic_mpp()
            .min_final_cltv_expiry_delta(LIJ_INVOICE_FINAL_CLTV)
            .expiry_time(std::time::Duration::from_secs(expiry_seconds))
            .private_route(jit_hint);

        let raw_invoice = builder.build_raw()
            .map_err(|e| LijError::Invoice(format!("build_raw: {:?}", e)))?;

        let secret_key = self.keys_manager.get_node_secret_key();
        let signed_raw = raw_invoice
            .sign::<_, ()>(|message| {
                let secp = bitcoin::secp256k1::Secp256k1::signing_only();
                Ok(secp.sign_ecdsa_recoverable(message, &secret_key))
            })
            .map_err(|_| LijError::Invoice("sign failed".into()))?;

        let invoice = Bolt11Invoice::from_signed(signed_raw)
            .map_err(|e| LijError::Invoice(format!("from_signed: {:?}", e)))?;

        let bolt11 = invoice.to_string();
        let payment_hash_hex = hex::encode(&invoice.payment_hash()[..]);
        self.persist_channel_manager()?;
        log::info!("OPEN JIT invoice created: {}…", &bolt11[..30.min(bolt11.len())]);

        Ok(InvoiceWithJitResult {
            invoice: InvoiceResult {
                payment_secret: payment_secret_hex.clone(),
                bolt11,
                payment_hash: payment_hash_hex,
                amount_sats: None,
                expiry_seconds,
            },
            jit: InvoiceJitInfo {
                jit_channel_scid:   buy.jit_channel_scid,
                lsp_pubkey:         buy.lsp_pubkey,
                fee_msat:           buy.fee_msat,
                // v217 (O5): open-amount invoices CANNOT charge a payer-funds
                // prefund (no amount to inflate) — honest zero by design; the
                // adapter's stamp on variable buys goes deliberately unused.
                prefund_msat:       "0".to_string(),
                promise_expires_at: buy.promise_expires_at,
                human_summary:      buy.human_summary,
            },
            payment_secret_hex,
        })
    }

    // ── Payment ───────────────────────────────────────────────────────────────

    pub async fn send_payment(&self, bolt11: &str) -> LijResult<PaymentResult> {
    require_can_send(self.sync_state.current())?;
    log::info!("Sending: {}…", &bolt11[..20.min(bolt11.len())]);
    let cm = self.channel_manager.as_ref()
        .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

    let invoice = bolt11.trim().parse::<lightning_invoice::Bolt11Invoice>()
        .map_err(|e| LijError::Payment(format!("Invalid invoice: {:?}", e)))?;

    // v194 (S29): this legacy direct-send path has no amount parameter —
    // an amountless invoice cannot work here; say so in words instead of
    // LDK's unit error.
    if invoice.amount_milli_satoshis().is_none() {
        return Err(LijError::Payment(
            "Invoice has no amount \u{2014} this send path needs an amount-bearing invoice".into(),
        ));
    }

    let (payment_hash, recipient_onion, route_params) =
        payment_parameters_from_invoice(&invoice)
        .map_err(|e| LijError::Payment(format!("Invoice params error: {:?}", e)))?;

    let payment_id = lightning::ln::channelmanager::PaymentId(payment_hash.0);

    // Use send_payment directly — avoids internal SystemTime::now() calls
    // that panic on WASM target
    match cm.send_payment(
        payment_hash,
        recipient_onion,
        payment_id,
        route_params,
        Retry::Attempts(0), // No retries — avoids stale payment cleanup timer
    ) {
        Ok(_) => {
            log::info!("Payment initiated");
            Ok(PaymentResult { success: true, preimage: None, fee_sats: None, fee_msat: None, error: None })
        }
        Err(e) => {
            let msg = format!("{:?}", e);
            log::warn!("Payment failed: {}", msg);
            Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(msg) })
        }
    }
}

    /// Phase 10b — Send a Lightning payment using a route obtained from the LSP.
    ///
    /// Architecture:
    ///   1. Decode invoice → extract payment_hash, amount, dest pubkey, payment_secret
    ///   2. Look up active LSP's route_endpoint + route_macaroon
    ///   3. HTTP fetch route from LSP's QueryRoutes endpoint (LND-format)
    ///   4. Convert LND-format route → LDK Route struct
    ///   5. Call cm.send_payment_with_route() — bypasses LDK path-finding
    ///
    /// FUTURE: failover to alternate LSPs (Path B fallback to wallet-side
    /// path-finding) is deferred until LIJOX spec defines the fallback
    /// ordering and until no-std migration unblocks client-side RGS.
    #[cfg(target_arch = "wasm32")]
    pub async fn send_payment_via_lsp_route(
        &self,
        bolt11: &str,
        route_endpoint: &str,
        route_macaroon_hex: &str,
    ) -> LijResult<PaymentResult> {
        // v8: thin compat wrapper. The real work is split into prepare + apply
        // so the WASM-side wrapper can release the wallet mutex during the HTTP
        // fetch. This wrapper, kept for backwards compatibility with v7's
        // doSend(), still holds the lock across the await — callers using the
        // new retry mechanism should call send_payment_with_retries instead.
        let prep = self.prepare_lsp_route_request(bolt11, route_endpoint, &[], None)?;
        let response_text = fetch_post_with_macaroon(
            &prep.url, route_macaroon_hex, &prep.request_body,
        ).await?;
        self.apply_lsp_route_and_send(&response_text, &prep)
    }

    /// v8 (Phase 10b prep step, sync, lock-friendly): Build the adapter
    /// /v1/route/build POST request from the invoice. Returns everything the
    /// downstream apply step needs after the HTTP round-trip — including the
    /// payment_hash so callers can poll for an outcome.
    ///
    /// `excluded_pairs` is a list of (from_pubkey, to_pubkey) compressed-33-byte
    /// channel edges that should be EXCLUDED from path-finding on this attempt.
    /// Used by send_payment_with_retries to retry around a hop that failed on
    /// a prior attempt. Empty for first attempt.
    #[cfg(target_arch = "wasm32")]
    pub fn prepare_lsp_route_request(
        &self,
        bolt11: &str,
        route_endpoint: &str,
        excluded_pairs: &[(Vec<u8>, Vec<u8>)],
        // MPP (v158): when Some(sats), request a route for THIS part amount
        // instead of the invoice's full amount. Single-path callers pass None
        // (unchanged behaviour). Identity fields (payment_hash, recipient_onion,
        // final_cltv_delta) are invoice-derived and identical across parts; only
        // the request body's amount_sat differs per part.
        override_amount_sat: Option<u64>,
    ) -> LijResult<LspRoutePreparation> {
        self.prepare_lsp_route_request_msat(bolt11, route_endpoint, excluded_pairs, override_amount_sat.map(|s| s.saturating_mul(1000)))
    }

    /// S45 (DP, "truly 0"): the same preparation with a MILLISAT override, so a
    /// Max send can carry the exact sub-sat amount. The route request to the
    /// LSP still says whole sats (its API); LND prices the hop fee with integer
    /// division, so the quoted fee for floor(sats) is never below what LND
    /// requires for the exact msat amount.
    #[cfg(target_arch = "wasm32")]
    pub fn prepare_lsp_route_request_msat(
        &self,
        bolt11: &str,
        route_endpoint: &str,
        excluded_pairs: &[(Vec<u8>, Vec<u8>)],
        override_amount_msat: Option<u64>,
    ) -> LijResult<LspRoutePreparation> {
        self.prepare_lsp_route_request_full(bolt11, route_endpoint, excluded_pairs, &[], override_amount_msat)
    }

    /// v353 (S63, pathfinding r9 §3c — DP 2026-10-25: "after a node's first refusal, the next ask should avoid the
    /// whole node"): the same preparation with `ignored_nodes` — the 33-byte keys of nodes that refused on an earlier
    /// try of this send; they ride the ask as `ignored_nodes` (hex), which adapter 0.113.0 passes to LND's QueryRoutes.
    #[cfg(target_arch = "wasm32")]
    pub fn prepare_lsp_route_request_full(
        &self,
        bolt11: &str,
        route_endpoint: &str,
        excluded_pairs: &[(Vec<u8>, Vec<u8>)],
        ignored_nodes: &[Vec<u8>],
        override_amount_msat: Option<u64>,
    ) -> LijResult<LspRoutePreparation> {
        let override_amount_sat: Option<u64> = override_amount_msat.map(|m| m / 1000);
        require_can_send(self.sync_state.current())?;
        log::info!("Phase10b: prepare request for {}…", &bolt11[..20.min(bolt11.len())]);

        // Channel manager must exist at apply time too, but we don't need a
        // borrow now — only confirm it's initialized.
        let _ = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        // BOLT 12 Step 1: the one reading (pay_text) — an invoice, or the handle of an offer's invoice in its open form.
        let pay = pay_text(bolt11)?;

        // v194 (S29): the v187 treatment, applied to the Phase10b prepare —
        // payment_parameters_from_invoice ERRORS on amountless invoices, and
        // only the identity pair is used here (route_params was already
        // discarded; the B1 override below supplies the user amount).
        // Amount-ful invoices take the ORIGINAL call (now inside PayText::identity).
        let (payment_hash, recipient_onion) = pay.identity()?;

        // v8: generate a FRESH PaymentId per prepare call. We can't reuse the
        // same PaymentId across retries because LDK keeps Retryable state for
        // any previously-submitted payment_id (send_payment_with_route never
        // auto-retries on user-routes — only the LDK router does). PaymentHash
        // is the constant across retries; PaymentId differs.
        // 32 random bytes from the KeysManager's entropy source.
        use lightning::sign::EntropySource;
        let payment_id_bytes = self.keys_manager.get_secure_random_bytes();
        let payment_id = lightning::ln::channelmanager::PaymentId(payment_id_bytes);
        let dest_pubkey_hex = pay.dest_pubkey_hex();
        let invoice_amount_msat = pay.amount_msat()
            // B1 (S25): open invoices — the caller's override carries the
            // user amount; the match below then selects the same value.
            .or(override_amount_sat.map(|s| s.saturating_mul(1000)))
            .ok_or_else(|| LijError::Payment("Invoice has no amount \u{2014} enter one to pay this open invoice".into()))?;
        // MPP (v158): route-build uses the part amount when overridden, else the
        // invoice's full amount. Identity (hash/secret/cltv) is unaffected.
        let amount_msat = match override_amount_msat {
            Some(m) => m,
            None => invoice_amount_msat,
        };
        // v391: a payment the wallet's own channels will not send — too small for every one of them, fees included — is
        // refused HERE, before a route is asked for, and named as that (the page says it in plain words).
        if let Some(min) = self.own_channel_minimum_over(amount_msat) {
            if clearly_below_minimum(amount_msat, min) {
                return Err(LijError::Payment(format!("own_channel_minimum:{} — the wallet's own channel sends no payment below this right now", min)));
            }
        }
        let amount_sats = amount_msat / 1000;
        let final_cltv_delta = pay.final_cltv_delta();

        // Build route_hints JSON from invoice's BOLT11 hint set (see v7 comments
        // above for LDK→LND field mapping). Empty array = no hints. (The building is in PayText::route_hints_json.)
        let route_hints_json: Vec<serde_json::Value> = pay.route_hints_json();

        // v8: build ignored_pairs JSON. Adapter v0.13+ accepts this and passes
        // through to LND's QueryRoutes ignored_pairs field for retry-with-
        // exclusion. Hex pubkeys go on the wire; adapter does the hex→base64
        // conversion for LND REST.
        let ignored_pairs_json: Vec<serde_json::Value> = excluded_pairs.iter().map(|(from, to)| {
            serde_json::json!({
                "from": hex::encode(from),
                "to":   hex::encode(to),
            })
        }).collect();

        let url = format!("{}/v1/route/build", route_endpoint.trim_end_matches('/'));
        let mut body_map = serde_json::Map::new();
        body_map.insert("destination".to_string(), serde_json::Value::String(dest_pubkey_hex.clone()));
        body_map.insert("amount_sat".to_string(), serde_json::Value::from(amount_sats));
        body_map.insert("route_hints".to_string(), serde_json::Value::Array(route_hints_json.clone()));
        if !ignored_pairs_json.is_empty() {
            body_map.insert("ignored_pairs".to_string(),
                serde_json::Value::Array(ignored_pairs_json));
        }
        if !ignored_nodes.is_empty() {   // v353 (§3c): the nodes that refused — the whole node, not one of its channels
            body_map.insert("ignored_nodes".to_string(),
                serde_json::Value::Array(ignored_nodes.iter().map(|n| serde_json::Value::String(hex::encode(n))).collect()));
        }
        // v353 (§3a): the payment hash rides the ask, so the provider can remember which routes it handed out for it
        // and later accept only a routing report that names pairs on those routes (an older adapter ignores the field)
        body_map.insert("payment_hash".to_string(), serde_json::Value::String(hex::encode(payment_hash.0)));
        // v419 (S78 Thu 2026-12-17, DP on Q4 "Agreed" — docs/design/nwc/nwc-instant-ok-r6.md, C5): THE NWC FEE CAP IS
        // NAMED TO THE PROVIDER. A payment a Nostr app asked for is known to the engine by its payment hash (nwc.rs,
        // the fee-cap list); for such a payment the request names `fee_limit_sat` — the whole payment's cap, rounded
        // up to a sat, also on each shard's request. The provider hands it to LND and refuses to hand out a dearer
        // route (adapter 0.155.0). NO ENTRY FOR THE HASH — EVERY OTHER SEND — AND THIS LINE ADDS NOTHING: the request
        // is built as it always was.
        if let Some(cap_msat) = crate::nwc::fee_cap_for(&hex::encode(payment_hash.0), crate::tier2_wallet::now_ms()) {
            body_map.insert("fee_limit_sat".to_string(), serde_json::Value::from((cap_msat + 999) / 1000));
        }
        let request_body = serde_json::Value::Object(body_map).to_string();

        log::info!("Phase10b: POST {} with {} route_hint(s), {} excluded pair(s), {} ignored node(s)",
            url, route_hints_json.len(), excluded_pairs.len(), ignored_nodes.len());

        Ok(LspRoutePreparation {
            url,
            request_body,
            payment_hash,
            recipient_onion,
            payment_id,
            final_cltv_delta,
            amount_msat,
            dest_pubkey_hex,
            offer: pay.offer().cloned(),
        })
    }

    /// v8 (Phase 10b apply step, sync, lock-required): Parse the LND response,
    /// extract adapter v0.12+ first-hop policy, prepend the wallet→LSP self-hop,
    /// and call send_payment_with_route. This is the part that must hold the
    /// wallet lock (touches channel_manager.list_channels and submits the HTLC).
    #[cfg(target_arch = "wasm32")]
    pub fn apply_lsp_route_and_send(
        &self,
        response_text: &str,
        prep: &LspRoutePreparation,
    ) -> LijResult<PaymentResult> {
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        // ── v222 (S38, DP GO — INTERNAL LNURLp): when the destination IS the
        // active LSP (held-claim invoices mint on the LSP's own node), the
        // correct route is the prepended self-hop and NOTHING ELSE. Asked to
        // route from itself to itself while honoring the invoice's PUBLIC
        // hints, LND can only answer out-and-back over the same channel —
        // which LDK rightly rejects ("Path went through the same channel
        // twice"; DP field, 5/5 deterministic). The adapter round-trip result
        // is IGNORED here; channel selection mirrors the prepend block.
        let v222_self_dest = self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.eq_ignore_ascii_case(&prep.dest_pubkey_hex))
            .unwrap_or(false);
        if v222_self_dest {
            use bitcoin::secp256k1::PublicKey;
            let lsp_pubkey_hex = self.active_lsp.as_ref()
                .map(|a| a.info.pubkey.clone())
                .ok_or_else(|| LijError::Payment("No active LSP — internal route".into()))?;
            let lsp_pubkey_bytes = hex::decode(&lsp_pubkey_hex)
                .map_err(|e| LijError::Payment(format!("LSP pubkey hex: {:?}", e)))?;
            let lsp_pubkey = PublicKey::from_slice(&lsp_pubkey_bytes)
                .map_err(|e| LijError::Payment(format!("LSP PublicKey: {:?}", e)))?;
            let channels = cm.list_channels();
            let (v222_scid,) = {
                let lsp_chan = channels.iter()
                    .filter(|c| c.counterparty.node_id == lsp_pubkey)
                    .filter(|c| c.is_usable)
                    .max_by_key(|c| c.outbound_capacity_msat)
                    .ok_or_else(|| LijError::Payment(format!(
                        "No usable channel to LSP {}…", &lsp_pubkey_hex[..16.min(lsp_pubkey_hex.len())]
                    )))?;
                let scid = lsp_chan.short_channel_id
                    .or(lsp_chan.outbound_scid_alias)
                    .ok_or_else(|| LijError::Payment(
                        "LSP channel has no short_channel_id or outbound_scid_alias".into()))?;
                (scid,)
            };
            log::info!("Phase10b v222: internal dest==LSP — single-hop route scid={} amount_msat={} final_cltv={} (LND response ignored)",
                v222_scid, prep.amount_msat, prep.final_cltv_delta);
            let route = Route {
                paths: vec![Path {
                    hops: vec![RouteHop {
                        pubkey: lsp_pubkey,
                        node_features: NodeFeatures::empty(),
                        short_channel_id: v222_scid,
                        channel_features: ChannelFeatures::empty(),
                        fee_msat: prep.amount_msat,
                        cltv_expiry_delta: prep.final_cltv_delta,
                        maybe_announced_channel: false,
                    }],
                    blinded_tail: None,
                }],
                route_params: None,
            };
            // BOLT 12 Step 1: an offer's invoice — the hidden end goes on now (an invoice: nothing changes)
            let mut route = route;
            if let Err(why) = self.offer_hidden_end(&mut route, prep.offer.as_ref()) {
                log::warn!("Phase10b v222: NOT SENT — the hidden end could not be put on: {}", why);
                return Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(crate::offers::refusal(&why)) });
            }
            // v413 (BOLT 12 Step 3): a payment on a STATIC invoice goes out by the library's twin for it — the same
            // route, with this wallet's secret and the payer's request inside. Every other payment: the lines below,
            // unchanged.
            if let Some(held) = prep.offer.as_ref().and_then(|o| o.held.as_ref()) {
                return self.send_held_route(cm, route.clone(), held, prep.payment_id);
            }
            return match cm.send_payment_with_route(
                route.clone(),   // 0.2: by value
                prep.payment_hash,
                prep.recipient_onion.clone(),
                prep.payment_id,
            ) {
                Ok(_) => {
                    log::info!("Phase10b v222: internal payment initiated (hash={:?} amount_msat={})",
                        prep.payment_hash, prep.amount_msat);
                    self.pump_outbound();   // v227: the HTLC leaves now, not on the next tick
                    Ok(PaymentResult { success: true, preimage: None, fee_sats: None, fee_msat: None, error: None })
                }
                Err(e) => {
                    let msg = format!("{:?}", e);
                    log::warn!("Phase10b v222: internal payment failed (synchronous): {}", msg);
                    Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(msg) })
                }
            };
        }

        // v419: THE NWC FEE CAP AT PAY TIME (C5). Only for a payment whose hash is on the engine's fee-cap list; for
        // every other send `nwc_cap` is None and nothing below reads it.
        let nwc_cap: Option<u64> = crate::nwc::fee_cap_for(&hex::encode(prep.payment_hash.0), crate::tier2_wallet::now_ms());
        if let Some(cap) = nwc_cap {
            // the provider answered with no route (LND found none inside the named limit, or the provider refused a
            // dearer one): nothing is sent, and it is said as the cap's refusal — the send ends here
            if crate::nwc::route_answer_is_empty(response_text) {
                log::warn!("Phase10b (v419): NOT SENT — no route inside the NWC fee cap of {} msat", cap);
                return Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(crate::nwc::no_route_in_cap_code(cap)) });
            }
        }
        let mut route = parse_lnd_route_response(response_text, prep.final_cltv_delta)?;
        // v371 (S68 Thu 2026-11-12, DP's test: MAX from a wallet on one provider to an address on another — "the
        // recipient's wallet declined it"; the receiving provider's journal: "minted hold invoice 4493506 msat", never
        // ACCEPTED): THE EXACT MILLISATS ON A FORWARDED ROUTE. The route is asked in whole sats (the provider's API),
        // so its last hop carried 4,493,000 msat against an invoice of 4,493,506 — an underpayment, which the payee
        // refuses. The payment to the provider itself has carried prep.amount_msat since v238; a forwarded route never
        // did. Now the part of a sat the request dropped goes onto the last hop, and each hop before it gets one more
        // millisat of fee (its fee on the larger amount can be one millisat higher, never more at these sizes).
        if let Some(path) = route.paths.get_mut(0) {
            let mut fees: Vec<u64> = path.hops.iter().map(|h| h.fee_msat).collect();
            if route_apply_exact_msat(&mut fees, prep.amount_msat) {
                log::info!("Phase10b (v371): the route delivered {} msat for a payment of {} msat — the last hop raised to the exact amount",
                    path.hops.last().map(|h| h.fee_msat).unwrap_or(0), prep.amount_msat);
                for (h, f) in path.hops.iter_mut().zip(fees.iter()) { h.fee_msat = *f; }
            }
        }
        log::info!("Phase10b: route from LSP has {} path(s), {} hop(s) before prepend",
            route.paths.len(),
            route.paths.first().map(|p| p.hops.len()).unwrap_or(0));

        // Extract adapter v0.12+ lsp_first_hop_policy (see v7 doc above).
        let lsp_first_hop_policy_from_adapter: Option<(u64, u64, u32)> = (|| {
            let parsed: serde_json::Value = serde_json::from_str(response_text).ok()?;
            let policy = parsed.get("lsp_first_hop_policy")?;
            let base: u64 = policy.get("fee_base_msat")?.as_str()?.parse().ok()?;
            let ppm = policy.get("fee_proportional_millionths")?.as_u64()?;
            let cltv = policy.get("cltv_expiry_delta")?.as_u64()? as u32;
            Some((base, ppm, cltv))
        })();
        // v216 (O6 exact-fee): every route-build sighting refreshes the policy
        // cache the quote/estimator/planner all read.
        if let Some((b, p, _)) = lsp_first_hop_policy_from_adapter {
            record_lsp_fee_policy(b, p);
        }

        // Prepend wallet→LSP self-hop (see v7 doc above for full rationale).
        {
            use bitcoin::secp256k1::PublicKey;

            let lsp_pubkey_hex = self.active_lsp.as_ref()
                .map(|a| a.info.pubkey.clone())
                .ok_or_else(|| LijError::Payment(
                    "No active LSP — cannot prepend LSP hop".into()))?;
            let lsp_pubkey_bytes = hex::decode(&lsp_pubkey_hex)
                .map_err(|e| LijError::Payment(format!("LSP pubkey hex: {:?}", e)))?;
            let lsp_pubkey = PublicKey::from_slice(&lsp_pubkey_bytes)
                .map_err(|e| LijError::Payment(format!("LSP PublicKey: {:?}", e)))?;

            let channels = cm.list_channels();
            let (lsp_scid, base_msat, ppm, cltv_delta) = {
                let lsp_chan = channels.iter()
                    .filter(|c| c.counterparty.node_id == lsp_pubkey)
                    .filter(|c| c.is_usable)
                    .max_by_key(|c| c.outbound_capacity_msat)
                    .ok_or_else(|| LijError::Payment(format!(
                        "No usable channel to LSP {}…", &lsp_pubkey_hex[..16.min(lsp_pubkey_hex.len())]
                    )))?;
                let scid = lsp_chan.short_channel_id
                    .or(lsp_chan.outbound_scid_alias)
                    .ok_or_else(|| LijError::Payment(
                        "LSP channel has no short_channel_id or outbound_scid_alias".into()))?;
                let (base, ppm, cltv) = if let Some((b, p, c)) = lsp_first_hop_policy_from_adapter {
                    log::info!("Phase10b (3.8.h): using LSP-advertised first-hop policy: base={} ppm={} cltv={}", b, p, c);
                    (b, p, c)
                } else {
                    log::warn!("Phase10b: no lsp_first_hop_policy from adapter (pre-v0.12 adapter or lookup failed); falling back to counterparty.forwarding_info — this describes the LSP→wallet direction, NOT wallet→peer-via-LSP, and may underpay the LSP causing fee_insufficient");
                    match &lsp_chan.counterparty.forwarding_info {
                    Some(fwd) => (
                        fwd.fee_base_msat as u64,
                        fwd.fee_proportional_millionths as u64,
                        fwd.cltv_expiry_delta as u32,
                    ),
                    None => {
                        log::warn!("Phase10b: LSP channel missing counterparty.forwarding_info;                                     using fallback (0 base, 0 ppm, 40 cltv). If LSP actually                                     charges, LND will reject downstream with fee_insufficient.");
                        (0u64, 0u64, 40u32)
                    }
                    }
                };
                (scid, base, ppm, cltv)
            };

            let path = route.paths.get_mut(0)
                .ok_or_else(|| LijError::Payment("Parsed route has no path[0]".into()))?;
            let amount_forwarded_msat: u64 = path.hops.iter()
                .map(|h| h.fee_msat)
                .sum();
            let lsp_fee_msat = base_msat
                + (amount_forwarded_msat.saturating_mul(ppm)) / 1_000_000;

            log::info!("Phase10b: LSP self-hop: pubkey={}… scid={} fwd_msat={} fee_msat={} (base={} ppm={}) cltv_delta={}",
                &lsp_pubkey_hex[..16.min(lsp_pubkey_hex.len())],
                lsp_scid, amount_forwarded_msat, lsp_fee_msat, base_msat, ppm, cltv_delta);

            path.hops.insert(0, RouteHop {
                pubkey: lsp_pubkey,
                node_features: NodeFeatures::empty(),
                short_channel_id: lsp_scid,
                channel_features: ChannelFeatures::empty(),
                fee_msat: lsp_fee_msat,
                cltv_expiry_delta: cltv_delta,
                maybe_announced_channel: false,
            });

            log::info!("Phase10b: route after LSP prepend: {} hop(s), total_payment_msat = {}",
                path.hops.len(),
                path.hops.iter().map(|h| h.fee_msat).sum::<u64>()
            );
        }

        // v419: the route's WHOLE fee — every hop's fee, the provider's own hop (just put in front) included, all but
        // the amount delivered — against the cap. Above it nothing is handed to the library.
        if let Some(cap) = nwc_cap {
            let fees: Vec<Vec<u64>> = route.paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).collect()).collect();
            if let Some(fee) = crate::nwc::route_fee_over_cap(&fees, cap) {
                log::warn!("Phase10b (v419): NOT SENT — the route's fee of {} msat is above the NWC fee cap of {} msat", fee, cap);
                return Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(crate::nwc::fee_over_cap_code(fee, cap)) });
            }
        }

        // BOLT 12 Step 1: an offer's invoice — the hidden end goes on now, directly before the route is handed to the
        // library (an invoice: nothing changes, `least_leaving_open` is None and the line below reads the route as before).
        // What leaves the wallet over the least path is read BEFORE the hidden end, while every amount is on a hop.
        let least_leaving_open: Option<u64> = prep.offer.as_ref()
            .map(|_| route.paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).sum::<u64>()).min().unwrap_or(prep.amount_msat));
        if let Err(why) = self.offer_hidden_end(&mut route, prep.offer.as_ref()) {
            log::warn!("Phase10b: NOT SENT — the hidden end could not be put on: {}", why);
            return Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(crate::offers::refusal(&why)) });
        }

        // v413 (BOLT 12 Step 3): a payment on a STATIC invoice goes out by the library's twin for it (see above).
        if let Some(held) = prep.offer.as_ref().and_then(|o| o.held.as_ref()) {
            return self.send_held_route(cm, route.clone(), held, prep.payment_id);
        }
        // Clone recipient_onion since send_payment_with_route consumes it and
        // we want to keep prep usable for the retry caller's record-keeping.
        match cm.send_payment_with_route(
            route.clone(),   // 0.2: by value
            prep.payment_hash,
            prep.recipient_onion.clone(),
            prep.payment_id,
        ) {
            Ok(_) => {
                log::info!("Phase10b: payment initiated (hash={:?} amount_msat={})",
                    prep.payment_hash, prep.amount_msat);
                self.pump_outbound();   // v227: the HTLC leaves now, not on the next tick
                Ok(PaymentResult { success: true, preimage: None, fee_sats: None, fee_msat: None, error: None })
            }
            Err(e) => {
                let msg = self.name_send_refusal(least_leaving_open.unwrap_or_else(|| route.paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).sum::<u64>()).min().unwrap_or(prep.amount_msat)), format!("{:?}", e));   // v391
                log::warn!("Phase10b: payment failed (synchronous): {}", msg);
                Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(msg) })
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // MPP (v158): multipath send across the wallet's multiple channels to the
    // LSP. Engaged ONLY when the amount exceeds the largest single channel; the
    // single-path apply path above is untouched. Orchestration (lib.rs) calls:
    //   1. mpp_decision(bolt11)                  → Single | Multi(parts) | …
    //   2. prepare_lsp_route_request(.., Some(part_sats)) per shard → body+url
    //   3. (HTTP fetch per shard, lock released)
    //   4. send_mpp_from_responses(responses,bolt11) → assemble + send ONCE
    // One payment_hash / payment_secret / payment_id across all shards, so the
    // recipient sees ONE payment and reassembles it via MPP.
    // ─────────────────────────────────────────────────────────────────────────

    /// Decide single-path vs multipath for `bolt11`, from the invoice amount and
    /// the wallet's usable channels to the active LSP. Single-path when the amount
    /// fits the largest channel's full outbound (pre-MPP behaviour preserved);
    /// otherwise split, where a 2% per-channel headroom (in mpp_plan) reserves
    /// room for the LSP first-hop fee + downstream routing fees.
    #[cfg(target_arch = "wasm32")]
    pub fn mpp_decision(&self, bolt11: &str, user_amount_sat: Option<u64>) -> LijResult<MppDecision> {
        use bitcoin::secp256k1::PublicKey;
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let pay = pay_text(bolt11)?;   // BOLT 12 Step 1: the one reading
        // B1 (S25): an open (zero-amount) invoice takes the user's typed
        // amount. The invoice amount always wins when present (v263
        // doctrine: a BOLT11 amount is not a suggestion).
        let amount_msat = pay.amount_msat()
            .or(user_amount_sat.map(|s| s.saturating_mul(1000)))
            .ok_or_else(|| LijError::Payment("Invoice has no amount \u{2014} enter one to pay this open invoice".into()))?;
        // v187 (S27, DP-approved): the S25 B1 containment is RETIRED. The
        // shard machinery's only invoice-amount dependency was the identity
        // extraction in send_mpp_from_responses (now gated there); every
        // other stage already runs on the resolved amount above — shard
        // sizes ride the LSP route responses, the delivered total is summed
        // from the paths. Amountless invoices now flow through the SAME
        // threshold / basic_mpp / plan checks below as amount-ful ones.

        let lsp_pubkey_hex = self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.clone())
            .ok_or_else(|| LijError::Payment("No active LSP".into()))?;
        let lsp_pubkey = PublicKey::from_slice(&hex::decode(&lsp_pubkey_hex)
            .map_err(|e| LijError::Payment(format!("LSP pubkey hex: {:?}", e)))?)
            .map_err(|e| LijError::Payment(format!("LSP PublicKey: {:?}", e)))?;

        // v159: bound by the per-HTLC ceiling, not just balance. A single-path
        // send or an MPP shard is ONE HTLC, and LDK enforces
        // next_outbound_htlc_limit_msat (commitment-fee buffer + in-flight
        // headroom) strictly below outbound_capacity_msat.
        let outbounds: Vec<u64> = cm.list_channels().iter()
            .filter(|c| c.counterparty.node_id == lsp_pubkey)
            .filter(|c| c.is_usable)
            .map(|c| c.outbound_capacity_msat.min(c.next_outbound_htlc_limit_msat))
            .collect();
        let largest = outbounds.iter().copied().max().unwrap_or(0);

        // Single-path threshold = the largest channel's PER-HTLC ceiling (v159,
        // amends the original full-outbound threshold with DP approval): the band
        // between the HTLC ceiling and raw outbound could never succeed
        // single-path (LDK rejects the HTLC at submission), so diverting only
        // that band into MPP strictly adds successes. Sends that previously
        // worked single-path still go Single. Fee headroom still lives only in
        // the split math (mpp_plan).
        // v370 (S68 Thu 2026-11-12, DP "Agree with your order" — read in the code, not seen failing): with TWO OR MORE
        // channels, an amount within the provider's fee of the largest channel's ceiling passed the test above the
        // old line (`amount <= largest`, the amount WITHOUT the fee), went out in one piece, and was refused at
        // submission — the piece plus its fee is over the channel. Such an amount now goes to the split, which sizes
        // every part with its fee. One channel: unchanged (nothing to split over). A payment to the provider itself
        // (an address invoice): unchanged — it pays no forwarding fee, so the whole ceiling is usable.
        if mpp_single_fits(amount_msat, largest, fee_adjusted_deliverable_msat(largest), outbounds.len(), self.mpp_dest_is_lsp(bolt11)) {
            return Ok(MppDecision::Single);
        }

        // Split needed. The recipient must support MPP (basic_mpp feature bit in
        // the BOLT11 invoice) — otherwise we cannot legally split the payment.
        let supports_mpp = pay.supports_mpp();
        if !supports_mpp {
            log::warn!("MPP needed ({} msat > largest {} msat) but invoice lacks basic_mpp",
                amount_msat, largest);
            return Ok(MppDecision::NoMppSupport);
        }

        // BOLT 12 Step 1: the plan's total — the amount itself for an invoice; for an offer with the room each
        // further shard's base fee needs (PayText::plan_total_msat)
        match self.mpp_plan(pay.plan_total_msat(amount_msat, outbounds.len())?) {
            Ok(parts) => Ok(MppDecision::Multi(parts)),
            Err(e) => {
                if format!("{}", e).contains("exceeds_total") {
                    // v216 (O6 exact-fee): same law as max_sendable_sats —
                    // fee-adjusted deliverable minus the race margin, so the
                    // number in this message always equals the field line.
                    let sendable: u64 = outbounds.iter()
                        .map(|o| fee_adjusted_deliverable_msat(*o)).sum::<u64>()
                        .saturating_sub(FEE_MARGIN_SATS.load(std::sync::atomic::Ordering::Relaxed) * 1000);
                    Ok(MppDecision::ExceedsTotal { sendable_msat: sendable })
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Greedy largest-outbound-first split of `total_amount_msat` across usable
    /// LSP channels, per-channel EXACT-FEE deliverable (v216). Errors
    /// ("exceeds_total") if the amount exceeds the fee-adjusted aggregate.
    #[cfg(target_arch = "wasm32")]
    /// v173 (capacity harmonization) → v216 (S36, O6 exact-fee, DP GREEN):
    /// the planner's OWN answer to "how much can I send right now" — per LSP
    /// channel fee_adjusted_deliverable_msat(min(outbound, per-HTLC ceiling))
    /// (the exact base+ppm law, replacing the 2% blanket that idled ~20K sats
    /// per 1M), floored to whole sats, zero-channels excluded, summed, MINUS
    /// the user's fee-race margin (FEE_MARGIN_SATS, Controls dial) once at
    /// the aggregate. Every display/gate surface quotes THIS number;
    /// mpp_plan enforces the identical per-channel math below (change them
    /// together — and change fee_adjusted_deliverable_msat with BOTH).
    pub fn max_sendable_sats(&self) -> u64 {
        let cm = match self.channel_manager.as_ref() {
            Some(c) => c,
            None => return 0,
        };
        let lsp_hex = match self.active_lsp.as_ref() {
            Some(a) => a.info.pubkey.clone(),
            None => return 0,
        };
        let lsp_pk = match hex::decode(&lsp_hex)
            .ok()
            .and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok())
        {
            Some(p) => p,
            None => return 0,
        };
        let sum: u64 = cm.list_channels()
            .iter()
            .filter(|c| c.counterparty.node_id == lsp_pk)
            .filter(|c| c.is_usable)
            .map(|c| {
                let cap = c.outbound_capacity_msat.min(c.next_outbound_htlc_limit_msat);
                fee_adjusted_deliverable_msat(cap) / 1000
            })
            .sum();
        sum.saturating_sub(FEE_MARGIN_SATS.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// v403 (A, B): every usable channel of the wallet's to its provider, with the two figures LDK's send_htlc
    /// refuses an HTLC by — read as mpp_plan reads the channels (the same filter, the same id).
    pub fn mpp_rooms(&self) -> LijResult<Vec<ChanRoom>> {
        use bitcoin::secp256k1::PublicKey;
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let lsp_pubkey_hex = self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.clone())
            .ok_or_else(|| LijError::Payment("No active LSP — cannot read the channels".into()))?;
        let lsp_pubkey = PublicKey::from_slice(&hex::decode(&lsp_pubkey_hex)
            .map_err(|e| LijError::Payment(format!("LSP pubkey hex: {:?}", e)))?)
            .map_err(|e| LijError::Payment(format!("LSP PublicKey: {:?}", e)))?;
        Ok(cm.list_channels().iter()
            .filter(|c| c.counterparty.node_id == lsp_pubkey)
            .filter(|c| c.is_usable)
            .filter_map(|c| {
                let scid = c.short_channel_id.or(c.outbound_scid_alias)?;
                Some(ChanRoom {
                    scid,
                    alias: c.outbound_scid_alias,
                    room_msat: c.outbound_capacity_msat.min(c.next_outbound_htlc_limit_msat),
                    min_msat: c.next_outbound_htlc_minimum_msat,
                })
            })
            .collect())
    }

    /// v403 (D): does LDK still hold this sent payment — a part of it out on a channel? True while it is listed as
    /// pending or as abandoned (an abandoned payment stays listed until its last HTLC has come back).
    pub fn payment_still_out(&self, payment_id: lightning::ln::channelmanager::PaymentId) -> bool {
        use lightning::ln::channelmanager::RecentPaymentDetails as RPD;
        let cm = match self.channel_manager.as_ref() { Some(c) => c, None => return false };
        cm.list_recent_payments().iter().any(|p| match p {
            RPD::Pending { payment_id: id, .. } | RPD::Abandoned { payment_id: id, .. } => *id == payment_id,
            _ => false,
        })
    }

    fn mpp_plan(&self, total_amount_msat: u64) -> LijResult<Vec<MppPart>> {
        use bitcoin::secp256k1::PublicKey;
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let lsp_pubkey_hex = self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.clone())
            .ok_or_else(|| LijError::Payment("No active LSP — cannot plan MPP".into()))?;
        let lsp_pubkey = PublicKey::from_slice(&hex::decode(&lsp_pubkey_hex)
            .map_err(|e| LijError::Payment(format!("LSP pubkey hex: {:?}", e)))?)
            .map_err(|e| LijError::Payment(format!("LSP PublicKey: {:?}", e)))?;

        // (scid, fee-buffered usable outbound SATS), largest first.
        // v161: plan in WHOLE SATS. Shard route requests are sat-denominated,
        // so msat-granular parts got floored at request time and the delivered
        // total undershot the invoice (e.g. 8,443+2,559=11,002 delivered vs
        // 11,003 invoiced) — the recipient rejects the whole set
        // (RecipientRejected). Sat-aligned parts make the sum exact.
        let mut chans: Vec<(u64, u64)> = cm.list_channels().iter()
            .filter(|c| c.counterparty.node_id == lsp_pubkey)
            .filter(|c| c.is_usable)
            .filter_map(|c| {
                let scid = c.short_channel_id.or(c.outbound_scid_alias)?;
                // v159: a shard is one HTLC — cap at the per-HTLC ceiling too.
                // v216 (O6 exact-fee): per-shard deliverable via the one law —
                // each shard is a forwarded HTLC paying base+ppm on itself, so
                // the exact per-channel room is fee_adjusted_deliverable_msat.
                let cap = c.outbound_capacity_msat.min(c.next_outbound_htlc_limit_msat);
                let usable_sats = fee_adjusted_deliverable_msat(cap) / 1000;
                if usable_sats == 0 { None } else { Some((scid, usable_sats)) }
            })
            .collect();
        chans.sort_by(|a, b| b.1.cmp(&a.1));

        if chans.is_empty() {
            return Err(LijError::Payment("No usable channel to LSP for MPP".into()));
        }
        // Deliver at least the invoice amount: round the total UP to whole
        // sats — overpaying ≤999 msat is spec-legal; undershooting is fatal.
        let total_sats = (total_amount_msat + 999) / 1000;
        // LDK caps MPP at 10 parts; we never produce more than the channel count.
        let total_usable_sats: u64 = chans.iter().map(|(_, o)| *o).sum();
        if total_sats > total_usable_sats {
            return Err(LijError::Payment(format!(
                "exceeds_total: {} sats exceeds sendable {} sats across {} channel(s)",
                total_sats, total_usable_sats, chans.len())));
        }

        let mut parts: Vec<MppPart> = Vec::new();
        let mut remaining = total_sats;
        for (scid, usable_sats) in chans {
            if remaining == 0 { break; }
            let take = remaining.min(usable_sats);
            if take == 0 { continue; }
            parts.push(MppPart { scid, part_msat: take * 1000 });
            remaining = remaining.saturating_sub(take);
        }
        if remaining > 0 {
            return Err(LijError::Payment(format!(
                "MPP split incomplete: {} sats unassigned", remaining)));
        }
        log::info!("MPP plan: {} shard(s) for {} sats total", parts.len(), total_sats);
        Ok(parts)
    }

    /// Parse one shard's LSP route response and prepend the wallet→LSP self-hop
    /// over the SPECIFIC channel `part_scid` (vs apply's largest-channel pick).
    /// Mirrors apply_lsp_route_and_send's prepend logic exactly. Returns one Path.
    #[cfg(target_arch = "wasm32")]
    fn build_mpp_path(
        &self,
        response_text: &str,
        part_scid: u64,
        final_cltv_delta: u32,
    ) -> LijResult<Path> {
        use bitcoin::secp256k1::PublicKey;
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        let mut route = parse_lnd_route_response(response_text, final_cltv_delta)?;

        let lsp_first_hop_policy_from_adapter: Option<(u64, u64, u32)> = (|| {
            let parsed: serde_json::Value = serde_json::from_str(response_text).ok()?;
            let policy = parsed.get("lsp_first_hop_policy")?;
            let base: u64 = policy.get("fee_base_msat")?.as_str()?.parse().ok()?;
            let ppm = policy.get("fee_proportional_millionths")?.as_u64()?;
            let cltv = policy.get("cltv_expiry_delta")?.as_u64()? as u32;
            Some((base, ppm, cltv))
        })();
        // v216 (O6 exact-fee): every route-build sighting refreshes the policy
        // cache the quote/estimator/planner all read.
        if let Some((b, p, _)) = lsp_first_hop_policy_from_adapter {
            record_lsp_fee_policy(b, p);
        }

        let lsp_pubkey_hex = self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.clone())
            .ok_or_else(|| LijError::Payment("No active LSP — cannot prepend LSP hop".into()))?;
        let lsp_pubkey = PublicKey::from_slice(&hex::decode(&lsp_pubkey_hex)
            .map_err(|e| LijError::Payment(format!("LSP pubkey hex: {:?}", e)))?)
            .map_err(|e| LijError::Payment(format!("LSP PublicKey: {:?}", e)))?;

        // Resolve the SPECIFIC channel for this shard by its scid.
        let channels = cm.list_channels();
        let lsp_chan = channels.iter()
            .filter(|c| c.counterparty.node_id == lsp_pubkey && c.is_usable)
            .find(|c| c.short_channel_id == Some(part_scid)
                   || c.outbound_scid_alias == Some(part_scid))
            .ok_or_else(|| LijError::Payment(format!(
                "MPP shard channel scid={} not found/usable", part_scid)))?;

        let (base_msat, ppm, cltv_delta) = if let Some((b, p, c)) = lsp_first_hop_policy_from_adapter {
            (b, p, c)
        } else {
            match &lsp_chan.counterparty.forwarding_info {
                Some(fwd) => (
                    fwd.fee_base_msat as u64,
                    fwd.fee_proportional_millionths as u64,
                    fwd.cltv_expiry_delta as u32,
                ),
                None => (0u64, 0u64, 40u32),
            }
        };

        let path = route.paths.get_mut(0)
            .ok_or_else(|| LijError::Payment("MPP shard route has no path[0]".into()))?;
        let amount_forwarded_msat: u64 = path.hops.iter().map(|h| h.fee_msat).sum();
        let lsp_fee_msat = base_msat + (amount_forwarded_msat.saturating_mul(ppm)) / 1_000_000;

        log::info!("MPP shard: scid={} fwd_msat={} lsp_fee_msat={} (base={} ppm={}) cltv_delta={}",
            part_scid, amount_forwarded_msat, lsp_fee_msat, base_msat, ppm, cltv_delta);

        path.hops.insert(0, RouteHop {
            pubkey: lsp_pubkey,
            node_features: NodeFeatures::empty(),
            short_channel_id: part_scid,
            channel_features: ChannelFeatures::empty(),
            fee_msat: lsp_fee_msat,
            cltv_expiry_delta: cltv_delta,
            maybe_announced_channel: false,
        });

        Ok(route.paths.remove(0))
    }

    /// Assemble shard Paths into one multipath Route and submit ONE
    /// send_payment_with_route. The shared payment_secret (in recipient_onion)
    /// makes this a single MPP payment the recipient reassembles.
    #[cfg(target_arch = "wasm32")]
    fn send_assembled_mpp(
        &self,
        paths: Vec<Path>,
        payment_hash: lightning::types::payment::PaymentHash,
        recipient_onion: lightning::ln::channelmanager::RecipientOnionFields,
        payment_id: lightning::ln::channelmanager::PaymentId,
        // BOLT 12 Step 1: Some for a payment of an offer's invoice — the paths then get their hidden end below
        offer: Option<&crate::offers::OfferPay>,
    ) -> LijResult<PaymentResult> {
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        if paths.is_empty() {
            return Err(LijError::Payment("MPP: no shard paths to send".into()));
        }
        let total_msat: u64 = paths.iter()
            .map(|p| p.hops.last().map(|h| h.fee_msat).unwrap_or(0))
            .sum();
        // v403 (A): A PAYMENT IN PARTS OF WHICH ONE PART CANNOT LEAVE IS NOT SENT AT ALL. LDK hands each part to its
        // channel on its own: a part its channel refuses fails here while the others leave, and those then wait at
        // the receiving wallet for a rest that never comes (the field case of 2026-12-02, mpp_parts_that_cannot_leave).
        // The check is LDK's own two figures for each channel, read now, against the very paths about to be sent.
        // Nothing has been handed to LDK at this point: no payment to abandon, nothing on its way.
        {
            let rooms = self.mpp_rooms()?;
            let needs: Vec<PartNeed> = paths.iter().map(mpp_need_of_path).collect();
            let stops = mpp_parts_that_cannot_leave(&needs, &rooms);
            if !stops.is_empty() {
                log::warn!("MPP: NOT SENT — {} of {} part(s) cannot leave the wallet: {:?}", stops.len(), needs.len(), stops);
                return Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None,
                    error: Some(mpp_stop_words(&stops).to_string()) });
            }
        }
        // v419: THE NWC FEE CAP, for a payment in shards — the fees of every shard's route together, against the one
        // cap of the whole payment. Nothing has been handed to the library at this point. No entry for the hash (every
        // other send): nothing is compared.
        if let Some(cap) = crate::nwc::fee_cap_for(&hex::encode(payment_hash.0), crate::tier2_wallet::now_ms()) {
            let fees: Vec<Vec<u64>> = paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).collect()).collect();
            if let Some(fee) = crate::nwc::route_fee_over_cap(&fees, cap) {
                log::warn!("MPP (v419): NOT SENT — the routes' fees of {} msat together are above the NWC fee cap of {} msat", fee, cap);
                return Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(crate::nwc::fee_over_cap_code(fee, cap)) });
            }
        }
        // v413 (BOLT 12 Step 3): a payment that is held at the provider is ONE payment over one path — never shards
        if offer.map(|o| o.held.is_some()).unwrap_or(false) {
            return Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(crate::offers::refusal("held_needs_one_channel")) });
        }
        let mut route = Route { paths, route_params: None };
        log::info!("MPP send: {} shard(s), ~{} msat delivered total",
            route.paths.len(), total_msat);
        // BOLT 12 Step 1: an offer's invoice — the hidden end goes on now, after every shard was held against its
        // channel in the open form above (an invoice: nothing changes). Nothing has been handed to the library yet.
        let least_leaving_open: Option<u64> = offer
            .map(|_| route.paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).sum::<u64>()).min().unwrap_or(0));
        if let Err(why) = self.offer_hidden_end(&mut route, offer) {
            log::warn!("MPP: NOT SENT — the hidden end could not be put on: {}", why);
            return Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(crate::offers::refusal(&why)) });
        }

        match cm.send_payment_with_route(route.clone(), payment_hash, recipient_onion, payment_id) {
            Ok(_) => {
                log::info!("MPP: multipath payment initiated (hash={:?})", payment_hash);
                self.pump_outbound();   // v227: every shard leaves now, not on the next tick
                Ok(PaymentResult { success: true, preimage: None, fee_sats: None, fee_msat: None, error: None })
            }
            Err(e) => {
                let msg = self.name_send_refusal(least_leaving_open.unwrap_or_else(|| route.paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).sum::<u64>()).min().unwrap_or(0)), format!("{:?}", e));   // v391
                log::warn!("MPP: send failed (synchronous): {}", msg);
                // v159: clear stale outbound-payment state. Safe even with a
                // partially-sent shard (PartialFailure): LDK marks the payment
                // abandoned and fires the failure event once any in-flight
                // HTLCs resolve back.
                cm.abandon_payment(payment_id);
                Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(msg) })
            }
        }
    }

    /// Orchestration entry point called by lib.rs once all shard route responses
    /// are collected. Derives ONE payment identity from the invoice (hash +
    /// secret + a fresh payment_id), builds a Path per (response, scid), and
    /// sends the assembled multipath Route once.
    #[cfg(target_arch = "wasm32")]
    pub fn send_mpp_from_responses(
        &self,
        responses: Vec<(String, u64)>,
        bolt11: &str,
        may_refit: bool,
    ) -> LijResult<MppSend> {
        let pay = pay_text(bolt11)?;   // BOLT 12 Step 1: the one reading
        // v187 (S27, DP-approved): payment_parameters_from_invoice ERRORS on
        // amountless invoices, and the identity pair (hash + secret-only
        // onion) is all this call provided here — route_params was already
        // discarded. Amount-ful invoices take the ORIGINAL call (now inside
        // PayText::identity); amountless constructs the same pair directly.
        // Shard amounts and the delivered total never touched the invoice in this chain.
        let (payment_hash, recipient_onion) = pay.identity()?;
        use lightning::sign::EntropySource;
        let payment_id = lightning::ln::channelmanager::PaymentId(
            self.keys_manager.get_secure_random_bytes());
        let final_cltv_delta = pay.final_cltv_delta();

        let mut paths: Vec<Path> = Vec::with_capacity(responses.len());
        for (resp, scid) in &responses {
            let path = self.build_mpp_path(resp, *scid, final_cltv_delta)?;
            paths.push(path);
        }
        // v403 (B): THE PARTS AGAINST THEIR CHANNELS WITH EVERY FEE OF THEIR ROUTE. The plan sized each part with
        // room for the wallet's own provider's fee alone; the routes just answered say what each part really needs
        // (mpp_need_of_path, from the paths built above). Parts that fit go on exactly as before. Parts that do not
        // are re-sized (mpp_refit_for_fees) and handed back — nothing is sent — so that the caller asks the routes
        // again for the new sizes; `may_refit` false: the rounds are used up, and the payment is refused whole.
        {
            let rooms = self.mpp_rooms()?;
            let needs: Vec<PartNeed> = paths.iter().map(mpp_need_of_path).collect();
            let margin = FEE_MARGIN_SATS.load(std::sync::atomic::Ordering::Relaxed);
            match mpp_refit_for_fees(&needs, &rooms, margin) {
                MppFeeFit::Fits => {}
                MppFeeFit::Refit { parts, .. } if may_refit => {
                    log::info!("MPP fit (v403): with every fee of its route counted, not every part can leave its channel: {:?} — nothing sent; re-sized to {:?}",
                        mpp_parts_that_cannot_leave(&needs, &rooms),
                        parts.iter().map(|p| (p.scid, p.part_msat / 1000)).collect::<Vec<_>>());
                    return Ok(MppSend::Refit(parts));
                }
                MppFeeFit::Refit { most_msat, .. } => {
                    log::warn!("MPP fit (v403): the parts still do not fit after {} re-sizing round(s): {:?} — nothing sent", MPP_FEE_REFITS_MAX, mpp_parts_that_cannot_leave(&needs, &rooms));
                    return Ok(MppSend::DoesNotFit { sendable_msat: most_msat });
                }
                MppFeeFit::Exceeds { sendable_msat } => {
                    log::warn!("MPP fit (v403): the payment does not fit the wallet's channels with every fee of its routes counted: {:?} — nothing sent; the most that fits: {} msat", mpp_parts_that_cannot_leave(&needs, &rooms), sendable_msat);
                    return Ok(MppSend::DoesNotFit { sendable_msat });
                }
            }
        }
        log::info!("MPP: assembled {} shard path(s); submitting as one payment", paths.len());
        // v160: hand the payment_id back so lib.rs can poll settlement —
        // submission alone is NOT success (review 1.1).
        self.send_assembled_mpp(paths, payment_hash, recipient_onion, payment_id, pay.offer())
            .map(|r| MppSend::Sent(r, payment_id))
    }

    /// v368: the provider answered "no route" with the part sizes that fit the receiving wallet's channels
    /// (`parts_sats`). The split over this wallet's own channels (mpp_refit_parts), with mpp_decision's own
    /// checks: the invoice's amount wins, the invoice must allow a split (basic_mpp), the channels are read as
    /// mpp_plan reads them.
    #[cfg(target_arch = "wasm32")]
    pub fn mpp_refit(&self, bolt11: &str, user_amount_sat: Option<u64>, receiver_parts_sats: &[u64]) -> LijResult<Vec<MppPart>> {
        use bitcoin::secp256k1::PublicKey;
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let pay = pay_text(bolt11)?;   // BOLT 12 Step 1: the one reading
        let amount_msat = pay.amount_msat()
            .or(user_amount_sat.map(|s| s.saturating_mul(1000)))
            .ok_or_else(|| LijError::Payment("refit: the invoice has no amount".into()))?;
        if !pay.supports_mpp() {
            return Err(LijError::Payment("refit: the invoice does not allow a split payment".into()));
        }
        let lsp_pubkey_hex = self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.clone())
            .ok_or_else(|| LijError::Payment("No active LSP".into()))?;
        let lsp_pubkey = PublicKey::from_slice(&hex::decode(&lsp_pubkey_hex)
            .map_err(|e| LijError::Payment(format!("LSP pubkey hex: {:?}", e)))?)
            .map_err(|e| LijError::Payment(format!("LSP PublicKey: {:?}", e)))?;
        let chans: Vec<(u64, u64)> = cm.list_channels().iter()
            .filter(|c| c.counterparty.node_id == lsp_pubkey)
            .filter(|c| c.is_usable)
            .filter_map(|c| {
                let scid = c.short_channel_id.or(c.outbound_scid_alias)?;
                let cap = c.outbound_capacity_msat.min(c.next_outbound_htlc_limit_msat);
                let usable_sats = fee_adjusted_deliverable_msat(cap) / 1000;
                if usable_sats == 0 { None } else { Some((scid, usable_sats)) }
            })
            .collect();
        let total_sats = (pay.plan_total_msat(amount_msat, chans.len())? + 999) / 1000;   // BOLT 12 Step 1: as mpp_decision plans it
        let parts = mpp_refit_parts(receiver_parts_sats, &chans, total_sats).map_err(LijError::Payment)?;
        log::info!("MPP refit (v368): {} part(s) for {} sats — the provider's sizes {:?} over {} channel(s) of ours",
            parts.len(), total_sats, receiver_parts_sats, chans.len());
        Ok(parts)
    }

    /// v366 (S68 Wed 2026-11-11, DP 16:38 "Yes" — his field find: 520,000 sats to a Lightning address, split
    /// across two channels, failed twice before anything left the phone): is this invoice's payee the active
    /// provider itself? True for the address rail's invoices (the provider issues them on its own node). The
    /// split send asks this first — an internal payment needs no route from the provider.
    #[cfg(target_arch = "wasm32")]
    pub fn mpp_dest_is_lsp(&self, bolt11: &str) -> bool {
        let pay = match pay_text(bolt11) {   // BOLT 12 Step 1: the one reading (an offer: the hidden route's first node)
            Ok(i) => i,
            Err(_) => return false,
        };
        let dest_hex = pay.dest_pubkey_hex();
        self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.eq_ignore_ascii_case(&dest_hex))
            .unwrap_or(false)
    }

    /// v366: THE SPLIT SEND TO THE PROVIDER ITSELF — the v222 rule (single path, apply_lsp_route_and_send) given
    /// to the split path. Before this, every shard's route ask got the adapter's deliberate empty answer
    /// ("destination is this LSP") and build_mpp_path's parser refused it ("LND returned no routes"), so an
    /// address payment larger than the sender's largest channel could never be sent. Here each planned part is
    /// ONE hop — wallet → provider over that part's own channel, the part's amount, the invoice's final CLTV —
    /// and the parts go out as one payment (one hash, one secret, one payment_id). No route is asked and no
    /// forwarding fee applies (the provider is the payee). The parts are trimmed to the invoice's exact
    /// millisats (the plan rounds up to whole sats). The routed split path above is untouched.
    #[cfg(target_arch = "wasm32")]
    pub fn send_mpp_internal(
        &self,
        parts: &[MppPart],
        bolt11: &str,
    ) -> LijResult<(PaymentResult, lightning::ln::channelmanager::PaymentId)> {
        use bitcoin::secp256k1::PublicKey;
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let pay = pay_text(bolt11)?;   // BOLT 12 Step 1: the one reading
        // The identity pair, exactly as send_mpp_from_responses derives it.
        let (payment_hash, recipient_onion) = pay.identity()?;
        use lightning::sign::EntropySource;
        let payment_id = lightning::ln::channelmanager::PaymentId(
            self.keys_manager.get_secure_random_bytes());
        let final_cltv_delta = pay.final_cltv_delta();

        let lsp_pubkey_hex = self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.clone())
            .ok_or_else(|| LijError::Payment("No active LSP — internal split route".into()))?;
        let lsp_pubkey = PublicKey::from_slice(&hex::decode(&lsp_pubkey_hex)
            .map_err(|e| LijError::Payment(format!("LSP pubkey hex: {:?}", e)))?)
            .map_err(|e| LijError::Payment(format!("LSP PublicKey: {:?}", e)))?;

        let planned: Vec<u64> = parts.iter().map(|p| p.part_msat).collect();
        // BOLT 12 Step 1: an offer's shards are not trimmed here — the hidden end makes them exact (crate::offers::hide_ends)
        let amounts = mpp_internal_part_amounts(&planned, if pay.offer().is_some() { None } else { pay.amount_msat() });
        let channels = cm.list_channels();
        let mut paths: Vec<Path> = Vec::with_capacity(parts.len());
        for (part, amount_msat) in parts.iter().zip(amounts.iter()) {
            if *amount_msat == 0 { continue; }
            // The part's own channel must still be there and usable (the plan was made a moment ago).
            channels.iter()
                .filter(|c| c.counterparty.node_id == lsp_pubkey && c.is_usable)
                .find(|c| c.short_channel_id == Some(part.scid)
                       || c.outbound_scid_alias == Some(part.scid))
                .ok_or_else(|| LijError::Payment(format!(
                    "MPP shard channel scid={} not found/usable", part.scid)))?;
            log::info!("MPP internal shard: scid={} amount_msat={} final_cltv={} (dest == provider, no route asked)",
                part.scid, amount_msat, final_cltv_delta);
            paths.push(Path {
                hops: vec![RouteHop {
                    pubkey: lsp_pubkey,
                    node_features: NodeFeatures::empty(),
                    short_channel_id: part.scid,
                    channel_features: ChannelFeatures::empty(),
                    fee_msat: *amount_msat,
                    cltv_expiry_delta: final_cltv_delta,
                    maybe_announced_channel: false,
                }],
                blinded_tail: None,
            });
        }
        log::info!("MPP internal: assembled {} one-hop shard path(s) to the provider; submitting as one payment", paths.len());
        self.send_assembled_mpp(paths, payment_hash, recipient_onion, payment_id, pay.offer())
            .map(|r| (r, payment_id))
    }


    // ── Channels ──────────────────────────────────────────────────────────────

    pub fn get_channels(&self) -> LijResult<Vec<ChannelInfo>> {
        Ok(self.channel_manager.as_ref().map(|cm| {
            let listed = cm.list_channels();
            // v274: remember every listed channel's reserve for its closed-channel record
            if let Ok(mut m) = self.chan_reserves.lock() {
                for c in listed.iter() { if let Some(r) = c.unspendable_punishment_reserve { m.insert(hex::encode(c.channel_id.0), r); } }
            }
            // v334: and the funding's block, for the closed-channel record of a pool-funded channel
            if let Ok(mut m) = self.chan_funding_heights.lock() {
                for c in listed.iter() { if let Some(h) = c.short_channel_id.map(|s| (s >> 40) as u32).filter(|h| *h > 0) { m.insert(hex::encode(c.channel_id.0), h); } }
            }
            // v397: and how its closing address comes to be, while no close has begun
            if let Ok(mut m) = self.chan_close_addr_fixed.lock() {
                for c in listed.iter() { if matches!(c.channel_shutdown_state, None | Some(lightning::ln::channel_state::ChannelShutdownState::NotShuttingDown)) { m.insert(hex::encode(c.channel_id.0), c.lij_shutdown_script_set); } }
            }
            listed.iter().map(|c| ChannelInfo {
                channel_id: hex::encode(c.channel_id.0),
                counterparty_pubkey: hex::encode(c.counterparty.node_id.serialize()),
                balance_sats: c.outbound_capacity_msat / 1000,
                spendable_sats: c.outbound_capacity_msat.min(c.next_outbound_htlc_limit_msat) / 1000,
                spendable_msat: c.outbound_capacity_msat.min(c.next_outbound_htlc_limit_msat),
                inbound_capacity_sats: c.inbound_capacity_msat / 1000,
                is_usable: c.is_usable,
                is_public: c.is_announced,
                // v178 (close-awareness): unconfirmed funding-spend sighting
                // from the walker — "a close is in the mempool". Display-only.
                closing_seen_mempool: c
                    .funding_txo
                    .and_then(|o| {
                        self.funding_spend_sightings
                            .lock()
                            .ok()
                            .map(|m| m.contains_key(&format!("{}:{}", o.txid, o.index)))
                    })
                    .unwrap_or(false),
                closing_txid: c.funding_txo.and_then(|o| {
                    self.funding_spend_sightings
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&format!("{}:{}", o.txid, o.index)).cloned())
                }),
                terminus_pinned: (c.user_channel_id & crate::signer::UCID_TERMINUS_PIN_BIT) != 0,
                pool_funded: (c.user_channel_id & UCID_POOL_FUNDED_BIT) != 0,   // Phase 1b: a Mix pool's exit funds it
                move_funded: (c.user_channel_id & UCID_MOVE_FUNDED_BIT) != 0,   // v397: the old channel's closing transaction funds it (way 2)
                shutdown_script_fixed: c.lij_shutdown_script_set && matches!(c.channel_shutdown_state, None | Some(lightning::ln::channel_state::ChannelShutdownState::NotShuttingDown)),   // v397: this side's closing address was fixed at the opening (a channel from before engine v395)
                funding_height: c.short_channel_id.map(|s| (s >> 40) as u32).filter(|h| *h > 0),   // v334: the funding's block, from the scid
                funding_txid: c.funding_txo.map(|o| o.txid.to_string()),
                confirmations: c.confirmations,
                confirmations_required: c.confirmations_required,   // v379
                funded_by_this_wallet: c.is_outbound,   // v379
                is_channel_ready: c.is_channel_ready,
                // Holder-side reserve (sats). LDK reports this already excluded
                // from outbound_capacity_msat, so it's purely informational.
                our_reserve_sats: c.unspendable_punishment_reserve,
                // v212: full our-side balance incl. reserve — the ledger's
                // "built up so far" reads min(gross, reserve).
                our_balance_gross_sats: (c.outbound_capacity_msat + c.unspendable_punishment_reserve.unwrap_or(0) * 1000) / 1000   /* 0.2: balance_msat is gone; outbound capacity plus our reserve is the gross local side */,
                owned_msat: c.lij_value_to_self_msat,   // v269: exact — LDK's value_to_self_msat (the running-totals book)
                inflight_out_msat: c.pending_outbound_htlcs.iter().map(|h| h.amount_msat).sum(),   // v274: still inside owned_msat, outside spendable
                pending_out: c.pending_outbound_htlcs.iter().map(|h| crate::types::PendingOut { hash: hex::encode(h.payment_hash.0), msat: h.amount_msat }).collect(),   // v274
                their_reserve_sats: c.counterparty.unspendable_punishment_reserve,
                inbound_unlock_after_sats: {
                    // remote_total = capacity − our full balance (balance_msat
                    // already includes our reserve). The deficit vs THEIR
                    // reserve is what our sends must fill before inbound can
                    // exceed zero (verified to the msat, session 19).
                    let remote_msat = (c.channel_value_satoshis * 1000)
                        .saturating_sub((c.outbound_capacity_msat + c.unspendable_punishment_reserve.unwrap_or(0) * 1000));
                    let deficit_msat = (c.counterparty.unspendable_punishment_reserve * 1000)
                        .saturating_sub(remote_msat);
                    if c.inbound_capacity_msat == 0 && deficit_msat > 0 {
                        Some((deficit_msat + 999) / 1000)
                    } else { None }
                },
                // R3 (v174): authoritative shutdown discriminator. None (field
                // absent) is treated as not-shutting-down.
                is_shutting_down: !matches!(
                    c.channel_shutdown_state,
                    None | Some(lightning::ln::channel_state::ChannelShutdownState::NotShuttingDown)
                ),
            }).collect()
        }).unwrap_or_default())
    }

    /// Step 3.6 diagnostic: dump full LDK ChannelDetails as JSON.
    /// The slim ChannelInfo struct only surfaces a handful of fields;
    /// this exposes the rest (inbound_scid_alias, short_channel_id,
    /// counterparty.forwarding_info, htlc_min/max, etc.) for use when
    /// LDK does something unexpected with channels.
    pub fn dump_channel_details_json(&self) -> LijResult<String> {
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;

        let details: Vec<serde_json::Value> = cm.list_channels().iter().map(|c| {
            serde_json::json!({
                "channel_id":               hex::encode(c.channel_id.0),
                // Terminus v2 (Session 23): negotiated commitment posture +
                // pin state, so channel types are verifiable from the wallet
                // itself (no lncli needed). channel_type is None until
                // negotiation completes.
                "channel_type": c.channel_type.as_ref().map(|t| serde_json::json!({
                    "anchors":            t.supports_anchors_zero_fee_htlc_tx(),
                    "static_remote_key":  t.supports_static_remote_key(),
                    "zero_conf":          t.supports_zero_conf(),
                    "scid_privacy":       t.supports_scid_privacy(),
                })),
                "terminus_pinned": (c.user_channel_id & crate::signer::UCID_TERMINUS_PIN_BIT) != 0,
                "is_shutting_down":         !matches!(c.channel_shutdown_state, None | Some(lightning::ln::channel_state::ChannelShutdownState::NotShuttingDown)),
                "counterparty_pubkey":      hex::encode(c.counterparty.node_id.serialize()),
                "short_channel_id":         c.short_channel_id,
                "outbound_scid_alias":      c.outbound_scid_alias,
                "inbound_scid_alias":       c.inbound_scid_alias,
                "is_usable":                c.is_usable,
                "is_public":                c.is_announced,
                "channel_value_satoshis":   c.channel_value_satoshis,
                "outbound_capacity_msat":   c.outbound_capacity_msat,
                "next_outbound_htlc_limit_msat":   c.next_outbound_htlc_limit_msat,
                "next_outbound_htlc_minimum_msat": c.next_outbound_htlc_minimum_msat,
                "inbound_capacity_msat":    c.inbound_capacity_msat,
                // v162: reserve + balance visibility — inbound_capacity is
                // remote_balance minus THEIR reserve minus (when they funded,
                // e.g. LSPS1) the funder's commit-fee/anchor obligation. These
                // make the zero-inbound arithmetic exact instead of inferred.
                "balance_msat":             (c.outbound_capacity_msat + c.unspendable_punishment_reserve.unwrap_or(0) * 1000),
                "owned_msat":               c.lij_value_to_self_msat,
                "inflight_out_msat":        c.pending_outbound_htlcs.iter().map(|h| h.amount_msat).sum::<u64>(),   // v274   // v269: exact — value_to_self_msat; the Lightning book foots against Σ of this
                "is_outbound":              c.is_outbound,              // v269: true when this wallet funded the channel
                "our_reserve_sats":         c.unspendable_punishment_reserve,
                "their_reserve_sats":       c.counterparty.unspendable_punishment_reserve,
                "inbound_htlc_minimum_msat": c.inbound_htlc_minimum_msat,
                "inbound_htlc_maximum_msat": c.inbound_htlc_maximum_msat,
                "counterparty_forwarding_info": c.counterparty.forwarding_info.as_ref().map(|f| {
                    serde_json::json!({
                        "fee_base_msat":             f.fee_base_msat,
                        "fee_proportional_millionths": f.fee_proportional_millionths,
                        "cltv_expiry_delta":         f.cltv_expiry_delta,
                    })
                }),
            })
        }).collect();

        serde_json::to_string_pretty(&details)
            .map_err(|e| LijError::Node(format!("serialize: {:?}", e)))
    }

    /// Read-only access to outstanding close attempts. Used by the
    /// background_tick event handler (8c.2) and the Channel Management
    /// UI (8d) to surface negotiation status.
    pub fn outstanding_close_attempts(
        &self,
    ) -> Arc<Mutex<std::collections::HashMap<ChannelId, CloseAttemptRecord>>> {
        self.outstanding_close_attempts.clone()
    }

    /// v8: Access to per-payment outcomes recorded by the LDK event handler.
    /// Used by send_payment_with_retries to poll for PaymentSent / PaymentPathFailed
    /// / PaymentFailed events after submitting an HTLC, and to extract the failed
    /// channel pair for retry exclusion. Keyed by PaymentId.
    pub fn payment_outcomes_handle(
        &self,
    ) -> Arc<Mutex<std::collections::HashMap<lightning::ln::channelmanager::PaymentId, PaymentOutcome>>> {
        self.payment_outcomes.clone()
    }

    /// v8: Abandon an outbound payment in LDK's OutboundPayments state.
    /// Used by send_payment_with_retries to clean up a payment_id after a
    /// PathFailed outcome before starting the next attempt — prevents the
    /// stale Retryable state from accumulating and lets us recycle the
    /// payment slot. Abandoning fires PaymentFailed for the id (which our
    /// event handler records, then the retry caller drains).
    /// v413 (BOLT 12 Step 3, the paying side): A PAYMENT ON A STATIC INVOICE IS HANDED TO THE LIBRARY — over the route
    /// this wallet built (its hidden end is on, with the hold's blocks), with the secret this wallet picked and the
    /// payer's request inside (`lij_send_async_with_route`, the twin of `send_payment_with_route`). One try.
    fn send_held_route(&self, cm: &LijChannelManager, route: Route, held: &crate::offers::HeldPay, payment_id: lightning::ln::channelmanager::PaymentId) -> LijResult<PaymentResult> {
        match cm.lij_send_async_with_route(route, lightning::types::payment::PaymentPreimage(held.secret), &held.request, payment_id) {
            Ok(hash) => {
                log::info!("[offer] a payment on a static invoice is handed to the channel (hash={:?}, +{} blocks for the hold)", hash, held.hold_blocks);
                self.pump_outbound();
                Ok(PaymentResult { success: true, preimage: None, fee_sats: None, fee_msat: None, error: None })
            }
            Err(e) => {
                let msg = format!("{:?}", e);
                log::warn!("[offer] a payment on a static invoice was not sent (synchronous): {}", msg);
                Ok(PaymentResult { success: false, preimage: None, fee_sats: None, fee_msat: None, error: Some(msg) })
            }
        }
    }

    /// BOLT 12 STEP 1 (round 2, sections 4 and 5): THE HIDDEN END, put on directly before a route is handed to the
    /// library. `offer` None — an invoice: the route is not touched and goes as it always went (no parameters).
    /// Some — the paths are in the open form (each ends at the hidden route's first node with the amount it is
    /// handed): every path gets the hidden route as its tail (crate::offers::hide_ends — exact amounts, the wallet's
    /// added blocks), and the route gets its true parameters (crate::offers::route_parameters). A refusal is
    /// `<code>: <words>`; nothing has been handed to the library.
    pub(crate) fn offer_hidden_end(&self, route: &mut Route, offer: Option<&crate::offers::OfferPay>) -> Result<(), String> {
        let of = match offer { Some(of) => of, None => return Ok(()) };
        let cm = self.channel_manager.as_ref().ok_or_else(|| "bad_route: no channel manager".to_string())?;
        let open_leaving = crate::offers::leaving_msat(&route.paths);
        // v413 (Step 3): a payment on a STATIC invoice is held at this wallet's provider — the hold's blocks are added
        // to the wallet's own (both go into the last open hop's delta and into what the payee is told, hide_ends).
        // An invoice's payment: 0 more, as before. A held payment goes over ONE path.
        let added_blocks = crate::offers::OFFER_EXCESS_BLOCKS.saturating_add(of.held.as_ref().map(|h| h.hold_blocks).unwrap_or(0));
        if of.held.is_some() && route.paths.len() != 1 { return Err("bad_route: a payment that is held goes over one path".into()); }
        crate::offers::hide_ends(&mut route.paths, &of.hidden, of.payee_msat, added_blocks)?;
        route.route_params = Some(crate::offers::route_parameters(&of.hidden, of.payee_msat, cm.current_best_block().height)
            .map_err(|c| format!("{c}: the onion has no room for this hidden route"))?);
        log::info!("[offer] the hidden end is on: {} path(s), {} msat to the payee, {} msat leave the wallet ({} msat in the open form), {} hidden hop(s), +{} blocks",
            route.paths.len(), of.payee_msat, crate::offers::leaving_msat(&route.paths), open_leaving, of.hidden.blinded_hops().len(), added_blocks);
        Ok(())
    }

    pub fn abandon_payment(&self, payment_id: lightning::ln::channelmanager::PaymentId) -> LijResult<()> {
        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        cm.abandon_payment(payment_id);
        Ok(())
    }

    /// v215 (S36, 6a sender concurrent-retry redesign): the pre-dispatch
    /// in-flight probe. Returns Some(payment_id_hex) if LDK still tracks a
    /// PENDING outbound payment whose payment_hash matches this bolt11 —
    /// i.e. an HTLC for this invoice is (or may still be) in flight and a
    /// new dispatch would create a same-hash duplicate (the S35 stacking
    /// class: one revealed preimage claims EVERY sibling). Cross-PaymentId
    /// and persisted in ChannelManager, so it survives page reloads.
    /// Decode failures return None — the send path surfaces those itself.
    pub fn pending_payment_for_bolt11(&self, bolt11: &str) -> Option<String> {
        use lightning::ln::channelmanager::RecentPaymentDetails as RPD;
        let cm = self.channel_manager.as_ref()?;
        // BOLT 12 Step 1: the handle of an offer's invoice names its payment hash whether or not the invoice can
        // still be paid (a payment on its way must be found after the invoice was marked paid or ran out)
        let want: [u8; 32] = match crate::offers::handle_payment_hash(bolt11) {
            Some(h) => h?,
            None => bolt11.trim().parse::<lightning_invoice::Bolt11Invoice>().ok()?.payment_hash().to_byte_array(),
        };
        for p in cm.list_recent_payments() {
            if let RPD::Pending { payment_id, payment_hash, .. } = p {
                if payment_hash.0 == want {
                    return Some(hex::encode(payment_id.0));
                }
            }
        }
        None
    }

    /// v189 (S29): abandon a stuck outbound by its PaymentId hex (32 bytes,
    /// exactly as reported by recent_payments_json). Root fix for the
    /// 'Tokyo −2,003' family: send_payment_with_retries never abandons on
    /// terminal validation failure, so such intents sit LDK-'pending'
    /// forever. Safe by LDK semantics — abandon never cancels in-flight
    /// HTLCs; it only stops retries and lets the terminal failure surface.
    pub fn abandon_payment_by_id_hex(&self, payment_id_hex: &str) -> LijResult<()> {
        let bytes = hex::decode(payment_id_hex.trim())
            .map_err(|_| LijError::Node("bad payment_id hex".into()))?;
        let arr: [u8; 32] = bytes.as_slice().try_into()
            .map_err(|_| LijError::Node("payment_id must be 32 bytes".into()))?;
        self.abandon_payment(lightning::ln::channelmanager::PaymentId(arr))
    }

    /// Initiate a cooperative close on a single channel.
    ///
    /// Synchronously sends `shutdown` to the peer and returns Ok if the
    /// initiation succeeded. The actual close transaction broadcast and
    /// Event::ChannelClosed arrive asynchronously — caller must monitor
    /// outstanding_close_attempts() and the ChannelClosed event handler.
    ///
    /// Uses the upfront shutdown_script that was committed at channel
    /// open time (BIP84 path m/84'/0'/0'/0/n). The destination is locked
    /// in the channel's permanent state — neither party can redirect.
    /// v395: that holds for a channel opened BEFORE v395. A channel opened from v395 on fixes no address at its opening;
    /// when a cooperative close begins LDK asks the signer for the next address of the 12 words (the same path, the
    /// same counter), and from that moment the address is kept with the channel. No call hands in an address from outside.
    /// v165 (#29-4a): fee-rate tiers for the UI speed picker, from the live
    /// estimator (cooperative-first). Tiering mirrors
    /// FeeQuote::from_fast_sat_per_vb's philosophy: normal = fast/2,
    /// slow = fast/4, all floored at 1 sat/vB.
    /// v362 (Phase 2, design v0.7 §3 A): when the provider has sent its exact rates (FeeRatesKw — sat/kw, and the relay
    /// floor of the node they come from), the three tiers are those numbers, floored at that relay floor, with
    /// decimals; otherwise the old derivation from the picker's whole number. `relay_floor_vb` is in the JSON either
    /// way (253 sat/kw = 1.012 sat/vB when nothing better is known), and `exact` says which path answered.
    pub fn fee_rates_json(&self) -> String {
        let (fast_kw, source, escalation) = self.fee_estimator.picker_summary();
        if let Some(r) = self.cooperative_bridge.cooperative_fee_rates_kw() {
            let floor_vb = (r.relay_floor_sat_per_kw.max(1) as f64) / 250.0;
            let vb = |kw: u32| ((kw as f64) / 250.0).max(floor_vb);
            let fast_vb = vb(r.fast_sat_per_kw);
            let normal_vb = vb(r.medium_sat_per_kw).min(fast_vb);
            let slow_vb = vb(r.slow_sat_per_kw).min(normal_vb);
            return format!(
                "{{\"fast_vb\":{:.3},\"normal_vb\":{:.3},\"slow_vb\":{:.3},\"relay_floor_vb\":{:.3},\"exact\":true,\"source\":\"{}\",\"escalation\":{}}}",
                fast_vb, normal_vb, slow_vb, floor_vb, source, escalation
            );
        }
        let fast_vb = ((fast_kw as f64) / 250.0).max(1.0);
        let normal_vb = (fast_vb / 2.0).max(1.0);
        let slow_vb = (fast_vb / 4.0).max(1.0);
        format!(
            "{{\"fast_vb\":{:.2},\"normal_vb\":{:.2},\"slow_vb\":{:.2},\"relay_floor_vb\":1.012,\"exact\":false,\"source\":\"{}\",\"escalation\":{}}}",
            fast_vb, normal_vb, slow_vb, source, escalation
        )
    }

    pub fn close_channel(&self, channel_id_hex: &str) -> LijResult<()> {
        let channel_id = parse_channel_id_hex(channel_id_hex)?;
        let cm = self.channel_manager.as_ref().ok_or_else(|| {
            LijError::Node("close_channel: channel_manager not initialized".into())
        })?;

        // Resolve counterparty pubkey from the channel list.
        let counterparty = cm
            .list_channels()
            .into_iter()
            .find(|c| c.channel_id == channel_id)
            .map(|c| c.counterparty.node_id)
            .ok_or_else(|| {
                LijError::Node(format!(
                    "close_channel: channel {} not found",
                    channel_id_hex
                ))
            })?;

        // Record the attempt BEFORE calling LDK so that if Event::ChannelClosed
        // fires before this method returns (extremely unlikely but possible
        // in test harnesses), the handler sees the attempt record.
        let counterparty_hex = hex::encode(counterparty.serialize());
        {
            let mut attempts = self
                .outstanding_close_attempts
                .lock()
                .map_err(|e| LijError::Node(format!("Mutex poisoned: {e}")))?;
            attempts.insert(
                channel_id,
                CloseAttemptRecord {
                    kind: CloseAttemptKind::Cooperative,
                    started_at_unix_secs: current_time_secs(),
                    counterparty_pubkey_hex: counterparty_hex.clone(),
                },
            );
        }

        log::info!(
            "Initiating cooperative close: channel={} counterparty={}",
            channel_id_hex, counterparty_hex
        );
        close_event_record(format!(
            "{{\"ts\":{},\"event\":\"invoke_coop_close\",\"channel\":\"{}\"}}",
            current_time_secs(), channel_id_hex
        ));
        cm.close_channel(&channel_id, &counterparty)
            .map_err(|e| LijError::Node(format!("close_channel: LDK error {:?}", e)))?;
        Ok(())
    }

    /// v397 (DP 2026-11-28 11:13 "Agreed, do this." — a speed choice at the close for a channel the wallet opened):
    /// the cooperative close as `close_channel`, asking for a closing fee of at least `sat_per_vb`. The library uses
    /// the rate only where this wallet pays the closing fee (a channel it opened): its offer is then the higher of
    /// its own lowest rate and this one. On a channel the provider opened the provider pays and names the fee; the
    /// rate given here changes nothing there. `sat_per_vb` 0: exactly `close_channel`.
    pub fn close_channel_at_rate(&self, channel_id_hex: &str, sat_per_vb: u32) -> LijResult<()> {
        if sat_per_vb == 0 { return self.close_channel(channel_id_hex); }
        if sat_per_vb > CLOSE_RATE_MAX_SAT_VB { return Err(LijError::InvalidArgument(format!("a closing fee rate above {CLOSE_RATE_MAX_SAT_VB} sat/vB is refused"))); }
        let channel_id = parse_channel_id_hex(channel_id_hex)?;
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("close_channel: channel_manager not initialized".into()))?;
        let counterparty = cm.list_channels().into_iter().find(|c| c.channel_id == channel_id).map(|c| c.counterparty.node_id)
            .ok_or_else(|| LijError::Node(format!("close_channel: channel {channel_id_hex} not found")))?;
        let counterparty_hex = hex::encode(counterparty.serialize());
        {
            let mut attempts = self.outstanding_close_attempts.lock().map_err(|e| LijError::Node(format!("Mutex poisoned: {e}")))?;
            attempts.insert(channel_id, CloseAttemptRecord { kind: CloseAttemptKind::Cooperative, started_at_unix_secs: current_time_secs(), counterparty_pubkey_hex: counterparty_hex.clone() });
        }
        log::info!("Initiating cooperative close at no less than {sat_per_vb} sat/vB: channel={channel_id_hex} counterparty={counterparty_hex}");
        close_event_record(format!("{{\"ts\":{},\"event\":\"invoke_coop_close\",\"channel\":\"{}\",\"sat_per_vb\":{}}}", current_time_secs(), channel_id_hex, sat_per_vb));
        cm.close_channel_with_feerate_and_script(&channel_id, &counterparty, Some(sat_per_vb.saturating_mul(250)), None)
            .map_err(|e| LijError::Node(format!("close_channel: LDK error {:?}", e)))?;
        Ok(())
    }

    /// Initiate a unilateral force close on a single channel.
    ///
    /// Broadcasts the latest holder commitment transaction. The to_remote
    /// output is encumbered by static_remotekey at m/525'/0/0/0/n
    /// (recoverable in BlueWallet via custom-path import). The to_local
    /// output is timelocked by to_self_delay (typically 144 blocks ≈ 24
    /// hours) before being spendable.
    ///
    /// This is destructive — there is no way to recall it. UI must
    /// confirm with the user before calling.
    pub fn force_close(&self, channel_id_hex: &str) -> LijResult<()> {
        let channel_id = parse_channel_id_hex(channel_id_hex)?;
        let cm = self.channel_manager.as_ref().ok_or_else(|| {
            LijError::Node("force_close: channel_manager not initialized".into())
        })?;

        let counterparty = cm
            .list_channels()
            .into_iter()
            .find(|c| c.channel_id == channel_id)
            .map(|c| c.counterparty.node_id)
            .ok_or_else(|| {
                LijError::Node(format!(
                    "force_close: channel {} not found",
                    channel_id_hex
                ))
            })?;

        let counterparty_hex = hex::encode(counterparty.serialize());
        {
            let mut attempts = self
                .outstanding_close_attempts
                .lock()
                .map_err(|e| LijError::Node(format!("Mutex poisoned: {e}")))?;
            attempts.insert(
                channel_id,
                CloseAttemptRecord {
                    kind: CloseAttemptKind::Force,
                    started_at_unix_secs: current_time_secs(),
                    counterparty_pubkey_hex: counterparty_hex.clone(),
                },
            );
        }

        log::info!(
            "Initiating force close: channel={} counterparty={}",
            channel_id_hex, counterparty_hex
        );
        close_event_record(format!(
            "{{\"ts\":{},\"event\":\"invoke_force_close\",\"channel\":\"{}\"}}",
            current_time_secs(), channel_id_hex
        ));
        cm.force_close_broadcasting_latest_txn(&channel_id, &counterparty, "LiJ: force close requested by the wallet".to_string())
            .map_err(|e| LijError::Node(format!("force_close: LDK error {:?}", e)))?;
        Ok(())
    }

    /// Force-close a SINGLE channel WITHOUT broadcasting any transaction.
    /// For a channel whose funding never confirmed (e.g. a stranded open that
    /// LDK keeps disconnecting the peer over via its no-progress watchdog),
    /// this drops it from LDK's active set so the watchdog stops firing,
    /// releases the reserved funding inputs back to spendable, and — critically
    /// — broadcasts NOTHING, so there is no path by which the unconfirmed
    /// funding tx could be pushed on-chain. Targeted counterpart to
    /// force_close_all_without_broadcasting (which would also drop good
    /// channels and orphan them).
    /// S30 (v199): drain-free read of the chain flight recorder.
    pub fn chain_events_json(&self, limit: usize) -> LijResult<String> {
        let coord = self.chain_coordinator.lock().map_err(|_| {
            LijError::Node("chain_events_json: coordinator lock poisoned".into())
        })?;
        Ok(coord.events_snapshot_json(limit))
    }

    pub fn force_close_without_broadcasting(&self, channel_id_hex: &str) -> LijResult<()> {
        let channel_id = parse_channel_id_hex(channel_id_hex)?;
        let cm = self.channel_manager.as_ref().ok_or_else(|| {
            LijError::Node(
                "force_close_without_broadcasting: channel_manager not initialized".into(),
            )
        })?;

        let counterparty = cm
            .list_channels()
            .into_iter()
            .find(|c| c.channel_id == channel_id)
            .map(|c| c.counterparty.node_id)
            .ok_or_else(|| {
                LijError::Node(format!(
                    "force_close_without_broadcasting: channel {} not found",
                    channel_id_hex
                ))
            })?;

        log::info!(
            "Force-close WITHOUT broadcast: channel={} counterparty={}",
            channel_id_hex,
            hex::encode(counterparty.serialize())
        );
        close_event_record(format!(
            "{{\"ts\":{},\"event\":\"invoke_force_close_no_broadcast\",\"channel\":\"{}\"}}",
            current_time_secs(),
            channel_id_hex
        ));
        cm.force_close_without_broadcasting_txn(&channel_id, &counterparty, "LiJ: abandoned locally without broadcast".to_string())
            .map_err(|e| {
                LijError::Node(format!(
                    "force_close_without_broadcasting: LDK error {:?}",
                    e
                ))
            })?;
        Ok(())
    }

    /// End the relationship with a specific LSP by cooperatively closing
    /// every channel with that counterparty.
    ///
    /// Channels are closed in parallel (all `cm.close_channel` calls fire
    /// rapidly). Each individual close is recorded in
    /// outstanding_close_attempts so the event handler resolves them as
    /// they complete. If any individual close fails, others continue —
    /// returns a vec of (channel_id_hex, Result) pairs so the UI can
    /// show partial-success state.
    pub fn end_lsp_relationship(
        &self,
        lsp_pubkey_hex: &str,
    ) -> LijResult<Vec<(String, LijResult<()>)>> {
        let cm = self.channel_manager.as_ref().ok_or_else(|| {
            LijError::Node("end_lsp_relationship: channel_manager not initialized".into())
        })?;

        let target_channels: Vec<(ChannelId, String)> = cm
            .list_channels()
            .into_iter()
            .filter(|c| hex::encode(c.counterparty.node_id.serialize()) == lsp_pubkey_hex)
            .map(|c| (c.channel_id, hex::encode(c.channel_id.0)))
            .collect();

        if target_channels.is_empty() {
            log::info!(
                "end_lsp_relationship: no channels with {}",
                lsp_pubkey_hex
            );
            return Ok(Vec::new());
        }

        log::info!(
            "Ending LSP relationship: {} channels with {}",
            target_channels.len(),
            lsp_pubkey_hex
        );

        let mut results = Vec::with_capacity(target_channels.len());
        for (_channel_id, channel_id_hex) in target_channels {
            let r = self.close_channel(&channel_id_hex);
            results.push((channel_id_hex, r));
        }
        Ok(results)
    }

    /// Manually mark a funding transaction as confirmed at a given height.
    /// Bypasses normal chain sync — pre-Neutrino dev tool to unblock the
    /// ChannelReady event when no chain backend is wired up.
    ///
    /// Synthesizes a single-tx pseudo-block whose merkle root is the funding
    /// txid, notifies both ChainMonitor and ChannelManager via the Confirm
    /// trait, then advances the chain tip past the configured minimum_depth
    /// so the channel can transition to ready.
    pub fn mark_funding_confirmed(
        &self,
        funding_tx_hex: &str,
        confirmed_at_height: u32,
    ) -> LijResult<()> {
        let tx_bytes = hex::decode(funding_tx_hex.trim())
            .map_err(|e| LijError::InvalidArgument(format!("Bad tx hex: {e}")))?;
        let tx: bitcoin::Transaction = consensus_deserialize(&tx_bytes)
            .map_err(|e| LijError::InvalidArgument(format!("Bad tx bytes: {e}")))?;
        let txid = tx.txid();
        log::info!(
            "mark_funding_confirmed: txid={} at height={}",
            txid, confirmed_at_height
        );

        let cm = self.channel_manager.as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let chain_monitor = self.chain_monitor.as_ref()
            .ok_or_else(|| LijError::Node("ChainMonitor not initialized".into()))?;

        let merkle_root = TxMerkleNode::from_byte_array(txid.to_byte_array());
        let conf_header = Header {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root,
            time: 0,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        };
        // Phase 3.7.B — route through ChainCoordinator (dev tool path).
        // tx_index defaults to 0 here (this is a manual dev tool, not from
        // the cooperative bridge which carries real tx_index data).
        let conf_action = {
            let mut coord = self.chain_coordinator.lock()
                .map_err(|e| LijError::Node(format!("Coordinator lock poisoned: {e}")))?;
            coord.ingest_bridge_conf(crate::chain_coordinator::BridgeConfirmation {
                txid,
                height: confirmed_at_height,
                block_hash: conf_header.block_hash(),
                tx_index: 0,
                raw_tx: bitcoin::consensus::serialize(&tx),
                block_header: conf_header,
                confirmations: 1,
            })
        };
        conf_action.apply(&**chain_monitor, &**cm, self.output_sweeper_as_confirm());

        // Step C.4: synthetic-tip emission removed. With minimum_depth=1
        // from Step C.2, ChannelReady fires on the next background_tick
        // cooperative-tip ingestion (Phase 3.9.A) after the
        // transactions_confirmed call above lands -- no synthetic jump
        // to confirmed_at_height + 6 needed.

        cm.process_pending_events(&|event| -> Result<(), lightning::events::ReplayEvent> {
            log::info!("[Event after mark_funding_confirmed] {:?}", event);
            Ok(())
        });
        self.persist_channel_manager()?;
        Ok(())
    }

    pub fn get_sync_state(&self) -> SyncState {
        self.sync_state.current()
    }

    /// Set sync state directly. Used by step 6d's cold-start orchestrator and
    /// by tests. Production state changes go through that orchestrator.
    pub(crate) fn set_sync_state(&self, state: SyncState) {
        self.sync_state.set(state);
    }

    /// Whether the cooperative chain-data path is subscribed to an LSP and
    /// has received its initial ChainDataBundle.
    pub fn cooperative_subscribed(&self) -> bool {
        self.cooperative_bridge.cooperative_subscribed()
    }

    /// v321 (S58, DP 2026-10-12 — the CHAIN dot): handle the provider's chain messages the moment they arrive (called
    /// right after the socket read), instead of on the next 1-second tick. dispatch() only updates the stream's own
    /// state (height, hash, fee quote, subscribed) and queues funding confirmations for the tick — no LDK call here.
    pub fn cooperative_process_inbound_now(&self) {
        self.cooperative_bridge.process_inbound_tick(0);
    }

    /// Last cooperative-cached block height. None until first ChainDataBundle.
    pub fn cooperative_block_height(&self) -> Option<u32> {
        self.cooperative_bridge.cooperative_block_height()
    }

    /// Step 3.6 (F7): Unix epoch seconds of the last cooperative chain
    /// message received. None until the first ChainDataBundle arrives.
    pub fn cooperative_last_update_ts(&self) -> Option<u64> {
        self.cooperative_bridge.cooperative_last_update_ts()
    }

    /// v210: passthrough for the runtime quorum endpoint set.
    pub fn set_independent_endpoints(&self, urls: Vec<String>) {
        self.independent.set_endpoints(urls);
    }

    /// v223 (S39, 0.57.0 item h): whether a payment destination is the
    /// active LSP itself — the held-claim internal-payment shape. Read-only;
    /// stamped onto the send progress events so the page's silence copy can
    /// say "held by your LSP" instead of implying a network search.
    pub fn dest_is_active_lsp(&self, dest_pubkey_hex: &str) -> bool {
        self.active_lsp.as_ref()
            .map(|a| a.info.pubkey.eq_ignore_ascii_case(dest_pubkey_hex))
            .unwrap_or(false)
    }

    /// v275 (S48, DP GO — BLACK START BS1): the identity the words make — the NIP-06 key.
    /// {"npub": x-only hex, "pubkey": 33-byte hex}. See docs/black-start-standard.md §1.
    pub fn black_start_identity_json(&self) -> LijResult<String> {
        let k = crate::black_start::BlackStartKeys::from_root(&self.root_key)?;
        Ok(format!("{{\"npub\":\"{}\",\"pubkey\":\"{}\"}}", k.npub_hex(), k.pubkey_hex()))
    }

    // ── v405, BOLT 12 STAGE 0 had its test calls here (arm the drop, make a test offer, ask an offer without paying),
    //    each behind the test switch. v408 took the switch and the calls out; the Record stays (bolt12_stage0_log_json). ──

    /// Stage 0: the record of onion messages out and in — `{"on", "out", "in", "lines": [{"at", "t"}]}`.
    // ── BOLT 12 STEP 1 — the wallet pays an offer (docs/design/bolt12/step1-r2.md). PREPARED, NOT RELEASED. ──────────
    // Behind the same switch as Stage 0 until DP rules otherwise (round 1's D2). The ask sends no payment; the payment
    // of the invoice that comes back goes through the wallet's one send path (pay_text, offer_hidden_end).

    /// What an offer says, for the line under the Send field. Needs no switch and asks nobody.
    pub fn offer_facts_json(&self, text: &str) -> String {
        serde_json::to_string(&crate::offers::read_offer(text, self.network, crate::storage::now_ms() / 1000)).unwrap_or_else(|_| "{}".into())
    }

    /// Ask an offer for its invoice. `typed_msat` is the amount the wallet's user typed, 0 for none (for an offer with
    /// its own amount: none, or that amount for ONE). `typed_quantity`: how many, 0 for none — only an offer that
    /// asks how many takes one. `typed_note`: a note for the payee, empty for none. Returns the request's id (hex).
    /// A refusal is "offer:<code>" (crate::offers::refusal) — nothing was sent.
    pub fn offer_ask(&self, text: &str, typed_msat: u64, typed_quantity: u64, typed_note: &str) -> LijResult<String> {
        use lightning::sign::EntropySource;
        let no = |code: &str| LijError::Payment(crate::offers::refusal(code));
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("no channel manager".into()))?;
        let facts = crate::offers::read_offer(text, self.network, crate::storage::now_ms() / 1000);
        if !facts.payable { return Err(no(facts.why_not.unwrap_or("not_an_offer"))); }
        let quantity = crate::offers::quantity_to_ask(&facts, typed_quantity).map_err(no)?;
        let one_msat = crate::offers::amount_to_ask(facts.amount_msat, typed_msat).map_err(no)?;
        // the whole amount the invoice must be for: an offer's own amount is for one; a typed amount is the whole
        let amount_msat = match (facts.amount_msat, quantity) {
            (Some(each), Some(q)) => each.checked_mul(q).ok_or_else(|| no("amount_above_maximum"))?,
            _ => one_msat,
        };
        let note = crate::offers::note_to_ask(typed_note);
        let offer = crate::offers::parse_offer(text).ok_or_else(|| no("not_an_offer"))?;
        // a channel that can send, with a peer that takes onion messages
        let usable = cm.list_usable_channels();
        if usable.is_empty() { return Err(no("no_channel")); }
        let onion = crate::offers_stage0::onion_peers();
        if !usable.iter().any(|c| onion.contains(&c.counterparty.node_id)) { return Err(no("provider_no_onion_messages")); }
        let id = lightning::ln::channelmanager::PaymentId(self.keys_manager.get_secure_random_bytes());
        let params = lightning::ln::channelmanager::OptionalOfferPaymentParams { payer_note: note.clone(), ..Default::default() };
        let asked_amount = if facts.amount_msat.is_some() { None } else { Some(amount_msat) };
        match quantity {
            Some(q) => cm.pay_for_offer_with_quantity(&offer, asked_amount, id, params, q),
            None => cm.pay_for_offer(&offer, asked_amount, id, params),
        }.map_err(|e| { log::warn!("[offer] the request could not be made: {e:?}"); no("request_failed") })?;
        crate::offers::asks().asked(id.0, &facts, amount_msat, quantity, note.clone(), crate::storage::now_ms());
        // v413 (Step 3, the paying side): the request the library just made is kept beside its record — a payment on a
        // STATIC invoice carries it inside (read only; the library's own entry is not touched)
        // `takes_static`: this wallet's provider holds payments for a closed payee (it serves lijox.offer_hold). Without
        // that, a static invoice is not used and the invoice that follows it is — the payment goes as before v413.
        if let Some(request) = cm.lij_invoice_request_of(id) { crate::offers::asks().set_request(&id.0, request, self.lijox_active_serves("lijox.offer_hold").is_some()); }
        crate::offers_stage0::log().line(format!("Step 1: asked offer {}… for an invoice of {} msat{}{} (request {}…)",
            &facts.id.clone().unwrap_or_default()[..12.min(facts.id.as_ref().map(|i| i.len()).unwrap_or(0))], amount_msat,
            quantity.map(|q| format!(", quantity {q}")).unwrap_or_default(),
            if note.is_some() { ", with a note" } else { "" }, &hex::encode(id.0)[..12]));
        Ok(hex::encode(id.0))
    }

    /// BOLT 12 STEP 1, 1b (docs/design/bolt12/step1-r2.md, section 9): CAN THE OFFER'S FIRST NODE BE REACHED? LND passes
    /// an onion message on only to a node it is connected to. `provider_answer_json` is the provider's
    /// `lijox.onion_peers` answer when one was just fetched (it is kept — crate::offers_stage0::set_provider_peers);
    /// None reads what was kept. The answer: `{"payable", "first_nodes":[hex], "known", "reached", "reached_node",
    /// "connect_to"}` — `known` false: the provider has said nothing about its peers (an adapter before 0.149.0);
    /// `connect_to`: the first node to ask the provider to connect to, when none is reached. The node reached is also
    /// remembered as the one a route back should start at (when the provider has a channel with it). Asks nobody.
    pub fn offer_reach_json(&self, text: &str, provider_answer_json: Option<&str>) -> String {
        let facts = crate::offers::read_offer(text, self.network, crate::storage::now_ms() / 1000);
        let firsts: Vec<bitcoin::secp256k1::PublicKey> = facts.first_nodes.iter()
            .filter_map(|h| hex::decode(h).ok()).filter_map(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok()).collect();
        let fresh = provider_answer_json.map(|a| crate::offers_stage0::set_provider_peers(a).is_some()).unwrap_or(false);
        let known = fresh || !crate::offers_stage0::provider_peers().is_empty();
        let provider = self.active_lsp.as_ref()
            .and_then(|a| hex::decode(&a.info.pubkey).ok())
            .and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok());
        // the provider itself as the first node needs no connection; else a node the provider says it is connected to
        let reached = firsts.iter().find(|n| Some(**n) == provider).or_else(|| firsts.iter().find(|n| crate::offers_stage0::provider_reaches(n))).cloned();
        crate::offers_stage0::prefer_reply_via(reached);
        serde_json::json!({
            "payable": facts.payable, "first_nodes": facts.first_nodes, "known": known,
            "reached": reached.is_some(), "reached_node": reached.map(|n| n.to_string()),
            "connect_to": if reached.is_none() { firsts.first().map(|n| n.to_string()) } else { None },
        }).to_string()
    }

    /// Where a request stands, for the page. A request still marked "asked" that the library no longer holds as
    /// waiting got no answer in the library's waiting time (one to two of its ticks — 60 to 120 seconds here).
    pub fn offer_state_json(&self, id_hex: &str) -> String {
        let id: [u8; 32] = match hex::decode(id_hex.trim()).ok().and_then(|b| b.try_into().ok()) { Some(i) => i, None => return serde_json::json!({ "state": "unknown" }).to_string() };
        self.offer_static_settle();   // v413: a static invoice that has arrived is held against its request first
        if let (Some(cm), Some(ask)) = (self.channel_manager.as_ref(), crate::offers::asks().get(&id)) {
            if matches!(ask.state, crate::offers::AskState::Asked) {
                let waiting = cm.list_recent_payments().iter().any(|p| matches!(p,
                    lightning::ln::channelmanager::RecentPaymentDetails::AwaitingInvoice { payment_id } if payment_id.0 == id));
                if !waiting { crate::offers::asks().no_answer(&id); }
            }
        }
        crate::offers::asks().json(&id, crate::storage::now_ms())
    }

    // ── v409, BOLT 12 STEP 2a — THIS WALLET'S OWN OFFER, paid while the wallet is closed (docs/design/bolt12/
    //    step2a-r3.md section 5; offers_recv.rs). The provider calls are the wasm face's (offer_recv_sync,
    //    offer_recv_settle); everything here is the wallet's own state and its library. ─────────────────────────────

    fn offer_recv_storage(&self) -> crate::storage::EncryptedKeys<&dyn LijStorage> {
        crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key())
    }

    fn offer_recv_provider(&self) -> Option<bitcoin::secp256k1::PublicKey> {
        self.active_lsp.as_ref().and_then(|a| hex::decode(&a.info.pubkey).ok()).and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok())
    }

    /// Can this wallet have a code that is paid while it is closed? The provider's key (hex), or the ONE thing
    /// missing: "no_provider", "no_channel", "provider_no_onion_messages", "provider_no_offers".
    /// v411 (Step 2b, D15): A WALLET WITH NO CHANNEL CAN HAVE THE CODE where a payment on it may open one — its
    /// provider's helper said it offers that, and the wallet user's switch is On (`RecvStore::jit_open`). Then
    /// "no_channel" no longer stands in the way; everything else is asked as before.
    pub fn offer_recv_check(&self) -> Result<String, &'static str> {
        let cm = self.channel_manager.as_ref().ok_or("no_provider")?;
        let provider = self.offer_recv_provider().ok_or("no_provider")?;
        let (usable, any) = Self::offer_recv_channels(cm, &provider);
        if !usable && (any || !self.offer_recv_jit_open()) { return Err("no_channel"); }
        if !crate::offers_stage0::onion_peers().contains(&provider) { return Err("provider_no_onion_messages"); }
        if self.lijox_active_serves("lijox.offer_put").is_none() { return Err("provider_no_offers"); }
        Ok(provider.to_string())
    }

    /// v411: this wallet's channels with its provider — is one usable now, and is there one at all? A wallet that HAS
    /// a channel which is not usable this instant (the connection is still coming up, or the channel is closing) is
    /// not "a wallet with no channel": it waits for its channel as before, and its stock is not made without routes.
    fn offer_recv_channels(cm: &LijChannelManager, provider: &bitcoin::secp256k1::PublicKey) -> (bool, bool) {
        (cm.list_usable_channels().iter().any(|c| &c.counterparty.node_id == provider), cm.list_channels().iter().any(|c| &c.counterparty.node_id == provider))
    }

    /// v411: may a payment on this wallet's code open a new channel (the provider's helper offers it and the wallet
    /// user's switch is On)? False when the records cannot be read.
    fn offer_recv_jit_open(&self) -> bool {
        crate::offers_recv::load(&self.offer_recv_storage()).map(|s| s.jit_open()).unwrap_or(false)
    }

    /// v411: IS THE ONE THING MISSING FOR THIS WALLET'S CODE A CHANNEL — a provider that passes onion messages and
    /// serves the calls, and no channel with it at all? Then (and only then) the page's sync asks the provider's
    /// helper whether a payment on a code may open a channel (`offer_recv_note_helper`), though the wallet cannot
    /// have the code yet.
    pub fn offer_recv_lacks_only_a_channel(&self) -> bool {
        let (Some(cm), Some(provider)) = (self.channel_manager.as_ref(), self.offer_recv_provider()) else { return false };
        !Self::offer_recv_channels(cm, &provider).1
            && crate::offers_stage0::onion_peers().contains(&provider)
            && self.lijox_active_serves("lijox.offer_put").is_some()
    }

    /// What the stock is made from NOW: the usable channels with the provider and its forwarding figures for them.
    fn offer_recv_made_from_now(&self, provider: &bitcoin::secp256k1::PublicKey) -> String {
        let chans: Vec<(u64, u32, u32, u16)> = self.channel_manager.as_ref().map(|cm| cm.list_usable_channels().iter()
            .filter(|c| &c.counterparty.node_id == provider)
            .filter_map(|c| { let f = c.counterparty.forwarding_info.as_ref()?; Some((c.get_inbound_payment_scid()?, f.fee_base_msat, f.fee_proportional_millionths, f.cltv_expiry_delta)) })
            .collect()).unwrap_or_default();
        crate::offers_recv::made_from(&provider.to_string(), &chans)
    }

    /// Where this wallet's own offer stands, for the page and for the sync:
    /// `{"can","why","provider","offer","number","next_index","stock_is_current","waiting"}`. `offer` is "" until one
    /// is made for the provider in use; `stock_is_current` false means the stock at the helper is to be made again.
    pub fn offer_recv_state_json(&self) -> String {
        let s = crate::offers_recv::load(&self.offer_recv_storage()).unwrap_or_default();
        let check = self.offer_recv_check();
        let provider = check.clone().unwrap_or_default();
        let mine = !provider.is_empty() && self.offer_recv_is_mine(&s, &provider);
        let now = self.offer_recv_provider().map(|p| self.offer_recv_made_from_now(&p)).unwrap_or_default();
        serde_json::json!({
            "can": check.is_ok(), "why": check.err(), "provider": provider,
            "offer": if mine { s.offer.clone() } else { String::new() }, "number": s.number, "next_index": s.next_index,
            "stock_is_current": mine && !s.made_from.is_empty() && s.made_from == now, "waiting": s.waiting.len(),
            "codes": mine && s.codes,   // v410: this provider's helper answers a code for an amount and a memo
            // v411 (Step 2b): `jit` — this provider opens a new channel for a payment on a code; `jit_on` — the wallet
            // user's switch; `fee_limit_sats` — their limit for the opening fee; `has_channel` — a usable channel with
            // the provider; `lacks_only_a_channel` — the page's sync may ask the helper for its word
            "jit": s.jit, "jit_on": !s.jit_off, "fee_limit_sats": s.fee_limit_msat() / 1000,
            // v412 (Step 3): `async` — this provider takes a static invoice; `static_made_at` — when this wallet's
            // was last handed over (0: never)
            "async": mine && s.async_offered, "static_made_at": s.static_made_at,
            "has_channel": self.channel_manager.as_ref().zip(self.offer_recv_provider()).map(|(cm, p)| cm.list_usable_channels().iter().any(|c| c.counterparty.node_id == p)).unwrap_or(false),
            "lacks_only_a_channel": self.offer_recv_lacks_only_a_channel(),
        }).to_string()
    }

    /// v410: what the provider's helper said at a sync — does it answer a code for an amount and a memo?
    pub fn offer_recv_note_codes(&self, codes: bool) {
        let st = self.offer_recv_storage();
        if let Ok(mut s) = crate::offers_recv::load(&st) { if s.codes != codes { s.codes = codes; let _ = crate::offers_recv::save(&st, &s); } }
    }

    /// v411: WHAT THE PROVIDER'S HELPER SAID AT A SYNC, kept in one write: `codes` (v410); `jit` — a payment on a code
    /// may open a new channel at this provider; `helper_next` — the next entry number it holds for this wallet (0 for
    /// none). The number is kept when it is above the wallet's own: a wallet restored from its words then knows which
    /// entry numbers a plain payment's hash can be among. From here on the helper has said its part for this start.
    pub fn offer_recv_note_helper(&self, codes: bool, jit: bool, helper_next: u64) {
        let st = self.offer_recv_storage();
        if let Ok(mut s) = crate::offers_recv::load(&st) {
            let next = if helper_next > s.next_index { helper_next } else { s.next_index };
            if s.codes != codes || s.jit != jit || s.next_index != next {
                if s.jit != jit { crate::offers_stage0::log().line(format!("Step 2b: this wallet's provider {} a new channel for a payment on a multiple use invoice", if jit { "opens" } else { "does not open" })); }
                s.codes = codes; s.jit = jit; s.next_index = next;
                if let Err(e) = crate::offers_recv::save(&st, &s) { log::error!("[offer-recv] the helper's word could not be written: {e}"); }
            }
            crate::offers_recv::set_helper_said(true);
        }
    }

    /// v411 (D12, step2b-r2.md the page): THE WALLET USER'S SWITCH "A payment to my multiple use invoice may open a
    /// new channel" and their limit for the opening fee, in sats (0 keeps the limit as it is). Kept in the wallet's
    /// records; the page's next sync hands them to the provider's helper. Returns the state.
    pub fn offer_recv_set_jit(&self, on: bool, fee_limit_sats: u64) -> LijResult<String> {
        let st = self.offer_recv_storage();
        let mut s = crate::offers_recv::load(&st)?;
        let limit = if fee_limit_sats == 0 { s.fee_limit_sats } else { fee_limit_sats.min(1_000_000) };
        if s.jit_off == on || s.fee_limit_sats != limit {
            s.jit_off = !on; s.fee_limit_sats = limit;
            crate::offers_recv::save(&st, &s)?;
            crate::offers_stage0::log().line(format!("Step 2b: the wallet user's switch is {} — a new channel's opening fee may take at most {} sats out of a payment", if on { "On" } else { "Off" }, s.fee_limit_msat() / 1000));
        }
        Ok(self.offer_recv_state_json())
    }

    /// v412 (BOLT 12 Step 3): what the provider's helper said at a sync — does it take a static invoice?
    pub fn offer_recv_note_async(&self, offered: bool) {
        let st = self.offer_recv_storage();
        if let Ok(mut s) = crate::offers_recv::load(&st) {
            if s.async_offered != offered {
                s.async_offered = offered;
                if let Err(e) = crate::offers_recv::save(&st, &s) { log::error!("[offer-recv] the provider's word on static invoices could not be written: {e}"); }
            }
        }
    }

    /// v412: the channel nodes the static invoice's message routes go through, and what it is made from now.
    fn offer_recv_static_vias(&self, provider: &bitcoin::secp256k1::PublicKey) -> Vec<bitcoin::secp256k1::PublicKey> {
        let me = self.channel_manager.as_ref().map(|cm| cm.get_our_node_id());
        crate::offers_stage0::provider_peers().iter().filter(|p| p.channel && &p.node != provider && Some(p.node) != me).map(|p| p.node).take(crate::offers_recv::ROUTES_FOR_ASK - 1).collect()
    }
    fn offer_recv_static_made_from_now(&self, provider: &bitcoin::secp256k1::PublicKey) -> String {
        crate::offers_recv::static_made_from(&self.offer_recv_made_from_now(provider), &self.offer_recv_static_vias(provider))
    }

    /// v412: is a new static invoice due? Only for a wallet that has its offer and a usable channel with the provider
    /// in use. `helper_until`: the end of the one the helper holds (0: none).
    pub fn offer_recv_static_due(&self, helper_until: u64) -> bool {
        let Ok(provider_hex) = self.offer_recv_check() else { return false };
        let Some(provider) = self.offer_recv_provider() else { return false };
        let Ok(s) = crate::offers_recv::load(&self.offer_recv_storage()) else { return false };
        if !self.offer_recv_is_mine(&s, &provider_hex) { return false; }
        if !self.channel_manager.as_ref().map(|cm| cm.list_usable_channels().iter().any(|c| c.counterparty.node_id == provider)).unwrap_or(false) { return false; }
        crate::offers_recv::static_due(&s, &self.offer_recv_static_made_from_now(&provider), helper_until, current_time_secs())
    }

    /// v412 (BOLT 12 Step 3 — docs/design/bolt12/step3-r3.md section 2, step3-r5.md): THIS WALLET'S STATIC INVOICE for
    /// its first code, made ahead of time and SIGNED WITH THE CODE'S OWN KEY (way 2). Its hidden payment routes are
    /// the library's for an async payment, with 144 blocks stated for the last hop as the stock's routes state; its
    /// routes for "a payment is waiting" end AT THE PROVIDER (`[provider]`, and `[channel node → provider]`), and
    /// `path_keys` are the keys those routes arrive with there. Good for 30 days. Returns
    /// `{"static_invoice","path_keys","until","made_from"}` — for lijox.offer_static; nothing is kept here until the
    /// helper took it (`offer_recv_static_handed`).
    pub fn offer_recv_static(&self) -> LijResult<String> {
        use bitcoin::hashes::Hash as _;
        use lightning::util::ser::Writeable;
        let no = |w: &str| LijError::Node(format!("offer_recv: {w}"));
        let provider_hex = self.offer_recv_check().map_err(no)?;
        let provider = self.offer_recv_provider().ok_or_else(|| no("no_provider"))?;
        let cm = self.channel_manager.as_ref().ok_or_else(|| no("no_provider"))?;
        let s = crate::offers_recv::load(&self.offer_recv_storage())?;
        if !self.offer_recv_is_mine(&s, &provider_hex) { return Err(no("no_offer")); }
        if !cm.list_usable_channels().iter().any(|c| c.counterparty.node_id == provider) { return Err(no("no_channel")); }
        let offer = crate::offers::parse_offer(&s.offer).ok_or_else(|| no("no_offer"))?;
        let (secret, signing) = self.offer_recv_signing(s.number);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let keys = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret);
        let path_id = bitcoin::hashes::sha256::Hash::hash(&signing.serialize()).to_byte_array();
        let vias = self.offer_recv_static_vias(&provider);
        let secrets: Vec<bitcoin::secp256k1::SecretKey> = (0..=vias.len() as u32).map(|r| self.root_key.offer_key(s.number, crate::offers_recv::STATIC_ROUTE_WHAT + r)).collect();
        let routes = crate::offers_recv::waiting_routes(provider, &vias, &path_id[..16], &secrets).map_err(|e| no(&e))?;
        let nonce = lightning::offers::nonce::Nonce::from_entropy_source(&*self.keys_manager);
        let mut payment_routes = cm.lij_async_payment_paths(nonce, crate::offers_recv::STATIC_LIFE_SECS).map_err(|_| no("no_route"))?;
        if payment_routes.is_empty() { return Err(no("no_route")); }
        let more = crate::offers_recv::FINAL_BLOCKS.saturating_sub(lightning::ln::channelmanager::MIN_FINAL_CLTV_EXPIRY_DELTA);
        for r in payment_routes.iter_mut() { r.payinfo.cltv_expiry_delta = r.payinfo.cltv_expiry_delta.saturating_add(more); }
        let now = current_time_secs();
        let invoice = lightning::offers::static_invoice::StaticInvoiceBuilder::lij_for_offer_with_keys(
            &offer, payment_routes, routes.iter().map(|(r, _)| r.clone()).collect(), core::time::Duration::from_secs(now), keys,
        ).map_err(|e| no(&format!("the static invoice could not be built: {e:?}")))?
            .relative_expiry(crate::offers_recv::STATIC_LIFE_SECS)
            .build_and_sign(&secp).map_err(|e| no(&format!("the static invoice could not be signed: {e:?}")))?;
        let bytes = invoice.encode();
        crate::offers_stage0::log().line(format!("Step 3: this wallet's static invoice is made — {} bytes, {} route(s) for \"a payment is waiting\", good for 30 days, signed by {}…", bytes.len(), routes.len(), crate::offers_stage0::short(&signing)));
        Ok(serde_json::json!({
            "static_invoice": hex::encode(bytes),
            "path_keys": routes.iter().map(|(_, k)| hex::encode(k.serialize())).collect::<Vec<_>>(),
            "until": now + crate::offers_recv::STATIC_LIFE_SECS as u64,
            "made_from": self.offer_recv_static_made_from_now(&provider),
        }).to_string())
    }

    /// v412: the helper took the static invoice made from `made_from` — noted NOW, so a call that failed leaves it due.
    pub fn offer_recv_static_handed(&self, made_from: &str) {
        let st = self.offer_recv_storage();
        if let Ok(mut s) = crate::offers_recv::load(&st) {
            s.static_made_from = made_from.to_string(); s.static_made_at = current_time_secs();
            if let Err(e) = crate::offers_recv::save(&st, &s) { log::error!("[offer-recv] the static invoice's note could not be written: {e}"); }
        }
    }

    /// v411: what the provider's helper is to hold of the wallet user's choice — `{"jit_on","fee_limit_msat"}`.
    pub fn offer_recv_settings_json(&self) -> String {
        let s = crate::offers_recv::load(&self.offer_recv_storage()).unwrap_or_default();
        serde_json::json!({ "jit_on": !s.jit_off, "fee_limit_msat": s.fee_limit_msat() }).to_string()
    }

    /// v410 (docs/design/bolt12/step2a-r6.md, DP 2026-12-09 "D16 Agreed … D18 Agreed"): THIS WALLET'S CODE FOR AN
    /// AMOUNT AND A MEMO. Made from the wallet's first code — its signing key, its routes for the ask — with the
    /// amount fixed and the memo as the description, and the check value its provider's helper answers it by.
    /// Nothing is asked of anyone and nothing is kept: the same amount and memo give the same code. Both empty: the
    /// first code itself. An amount and no memo: the words a single use invoice gets.
    /// `no_offer`: the wallet has no first code for this provider yet (the page makes that first).
    pub fn offer_recv_code(&self, amount_msat: u64, description: &str) -> LijResult<String> {
        let no = |w: &str| LijError::Node(format!("offer_recv: {w}"));
        let provider_hex = self.offer_recv_check().map_err(no)?;
        let s = crate::offers_recv::load(&self.offer_recv_storage())?;
        if !self.offer_recv_is_mine(&s, &provider_hex) { return Err(no("no_offer")); }
        let d = description.trim();
        if amount_msat == 0 && d.is_empty() { return Ok(s.offer.clone()); }
        let first = crate::offers::parse_offer(&s.offer).ok_or_else(|| no("no_offer"))?;
        let (secret, _) = self.offer_recv_signing(s.number);
        let d = if d.is_empty() { crate::offers_recv::CODE_NO_MEMO } else { d };
        crate::offers_recv::build_code(&secret, &first, amount_msat, d, self.network).map(|o| o.to_string()).map_err(|e| no(&e))
    }

    /// v410 (F2): is this code one THIS wallet made — its first code, or one for an amount? Its signing key is one
    /// this wallet derives (numbers 0 to 7). A wallet does not pay itself.
    pub fn offer_is_mine(&self, text: &str) -> bool {
        let Some(offer) = crate::offers::parse_offer(text) else { return false };
        let Some(issuer) = offer.issuer_signing_pubkey() else { return false };
        (0u32..8).any(|n| self.offer_recv_signing(n).1 == issuer)
    }

    /// Is the kept offer THIS wallet's, for this provider? Its text must be there, be kept for `provider_hex`, and be
    /// signed by the key this wallet derives for its number — records left in this browser by ANOTHER wallet (other
    /// words) never count, whatever they hold.
    fn offer_recv_is_mine(&self, s: &crate::offers_recv::RecvStore, provider_hex: &str) -> bool {
        !s.offer.is_empty() && s.provider.eq_ignore_ascii_case(provider_hex)
            && crate::offers::parse_offer(&s.offer).and_then(|o| o.issuer_signing_pubkey()) == Some(self.offer_recv_signing(s.number).1)
    }

    /// The key that signs invoices for this wallet's offer number `number`, as the helper needs it (hex).
    fn offer_recv_signing(&self, number: u32) -> (bitcoin::secp256k1::SecretKey, bitcoin::secp256k1::PublicKey) {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let k = self.root_key.offer_key(number, 0);
        (k, bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &k))
    }

    /// THE OFFER of this wallet for the provider in use, made and kept: its signing key is derived for it (no node's
    /// key); no amount, no description; the routes for the ask end AT THE PROVIDER in the form its LND reads
    /// (BlindedMessagePath::lij_ending_at) — `[provider]`, and `[channel node → provider]` for the first channel node
    /// in the provider's last `lijox.onion_peers` answer. Returns `{"offer","secret","routes"}`; `secret` is the offer's
    /// private signing key, for the provider's offers helper (lijox.offer_put).
    pub fn offer_recv_make(&self) -> LijResult<String> {
        use bitcoin::hashes::Hash as _;
        let no = |w: &str| LijError::Node(format!("offer_recv: {w}"));
        let provider_hex = self.offer_recv_check().map_err(no)?;
        let provider = self.offer_recv_provider().ok_or_else(|| no("no_provider"))?;
        let cm = self.channel_manager.as_ref().ok_or_else(|| no("no_provider"))?;
        let st = self.offer_recv_storage();
        let mut s = crate::offers_recv::load(&st)?;
        let (secret, signing) = self.offer_recv_signing(s.number);
        let path_id = bitcoin::hashes::sha256::Hash::hash(&signing.serialize()).to_byte_array();
        let me = cm.get_our_node_id();
        let vias: Vec<bitcoin::secp256k1::PublicKey> = crate::offers_stage0::provider_peers().iter().filter(|p| p.channel && p.node != provider && p.node != me).map(|p| p.node).take(crate::offers_recv::ROUTES_FOR_ASK - 1).collect();
        let secrets: Vec<bitcoin::secp256k1::SecretKey> = (0..=vias.len() as u32).map(|r| self.root_key.offer_key(s.number, 1 + r)).collect();
        let n_routes = 1 + vias.len();
        let offer = crate::offers_recv::build_offer(signing, provider, &vias, &path_id[..16], &secrets, self.network).map_err(|e| no(&e))?.to_string();
        if s.offer != offer || !s.provider.eq_ignore_ascii_case(&provider_hex) { s.made_from = String::new(); }   // another offer: its stock is yet to be handed
        s.provider = provider_hex; s.offer = offer.clone();
        crate::offers_recv::save(&st, &s)?;
        crate::offers_stage0::log().line(format!("Step 2a: this wallet's offer is made — {} letters, {} route(s) for the ask, signed by {}…", offer.len(), n_routes, crate::offers_stage0::short(&signing)));
        Ok(serde_json::json!({ "offer": offer, "secret": hex::encode(secret.secret_bytes()), "routes": n_routes }).to_string())
    }

    /// A RESTORED WALLET: the helper handed back the text of the offer it holds for this wallet. It is kept as this
    /// wallet's offer only when its signing key IS one this wallet derives (numbers 0 to 7) — then true.
    pub fn offer_recv_adopt(&self, offer_text: &str) -> bool {
        let Ok(provider_hex) = self.offer_recv_check() else { return false };
        let Some(offer) = crate::offers::parse_offer(offer_text) else { return false };
        let Some(issuer) = offer.issuer_signing_pubkey() else { return false };
        let Some(number) = (0u32..8).find(|n| self.offer_recv_signing(*n).1 == issuer) else { return false };
        let st = self.offer_recv_storage();
        let Ok(mut s) = crate::offers_recv::load(&st) else { return false };
        s.number = number; s.provider = provider_hex; s.offer = offer_text.trim().to_string(); s.made_from = String::new();
        if crate::offers_recv::save(&st, &s).is_err() { return false; }
        crate::offers_stage0::log().line(format!("Step 2a: this wallet's offer (number {number}) was read back from the provider's helper"));
        true
    }

    /// ENTRIES FOR THE STOCK, made ahead of time: for each, a number never used before → its derived payment secret →
    /// its hash → this wallet's own record for the hash (any amount, 30 days) → the hidden payment routes
    /// `[provider → wallet]` with the entry's number in their own data. `helper_next`: the helper's kept number for
    /// this wallet (0 for none). Returns `{"entries":[{"hash","index","routes":[{"route","fee_base_msat","fee_ppm",
    /// "cltv_expiry_delta","htlc_minimum_msat","htlc_maximum_msat"}],"last_block","payment_secret"}]}`. No secret
    /// that takes a payment is in it.
    /// v411 (Step 2b): (1) each entry carries `payment_secret` — THE PAYMENT ADDRESS VALUE the library gave for its
    /// hash. It is what a sender puts in a payment so that this wallet's library accepts it; it does not take a
    /// payment (that needs the entry's derived secret, which stays here). The provider's own payment for a new
    /// channel carries it, as a single use new-channel invoice's is registered with the provider today. (2) A WALLET
    /// WITH NO CHANNEL hands entries with NO route (D15): they can only be paid by a new channel. (3) THE ROUTES STATE
    /// 144 BLOCKS FOR THE LAST HOP in place of the library's 42 (`offers_recv::FINAL_BLOCKS`): the figure beside the
    /// route is raised, nothing in the route's hidden part is changed.
    pub fn offer_recv_prepare(&self, count: u32, helper_next: u64) -> LijResult<String> {
        use bitcoin::hashes::Hash as _;
        use lightning::util::ser::Writeable;
        let no = |w: &str| LijError::Node(format!("offer_recv: {w}"));
        let provider_hex = self.offer_recv_check().map_err(no)?;
        let provider = self.offer_recv_provider().ok_or_else(|| no("no_provider"))?;
        let cm = self.channel_manager.as_ref().ok_or_else(|| no("no_provider"))?;
        let st = self.offer_recv_storage();
        let mut s = crate::offers_recv::load(&st)?;
        if !self.offer_recv_is_mine(&s, &provider_hex) { return Err(no("no_offer")); }
        let offer = crate::offers::parse_offer(&s.offer).ok_or_else(|| no("no_offer"))?;
        let stand_in = offer.issuer_signing_pubkey().ok_or_else(|| no("no_offer"))?;
        let has_channel = cm.list_usable_channels().iter().any(|c| c.counterparty.node_id == provider);   // v411: none → entries with no route (the check above let it through only where a payment may open one)
        let mut next = crate::offers_recv::next_index(s.next_index, helper_next, current_time_secs());
        let mut out: Vec<serde_json::Value> = Vec::new();
        for _ in 0..count.clamp(1, crate::offers_recv::STOCK) {
            let index = next;
            next = next.checked_add(1).ok_or_else(|| no("the entry numbers are used up"))?;
            let pre = self.root_key.offer_preimage(index);
            let hash = lightning::types::payment::PaymentHash(bitcoin::hashes::sha256::Hash::hash(&pre).to_byte_array());
            let secret = cm.create_inbound_payment_for_hash(hash, None, crate::offers_recv::ENTRY_LIFE_SECS, None)
                .map_err(|()| LijError::Invoice("create_inbound_payment_for_hash failed".into()))?;
            let context = lightning::blinded_path::payment::PaymentContext::Bolt12Offer(lightning::blinded_path::payment::Bolt12OfferContext {
                offer_id: offer.id(),
                invoice_request: lightning::offers::invoice_request::InvoiceRequestFields {
                    payer_signing_pubkey: stand_in, quantity: None, human_readable_name: None,
                    payer_note_truncated: Some(lightning::types::string::UntrustedString(crate::offers_recv::entry_tag(index))),
                },
            });
            // v411: a wallet with no usable channel with its provider has no route to make (the library makes none
            // for it); its entries carry the hash and the payment address value alone, and their last block is the
            // library's own arithmetic for an entry's life (flow.rs lij_create_blinded_payment_paths)
            let (paths, last_block) = if has_channel {
                cm.lij_payment_paths_for_hash(None, secret, context, crate::offers_recv::ENTRY_LIFE_SECS)
                    .map_err(|()| no("no hidden payment route could be made"))?
            } else {
                (Vec::new(), (crate::offers_recv::ENTRY_LIFE_SECS / (9 * 60)).max(14 * 24 * 6).saturating_add(3).saturating_add(cm.current_best_block().height))
            };
            // only a route whose first node is the provider: when no channel qualifies the library makes a route that
            // starts at this wallet itself, which nobody can pay
            let routes: Vec<serde_json::Value> = paths.iter().filter_map(|p| {
                let first = match p.introduction_node() { lightning::blinded_path::IntroductionNode::NodeId(pk) if *pk == provider => *pk, _ => return None };
                let bare = lightning::blinded_path::message::BlindedMessagePath::from_blinded_path(first, p.blinding_point(), p.blinded_hops().to_vec());
                Some(serde_json::json!({
                    "route": hex::encode(bare.encode()), "fee_base_msat": p.payinfo.fee_base_msat, "fee_ppm": p.payinfo.fee_proportional_millionths,
                    // v411: the library states its least for the last hop (42); this wallet states FINAL_BLOCKS (144)
                    "cltv_expiry_delta": p.payinfo.cltv_expiry_delta.saturating_add(crate::offers_recv::FINAL_BLOCKS.saturating_sub(lightning::ln::channelmanager::MIN_FINAL_CLTV_EXPIRY_DELTA)),
                    "htlc_minimum_msat": p.payinfo.htlc_minimum_msat,
                    "htlc_maximum_msat": p.payinfo.htlc_maximum_msat.min((1u64 << 53) - 1),   // the helper reads JSON numbers: never above what one holds exactly
                }))
            }).take(3).collect();
            if routes.is_empty() && has_channel { return Err(no("no hidden payment route through the provider could be made")); }
            out.push(serde_json::json!({ "hash": hex::encode(hash.0), "index": index, "routes": routes, "last_block": last_block, "payment_secret": hex::encode(secret.0) }));
        }
        s.next_index = next;   // written before the entries leave: a number is handed at most once, even when the call that carries it fails
        crate::offers_recv::save(&st, &s)?;
        crate::offers_stage0::log().line(format!("Step 2a: {} entries made for the stock (numbers {} to {}){}", out.len(), next - out.len() as u64, next - 1, if has_channel { "" } else { " — no channel yet: they carry no route and are paid by a new channel" }));
        Ok(serde_json::json!({ "entries": out }).to_string())
    }

    /// The helper took a whole stock (a new offer's, or one made again): what it was made from is noted NOW — not when
    /// the entries were made, so a call that failed leaves the stock marked as still to be made again.
    pub fn offer_recv_stock_handed(&self) {
        let Some(provider) = self.offer_recv_provider() else { return };
        let st = self.offer_recv_storage();
        if let Ok(mut s) = crate::offers_recv::load(&st) {
            s.made_from = self.offer_recv_made_from_now(&provider);
            if let Err(e) = crate::offers_recv::save(&st, &s) { log::error!("[offer-recv] the stock's note could not be written: {e}"); }
        }
    }

    /// D8: the provider's helper REFUSED the request `id_hex` in words (no room, too many asks, nothing in stock). The
    /// words are kept for the page as a refusal that came by onion message is.
    pub fn offer_ask_inside_refused(&self, id_hex: &str, words: &str) {
        let Some(id) = hex::decode(id_hex.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else { return };
        crate::offers::inside_asks().lock().unwrap().remove(&id);
        crate::offers::asks().refused(&id, words);
        crate::offers_stage0::log().line(format!("Step 2a: the provider refused request {}… inside the connection: \"{}\"", &hex::encode(id)[..12], crate::offers::plain_words(words)));
    }

    /// v414, the event pass: a payment on this wallet's static invoice HAS BEEN TAKEN; its payer's note, when it
    /// carries one, is kept for the row in RECENT (offers_recv.rs `note_async` has the rule). Nothing here can
    /// stop the pass: a record that cannot be read or written is logged, and the row has no note.
    pub(crate) fn offer_recv_keep_payer_note(&self, hash_hex: &str, amount_msat: u64, note: Option<&str>) {
        if note.is_none() { return; }
        let st = self.offer_recv_storage();
        match crate::offers_recv::load(&st) {
            Ok(mut s) => {
                if s.note_async(hash_hex, amount_msat, note, current_time_secs()) {
                    if let Err(e) = crate::offers_recv::save(&st, &s) { log::error!("[offer-recv] a payer's note could not be written: {e}"); }
                }
            }
            Err(e) => log::error!("[offer-recv] the records could not be read for a payer's note: {e}"),
        }
    }

    /// The event pass: a payment arrived on entry `index` of this wallet's own stock. It waits for its amount check.
    fn offer_recv_note_waiting(&self, hash_hex: &str, amount_msat: u64, index: u64) {
        let st = self.offer_recv_storage();
        crate::offers_recv::set_waits(true);
        match crate::offers_recv::load(&st) {
            Ok(mut s) => {
                if s.note_waiting(hash_hex, amount_msat, index, current_time_secs()) {
                    if let Err(e) = crate::offers_recv::save(&st, &s) { log::error!("[offer-recv] a waiting payment could not be written: {e}"); }
                    crate::offers_stage0::log().line(format!("Step 2a: a Lightning payment arrived on this wallet's offer — {} msat, entry {} (payment hash {}…); it waits for its amount check", amount_msat, index, &hash_hex[..12.min(hash_hex.len())]));
                }
            }
            Err(e) => log::error!("[offer-recv] the records could not be read for a waiting payment: {e}"),
        }
    }

    /// v411 (Step 2b) — IS THE HASH OF A PLAIN PAYMENT ONE OF THIS WALLET'S ENTRIES? Such a payment is the provider's
    /// own, sent over a channel it has just opened for a payment on this wallet's code; it carries no route data, so
    /// the entry's number does not come with it.
    ///   Some(Some(n))  it is entry n: the hash of the secret derived for n, found among the wallet's last 512 numbers;
    ///   Some(None)     it cannot be said yet — the wallet has no entry number of its own (restored from its words) and
    ///                  its provider's helper, which serves the calls, has not said since this start what it holds;
    ///   None           it is not an entry's hash.
    /// A wallet whose provider does not serve the calls, or that has made no code and whose helper holds none, gets
    /// None after one read of its records and derives nothing.
    fn offer_recv_plain_search(&self, hash_hex: &str) -> Option<Option<u64>> {
        use bitcoin::hashes::Hash as _;
        let mut hash = [0u8; 32];
        hex::decode_to_slice(hash_hex, &mut hash).ok()?;
        let s = crate::offers_recv::load(&self.offer_recv_storage()).ok()?;
        let (from, to) = s.search_range();
        if from == to {
            return if !crate::offers_recv::helper_said() && self.lijox_active_serves("lijox.offer_put").is_some() { Some(None) } else { None };
        }
        (from..to).rev().find(|n| bitcoin::hashes::sha256::Hash::hash(&self.root_key.offer_preimage(*n)).to_byte_array() == hash).map(Some)
    }

    /// v411: the event pass — the provider's own plain payment arrived on one of this wallet's entries (`index`), or on
    /// a hash that may be one (None). It waits for its amount check, as a payment over the wallet's own route does.
    fn offer_recv_note_waiting_plain(&self, hash_hex: &str, amount_msat: u64, index: Option<u64>) {
        let st = self.offer_recv_storage();
        crate::offers_recv::set_waits(true);
        match crate::offers_recv::load(&st) {
            Ok(mut s) => {
                if s.note_waiting_plain(hash_hex, amount_msat, index, current_time_secs()) {
                    if let Err(e) = crate::offers_recv::save(&st, &s) { log::error!("[offer-recv] a waiting payment could not be written: {e}"); }
                    crate::offers_stage0::log().line(format!("Step 2b: the provider's own Lightning payment arrived on this wallet's offer — {} msat, {} (payment hash {}…); it waits for its amount check",
                        amount_msat, index.map(|n| format!("entry {n}")).unwrap_or_else(|| "its entry's number to be read from the provider's record".into()), &hash_hex[..12.min(hash_hex.len())]));
                }
            }
            Err(e) => log::error!("[offer-recv] the records could not be read for a waiting payment: {e}"),
        }
    }

    /// The payments that wait for their amount check: `[{"hash","amount_msat","index","tries"}]`.
    pub fn offer_recv_waiting_json(&self) -> String {
        let s = crate::offers_recv::load(&self.offer_recv_storage()).unwrap_or_default();
        serde_json::Value::Array(s.waiting.iter().map(|(h, w)| serde_json::json!({ "hash": h, "amount_msat": w.amount_msat, "index": w.index, "tries": w.tries })).collect()).to_string()
    }

    /// What was issued for a payment this wallet took on its offer — `{"amount_msat","note","jit_fee_msat"}` — or ""
    /// for none. v411: `jit_fee_msat` — the opening fee that came out of the payment (0: no channel was opened for it).
    pub fn offer_recv_paid_json(&self, hash_hex: &str) -> String {
        let s = crate::offers_recv::load(&self.offer_recv_storage()).unwrap_or_default();
        s.paid.get(&hash_hex.trim().to_ascii_lowercase()).map(|i| serde_json::json!({ "amount_msat": i.amount_msat, "note": i.note, "jit_fee_msat": i.jit_fee_msat }).to_string()).unwrap_or_default()
    }

    /// THE AMOUNT CHECK AND THE TAKING (offers_recv.rs `decide`). `issued_body` is the provider's answer to
    /// `lijox.offer_issued {hash}` ("" when it could not be asked). At least the invoice's amount arrived → the
    /// payment is taken with the entry's derived secret; less → it goes back; not known → asked again, and after
    /// TAKE_TRIES asks it goes back. Returns `{"taken"|"ask_again"|"sent_back": true, "why"}`.
    pub fn offer_recv_take(&self, hash_hex: &str, issued_body: &str) -> LijResult<String> {
        use bitcoin::hashes::Hash as _;
        use crate::offers_recv::Decision;
        let h = hash_hex.trim().to_ascii_lowercase();
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let mut hash = [0u8; 32];
        hex::decode_to_slice(&h, &mut hash).map_err(|_| LijError::Invoice("a payment hash is 64 hex letters".into()))?;
        let st = self.offer_recv_storage();
        let mut s = crate::offers_recv::load(&st)?;
        let Some(w) = s.waiting.get(&h).cloned() else { crate::offers_recv::set_waits(!s.waiting.is_empty()); return Ok(serde_json::json!({ "unknown": true }).to_string()) };
        let tries = w.tries + 1;
        let last = tries >= crate::offers_recv::TAKE_TRIES;
        let issued = crate::offers_recv::issued_for(issued_body, &h);
        // v411: a payment noted without its entry's number (`find`) reads the number from the helper's record. The
        // number is only a pointer: the secret derived for it must give this payment's hash, or nothing is taken.
        let index = if w.find { issued.as_ref().and_then(|i| i.index) } else { Some(w.index) };
        let pre = index.map(|n| self.root_key.offer_preimage(n));
        let ours = pre.map(|p| bitcoin::hashes::sha256::Hash::hash(&p).to_byte_array() == hash);
        let decision = match (ours, pre) {
            (Some(true), Some(_)) => crate::offers_recv::decide(&w, issued.as_ref(), last, s.fee_allowed_msat()),
            (Some(false), _) => Decision::SendBack("the entry's number does not give this payment's hash"),
            // no number yet: the helper's record was not read, or it names none
            _ if issued.is_none() && !last => Decision::AskAgain,
            _ => Decision::SendBack("no entry of this wallet is known for this payment"),
        };
        let short = &h[..12];
        let step = if w.plain { "Step 2b" } else { "Step 2a" };
        let out = match (decision, pre) {
            (Decision::Take(i), Some(pre)) => {
                // the record is written BEFORE the claim: a phone that stops between the two lines is handed the
                // payment again by the library at its next start, and takes it then
                let (amount, fee) = (i.amount_msat, if w.plain { i.jit_fee_msat } else { 0 });
                s.taken(&h, i);
                crate::offers_recv::save(&st, &s)?;
                cm.claim_funds(lightning::types::payment::PaymentPreimage(pre));
                crate::offers_stage0::log().line(format!("{step}: the payment {short}… is TAKEN — {} msat arrived, the invoice asked {} msat{}", w.amount_msat, amount,
                    if fee > 0 { format!("; a new channel was opened for it and its opening fee of {fee} msat came out of the payment") } else { String::new() }));
                serde_json::json!({ "taken": true })
            }
            // not reached: `decide` is asked only with the entry's secret in hand. Nothing is taken without it.
            (Decision::Take(_), None) => return Err(LijError::Node("offer_recv: a payment is taken only with its entry's secret".into())),
            (Decision::AskAgain, _) => {
                if let Some(x) = s.waiting.get_mut(&h) { x.tries = tries; }
                crate::offers_recv::save(&st, &s)?;
                serde_json::json!({ "ask_again": true, "tries": tries })
            }
            (Decision::SendBack(why), _) => {
                s.waiting.remove(&h);
                crate::offers_recv::save(&st, &s)?;
                cm.fail_htlc_backwards(&lightning::types::payment::PaymentHash(hash));
                crate::offers_stage0::log().line(format!("{step}: the payment {short}… is SENT BACK — {why} ({} msat arrived{})", w.amount_msat,
                    issued.map(|i| format!(", the invoice asked {} msat{}", i.amount_msat, if i.jit_fee_msat > 0 { format!(" and states an opening fee of {} msat", i.jit_fee_msat) } else { String::new() })).unwrap_or_default()));
                serde_json::json!({ "sent_back": true, "why": why })
            }
        };
        crate::offers_recv::set_waits(!s.waiting.is_empty());
        Ok(out.to_string())
    }

    /// D8 (DP 2026-12-08 22:38 "Agreed. Go.") — A PAYER AT THE SAME PROVIDER as the offer's wallet. LND never passes an
    /// onion message back to the peer it came from, so this wallet's ask cannot be answered by onion message there:
    /// the signed request goes inside the Lightning connection instead (lijox.offer_invoice). Ok(None): this offer is
    /// not such a case (none of its first nodes is the provider in use, or the provider does not serve the call) —
    /// the caller asks by onion message (`offer_ask`). Ok(Some(`{"id","request"}`)): the request is made, noted as
    /// asked, and NOTHING is sent by this function. The checks and refusals are `offer_ask`'s.
    pub fn offer_ask_inside_begin(&self, text: &str, typed_msat: u64, typed_quantity: u64, typed_note: &str) -> LijResult<Option<String>> {
        use lightning::sign::{EntropySource, NodeSigner};
        use lightning::util::ser::Writeable;
        let no = |code: &str| LijError::Payment(crate::offers::refusal(code));
        let cm = self.channel_manager.as_ref().ok_or_else(|| LijError::Node("no channel manager".into()))?;
        let Some(provider) = self.offer_recv_provider() else { return Ok(None) };
        let facts = crate::offers::read_offer(text, self.network, crate::storage::now_ms() / 1000);
        if !facts.payable { return Ok(None); }   // offer_ask says why
        if !facts.first_nodes.iter().any(|n| n.eq_ignore_ascii_case(&provider.to_string())) { return Ok(None); }
        if self.lijox_active_serves("lijox.offer_invoice").is_none() { return Ok(None); }
        if cm.list_usable_channels().is_empty() { return Ok(None); }   // offer_ask says "no_channel"
        let quantity = crate::offers::quantity_to_ask(&facts, typed_quantity).map_err(no)?;
        let one_msat = crate::offers::amount_to_ask(facts.amount_msat, typed_msat).map_err(no)?;
        let amount_msat = match (facts.amount_msat, quantity) {
            (Some(each), Some(q)) => each.checked_mul(q).ok_or_else(|| no("amount_above_maximum"))?,
            _ => one_msat,
        };
        let note = crate::offers::note_to_ask(typed_note);
        let offer = crate::offers::parse_offer(text).ok_or_else(|| no("not_an_offer"))?;
        let id = lightning::ln::channelmanager::PaymentId(self.keys_manager.get_secure_random_bytes());
        let nonce = lightning::offers::nonce::Nonce::from_entropy_source(&*self.keys_manager);
        let expanded = self.keys_manager.get_expanded_key();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let failed = |e: lightning::offers::parse::Bolt12SemanticError| { log::warn!("[offer] the request for the provider could not be made: {e:?}"); no("request_failed") };
        // the library's own order (channelmanager.rs pay_for_offer_intern): chain, quantity, amount, note
        let mut b = offer.request_invoice(&expanded, nonce, &secp, id).map_err(failed)?.chain(self.network).map_err(failed)?;
        if let Some(q) = quantity { b = b.quantity(q).map_err(failed)?; }
        if facts.amount_msat.is_none() { b = b.amount_msats(amount_msat).map_err(failed)?; }
        if let Some(n) = note.clone() { b = b.payer_note(n); }
        let request = b.build_and_sign().map_err(failed)?;
        crate::offers::inside_asks().lock().unwrap().insert(id.0, nonce);
        crate::offers::asks().asked(id.0, &facts, amount_msat, quantity, note.clone(), crate::storage::now_ms());
        crate::offers::asks().set_request(&id.0, request.clone(), self.lijox_active_serves("lijox.offer_hold").is_some());   // v413: kept for a payment on a static invoice
        crate::offers_stage0::log().line(format!("Step 2a: an offer of a wallet at this wallet's own provider — its invoice is asked INSIDE the Lightning connection, {} msat (request {}…)", amount_msat, &hex::encode(id.0)[..12]));
        Ok(Some(serde_json::json!({ "id": hex::encode(id.0), "request": hex::encode(request.encode()) }).to_string()))
    }

    /// v413 (BOLT 12 Step 3, the paying side — docs/design/bolt12/step3-r3.md section 3): THE STATIC INVOICES THAT
    /// HAVE ARRIVED ARE HELD AGAINST THEIR REQUESTS (crate::offers::Asks::static_back): for the same code as the
    /// request, in date; the payment's secret is picked here (32 fresh random bytes — its SHA-256 is the payment
    /// hash). One that passes is kept for Review; the library's own entry for the request is given up, as it is
    /// when an invoice comes (this wallet pays by a route it builds itself). Called whenever the page reads a
    /// request's state, and when a static invoice comes inside the connection. Returns how many were kept.
    pub fn offer_static_settle(&self) -> usize {
        use lightning::sign::EntropySource as _;
        let waiting = crate::offers::asks().static_waiting();
        if waiting.is_empty() { return 0; }
        let provider = self.active_lsp.as_ref()
            .and_then(|a| hex::decode(&a.info.pubkey).ok())
            .and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok());
        let mut kept = 0usize;
        for id in waiting {
            let secret = self.keys_manager.get_secure_random_bytes();
            let ok = crate::offers::asks().static_back(&id, secret, provider.as_ref(), crate::storage::now_ms() / 1000);
            if ok { kept += 1; }
            crate::offers_stage0::log().line(format!("Step 3: the static invoice for request {}… {}", &hex::encode(id)[..12],
                if ok { "is for the same code as the request and in date — kept for Review; its payment will be HELD at this wallet's provider until the payee's wallet opens" } else { "was not kept (the request reads as refused)" }));
            if let Some(cm) = self.channel_manager.as_ref() { cm.abandon_payment(lightning::ln::channelmanager::PaymentId(id)); }
        }
        kept
    }

    /// v413: a static invoice that came INSIDE the Lightning connection (a payee at this wallet's own provider, its
    /// wallet closed) for the request `id_hex`. Read, put aside and held against the request as one that came by
    /// onion message is. True: kept for Review — the invoice that came beside it is then not used.
    pub fn offer_ask_inside_static(&self, id_hex: &str, static_invoice_hex: &str) -> bool {
        let Some(id) = hex::decode(id_hex.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else { return false };
        let Some(bytes) = hex::decode(static_invoice_hex.trim()).ok().filter(|b| !b.is_empty()) else { return false };
        let Ok(invoice) = lightning::offers::static_invoice::StaticInvoice::try_from(bytes) else { return false };
        // looked at before anything is changed: one that would not be kept leaves the request as it is, and the
        // invoice that came beside it is used
        let fits = crate::offers::asks().get(&id).filter(|a| a.takes_static).and_then(|a| a.request).map(|request| invoice.lij_is_from_same_offer(&request)
            && invoice.created_at().as_secs().saturating_add(invoice.relative_expiry().as_secs()) > crate::storage::now_ms() / 1000).unwrap_or(false);
        if !fits { return false; }
        if !crate::offers::asks().static_arrived(&id, invoice) { return false; }
        self.offer_static_settle();
        let kept = matches!(crate::offers::asks().get(&id).map(|a| a.state), Some(crate::offers::AskState::Static { .. }));
        if kept { crate::offers::inside_asks().lock().unwrap().remove(&id); }
        kept
    }

    /// v413: for a handle whose payment is HELD (a static invoice): what this wallet's provider is asked to hold —
    /// `{"payment_hash","payee_msat","blocks","waiting_routes":[hex]}`. "" for anything else.
    pub fn offer_hold_facts_json(&self, text: &str) -> String {
        match crate::offers::pay_view(text, crate::storage::now_ms() / 1000) {
            Some(Ok(pv)) => match pv.held {
                Some(h) => serde_json::json!({
                    "payment_hash": hex::encode(pv.payment_hash.0), "payee_msat": pv.payee_msat, "blocks": h.hold_blocks,
                    "waiting_routes": h.waiting_routes.iter().map(hex::encode).collect::<Vec<_>>(),
                }).to_string(),
                None => String::new(),
            },
            _ => String::new(),
        }
    }

    /// D8: the provider's answer to the request `id_hex`. An invoice (hex) is CHECKED AGAINST THE REQUEST — the
    /// library's own check of an invoice against the payer's data — and kept for Review as an invoice that came by
    /// onion message is. Anything else (`invoice_hex` empty, unreadable, or not for this request): the request is
    /// given up and false comes back — the caller then asks by onion message.
    pub fn offer_ask_inside_answer(&self, id_hex: &str, invoice_hex: &str) -> bool {
        use lightning::sign::NodeSigner;
        let Some(id) = hex::decode(id_hex.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else { return false };
        let Some(nonce) = crate::offers::inside_asks().lock().unwrap().remove(&id) else { return false };
        let give_up = |why: &str| { crate::offers::asks().forget(&id); crate::offers_stage0::log().line(format!("Step 2a: the provider gave no invoice inside the connection for request {}… ({why}) — asking by onion message", &hex::encode(id)[..12])); false };
        let Some(bytes) = hex::decode(invoice_hex.trim()).ok().filter(|b| !b.is_empty()) else { return give_up("no invoice") };
        let Ok(invoice) = lightning::offers::invoice::Bolt12Invoice::try_from(bytes) else { return give_up("the invoice cannot be read") };
        let pid = lightning::ln::channelmanager::PaymentId(id);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        if invoice.verify_using_payer_data(pid, nonce, &self.keys_manager.get_expanded_key(), &secp) != Ok(pid) { return give_up("the invoice is not for this request"); }
        let provider = self.offer_recv_provider();
        if !crate::offers::asks().invoice_back(&id, invoice.clone(), provider.as_ref()) { return give_up("the request is no longer waiting"); }
        crate::offers_stage0::log().line(format!("Step 2a: THE INVOICE CAME INSIDE THE CONNECTION AND IS CHECKED (request {}…): {} msat, signed by {}…; kept for Review", &hex::encode(id)[..12], invoice.amount_msats(), crate::offers_stage0::short(&invoice.signing_pubkey())));
        true
    }

    pub fn bolt12_stage0_log_json(&self) -> String {
        let mut v: serde_json::Value = serde_json::from_str(&crate::offers_stage0::log().json()).unwrap_or_else(|_| serde_json::json!({}));
        v["on"] = serde_json::json!(self.onion_messenger.is_some());
        v.to_string()
    }

    /// Stage 0: what the library needs of each channel to build a hidden payment route through the provider
    /// (router.rs create_blinded_payment_paths) and a route back for messages — read, nothing changed.
    pub fn bolt12_stage0_channels_json(&self) -> String {
        let cm = match self.channel_manager.as_ref() { Some(c) => c, None => return "[]".into() };
        let v: Vec<serde_json::Value> = cm.list_channels().iter().map(|d| serde_json::json!({
            "peer": crate::offers_stage0::short(&d.counterparty.node_id),
            "usable": d.is_usable,
            "announced": d.is_announced,
            "peer_takes_onion_messages": d.counterparty.features.supports_onion_messages(),
            "peer_forwards_hidden_routes": d.counterparty.features.supports_route_blinding(),
            "has_a_number_for_incoming_payments": d.get_inbound_payment_scid().is_some(),
            "peer_forwarding_terms_known": d.counterparty.forwarding_info.is_some(),
            "inbound_capacity_msat": d.inbound_capacity_msat,
        })).collect();
        serde_json::Value::Array(v).to_string()
    }

    /// v404 (the public key review, finding 8 — docs/design/black-start/kit-write-word-r1.md): the write word this
    /// wallet's Black start kit carries to ONE holder (RootKey::kit_write_word), hex. The page puts it beside the kit
    /// in the body it sends to that holder. `holder_pubkey_hex`: the holder's node public key, 33 bytes.
    pub fn black_start_write_word(&self, holder_pubkey_hex: &str) -> LijResult<String> {
        let pk = hex::decode(holder_pubkey_hex.trim()).map_err(|e| LijError::Key(format!("holder key: {e}")))?;
        if pk.len() != 33 || (pk[0] != 2 && pk[0] != 3) {
            return Err(LijError::Key("holder key: not a 33-byte public key".into()));
        }
        Ok(hex::encode(self.root_key.kit_write_word(&pk)))
    }

    /// v276 (Black Start): a fingerprint of what the kit would contain — SHA-256 over the sorted
    /// latest holder commitment txids of every retained monitor plus their count — read-only and
    /// cheap (no signing). The page re-pushes when it changes. {"fp": hex, "channels": n}
    pub fn black_start_fingerprint_json(&self) -> LijResult<String> {
        use bitcoin::hashes::{sha256, Hash};
        let chain_monitor = self.chain_monitor.as_ref()
            .ok_or_else(|| LijError::Node("chain monitor not initialized".to_string()))?;
        let mut ids: Vec<String> = Vec::new();
        for channel_id in self.live_monitor_ids() {   // v363: never-funded JIT channels are not in the kit
            if let Ok(m) = chain_monitor.get_monitor(channel_id) {
                ids.push(m.lij_latest_holder_commitment_txid().to_string());
            }
        }
        ids.sort();
        // v291: the unspent silent-payment coins are part of the fingerprint — a coin arriving or leaving makes a
        // push due, so "coins after the last Black start kit push" is at most one sync behind.
        // v318: the taproot coins (the kit's taproot leg) likewise — appended only when there are any, so a wallet
        // without them keeps its fingerprint (no push falls due from the engine update alone)
        let (mut sp, mut tr): (Vec<String>, Vec<String>) = {
            let t2_store = crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key());
            crate::tier2_wallet::load_view(&t2_store)
                .map(|v| {
                    let of = |pred: &dyn Fn(u32) -> bool| v.utxos.iter().filter(|u| pred(u.chain) && u.spent_height.is_none()).map(|u| format!("{}:{}", u.txid, u.vout)).collect::<Vec<String>>();
                    (of(&|c| c == crate::tier2::CHAIN_SP), of(&|c| crate::tier2::bip86_branch(c).is_some()))
                })
                .unwrap_or_default()
        };
        sp.sort();
        tr.sort();
        let mut joined = format!("{}:{}|sp{}:{}", ids.len(), ids.join(","), sp.len(), sp.join(","));
        if !tr.is_empty() { joined.push_str(&format!("|tr{}:{}", tr.len(), tr.join(","))); }
        // v361: the open on-chain pays (their state and release) likewise — a lock reported or a release sent makes a
        // push due; appended only when there are any
        let mut ocp: Vec<String> = self.onchain_pay_load().values().filter(|r| r.is_open()).map(|r| format!("{}:{}:{}", &r.hash[..16], r.state, r.release_txid.as_deref().unwrap_or(""))).collect();
        if !ocp.is_empty() { ocp.sort(); joined.push_str(&format!("|ocp{}:{}", ocp.len(), ocp.join(","))); }
        let fp = sha256::Hash::hash(joined.as_bytes());
        Ok(format!("{{\"fp\":\"{}\",\"channels\":{},\"silent_payments\":{},\"taproot_coins\":{}}}", hex::encode(fp.to_byte_array()), ids.len(), sp.len(), tr.len()))
    }

    /// v275: the whole push, ready to send — the escape kit (v211) plus the LSP it was made under,
    /// sealed (§2), the holder body (§3) and the relay event (§5). Read-only like escape_export.
    /// {"npub","pubkey","seq","channels": n,"bytes": envelope length,"put": <body>,"event": <event>}
    pub fn black_start_bundle_json(&self) -> LijResult<String> {
        let now_ms = current_time_secs() * 1000;
        let kit = self.black_start_own_kit(now_ms)?;
        self.black_start_seal(kit, now_ms, None)
    }

    /// v313: this copy's kit plaintext — the escape export plus made_at, seq (= now) and the LSP it was made under.
    fn black_start_own_kit(&self, now_ms: u64) -> LijResult<serde_json::Value> {
        let kit_s = self.escape_export()?;
        let mut kit: serde_json::Value = serde_json::from_str(&kit_s)
            .map_err(|e| LijError::Key(format!("escape kit: {e}")))?;
        if let Some(obj) = kit.as_object_mut() {
            obj.insert("made_at".into(), serde_json::json!(now_ms));
            obj.insert("seq".into(), serde_json::json!(now_ms));
            obj.insert("lsp".into(), match self.active_lsp.as_ref() {
                Some(a) => serde_json::json!({ "pubkey": a.info.pubkey, "endpoint": a.info.endpoint }),
                None => serde_json::Value::Null,
            });
            // v416 (F5): the funding outputs of the channels this copy dropped as never funded (JIT, Mix, a move) — the
            // drops that are done. A merge leaves a channel on this list out of every kit (kit_merge::merge); absent
            // when this copy has none, so a kit without any is unchanged.
            let never: Vec<String> = self.never_funded.lock().map(|m| {
                let mut v: Vec<(u64, String)> = m.iter().filter(|(_, r)| r.closed).map(|(k, r)| (r.at_ms, k.clone())).collect();
                v.sort_by(|a, b| b.cmp(a));   // the newest first: a list past its cap loses its oldest
                v.into_iter().take(crate::kit_merge::NEVER_FUNDED_MAX).map(|x| x.1).collect()
            }).unwrap_or_default();
            if !never.is_empty() { obj.insert("never_funded".into(), serde_json::json!(never)); }
        }
        Ok(kit)
    }

    /// v313: seal a kit plaintext at its own seq — the envelope, the holder body, the relay event (as v275), plus the
    /// merge report when the kit was merged.
    fn black_start_seal(&self, kit: serde_json::Value, now_ms: u64, merge: Option<serde_json::Value>) -> LijResult<String> {
        let k = crate::black_start::BlackStartKeys::from_root(&self.root_key)?;
        let seq = kit.get("seq").and_then(|v| v.as_u64()).unwrap_or(now_ms);
        let channels = kit["channels"].as_array().map(|a| a.len()).unwrap_or(0);
        let plain = serde_json::to_string(&kit).map_err(|e| LijError::Key(format!("escape kit: {e}")))?;
        let envelope = k.seal(plain.as_bytes(), seq)?;
        let put = k.put_body(&envelope, seq);
        let event = k.nostr_event(&envelope, current_time_secs())?;
        Ok(format!(
            "{{\"npub\":\"{}\",\"pubkey\":\"{}\",\"seq\":{},\"channels\":{},\"bytes\":{},\"put\":{},\"event\":{},\"merge\":{}}}",
            k.npub_hex(), k.pubkey_hex(), seq, channels, envelope.len(), put, event,
            merge.unwrap_or(serde_json::Value::Null)
        ))
    }

    /// v313: the held kits the page collected — [{"seq": n, "kit": <envelope object or string>}] — opened with this
    /// wallet's kit key. A kit that does not open (another wallet's, damaged) is skipped and counted.
    fn black_start_open_held(&self, held_json: &str) -> LijResult<(Vec<crate::kit_merge::HeldKit>, usize)> {
        let k = crate::black_start::BlackStartKeys::from_root(&self.root_key)?;
        let list: Vec<serde_json::Value> = serde_json::from_str(held_json)
            .map_err(|e| LijError::Node(format!("held kits: {e}")))?;
        let (mut out, mut failed) = (Vec::new(), 0usize);
        let mut seen = std::collections::HashSet::new();
        for h in list {
            let env = match h.get("kit") {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(v @ serde_json::Value::Object(_)) => v.to_string(),
                _ => { failed += 1; continue; }
            };
            if !seen.insert(env.clone()) { continue; }   // the same kit from several holders: once
            match k.open(&env).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) {
                Some(plain) => {
                    let seq = plain.get("seq").and_then(|v| v.as_u64())
                        .or_else(|| h.get("seq").and_then(|v| v.as_u64())).unwrap_or(0);
                    out.push(crate::kit_merge::HeldKit { seq, plain });
                }
                None => failed += 1,
            }
        }
        Ok((out, failed))
    }

    /// v365 (S68, the channel state file — channel_state_file.rs): each live channel record's update number, by the
    /// record's storage name ("txid:vout"). The number rises with every change to that channel.
    pub fn channel_state_ids(&self) -> std::collections::HashMap<String, u64> {
        let mut out = std::collections::HashMap::new();
        if let Some(cm) = self.chain_monitor.as_ref() {
            for channel_id in self.live_monitor_ids() {
                if let Ok(m) = cm.get_monitor(channel_id) {
                    let f = m.get_funding_txo();
                    out.insert(format!("{}:{}", f.txid, f.index), m.get_latest_update_id());
                }
            }
        }
        out
    }

    /// v382 (incident 2026-11-20 r2 §4.1 — state_statement.rs): this wallet's statement for its provider — each live
    /// channel record's update number, signed with the node key at `at_ms`. The body of POST /v1/state as JSON
    /// ({"node_pubkey","at","channels","signature"}); the page adds "want_pass" and sends it. Sync, no I/O. A wallet
    /// with more channel records than a statement may carry states none ("null").
    pub fn state_statement_json(&self, at_ms: u64) -> LijResult<String> {
        let ids: std::collections::BTreeMap<String, u64> = self.channel_state_ids().into_iter().collect();
        if ids.len() > crate::state_statement::MAX_CHANNELS { return Ok("null".to_string()); }
        let pk = self.node_pubkey()?;
        let sig = self.sign_message(&crate::state_statement::signed_text(&pk, at_ms, &ids))?;
        Ok(crate::state_statement::body_json(&pk, at_ms, &ids, &sig))
    }

    /// v383 (S72, DP 2026-11-24 on "Section F"; docs/design/routes/f2-r1.md §7.2): BEGIN ONE REQUEST INSIDE THE
    /// LIGHTNING CONNECTION to the provider `peer_hex` (LSPS0, message 37913 — lijox_rpc.rs). The message is queued and
    /// sent now (not at the next tick); the caller waits on the receiver with its own deadline and calls
    /// `rpc.cancel(id)` when that passes. Refused with "not_connected" when that peer is not connected: a request
    /// never waits in a queue for a connection that is not there, and it is never sent any other way from here.
    /// Sync and short — the caller must not hold the wallet's lock while it waits for the answer.
    pub fn lijox_call_begin(&self, peer_hex: &str, method: &str, params_json: &str)
        -> LijResult<(String, futures::channel::oneshot::Receiver<crate::lijox_rpc::RpcOutcome>, Arc<crate::lijox_rpc::LijoxRpc>)> {
        use std::str::FromStr;
        let peer = bitcoin::secp256k1::PublicKey::from_str(peer_hex).map_err(|_| LijError::Lsp("lijox_call: the provider's key is not a node key".into()))?;
        let params: serde_json::Value = if params_json.trim().is_empty() { serde_json::json!({}) } else {
            serde_json::from_str(params_json).map_err(|e| LijError::Lsp(format!("lijox_call: params are not JSON: {e}")))?
        };
        let pm = self.peer_manager()?;
        if !pm.list_peers().iter().any(|p| p.counterparty_node_id == peer) {
            return Err(LijError::Lsp("not_connected".into()));
        }
        let rpc = self.cooperative_chain.rpc();
        let (id, rx) = rpc.call(peer, method, params).map_err(|e| LijError::Lsp(format!("lijox_call: {e}")))?;
        pm.process_events();
        Ok((id, rx, rpc))
    }

    /// v383: the path's counts for the Performance report — {"sent","answered","refused","path_errors",
    /// "ended_by_disconnect","cancelled","parts_out","parts_in","ignored","waiting"}.
    /// v384 (F3a-1): the page hands over what a provider serves inside the connection — `methods_json` is a JSON
    /// array of method names (that provider's `lijox.hello` answer, kept by the page). → how many are kept.
    pub fn lijox_served_set(&self, peer_hex: &str, methods_json: &str) -> LijResult<usize> {
        let methods: Vec<String> = serde_json::from_str(methods_json).map_err(|e| LijError::Lsp(format!("lijox_served_set: not a JSON array of names: {e}")))?;
        Ok(self.cooperative_chain.rpc().served_set(peer_hex, &methods))
    }

    /// v384: does the provider in use serve `method` inside the connection? → its key when it does. None when there
    /// is no provider in use or the method is not on its list: the caller then sends its web request, as before.
    pub fn lijox_active_serves(&self, method: &str) -> Option<String> {
        let pk = self.active_lsp.as_ref().map(|a| a.info.pubkey.to_ascii_lowercase())?;
        if self.cooperative_chain.rpc().serves(&pk, method) { Some(pk) } else { None }
    }

    /// v387: as `lijox_active_serves`, and only when `endpoint` IS the provider in use's web address (its API address
    /// or its route address). A request the engine is about to send to another address is never turned into a request
    /// to the provider in use.
    pub fn lijox_active_serves_at(&self, endpoint: &str, method: &str) -> Option<String> {
        let a = self.active_lsp.as_ref()?;
        let here = crate::inside::same_endpoint(endpoint, &a.info.endpoint)
            || a.info.route_endpoint.as_deref().map(|r| crate::inside::same_endpoint(endpoint, r)).unwrap_or(false);
        if here { self.lijox_active_serves(method) } else { None }
    }

    pub fn lijox_counts_json(&self) -> String {
        let rpc = self.cooperative_chain.rpc();
        let c = rpc.counts();
        serde_json::json!({ "sent": c.sent, "answered": c.answered, "refused": c.refused, "path_errors": c.path_errors,
            "ended_by_disconnect": c.ended_by_disconnect, "cancelled": c.cancelled, "parts_out": c.parts_out, "parts_in": c.parts_in,
            "ignored": c.ignored, "waiting": rpc.waiting_len() }).to_string()
    }

    /// v365: this copy's channel state fingerprint — what the wallet compares with its holder's on reconnect.
    /// "" when there is no channel manager yet.
    pub fn channel_state_fp(&self) -> LijResult<String> {
        Ok(crate::channel_state_file::local_state_fp(self.storage.as_ref(), &self.root_key.encryption_key(), &self.channel_state_ids())?.unwrap_or_default())
    }

    /// v365: build the channel state file from this moment's state. The manager is saved first, so the file's manager
    /// is never behind its records. `min_version`: the holder's last number (the file's number is the clock in
    /// milliseconds, and always above it). {"version","state_fp","file_hex","included","spilled"}, or "null" when
    /// there is no channel state.
    pub fn channel_state_file_build_json(&self, min_version: u64) -> LijResult<String> {
        self.persist_channel_manager()?;
        let now = crate::storage::now_ms();
        let version = now.max(min_version.saturating_add(1));
        match crate::channel_state_file::build(self.storage.as_ref(), &self.root_key.encryption_key(), &self.channel_state_ids(), version, now)? {
            None => Ok("null".to_string()),
            Some(b) => Ok(serde_json::json!({ "version": version, "state_fp": b.state_fp, "file_hex": hex::encode(&b.file), "included": b.included, "spilled": b.spilled }).to_string()),
        }
    }

    /// v365: a held file against this copy — see channel_state_file::compare. Read-only.
    pub fn channel_state_file_compare_json(&self, file_hex: &str) -> LijResult<String> {
        let file = hex::decode(file_hex.trim()).map_err(|_| LijError::Backup("channel state file: not hex".into()))?;
        Ok(crate::channel_state_file::compare(self.storage.as_ref(), &self.root_key.encryption_key(), &self.channel_state_ids(), &file)?.to_string())
    }

    /// v313 (S57, DP 17:55 "where anything is different … Go"): what the chain must be asked before a merge — the
    /// funding and delayed outputs of channels only a held kit has, and the silent-payment coins only a held kit has.
    /// {"opened": n, "failed": n, "checks": ["txid:vout", …]}
    pub fn black_start_merge_plan_json(&self, held_json: &str) -> LijResult<String> {
        let (held, failed) = self.black_start_open_held(held_json)?;
        let own = self.black_start_own_kit(current_time_secs() * 1000)?;
        let checks = crate::kit_merge::plan(&own, &held);
        Ok(serde_json::json!({ "opened": held.len(), "failed": failed, "checks": checks }).to_string())
    }

    /// v313: the push, merged — this copy's kit merged with the held kits (kit_merge::merge) given the chain's
    /// answers {"txid:vout": {"spent": bool, "by": txid|null}}, kept under the holder's cap (carried silent-payment
    /// coins go first, oldest first; channels never), sealed at seq = max(now, held + 1). Same shape as
    /// black_start_bundle_json plus "merge": the report (carried, kept_newer, dropped, trimmed, opened, failed).
    pub fn black_start_bundle_merged_json(&self, held_json: &str, chain_json: &str) -> LijResult<String> {
        let now_ms = current_time_secs() * 1000;
        let (held, failed) = self.black_start_open_held(held_json)?;
        let own = self.black_start_own_kit(now_ms)?;
        let chain = crate::kit_merge::parse_chain(chain_json);
        // the channels this copy knows: their factors decode an older kit's commitment numbers
        let mut factors: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        if let Some(cm) = self.chain_monitor.as_ref() {
            for channel_id in self.live_monitor_ids() {   // v363
                if let Ok(m) = cm.get_monitor(channel_id) {
                    let f = m.get_funding_txo();
                    factors.insert(format!("{}:{}", f.txid, f.index), m.lij_commitment_obscure_factor());
                }
            }
        }
        let number_of = |e: &serde_json::Value| -> Option<u64> {
            if let Some(n) = e.get("commitment_number").and_then(|x| x.as_u64()) { return Some(n); }
            let f = e.get("funding_txo").and_then(|x| x.as_str())?;
            let factor = *factors.get(f)?;
            let bytes = hex::decode(e.get("commitment_hex").and_then(|x| x.as_str())?).ok()?;
            let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).ok()?;
            crate::kit_merge::decode_commitment_number(&tx, factor)
        };
        let (mut kit, mut report) = crate::kit_merge::merge(&own, &held, &chain, &number_of, now_ms);
        let trimmed = crate::kit_merge::trim_to_fit(&mut kit, 32_000);
        if let Some(o) = report.as_object_mut() {
            o.insert("trimmed_coins".into(), serde_json::json!(trimmed));
            o.insert("failed".into(), serde_json::json!(failed));
        }
        if !report["kept_newer"].as_array().map(|a| a.is_empty()).unwrap_or(true) {
            log::warn!("[BlackStart] merge: this copy holds an OLDER state than the kit for {} — the kit's newer entry kept", report["kept_newer"]);
        }
        log::info!("[BlackStart] merge: held {} (+{} unopened) · carried {} ch / {} coins · dropped {} · trimmed {} · seq {}",
            held.len(), failed, report["carried_channels"], report["carried_coins"], report["dropped"], trimmed, report["seq"]);
        self.black_start_seal(kit, now_ms, Some(report))
    }

    /// v211 — ESCAPE KIT export (read-only). For every retained channel
    /// monitor: the fully signed latest holder commitment ("THE CLOSE") and,
    /// when a to_local output exists, a pre-signed sweep of it ("THE
    /// COLLECT") to a PEEKED m/84 allocator destination, at two feerates
    /// (no RBF exists after the fact). The sweep input carries
    /// nSequence = to_self_delay, so it becomes valid on its own once the
    /// commitment has that many confirmations — sign once offline, publish
    /// twice online, no return trip to this device. Zero state change:
    /// nothing broadcast, nothing queued, counter not advanced.
    pub fn escape_export(&self) -> LijResult<String> {
        use bitcoin::consensus::encode::serialize_hex;
        use lightning::sign::{OutputSpender, SpendableOutputDescriptor as SOD};
        let chain_monitor = self
            .chain_monitor
            .as_ref()
            .ok_or_else(|| LijError::Node("escape export: chain monitor not ready".into()))?;
        let (dest_index, dest_script) = self.signer_provider.peek_destination_script()?;
        let dest_address = bitcoin::Address::from_script(dest_script.as_script(), self.network)
            .map_err(|e| LijError::Node(format!("escape export: destination address render: {e}")))?
            .to_string();
        let logger = std::sync::Arc::new(LijLogger);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        // sat per 1000 weight: 10 sat/vB and 40 sat/vB.
        const FEERATE_NORMAL: u32 = 2_500;
        const FEERATE_HIGH: u32 = 10_000;
        // v223 (S39): the kit stops quoting dead commitments as "yours".
        // `open` = the monitor's channel is in the manager's live list;
        // `claimable_sats` = LDK's own answer to what is still claimable
        // here (same walk the Balance card's maturing/close-value lines
        // ride). The page splits CLOSING / OPEN / SETTLED on these.
        let open_txos: std::collections::HashSet<lightning::chain::transaction::OutPoint> = self
            .channel_manager
            .as_ref()
            .map(|cmgr| {
                cmgr.list_channels()
                    .into_iter()
                    .filter_map(|ch| ch.funding_txo)
                    .collect()
            })
            .unwrap_or_default();
        // v360 (S66, DP 21:28 "Go" — Black start, the in-flight payment collect): the channel entries are gathered
        // first and finished after the coin legs, because each payment in flight gets collects to fresh m/84
        // addresses AFTER the taproot coins' — no existing leg's address moves.
        let mut channel_rows: Vec<(serde_json::Value, Vec<lightning::chain::channelmonitor::LijHtlcLeg>, Vec<bitcoin::Transaction>)> = Vec::new();
        for channel_id in self.live_monitor_ids() {   // 0.2: keyed by channel id · v363: never-funded JIT channels left out
            let monitor = match chain_monitor.get_monitor(channel_id) {
                Ok(m) => m,
                Err(()) => continue, // monitor evicted between list and get
            };
            let (txs, to_local, to_self_delay) = monitor.lij_export_escape(&logger);
            let legs = monitor.lij_htlc_legs(&txs, &logger);   // v360: the payments in flight, each with its descriptor
            let claimable_sats: u64 = monitor
                .get_claimable_balances()
                .iter()
                .map(|b| b.claimable_amount_satoshis())
                .sum();
            let counterparty = Some(monitor.get_counterparty_node_id().to_string());   // 0.2: always known
            let commitment_txid = txs
                .get(0)
                .map(|tx| tx.txid().to_string())
                .unwrap_or_default();
            let commitment_hex = txs.get(0).map(|tx| serialize_hex(tx)).unwrap_or_default();
            let htlc_tx_hexes: Vec<String> =
                txs.iter().skip(1).map(|tx| serialize_hex(tx)).collect();
            let (our_to_local_sats, sweeps) = match &to_local {
                Some(desc) => {
                    let value = match desc {
                        SOD::DelayedPaymentOutput(d) => d.output.value.to_sat(),
                        _ => 0,
                    };
                    // Per-variant degradation: a to_local too small to pay a
                    // given feerate yields an honest null for that variant
                    // only, never a failed export.
                    let variant = |feerate: u32| -> Option<(String, String)> {
                        self.keys_manager
                            .spend_spendable_outputs(
                                &[desc],
                                Vec::new(),
                                dest_script.clone(),
                                feerate,
                                None,
                                &secp,
                            )
                            .ok()
                            .map(|tx| (tx.txid().to_string(), serialize_hex(&tx)))
                    };
                    (value, (variant(FEERATE_NORMAL), variant(FEERATE_HIGH)))
                }
                None => (0, (None, None)),
            };
            let (sweep_normal, sweep_high) = sweeps;
            let funding_txo = monitor.get_funding_txo();   // 0.2: list_monitors yields ids only
            // v313 (S57, the kit across copies): the exported commitment's BOLT number, plain — a later merge orders
            // this entry against another copy's without the channel's factor
            let commitment_number = txs.get(0)
                .and_then(|tx| crate::kit_merge::decode_commitment_number(tx, monitor.lij_commitment_obscure_factor()));
            channel_rows.push((serde_json::json!({
                "channel_id": channel_id.to_string(),
                "commitment_number": commitment_number,
                "open": open_txos.contains(&funding_txo),
                "claimable_sats": claimable_sats,
                "funding_txo": format!("{}:{}", funding_txo.txid, funding_txo.index),
                "counterparty": counterparty,
                "commitment_txid": commitment_txid,
                "commitment_hex": commitment_hex,
                "htlc_tx_hexes": htlc_tx_hexes,
                "to_self_delay": to_self_delay,
                "our_to_local_sats": our_to_local_sats,
                "has_to_local": to_local.is_some(),
                "sweep_txid_normal": sweep_normal.as_ref().map(|s| s.0.clone()),
                "sweep_hex_normal": sweep_normal.as_ref().map(|s| s.1.clone()),
                "sweep_txid_high": sweep_high.as_ref().map(|s| s.0.clone()),
                "sweep_hex_high": sweep_high.as_ref().map(|s| s.1.clone()),
            }), legs, txs));
        }
        // v291 (S50, DP "Go on Black start v291"): the silent-payment leg — one pre-signed sweep per unspent
        // silent-payment coin, each to its own fresh m/84 receive address just past the kit's destination index,
        // at the same two rates. Read from the coin ledger (encrypted at rest); an unreadable ledger leaves the
        // leg empty rather than failing the kit (the channels' half must always export).
        let (silent_payments, sp_note) = {
            let t2_store = crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key());
            match crate::tier2_wallet::load_view(&t2_store) {
                Ok(view) => match crate::onchain_send::sp_kit_sweeps(&self.root_key, &view, self.network, dest_index.saturating_add(1), (10, 40)) {
                    Ok(v) => (v, String::new()),
                    Err(e) => (Vec::new(), format!("silent-payment sweeps not built: {e}")),
                },
                Err(e) => (Vec::new(), format!("coin ledger unreadable: {e}")),
            }
        };
        // v318 (S57, DP 22:58): the taproot leg — one pre-signed sweep per unspent BIP86 coin (the Mix's exits), each to
        // its own fresh m/84 address after the silent-payment coins' ones. /recover offers each; nothing moves untapped.
        let (taproot_coins, tr_note) = {
            let t2_store = crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key());
            let first = dest_index.saturating_add(1).saturating_add(silent_payments.len() as u32);
            match crate::tier2_wallet::load_view(&t2_store) {
                Ok(view) => match crate::onchain_send::tr_kit_sweeps(&self.root_key, &view, self.network, first, (10, 40)) {
                    Ok(v) => (v, String::new()),
                    Err(e) => (Vec::new(), format!("taproot sweeps not built: {e}")),
                },
                Err(e) => (Vec::new(), format!("coin ledger unreadable: {e}")),
            }
        };
        // v360 (S66, DP 21:28 "Go" — Black start, the in-flight payment collect; docs/design/black-start/
        // in-flight-collect-v0.1.md): each payment in flight on a channel's latest commitment — a Push Key's lock, a
        // Lightning-pays-on-chain payment, any send or receive caught mid-flight — gets a leg in the entry under
        // `htlcs`: the signed return (a payment going out; valid from its expiry block) or claim (a payment coming in
        // whose secret the wallet knows; valid at once), its block, its wait after confirming (to_self_delay) and two
        // pre-signed collects of its output to a fresh m/84 address each — by the same signer call as the close's
        // collect, because the HTLC transaction's output carries the to_local script (BOLT 3). `htlc_tx_hexes` stays
        // as it was for older /recover copies. The addresses come after the taproot coins'.
        let first_inflight_index = dest_index.saturating_add(1).saturating_add(silent_payments.len() as u32).saturating_add(taproot_coins.len() as u32);
        let mut next_inflight_index = first_inflight_index;
        let channels: Vec<serde_json::Value> = channel_rows.into_iter().map(|(mut entry, legs, txs)| {
            let mut htlcs: Vec<serde_json::Value> = Vec::with_capacity(legs.len());
            for leg in &legs {
                let tx = match txs.get(leg.tx_index) { Some(t) => t, None => continue };
                match crate::inflight::kit_destination(&self.root_key, self.network, next_inflight_index) {
                    Ok(dest) => {
                        htlcs.push(crate::inflight::leg_json(&*self.keys_manager, leg, tx, &dest, next_inflight_index, &secp));
                        next_inflight_index = next_inflight_index.saturating_add(1);
                    }
                    Err(e) => log::warn!("[BlackStart] in-flight leg skipped — destination: {e}"),
                }
            }
            if let Some(o) = entry.as_object_mut() { o.insert("htlcs".into(), serde_json::Value::Array(htlcs)); }
            entry
        }).collect();
        // v318 (DP 23:10): each taproot coin says whether it is a Mix coin (its mark), so /recover can say so
        let taproot_coins_marked: Vec<serde_json::Value> = {
            let t2_store = crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key());
            let marks = crate::tier2_wallet::load_marks(&t2_store).unwrap_or_default();
            let view = crate::tier2_wallet::load_view(&t2_store).ok();
            taproot_coins.iter().map(|c| {
                let mut v = serde_json::to_value(c).unwrap_or(serde_json::Value::Null);
                let mix = view.as_ref().and_then(|vw| vw.utxos.iter().find(|u| u.txid == c.txid && u.vout == c.vout)).map(|u| marks.is_mix(u)).unwrap_or(false);
                if let Some(o) = v.as_object_mut() { o.insert("mix".into(), serde_json::json!(mix)); }
                v
            }).collect()
        };
        // v304 (S54, DP 13:50 "Go ahead" — the names ride the kit): the silent-payment labels this wallet made — number
        // and name — so a LiJ restored from the words and this kit keeps checking every label handed out and shows its
        // name. The coins' sweeps above need nothing new (a labelled coin's stored t already includes its label).
        let sp_labels: Vec<serde_json::Value> = {
            let t2_store = crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key());
            crate::tier2_wallet::load_marks(&t2_store)
                .map(|m| m.sp_labels.iter().map(|l| serde_json::json!({ "m": l.m, "name": l.name, "hidden": l.hidden })).collect())
                .unwrap_or_default()
        };
        // v323 (S58, Mix step 7 — spec v0.10 §9 rule 2, restore table): the signed exits of each unsettled Mix attempt,
        // ALONE (no funding, no payout, no coin) — one list per attempt, in signing order, so /recover can send them if the
        // phone is lost after its coin signature. Wiped with the record: the next kit carries none (a clean kit pushed
        // twice). Never carried from another copy's kit (kit_merge leaves the leg alone), so a wipe stays a wipe.
        let mix_exits: Vec<Vec<String>> = {
            let t2_store = crate::tier2_wallet::encrypted(&*self.storage, self.root_key.encryption_key());
            crate::tatara::records::load(&t2_store).map(|rs| crate::tatara::records::kit_exits(&rs)).unwrap_or_default()
        };
        let kit = serde_json::json!({
            "version": 1,
            "sweep_destination_index": dest_index,
            "sweep_destination_address": dest_address,
            "feerate_normal_sat_vb": 10,
            "feerate_high_sat_vb": 40,
            "channels": channels,
            "silent_payments": silent_payments,   // v291
            "silent_payments_note": sp_note,
            "silent_payment_labels": sp_labels,   // v304
            "taproot_coins": taproot_coins_marked,   // v318
            "taproot_coins_note": tr_note,
            "mix_exits": mix_exits,   // v323
            "onchain_pay": self.onchain_pay_kit_leg(),   // v361
        });
        serde_json::to_string(&kit)
            .map_err(|e| LijError::Node(format!("escape export: serialize: {e}")))
    }

    /// Number of currently-healthy independent Esplora endpoints.
    pub fn independent_healthy_count(&self) -> usize {
        self.independent.healthy_count()
    }

    /// DIAGNOSTICS: monitor census + spend-walker liveness, surfaced in the
    /// on-device status pane (iOS gives us no console). `monitors` compares
    /// `list_monitors()` against `list_channels()` to split open vs
    /// closed-but-retained (a present closed monitor is what the walker needs
    /// to detect an offline close). `walk.seq` advancing confirms the
    /// background loop is actually running on the device.
    /// Pre-maturity closing funds straight from the ChannelMonitors: CSV-locked
    /// to_local awaiting confirmations after a force-close. Unlike the
    /// OutputSweeper's maturing_outputs (post-maturity SpendableOutputs only),
    /// this surfaces funds still locked so the UI can count them down, and it
    /// self-clears once swept (the monitor stops reporting the balance). Works
    /// on a freshly-restored wallet the moment its monitors load. JSON:
    /// [{"amount_sats":N,"confirmation_height":H,"channel_id":"hex"}].
    pub fn maturing_balances_json(&self) -> String {
        use lightning::chain::channelmonitor::Balance;
        let cm = match self.chain_monitor.as_ref() {
            Some(c) => c,
            None => return "[]".to_string(),
        };
        let mut items: Vec<String> = Vec::new();
        for channel_id in self.live_monitor_ids() {   // 0.2: keyed by channel id · v363: never-funded JIT channels left out
            if let Ok(monitor) = cm.get_monitor(channel_id) {
                let funding_outpoint = monitor.get_funding_txo();
                for bal in monitor.get_claimable_balances() {
                    if let Balance::ClaimableAwaitingConfirmations {
                        amount_satoshis,
                        confirmation_height,
                        source,
                    } = bal
                    {
                        // v393: whose close transaction this money comes out of — the page's "Available to you" row
                        // says a different wait for each (close_waits_json).
                        items.push(format!(
                            "{{\"amount_sats\":{},\"confirmation_height\":{},\"channel_id\":\"{}\",\"source\":\"{}\"}}",
                            amount_satoshis,
                            confirmation_height,
                            hex::encode(channel_id.0),
                            Self::balance_source_word(&source)
                        ));
                    }
                }
            }
        }
        format!("[{}]", items.join(","))
    }

    /// v393: LDK's source of a balance, as one word for the page.
    fn balance_source_word(source: &lightning::chain::channelmonitor::BalanceSource) -> &'static str {
        use lightning::chain::channelmonitor::BalanceSource;
        match source {
            BalanceSource::HolderForceClosed => "own_close",
            BalanceSource::CounterpartyForceClosed => "provider_close",
            BalanceSource::CoopClose => "coop_close",
            BalanceSource::Htlc => "htlc",
        }
    }

    /// v393 (S72 Thu 2026-11-26, DP 07:44 "When a force closure happens, in the CHANNELS drilldown can we see the
    /// number of blocks remaining until available to the wallet user, whether 1 or 144 or remaining?"): for every
    /// channel this wallet still keeps a record of on the chain side (open, or closed and not yet put away), the
    /// wait its money has after a close by force — `[{"channel_id":"<hex>","own_close_delay":N,"anchors":bool}]`.
    /// `own_close_delay` is the number of blocks the provider set for this wallet's own output when THIS WALLET's
    /// close transaction closes the channel (`to_self_delay`): the output can be spent N blocks after that
    /// transaction is in a block. When the PROVIDER's close transaction closes it, this wallet's output has no such
    /// delay (1 block on a channel with anchors). Read-only; the same monitor walk as maturing_balances_json.
    pub fn close_waits_json(&self) -> String {
        let cm = match self.chain_monitor.as_ref() {
            Some(c) => c,
            None => return "[]".to_string(),
        };
        let mut items: Vec<String> = Vec::new();
        for channel_id in self.live_monitor_ids() {
            if let Ok(monitor) = cm.get_monitor(channel_id) {
                items.push(format!(
                    "{{\"channel_id\":\"{}\",\"own_close_delay\":{},\"anchors\":{}}}",
                    hex::encode(channel_id.0),
                    monitor.lij_holder_csv(),
                    monitor.channel_type_features().supports_anchors_zero_fee_htlc_tx()
                ));
            }
        }
        format!("[{}]", items.join(","))
    }

    /// S24 Build 13 (the bubble, v181): per-channel close values — LDK’s own
    /// "what you’d claim were this channel closed now", which for
    /// wallet-funded channels already subtracts the commitment-tx fee
    /// (chain-verified in S23: 10,006 gross → 9,282 delivered, Δ724 = the
    /// funder fee). The frontend joins by channel_id against
    /// dump_channel_details_json to derive the Closing-fees line and the
    /// honest Total owned. Same monitor walk as maturing_balances_json.
    pub fn close_values_json(&self) -> String {
        use lightning::chain::channelmonitor::Balance;
        let cm = match self.chain_monitor.as_ref() {
            Some(c) => c,
            None => return "[]".to_string(),
        };
        let mut items: Vec<String> = Vec::new();
        for channel_id in self.live_monitor_ids() {   // 0.2: keyed by channel id · v363: never-funded JIT channels left out
            if let Ok(monitor) = cm.get_monitor(channel_id) {
                let funding_outpoint = monitor.get_funding_txo();
                let mut close_sats: u64 = 0;
                let mut seen = false;
                for bal in monitor.get_claimable_balances() {
                    if let Balance::ClaimableOnChannelClose { balance_candidates, .. } = bal {
                        // 0.2: one candidate per valid holder commitment; the last is the latest
                        if let Some(c) = balance_candidates.last() { close_sats += c.amount_satoshis; }
                        seen = true;
                    }
                }
                if seen {
                    items.push(format!(
                        "{{\"channel_id\":\"{}\",\"close_value_sats\":{}}}",
                        hex::encode(channel_id.0),
                        close_sats
                    ));
                }
            }
        }
        format!("[{}]", items.join(","))
    }

    /// v267: JSON array of self-funded opens whose funding tx could not be built this
    /// session — `[{"temp_channel_id":"<hex>","channel_value_sats":N,"reason":"…","ts_ms":N}]`.
    pub fn open_failures_json(&self) -> String {
        let f = self.open_failures.lock().unwrap();
        let items: Vec<String> = f
            .iter()
            .map(|(id, v, r, t)| {
                format!(
                    "{{\"temp_channel_id\":\"{}\",\"channel_value_sats\":{},\"reason\":{},\"ts_ms\":{}}}",
                    id, v, serde_json::to_string(r).unwrap_or_else(|_| "\"\"".into()), t
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    /// v206: JSON array of payments CLAIMED this session —
    /// `[{"hash":"<hex>","sats":N}]`. The frontend matches pending receive
    /// ledger entries by payment_hash to complete them only on a real claim,
    /// never on a balance delta (which a resync blip could fake).
    /// v274: the channel(s) each settled outbound payment left by —
    /// [{"hash", "parts":[{"cid","msat"}]}]; msat over a channel = the part's value + its fees.
    pub fn sent_parts_json(&self) -> String {
        let map = self.sent_parts.lock().unwrap();
        let items: Vec<String> = map
            .iter()
            .map(|(hash, parts)| {
                let ps: Vec<String> = parts.iter().map(|(cid, m)| format!("{{\"cid\":\"{}\",\"msat\":{}}}", cid, m)).collect();
                format!("{{\"hash\":\"{}\",\"parts\":[{}]}}", hash, ps.join(","))
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    pub fn claimed_payments_json(&self) -> String {
        let map = self.claimed_payments.lock().unwrap();
        let items: Vec<String> = map
            .iter()
            .map(|(hash, r)| {
                // v273: sats (floored) stays for the page's existing reads; msat is the exact claim;
                // skim_msat what the counterparty kept; parts the HTLCs' channels and their msat.
                let parts: Vec<String> = r.parts.iter().map(|(cid, m)| format!("{{\"cid\":\"{}\",\"msat\":{}}}", cid, m)).collect();
                format!(
                    "{{\"hash\":\"{}\",\"sats\":{},\"msat\":{},\"skim_msat\":{},\"parts\":[{}]}}",
                    hash, r.msat / 1000, r.msat, r.skim_msat, parts.join(",")
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    /// S21 build #1 (ledger reconciler): LDK's own outbound-payment tracking,
    /// serialized for the frontend's startup RECENT backfill. States:
    /// awaiting_invoice | pending | fulfilled | abandoned. In this LDK
    /// vintage Fulfilled carries NO amount (hash only, and Optional at that);
    /// Pending carries total_msat. Purge caveat: fulfilled entries leave
    /// LDK's tracking ~7 timer ticks after their HTLCs resolve — a backfill
    /// window, not an archive. Rows the frontend writes persist regardless.
    pub fn recent_payments_json(&self) -> String {
        use lightning::ln::channelmanager::RecentPaymentDetails as RPD;
        let cm = match self.channel_manager.as_ref() {
            Some(cm) => cm,
            None => return "[]".to_string(),
        };
        let items: Vec<String> = cm
            .list_recent_payments()
            .iter()
            .map(|p| match p {
                RPD::AwaitingInvoice { payment_id } => format!(
                    "{{\"state\":\"awaiting_invoice\",\"payment_id\":\"{}\"}}",
                    hex::encode(payment_id.0)
                ),
                RPD::Pending { payment_id, payment_hash, total_msat } => format!(
                    "{{\"state\":\"pending\",\"payment_id\":\"{}\",\"payment_hash\":\"{}\",\"total_msat\":{}}}",
                    hex::encode(payment_id.0),
                    hex::encode(payment_hash.0),
                    total_msat
                ),
                RPD::Fulfilled { payment_id, payment_hash } => format!(
                    "{{\"state\":\"fulfilled\",\"payment_id\":\"{}\",\"payment_hash\":{}}}",
                    hex::encode(payment_id.0),
                    match payment_hash {
                        Some(h) => format!("\"{}\"", hex::encode(h.0)),
                        None => "null".to_string(),
                    }
                ),
                RPD::Abandoned { payment_id, payment_hash } => format!(
                    "{{\"state\":\"abandoned\",\"payment_id\":\"{}\",\"payment_hash\":\"{}\"}}",
                    hex::encode(payment_id.0),
                    hex::encode(payment_hash.0)
                ),
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    /// Force the next background_tick to run a funding-spend walk regardless of
    /// cadence phase. Called on app foreground so a wallet whose tick loop was
    /// throttled while backgrounded re-scans for closes immediately.
    pub fn note_foreground(&self) {
        self.funding_walk_force
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // D-1: foreground means we can claim a JIT HTLC, so allow inbound opens.
        self.accepting_channels
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// D-1 (JIT safety): called when the app is backgrounded/hidden. Clears the
    /// acceptance gate so the OpenChannelRequest handler refuses inbound JIT
    /// opens we couldn't reliably claim into while throttled.
    pub fn note_background(&self) {
        self.accepting_channels
            .store(false, std::sync::atomic::Ordering::Relaxed);
        // S21 item 2: hidden precedes nearly every force-quit — one
        // synchronous manager persist here closes most of the skew window.
        if let Err(e) = self.persist_channel_manager() {
            log::warn!("[note_background] ChannelManager persist failed: {e}");
        }
    }

    /// S21 item 2: true when load-time stamps showed the manager stale vs
    /// monitors (interrupted save). The protective FC LDK performs in this
    /// state is expected; the frontend uses this to say so honestly.
    pub fn persist_skew_at_load(&self) -> bool {
        self.persist_skew.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Build #4: cheap Arc handles for the async pending-audit getter — the
    /// wasm layer drops the wallet lock before any network I/O.
    pub fn audit_handles(
        &self,
    ) -> (
        Arc<dyn crate::storage::LijStorage>,
        Arc<crate::independent::IndependentClient>,
    ) {
        (self.storage.clone(), self.independent.clone())
    }

    pub fn diagnostics_json(&self) -> String {
        let (total, open) = match (self.chain_monitor.as_ref(), self.channel_manager.as_ref()) {
            (Some(mon), Some(mgr)) => {
                let live: Vec<(bitcoin::Txid, u16)> = mgr
                    .list_channels()
                    .iter()
                    .filter_map(|c| c.funding_txo.map(|o| (o.txid, o.index)))
                    .collect();
                let monitors = self.live_monitor_ids();   // v363
                let total = monitors.len();
                let open = monitors   // 0.2: ids only — look each monitor's funding outpoint up
                    .iter()
                    .filter(|cid| mon.get_monitor(**cid).map(|m| { let op = m.get_funding_txo(); live.contains(&(op.txid, op.index)) }).unwrap_or(false))
                    .count();
                (total, open)
            }
            _ => (0usize, 0usize),
        };
        let closed = total.saturating_sub(open);
        let seq = self.walk_seq.load(std::sync::atomic::Ordering::Relaxed);
        let done = self
            .funding_reconcile_done
            .load(std::sync::atomic::Ordering::Relaxed);
        let inflight = self
            .funding_reconcile_inflight
            .load(std::sync::atomic::Ordering::Relaxed);
        let failures = self
            .funding_reconcile_failures
            .load(std::sync::atomic::Ordering::Relaxed);
        format!(
            r#"{{"monitors":{{"total":{},"open":{},"closed":{}}},"walk":{{"seq":{},"done":{},"inflight":{},"failures":{}}}}}"#,
            total, open, closed, seq, done, inflight, failures
        )
    }

    /// Total configured independent Esplora endpoints (healthy + demoted).
    pub fn independent_total_count(&self) -> usize {
        self.independent.endpoint_status().len()
    }

    /// Last quorum decision state.
    pub fn independent_quorum_state(&self) -> crate::independent::QuorumState {
        self.independent.last_quorum_state()
    }

    /// Per-endpoint health snapshot for status panel drilldown.
    /// Step 3.6 (F5): consensus tip from the last successful independent
    /// fetch_tip_height. None until the first quorum-validated tip arrives.
    pub fn independent_block_height(&self) -> Option<u32> {
        self.independent.last_block_height()
    }

    pub fn independent_endpoint_status(&self) -> Vec<(String, bool, u32, Option<u64>)> {
        self.independent.endpoint_status()
    }

    /// Replace the IndependentClient's HTTP backend with a real one.
    /// Called from lij-wasm after wallet construction to swap from
    /// StubEsploraHttp to the real WasmEsploraHttp.
    pub fn set_independent_http(&self, http: std::sync::Arc<dyn crate::independent::EsploraHttp>) {
        self.independent.replace_http(http);
    }

    pub fn node_pubkey(&self) -> LijResult<String> {
        use lightning::sign::{NodeSigner, Recipient};
        let pubkey = self.keys_manager
            .get_node_id(Recipient::Node)
            .map_err(|_| LijError::Node("Failed to get node ID from KeysManager".into()))?;
        Ok(hex::encode(pubkey.serialize()))
    }

    /// v184: sign an arbitrary message with the NODE key using the Lightning
    /// message-signing convention (LND `signmessage`-compatible: zbase32 of a
    /// recoverable sig over sha256d("Lightning Signed Message:" + msg)).
    /// Serves the LIJOX delegate slip digests (register/void); the LSP
    /// verifies via LND /v1/verifymessage and requires the recovered key to
    /// equal this wallet's node_pubkey(). Sync, no I/O.
    pub fn sign_message(&self, msg: &str) -> LijResult<String> {
        let sig = lightning::util::message_signing::sign(
            msg.as_bytes(),
            &self.keys_manager.get_node_secret_key(),
        );
        Ok(sig)   // 0.2: message signing is infallible
    }

    /// Gather the full local channel state — the ChannelManager blob plus every
    /// live ChannelMonitor — into one encrypted StateBlob for any BackupSink.
    /// The storage keys (which embed funding outpoints) and their values are
    /// JSON-bundled and encrypted in a SINGLE pass, so a backup destination
    /// never sees a funding outpoint. Returns Ok(None) when there is no
    /// ChannelManager yet (nothing to back up).
    pub fn gather_state_blob(&self) -> LijResult<Option<crate::storage::StateBlob>> {
        let cm = match self.storage.get(CHANNEL_MANAGER_KEY)? {
            Some(cm) => cm,
            None => return Ok(None),
        };
        let mut bundle: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        bundle.insert(CHANNEL_MANAGER_KEY.to_string(), hex::encode(&cm));
        for key in self.storage.list_with_prefix(MONITOR_KEY_PREFIX)? {
            if let Some(v) = self.storage.get(&key)? {
                bundle.insert(key, hex::encode(&v));
            }
        }
        // OutputSweeper state (pending sweeps, RBF/bump tracking, best-block
        // cursor). Without this a recovered device re-initializes the sweeper
        // from genesis and loses in-flight sweep tracking after a force-close.
        let sweeper_prefix = format!("{}:", crate::sweeper::SWEEPER_KEY_PREFIX);
        for key in self.storage.list_with_prefix(&sweeper_prefix)? {
            if let Some(v) = self.storage.get(&key)? {
                bundle.insert(key, hex::encode(&v));
            }
        }
        // v220 (D3, recovery arc): the on-chain state rides the blob — view
        // (cursor with the TRUE birthday, UTXO set, history, address
        // frontiers), pendings, and the destination-index counters — so a blob
        // restore rehydrates on-chain balances instantly instead of re-walking
        // filters from the epoch. inject_state_blob writes every bundle key
        // generically, so old blobs restore unchanged and new keys flow with
        // zero unpack changes: two-way compatible by construction.
        // v228 (S43, DP field 2026-09-02): the LNURLp preimage pool rides
        // in the bundle. It never did — a wallet restored on another device
        // (cloud or sealed file) got its channels and the registered hashes
        // but NOT the preimages, so every payment to its static address
        // arrived as PaymentClaimable it could not claim and hung until LDK's
        // own expiry. The key restores through the same generic inject path.
        for key in BUNDLE_SINGLE_KEYS {
            if let Some(v) = self.storage.get(key)? {
                bundle.insert(key.to_string(), hex::encode(&v));
            }
        }
        let plaintext = serde_json::to_vec(&bundle)
            .map_err(|e| LijError::Backup(format!("backup bundle serialize: {e}")))?;
        let enc_key = self.root_key.encryption_key();
        let encrypted_data = persist::encrypt(&enc_key, &plaintext)
            .map_err(|e| LijError::Backup(format!("backup bundle encrypt: {e}")))?;
        // v309 (S56): the number is PEEKED here and committed only once the cloud accepted the copy (or the device
        // file was written) — see storage::backup_version_commit; a refused upload no longer uses up a number
        let version = crate::storage::backup_version_peek(self.storage.as_ref())?;
        let pubkey_hex = self.root_key.backup_label()?;   // v404: the copy's name once this wallet has moved; the m/525h public key before, as to v403
        Ok(Some(crate::storage::StateBlob {
            version,
            encrypted_data,
            nonce: Vec::new(), // persist::encrypt embeds its own AES-GCM nonce
            pubkey_hex,
            saved_at_ms: crate::storage::now_ms(),
        }))
    }

    /// v309 (S56): keep a copy's number once the cloud accepted it (or a device file carries it). Upward only.
    pub fn commit_backup_version(&self, version: u64) -> LijResult<()> {
        crate::storage::backup_version_commit(self.storage.as_ref(), version)
    }

    /// The portable-key signer used to authenticate backup pushes/reads.
    /// (RootKey implements BackupSigner.)
    pub fn portable_signer(&self) -> &crate::key::RootKey {
        &self.root_key
    }

    /// An owned (Arc) handle to the portable-key signer, so a backup push can run
    /// WITHOUT holding the wallet lock across its `.await` — which would let a
    /// background tick re-enter and panic the single-threaded WASM mutex.
    pub fn portable_signer_arc(&self) -> std::sync::Arc<crate::key::RootKey> {
        self.root_key.clone()
    }

    /// Take the auto-backup dirty flag: returns its value and clears it. True
    /// means channel state changed since the last snapshot and should be pushed.
    pub fn take_backup_dirty(&self) -> bool {
        self.backup_dirty.swap(false, std::sync::atomic::Ordering::Relaxed)
    }

    /// Clonable handle to the dirty flag, so a push running outside the wallet
    /// lock can re-mark dirty on failure to retry on the next tick.
    pub fn backup_dirty_handle(&self) -> std::sync::Arc<crate::storage::DirtyFlag> {
        self.backup_dirty.clone()
    }

    /// On-chain wallet (D): clonable handle to the independent Esplora client
    /// for UTXO scanning and broadcast.
    pub fn independent_client(&self) -> std::sync::Arc<crate::independent::IndependentClient> {
        self.independent.clone()
    }

    /// Clonable handle to the root key, for on-chain address derivation/signing.
    /// S45: handles for the CPFP work (runs outside the wallet lock).
    pub fn coop_cpfp_handles(&self) -> CoopCpfpHandles {
        CoopCpfpHandles {
            root_key: self.root_key.clone(),
            independent: self.independent.clone(),
            network: self.network,
            fee_estimator: self.fee_estimator.clone(),
            tip: self.chain_coordinator.lock().map(|c| c.tip_height()).unwrap_or(0),
            counter: self.signer_provider.peek_counter().unwrap_or(0),
        }
    }
    pub fn root_key_arc(&self) -> std::sync::Arc<crate::key::RootKey> {
        self.root_key.clone()
    }

    /// Abandon ALL channels WITHOUT broadcasting our commitment transaction.
    /// This is the safe recovery move after restoring stale channel state:
    /// broadcasting our (revoked) commitment would let the counterparty take
    /// everything via the penalty mechanism, so instead we drop the channel
    /// locally and rely on the counterparty / on-chain monitor to resolve it.
    /// Must be called BEFORE reconnecting to peers, since channel_reestablish on
    /// a stale channel triggers LDK's data-loss-protect panic. Returns the count
    /// of channels abandoned.
    pub fn force_close_all_without_broadcasting(&self) -> LijResult<u32> {
        let cm = self
            .channel_manager
            .as_ref()
            .ok_or_else(|| LijError::Node("ChannelManager not initialized".into()))?;
        let mut closed = 0u32;
        for ch in cm.list_channels() {
            match cm.force_close_without_broadcasting_txn(
                &ch.channel_id,
                &ch.counterparty.node_id,
                "LiJ: stale state — abandoned locally without broadcast".to_string(),
            ) {
                Ok(()) => {
                    closed += 1;
                    log::info!(
                        "force-close WITHOUT broadcast: channel {} counterparty {}",
                        ch.channel_id, ch.counterparty.node_id
                    );
                }
                Err(e) => log::warn!(
                    "force_close_without_broadcasting_txn failed for {}: {e:?}",
                    ch.channel_id
                ),
            }
        }
        Ok(closed)
    }

    // ── Persistence ───────────────────────────────────────────────────────────

    fn persist_channel_manager(&self) -> LijResult<()> {
        let _perf = crate::perf::step_scope("store: channel manager");   // v379
        if let Some(ref cm) = self.channel_manager {
            let mut buf = vec![];
            cm.write(&mut buf)
                .map_err(|e| LijError::Storage(format!("CM serialize: {:?}", e)))?;
            let enc_key = self.root_key.encryption_key();
            let ciphertext = persist::encrypt(&enc_key, &buf)
                .map_err(|e| LijError::Storage(format!("CM encrypt: {e}")))?;
            self.storage.set(CHANNEL_MANAGER_KEY, &ciphertext)?;
            // S21 item 2: manager stamp for load-time skew detection.
            let s = self.persist_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let _ = self.storage.set(persist::SEQ_CM_KEY, &s.to_be_bytes());
            // AUTO-BACKUP: flag the next backup tick — v309 (S56, DP 2026-10-06): only when the manager's bytes
            // CHANGED. This save runs every 10 s whether or not anything happened, and until v309 every save marked
            // the cloud copy out of date — a full copy went up every 30 s the wallet was open (about 1.4 MB a time).
            if cm_bytes_changed(&self.last_cm_hash, &buf) {
                self.backup_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            log::debug!(
                "ChannelManager persisted ({} bytes plaintext, {} bytes encrypted)",
                buf.len(),
                ciphertext.len()
            );
        }
        Ok(())
    }
}

/// Build #4 confirmation instrument: audit every pending record against the
/// independent quorum — is the tx itself visible, and what is the live status
/// of each recorded input (unspent / spent-by / parent unseen). Pure network
/// reads; call with cloned Arcs, never under the wallet lock.
pub async fn pending_onchain_audit(
    storage: Arc<dyn crate::storage::LijStorage>,
    indep: Arc<crate::independent::IndependentClient>,
) -> String {
    let pending = crate::tier2_wallet::load_pending(&*storage);
    let now = crate::tier2_wallet::now_ms();
    let mut rows: Vec<String> = Vec::new();
    for p in pending.iter() {
        let age_s = now.saturating_sub(p.created_at_ms) / 1000;
        let tx_seen = indep.fetch_tx(&p.txid).await.is_ok();
        let kind_str = match p.kind {
            crate::tier2_wallet::TxKind::ChannelOpen => "ChannelOpen",
            _ => "Other",
        };
        let mut inputs: Vec<String> = Vec::new();
        for (in_txid, vout) in p.spent_outpoints.iter() {
            let status = match indep.fetch_tx_outspends(in_txid).await {
                Ok(outs) => match outs.get(*vout as usize) {
                    Some(o) if o.spent => format!(
                        "spent_by:{}",
                        o.txid.clone().unwrap_or_else(|| "?".into())
                    ),
                    Some(_) => "unspent".to_string(),
                    None => "vout_out_of_range".to_string(),
                },
                Err(_) => "parent_unseen".to_string(),
            };
            inputs.push(format!(
                "{{\"outpoint\":\"{}:{}\",\"status\":\"{}\"}}",
                in_txid, vout, status
            ));
        }
        rows.push(format!(
            "{{\"txid\":\"{}\",\"kind\":\"{}\",\"delta_sats\":{},\"broadcast_seen\":{},\"tx_seen_now\":{},\"age_s\":{},\"has_raw_bytes\":{},\"inputs\":[{}]}}",
            p.txid, kind_str, p.delta_sats, p.broadcast_seen, tx_seen, age_s,
            p.raw_tx_hex.is_some(), inputs.join(",")
        ));
    }
    format!("[{}]", rows.join(","))
}

// ── Helpers ───────────────────────────────────────────────────────────────────

pub fn parse_network(s: &str) -> LijResult<Network> {
    match s {
        "bitcoin" => Ok(Network::Bitcoin),
        "testnet" => Ok(Network::Testnet),
        "signet"  => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(LijError::InvalidArgument(format!("Unknown network: {other}"))),
    }
}

/// Phase 1b (Mix, v0.10 §6.2 — S58 step 11b): the open's user_channel_id bit that says "a Mix pool's exit funds this
/// channel": at FundingGenerationReady no transaction is built — the funding script is kept for the pool (it is the
/// member's payout); the pool's exit outpoint is handed to LDK by `fund_pool_channel`; the counterparty's signature
/// arrives as FundingTxBroadcastSafe; the pool's own sending carries the transaction (LDK never broadcasts it).
/// Bit 127 is the Terminus pin (signer.rs); a pool channel carries both.
pub const UCID_POOL_FUNDED_BIT: u128 = 1u128 << 126;
/// v397 (way 2 of a change of provider, crate::move_close): the channel's funding is the closing transaction of the
/// wallet's channel with the provider it left. Such a channel carries the pool bit too — in the library's eyes it is
/// the same opening (no transaction of the wallet's own; the funding is handed over; the library never publishes it).
pub const UCID_MOVE_FUNDED_BIT: u128 = 1u128 << 125;

/// v397: the opening number (`pool_channels`) of the move's new channel ON THIS PAGE; 0 when the move on record was
/// begun before a reload — the numbers start again with each page, so the record's own number then points at
/// nothing, or at a channel of a Mix pool, and is never used to look a channel up or to drop one.
static MOVE_NONCE_THIS_RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// v416 (F2): when this session's watch of the stopped moves began (unix seconds; 0 until its first look), and
/// whether a look is under way.
static MOVE_STOP_SESSION_BEGAN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "wasm32")]
static MOVE_STOP_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// v397: the highest closing fee rate `close_channel_at_rate` takes (sat/vB) — a typing slip is not paid.
pub const CLOSE_RATE_MAX_SAT_VB: u32 = 500;

/// One pool-funded channel, as the attempt sees it (`LijNode::pool_channels`).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct PoolChannel {
    pub nonce: u32,
    pub value_sats: u64,
    /// The temporary channel id (hex) until the funding is set; then the channel id.
    pub channel_id: String,
    /// The funding script (hex), from FundingGenerationReady — the payout the pool registers.
    pub script: Option<String>,
    /// The pool's exit that funds it (txid, vout), once handed to LDK.
    pub funding: Option<(String, u32)>,
    /// The counterparty's first-commitment signature arrived (FundingTxBroadcastSafe).
    pub signed: bool,
    /// The manager was written after that signature: the channel is saved (§6.3.3) — the coin signature may follow.
    pub saved: bool,
    /// The funding reached the chain (ChannelReady).
    pub ready: bool,
    /// The channel closed before the pool completed — the reason in plain words.
    pub closed: Option<String>,
}

fn parse_channel_id_hex(hex_str: &str) -> LijResult<ChannelId> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| LijError::InvalidArgument(format!("Bad channel_id hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(LijError::InvalidArgument(format!(
            "channel_id must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(ChannelId(arr))
}

/// v295 (S52): rule (4)'s clock — true once the independent tip has stayed above the stream's for a full
/// minute (the first sighting starts the clock; any tick that is not behind stops it).
pub(crate) fn stream_behind_due(since: &std::sync::atomic::AtomicU64, behind: bool, now: u64) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    if !behind { since.store(0, Relaxed); return false; }
    let s = since.load(Relaxed);
    if s == 0 { since.store(now.max(1), Relaxed); return false; }
    now.saturating_sub(s) >= 60_000
}

/// v309 (S56): did the channel manager's bytes change since the last save? The first save counts as a change (a
/// restart must mark the copy once), a repeat of the same bytes does not.
fn cm_bytes_changed(last: &std::sync::Mutex<Option<[u8; 32]>>, buf: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let h: [u8; 32] = Sha256::digest(buf).into();
    let mut g = match last.lock() { Ok(g) => g, Err(p) => p.into_inner() };
    let changed = *g != Some(h);
    *g = Some(h);
    changed
}

#[cfg(test)]
mod v309_backup_mark_tests {
    use super::*;
    #[test]
    fn v309_the_cloud_copy_is_marked_out_of_date_only_when_the_manager_changed() {
        let last = std::sync::Mutex::new(None);
        assert!(cm_bytes_changed(&last, b"state-1"), "the first save after a start marks the copy");
        assert!(!cm_bytes_changed(&last, b"state-1"), "the 10-second save of the same bytes does not");
        assert!(!cm_bytes_changed(&last, b"state-1"));
        assert!(cm_bytes_changed(&last, b"state-2"), "a payment changed the manager — marked");
        assert!(!cm_bytes_changed(&last, b"state-2"));
    }
}

#[cfg(test)]
mod stream_watch_tests {
    use super::*;
    #[test]
    fn behind_for_a_minute_then_due_and_a_catch_up_resets() {
        let s = std::sync::atomic::AtomicU64::new(0);
        assert!(!stream_behind_due(&s, true, 1_000_000), "the first sighting only starts the clock");
        assert!(!stream_behind_due(&s, true, 1_059_999));
        assert!(stream_behind_due(&s, true, 1_060_000), "a full minute behind → due");
        assert!(!stream_behind_due(&s, false, 1_061_000), "caught up → the clock stops");
        assert!(!stream_behind_due(&s, true, 1_062_000), "behind again → a new minute");
        assert!(stream_behind_due(&s, true, 1_122_000));
    }
    #[test]
    fn a_resubscribe_request_put_back_is_taken_again() {
        let h = crate::cooperative_chain_handler::CooperativeChainHandler::new();
        h.want_resubscribe();
        assert!(h.take_resubscribe_wanted());
        assert!(!h.take_resubscribe_wanted(), "taken once");
        h.want_resubscribe();   // the tick could not send it — put back
        assert!(h.take_resubscribe_wanted(), "kept until it can be sent");
    }
}

/// v363 (crate::jit_funding): drop a JIT channel the wallet owns nothing in and whose funding was never published.
/// THE MAP FIRST (the ChannelClosed handler consults it in the same event pass), then the force close WITHOUT a broadcast
/// (a commitment transaction spending a funding that does not exist could never confirm; broadcasting it would only make
/// noise). The monitor's storage key is archived at the next boot (`restore`); until then every reader skips it.
impl LijNode {
    /// v363/v364: drop a JIT channel the provider never funded. The map entry goes in FIRST (so the ChannelClosed
    /// handler files no close), then the force close without a broadcast, then the MANAGER IS SAVED without the channel,
    /// and only then is the entry marked `closed` — the state in which its monitor may be archived at a boot and hidden
    /// from the kit, the balances and the sweeps. A failed force close removes the entry again: the channel is still
    /// there, its monitor must stay (the review, finding 5).
    pub(crate) fn jit_drop_never_funded(&self, channel_id: &ChannelId, counterparty: &bitcoin::secp256k1::PublicKey, op_key: &str, how: &str) {
        let cm = match self.channel_manager.as_ref() { Some(c) => c.clone(), None => return };
        let channel_id_hex = hex::encode(channel_id.0);
        {
            let mut m = match self.never_funded.lock() { Ok(m) => m, Err(_) => return };
            m.insert(op_key.to_string(), crate::jit_funding::NeverFunded {
                channel_id: channel_id_hex.clone(),
                counterparty: hex::encode(counterparty.serialize()),
                at_ms: current_time_secs() * 1000,
                how: how.to_string(),
                archived: false,
                closed: false,
            });
            crate::jit_funding::save_never_funded(&*self.storage, &m);
        }
        match cm.force_close_without_broadcasting_txn(channel_id, counterparty, crate::jit_funding::ABANDON_MESSAGE.to_string()) {
            Ok(()) => {
                let saved = self.persist_channel_manager();
                if let Ok(mut m) = self.never_funded.lock() {
                    if let Some(r) = m.get_mut(op_key) { r.closed = saved.is_ok(); }
                    crate::jit_funding::save_never_funded(&*self.storage, &m);
                }
                JIT_NEVER_FUNDED_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match saved {
                    Ok(()) => log::warn!("[jit-trust] channel {channel_id_hex} (funding {op_key}) DROPPED as never funded ({how}) — the provider held the funding back and abandoned it; this wallet owned nothing in it; no close is filed; the manager is saved without it; the monitor is archived at the next start"),
                    Err(e) => log::error!("[jit-trust] channel {channel_id_hex} (funding {op_key}) dropped ({how}) but the manager could not be saved ({e}) — the entry stays open; the next boot reconciles it"),
                }
            }
            Err(e) => {
                if let Ok(mut m) = self.never_funded.lock() { m.remove(op_key); crate::jit_funding::save_never_funded(&*self.storage, &m); }
                log::error!("[jit-trust] channel {channel_id_hex} (funding {op_key}): force_close_without_broadcasting_txn failed: {e:?} — the channel stays, the entry is removed (its monitor must stay with it)");
            }
        }
    }
}

fn current_time_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    { (js_sys::Date::now() / 1000.0) as u64 }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Offline force-close detection (option 1, 2026-05-20 handoff)
// ─────────────────────────────────────────────────────────────────────────────

/// Walk every channel monitor's funding outpoint (including closed-but-
/// retained monitors, not just live channels) and verify via the independent
/// Esplora quorum that it is still unspent. If any funding outpoint has been
/// spent on-chain in a confirmed block, fetch the spending tx bytes, build a
/// synthetic header (mirroring the cooperative-bridge confirmation pattern at
/// node.rs `take_pending_confirmations`), and route the closure through the
/// chain coordinator's `ingest_independent_confirmation` admin path so LDK
/// processes the channel close.
///
/// Recovery path for offline force-closes: while the wallet is offline, the
/// LSP may force-close a channel and sweep the funding output, but the
/// cooperative chain protocol has no `ClosingTxObserved` message type. Without
/// this walker, the channel stays `is_usable: true` in LDK state until a
/// payment attempt fails — and even then LDK may keep retrying since the
/// monitor never saw the closing tx.
///
/// All HTTP failures are logged at debug or warn level and skipped (no
/// retries here — `background_tick` re-invokes this on a periodic cadence).
/// Idempotent: `ingest_independent_confirmation` no-ops if the spending tx
/// is already in the coordinator's authoritative set at the same height.
#[cfg(target_arch = "wasm32")]
async fn check_funding_outpoints_for_spends(
    cm: Arc<LijChannelManager>,
    chain_monitor: Arc<LijChainMonitor>,
    chain_coordinator: Arc<Mutex<crate::chain_coordinator::ChainCoordinator>>,
    independent: Arc<IndependentClient>,
    sightings: Arc<Mutex<std::collections::HashMap<String, String>>>,
    storage: Arc<dyn crate::storage::LijStorage>,
) -> bool {
    // Snapshot funding outpoints from the MONITORS, not from live channels.
    //
    // list_channels() returns only channels LDK still considers open. The
    // instant a channel force-closes, LDK drops it from that list — but its
    // ChannelMonitor is retained until the to_local/to_remote outputs are
    // swept and the monitor is archived. Sourcing from list_channels() meant
    // this walker stopped checking exactly the channels that had just closed,
    // so their closing-tx confirmation was never fed to the monitor, the
    // monitor never emitted SpendableOutputs, and the OutputSweeper sat idle
    // (funds stranded on-chain at hundreds of confirmations). list_monitors()
    // is a superset of the live set — live channels still have monitors, so
    // flap detection is unchanged — and it additionally covers closed-but-
    // retained monitors, which is precisely the offline-force-close case.
    // Resolved spends dedup via the coordinator's already_confirmed check;
    // fully-swept monitors get archived and drop off this list, so it
    // converges rather than re-checking forever.
    // v223 (S39): fully-resolved monitors (claimables empty, funding spend
    // seen) LEAVE the walk — nothing on-chain can change for them; they are
    // only waiting out LDK's 4032-block archive threshold. Dropping them
    // shrinks the all-must-answer Esplora pass (18 outpoints on the field
    // Android) to the live few, which is what lets reconcile_done actually
    // latch on a phone network — the corpses no longer lengthen the walk
    // that would bury them.
    // v363: a never-funded JIT channel's funding would 404 on every server for ever — it leaves the walk too
    let never_funded = crate::jit_funding::load_never_funded(&*storage);
    let outpoints: Vec<(bitcoin::Txid, u16)> = chain_monitor
        .list_monitors()
        .into_iter()
        .filter_map(|cid| match chain_monitor.get_monitor(cid) {   // 0.2: ids only
            Ok(m) if !m.lij_is_resolved_awaiting_archive() => {
                let op = m.get_funding_txo();
                if never_funded.get(&crate::jit_funding::outpoint_key(&op.txid.to_string(), op.index as u32)).map(|r| r.closed).unwrap_or(false) { return None; }
                Some((op.txid, op.index))
            },
            _ => None, // resolved, or evicted between list and get — nothing to walk
        })
        .collect();

    if outpoints.is_empty() {
        return true;
    }

    // FLAP FIX: true only if this pass got a definitive on-chain answer for
    // every outpoint AND evicted every confirmed spend. The scheduler latches
    // funding_reconcile_done only on true, so a 429/partial pass keeps us in
    // eager-retry mode rather than dropping to the 10-min cadence with a dead
    // channel still flapping.
    let mut complete = true;

    log::debug!(
        "[funding_spend_check] walking {} live channel funding outpoint(s)",
        outpoints.len()
    );

    for (funding_txid, funding_vout) in outpoints {
        let outspends = match independent
            .fetch_tx_outspends(&funding_txid.to_string())
            .await
        {
            Ok(o) => o,
            Err(e) => {
                log::debug!(
                    "[funding_spend_check] fetch_tx_outspends({}) failed: {}",
                    funding_txid, e
                );
                complete = false; // no on-chain answer for this outpoint -- retry
                continue;
            }
        };

        let outspend = match outspends.get(funding_vout as usize) {
            Some(o) => o,
            None => {
                log::debug!(
                    "[funding_spend_check] {}:{} -- outspends had no entry at vout {}",
                    funding_txid, funding_vout, funding_vout
                );
                continue;
            }
        };

        if !outspend.spent {
            // v178: an earlier mempool sighting that evaporated (RBF/mempool
            // eviction) must not keep painting "closing".
            if let Ok(mut m) = sightings.lock() {
                m.remove(&format!("{}:{}", funding_txid, funding_vout));
            }
            continue; // Channel still alive on-chain.
        }

        let spending_txid_str = match outspend.txid.as_ref() {
            Some(t) => t.clone(),
            None => {
                log::warn!(
                    "[funding_spend_check] {}:{} marked spent but no spending txid",
                    funding_txid, funding_vout
                );
                continue;
            }
        };

        // v179: heal blind closed records — the walker knows the spending
        // (closing) txid; records created while the wallet slept through the
        // mempool window carry closing_txid_hex=None, which blinds the tier2
        // ChannelClose reclassifier and every surface downstream (Lightning
        // RECENTS "returned to on-chain" row, on-chain row labeling, the v132
        // alert clear). None-only fill; record may not exist yet pre-eviction
        // (Ok(false)) — retried every pass, heals within one walker cycle of
        // the record's birth. Retro-heals T-CLOSE-1 (monitor still retained).
        {
            let log = ClosedChannelLog::new(storage.clone());
            let key = format!("{}:{}", funding_txid, funding_vout);
            if let Ok(true) = log.set_closing_txid_by_funding_txo(&key, &spending_txid_str) {
                log::info!(
                    "[funding_spend_check] closed record for {} healed with closing txid {}",
                    key, spending_txid_str
                );
            }
        }

        let status = match outspend.status.as_ref() {
            Some(s) => s,
            None => {
                log::debug!(
                    "[funding_spend_check] {}:{} spent by {} -- spending tx still in mempool",
                    funding_txid, funding_vout, spending_txid_str
                );
                // v178 (close-awareness): non-destructive display signal —
                // a close is in flight. Eviction stays confirmation-gated.
                if let Ok(mut m) = sightings.lock() {
                    m.insert(format!("{}:{}", funding_txid, funding_vout), spending_txid_str.clone());
                }
                continue;
            }
        };

        if !status.confirmed {
            log::debug!(
                "[funding_spend_check] {}:{} spent by {} -- status not yet confirmed",
                funding_txid, funding_vout, spending_txid_str
            );
            // v178 (close-awareness): same display signal — see above.
            if let Ok(mut m) = sightings.lock() {
                m.insert(format!("{}:{}", funding_txid, funding_vout), spending_txid_str.clone());
            }
            continue;
        }

        // v178: confirmed — the display signal hands off to eviction/monitor.
        if let Ok(mut m) = sightings.lock() {
            m.remove(&format!("{}:{}", funding_txid, funding_vout));
        }
        let height = match status.block_height {
            Some(h) => h,
            None => {
                log::warn!(
                    "[funding_spend_check] {}:{} confirmed but no block_height in status",
                    funding_txid, funding_vout
                );
                continue;
            }
        };

        let spending_txid = match spending_txid_str.parse::<bitcoin::Txid>() {
            Ok(t) => t,
            Err(e) => {
                log::warn!(
                    "[funding_spend_check] {}:{} spending txid parse error: {}",
                    funding_txid, funding_vout, e
                );
                continue;
            }
        };

        // Dedup: skip if coordinator already authoritatively knows this
        // spending tx confirmation. Cheap check before fetching tx bytes.
        let already_confirmed = chain_coordinator
            .lock()
            .map(|c| c.is_confirmed(&spending_txid))
            .unwrap_or(false);
        if already_confirmed {
            log::debug!(
                "[funding_spend_check] {}:{} spending tx {} already authoritative — skipping",
                funding_txid, funding_vout, spending_txid
            );
            continue;
        }

        // Fetch raw spending-tx bytes.
        let raw_tx = match independent.fetch_tx_hex(&spending_txid_str).await {
            Ok(b) => b,
            Err(e) => {
                log::warn!(
                    "[funding_spend_check] fetch_tx_hex({}) failed: {}",
                    spending_txid_str, e
                );
                complete = false; // confirmed spend not yet evicted -- retry
                continue;
            }
        };

        // Sanity: verify the bytes hash to the claimed txid (defense in
        // depth against a single Esplora endpoint returning bogus data
        // past the quorum's healthy_count gate).
        match bitcoin::consensus::deserialize::<bitcoin::Transaction>(&raw_tx) {
            Ok(tx) => {
                if tx.txid() != spending_txid {
                    log::warn!(
                        "[funding_spend_check] spending tx bytes hash mismatch: claimed={} computed={} -- dropping",
                        spending_txid, tx.txid()
                    );
                    complete = false; // confirmed spend not evicted -- retry
                    continue;
                }
            }
            Err(e) => {
                log::warn!(
                    "[funding_spend_check] spending tx bytes deserialize failed for {}: {}",
                    spending_txid, e
                );
                complete = false; // confirmed spend not evicted -- retry
                continue;
            }
        }

        // Build synthetic header. Mirror of the cooperative-bridge pattern
        // at node.rs `take_pending_confirmations` -- LDK only needs a header
        // it can hash for BestBlock bookkeeping, not a valid-PoW header.
        // tx_index=0 is safe here: LDK uses tx_index for SCID computation
        // on funding confirmations, not on closing-tx confirmations (SCID
        // was already established at channel open).
        let merkle_root = TxMerkleNode::from_byte_array(spending_txid.to_byte_array());
        let synthetic_header = Header {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root,
            time: 0,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        };

        log::warn!(
            "[funding_spend_check] funding outpoint {}:{} was spent by {} at height {} -- promoting independent observation to authoritative confirmation",
            funding_txid, funding_vout, spending_txid, height
        );

        // v401 (S73): in a move (LIJOX balance transfer, way 2) the old channel's closing transaction IS the new
        // channel's funding. This walk was built for closes; a funding it must not hand to the library above the
        // library's newest block (the coordinator's rule, and the reason in full, at
        // `ingest_independent_confirmation`). Read here, with no wait between this line and the hand-over.
        let library_best = cm.current_best_block().height;
        let opens_channel = cm
            .list_channels()
            .iter()
            .any(|c| c.funding_txo.map(|o| o.txid == spending_txid).unwrap_or(false));
        if opens_channel && height > library_best {
            log::warn!(
                "[funding_spend_check] {}:{} spent by {} at height {} -- it funds one of this wallet's channels and the library's newest block is {}: not handed over on this lane, it waits",
                funding_txid, funding_vout, spending_txid, height, library_best
            );
            complete = false; // found and not handed over -- the walk is not finished
        }

        let action = {
            let mut coord = match chain_coordinator.lock() {
                Ok(c) => c,
                Err(_) => {
                    log::error!(
                        "[funding_spend_check] chain_coordinator lock poisoned -- aborting walk"
                    );
                    return false;
                }
            };
            coord.ingest_independent_confirmation(
                crate::chain_coordinator::IndependentConfirmation {
                    txid: spending_txid,
                    height,
                    block_hash: synthetic_header.block_hash(),
                    tx_index: 0,
                    raw_tx,
                    block_header: synthetic_header,
                    reason: format!(
                        "offline force-close: funding {}:{} spent by {}",
                        funding_txid, funding_vout, spending_txid
                    ),
                    opens_channel,
                    library_best: Some(library_best),
                },
            )
        };
        action.apply(&*chain_monitor, &*cm, None);
        // Event::ChannelClosed will fire on the next background_tick's
        // process_pending_events call; the existing handler at the
        // ChannelClosed match arm above persists the ClosedChannelRecord
        // and the closed_channel_watcher takes over from there.
    }

    complete
}



// ─────────────────────────────────────────────────────────────────────────────
// Phase 10b — LSP routing helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Fetch a URL via web_sys::fetch with a Grpc-Metadata-macaroon header.
/// Returns response body as String. Returns LijError::Lsp on any HTTP failure.
#[cfg(target_arch = "wasm32")]
async fn fetch_with_macaroon(url: &str, macaroon_hex: &str) -> LijResult<String> {
    use wasm_bindgen::JsValue;
    use web_sys::{Request, RequestInit, RequestMode, Response};
    use wasm_bindgen_futures::JsFuture;

    let mut opts = RequestInit::new();
    #[allow(deprecated)]
    opts.method("GET");
    #[allow(deprecated)]
    opts.mode(RequestMode::Cors);

    let request = Request::new_with_str_and_init(url, &opts)
        .map_err(|e| LijError::Lsp(format!("Failed to build request: {:?}", e)))?;
    request.headers().set("Grpc-Metadata-macaroon", macaroon_hex)
        .map_err(|e| LijError::Lsp(format!("Failed to set macaroon header: {:?}", e)))?;

    let window = web_sys::window()
        .ok_or_else(|| LijError::Lsp("No window object available".into()))?;
    let resp_value = JsFuture::from(window.fetch_with_request(&request)).await
        .map_err(|e| LijError::Lsp(format!("Fetch failed: {:?}", e)))?;
    let resp: Response = resp_value.dyn_into()
        .map_err(|_| LijError::Lsp("Response cast failed".into()))?;

    if !resp.ok() {
        return Err(LijError::Lsp(format!("HTTP {}: {}", resp.status(), resp.status_text())));
    }

    let text_promise = resp.text()
        .map_err(|e| LijError::Lsp(format!("text() failed: {:?}", e)))?;
    let text_value = JsFuture::from(text_promise).await
        .map_err(|e| LijError::Lsp(format!("text await failed: {:?}", e)))?;
    text_value.as_string()
        .ok_or_else(|| LijError::Lsp("Response not a string".into()))
}

/// POST variant of fetch_with_macaroon. Sends a JSON body with the macaroon
/// header and Content-Type: application/json. Used by Phase 10b's
/// send_payment_via_lsp_route to call the adapter's /v1/route/build endpoint
/// (introduced in lij-adapter v0.11).
///
/// Identical error-handling and response shape as the GET helper above —
/// caller gets the response body text or a LijError::Lsp on any failure.
#[cfg(target_arch = "wasm32")]
/// v245 (S46): a GET with the route token — used for the LSP's `/v1/outcome` hold verdict
/// before an internal send. (v244 sent it bare and got `Unauthorized`: every `/v1/` route
/// is token-gated, the page's own calls carry it, the engine's first one did not.)
pub async fn fetch_get_with_macaroon(url: &str, macaroon_hex: &str) -> LijResult<String> {
    use web_sys::{Request, RequestInit, RequestMode, Response};
    use wasm_bindgen_futures::JsFuture;
    let mut opts = RequestInit::new();
    #[allow(deprecated)]
    opts.method("GET");
    #[allow(deprecated)]
    opts.mode(RequestMode::Cors);
    let request = Request::new_with_str_and_init(url, &opts)
        .map_err(|e| LijError::Lsp(format!("Failed to build request: {:?}", e)))?;
    request.headers().set("Grpc-Metadata-macaroon", macaroon_hex)
        .map_err(|e| LijError::Lsp(format!("Failed to set macaroon header: {:?}", e)))?;
    let window = web_sys::window()
        .ok_or_else(|| LijError::Lsp("No window object available".into()))?;
    let resp_value = JsFuture::from(window.fetch_with_request(&request)).await
        .map_err(|e| LijError::Lsp(format!("Fetch failed: {:?}", e)))?;
    let resp: Response = resp_value.dyn_into()
        .map_err(|_| LijError::Lsp("Response cast failed".into()))?;
    if !resp.ok() {
        return Err(LijError::Lsp(format!("HTTP {}: {}", resp.status(), resp.status_text())));
    }
    let text_promise = resp.text()
        .map_err(|e| LijError::Lsp(format!("text() failed: {:?}", e)))?;
    let text_value = JsFuture::from(text_promise).await
        .map_err(|e| LijError::Lsp(format!("text() await failed: {:?}", e)))?;
    text_value.as_string().ok_or_else(|| LijError::Lsp("Response text not a string".into()))
}

#[cfg(target_arch = "wasm32")]
pub async fn fetch_post_with_macaroon(url: &str, macaroon_hex: &str, body: &str) -> LijResult<String> {
    use wasm_bindgen::JsValue;
    use web_sys::{Request, RequestInit, RequestMode, Response};
    use wasm_bindgen_futures::JsFuture;
    let mut opts = RequestInit::new();
    #[allow(deprecated)]
    opts.method("POST");
    #[allow(deprecated)]
    opts.mode(RequestMode::Cors);
    #[allow(deprecated)]
    opts.body(Some(&JsValue::from_str(body)));
    let request = Request::new_with_str_and_init(url, &opts)
        .map_err(|e| LijError::Lsp(format!("Failed to build request: {:?}", e)))?;
    request.headers().set("Grpc-Metadata-macaroon", macaroon_hex)
        .map_err(|e| LijError::Lsp(format!("Failed to set macaroon header: {:?}", e)))?;
    request.headers().set("Content-Type", "application/json")
        .map_err(|e| LijError::Lsp(format!("Failed to set content-type header: {:?}", e)))?;
    let window = web_sys::window()
        .ok_or_else(|| LijError::Lsp("No window object available".into()))?;
    let resp_value = JsFuture::from(window.fetch_with_request(&request)).await
        .map_err(|e| LijError::Lsp(format!("Fetch failed: {:?}", e)))?;
    let resp: Response = resp_value.dyn_into()
        .map_err(|_| LijError::Lsp("Response cast failed".into()))?;
    if !resp.ok() {
        return Err(LijError::Lsp(format!("HTTP {}: {}", resp.status(), resp.status_text())));
    }
    let text_promise = resp.text()
        .map_err(|e| LijError::Lsp(format!("text() failed: {:?}", e)))?;
    let text_value = JsFuture::from(text_promise).await
        .map_err(|e| LijError::Lsp(format!("text await failed: {:?}", e)))?;
    text_value.as_string()
        .ok_or_else(|| LijError::Lsp("Response not a string".into()))
}

/// Parse LND QueryRoutes JSON response and convert to LDK Route.
///
/// LND format (relevant fields):
///   { "routes": [{ "hops": [{ "pub_key": "...", "chan_id": "...",
///     "amt_to_forward_msat": "...", "fee_msat": "...", "expiry": ... }] }] }
///
/// LDK Route requires Path with RouteHops carrying:
///   pubkey, node_features, short_channel_id, channel_features,
///   fee_msat, cltv_expiry_delta, maybe_announced_channel
///
/// Conversion notes:
///   - LND `chan_id` is a stringified u64 → parse to short_channel_id
///   - LND gives absolute `expiry` per hop (block height); LDK wants
///     `cltv_expiry_delta` as the difference between successive hops.
///     For the last hop, delta is `final_cltv_delta` from the invoice (already
///     baked into LND's response per its routing logic).
///   - node_features and channel_features → empty (LDK accepts known-good routes
///     with empty features when routes come from a trusted source like our LSP)
///   - maybe_announced_channel → true (LSP's routes go through public channels;
///     LSP would not return private channels unless via blinded paths which
///     we don't yet handle)
fn parse_lnd_route_response(json: &str, final_cltv_delta: u32) -> LijResult<Route> {
    use bitcoin::secp256k1::PublicKey;

    let parsed: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| LijError::Payment(format!("LND response parse: {:?}", e)))?;

    // v218 (S36, 6e payer-visible A1 refusal — DP-confirmed, additive on the
    // ALREADY-FAILING path only): when the adapter refused route synthesis
    // (hint-faithful A1: stale jit-pinned hint), it labels the routeless
    // response with lijox_refusal.code. Surface the token so the page can
    // speak one honest sentence. Successful sends (routes present) never
    // reach these lines; failure timing is unchanged, only the STRING gains
    // meaning. Absent label (older adapter) = the original errors verbatim.
    let refusal_code: Option<String> = parsed.get("lijox_refusal")
        .and_then(|r| r.get("code"))
        .and_then(|c| c.as_str())
        .map(|c| c.to_string());

    let routes = parsed.get("routes").and_then(|v| v.as_array())
        .ok_or_else(|| match &refusal_code {
            Some(code) => LijError::Payment(format!("lsp_refusal:{}", code)),
            None => LijError::Payment("No 'routes' in LND response".into()),
        })?;

    if routes.is_empty() {
        return Err(match refusal_code {
            Some(code) => LijError::Payment(format!("lsp_refusal:{}", code)),
            None => LijError::Payment("LND returned no routes".into()),
        });
    }

    let lnd_route = &routes[0];
    let hops_json = lnd_route.get("hops").and_then(|v| v.as_array())
        .ok_or_else(|| LijError::Payment("No 'hops' in route".into()))?;

    if hops_json.is_empty() {
        return Err(LijError::Payment("LND route has no hops".into()));
    }

    // First pass: collect hop expiry block heights and other fields.
    //
    // Note on amt_to_forward_msat (added in 3.8.g):
    // LND returns this per hop = the amount arriving at that hop. For the
    // LAST hop in the route, this equals the delivery amount to the
    // destination, which LDK requires as the last hop's fee_msat
    // (LDK convention: last-hop fee_msat = full path value, not a fee).
    struct HopRaw {
        pubkey: PublicKey,
        short_channel_id: u64,
        fee_msat: u64,
        amt_to_forward_msat: u64,
        expiry: u32,
    }

    let mut raws: Vec<HopRaw> = Vec::with_capacity(hops_json.len());
    for hop in hops_json {
        let pubkey_hex = hop.get("pub_key").and_then(|v| v.as_str())
            .ok_or_else(|| LijError::Payment("Hop missing pub_key".into()))?;
        let pubkey_bytes = hex::decode(pubkey_hex)
            .map_err(|e| LijError::Payment(format!("pub_key hex: {:?}", e)))?;
        let pubkey = PublicKey::from_slice(&pubkey_bytes)
            .map_err(|e| LijError::Payment(format!("PublicKey parse: {:?}", e)))?;

        let chan_id_str = hop.get("chan_id").and_then(|v| v.as_str())
            .ok_or_else(|| LijError::Payment("Hop missing chan_id".into()))?;
        let short_channel_id: u64 = chan_id_str.parse()
            .map_err(|e| LijError::Payment(format!("chan_id parse: {:?}", e)))?;

        // LND returns msat fields as strings sometimes, sometimes numbers
        let fee_msat = parse_lnd_msat(hop.get("fee_msat"))?;
        let amt_to_forward_msat = parse_lnd_msat(hop.get("amt_to_forward_msat"))?;

        let expiry = hop.get("expiry").and_then(|v| v.as_u64())
            .ok_or_else(|| LijError::Payment("Hop missing expiry".into()))? as u32;

        raws.push(HopRaw { pubkey, short_channel_id, fee_msat, amt_to_forward_msat, expiry });
    }

    // Second pass: compute cltv_expiry_delta from successive expiries.
    // For hop i (0-indexed): delta = expiry[i-1] - expiry[i] for i > 0
    // For hop 0: delta = total_time_lock - expiry[0]
    // Actually, LDK's convention: cltv_expiry_delta on hop N is the delta
    // *added* by that hop. So delta[0] = our_block_height + delta_to_hop_1, etc.
    //
    // Simpler approach: LND's `total_time_lock` is the topmost CLTV; each hop's
    // `expiry` is the CLTV for that hop's outgoing HTLC. So:
    //   hop[0]'s outgoing expiry = total_time_lock - hop[0]'s cltv_expiry_delta
    // Working backward:
    //   hop[N-1].cltv_expiry_delta = invoice's min_final_cltv_expiry (we don't
    //     have direct access here; LND has already accounted for it)
    //   hop[i].cltv_expiry_delta = hop[i].expiry - hop[i+1].expiry
    //                              for i < N-1
    //
    // For the last hop, delta is what's left between the last hop's expiry
    // and the destination. LND encodes this implicitly.
    // We approximate: last hop delta = expiry[N-1] - expiry[N-1] would be 0,
    // which is wrong. Use a sane default of 40 (LDK default min_final_cltv).
    let total_time_lock = lnd_route.get("total_time_lock").and_then(|v| v.as_u64())
        .ok_or_else(|| LijError::Payment("Route missing total_time_lock".into()))? as u32;

    let mut hops: Vec<RouteHop> = Vec::with_capacity(raws.len());
    for (i, raw) in raws.iter().enumerate() {
        let cltv_expiry_delta = if i == raws.len() - 1 {
            // Last hop: use the invoice's min_final_cltv_expiry_delta.
            // This is what the destination requires us to lock for, encoded
            // in the BOLT11 invoice itself (per BOLT 11 spec, default 18 if
            // not specified). Using the invoice's value is correct for
            // any-length route (1 hop or 8+ hops) since this represents the
            // destination's requirement, not a routing hop's.
            // v279 (S49, the address send from an LSP-2 wallet — six invoices refused
            // 0x400f at LiJ-Node): this rule must come FIRST. A one-hop route from
            // the LSP (the LSP is the destination's direct peer) is also hop 0, and
            // the first-hop rule below used to win, handing the destination the
            // LSP's forwarding delta (80) where its invoice asked 144.
            final_cltv_delta
        } else if i == 0 {
            // First hop: delta is total - first hop's expiry
            total_time_lock.saturating_sub(raw.expiry)
        } else {
            // Middle hops: delta is previous - current
            raws[i - 1].expiry.saturating_sub(raw.expiry)
        };

        // 3.8.g: LDK convention for RouteHop.fee_msat differs for the last hop:
        //   - Non-last hops: fee taken BY this hop for forwarding to the next
        //     (= LND's fee_msat field, what this node keeps).
        //   - Last hop: the FULL VALUE delivered to the destination. LND's
        //     fee_msat for the last hop is 0 (destinations don't charge), but
        //     LDK uses this field as the delivery amount. Use LND's
        //     amt_to_forward_msat for the last hop — that's the amount
        //     arriving at (= delivered to) the destination.
        let ldk_fee_msat = if i == raws.len() - 1 {
            raw.amt_to_forward_msat
        } else {
            raw.fee_msat
        };

        hops.push(RouteHop {
            pubkey: raw.pubkey,
            node_features: NodeFeatures::empty(),
            short_channel_id: raw.short_channel_id,
            channel_features: ChannelFeatures::empty(),
            fee_msat: ldk_fee_msat,
            cltv_expiry_delta,
            maybe_announced_channel: true,
        });
    }

    let path = Path {
        hops,
        blinded_tail: None,
    };

    Ok(Route {
        paths: vec![path],
        route_params: None,
    })
}

/// LND returns msat fields sometimes as numbers, sometimes as strings.
/// Handle both.
fn parse_lnd_msat(v: Option<&serde_json::Value>) -> LijResult<u64> {
    let val = v.ok_or_else(|| LijError::Payment("Missing msat field".into()))?;
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    if let Some(s) = val.as_str() {
        return s.parse::<u64>()
            .map_err(|e| LijError::Payment(format!("msat parse: {:?}", e)));
    }
    Err(LijError::Payment("msat field has unexpected type".into()))
}

// ── BOLT 12 Step 1 (prepared): the request's calls on a real node ─────────────────────────────────────────────────
#[cfg(test)]
mod offer_step1_tests {
    use super::*;
    use crate::storage::native_storage::MemoryStorage;
    use lightning::offers::offer::OfferBuilder;

    fn cfg() -> WalletConfig {
        WalletConfig { network: "bitcoin".into(), worker_url: "http://localhost".into(), backup_auth_token: "".into(),
            esplora_url: "http://localhost".into(), preferred_lsp_pubkey: None, route_pref: None, worker_reach: None }
    }
    /// A node. (To v407 it was started with the BOLT 12 switch as given; v408 took the switch out.)
    async fn node() -> LijNode {
        let (root_key, _) = RootKey::generate(Network::Bitcoin).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        LijNode::new(root_key, cfg(), storage).await.unwrap()
    }
    fn pk(b: u8) -> bitcoin::secp256k1::PublicKey {
        bitcoin::secp256k1::PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &bitcoin::secp256k1::SecretKey::from_slice(&[b; 32]).unwrap())
    }
    fn offer(amount_msat: Option<u64>) -> String {
        let b = OfferBuilder::new(pk(9)).description("coffee".into());
        match amount_msat { Some(a) => b.amount_msats(a), None => b }.build().unwrap().to_string()
    }
    fn refusal(r: LijResult<String>) -> String { r.unwrap_err().to_string() }

    #[tokio::test]
    async fn v408_without_a_switch_an_offer_is_read_and_a_wallet_with_no_channel_is_told_so() {
        let node = node().await;
        let facts: serde_json::Value = serde_json::from_str(&node.offer_facts_json(&offer(Some(21_000)))).unwrap();
        assert_eq!((facts["payable"].as_bool(), facts["amount_msat"].as_u64(), facts["description"].as_str()), (Some(true), Some(21_000), Some("coffee")));
        let said = refusal(node.offer_ask(&offer(Some(21_000)), 0, 0, ""));
        assert!(!said.contains("BOLT12_TEST_OFF"), "the switch's refusal is gone: {said}");
        assert!(said.contains("no_channel"), "a wallet with no channel yet cannot pay an offer and is told so: {said}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&node.offer_facts_json("lnbc1notanoffer")).unwrap()["why_not"], "not_an_offer");
    }

    #[tokio::test]
    async fn the_offers_first_node_is_held_against_what_the_provider_says_of_its_peers() {
        let node = node().await;
        let _turn = crate::offers_stage0::PROVIDER_PEERS_TURN.lock().unwrap_or_else(|e| e.into_inner());
        crate::offers_stage0::forget_provider_peers();
        let text = offer(Some(21_000));   // no route of its own: the node to reach is its signing key, pk(9)
        let first = pk(9).to_string();
        // the provider has said nothing (an adapter before 0.149.0)
        let v: serde_json::Value = serde_json::from_str(&node.offer_reach_json(&text, None)).unwrap();
        assert_eq!((v["payable"].as_bool(), v["known"].as_bool(), v["reached"].as_bool()), (Some(true), Some(false), Some(false)));
        assert_eq!(v["first_nodes"][0].as_str(), Some(first.as_str()));
        assert_eq!(v["connect_to"].as_str(), Some(first.as_str()));
        // the provider is connected to other nodes only: the first node is the one to connect to
        let others = serde_json::json!({ "peers": [{ "node": pk(31).to_string(), "channel": true }] }).to_string();
        let v: serde_json::Value = serde_json::from_str(&node.offer_reach_json(&text, Some(&others))).unwrap();
        assert_eq!((v["known"].as_bool(), v["reached"].as_bool(), v["connect_to"].as_str()), (Some(true), Some(false), Some(first.as_str())));
        // the provider is connected to it: reached, nothing to connect to — and kept for the next look
        let with_it = serde_json::json!({ "peers": [{ "node": pk(31).to_string(), "channel": true }, { "node": first, "channel": false }] }).to_string();
        let v: serde_json::Value = serde_json::from_str(&node.offer_reach_json(&text, Some(&with_it))).unwrap();
        assert_eq!((v["reached"].as_bool(), v["reached_node"].as_str(), v["connect_to"].is_null()), (Some(true), Some(first.as_str()), true));
        let v: serde_json::Value = serde_json::from_str(&node.offer_reach_json(&text, None)).unwrap();
        assert_eq!((v["known"].as_bool(), v["reached"].as_bool()), (Some(true), Some(true)), "read from what was kept");
        // what is no offer names no node
        let v: serde_json::Value = serde_json::from_str(&node.offer_reach_json("lnbc1notanoffer", None)).unwrap();
        assert_eq!((v["payable"].as_bool(), v["reached"].as_bool(), v["connect_to"].is_null()), (Some(false), Some(false), true));
        crate::offers_stage0::forget_provider_peers();
    }

    #[tokio::test]
    async fn each_thing_in_the_way_of_an_ask_is_named_and_nothing_is_sent() {
        let node = node().await;
        let before = crate::offers::asks().len();
        assert!(refusal(node.offer_ask("lnbc1notanoffer", 0, 0, "")).contains("offer:not_an_offer"));
        assert!(refusal(node.offer_ask(&offer(None), 0, 0, "")).contains("offer:needs_amount"));
        assert!(refusal(node.offer_ask(&offer(Some(21_000)), 22_000, 0, "")).contains("offer:amount_is_fixed"));
        let expired = OfferBuilder::new(pk(9)).amount_msats(1_000).absolute_expiry(std::time::Duration::from_secs(1_000)).build().unwrap().to_string();
        assert!(refusal(node.offer_ask(&expired, 0, 0, "")).contains("offer:expired"));
        let testnet = OfferBuilder::new(pk(9)).amount_msats(1_000).chain(Network::Testnet).build().unwrap().to_string();
        assert!(refusal(node.offer_ask(&testnet, 0, 0, "")).contains("offer:other_network"));
        // a good offer, and a wallet with no channel: said as that, before any request is made
        assert!(refusal(node.offer_ask(&offer(Some(21_000)), 0, 0, "")).contains("offer:no_channel"));
        assert!(refusal(node.offer_ask(&offer(None), 5_000, 0, "")).contains("offer:no_channel"));
        // quantity: an offer that takes one only, one that asks how many, one with a most; and a note
        use lightning::offers::offer::Quantity;
        assert!(refusal(node.offer_ask(&offer(Some(21_000)), 0, 2, "")).contains("offer:takes_one_only"));
        assert!(refusal(node.offer_ask(&offer(Some(21_000)), 0, 1, "one is one")).contains("offer:no_channel"), "a quantity of one for an offer that takes one is no quantity");
        let any = OfferBuilder::new(pk(9)).amount_msats(1_000).supported_quantity(Quantity::Unbounded).build().unwrap().to_string();
        assert!(refusal(node.offer_ask(&any, 0, 0, "")).contains("offer:needs_quantity"));
        assert!(refusal(node.offer_ask(&any, 0, 3, "three, please")).contains("offer:no_channel"), "three of them: read and accepted up to the channel");
        assert!(refusal(node.offer_ask(&any, 0, u64::MAX, "")).contains("offer:amount_above_maximum"), "an amount that does not fit a number is refused, not wrapped");
        let some = OfferBuilder::new(pk(9)).amount_msats(1_000).supported_quantity(Quantity::Bounded(std::num::NonZeroU64::new(12).unwrap())).build().unwrap().to_string();
        assert!(refusal(node.offer_ask(&some, 0, 13, "")).contains("offer:quantity_above_most"));
        assert!(refusal(node.offer_ask(&some, 0, 12, "")).contains("offer:no_channel"));
        assert_eq!(crate::offers::asks().len(), before, "no request was kept");
        assert!(node.channel_manager.as_ref().unwrap().list_recent_payments().is_empty(), "and the library holds none");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&node.offer_state_json(&"ab".repeat(32))).unwrap()["state"], "unknown");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&node.offer_state_json("not hex")).unwrap()["state"], "unknown");
    }
}

// ── v406: the sweeper is asked ─────────────────────────────────────────────────────────────────────────────────────
// The field case of 2026-12-07 (crate::sweeper::ask_sweep has the account): two outputs of this wallet's own close
// transactions (here 40,000 and 20,000 sats), both past their waiting time, held by the sweeper as "pending_broadcast" for 6
// and 7 days; the sweeper at the newest block; nothing in the broadcaster. These tests run the REAL sweeper of a real
// node (its keys, its storage, its broadcaster, its fee estimator) from "the output is handed over" to "the
// transaction is in the broadcaster's hands", through the node's own background tick.
#[cfg(test)]
mod v406_sweep_tests {
    use super::*;
    use crate::storage::native_storage::MemoryStorage;
    use bitcoin::hashes::Hash;
    use lightning::chain::transaction::OutPoint;
    use lightning::chain::Confirm;
    use lightning::ln::channel_keys::{DelayedPaymentKey, RevocationKey};
    use lightning::sign::{DelayedPaymentOutputDescriptor, SpendableOutputDescriptor as SOD};
    use lightning::util::sweep::OutputSpendStatus as St;

    const CSV: u16 = 144;
    const TIP: u32 = 979_245;

    fn cfg() -> WalletConfig {
        WalletConfig { network: "regtest".into(), worker_url: "http://localhost".into(), backup_auth_token: "".into(),
            esplora_url: "http://localhost".into(), preferred_lsp_pubkey: None, route_pref: None, worker_reach: None }
    }
    async fn node() -> LijNode {
        let (root_key, _) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        LijNode::new(root_key, cfg(), storage).await.unwrap()
    }
    /// An output of this wallet's own close transaction, as the library makes it: the script that pays, after CSV
    /// blocks, the channel's delayed key — made here from THIS node's own key for the channel, so the sweeper's
    /// signature is checked against it by the library (`sign_dynamic_p2wsh_input` refuses any other script).
    fn own_close_output(node: &LijNode, n: u8, sats: u64) -> SOD {
        use lightning::sign::ChannelSigner;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let pk = |b: u8| bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &bitcoin::secp256k1::SecretKey::from_slice(&[b; 32]).unwrap());
        let channel_keys_id = [n; 32];
        let per_commitment_point = pk(n + 1);
        let revocation_pubkey = RevocationKey(pk(n + 2));
        let basepoint = node.keys_manager.derive_channel_keys(&channel_keys_id).pubkeys(&secp).delayed_payment_basepoint;
        let delayed_key = DelayedPaymentKey::from_basepoint(&secp, &basepoint, &per_commitment_point);
        let script = lightning::ln::chan_utils::get_revokeable_redeemscript(&revocation_pubkey, CSV, &delayed_key);
        SOD::DelayedPaymentOutput(DelayedPaymentOutputDescriptor {
            outpoint: OutPoint { txid: bitcoin::Txid::from_byte_array([n; 32]), index: 0 },
            per_commitment_point,
            to_self_delay: CSV,
            output: bitcoin::TxOut { value: bitcoin::Amount::from_sat(sats), script_pubkey: script.to_p2wsh() },
            revocation_pubkey,
            channel_keys_id,
            channel_value_satoshis: 100_000,
            channel_transaction_parameters: None,
        })
    }
    fn block(node: &LijNode, height: u32) {
        // the header the engine's own reconcile makes (reconcile_sweeper_confirmations): the sweeper reads its hash only
        let header = Header { version: BlockVersion::TWO, prev_blockhash: BlockHash::all_zeros(), merkle_root: TxMerkleNode::from_byte_array([height as u8; 32]),
            time: height, bits: CompactTarget::from_consensus(0x207fffff), nonce: 0 };
        node.output_sweeper_as_confirm().unwrap().best_block_updated(&header, height);
    }
    fn statuses(node: &LijNode) -> Vec<&'static str> {
        node.output_sweeper().unwrap().tracked_spendable_outputs().iter().map(|o| match o.status {
            St::PendingInitialBroadcast { .. } => "pending_broadcast",
            St::PendingFirstConfirmation { .. } => "sweeping",
            St::PendingThresholdConfirmations { .. } => "confirming",
        }).collect()
    }
    fn sent(node: &LijNode, n: u8) -> Option<bitcoin::Transaction> {
        node.broadcaster.recent_spending(&bitcoin::Txid::from_byte_array([n; 32]).to_string(), 0)
            .map(|raw| bitcoin::consensus::encode::deserialize::<bitcoin::Transaction>(&raw).unwrap())
    }
    fn track(node: &LijNode, outs: Vec<SOD>) {
        node.output_sweeper().unwrap().track_spendable_outputs(outs, Some(lightning::ln::types::ChannelId([7; 32])), true, None).unwrap();
    }

    #[test]
    fn the_engine_asks_every_30_ticks_and_not_at_the_first() {
        assert!(!crate::sweeper::sweep_ask_due(0) && !crate::sweeper::sweep_ask_due(1) && !crate::sweeper::sweep_ask_due(29));
        assert!(crate::sweeper::sweep_ask_due(30) && !crate::sweeper::sweep_ask_due(31) && crate::sweeper::sweep_ask_due(60) && crate::sweeper::sweep_ask_due(3600));
        assert_eq!((1..=3600u64).filter(|t| crate::sweeper::sweep_ask_due(*t)).count(), 120, "120 asks an hour");
    }

    /// THE FAULT, as the library is: an output handed to the sweeper and any number of new blocks send nothing.
    #[tokio::test]
    async fn the_librarys_sweeper_sends_nothing_on_a_new_block_or_on_tracking() {
        let node = node().await;
        track(&node, vec![own_close_output(&node, 0x21, 40_000), own_close_output(&node, 0x41, 20_000)]);
        assert_eq!(statuses(&node), vec!["pending_broadcast", "pending_broadcast"]);
        for h in TIP..TIP + 5 { block(&node, h); }
        assert_eq!(node.output_sweeper().unwrap().current_best_block().height, TIP + 4, "the sweeper is at the newest block");
        assert_eq!(statuses(&node), vec!["pending_broadcast", "pending_broadcast"], "the field report's state: at the newest block, still pending");
        assert_eq!(node.broadcaster.queue_depth(), 0, "and nothing in the broadcaster");
        assert!(sent(&node, 0x21).is_none() && sent(&node, 0x41).is_none());
    }

    /// THE REPAIR, through the node's own background tick: at the 30th tick ONE transaction that spends both outputs
    /// is in the broadcaster's hands; each input carries its waiting time; it pays one output to this wallet.
    #[tokio::test]
    async fn the_background_tick_sends_the_field_cases_two_outputs_in_one_transaction() {
        let node = node().await;
        track(&node, vec![own_close_output(&node, 0x21, 40_000), own_close_output(&node, 0x41, 20_000)]);
        block(&node, TIP);
        for t in 1..30u64 { node.background_tick(t).unwrap(); }
        assert_eq!(node.broadcaster.queue_depth(), 0, "no ask before the 30th tick");
        assert_eq!(statuses(&node), vec!["pending_broadcast", "pending_broadcast"]);

        node.background_tick(30).unwrap();
        assert_eq!(node.broadcaster.queue_depth(), 1, "ONE transaction");
        assert_eq!(statuses(&node), vec!["sweeping", "sweeping"], "both outputs: sent, waiting for a block");
        let tx = sent(&node, 0x21).expect("a transaction that spends the first output");
        assert_eq!(sent(&node, 0x41).expect("and the second").compute_txid(), tx.compute_txid(), "the same transaction");
        assert_eq!(tx.input.len(), 2);
        assert!(tx.input.iter().all(|i| i.sequence.0 == CSV as u32 && !i.witness.is_empty()), "each input signed, with its waiting time");
        assert_eq!(tx.lock_time.to_consensus_u32(), TIP, "valid from the block the sweeper stands at");
        assert_eq!(tx.output.len(), 1, "one output");
        let paid = tx.output[0].value.to_sat();
        assert!(paid < 60_000 && paid > 60_000 - 5_000, "the two amounts less the transaction's fee: {paid}");
        assert!(tx.output[0].script_pubkey.is_p2wpkh(), "to an on-chain address of this wallet");
    }

    /// v407: the transaction the sweeper really makes meets the watcher's rule for "this wallet's sweep" — it pays
    /// an address of the wallet's on-chain balance (m/84), at an index the watcher's table reaches.
    #[tokio::test]
    async fn v407_the_sweepers_own_transaction_pays_an_address_the_watchers_rule_knows() {
        let node = node().await;
        track(&node, vec![own_close_output(&node, 0x21, 40_000)]);
        block(&node, TIP);
        node.background_tick(30).unwrap();
        let tx = sent(&node, 0x21).expect("the sweep");
        let paid_to = hex::encode(tx.output[0].script_pubkey.as_bytes());
        let counter = node.signer_provider.peek_counter().unwrap();
        assert!(crate::closed_channel_watcher::is_onchain_script_for(&node.root_key, Network::Regtest, counter, &paid_to),
            "the sweep's output is an on-chain address of this wallet within the table (counter {counter})");
        assert!(!crate::closed_channel_watcher::is_onchain_script_for(&node.root_key, Network::Regtest, counter, &hex::encode(tx.output[0].script_pubkey.as_bytes()).replace("0014", "0015")), "and not any script");
    }

    /// The library's own limits hold under the engine's asking: one send per output per block; again at the next
    /// block while unconfirmed; nothing more once the sweep is confirmed.
    #[tokio::test]
    async fn one_send_per_block_and_none_after_the_sweep_is_confirmed() {
        let node = node().await;
        track(&node, vec![own_close_output(&node, 0x21, 40_000)]);
        block(&node, TIP);
        node.background_tick(30).unwrap();
        assert_eq!(node.broadcaster.queue_depth(), 1);
        let first = sent(&node, 0x21).unwrap();
        node.background_tick(60).unwrap();
        node.background_tick(90).unwrap();
        assert_eq!(node.broadcaster.queue_depth(), 1, "the same block: asked twice more, nothing more sent");

        block(&node, TIP + 1);
        node.background_tick(120).unwrap();
        assert_eq!(node.broadcaster.queue_depth(), 2, "a new block and still unconfirmed: sent again (the library's rule since before 0.2)");
        let second = sent(&node, 0x21).unwrap();
        assert_eq!(second.lock_time.to_consensus_u32(), TIP + 1);
        assert_eq!(second.input[0].previous_output, first.input[0].previous_output, "the same output");

        // the on-chain sync hands the confirmed sweep to the sweeper (reconcile_sweeper_confirmations, v102)
        assert_eq!(node.sweeper_pending_first_count(), 1);
        assert_eq!(node.reconcile_sweeper_confirmations(&[(TIP + 2, first.clone())]), 1);
        assert_eq!(statuses(&node), vec!["confirming"]);
        assert_eq!(node.sweeper_pending_first_count(), 0);
        block(&node, TIP + 3);
        node.background_tick(150).unwrap();
        assert_eq!(node.broadcaster.queue_depth(), 2, "confirmed: nothing more is sent");
    }

    /// A wallet with nothing to sweep — every wallet but the few with such a close: the ask does nothing at all.
    #[tokio::test]
    async fn with_nothing_to_sweep_the_ask_does_nothing() {
        let node = node().await;
        block(&node, TIP);
        assert!(node.sweep_due_outputs(), "the library ran to its end");
        for t in 1..=120u64 { node.background_tick(t).unwrap(); }
        assert_eq!(node.broadcaster.queue_depth(), 0);
        assert!(node.output_sweeper().unwrap().tracked_spendable_outputs().is_empty());
    }

    /// An output the wallet does not sweep (a cooperative close's own-address output, kept by a wallet from before
    /// v128) stays out of the spend and does not stop the others (the library copy's v150 change).
    #[tokio::test]
    async fn an_old_own_address_output_in_the_list_does_not_stop_the_sweep() {
        let node = node().await;
        let own_address = SOD::StaticOutput {
            outpoint: OutPoint { txid: bitcoin::Txid::from_byte_array([0x61; 32]), index: 0 },
            output: bitcoin::TxOut { value: bitcoin::Amount::from_sat(50_000), script_pubkey: bitcoin::ScriptBuf::new() },
            channel_keys_id: None,
        };
        node.output_sweeper().unwrap().track_spendable_outputs(vec![own_address, own_close_output(&node, 0x21, 40_000)], None, false, None).unwrap();
        block(&node, TIP);
        node.background_tick(30).unwrap();
        assert_eq!(node.broadcaster.queue_depth(), 1);
        let tx = sent(&node, 0x21).unwrap();
        assert_eq!(tx.input.len(), 1, "only the output that needs a sweep");
        assert_eq!(statuses(&node), vec!["pending_broadcast", "sweeping"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::native_storage::MemoryStorage;

    // v279 (S49): the last hop of an LSP route carries the INVOICE's final CLTV delta — also when the
    // LSP's route is a single hop (the LSP is the destination's direct peer). The night of the six
    // refused address invoices: LND answered 0x400f because the sender locked 80 blocks (the LSP's
    // forwarding delta, the old first-hop rule) where the hold invoice asked 144.
    #[test]
    fn lsp_route_last_hop_takes_the_invoice_final_cltv_even_when_it_is_the_only_hop() {
        let pk = "03201938e37213f38e308c45ec7f3a32b9d45d33203bb850c9a41782389d086b0c";
        let one_hop = format!(r#"{{"routes":[{{"total_time_lock":968437,"hops":[{{"pub_key":"{}","chan_id":"1052673532083765249","amt_to_forward_msat":"192000","fee_msat":"0","expiry":968357}}]}}]}}"#, pk);
        let r = parse_lnd_route_response(&one_hop, 144).expect("one-hop route parses");
        let hops = &r.paths[0].hops;
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].cltv_expiry_delta, 144, "the only hop is the last hop: the invoice's 144, not total-expiry (80)");
        assert_eq!(hops[0].fee_msat, 192000, "the last hop's fee_msat is the delivered amount");
        let pk2 = "027b77441f32d88262be976d8009791bcdb1741d2d9f37dc91c6bc13ab7de812af";
        let two_hops = format!(r#"{{"routes":[{{"total_time_lock":968517,"hops":[{{"pub_key":"{}","chan_id":"1054420655941222401","amt_to_forward_msat":"192192","fee_msat":"192","expiry":968437}},{{"pub_key":"{}","chan_id":"1052673532083765249","amt_to_forward_msat":"192000","fee_msat":"0","expiry":968357}}]}}]}}"#, pk2, pk);
        let r2 = parse_lnd_route_response(&two_hops, 144).expect("two-hop route parses");
        let h2 = &r2.paths[0].hops;
        assert_eq!(h2.len(), 2);
        assert_eq!(h2[0].cltv_expiry_delta, 80, "the first hop's delta is total - its expiry");
        assert_eq!(h2[1].cltv_expiry_delta, 144, "the last hop: the invoice's final delta");
        assert_eq!(h2[0].fee_msat, 192);
        assert_eq!(h2[1].fee_msat, 192000);
    }

    #[test]
    fn test_parse_network() {
        assert!(matches!(parse_network("bitcoin"), Ok(Network::Bitcoin)));
        assert!(matches!(parse_network("testnet"), Ok(Network::Testnet)));
        assert!(parse_network("invalid").is_err());
    }

    fn test_config() -> WalletConfig {
        WalletConfig {
            network: "regtest".into(),
            worker_url: "http://localhost".into(),
            backup_auth_token: "".into(),
            esplora_url: "http://localhost".into(),
            preferred_lsp_pubkey: None,
            route_pref: None, worker_reach: None,   // v349
        }
    }

    // ── v411, BOLT 12 Step 2b: the provider's own plain payment on one of this wallet's entries ──────────────────
    /// v414: the payer's note of a payment on this wallet's static invoice, through the node's own storage: kept for
    /// the row (what the page reads by the payment's hash), an entry's tag is not kept, and a record is not replaced.
    #[tokio::test]
    async fn v414_a_payers_note_is_kept_for_the_row_after_the_payment_was_taken() {
        let (root_key, _) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        let h = "ab".repeat(32);
        assert_eq!(node.offer_recv_paid_json(&h), "", "nothing is known of the payment");
        node.offer_recv_keep_payer_note(&h, 21_000, None);
        node.offer_recv_keep_payer_note(&h, 21_000, Some(&crate::offers_recv::entry_tag(4)));
        assert_eq!(node.offer_recv_paid_json(&h), "", "no note, or an entry's tag: nothing is written");
        node.offer_recv_keep_payer_note(&h, 21_000, Some("thank you for the eggs"));
        let paid: serde_json::Value = serde_json::from_str(&node.offer_recv_paid_json(&h)).unwrap();
        assert_eq!((paid["amount_msat"].as_u64(), paid["note"].as_str(), paid["jit_fee_msat"].as_u64()), (Some(21_000), Some("thank you for the eggs"), Some(0)));
        node.offer_recv_keep_payer_note(&h, 1, Some("another text"));
        let again: serde_json::Value = serde_json::from_str(&node.offer_recv_paid_json(&h)).unwrap();
        assert_eq!(again, paid, "the record stands");
        assert!(crate::offers_recv::load(&node.offer_recv_storage()).unwrap().waiting.is_empty(), "nothing is made to wait by it");
    }

    /// What the engine does around the claim, with a real node and no network: the hash of a plain payment is found
    /// among the wallet's last 512 entry numbers; the payment waits; the amount check takes the opening fee into
    /// account within the wallet user's limit; a payment noted without its entry's number reads the number from the
    /// helper's record, and the secret derived for it must give the payment's hash. (The payment itself — the
    /// library handing it over with the entry's payment address value — is the library copy's lij_offer_jit_tests.rs.)
    #[tokio::test]
    async fn v411_a_plain_payment_on_an_entrys_hash_is_found_waits_and_is_taken_less_its_opening_fee() {
        use bitcoin::hashes::{sha256, Hash};
        let (root_key, mnemonic) = RootKey::generate(Network::Regtest).unwrap();
        let again = RootKey::from_mnemonic(&mnemonic, Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        node.set_sync_state(SyncState::Ready);
        let _ = node.create_invoice(Some(1_000), "test", 3600);   // a channel manager exists
        let hash_of = |n: u64| hex::encode(sha256::Hash::hash(&again.offer_preimage(n)).to_byte_array());
        let body = |h: &str, amount: u64, fee: u64, index: Option<u64>| {
            let mut r = serde_json::json!({ "hash": h, "amount_msat": amount, "payer_note": "two flat whites", "at": 5 });
            if fee > 0 { r["jit_fee_msat"] = fee.into(); }
            if let Some(i) = index { r["index"] = i.into(); }
            serde_json::json!({ "ok": true, "issued": [r] }).to_string()
        };
        let took = |h: &str, b: &str| -> serde_json::Value { serde_json::from_str(&node.offer_recv_take(h, b).unwrap()).unwrap() };
        let st = node.offer_recv_storage();

        // a wallet that never made a code and has no provider in use: nothing is derived, the hash is nobody's
        assert_eq!(node.offer_recv_plain_search(&hash_of(1_796_800_007)), None);
        // the state's new fields for such a wallet
        let state: serde_json::Value = serde_json::from_str(&node.offer_recv_state_json()).unwrap();
        assert_eq!((state["jit"].as_bool(), state["jit_on"].as_bool(), state["fee_limit_sats"].as_u64(), state["has_channel"].as_bool(), state["lacks_only_a_channel"].as_bool()), (Some(false), Some(true), Some(10_000), Some(false), Some(false)));

        // the wallet has handed entries up to number 1,796,800,029
        let mut s = crate::offers_recv::load(&st).unwrap();
        s.next_index = 1_796_800_030; s.jit = true;
        crate::offers_recv::save(&st, &s).unwrap();
        assert_eq!(node.offer_recv_plain_search(&hash_of(1_796_800_007)), Some(Some(1_796_800_007)), "found by derivation");
        assert_eq!(node.offer_recv_plain_search(&hash_of(1_796_800_029)), Some(Some(1_796_800_029)), "the newest");
        assert_eq!(node.offer_recv_plain_search(&hash_of(1_796_800_030 - crate::offers_recv::SEARCH_LAST)), Some(Some(1_796_800_030 - crate::offers_recv::SEARCH_LAST)), "the oldest of the last 512");
        assert_eq!(node.offer_recv_plain_search(&hash_of(1_796_800_030 - crate::offers_recv::SEARCH_LAST - 1)), None, "one before them is not looked at");
        assert_eq!(node.offer_recv_plain_search(&hash_of(1_796_800_030)), None, "a number not handed yet");
        assert_eq!(node.offer_recv_plain_search(&"ab".repeat(32)), None, "a hash that is no entry's");
        assert_eq!(node.offer_recv_plain_search("not a hash"), None);

        // 1. an invoice for 50,000 sats, an opening fee of 1,000: 49,000 arrive, wait, and are taken
        let h = hash_of(1_796_800_007);
        node.offer_recv_note_waiting_plain(&h, 49_000_000, Some(1_796_800_007));
        let w: serde_json::Value = serde_json::from_str(&node.offer_recv_waiting_json()).unwrap();
        assert_eq!((w[0]["hash"].as_str(), w[0]["amount_msat"].as_u64(), w[0]["index"].as_u64()), (Some(h.as_str()), Some(49_000_000), Some(1_796_800_007)));
        assert!(crate::offers_recv::load(&st).unwrap().waiting[&h].plain);
        assert_eq!(took(&h, "")["ask_again"], true, "the helper's record could not be read: asked again");
        assert_eq!(took(&h, &body(&h, 50_000_000, 1_000_000, Some(1_796_800_007)))["taken"], true);
        let paid: serde_json::Value = serde_json::from_str(&node.offer_recv_paid_json(&h)).unwrap();
        assert_eq!((paid["amount_msat"].as_u64(), paid["jit_fee_msat"].as_u64(), paid["note"].as_str()), (Some(50_000_000), Some(1_000_000), Some("two flat whites")), "what the row in RECENT reads: the invoice's amount, the fee that came out of it, the payer's note");
        assert!(crate::offers_recv::load(&st).unwrap().waiting.is_empty());

        // 2. one msat short of the invoice less its fee: sent back
        let h = hash_of(1_796_800_008);
        node.offer_recv_note_waiting_plain(&h, 48_999_999, Some(1_796_800_008));
        let out = took(&h, &body(&h, 50_000_000, 1_000_000, None));
        assert_eq!((out["sent_back"].as_bool(), out["why"].as_str()), (Some(true), Some("less than the invoice's amount arrived")));
        assert_eq!(node.offer_recv_paid_json(&h), "");

        // 3. a fee above the wallet user's limit: sent back. The limit set to 2,500 sats; then a fee within it is taken
        let stj: serde_json::Value = serde_json::from_str(&node.offer_recv_set_jit(true, 2_500).unwrap()).unwrap();
        assert_eq!((stj["jit_on"].as_bool(), stj["fee_limit_sats"].as_u64()), (Some(true), Some(2_500)));
        assert_eq!(node.offer_recv_settings_json(), r#"{"fee_limit_msat":2500000,"jit_on":true}"#);
        let h = hash_of(1_796_800_009);
        node.offer_recv_note_waiting_plain(&h, 47_000_000, Some(1_796_800_009));
        assert_eq!(took(&h, &body(&h, 50_000_000, 3_000_000, None))["why"], "the opening fee is above this wallet's limit");
        let h = hash_of(1_796_800_010);
        node.offer_recv_note_waiting_plain(&h, 47_500_000, Some(1_796_800_010));
        assert_eq!(took(&h, &body(&h, 50_000_000, 2_500_000, None))["taken"], true, "a fee at the limit");

        // 4. the switch Off: a record that states a fee is refused; a payment over the wallet's own route is not touched by it
        node.offer_recv_set_jit(false, 0).unwrap();
        assert_eq!(node.offer_recv_settings_json(), r#"{"fee_limit_msat":2500000,"jit_on":false}"#, "0 keeps the limit");
        let h = hash_of(1_796_800_011);
        node.offer_recv_note_waiting_plain(&h, 49_999_000, Some(1_796_800_011));
        assert_eq!(took(&h, &body(&h, 50_000_000, 1_000, None))["why"], "the opening fee is above this wallet's limit");
        let h = hash_of(1_796_800_012);
        node.offer_recv_note_waiting(&h, 50_000_000, 1_796_800_012);
        assert_eq!(took(&h, &body(&h, 50_000_000, 0, None))["taken"], true);
        node.offer_recv_set_jit(true, 10_000).unwrap();

        // v412 (BOLT 12 Step 3): THE STATIC INVOICE'S RECORD. This node has no usable channel with a provider: it makes
        // no static invoice and none is due. The provider's word and the hand-over are kept in the wallet's record.
        assert!(node.offer_recv_static().is_err(), "no channel, no static invoice");
        assert!(!node.offer_recv_static_due(0));
        let stv: serde_json::Value = serde_json::from_str(&node.offer_recv_state_json()).unwrap();
        assert_eq!((stv["async"].as_bool(), stv["static_made_at"].as_u64()), (Some(false), Some(0)));
        node.offer_recv_note_async(true);
        assert!(crate::offers_recv::load(&st).unwrap().async_offered);
        node.offer_recv_note_async(false);
        assert!(!crate::offers_recv::load(&st).unwrap().async_offered);
        node.offer_recv_static_handed("made-from|v2||s1");
        let kept = crate::offers_recv::load(&st).unwrap();
        assert_eq!(kept.static_made_from, "made-from|v2||s1");
        assert!(kept.static_made_at > 1_700_000_000);

        // 5. A PAYMENT OVER THE WALLET'S OWN ROUTE IS NEVER TAKEN SHORT, whatever the record says
        let h = hash_of(1_796_800_013);
        node.offer_recv_note_waiting(&h, 49_000_000, 1_796_800_013);
        assert_eq!(took(&h, &body(&h, 50_000_000, 1_000_000, None))["why"], "less than the invoice's amount arrived");

        // 6. noted without its entry's number (a wallet restored from its words, before its helper answered): the
        //    number is read from the helper's record, and the secret derived for it must give the hash
        let h = hash_of(1_796_800_014);
        node.offer_recv_note_waiting_plain(&h, 49_000_000, None);
        assert!(crate::offers_recv::load(&st).unwrap().waiting[&h].find);
        assert_eq!(took(&h, "")["ask_again"], true, "no record yet");
        assert_eq!(took(&h, &body(&h, 50_000_000, 1_000_000, Some(1_796_800_014)))["taken"], true);
        let h = hash_of(1_796_800_015);
        node.offer_recv_note_waiting_plain(&h, 49_000_000, None);
        assert_eq!(took(&h, &body(&h, 50_000_000, 1_000_000, Some(1_796_800_016)))["why"], "the entry's number does not give this payment's hash", "a record that names another entry takes nothing");
        let h = hash_of(1_796_800_017);
        node.offer_recv_note_waiting_plain(&h, 49_000_000, None);
        assert_eq!(took(&h, &body(&h, 50_000_000, 1_000_000, None))["why"], "no entry of this wallet is known for this payment", "a record that names no entry (a helper before 0.3.0)");
        let h = "cd".repeat(32);
        node.offer_recv_note_waiting_plain(&h, 49_000_000, None);
        assert_eq!((took(&h, "")["ask_again"].as_bool(), took(&h, "")["ask_again"].as_bool()), (Some(true), Some(true)));
        assert_eq!(took(&h, "")["why"], "no entry of this wallet is known for this payment", "a hash that is nobody's goes back at the third ask");
        assert!(crate::offers_recv::load(&st).unwrap().waiting.is_empty());

        // 7. the helper's word: its next number is kept when it is above the wallet's own (a restored wallet)
        node.offer_recv_note_helper(true, true, 1_796_800_500);
        let s = crate::offers_recv::load(&st).unwrap();
        assert_eq!((s.next_index, s.jit, s.codes), (1_796_800_500, true, true));
        node.offer_recv_note_helper(true, false, 1_796_800_100);
        let s = crate::offers_recv::load(&st).unwrap();
        assert_eq!((s.next_index, s.jit), (1_796_800_500, false), "a lower number from the helper does not lower the wallet's own");
        assert!(crate::offers_recv::helper_said());
    }

    // ── S71: LIJOX Subscriptions — the wiring ──────────────────────────────────────────────────────────────────────
    fn s71_sending(hash: &str, expires_at: u64) -> crate::subscriptions::PaymentRec {
        crate::subscriptions::PaymentRec { n: 1, payment_hash: hash.to_string(), state: "sending".into(), preimage: None, amount_msat: 8_000_000, fee_msat: None,
            price_unit: "sat".into(), price_amount: "8000".into(), sat_per_unit: None, at: 0, period_from: 0, period_to: 0, expires_at }
    }

    #[tokio::test]
    async fn s71_subscriptions_ride_every_backup_and_a_restore_makes_each_wait_for_its_sync() {
        let (root_key, mnemonic) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        node.set_sync_state(SyncState::Ready);
        let _ = node.create_invoice(Some(1_000), "test", 3600);   // a channel manager exists, so there is a state to back up
        let mut s = crate::subscriptions::Store::default();
        s.add(crate::subscriptions::test_record(&[0x11; 32], &[0x22; 32], current_time_secs())).unwrap();
        crate::subscriptions::save(&node.subs_storage(), &s).unwrap();
        // encrypted at rest: neither the merchant's name nor the plan is readable in storage
        let raw = storage.get(crate::subscriptions::SUBS_KEY).unwrap().expect("written");
        assert!(raw.starts_with(b"ENC1") && !String::from_utf8_lossy(&raw).contains("Kissaten"));
        assert!(BUNDLE_SINGLE_KEYS.contains(&crate::subscriptions::SUBS_KEY) && BUNDLE_SINGLE_KEYS.contains(&crate::subs_seller::SELLER_KEY));
        assert!(crate::tier2_wallet::ENCRYPTED_KEYS.contains(&crate::subscriptions::SUBS_KEY) && crate::tier2_wallet::ENCRYPTED_KEYS.contains(&crate::subs_seller::SELLER_KEY));
        // the copy, loaded on a new phone with the 12 words (the path every restore takes)
        let blob = node.gather_state_blob().unwrap().expect("a copy");
        let fresh = MemoryStorage::new();
        crate::wallet::LijWallet::import_backup_file(&mnemonic.to_string(), &test_config(), &fresh, &blob).unwrap();
        let key = RootKey::from_mnemonic(&mnemonic, Network::Regtest).unwrap().encryption_key();
        let got = crate::subscriptions::load(&crate::tier2_wallet::encrypted(&fresh as &dyn LijStorage, key)).unwrap();
        assert_eq!(got.subs.len(), 1);
        assert!(got.subs[0].needs_sync, "after ANY restore the merchant is asked what was paid before Pay is offered");
        assert!(!crate::subscriptions::load(&node.subs_storage()).unwrap().subs[0].needs_sync, "the phone the copy was taken on is not marked");
    }

    // v382 (incident 2026-11-20 r2 §4.1): the wallet's signed statement of its channel records
    #[tokio::test]
    async fn v382_the_statement_is_signed_by_the_node_key_over_the_fixed_form() {
        let (root_key, _m) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        let at = 1_795_000_000_123u64;
        let body: serde_json::Value = serde_json::from_str(&node.state_statement_json(at).unwrap()).unwrap();
        let pk = node.node_pubkey().unwrap();
        assert_eq!(body["node_pubkey"], pk);
        assert_eq!(body["at"], at);
        assert!(body["channels"].as_object().unwrap().is_empty(), "a wallet with no channel record states an empty list — and may still ask for its pass");
        // what the provider does with it (LND's verifymessage): the signature over the signed text recovers the node key
        let ids: std::collections::BTreeMap<String, u64> = node.channel_state_ids().into_iter().collect();
        let text = crate::state_statement::signed_text(&pk, at, &ids);
        let recovered = lightning::util::message_signing::recover_pk(text.as_bytes(), body["signature"].as_str().unwrap()).unwrap();
        assert_eq!(hex::encode(recovered.serialize()), pk, "the proof is the node key's");
        // another time is another text: a statement cannot be re-dated without the key
        let other = crate::state_statement::signed_text(&pk, at + 1, &ids);
        let r2 = lightning::util::message_signing::recover_pk(other.as_bytes(), body["signature"].as_str().unwrap());
        assert!(r2.map(|k| hex::encode(k.serialize()) != pk).unwrap_or(true), "the same signature does not prove another time");
    }

    // v380 (incident 2026-11-20, finding A): a copy loaded onto the phone drops the note of the phone's own unanswered uploads
    #[tokio::test]
    async fn v380_loading_a_copy_drops_the_note_of_this_phones_unanswered_uploads() {
        let (root_key, mnemonic) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        node.set_sync_state(SyncState::Ready);
        let _ = node.create_invoice(Some(1_000), "test", 3600);
        // an older copy saved to a file as no. 41
        crate::storage::backup_version_commit(storage.as_ref(), 40).unwrap();
        let file = node.gather_state_blob().unwrap().expect("a copy");
        assert_eq!(file.version, 41);
        crate::storage::backup_version_commit(storage.as_ref(), 41).unwrap();
        // later the phone sends a newer copy as no. 42; the cloud stores it; the answer never arrives
        let sent = node.gather_state_blob().unwrap().expect("a copy");
        assert_eq!(sent.version, 42);
        let fp = crate::storage::backup_fingerprint(&sent);
        crate::storage::backup_inflight_note(storage.as_ref(), sent.version, &fp).unwrap();
        let cloud = crate::storage::BackupMeta { version: 42, saved_at_ms: 1, fingerprint: Some(fp.clone()) };
        assert!(crate::storage::backup_meta_is_own(&cloud, crate::storage::backup_inflight(storage.as_ref()).unwrap().as_ref()), "before any load: the cloud's 42 is this phone's own");
        // the person then loads the OLDER file onto the phone
        crate::wallet::LijWallet::import_backup_file(&mnemonic.to_string(), &test_config(), storage.as_ref(), &file).unwrap();
        assert_eq!(crate::storage::backup_inflight(storage.as_ref()).unwrap(), None, "the note is gone with the state it stood for");
        assert_eq!(crate::storage::backup_take_own(storage.as_ref(), &cloud).unwrap(), None, "the cloud's 42 is no longer read as this phone's own — the phone holds the file's older state, and the warning must stand");
        assert_eq!(crate::storage::backup_version_peek(storage.as_ref()).unwrap(), 42, "the phone carries the file's number; its next copy would be refused and the person decides");
    }

    #[tokio::test]
    async fn s71_a_payment_on_its_way_follows_ldks_word_and_its_invoices_life() {
        let (root_key, _m) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        let now = current_time_secs();
        let (live, old, run) = ("a1".repeat(32), "a2".repeat(32), "a3".repeat(32));
        let mut s = crate::subscriptions::Store::default();
        for (i, (h, exp)) in [(&live, now + 500), (&old, now - 100), (&run, now - 100)].into_iter().enumerate() {
            let mut r = crate::subscriptions::test_record(&[0x11 + i as u8; 32], &[0x22; 32], now);
            r.payments.push(s71_sending(h, exp));
            s.add(r).unwrap();
        }
        crate::subscriptions::save(&node.subs_storage(), &s).unwrap();
        // LDK holds none of them. The one whose invoice still lives stays on its way (its send may be about to start);
        // the one whose invoice has run out came back; the one the send loop is still trying stays.
        let got = node.subs_reconciled(&|h| h == run.as_str()).unwrap();
        let state = |st: &crate::subscriptions::Store, h: &str| st.subs.iter().flat_map(|x| x.payments.iter()).find(|p| p.payment_hash == h).unwrap().state.clone();
        assert_eq!((state(&got, &live), state(&got, &old), state(&got, &run)), ("sending".into(), "failed".into(), "sending".into()));
        assert_eq!(state(&crate::subscriptions::load(&node.subs_storage()).unwrap(), &old), "failed", "written, not only answered");
        // the page reports a failed send: turned back only when the loop is over
        assert!(!node.subs_pay_failed(&run, &|h| h == run.as_str()).unwrap());
        assert!(node.subs_pay_failed(&run, &|_| false).unwrap());
        assert!(!node.subs_pay_failed(&run, &|_| false).unwrap(), "once");
        // the latch: the payment completed — paid, with its preimage; a hash that is no subscription's is ignored
        node.subs_latch(&live, &"cd".repeat(32), Some(1_500));
        node.subs_latch(&"ff".repeat(32), &"cd".repeat(32), None);
        let got = crate::subscriptions::load(&node.subs_storage()).unwrap();
        let p = got.subs.iter().flat_map(|x| x.payments.iter()).find(|p| p.payment_hash == live).unwrap();
        assert_eq!((p.state.as_str(), p.preimage.as_deref(), p.fee_msat), ("paid", Some("cd".repeat(32).as_str()), Some(1_500)));
        // a paid payment is never turned back
        assert!(!node.subs_pay_failed(&live, &|_| false).unwrap());
    }

    #[tokio::test]
    async fn s71_selling_hashes_are_signed_apart_from_the_address_pool_and_taken_only_after_the_tag_check() {
        use bitcoin::hashes::Hash as _;
        let (root_key, _m) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        let seller_sk = node.root_key.subs_seller_key();
        let seller_pub = crate::subscriptions::public_hex(&seller_sk).unwrap();
        let first: Vec<serde_json::Value> = serde_json::from_str(&node.subs_seller_prepare_hashes(3, None).unwrap()).unwrap();
        assert_eq!(first.iter().map(|e| e["index"].as_u64().unwrap()).collect::<Vec<_>>(), vec![0, 1, 2]);
        for e in &first {
            let h = e["hash"].as_str().unwrap();
            assert!(crate::subscriptions::verify_canonical(&seller_pub, &crate::subscriptions::hash_canonical(h), e["sig"].as_str().unwrap()), "each selling hash carries the selling key's signature");
            assert_eq!(e["secret"].as_str().unwrap().len(), 64);
            assert!(node.subs_seller_derive_search(h).is_some());
            assert!(node.lnurlp_derive_search(h).is_none(), "the address path's claim never finds a selling hash");
        }
        let more: Vec<serde_json::Value> = serde_json::from_str(&node.subs_seller_prepare_hashes(1, None).unwrap()).unwrap();
        assert_eq!(more[0]["index"], 3);
        let hinted: Vec<serde_json::Value> = serde_json::from_str(&node.subs_seller_prepare_hashes(1, Some(10)).unwrap()).unwrap();
        assert_eq!(hinted[0]["index"], 10, "the provider's next index wins when it is higher (a restored wallet)");
        let pool_hash = hex::encode(bitcoin::hashes::sha256::Hash::hash(&node.root_key.lnurlp_preimage(0)).to_byte_array());
        assert!(node.subs_seller_derive_search(&pool_hash).is_none());
        // a plan, a subscriber, and a payment that arrives on selling hash 0
        let provider = "0324653eac434488002cc06bbfb7f10fe18991e35f9fe4302dbea6d2353dc0ab1c";
        let now = current_time_secs();
        let draft = crate::subscriptions::test_record(&[0x11; 32], &seller_sk, now).plan.terms;
        let mut s = crate::subs_seller::load(&node.subs_storage()).unwrap();
        let signed = s.sign_plan(&seller_sk, "coffee-club", draft, provider, now).unwrap();
        crate::subs_seller::save(&node.subs_storage(), &s).unwrap();
        let plan = crate::subscriptions::Plan { plan_id: "coffee-club".into(), plan_key: seller_pub.clone(), server: "https://p.example/s/x".into(), terms: signed.terms.clone(), terms_sig: signed.terms_sig.clone(), line: None };
        let sub_sk = [0x11u8; 32];
        let agree = crate::subscriptions::agree_body(&sub_sk, &plan, None, now).unwrap();
        let mut s = crate::subs_seller::load(&node.subs_storage()).unwrap();
        s.work(&seller_sk, &serde_json::json!({ "subscribers": [ { "plan_id": "coffee-club", "agree": agree, "first_due": now, "receipt": null, "paid": [] } ] })).unwrap();
        crate::subs_seller::save(&node.subs_storage(), &s).unwrap();
        let h0 = first[0]["hash"].as_str().unwrap().to_string();
        node.subs_seller_note_waiting(&h0, 7_900_000);
        let k = crate::subscriptions::shared_secret(&sub_sk, &seller_pub).unwrap();
        let desc = crate::subscriptions::invoice_description("coffee-club", 1, &crate::subscriptions::payment_tag(&k, 1));
        // a description that is no subscription's: not taken, off the waiting list (LDK is told to send it back)
        let h1 = first[1]["hash"].as_str().unwrap().to_string();
        node.subs_seller_note_waiting(&h1, 5_000);
        let out: serde_json::Value = serde_json::from_str(&node.subs_seller_take(&h1, None, 5_000, false).unwrap()).unwrap();
        assert_eq!((out["taken"].as_bool(), out["sent_back"].as_bool()), (Some(false), Some(true)));
        // an unknown tag: ask again first; sent back when asked the last time
        let h2 = first[2]["hash"].as_str().unwrap().to_string();
        node.subs_seller_note_waiting(&h2, 8_000_000);
        let stranger = crate::subscriptions::invoice_description("coffee-club", 1, &"0".repeat(32));
        let out: serde_json::Value = serde_json::from_str(&node.subs_seller_take(&h2, Some(&stranger), 8_000_000, false).unwrap()).unwrap();
        assert_eq!(out["ask_again"], true);
        assert_eq!(crate::subs_seller::load(&node.subs_storage()).unwrap().undecided().len(), 2, "still held");
        let out: serde_json::Value = serde_json::from_str(&node.subs_seller_take(&h2, Some(&stranger), 8_000_000, true).unwrap()).unwrap();
        assert_eq!(out["sent_back"], true);
        // the subscriber's own tag: taken — marked first, recorded when LDK says claimed
        let out: serde_json::Value = serde_json::from_str(&node.subs_seller_take(&h0, Some(&desc), 8_000_000, false).unwrap()).unwrap();
        assert_eq!((out["taken"].as_bool(), out["n"].as_u64()), (Some(true), Some(1)));
        let s = crate::subs_seller::load(&node.subs_storage()).unwrap();
        assert!(s.received.is_empty() && s.waiting.len() == 1 && s.waiting[0].claiming.is_some());
        node.subs_seller_claimed(&h0, 7_900_000);
        node.subs_seller_claimed(&"ee".repeat(32), 1);   // some other claimed payment: ignored
        let s = crate::subs_seller::load(&node.subs_storage()).unwrap();
        assert!(s.waiting.is_empty());
        assert_eq!((s.received.len(), s.received[0].n, s.received[0].invoice_msat, s.received[0].received_msat), (1, 1, 8_000_000, 7_900_000));
    }

    #[tokio::test]
    async fn restore_with_empty_storage_creates_fresh_node() {
        let (root_key, _mnemonic) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::restore(root_key, test_config(), storage)
            .await
            .expect("restore from empty storage should fall back to fresh node");
        assert_eq!(node.get_channels().unwrap().len(), 0);
        assert!(node.channel_manager.is_some());
        assert!(node.peer_manager.is_some());
    }

    #[tokio::test]
    async fn restore_errors_when_monitors_present_but_no_channel_manager() {
        let (root_key, _mnemonic) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        // Plant an orphan monitor key (content irrelevant — restore should
        // bail before attempting to decrypt).
        storage
            .set("lij:monitor:abc:0", b"opaque")
            .unwrap();
        match LijNode::restore(root_key, test_config(), storage).await {
            Err(e) => assert!(
                format!("{e}").contains("no ChannelManager"),
                "expected ChannelManager-missing error, got: {e}"
            ),
            Ok(_) => panic!("monitors-without-CM should error"),
        }
    }

    /// v320: a self-claimed Push Key is proven by the pool, durably — the key goes in at accept, out at the claim.
    #[tokio::test]
    async fn v320_an_accepted_push_whose_key_left_the_pool_reads_claimed() {
        let (root_key, _m) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        let now = current_time_secs();
        let pre = [7u8; 32];
        let hash_hex = hex::encode(crate::push::hash_of(&pre));
        let lsp = "02".to_string() + &"ab".repeat(32);
        let frag = crate::push::build_fragment(1_000, now + 3600, &lsp, &pre);
        let acc: serde_json::Value = serde_json::from_str(&node.push_accept(&frag).unwrap()).unwrap();
        assert_eq!(acc["hash"].as_str().unwrap(), hash_hex);
        let pool = node.lnurlp_load_pool();
        assert_eq!(pool.get(&hash_hex).map(String::as_str), Some(hex::encode(pre).as_str()), "accept puts the key into the pool under its hash");
        let v: Vec<serde_json::Value> = serde_json::from_str(&node.push_in_json()).unwrap();
        assert_eq!(v[0]["status"].as_str().unwrap(), "accepted", "the key still in the pool: not claimed");
        let mut pool = node.lnurlp_load_pool();
        pool.remove(&hash_hex);   // what the claim does (PaymentClaimable: look up, claim, burn)
        node.lnurlp_save_pool(&pool);
        let v: Vec<serde_json::Value> = serde_json::from_str(&node.push_in_json()).unwrap();
        assert_eq!(v[0]["status"].as_str().unwrap(), "claimed", "the key gone from the pool: claimed by this wallet");
        let again: Vec<serde_json::Value> = serde_json::from_str(&node.push_in_json()).unwrap();
        assert_eq!(again[0]["status"].as_str().unwrap(), "claimed", "and it stays claimed (persisted)");
        let inn = node.push_load_in();
        assert_eq!(inn.get(&hash_hex).unwrap().status, "claimed", "written to storage, so it rides the backup");
    }

    /// v361: LIGHTNING PAYS ON-CHAIN, the wallet's side end to end against a stand-in provider — the quote checked
    /// (B under H with the lock's amount, A the provider's, L a key, the windows sane), the lock report checked against
    /// the address H/W/L/T make, the walk's event turning the lock seen, the release built and signed from that
    /// outpoint (the secret in its witness, the reserve back to the change chain), the spend with the secret ending it.
    #[tokio::test]
    async fn v361_an_onchain_pay_runs_quote_lock_release_done_on_the_wallets_side() {
        use bitcoin::hashes::{sha256, Hash};
        use bitcoin::secp256k1::{Secp256k1, SecretKey, PublicKey};
        let (root_key, _m) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        let secp = Secp256k1::new();
        let provider_key = SecretKey::from_slice(&sha256::Hash::hash(b"the provider").to_byte_array()).unwrap();
        let provider = hex::encode(PublicKey::from_secret_key(&secp, &provider_key).serialize());
        let l_key = SecretKey::from_slice(&sha256::Hash::hash(b"the take-back key").to_byte_array()).unwrap();
        let l_hex = hex::encode(PublicKey::from_secret_key(&secp, &l_key).serialize());
        let recipient_owned = bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(PublicKey::from_secret_key(&secp, &l_key)), Network::Regtest).to_string();   // a regtest P2WPKH
        let recipient = recipient_owned.as_str();
        let invoice = |hash_hex: &str, sats: u64, cltv: u16| -> String {
            let h = sha256::Hash::from_slice(&hex::decode(hash_hex).unwrap()).unwrap();
            let raw = InvoiceBuilder::new(Currency::Regtest).description("x".into()).duration_since_epoch(std::time::Duration::from_secs(current_time_secs()))
                .payee_pub_key(PublicKey::from_secret_key(&secp, &provider_key)).payment_hash(h).payment_secret(lightning::types::payment::PaymentSecret([3u8; 32]))
                .min_final_cltv_expiry_delta(cltv as u64).amount_milli_satoshis(sats * 1000).build_raw().unwrap();
            let signed = raw.sign::<_, ()>(|m| Ok(secp.sign_ecdsa_recoverable(m, &provider_key))).unwrap();
            Bolt11Invoice::from_signed(signed).unwrap().to_string()
        };
        // step 1: prepare
        assert!(node.onchain_pay_prepare("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err(), "a mainnet address on regtest is refused before anything is paid");
        let prep: serde_json::Value = serde_json::from_str(&node.onchain_pay_prepare(recipient).unwrap()).unwrap();
        let index = prep["index"].as_u64().unwrap() as u32; let hash = prep["hash"].as_str().unwrap().to_string(); let w = prep["release_pubkey"].as_str().unwrap().to_string();
        assert_eq!(index, 0); assert_eq!(hash.len(), 64); assert!(w.starts_with("02") || w.starts_with("03"));
        let prep2: serde_json::Value = serde_json::from_str(&node.onchain_pay_prepare(recipient).unwrap()).unwrap();
        assert_eq!(prep2["index"].as_u64().unwrap(), 1, "the index moves on");
        assert_ne!(prep2["hash"].as_str().unwrap(), hash);
        // step 2: the provider's quote — 100,000 sats, release fee 850, reserve 850 → lock 101,700; A = 1,000 + 765
        let a_hash = hex::encode(sha256::Hash::hash(b"a preimage").to_byte_array());
        let quote = |b_hash: &str, lock: u64, a_amt: u64, refund: u32, stop: u32, bexp: u32| serde_json::json!({
            "ok": true, "payment_hash": hash, "provider_fee_sats": 1000, "lock_fee_sats": 765, "lock_rate_sat_vb": 5, "lock_sats": lock,
            "a": { "bolt11": invoice(&a_hash, a_amt, 40), "amount_sats": a_amt, "hash": a_hash }, "b": { "bolt11": invoice(b_hash, lock, bexp as u16), "amount_sats": lock, "hash": b_hash },
            "L": l_hex, "refund_blocks": refund, "stop_release_blocks": stop, "b_expiry_blocks": bexp, "min_conf": 1, "provider": provider,
        }).to_string();
        let good = quote(&hash, 101_700, 1_765, 144, 12, 200);
        let rq = |q: &str| node.onchain_pay_record_quote(index, q, recipient, 100_000, 850, 850, &provider, "https://provider.example", 7);
        assert!(rq(&quote(&prep2["hash"].as_str().unwrap().to_string(), 101_700, 1_765, 144, 12, 200)).is_err(), "B under another hash");
        assert!(rq(&quote(&hash, 101_701, 1_765, 144, 12, 200)).is_err(), "the lock is not amount + fee + reserve");
        assert!(rq(&quote(&hash, 101_700, 1_766, 144, 12, 200)).is_err(), "A is not fee + lock fee");
        assert!(rq(&quote(&hash, 101_700, 1_765, 50, 12, 200)).is_err(), "a take-back window under 100 blocks");
        assert!(rq(&quote(&hash, 101_700, 1_765, 144, 12, 150)).is_err(), "B would expire before T");
        assert!(node.onchain_pay_record_quote(index, &good, recipient, 100_000, 850, 850, &("03".to_string() + &"cd".repeat(32)), "https://p", 7).is_err(), "the invoices are not that provider's");
        let rec: serde_json::Value = serde_json::from_str(&rq(&good).unwrap()).unwrap();
        assert_eq!(rec["state"], "quoted"); assert_eq!(rec["lock_sats"], 101_700); assert_eq!(rec["w_pubkey"].as_str().unwrap(), w); assert_eq!(rec["reserve_index"], 7);
        assert!(rq(&good).is_err(), "the same hash while open: refused");
        // step 3: paying
        node.onchain_pay_mark(&hash, "paying", Some("aid"), Some("bid"), None).unwrap();
        assert!(node.onchain_pay_extras().is_empty(), "no lock yet: nothing for the walk");
        // step 4: the provider's lock report, checked against the address H/W/L/T make
        let hb: [u8; 32] = hex::decode(&hash).unwrap().try_into().unwrap();
        let wb: [u8; 33] = hex::decode(&w).unwrap().try_into().unwrap();
        let lb: [u8; 33] = hex::decode(&l_hex).unwrap().try_into().unwrap();
        let t = 1_000 + 144;
        let script = crate::onchain_pay::handover_script(&hb, &wb, &lb, t);
        let addr = crate::onchain_pay::handover_address(&script, Network::Regtest).to_string();
        let lock_txid = "ab".repeat(32);
        let report = |a: &str, t: u32| serde_json::json!({ "state": "locked", "T": t, "handover_address": a, "lock_txids": [lock_txid], "lock_vout": 1, "lock_block": 1_000 }).to_string();
        // v395: the "other" address must BE another — the real one ends in "x" about one run in 32 (its keys are made at random here), and this assertion then failed
        let other_last = if addr.ends_with('x') { 'q' } else { 'x' };
        assert!(node.onchain_pay_lock_report(&hash, &report(&format!("{}{}", &addr[..addr.len() - 1], other_last), t)).is_err(), "another address: refused");
        assert!(node.onchain_pay_lock_report(&hash, &report(&addr, t + 30)).is_err(), "T outside the bounds (the address would differ anyway)");
        let locked: serde_json::Value = serde_json::from_str(&node.onchain_pay_lock_report(&hash, &report(&addr, t)).unwrap()).unwrap();
        assert_eq!(locked["state"], "locked"); assert_eq!(locked["t"], t); assert_eq!(locked["walk_from"], 1_000);
        let extras = node.onchain_pay_extras();
        assert_eq!(extras.len(), 1); assert_eq!(extras[0].0, index); assert_eq!(extras[0].1, bitcoin::ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::hash(script.as_bytes())));
        assert_eq!(node.onchain_pay_rewalk_from(), Some(1_000), "the walk is asked to re-read from the lock's block");
        node.onchain_pay_rewalk_done(); assert_eq!(node.onchain_pay_rewalk_from(), None);
        assert!(node.onchain_pay_release(&hash, 5, 1_001).is_err(), "no release before the wallet's own walk sees the lock");
        // step 5: the walk sees the lock (an output of another amount is ignored)
        let ev = |value: u64, spent: Option<(&str, Option<&str>)>| crate::tier2_wallet::HandoverEvent { index, txid: lock_txid.clone(), vout: 1, value_sats: value, height: 1_001,
            spent_txid: spent.map(|(t, _)| t.to_string()), spent_height: spent.map(|_| 1_003), spent_secret_hex: spent.and_then(|(_, s)| s.map(|x| x.to_string())) };
        assert_eq!(node.onchain_pay_note_events(&[ev(101_699, None)], 1_001), 0, "the wrong amount is not the lock");
        assert_eq!(node.onchain_pay_note_events(&[ev(101_700, None)], 1_001), 1);
        let st: Vec<serde_json::Value> = serde_json::from_str(&node.onchain_pay_status_json()).unwrap();
        assert_eq!(st[0]["state"], "lock_seen"); assert_eq!(st[0]["lock_seen_height"], 1_001); assert_eq!(st[0]["lock_vout"], 1);
        // step 6: the release — from that outpoint, to the recipient, the reserve back, signed by W, the secret inside
        assert!(node.onchain_pay_release(&hash, 5, t - 12).is_err(), "at the stop block: too late");
        let rel: serde_json::Value = serde_json::from_str(&node.onchain_pay_release(&hash, 5, 1_002).unwrap()).unwrap();
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&hex::decode(rel["hex"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(tx.input[0].previous_output, bitcoin::OutPoint::new(lock_txid.parse().unwrap(), 1));
        assert_eq!(tx.output[0].value.to_sat(), 100_000);
        assert_eq!(tx.output[0].script_pubkey, recipient.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>().unwrap().assume_checked().script_pubkey());
        assert_eq!(tx.output[1].script_pubkey, crate::tier2::change_spk_at(&node.root_key, 7, Network::Regtest).unwrap(), "the reserve returns to change index 7");
        let items: Vec<&[u8]> = tx.input[0].witness.iter().collect();
        assert_eq!(items.len(), 3); assert_eq!(items[2], script.as_bytes());
        assert_eq!(hex::encode(sha256::Hash::hash(items[1]).to_byte_array()), hash, "the secret in the witness hashes to H");
        assert_eq!(rel["fee_sats"].as_u64().unwrap() + 100_000 + rel["reserve_returned_sats"].as_u64().unwrap(), 101_700);
        assert_eq!(tx.compute_txid().to_string(), rel["txid"].as_str().unwrap());
        let rel0: serde_json::Value = serde_json::from_str(&node.onchain_pay_release(&hash, 0, 1_002).unwrap()).unwrap();
        assert!(rel0["rate_sat_vb"].as_u64().unwrap() >= 4, "rate 0 = the quoted fee over the size: {}", rel0["rate_sat_vb"]);
        // v362 (Phase 2 + 3): the release in sat/kvB — 0.2 sat/vB builds (34 sats on 170 vB, rounded up once), the fast copy
        // at twice the rate rides beside it; the v361 door (whole sat/vB) answers the same rate in both units
        let relf: serde_json::Value = serde_json::from_str(&node.onchain_pay_release_kvb(&hash, 200, 1_002).unwrap()).unwrap();
        let txf: bitcoin::Transaction = bitcoin::consensus::deserialize(&hex::decode(relf["hex"].as_str().unwrap()).unwrap()).unwrap();
        let vbf = (txf.weight().to_wu() + 3) / 4;
        assert_eq!(relf["rate_sat_kvb"], 200); assert_eq!(relf["rate_sat_vb"], 1);
        assert!(relf["fee_sats"].as_u64().unwrap() >= (vbf * 200 + 999) / 1000 && relf["fee_sats"].as_u64().unwrap() <= (vbf * 200 + 999) / 1000 + 3, "0.2 sat/vB: fee {} for {vbf} vB", relf["fee_sats"]);
        assert!(relf["hex_fast"].as_str().is_some() && relf["fee_fast_sats"].as_u64().unwrap() >= relf["fee_sats"].as_u64().unwrap() * 2 - 3, "the fast copy pays twice: {} vs {}", relf["fee_fast_sats"], relf["fee_sats"]);
        assert_eq!(relf["replacement"], false);
        let rel5: serde_json::Value = serde_json::from_str(&node.onchain_pay_release(&hash, 5, 1_002).unwrap()).unwrap();
        assert_eq!(rel5["rate_sat_kvb"], 5_000); assert_eq!(rel5["rate_sat_vb"], 5); assert_eq!(rel5["hex"], rel["hex"], "the v361 door builds the same bytes");
        node.onchain_pay_mark_released_v2(&hash, relf["txid"].as_str().unwrap(), relf["hex"].as_str().unwrap(), 200, relf["hex_fast"].as_str(), relf["txid_fast"].as_str(), 1_002).unwrap();
        let st: Vec<serde_json::Value> = serde_json::from_str(&node.onchain_pay_status_json()).unwrap();
        assert_eq!(st[0]["state"], "released"); assert_eq!(st[0]["release_txid"], relf["txid"]); assert_eq!(st[0]["release_rate_sat_kvb"], 200); assert_eq!(st[0]["released_at_block"], 1_002); assert_eq!(st[0]["release_replacements"], 0);
        assert_eq!(st[0]["release_hex_fast"], relf["hex_fast"]); assert_eq!(st[0]["lock_rate_sat_kvb"], serde_json::Value::Null, "the v361-style quote carried no exact rates");
        let kit: serde_json::Value = serde_json::from_str(&node.escape_export().unwrap()).unwrap();
        assert_eq!(kit["onchain_pay"][0]["release_hex"], relf["hex"], "the kit carries the signed release");
        assert_eq!(kit["onchain_pay"][0]["release_hex_fast"], relf["hex_fast"], "and its fast copy");
        assert_eq!(kit["onchain_pay"][0]["stop_release_block"], t - 12);
        // Phase 3: the REPLACEMENT — a release on a released record, at a higher rate, from the same lock; the reserve
        // output shrinks; the count goes up; released_at_block stays the first one
        let rep: serde_json::Value = serde_json::from_str(&node.onchain_pay_release_kvb(&hash, 1_500, 1_010).unwrap()).unwrap();
        assert_eq!(rep["replacement"], true); assert_eq!(rep["released_at_block"], 1_002);
        let txr: bitcoin::Transaction = bitcoin::consensus::deserialize(&hex::decode(rep["hex"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(txr.input[0].previous_output, txf.input[0].previous_output, "the same lock");
        assert_eq!(txr.output[0], txf.output[0], "the recipient's output untouched");
        assert!(txr.output[1].value.to_sat() < txf.output[1].value.to_sat(), "the reserve output pays the higher fee");
        node.onchain_pay_mark_released_v2(&hash, rep["txid"].as_str().unwrap(), rep["hex"].as_str().unwrap(), 1_500, rep["hex_fast"].as_str(), rep["txid_fast"].as_str(), 1_010).unwrap();
        let st: Vec<serde_json::Value> = serde_json::from_str(&node.onchain_pay_status_json()).unwrap();
        assert_eq!(st[0]["release_replacements"], 1); assert_eq!(st[0]["released_at_block"], 1_002); assert_eq!(st[0]["release_txid"], rep["txid"]);
        // the original release (rel) is what the walk will see confirm below: the first copy is still a valid spend of the lock
        node.onchain_pay_mark_released(&hash, rel["txid"].as_str().unwrap(), rel["hex"].as_str().unwrap(), 5).unwrap();
        // step 7: the walk sees the spend with the secret → done
        let secret_hex = hex::encode(items[1]);
        assert_eq!(node.onchain_pay_note_events(&[ev(101_700, Some((rel["txid"].as_str().unwrap(), Some(&secret_hex))))], 1_003), 1);
        let st: Vec<serde_json::Value> = serde_json::from_str(&node.onchain_pay_status_json()).unwrap();
        assert_eq!(st[0]["state"], "done"); assert_eq!(st[0]["release_height"], 1_003);
        assert!(node.onchain_pay_extras().is_empty(), "ended: out of the walk");
        let kit: serde_json::Value = serde_json::from_str(&node.escape_export().unwrap()).unwrap();
        assert_eq!(kit["onchain_pay"].as_array().unwrap().len(), 0, "ended: out of the kit");
        assert!(node.onchain_pay_mark(&hash, "failed", None, None, Some("x")).is_err(), "an ended record takes no mark");
        // a second payment, taken back: the spend without the secret
        let prep3: serde_json::Value = serde_json::from_str(&node.onchain_pay_prepare(recipient).unwrap()).unwrap();
        let i3 = prep3["index"].as_u64().unwrap() as u32; let h3 = prep3["hash"].as_str().unwrap().to_string(); let w3 = prep3["release_pubkey"].as_str().unwrap().to_string();
        let a3 = hex::encode(sha256::Hash::hash(b"a preimage 3").to_byte_array());
        let q3 = serde_json::json!({ "payment_hash": h3, "provider_fee_sats": 1000, "lock_fee_sats": 765, "lock_sats": 101_700, "a": { "bolt11": invoice(&a3, 1_765, 40) }, "b": { "bolt11": invoice(&h3, 101_700, 200) }, "L": l_hex, "refund_blocks": 144, "stop_release_blocks": 12, "b_expiry_blocks": 200 }).to_string();
        node.onchain_pay_record_quote(i3, &q3, recipient, 100_000, 850, 850, &provider, "https://p", 8).unwrap();
        node.onchain_pay_mark(&h3, "paying", None, None, None).unwrap();
        let hb3: [u8; 32] = hex::decode(&h3).unwrap().try_into().unwrap(); let wb3: [u8; 33] = hex::decode(&w3).unwrap().try_into().unwrap();
        let addr3 = crate::onchain_pay::handover_address(&crate::onchain_pay::handover_script(&hb3, &wb3, &lb, 2_144), Network::Regtest).to_string();
        node.onchain_pay_lock_report(&h3, &serde_json::json!({ "T": 2_144, "handover_address": addr3, "lock_txids": ["cd".repeat(32)], "lock_vout": 0, "lock_block": 2_000 }).to_string()).unwrap();
        let ev3 = crate::tier2_wallet::HandoverEvent { index: i3, txid: "cd".repeat(32), vout: 0, value_sats: 101_700, height: 2_001, spent_txid: Some("ef".repeat(32)), spent_height: Some(2_150), spent_secret_hex: None };
        assert_eq!(node.onchain_pay_note_events(&[ev3], 2_150), 2, "seen, then taken back");
        let st: Vec<serde_json::Value> = serde_json::from_str(&node.onchain_pay_status_json()).unwrap();
        assert_eq!(st[0]["hash"], h3); assert_eq!(st[0]["state"], "taken_back");
        // the latch: B failing back before any lock → returned
        let prep4: serde_json::Value = serde_json::from_str(&node.onchain_pay_prepare(recipient).unwrap()).unwrap();
        let i4 = prep4["index"].as_u64().unwrap() as u32; let h4 = prep4["hash"].as_str().unwrap().to_string();
        let q4 = serde_json::json!({ "payment_hash": h4, "provider_fee_sats": 1000, "lock_fee_sats": 765, "lock_sats": 101_700, "a": { "bolt11": invoice(&a3, 1_765, 40) }, "b": { "bolt11": invoice(&h4, 101_700, 200) }, "L": l_hex, "refund_blocks": 144, "stop_release_blocks": 12, "b_expiry_blocks": 200 }).to_string();
        node.onchain_pay_record_quote(i4, &q4, recipient, 100_000, 850, 850, &provider, "https://p", 9).unwrap();
        node.onchain_pay_mark(&h4, "paying", None, None, None).unwrap();
        node.onchain_pay_latch(&h4, false);
        let st: Vec<serde_json::Value> = serde_json::from_str(&node.onchain_pay_status_json()).unwrap();
        assert_eq!(st[0]["hash"], h4); assert_eq!(st[0]["state"], "returned");
        assert!(storage.get(KEY_ONCHAIN_PAY).unwrap().is_some() && super::BUNDLE_SINGLE_KEYS.contains(&KEY_ONCHAIN_PAY) && super::BUNDLE_SINGLE_KEYS.contains(&KEY_ONCHAIN_PAY_NEXT_INDEX), "the records and the index ride the backup");
    }

    #[tokio::test]
    async fn fresh_node_persists_channel_manager_on_invoice_creation() {
        let (root_key, _mnemonic) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone())
            .await
            .unwrap();
        assert_eq!(storage.get(CHANNEL_MANAGER_KEY).unwrap(), None);

        // Phase 4 step 6b: gate sync state to Ready so create_invoice doesn't bail.
        node.set_sync_state(SyncState::Ready);

        // create_invoice() calls persist_channel_manager() internally.
        let _ = node.create_invoice(Some(1_000), "test", 3600);

        let blob = storage
            .get(CHANNEL_MANAGER_KEY)
            .unwrap()
            .expect("CM should be persisted after invoice creation");
        // Ciphertext = 12-byte nonce + AES-GCM payload (≥ 16-byte tag).
        assert!(blob.len() > 12 + 16, "ciphertext too short: {} bytes", blob.len());
    }

    /// v346 (DP 17:13): a restore from saved state reports its steps to the progress sink — here a node with no
    /// channels: "manager" at 0 of the manager's bytes, then "ready" at all of them; the node restored all the same.
    struct Tape(std::cell::RefCell<Vec<(String, u64, u64)>>);
    impl crate::progress::RestoreProgress for Tape {
        fn report(&self, stage: &str, done: u64, total: u64) { self.0.borrow_mut().push((stage.to_string(), done, total)); }
        fn pause(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + '_>> { Box::pin(async {}) }
    }
    #[tokio::test]
    async fn v346_a_restore_from_saved_state_reports_its_steps() {
        let (root_key, mnemonic) = RootKey::generate(Network::Regtest).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, test_config(), storage.clone()).await.unwrap();
        node.set_sync_state(SyncState::Ready);
        let _ = node.create_invoice(Some(1_000), "test", 3600);
        let cm_len = storage.get(CHANNEL_MANAGER_KEY).unwrap().expect("persisted").len() as u64;
        drop(node);
        let tape = std::rc::Rc::new(Tape(std::cell::RefCell::new(Vec::new())));
        crate::progress::set_sink(Some(tape.clone()));
        let again = LijNode::restore(RootKey::from_mnemonic(&mnemonic, Network::Regtest).unwrap(), test_config(), storage.clone()).await.expect("restored");
        crate::progress::set_sink(None);
        assert_eq!(again.get_channels().unwrap().len(), 0);
        let got = tape.0.borrow().clone();
        assert_eq!(got, vec![("manager".to_string(), 0, cm_len), ("ready".to_string(), cm_len, cm_len)], "no monitors: the manager step, then ready");
        let fresh: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let tape2 = std::rc::Rc::new(Tape(std::cell::RefCell::new(Vec::new())));
        crate::progress::set_sink(Some(tape2.clone()));
        let _n = LijNode::restore(RootKey::from_mnemonic(&mnemonic, Network::Regtest).unwrap(), test_config(), fresh).await.expect("fresh");
        crate::progress::set_sink(None);
        assert!(tape2.0.borrow().is_empty(), "no saved state: nothing to read, nothing reported");
    }
}

// ============================================================================
// Phase 3.7.H — Zombie monitor cleanup
// ============================================================================
//
// Methods for manually archiving force-closed ChannelMonitor entries from
// browser persistence storage. Used to clean up zombies — monitors whose
// underlying channels are fully resolved on chain but which LDK keeps
// re-engaging with on every wallet restart (causing chain_filter
// re-registration, broadcaster claim re-attempts, and noisy logs).
//
// Storage scheme (defined in persist.rs):
//   active key:   lij:monitor:{funding_txid}:{vout}
//   archived key: lij:monitor-archived:{funding_txid}:{vout}
//
// Archiving moves the encrypted blob from active to archived; the next
// wallet restart will not load archived monitors, eliminating their
// downstream effects.
impl LijNode {
    // ── v363 (S67, DP 2026-11-04 "Go on all"): WALLET TRUSTS LSP — the never-funded JIT channel ───────────────────
    // docs/design/jit-trust/wallet-trusts-lsp-v0.1.md §6; the rule and the persisted map live in crate::jit_funding.

    /// Is this monitor's channel one the wallet dropped as never funded? Every reader of `list_monitors()` asks.
    pub fn monitor_never_funded(&self, monitor: &lightning::chain::channelmonitor::ChannelMonitor<crate::signer::LijChannelSigner>) -> bool {
        let op = monitor.get_funding_txo();
        let key = crate::jit_funding::outpoint_key(&op.txid.to_string(), op.index as u32);
        self.never_funded.lock().map(|m| m.get(&key).map(|r| r.closed).unwrap_or(false)).unwrap_or(false)   // v364: only a DONE drop hides its monitor
    }

    /// The monitors that count: every monitor but the never-funded ones.
    pub fn live_monitor_ids(&self) -> Vec<ChannelId> {
        let cm = match self.chain_monitor.as_ref() { Some(c) => c, None => return Vec::new() };
        cm.list_monitors()
            .into_iter()
            .filter(|id| match cm.get_monitor(*id) { Ok(m) => !self.monitor_never_funded(&m), Err(()) => false })
            .collect()
    }

    /// One channel as the rule sees it (LDK's details, its monitor, the wallet's books).
    fn jit_channel_view(
        &self,
        c: &lightning::ln::channel_state::ChannelDetails,
        pending_txids: &std::collections::HashSet<String>,
        history_txids: &std::collections::HashSet<String>,
    ) -> crate::jit_funding::ChannelView {
        let our_claimable_sats: u64 = self
            .chain_monitor
            .as_ref()
            .and_then(|cm| cm.get_monitor(c.channel_id).ok())
            .map(|m| m.get_claimable_balances().iter().map(|b| b.claimable_amount_satoshis()).sum())
            .unwrap_or(u64::MAX);   // no monitor → the rule refuses ("owns sats") rather than guess
        let funding_known_to_books = c
            .funding_txo
            .map(|f| { let t = f.txid.to_string(); pending_txids.contains(&t) || history_txids.contains(&t) })
            .unwrap_or(true);   // no funding yet → treated as known: not this rule's case
        crate::jit_funding::ChannelView {
            is_outbound: c.is_outbound,
            confirmations_required: c.confirmations_required,
            confirmations: c.confirmations,
            our_claimable_sats,
            pending_inbound_htlcs: c.pending_inbound_htlcs.len(),
            pending_outbound_htlcs: c.pending_outbound_htlcs.len(),
            funding_known_to_books,
        }
    }

    /// The wallet's own books: the tier-2 walk's pending list and confirmed history, as txid sets.
    fn jit_books(&self) -> (std::collections::HashSet<String>, std::collections::HashSet<String>) {
        let pending: std::collections::HashSet<String> =
            crate::tier2_wallet::load_pending(&*self.storage).iter().map(|p| p.txid.clone()).collect();
        let history: std::collections::HashSet<String> = crate::tier2_wallet::load_view(&*self.storage)
            .map(|v| crate::tier2_wallet::derive_history(&v).into_iter().map(|h| h.txid).collect())
            .unwrap_or_default();
        (pending, history)
    }

    /// The queued `JitFundingAbandoned` messages, each judged by THE RULE (crate::jit_funding::refuse_reason) and, when
    /// nothing refuses, acted on: the map first, then the force close without a broadcast. Called every tick.
    fn jit_abandons_tick(&self) {
        let queued = self.cooperative_bridge.take_pending_abandons();
        let audit: Vec<(ChannelId, bitcoin::secp256k1::PublicKey, String)> = self.jit_audit_drops.lock().map(|mut q| std::mem::take(&mut *q)).unwrap_or_default();
        if queued.is_empty() && audit.is_empty() { return; }
        let cm = match self.channel_manager.as_ref() { Some(c) => c.clone(), None => return };
        let active_lsp = self.active_lsp.as_ref().map(|l| l.info.pubkey.to_lowercase());
        // v394 (the balance transfer): the provider this wallet is moving to counts as its provider for this rule too
        let move_hex = self.move_target_live().map(|t| t.info.pubkey.to_lowercase());
        let (pending, history) = self.jit_books();
        // v364: the audit's decisions, judged AGAIN here on the channel as it stands now (the async block's view was
        // taken before the provider answered — sats could have landed in between); the provider must be this wallet's
        // active provider and the channel's counterparty, as for the message
        for (chan_id, peer, op_key) in audit {
            let c = match cm.list_channels().into_iter().find(|c| c.channel_id == chan_id) {
                Some(c) => c,
                None => { log::info!("[jit-trust] AUDIT: channel {} (funding {op_key}) is gone already — nothing to drop", hex::encode(chan_id.0)); continue; }
            };
            let peer_hex = hex::encode(peer.serialize()).to_lowercase();
            let counterparty_hex = hex::encode(c.counterparty.node_id.serialize()).to_lowercase();
            let view = self.jit_channel_view(&c, &pending, &history);
            match crate::jit_funding::refuse_reason(peer_hex == counterparty_hex, active_lsp.as_deref() == Some(peer_hex.as_str()) || move_hex.as_deref() == Some(peer_hex.as_str()), &view) {
                Some(why) => log::warn!("[jit-trust] AUDIT: the drop of channel {} (funding {op_key}) is REFUSED on the fresh view — {why}; the channel stays (owned {} sats, {} in / {} out HTLC)", hex::encode(c.channel_id.0), view.our_claimable_sats, view.pending_inbound_htlcs, view.pending_outbound_htlcs),
                None => self.jit_drop_never_funded(&c.channel_id, &c.counterparty.node_id, &op_key, "audit"),
            }
        }
        for (sender, a) in queued {
            let sender_hex = hex::encode(sender.serialize()).to_lowercase();
            let op_key = crate::jit_funding::outpoint_key(&a.funding_txid.to_string(), a.output_index);
            let found = cm.list_channels().into_iter().find(|c| {
                c.funding_txo.map(|f| f.txid == a.funding_txid && f.index as u32 == a.output_index).unwrap_or(false)
            });
            let c = match found {
                Some(c) => c,
                None => {
                    log::warn!("[jit-trust] JitFundingAbandoned from {}… for funding {op_key}: no such channel — ignored", &sender_hex[..16]);
                    continue;
                }
            };
            let counterparty_hex = hex::encode(c.counterparty.node_id.serialize()).to_lowercase();
            let view = self.jit_channel_view(&c, &pending, &history);
            let sender_is_counterparty = sender_hex == counterparty_hex;
            let sender_is_active_lsp = active_lsp.as_deref() == Some(sender_hex.as_str()) || move_hex.as_deref() == Some(sender_hex.as_str());   // v394
            match crate::jit_funding::refuse_reason(sender_is_counterparty, sender_is_active_lsp, &view) {
                Some(why) => {
                    log::warn!(
                        "[jit-trust] JitFundingAbandoned from {}… for channel {} (funding {op_key}) REFUSED — {why}; the channel stays (owned {} sats, {} in / {} out HTLC)",
                        &sender_hex[..16], hex::encode(c.channel_id.0), view.our_claimable_sats, view.pending_inbound_htlcs, view.pending_outbound_htlcs
                    );
                }
                None => {
                    self.jit_drop_never_funded(&c.channel_id, &c.counterparty.node_id, &op_key, "message");
                }
            }
        }
    }

    /// Archive a stored ChannelMonitor by funding outpoint, removing it from
    /// the active monitor set. Used for cleaning up zombies — force-closed
    /// channels whose claim outputs were already swept (e.g. via BIP84) but
    /// which LDK keeps re-engaging with on each wallet restart.
    ///
    /// Returns Ok(true) if a monitor was archived, Ok(false) if no active
    /// monitor existed at the given outpoint, Err on storage failure.
    ///
    /// Note: this only modifies persistence. The chain_filter state for the
    /// current wallet session remains; a wallet restart picks up the cleaned
    /// state. For zombie cleanup, this is sufficient because the noise only
    /// manifests at restart-time (monitor reload triggers chain_filter
    /// re-registration and broadcaster re-arming).
    pub fn purge_force_closed_monitor(
        &self,
        funding_txid: bitcoin::Txid,
        output_index: u32,
    ) -> LijResult<bool> {
        let outpoint = lightning::chain::transaction::OutPoint {
            txid: funding_txid,
            index: u16::try_from(output_index).map_err(|_| {
                LijError::Node(format!(
                    "purge_force_closed_monitor: output_index {output_index} exceeds u16"
                ))
            })?,
        };
        let active_key = crate::persist::LijChannelMonitorPersister::monitor_key(&outpoint);
        let archived_key = crate::persist::LijChannelMonitorPersister::archived_key(&outpoint);

        let storage = self.storage_clone();
        let blob_opt = storage.get(&active_key).map_err(|e| {
            LijError::Node(format!(
                "purge_force_closed_monitor: storage.get({active_key}) failed: {e}"
            ))
        })?;

        match blob_opt {
            Some(blob) => {
                storage.set(&archived_key, &blob).map_err(|e| {
                    LijError::Node(format!(
                        "purge_force_closed_monitor: storage.set({archived_key}) failed: {e}"
                    ))
                })?;
                storage.delete(&active_key).map_err(|e| {
                    LijError::Node(format!(
                        "purge_force_closed_monitor: storage.delete({active_key}) failed: {e}"
                    ))
                })?;
                log::info!(
                    "purge_force_closed_monitor: archived {} -> {}",
                    active_key, archived_key
                );
                Ok(true)
            }
            None => {
                log::warn!(
                    "purge_force_closed_monitor: no active monitor at {}",
                    active_key
                );
                Ok(false)
            }
        }
    }
}

/// S45: blocks a pending cooperative close may wait before the wallet stops
/// holding LDK's commitment broadcast and lets the commitment go.
pub const COOP_HOLD_CEILING_BLOCKS: u32 = 144;

/// S45: blocks a cooperative close may sit in the mempool before the wallet
/// tries to pull it in with a CPFP child.
pub const COOP_CPFP_AFTER_BLOCKS: u32 = 3;

/// S45 (DP): the AUTOMATIC CPFP is a user dial (Dials → Speed up slow closes:
/// Off / Automatic), default OFF — a wallet action that spends the user's
/// coins is the user's decision. The manual Speed up button is always
/// available. Set from the page via `set_coop_cpfp_auto`.
pub static COOP_CPFP_AUTO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// v415 (S77, DP 2026-12-11, his item 3: "if speed up is selected and the app sees that the close will 90%+ likely be
/// in the next block since the mutual close, no speed up transaction is sent. If that block occurs and the transaction
/// is not in it, or the rate at any time changes before the first block after the mutual close changes to where it's
/// less than 90% probable, then the speed up transaction is sent."): IS THE SPEED-UP OF A MUTUAL CLOSE DUE NOW?
/// The wallet has a fee rate for a fast confirmation, not a likelihood. What stands for "very likely in the next
/// block": no block has passed since the close was seen AND the closing transaction's own fee rate (sats per 1000
/// weight units, rounded down) is at or above the fast rate. Anything else is due: a block has passed, the rate has
/// risen above the close's own, or the close's size cannot be read.
pub fn coop_fast_due(age_blocks: u32, parent_fee_sats: u64, parent_weight_wu: u64, target_kw: u32) -> bool {
    if age_blocks >= 1 || parent_weight_wu == 0 {
        return true;
    }
    parent_fee_sats.saturating_mul(1000) / parent_weight_wu < target_kw as u64
}

#[cfg(test)]
mod coop_fast_due_tests {
    use super::coop_fast_due;
    #[test]
    fn no_block_passed_and_the_close_pays_the_fast_rate_is_not_due() {
        // a closing transaction of 672 weight units (168 vB) paying 336 sats is 500 sats per 1000 weight (2 sat/vB)
        assert!(!coop_fast_due(0, 336, 672, 500));   // exactly at the fast rate
        assert!(!coop_fast_due(0, 336, 672, 253));   // above it (the fast rate at the floor)
    }
    #[test]
    fn the_fast_rate_above_the_closes_own_is_due() {
        assert!(coop_fast_due(0, 336, 672, 501));    // one sat per 1000 weight above
        assert!(coop_fast_due(0, 130, 672, 253));    // a close below the relay floor (193 per 1000 weight), an empty mempool
        assert!(coop_fast_due(0, 0, 672, 253));      // a close that pays nothing
    }
    #[test]
    fn a_block_that_passed_without_the_close_is_due_whatever_the_rate() {
        assert!(coop_fast_due(1, 336, 672, 253));
        assert!(coop_fast_due(7, 100_000, 672, 253));
    }
    #[test]
    fn a_close_whose_size_cannot_be_read_is_due() {
        assert!(coop_fast_due(0, 336, 0, 253));
    }
    #[test]
    fn the_rate_is_rounded_down_and_large_figures_do_not_overflow() {
        assert!(coop_fast_due(0, 335, 672, 499));    // 335 * 1000 / 672 = 498.5 → 498, below 499
        assert!(!coop_fast_due(0, 335, 672, 498));
        assert!(!coop_fast_due(0, u64::MAX, 672, u32::MAX));   // saturates, no panic
    }
}

/// S45: everything the CPFP needs, handed out so the work runs OUTSIDE the
/// wallet lock (network I/O).
pub struct CoopCpfpHandles {
    pub root_key: Arc<RootKey>,
    pub independent: Arc<IndependentClient>,
    pub network: Network,
    pub fee_estimator: Arc<LijFeeEstimator>,
    pub tip: u32,
    pub counter: u32,
}

/// S45: plan or send a CPFP child for one pending cooperative close.
/// `send == false` only computes (the button shows the fee before the tap);
/// `send == true` broadcasts. `force` skips the automatic mode's age and
/// spacing gates (the user's tap). Returns JSON:
/// {ok, can, reason, child_fee_sats, parent_rate_vb, target_vb, txid}.
pub async fn coop_cpfp(
    storage: Arc<dyn LijStorage>,
    h: CoopCpfpHandles,
    channel_id_hex: &str,
    send: bool,
    force: bool,
) -> LijResult<String> {
    coop_cpfp_mode(storage, h, channel_id_hex, send, force, false).await
}

/// v415 (S77): `coop_cpfp` with one more choice. `when_due == true` is "Faster" at a mutual close (the wallet user's
/// own choice, made before the close began): the chain is asked first whether the close has confirmed — then nothing
/// is planned or sent — and the speed-up is planned or sent only when `coop_fast_due` says it is due. When the chain
/// cannot be asked, nothing is sent this time. `when_due == false` is `coop_cpfp` as it was, line for line.
pub async fn coop_cpfp_mode(
    storage: Arc<dyn LijStorage>,
    h: CoopCpfpHandles,
    channel_id_hex: &str,
    send: bool,
    force: bool,
    when_due: bool,
) -> LijResult<String> {
    let log = ClosedChannelLog::new(storage.clone());
    let r = log
        .list()?
        .into_iter()
        .find(|r| r.channel_id_hex == channel_id_hex)
        .ok_or_else(|| LijError::Node("no closed-channel record with that id".into()))?;
    let done = |ok: bool, can: bool, reason: &str, fee: u64, prate: u64, target: u64, txid: Option<String>| -> String {
        format!(
            "{{\"ok\":{},\"can\":{},\"reason\":\"{}\",\"child_fee_sats\":{},\"parent_rate_vb\":{},\"target_vb\":{},\"txid\":{}}}",
            ok, can, reason.replace('"', "'"), fee, prate, target,
            txid.map(|t| format!("\"{}\"", t)).unwrap_or_else(|| "null".to_string())
        )
    };
    if !matches!(r.kind, CloseKind::Cooperative) || r.coop_close_tx_hex.is_none() {
        return Ok(done(true, false, "not a cooperative close this wallet signed", 0, 0, 0, None));
    }
    if r.closing_confirmed {
        return Ok(done(true, false, "already confirmed", 0, 0, 0, None));
    }
    if let Some(t) = r.cpfp_txid_hex.clone() {
        return Ok(done(true, false, "a speed-up child was already sent", 0, 0, 0, Some(t)));
    }
    let age = h.tip.saturating_sub(r.close_seen_height.unwrap_or(h.tip));
    if when_due {
        // v415: the chain itself first. A close that has confirmed needs no speed-up (the record learns of it at the
        // hold's next pass); a chain that cannot be asked means nothing is sent this time. A record that does not hold
        // its funding output (one written before that field was kept) cannot be asked about: the rule alone decides.
        if let Some(ftxo) = r.funding_txo_hex.clone() {
            let mut parts = ftxo.split(':');
            let ftxid_hex = parts.next().unwrap_or("");
            let fvout: u32 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            match h.independent.fetch_tx_outspends(ftxid_hex).await {
                Ok(spends) => {
                    let confirmed = spends
                        .get(fvout as usize)
                        .map(|sp| sp.spent && sp.status.as_ref().map(|st| st.confirmed).unwrap_or(false))
                        .unwrap_or(false);
                    if confirmed {
                        return Ok(done(true, false, "already confirmed", 0, 0, 0, None));
                    }
                }
                Err(e) => {
                    return Ok(done(true, false, &format!("the chain could not be asked: {e}"), 0, 0, 0, None));
                }
            }
        }
    }
    if !force {
        if !COOP_CPFP_AUTO.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(done(true, false, "automatic speed-up is off", 0, 0, 0, None));
        }
        if age < COOP_CPFP_AFTER_BLOCKS {
            return Ok(done(true, false, "too early", 0, 0, 0, None));
        }
        let last = r.cpfp_last_height.unwrap_or(0);
        if last != 0 && h.tip.saturating_sub(last) < 6 {
            return Ok(done(true, false, "spacing", 0, 0, 0, None));
        }
    }
    let parent = r
        .coop_close_tx_hex
        .as_deref()
        .and_then(|x| hex::decode(x).ok())
        .and_then(|b| bitcoin::consensus::encode::deserialize::<bitcoin::Transaction>(&b).ok())
        .ok_or_else(|| LijError::Node("stored cooperative tx does not parse".into()))?;
    let mut found: Option<(u32, u32)> = None;
    if let Ok(scripts) = crate::onchain_send::receive_scripts(&h.root_key, h.network, h.counter.saturating_add(20)) {
        'outer: for (vi, o) in parent.output.iter().enumerate() {
            for (idx, spk) in scripts.iter() {
                if *spk == o.script_pubkey {
                    found = Some((vi as u32, *idx));
                    break 'outer;
                }
            }
        }
    }
    let out_sum: u64 = parent.output.iter().map(|o| o.value.to_sat()).sum();
    let parent_fee = r.channel_capacity_sats.unwrap_or(out_sum).saturating_sub(out_sum);
    let parent_vsize = parent.vsize() as u64;
    let parent_rate_vb = if parent_vsize > 0 { parent_fee / parent_vsize } else { 0 };
    let target_kw = h.fee_estimator.get_est_sat_per_1000_weight(lightning::chain::chaininterface::ConfirmationTarget::UrgentOnChainSweep);
    let target_vb = ((target_kw as u64) + 249) / 250;
    let Some((vout, idx)) = found else {
        return Ok(done(true, false, "no output of ours in the cooperative tx", 0, parent_rate_vb, target_vb, None));
    };
    let out_value = parent.output[vout as usize].value.to_sat();
    let child_vsize: u64 = 11 + 68 + 31;
    let child_fee = (target_vb * (parent_vsize + child_vsize))
        .saturating_sub(parent_fee)
        .max(child_vsize * target_vb);
    if out_value <= child_fee + crate::onchain_send::DUST_THRESHOLD_SATS {
        return Ok(done(true, false, "the output is too small to fund a speed-up", child_fee, parent_rate_vb, target_vb, None));
    }
    if !force && target_vb <= parent_rate_vb + parent_rate_vb / 4 + 1 {
        return Ok(done(true, false, "not needed at the current fee rate", child_fee, parent_rate_vb, target_vb, None));
    }
    if when_due && !coop_fast_due(age, parent_fee, parent.weight().to_wu(), target_kw) {
        // v415: no block has passed since the close and it pays the fast rate or more — asked again at the next look
        return Ok(done(true, false, "not due: no block has passed since the close and it pays the fast rate", child_fee, parent_rate_vb, target_vb, None));
    }
    if !send {
        return Ok(done(true, true, "ready", child_fee, parent_rate_vb, target_vb, None));
    }
    let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| { rec.cpfp_last_height = Some(h.tip); });
    match crate::onchain_send::build_and_send_cpfp(&h.root_key, h.independent.clone(), &parent, vout, parent_fee, idx, target_kw).await {
        Ok((child, fee)) => {
            let child_c = child.clone();
            let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| { rec.cpfp_txid_hex = Some(child_c.clone()); });
            log::info!("coop-cpfp: {} child {} sent (fee {fee}; parent {parent_rate_vb} sat/vB, target {target_vb}, forced={force})", &r.channel_id_hex[..12.min(r.channel_id_hex.len())], &child[..12.min(child.len())]);
            Ok(done(true, true, "sent", fee, parent_rate_vb, target_vb, Some(child)))
        }
        Err(e) => Ok(done(false, true, &format!("send failed: {e}"), child_fee, parent_rate_vb, target_vb, None)),
    }
}

/// v416 (F2): one look at every stopped move's old channel (`move_close::MoveStop`) whose close is not in a block.
/// A transaction that spends the funding output is seen → noted (the provider's close, or any other); nothing is
/// published over it. None is seen and the time has come (`MoveStop::step`: ten minutes from the page's ask; at once
/// when the provider did not take the request; never while the chain cannot be read, short of one more wait) → the
/// wallet's own latest transaction is published from its monitor, exactly what the library did by itself before
/// v416, only later. The list is read again before it is written: the page's word may have been noted meanwhile.
#[cfg(target_arch = "wasm32")]
async fn move_stop_maintain(
    storage: Arc<dyn LijStorage>,
    indep: Arc<IndependentClient>,
    bc: Arc<LijBroadcaster>,
    fee: Arc<LijFeeEstimator>,
    cm: Option<Arc<LijChainMonitor>>,
    session_began: u64,
) {
    use crate::move_close::{load_stops, save_stops, StopStep};
    let now = current_time_secs();
    // (channel, the spend seen and whether it is in a block, published now)
    let mut found: Vec<(String, Option<(String, bool)>, bool)> = Vec::new();
    for s in load_stops(&*storage).iter().filter(|s| !s.confirmed) {
        let mut parts = s.funding_txo.split(':');
        let (Some(ftxid_hex), Some(vout)) = (parts.next(), parts.next().and_then(|v| v.parse::<u32>().ok())) else { continue };
        let Ok(funding_txid) = ftxid_hex.parse::<bitcoin::Txid>() else { continue };
        let short = &s.channel_id[..12.min(s.channel_id.len())];
        let (chain_read, spend) = match indep.fetch_tx_outspends(ftxid_hex).await {
            Ok(sp) => (true, sp.get(vout as usize).filter(|o| o.spent).map(|o| (o.txid.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| "unknown".to_string()), o.status.as_ref().map(|st| st.confirmed).unwrap_or(false)))),
            Err(e) => { log::warn!("move-stop: {short}: the chain could not be read ({e})"); (false, None) }
        };
        if let Some((txid, confirmed)) = spend {
            if s.spent_by.as_deref() != Some(txid.as_str()) || confirmed {
                log::info!("move-stop: {short}: the funding output is spent by {} ({}) — nothing is published by this wallet", &txid[..12.min(txid.len())], if confirmed { "in a block" } else { "in the mempool" });
            }
            found.push((s.channel_id.clone(), Some((txid, confirmed)), false));
            continue;
        }
        if s.step(now, session_began, chain_read, false) != StopStep::Publish { continue; }
        let outpoint = lightning::chain::transaction::OutPoint { txid: funding_txid, index: vout as u16 };
        let mut published = false;
        if let Some(cm) = cm.as_ref() {
            // monitors are keyed by channel id; find the one on this funding outpoint (as coop_hold_maintain does)
            let monitor = cm.list_monitors().into_iter().find_map(|cid| cm.get_monitor(cid).ok().filter(|m| m.get_funding_txo() == outpoint));
            if let Some(monitor) = monitor {
                let logger = std::sync::Arc::new(LijLogger);
                monitor.broadcast_latest_holder_commitment_txn(&bc, &fee, &logger);
                published = true;
            }
        }
        log::warn!("move-stop: {short}: nobody has closed the channel ({}) — this wallet's own transaction published={published}",
            if s.ask_failed { "its provider did not take the request" } else if s.asked_unix.is_some() { "ten minutes after its provider was asked" } else { "its provider was never asked" });
        if published { found.push((s.channel_id.clone(), None, true)); }
    }
    let mut list = load_stops(&*storage);
    let mut changed = false;
    for (id, spend, published) in found {
        let Some(s) = list.iter_mut().find(|s| s.channel_id == id) else { continue };
        if let Some((txid, confirmed)) = spend {
            if s.spent_by.as_deref() != Some(txid.as_str()) { s.spent_by = Some(txid); changed = true; }
            if confirmed && !s.confirmed { s.confirmed = true; s.confirmed_unix = Some(now); changed = true; }
        }
        if published { s.published_unix = Some(now); changed = true; }
    }
    let before = list.len();
    list.retain(|s| !s.is_over(now));
    if changed || list.len() != before {
        if let Err(e) = save_stops(&*storage, &list) { log::warn!("move-stop: the list could not be written: {e}"); }
    }
}

/// S45: maintenance of the cooperative-close hold (see `lij_coop_hold` in the
/// vendored LDK). For every Cooperative record whose closing tx has not
/// confirmed: confirmed spend → record the ACTUAL closing txid (relabel Force
/// if it is our own commitment) and release; spend pending in the mempool →
/// keep holding; no spend visible → rebroadcast our cooperative tx; past the
/// ceiling → release the hold and broadcast the holder commitment ourselves.
#[cfg(target_arch = "wasm32")]
async fn coop_hold_maintain(
    storage: Arc<dyn LijStorage>,
    indep: Arc<IndependentClient>,
    bc: Arc<LijBroadcaster>,
    fee: Arc<LijFeeEstimator>,
    cm: Option<Arc<LijChainMonitor>>,
    tip: u32,
    root_key: Arc<RootKey>,
    network: Network,
    counter: u32,
) {
    use lightning::chain::channelmonitor::lij_coop_hold;
    let log = ClosedChannelLog::new(storage.clone());
    let records = match log.list() {
        Ok(r) => r,
        Err(_) => return,
    };
    for r in records.into_iter().filter(|r| {
        matches!(r.kind, CloseKind::Cooperative)
            && r.coop_close_tx_hex.is_some()
            && !r.closing_confirmed
            && !r.hold_released
    }) {
        let Some(ftxo) = r.funding_txo_hex.clone() else { continue };
        let mut parts = ftxo.split(':');
        let Some(ftxid_hex) = parts.next() else { continue };
        let vout: u32 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        let Ok(funding_txid) = ftxid_hex.parse::<bitcoin::Txid>() else { continue };
        let short = &r.channel_id_hex[..12.min(r.channel_id_hex.len())];
        let age = tip.saturating_sub(r.close_seen_height.unwrap_or(tip));
        let spends = match indep.fetch_tx_outspends(ftxid_hex).await {
            Ok(s) => s,
            Err(e) => {
                log::warn!("coop-hold: {short}: outspends unavailable ({e}); keeping the hold");
                continue;
            }
        };
        let spend = spends.get(vout as usize).cloned();
        let (spent_by, confirmed) = match spend {
            Some(sp) if sp.spent => (
                sp.txid.clone(),
                sp.status.as_ref().map(|st| st.confirmed).unwrap_or(false),
            ),
            _ => (None, false),
        };
        if let (Some(stxid), true) = (spent_by.as_ref(), confirmed) {
            // ACTUAL: a spend confirmed. Record it, relabel if it is our commitment, release.
            let ours = r.holder_commitment_txid_hex.as_deref() == Some(stxid.as_str());
            let stxid_c = stxid.clone();
            let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| {
                rec.closing_txid_hex = Some(stxid_c.clone());
                rec.closing_confirmed = true;
                if ours {
                    rec.kind = CloseKind::Force;
                    rec.reason_description = format!(
                        "force close from this wallet: the cooperative close did not confirm and the wallet's commitment took its place (was: {})",
                        rec.reason_description
                    );
                }
            });
            lij_coop_hold::remove(&funding_txid);
            log::info!("coop-hold: {short}: funding spent by {} (confirmed, ours_commitment={ours}); hold released", &stxid[..12.min(stxid.len())]);
            continue;
        }
        if age >= COOP_HOLD_CEILING_BLOCKS {
            // Ceiling: stop waiting. Release the hold and let the commitment go.
            let outpoint = lightning::chain::transaction::OutPoint { txid: funding_txid, index: vout as u16 };
            let mut broadcast = false;
            if let Some(cm) = cm.as_ref() {
                // 0.2: monitors are keyed by channel id; find the one on this funding outpoint
                let found = cm.list_monitors().into_iter().find_map(|cid| cm.get_monitor(cid).ok().filter(|m| m.get_funding_txo() == outpoint));
                if let Some(monitor) = found {
                    let logger = std::sync::Arc::new(LijLogger);
                    monitor.broadcast_latest_holder_commitment_txn(&bc, &fee, &logger);
                    broadcast = true;
                }
            }
            lij_coop_hold::remove(&funding_txid);
            let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| {
                rec.hold_released = true;
            });
            log::warn!("coop-hold: {short}: cooperative close unconfirmed after {age} blocks (ceiling {COOP_HOLD_CEILING_BLOCKS}); hold released, commitment broadcast={broadcast}");
            continue;
        }
        match spent_by {
            Some(stxid) => {
                // INTENDED: pending in the mempool. Keep holding; make sure the record names it.
                if r.closing_txid_hex.as_deref() != Some(stxid.as_str()) {
                    let stxid_c = stxid.clone();
                    let _ = log.update_by_channel_id(&r.channel_id_hex, |rec| {
                        rec.closing_txid_hex = Some(stxid_c.clone());
                    });
                }
                log::info!("coop-hold: {short}: cooperative close {} pending in the mempool ({age} blocks); holding", &stxid[..12.min(stxid.len())]);
                // S45 CPFP (DP: a user dial, default OFF; the manual Speed up lives on the
                // on-chain face): the shared coop_cpfp() applies the automatic gates.
                let h = CoopCpfpHandles { root_key: root_key.clone(), independent: indep.clone(), network, fee_estimator: fee.clone(), tip, counter };
                match coop_cpfp(storage.clone(), h, &r.channel_id_hex, true, false).await {
                    Ok(j) => log::info!("coop-hold: {short}: automatic speed-up → {j}"),
                    Err(e) => log::warn!("coop-hold: {short}: automatic speed-up errored: {e}"),
                }
            }
            None => {
                // Not visible: rebroadcast our cooperative tx.
                if let Ok(raw) = hex::decode(r.coop_close_tx_hex.as_deref().unwrap_or("")) {
                    let txid_hex = r.closing_txid_hex.clone().unwrap_or_default();
                    bc.enqueue_raw(raw, txid_hex);
                    log::warn!("coop-hold: {short}: cooperative close not visible on-chain or in the mempool ({age} blocks); rebroadcast");
                }
            }
        }
    }
}

/// BOLT 12 STEP 1 (docs/design/bolt12/step1-r2.md, sections 3–5 and 12 (B)): THE ONE READING. For an invoice every
/// answer of `PayText` is held against the expression the send functions held before the reading was moved into one
/// place; for the handle of an offer's invoice the answers are the open form.
#[cfg(test)]
mod the_one_reading_tests {
    use super::*;
    use crate::offers::tests::{facts, hidden, hop, invoice_for, pk, NOW};
    use crate::storage::native_storage::MemoryStorage;
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use lightning::ln::channelmanager::RecipientOnionFields;
    use lightning::types::payment::{PaymentHash, PaymentSecret};
    use lightning_invoice::{Currency, InvoiceBuilder, RouteHint, RouteHintHop, RoutingFees};

    /// An invoice as a payee signs it: with or without an amount, route hints, the mark that allows shards.
    fn invoice(amount_msat: Option<u64>, hints: bool, mpp: bool, final_delta: u64) -> Bolt11Invoice {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
        let hint = RouteHint(vec![
            RouteHintHop { src_node_id: pk(3), short_channel_id: 0x0102_0304_0506_0708, fees: RoutingFees { base_msat: 1_000, proportional_millionths: 250 },
                cltv_expiry_delta: 80, htlc_minimum_msat: Some(1), htlc_maximum_msat: None },
            RouteHintHop { src_node_id: pk(4), short_channel_id: 42, fees: RoutingFees { base_msat: 0, proportional_millionths: 0 },
                cltv_expiry_delta: 144, htlc_minimum_msat: None, htlc_maximum_msat: Some(5_000_000) },
        ]);
        let b = InvoiceBuilder::new(Currency::Bitcoin)
            .description("the one reading".to_string())
            .duration_since_epoch(std::time::Duration::from_secs(1_790_000_000))
            .payment_hash(sha256::Hash::hash(&[0x07u8; 32]))
            .payment_secret(PaymentSecret([0x11; 32]))
            .min_final_cltv_expiry_delta(final_delta)
            .expiry_time(std::time::Duration::from_secs(900));
        let b = if hints { b.private_route(hint.clone()).private_route(RouteHint(vec![hint.0[1].clone()])) } else { b };
        let raw = match (amount_msat, mpp) {
            (Some(a), true) => b.amount_milli_satoshis(a).basic_mpp().build_raw(),
            (Some(a), false) => b.amount_milli_satoshis(a).build_raw(),
            (None, true) => b.basic_mpp().build_raw(),
            (None, false) => b.build_raw(),
        }.unwrap();
        Bolt11Invoice::from_signed(raw.sign::<_, ()>(|m| Ok(secp.sign_ecdsa_recoverable(m, &sk))).unwrap()).unwrap()
    }

    // ── the expressions the send functions held before (copied from them as they stood at engine v406) ──
    fn old_identity(invoice: &Bolt11Invoice) -> (PaymentHash, RecipientOnionFields) {
        if invoice.amount_milli_satoshis().is_some() {
            let (h, o, _route_params) = payment_parameters_from_invoice(invoice).unwrap();
            (h, o)
        } else {
            (PaymentHash(invoice.payment_hash().to_byte_array()), RecipientOnionFields::secret_only(*invoice.payment_secret()))
        }
    }
    fn old_route_hints_json(invoice: &Bolt11Invoice) -> Vec<serde_json::Value> {
        invoice.route_hints().iter().map(|hint| {
            serde_json::json!({
                "hop_hints": hint.0.iter().map(|hop| {
                    serde_json::json!({
                        "node_id": hex::encode(hop.src_node_id.serialize()),
                        "chan_id": hop.short_channel_id.to_string(),
                        "fee_base_msat": hop.fees.base_msat,
                        "fee_proportional_millionths": hop.fees.proportional_millionths,
                        "cltv_expiry_delta": hop.cltv_expiry_delta as u32,
                    })
                }).collect::<Vec<_>>(),
            })
        }).collect()
    }

    #[test]
    fn for_an_invoice_every_answer_is_the_expression_the_send_functions_held() {
        let mut seen = 0;
        for amount in [None, Some(1u64), Some(21_000), Some(4_493_506), Some(250_000_777)] {
            for hints in [false, true] {
                for mpp in [false, true] {
                    for final_delta in [18u64, 144, 2016] {
                        let inv = invoice(amount, hints, mpp, final_delta);
                        for text in [inv.to_string(), format!("  {}\n", inv)] {
                            let pay = pay_text(&text).unwrap();
                            assert!(matches!(pay, PayText::Invoice(_)) && pay.offer().is_none());
                            assert_eq!(pay.identity().unwrap(), old_identity(&inv));
                            assert_eq!(pay.payment_hash_bytes(), inv.payment_hash().to_byte_array());
                            assert_eq!(pay.amount_msat(), inv.amount_milli_satoshis());
                            assert_eq!(pay.dest_pubkey_hex(), hex::encode(inv.recover_payee_pub_key().serialize()));
                            assert_eq!(pay.final_cltv_delta(), inv.min_final_cltv_expiry_delta() as u32);
                            assert_eq!(pay.route_hints_json(), old_route_hints_json(&inv));
                            assert_eq!(pay.supports_mpp(), inv.features().map(|f| f.supports_basic_mpp()).unwrap_or(false));
                            assert_eq!(pay.supports_mpp(), mpp);
                            for k in [1usize, 2, 5] { assert_eq!(pay.plan_total_msat(123_456_789, k).unwrap(), 123_456_789, "a shard plan is made for the amount itself"); }
                            // the free readers: unchanged for an invoice
                            assert_eq!(invoice_amount_msat(&text, Some(7)).unwrap(), amount.unwrap_or(7_000));
                            assert_eq!(offer_quote_view(&text, 5, 6), (5, 6));
                            seen += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(seen, 5 * 2 * 2 * 3 * 2);
        // the hints really were there, in LND's form
        let h = pay_text(&invoice(Some(21_000), true, false, 144).to_string()).unwrap().route_hints_json();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0]["hop_hints"][0]["chan_id"], "72623859790382856");
        assert_eq!(h[0]["hop_hints"][0]["fee_proportional_millionths"], 250);
        // what is no invoice and no handle is refused with the words the send functions always used
        for not in ["", "lnbc1notaninvoice", "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrc", "hello"] {
            match pay_text(not) { Err(e) => assert!(e.to_string().contains("Invalid invoice"), "{not}: {e}"), Ok(_) => panic!("{not} was read") }
        }
    }

    #[test]
    fn for_the_handle_of_an_offers_invoice_the_answers_are_the_open_form() {
        let id = [0x71u8; 32];
        let h = hidden(5, 1_000, 2_500, 118, 1, u64::MAX, 2);
        crate::offers::asks().asked(id, &facts(), 5_000_123, None, None, crate::storage::now_ms());
        let now = crate::storage::now_ms() / 1000;
        assert!(crate::offers::asks().invoice_back(&id, invoice_for(5_000_123, true, vec![h.clone()], now, true), Some(&pk(1))));
        let text = crate::offers::handle_of(&id);
        let pay = pay_text(&text).unwrap();
        let of = pay.offer().expect("an offer's invoice").clone();
        assert_eq!((of.payee_msat, of.must_arrive_msat), (5_000_123, 5_013_623));
        assert_eq!(pay.identity().unwrap(), (PaymentHash([7; 32]), RecipientOnionFields::spontaneous_empty()), "the onion's own fields are empty: the hidden route carries them");
        assert_eq!(pay.payment_hash_bytes(), [7; 32]);
        assert_eq!(pay.amount_msat(), Some(5_013_623), "what must arrive at the hidden route's first node");
        assert_eq!(pay.dest_pubkey_hex(), hex::encode(pk(5).serialize()), "the destination is the hidden route's first node");
        assert_eq!(pay.final_cltv_delta(), 118 + 42);
        assert!(pay.route_hints_json().is_empty());
        assert!(pay.supports_mpp());
        assert_eq!(pay.plan_total_msat(5_013_623, 3).unwrap(), crate::offers::plan_total_msat(5_000_123, 1_000, 2_500, 3).unwrap());
        assert_eq!(pay.plan_total_msat(5_013_623, 3).unwrap(), (5_013_623u64 + 2_000 + 1_000 + 999) / 1_000 * 1_000);
        // the free readers
        assert_eq!(invoice_amount_msat(&text, Some(999)).unwrap(), 5_013_623, "a typed amount never rides with the handle");
        assert_eq!(offer_quote_view(&text, 5_013_623, 1_234), (5_000_123, 1_234 + 13_500), "Review: the payee's amount; the open route's fee and the hidden route's");
        // a handle nobody kept an invoice under
        let e = pay_text(&crate::offers::handle_of(&[0x72; 32])).err().unwrap().to_string();
        assert!(e.contains("offer:ask_again"), "{e}");
        assert!(invoice_amount_msat(&crate::offers::handle_of(&[0x72; 32]), None).unwrap_err().to_string().contains("offer:ask_again"));
        crate::offers::asks().forget(&id);
    }

    fn cfg() -> WalletConfig {
        WalletConfig { network: "bitcoin".into(), worker_url: "http://localhost".into(), backup_auth_token: "".into(),
            esplora_url: "http://localhost".into(), preferred_lsp_pubkey: None, route_pref: None, worker_reach: None }
    }

    #[tokio::test]
    async fn the_hidden_end_leaves_an_invoices_route_alone_and_finishes_an_offers() {
        let (root_key, _) = RootKey::generate(Network::Bitcoin).unwrap();
        let storage: Arc<dyn LijStorage> = Arc::new(MemoryStorage::new());
        let node = LijNode::new(root_key, cfg(), storage).await.unwrap();
        let open = || Route { paths: vec![Path { hops: vec![hop(1, 111, 2_000, 80), hop(5, 555, 5_013_623, 160)], blinded_tail: None }], route_params: None };

        // an invoice: not touched — the same hops, no tail, no parameters, as every send before this build
        let mut route = open();
        node.offer_hidden_end(&mut route, None).unwrap();
        assert_eq!(route, open());

        // an offer's invoice: the tail, the exact amounts, the true parameters
        let id = [0x73u8; 32];
        let h = hidden(5, 1_000, 2_500, 118, 1, u64::MAX, 2);
        crate::offers::asks().asked(id, &facts(), 5_000_123, None, None, crate::storage::now_ms());
        crate::offers::asks().invoice_back(&id, invoice_for(5_000_123, true, vec![h.clone()], crate::storage::now_ms() / 1000, true), Some(&pk(1)));
        let pay = pay_text(&crate::offers::handle_of(&id)).unwrap();
        let mut route = open();
        node.offer_hidden_end(&mut route, pay.offer()).unwrap();
        let tail = route.paths[0].blinded_tail.as_ref().expect("the hidden end is on");
        assert_eq!((tail.final_value_msat, tail.excess_final_cltv_expiry_delta), (5_000_123, 42));
        assert_eq!((route.paths[0].hops[1].fee_msat, route.paths[0].hops[1].cltv_expiry_delta), (13_500, 160));
        assert_eq!(route.paths[0].hops[0], hop(1, 111, 2_000, 80), "the wallet's own hop is as the send code made it");
        assert_eq!(route.get_total_amount(), 5_000_123);
        let params = route.route_params.as_ref().expect("handed over with its parameters");
        assert_eq!(params.final_value_msat, 5_000_123);
        assert!(matches!(&params.payment_params.payee, lightning::routing::router::Payee::Blinded { route_hints, .. } if route_hints == &vec![h.clone()]));

        // a route that hands too little: refused, and the route is as it was
        let short = || Route { paths: vec![Path { hops: vec![hop(1, 111, 2_000, 80), hop(5, 555, 5_013_622, 160)], blinded_tail: None }], route_params: None };
        let mut route = short();
        assert!(node.offer_hidden_end(&mut route, pay.offer()).unwrap_err().starts_with("route_hands_too_little:"));
        assert_eq!(route, short());

        // the guard against a second send for one payment hash reads the handle, and an invoice, as before
        assert_eq!(node.pending_payment_for_bolt11(&crate::offers::handle_of(&id)), None, "nothing is on its way");
        assert_eq!(node.pending_payment_for_bolt11(&crate::offers::handle_of(&[0x74; 32])), None);
        assert_eq!(node.pending_payment_for_bolt11(&invoice(Some(21_000), false, false, 144).to_string()), None);
        assert_eq!(node.pending_payment_for_bolt11("not an invoice"), None);
        crate::offers::asks().forget(&id);
    }
}

