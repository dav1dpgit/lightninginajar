// lij-wasm/src/lib.rs
// The WASM bindings layer. Everything marked #[wasm_bindgen] becomes a
// JavaScript function or class that the PWA can call directly.
//
// This is the complete API surface of Lightning-in-a-Jar from the PWA's perspective.
// The PWA imports this as an npm package and calls these functions.

#![cfg(target_arch = "wasm32")]

use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

/// v379 (S71): a promise whose every go on the browser's thread is measured (lij_core::perf) under the call's name.
fn timed_promise<F>(name: &'static str, fut: F) -> js_sys::Promise
where F: std::future::Future<Output = Result<JsValue, JsValue>> + 'static {
    future_to_promise(lij_core::perf::timed(name, fut))
}
use std::sync::Arc;

use lij_core::{
    storage::wasm_storage::LocalStorage,
    types::WalletConfig,
    wallet::LijWallet,
};

/// v393 (S72 Thu 2026-11-26, DP 07:44 "2. Yes"): THE WALLET'S LOCK ANSWERS "BUSY"; IT NEVER TRAPS.
/// The browser runs this engine on one thread. A call that takes the wallet while another call holds it across a
/// network wait can never get it by waiting — and std's Mutex does not wait there: `lock()` PANICS ("cannot
/// recursively acquire mutex"), which in WebAssembly is a trap. The page saw it as the error "unreachable": the call
/// was lost, and the engine's panic hook wrote a page error. Measured on v390 and v392: six 300 ms registry reads
/// through `list_lsps` → 14 panics, 12 page errors (docs/design/routes/sigcheck-r2.md §1).
/// Every lock of the wallet now goes through this type. `lock()` takes the wallet when it is free and answers
/// `WalletLockError::Busy` when it is held — an ordinary error the caller hands to the page (its text begins
/// WALLET_BUSY, the word the page already knows from the calls that used `try_lock`). No call site can trap on the
/// wallet's lock again, whichever call holds it.
pub(crate) struct WalletLock(std::sync::Mutex<LijWallet>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalletLockError {
    /// another engine call holds the wallet (across its own wait)
    Busy,
    /// an earlier fault left the lock broken (cannot happen where a panic is a trap; kept so nothing is assumed)
    Poisoned,
}

impl std::fmt::Display for WalletLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalletLockError::Busy => f.write_str("WALLET_BUSY: the wallet is in the middle of another step — ask again in a moment"),
            WalletLockError::Poisoned => f.write_str("the wallet's lock was left broken by an earlier fault — reload the page"),
        }
    }
}

impl WalletLock {
    pub(crate) fn new(wallet: LijWallet) -> Self { WalletLock(std::sync::Mutex::new(wallet)) }

    /// The wallet, when no other call holds it. Never waits and never panics. A refusal is counted (Diagnostics,
    /// Performance), so a call that keeps the wallet through a wait shows up in numbers.
    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, LijWallet>, WalletLockError> {
        match self.0.try_lock() {
            Ok(g) => Ok(g),
            Err(std::sync::TryLockError::WouldBlock) => {
                lij_core::perf::count("engine calls answered WALLET_BUSY: another call held the wallet");
                Err(WalletLockError::Busy)
            }
            Err(std::sync::TryLockError::Poisoned(_)) => Err(WalletLockError::Poisoned),
        }
    }

    /// The same, for the callers that expect to be refused and deal with it themselves (the tick, inbound bytes, the
    /// synchronous getters): not counted.
    pub(crate) fn try_lock(&self) -> Result<std::sync::MutexGuard<'_, LijWallet>, WalletLockError> {
        match self.0.try_lock() {
            Ok(g) => Ok(g),
            Err(std::sync::TryLockError::WouldBlock) => Err(WalletLockError::Busy),
            Err(std::sync::TryLockError::Poisoned(_)) => Err(WalletLockError::Poisoned),
        }
    }
}

// Thread-local storage for internal WebSocket callbacks to reach the wallet
// without round-tripping through JS.
thread_local! {
    static CURRENT_WALLET_INNER: std::cell::RefCell<Option<Arc<WalletLock>>>
        = std::cell::RefCell::new(None);
}

fn set_current_wallet_inner(inner: Arc<WalletLock>) {
    // v219 (DEFECT B, F4): a replaced instance's sockets must not keep feeding
    // the new PeerManager. Close them first; WS_MAP entries leave via their
    // own on_close path.
    ws_transport::close_all_sockets();
    CURRENT_WALLET_INNER.with(|slot| *slot.borrow_mut() = Some(inner));
}

fn current_wallet_inner() -> Option<Arc<WalletLock>> {
    CURRENT_WALLET_INNER.with(|slot| slot.borrow().clone())
}

/// v227 (S43, speed): the event pass, run on the turn after inbound bytes.
/// try_lock only — if a send or the tick holds the wallet, the tick catches
/// up within a second exactly as before. Events seen ⇒ write the resulting
/// messages (claim / fulfill) now and flag the manager dirty so the next
/// tick's persistence fires as if the tick had seen them.
thread_local! {
    /// v227: at most ONE early pass queued at a time — a burst of inbound
    /// frames schedules one pass, not one per frame.
    static EARLY_PASS_PENDING: std::cell::Cell<bool> = std::cell::Cell::new(false);
}

fn schedule_early_event_pass() {
    if EARLY_PASS_PENDING.with(|c| c.replace(true)) { return; }
    wasm_bindgen_futures::spawn_local(async {
        EARLY_PASS_PENDING.with(|c| c.set(false));
        early_event_pass();
    });
}

fn early_event_pass() {
    let _perf = lij_core::perf::scope("early_event_pass");   // v379
    let inner = match current_wallet_inner() {
        Some(i) => i,
        None => return,
    };
    let wallet = match inner.try_lock() {
        Ok(w) => w,
        Err(_) => return,
    };
    let node = wallet.node();
    match node.process_channel_events() {
        Ok(true) => {
            node.mark_manager_dirty();
            node.pump_outbound();
        }
        Ok(false) => {}
        Err(e) => log::debug!("early_event_pass: skipped ({e})"),
    }
}

// ── Initialization ───────────────────────────────────────────────────────────

#[wasm_bindgen(start)]
pub fn lij_init() {
    console_error_panic_hook::set_once();
    console_log::init_with_level(log::Level::Debug).ok();

    let dispatcher: std::sync::Arc<dyn lij_core::peer::SocketDispatcher> =
        std::sync::Arc::new(ws_transport::WsDispatcher);
    if let Err(e) = lij_core::peer::set_dispatcher(dispatcher) {
        log::error!("Failed to register WebSocket dispatcher: {e}");
    }

    log::info!("Lightning-in-a-Jar WASM initialized");
}

/// Build version of THIS compiled WASM binary. The frontend compares it to its
/// own LIJ_FRONTEND_VERSION; a mismatch means the deployed binary is stale
/// (an incremental build that skipped WASM regen). Bump on every WASM rebuild.
#[wasm_bindgen]
pub fn wasm_build_version() -> String {
    "phase11-v419".to_string()  // v419 (S78 Thu 2026-12-17, DP's rulings of that day on docs/design/nwc/nwc-instant-ok-r2 … r6.md; his word "Go. Build and get it done here."): NWC — THE PROVIDER ANSWERS A ZAP AT ONCE, THE WALLET'S HALF, AND THE NWC FEE CAP. (1) The store gains the wallet user's choice, "Answer at once" for a connection, and the zaps the provider answered and this wallet took over (held): taken whatever their age, handed out to be paid inside the wallet's own limits, their end kept with its reason; a change of provider closes each one not paid as "not paid" (switched) and turns the choice Off. (2) The keys' message (lijox.nwc_instant_set) is built, encrypted (NIP-44 v2, a one-time key, to the provider's memory key) and sent by the engine itself inside the Lightning connection; a service secret leaves the store in that message alone, and never crosses to the page. (3) THE NWC FEE CAP — the larger of 10 sats and 1% of the amount — for every payment a Nostr app asked for: the engine knows such a payment by its payment hash (noted when the request is opened or the held zap handed out); the route request then names fee_limit_sat, and a route whose whole fee (the provider's own hop included, every shard together) is above the cap is not handed to the Lightning library — the send ends at once, not paid (nwc_fee_over_cap / nwc_no_route_in_cap). THE ONE CHANGE TO THE SEND PATH: with no entry for a payment's hash — every send that is not an NWC payment — the route request is built as before and nothing is compared. New calls: nwc_fee_cap, nwc_instant_set_choice / _set_conn / _sync / _take / _next / _result / _reported / _retry / _dismiss / _rows; nwc_list says instant_on and each connection's instant. open_request is not changed.
    // "phase11-v418".to_string()  // v418 (S78 Tue 2026-12-15, DP 13:21 "2. Yes" to "the wallet keeps the old terms unless the sync carries the subscriber's own signed accept"): A SYNC ANSWER NO LONGER MAKES OTHER TERMS A SUBSCRIPTION'S TERMS ON THE PLAN KEY'S SIGNATURE ALONE. FOUND by reading in v417's build (apply_sync_view, since format round 3; adopt_terms before it): terms this wallet did not hold, carried by a sync answer and signed by the plan key, replaced the record's terms at once — terms nobody accepted could arrive with no Accept step. NOW (subscriptions.rs): the answer may carry `own`, the subscriber's own signed agreement or accept for those terms as the merchant took it (read_own, OwnSigned); own_holds checks plan, key, version, that the digest signed is the digest of the carried terms or of the same terms under another node that is paid (a plan that moved), and the subscription key's signature — only then are the terms the record's. Without it the record keeps its terms, the carried terms are kept beside them (SubRecord.behind, the card's `behind`), Pay waits (terms_behind) and the wallet user's tap decides (Store::behind_use, export subs_behind_use). adopt_terms (a plan fetched again) brings terms for that look too and no longer replaces. take_moved is unchanged (a provider-only change is followed with the plan key's "moved" record). Tests: s78_sync_terms_need_the_subscribers_own_signature, s78_own_signature_under_another_node, the older s71 test brought up. No change to any payment path, to the node, or to the on-chain wallet.
    // "phase11-v417".to_string()  // v417 (S78 Tue 2026-12-15, DP 06:04 "On your six positions, agreed with all six. Go." — F4 of balance-transfer-r6/r9, format round 6 of LIJOX Subscriptions: a seller's plans move to another provider (every version signed again for the new node, the "moved" record, the carried entries; the phone now keeps each subscriber's signed agreement), a subscriber's wallet follows a "moved" record only with every check, a "closed" record, the refund address after the seller ended. No change to the checks on an invoice, to the sending of a payment or to the taking of one.)
    // "phase11-v416".to_string()  // v416 (S78 Mon 2026-12-14, DP 18:35 "Do all of the LSP switch and channel close fixes in one go, F1 through F7, first. Now."; 20:02 "we did all the plans already, so carry on to the end"; his rulings of 12-12 in docs/design/balance-transfer/balance-transfer-r6.md): (1) F2 — A MOVE THAT STOPS AFTER THE OLD CHANNEL'S CLOSE WAS ASKED FOR no longer ends in this wallet's own close by force at once. The old channel is closed on this phone WITHOUT PUBLISHING (move_close_end → move_stop_begin; the wallet keeps its signed transaction and its watch), a record is written (move_close::MoveStop, lij_move_stops_v1), the page asks the old provider to close that one channel (adapter 0.153.0: its transaction pays this wallet at once, to an address of the 12 words) and says so (move_stop_asked); the engine publishes the wallet's own transaction only when nobody has closed the channel ten minutes after that request — at once when the provider did not take it — and never over a close it can see (move_stop_maintain, every 30 ticks). Only a channel whose close THIS MOVE asked for (`close_asked` on the move's record), that is shutting down and carries no payment; a channel whose close the move never asked for — or that its provider is closing to an address of the 12 words — is left as before; a released move is not touched. New exports: move_stops_json, move_stop_asked. (2) F5 — ONE NEVER-FUNDED LIST FOR JIT, MIX AND A MOVE: a pool channel dropped after its funding output was named (Mix, or the new channel of a move) goes on the list JIT keeps (pool_drop_never_funded), so its monitor leaves the kit, the balances and the sweeps and is archived at the next start; the Black start kit carries the list (`never_funded`), a merge joins the lists of every copy and no longer carries a channel only a held kit has whose funding is on it (kit_merge::merge; report `never_funded_dropped`). (3) THE ON-CHAIN SEND'S MINIMUM, FOUR FAULTS (DP 21:52 "Fix four and keep the 1-sat minimum, with the next engine release"; onchain_send::plan_send): the minimum an output carries is the destination's own (dest_min_sats: 294 sats to a bc1q… address, 330 to a taproot, P2WSH or silent-payment address, 540 to a P2SH address, 546 to a legacy address — until v415 one figure, 294, for all); it is asked of ONE recipient too (until v415 only of several: a send under it was built and no node relayed it); a Max whose remainder is EXACTLY the minimum is sent (`<=` refused it); a Max whose remainder is under the minimum says how much is left and what the minimum is (it said "nothing left to send after the fee"). The 1 sat/vB fee floor and the rounding of a rate are as they were. (4) THE FEE COUNTS THE REAL SIZE OF EACH RECIPIENT'S OUTPUT (DP 22:07 "Yes"; dest_extra_vbytes): until v415 every ordinary address counted as a 31-byte output, so a send to a taproot or P2WSH address paid for 12 bytes less than it has — 110 sats for 122 virtual bytes at the floor, 0.90 sat/vB — and a legacy or P2SH address for 3 or 1 less. A send to a bc1q… address pays what it always did. No Lightning payment path is changed.
    // "phase11-v415".to_string()  // v415 (S77 Fri 2026-12-11, DP 07:11 "Fix UX items 2,3,4,6,7,8,9,10, all in one pass. Go"): (1) "FASTER" AT A MUTUAL CLOSE SENDS THE SPEED-UP ONLY WHEN IT IS DUE (his item 3) — coop_cpfp_when_due (lij_core::node::coop_cpfp_mode, coop_fast_due): the chain is asked first whether the close has confirmed (then nothing is sent); nothing is due while no block has passed since the close was seen AND the closing transaction's own fee rate (sats per 1000 weight, rounded down) is at or above the fast rate — the wallet has a fee rate, not a likelihood, and this stands for "very likely in the next block"; a block that passes without the close, or a fast rate above the close's own, makes it due; a chain that cannot be asked sends nothing this time. coop_cpfp (Speed up in the close's details, the automatic dial) is as it was, line for line. (2) THE SYNC CALL THAT FINISHES THE ON-CHAIN HISTORY HANDS BACK AT ONCE (his item 2): it scans no silent-payment block, so the page hears "history complete" at that moment; the next call scans. Nothing stored changes shape.
    // "phase11-v414".to_string()  // v414 (S76 Thu 2026-12-10, DP 16:19 "Yes on both"): (1) THE PAYER'S NOTE OF A PAYMENT THAT CAME ON THIS WALLET'S STATIC INVOICE is kept for its row in RECENT — read where the payment HAS BEEN TAKEN (the PaymentClaimed arm), never where a payment is taken or sent back; only a note that is not one of this wallet's own entry tags, not blank, and only when no record exists for the hash; its first 280 letters. (2) A static invoice that names more than 6 routes for "a payment is waiting" is no longer refused at Send: the first 6 are handed to the provider (lijox.offer_hold takes 1 to 6). No other line changes.
    // "phase11-v413".to_string()  // v413 (S76 Thu 2026-12-10, BOLT 12 Step 3, the PAYING side — DP 2026-12-09 16:22 "offline holds where the capital wasn't tied up beyond the payer's node", 22:03 "Agree on at most 3 days"; 2026-12-10 01:19 "continue on through 2, 3 and 4. Be careful"; docs/design/bolt12/step3-r3.md sections 3 and 4, step3-r5.md): A PAYMENT ON A STATIC INVOICE IS HELD AT THIS WALLET'S OWN PROVIDER UNTIL THE PAYEE'S WALLET OPENS. (1) offers.rs: a static invoice that answers one of this wallet's own requests is put aside (offers_stage0.rs — it is NOT handed to the library, whose own async sending this wallet could not move) and held against the request at the node's next look (Asks::static_back: for the same code as the request — the library's own test, lij_is_from_same_offer, a public door added to the library copy — and in date); the request itself is kept from the moment it is made (set_request), because the payment carries it inside; the payment's secret is 32 fresh random bytes picked here and its SHA-256 is the payment hash; OfferPay.held carries the secret, the request, the hold's blocks (HOLD_BLOCKS = 432, about 3 days) and the payee's routes for "a payment is waiting". TAKEN ONLY WHEN THIS WALLET'S PROVIDER HOLDS PAYMENTS (it serves lijox.offer_hold, read when the request is made): otherwise the static invoice is not used and the invoice that follows it is — the payment goes exactly as before v413. (2) node.rs: the hold's blocks are added where the wallet's own added blocks go (hide_ends — the last open hop's delta and what the payee is told); at the two single-route send sites a held payment goes out by the library's twin lij_send_async_with_route (added with v412) — every other payment reaches the unchanged send_payment_with_route lines; a held payment is never split (the shard site refuses it). (3) the send loop: the hold is asked of the provider BEFORE anything is sent (lijox.offer_hold; no plain yes — nothing is sent, in plain words); one try; the page is told it is held (the "held" event, "async": true) and the engine waits for the outcome as it does for a held payment; when it comes back the provider says how the hold ended (lijox.offer_hold_state: cancelled, ran out, sent on and refused, not taken). (4) for the page: offer_hold_cancel(payment_hash), offer_hold_state(payment_hash); offer_state says "held": true with "hold_blocks"; offer_ask_inside takes the static invoice that comes beside the invoice from a payee at this wallet's own provider. NOT CHANGED: every payment on an invoice (BOLT 11, a BOLT 12 invoice of today), the shard path, the route asks, the retry rules, the hold at a payee's provider.
    // "phase11-v412".to_string()  // v412 (S76 Thu 2026-12-10, BOLT 12 Step 3, the RECEIVING side — DP 2026-12-09 17:49 "Way 2 sounds good.", 17:52 "Go with Step 3. Get it all done."; 2026-12-10 01:07 "Go on 1"; docs/design/bolt12/step3-r3.md section 2, step3-r5.md): THIS WALLET'S STATIC INVOICE, AND AN ASYNC PAYMENT ON IT IS TAKEN. (1) the library copy, the ONE changed place (ln/channelmanager.rs, the AsyncBolt12Offer arm — two lines added, none removed): when the library's own check of the payer's request fails, the payment is still taken if the multiple use invoice the request names is signed by one of THIS WALLET'S OWN keys for such invoices (way 2: the Step 2a signing key stays); added beside it: lij_set_own_offer_keys, lij_async_payment_paths, StaticInvoiceBuilder::lij_for_offer_with_keys, InvoiceRequest::lij_verify_as_own, BlindedMessagePath::lij_path_key_at_last, and — for the paying side, not called yet — lij_invoice_request_of and lij_send_async_with_route. (2) node.rs: the library is told the wallet's own keys (offer numbers 0 to 7) at every start; offer_recv_static makes the static invoice for the wallet's first code — signed with the code's key, good for 30 days, 144 blocks stated for the last hop, its routes for "a payment is waiting" ending AT THE PROVIDER (straight, and through the provider's channel node) with the path keys they arrive with there; offer_recv_static_due / _handed / offer_recv_note_async; the state says `async` and `static_made_at`. (3) offers_recv.rs: waiting_routes, static_made_from, static_due; three fields of the record, not written while empty. (4) this file: offer_recv_sync notes the helper's word (`async`, `static_until`) and, after a sync that went through, hands a due static invoice over (lijox.offer_static); what the sync answers is unchanged. NO SENDING LINE AND NO LINE OF THE PAYMENT ARMS IS CHANGED: an async payment arrives with its secret and is taken by the arm that takes a payment with a secret today. Library tests ln/lij_async_tests.rs (5); lij-core offers_recv v412 and the node-level test.
    // "phase11-v411".to_string()  // v411 (S76 Wed 2026-12-09, BOLT 12 Step 2b — DP 11:40 "Go on 2b. All the way to the end."; docs/design/bolt12/step2b-r2.md, -r3.md): A PAYMENT ON THIS WALLET'S CODE OPENS A NEW CHANNEL WHEN THE WALLET HAS NO ROOM FOR IT (also a wallet with no channel, D15). The provider holds the payer's payment, opens the channel and sends its own plain payment on the entry's hash for the invoice's amount less its opening fee. (1) offers_recv.rs: the wallet user's switch (On unless turned Off) and fee limit (10,000 sats unless set, D12) and the helper's word in RecvStore; `decide` takes the fee — ONLY the provider's own plain payment may be under the invoice's amount, by the fee the helper's record states, within the limit; `issued_for` reads `jit_fee_msat` and `index`. (2) node.rs: each stock entry carries the payment address value the library gave for its hash; a wallet with no channel hands entries with no route; offer_recv_check lets a wallet with no channel have the code where a payment may open one; EXISTING PAYMENT CODE — ONE BRANCH ADDED to the arm that handles a payment on a hash the library holds no secret for, after its searches and before the payment would go back: the hash is looked for among the wallet's last 512 entry numbers and, found, the payment waits for its amount check as in 2a (a restored wallet its helper has not answered yet: the number is read from the helper's record). (3) FOUND WHILE BUILDING, 2a's ROUTES: they stated the library's least, 42 blocks, for the last hop, and the library refuses a payment whose last block is 40 or fewer ahead — a payment held for a closed wallet for more than a block or two arrived too late unless its payer added blocks. The routes now state 144 (the figure beside the route; nothing in its hidden part changes), and a stock made before is made again once (`made_from` ends in v2). Shown in the library copy: lij_offer_jit_tests.rs (4 tests). No library line changed.
    // "phase11-v410".to_string()  // v410 (S76 Wed 2026-12-09, BOLT 12 Step 2a, round 6 — DP 07:30 "D16 Agreed … D18 Agreed … Yes"; 08:25 "Keep going. Get 2 done"): THIS WALLET'S CODES FOR AN AMOUNT AND A MEMO. offers_recv::build_code — the first code's signing key and routes, the amount, the memo as the description, and in the metadata record the check value the provider's helper answers it by (lijox-offers 0.2.0; the same bytes as offers-core's code_make, held to a code the core made); Node::offer_recv_code (nothing asked, nothing kept: the same inputs give the same code), offer_is_mine (a wallet does not pay itself), the state's `codes` (the helper's own word at each sync). NO payment line is changed: a payment on such a code arrives on the wallet's stock like any other and is taken by the same check. docs/design/bolt12/step2a-r6.md.
    // "phase11-v409".to_string()  // v409 (S76 Wed 2026-12-09, BOLT 12 Step 2a, Build 3 — DP 00:05 "Go on the builds. and release it when done."; 02:22 "Go on next (Build 3). Get it done."; docs/design/bolt12/step2a-r3.md section 5, -r4.md): THIS WALLET'S OWN OFFER, PAID WHILE THE WALLET IS CLOSED. The wallet makes an offer signed by a key derived for it (no node's key) whose routes for the ask end at the provider, and a stock of entries — a payment hash whose secret stays on the phone, with a ready-made hidden payment route; the provider's offers helper issues invoices on them (lijox.offer_put / offer_entries / offer_issued, adapter 0.150.1, helper 0.1.2). A payment that arrives on an entry WAITS for its amount check and is taken only when at least the invoice's amount arrived. A payer at the same provider asks inside the Lightning connection (lijox.offer_invoice). The library copy: three ADDED functions (lij_ending_at, lij_create_blinded_payment_paths, lij_payment_paths_for_hash). EXISTING PAYMENT CODE: one added arm in the event pass (such a payment is neither taken nor sent back there).
    // "phase11-v408".to_string()  // v408 (S76 Wed 2026-12-09, BOLT 12 Step 2a, Build 1 — DP 00:05 "D9: Yes … Go on the builds. and release it when done."; docs/design/bolt12/step2a-r3.md section 4): THE TEST SWITCH IS GONE — every wallet tells its provider the one optional feature "takes onion messages" and takes and sends them. Out: the switch (offers_stage0 set_on / is_on, lij-wasm set_bolt12_test), Stage 0's drop (arm, fire, the line in connect_to_peer that kept a wallet away), the test calls bolt12_stage0_arm_drop / _make_offer / _request_invoice, the BOLT12_TEST_OFF refusal of offer_ask. The Record stays (D9). No send, receive, hold or channel line is changed.
    // "phase11-v407".to_string()  // v407 (S76 Tue 2026-12-08, BOLT 12 Step 1 — DP 06:51 "Fold it in now and test it well … 1a and 1b together"; 06:56 "Be thoughtful on your work; you are touching a lot of payment rails"; 08:35 "Go."; docs/design/bolt12/step1-r2.md): (1) A WALLET PAYS AN OFFER THROUGH ITS ONE SEND PATH, behind the BOLT 12 (test) switch. Every send function that parsed the invoice text reads it in ONE place (pay_text): for an invoice the same expressions, moved; for the handle of an offer's invoice (offerpay:<request id>) a plain payment to the first node of the chosen hidden route. Directly before a route is handed to the library the hidden end is put on (exact amounts; 42 added blocks; the true parameters) — for an invoice that step does nothing. Shards, the fit to each channel and the refusals are the existing code. The ask takes a quantity and a note. (2) 1b: offer_reach (the provider's lijox.onion_peers / lijox.onion_connect, adapter 0.149.0) and routes back that start at the provider's channel nodes. (3) THE SWEEP ID REPAIR (DP 05:46 "the wrong sweepID fix — do that in the next engine build"): a closed channel's "Sweep tx" is the transaction that pays this wallet's own on-chain address, looked for once the sweeper has sent it; a record that named another transaction is put right. (4) The Record: "the connection is back" and the arrival of a Lightning payment for this wallet's offer.
    // "phase11-v406".to_string()  // v406 (S76 Mon 2026-12-07, DP 21:31 an alert "60,382 sats returning from Lightning * soon" on a wallet whose two closes by force were 6 and 7 days old; 22:36 "Go on the fixes. Make sure you don't break anything."): THE SWEEPER IS ASKED. Since the move to library 0.2 (S45/S46) the sweeper builds and sends its spend only inside regenerate_and_broadcast_spend_if_necessary, which the library's own background program calls on a timer; this engine has its own loop and never called it, so an output of this wallet's OWN close transaction (the only kind that needs a sweep) stayed "pending_broadcast" for good. Seen on the chain (both outputs unspent) and in the wallet's report (the sweeper at the newest block, two outputs pending, the broadcaster empty, the wallet's own trial of the spend OK). Now background_tick asks every 30 ticks (lij_core::sweeper::ask_sweep, sweep_ask_due — the library's own interval); the library sends at most once per output per block and nothing for a wallet with no such output. Nothing else changed. Tests: node::v406_sweep_tests (a real node's sweeper, keys, storage and broadcaster through background_tick).
    // "phase11-v405".to_string()  // v405 (S76 Mon 2026-12-07, DP 19:20 "BOLT 12 is GO. 1. Go for Stage 0"; 19:53 "I prefer it live, not in a test branch … merge the BOLT-12 work to main now, or is that too risky?" — docs/design/bolt12/stage0-r1.md, -r2.md): BOLT 12 STAGE 0'S TEST PARTS, BEHIND A SWITCH THAT IS OFF. 1 offers_stage0.rs: the library's onion messenger stands in the peer manager's onion-message slot behind SwitchedOnion; the switch (set_bolt12_test, read once when the peer manager is made) is OFF unless the wallet's user turns "BOLT 12 test" on in Dials. Off, the engine is as v404 on the wire: no new feature told to the provider, no onion message taken or sent, the messenger's timer and events not run, every test call refused with BOLT12_TEST_OFF. 2 On: a router of our own for onion messages (the library's sends straight to the destination's first node; a LiJ wallet connects to its provider only, so the path is the provider, then that node), a recorder in front of the channel manager as the offers handler, and the test calls — make an offer, ask an offer for an invoice (the invoice that comes back is recorded and NOT paid: manually_handle_bolt12_invoices, Event::InvoiceReceived, then given up), the record, each channel's facts for a hidden route, and test 2's drop (after this wallet gives an invoice its connection is dropped and connect_to_peer refuses for up to 120 s, so the payment meets the adapter's own hold). No payment code and no channel code is changed. lij-core tests: the question out through a forwarding node and its answer back; the library's own router hands the provider nothing; the switch off tells no feature and passes nothing.
    // "phase11-v404".to_string()  // v404 (S76 Mon 2026-12-07, DP 12:45 "Go on repairs as recommended (1, 3, 4 and 8)"; 12:57 "go on the three rounds, the findin1 defaults and doing it all with one engine release"; 13:50 "Go on F and continue" — docs/design/public-keys/public-keys-repair-r1/-r2/-r3.md, docs/design/black-start/kit-write-word-r1.md; the public key review of 12-07, findings 1 and 8): (1) THE BACKUP KEY. The key that named and signed for a wallet's cloud copy was the key at m/525h, whose private half is the seed the Lightning library builds every Lightning key from; its public half went out with every backup request. A wallet now has a backup key of its own (HKDF over the master secret under its own salt; the parent of nothing); a copy's name is sha256 of its public half; the challenge is asked for by that name in a body. A WALLET FROM BEFORE v404 MOVES at its first cloud request: it asks the store, by a hash, what is held under the old name, and where a copy is held sends one request signed by both keys — the store renames what it holds and leaves a pointer under the old name, so nothing is uploaded, the copy's number goes on unbroken, and a second phone on an older build is still told the newest number. Until the store takes the move the wallet goes on under the old key exactly as v403 did. A wallet made by v404 is born on its backup key. A restore asks under the backup key, then (by the hash) the old name. The copy's label is the name once moved. pull_backup (the key in an address; never called) is gone; a log line no longer prints the m/525h public key. (2) THE WRITE WORD: black_start_write_word(holder) — a word for each holder of the Black start kit, made by a hash from the 12 words (the page sends it; the holders' rule is adapter 0.148.0). NOT CHANGED: the Lightning library's seed (m/525h, as ever — it cannot change without new channels); what a copy holds and how it is encrypted; the upload's guard; any payment code.
    // "phase11-v403".to_string()  // v403 (S74 Wed 2026-12-02, DP 16:11 a Lightning payment of 125,000 then 120,000 sats from a wallet on one provider to a wallet on the other: "failed … the 120k is showing held on the way despite both apps being open"; 17:00 "Full diagnosis please and how we will fix it"; 17:08 "Do all A, B, C and D all together now. I agree with the proposals. … Go" — docs/design/payments-in-parts/): A PAYMENT IN PARTS IS SIZED WITH EVERY FEE OF ITS ROUTES, IS NOT SENT WHEN ONE PART CANNOT LEAVE, AND A PART THAT ARRIVED ALONE GOES BACK IN MINUTES. THE CAUSE, FROM THE SENDING WALLET'S OWN RECORD: the plan sizes each part with room for the wallet's own provider's fee alone (fee_adjusted_deliverable_msat); the route crossed the second provider, with a fee of its own; part 1 (99,880 sats) had to carry 100,079,859 msat on a channel whose next HTLC could carry about 99,980,000, LDK refused that HTLC 102 ms after the hand-over and sent part 2 (20,120 sats), which then waited at the receiving wallet for a rest that never came. LDK returns such a part at its third timer tick; the engine gives a tick every 60 page ticks and the count starts again when the wallet is started again, so on a phone that iOS kept stopping the part stayed 54 minutes, until the wallet was kept on the screen for over four. (A) node.rs send_assembled_mpp: before the hand-over to LDK every part's HTLC (the path's fees and its amount, mpp_need_of_path) is held against its channel's two figures that LDK's send_htlc refuses by (next_outbound_htlc_limit_msat, next_outbound_htlc_minimum_msat — mpp_rooms, mpp_parts_that_cannot_leave); if one part cannot leave, NOTHING is sent. (B) send_mpp_from_responses: once the routes have answered, parts that do not fit are re-sized (mpp_refit_for_fees: the rate read from the largest part, each part's base its own; an over part cut to its channel, what comes off laid on the other channels, a channel's least respected; whole sats; the total unchanged) and the routes are asked again — two rounds at most (lij-wasm send_loop, fee_refits), then refused whole with the most that fits named. Parts that fit are sent exactly as before; one-provider payments are not touched. (C) patched LDK channelmanager.rs: lij_incomplete_mpp (reads), lij_fail_incomplete_mpp (returns one such payment through the library's own steps, reason MPPTimeout); lij-core parts_wait.rs + node.rs parts_look: every 5 ticks the incomplete incoming payments are written down with the clock time of their first part (storage key lij_parts_wait, so the time survives a restart) and one is returned when 180 seconds have passed by the clock AND the wallet has been connected for 15 seconds with no further part. The library's own third-tick rule is untouched. (D) the words: one part failed and another is out — "part of this payment could not be delivered; the rest is on its way back to you" with "returning":true in the result (payment_still_out), where it said "funds returned to you"; a refusal says nothing was sent. New call for the page: parts_waiting_json. NOT CHANGED: mpp_plan, mpp_single_fits, the "can send" figure, the single-path send, send_mpp_internal (the guard of A stands before it too; its parts carry no fee), the receiver's sizes (v368 — a set with several parts on one channel is checked by A and not re-sized), the heartbeat, the two route asks. Tests: lij-core 15 (v403_parts_fit_tests) + 12 (parts_wait); the library 6 (lij_parts_return_tests).
    // "phase11-v402".to_string()  // v402 (S74 Wed 2026-12-02, DP 2026-12-01 15:42 "let's also check the sending delays"; 12-02 08:49 "What is your proposal for engine v402"; 09:39 "Go."): AN ARRIVED PAYMENT IS CLAIMED BY THE SAME PASS. Seen on four payments between his two phones (the receiving wallet's console tape against its provider's journal): the payment lay 0.42, 0.15, 0.89 and 0.21 s in the receiving wallet before the wallet claimed it. Read: the library makes a received payment's PaymentClaimable while it processes the waiting HTLCs; the event pass (node.rs process_channel_events) read the events first and processed the HTLCs last, so the PaymentClaimable was made at the end of the pass that followed the payment's bytes and the claim waited for the next pass -- the next inbound bytes or the 1-second tick. The change, one call in that one function: the waiting HTLCs are also processed BEFORE the events are read; the call at the end stays (it sends back what the pass fails). Events are handled in the order they were handled before; no persistence step is moved; the sending side is not changed. A payment the wallet fails back (v228) is failed back by the same pass too. Library copy: tests only (lij_claim_same_pass_tests.rs: the old order against the new on a payment, on a payment failed back, and on a payment over a channel just opened without confirmations).
    // "phase11-v401".to_string()  // v401 (S73 Tue 2026-12-01, DP 07:53: a channel of his closed by force by the library in the night, "Funding transaction was un-confirmed. Locked at 1 confs, now have 0 confs."; 09:36 "Discuss before finalising"; 09:45 "Yes, Part 1 = ok"): ON THE INDEPENDENT LANE A CHANNEL'S FUNDING ABOVE THE LIBRARY'S NEWEST BLOCK WAITS. Seen in the close tape: at the start the library stood at 978,210; the walker of closed channels found a move's old channel closed in 978,213 and handed the closing transaction over -- it is also the new channel's funding, the provider asks 1 confirmation, the channel was open at once; the walker's next find, an older close in 978,121, made the library re-check every channel at 978,210: 0 confirmations, closed by force. The rule (chain_coordinator.rs ingest_independent_confirmation; IndependentConfirmation.opens_channel / .library_best; event FundingHeldAboveBest): a funding above the library's newest block is not handed over and not recorded on this lane; the provider's lane gives the block first (v231) and this lane tries again. Both callers: the funding heal, and the walker when the spend funds one of the wallet's channels. No block number is taken from this lane (the walker's block number is one server's answer). Closes that open nothing go as before. Library copy: tests only (lij_close_into_tests.rs: the given-up move's list; the 1-confirmation rule, three tests).
    // "phase11-v400".to_string()  // v400 (S73 Mon 2026-11-30, DP 2026-11-27 12:12 "on first setup of a wallet the user will must choose which LSP, no default"; 11-28 21:40 "Go on all of these now"; 11-30 "Continue with the rest" — docs/design/first-provider/first-provider-r1.md): NO DEFAULT PROVIDER. auto_select_lsp gives a wallet with no kept choice and no channel NO provider (v224's "every fresh wallet starts on LiJ-Node" and its "top viable listing" fall-back are gone, with the constant); such a wallet reads no registry at its start. A product built with its own provider still names it (preferred_lsp_pubkey). lsp::needs_provider_choice is the rule (tested); provider_choice_json tells the page {needs_choice, known, kept_choice, channels, active}. A wallet with a kept choice or a channel starts exactly as before.
    // "phase11-v399".to_string()  // v399 (S73 Sun 2026-11-29, DP 2026-11-28 21:40 "Way 2 for a channel the wallet opened … Go on all of these now"; his ruling 2 of 11-27 "one new rule in the LDK copy: the closing fee fixed before the close begins"): WAY 2 FOR A CHANNEL THIS WALLET OPENED. Such a channel's closing fee is the wallet's to pay, so the amount its closing output carries depends on the fee: the fee is fixed in whole sats at the begin (move_close_begin_own; move_close_own_fee gives the figure for a rate, at 193 virtual bytes), the new channel is opened for the balance less that fee, and the library copy signs the close at that fee and no other (lightning::ln::channelmanager::lij_fixed_close_fee: the fee range is the one figure; a counter-offer at another fee is answered with the same proposal again — read in the public LND code at v0.21.8-beta, chancloser.go 891-1010 and 1289-1395: LND, when it did not open the channel, answers the first offer with its own ideal fee and then walks 10 per cent a round toward a peer that stays, taking any offer within 30 per cent of its last). The library's registry is in memory only: the record keeps the fee and the engine gives it back before any message is handled after a reload. A channel that came by way 2 is such a channel — without this it could not move this way again.
    // "phase11-v398".to_string()  // v398 (S73 Sat 2026-11-28, DP 21:40 "with one instruction by the wallet user it should move all automatically"): SEVERAL CHANNELS BY WAY 2, ONE AFTER THE OTHER. The one record of a move is the move in hand while the wallet's signature is at stake; a released move whose old channel is closed — and whose close is on record as the cooperative close that paid the new channel — steps aside into a list (move_close::load_past) so the next move_close_begin can follow at once, without waiting for a confirmation. The list is watched each tick: a move leaves it when its new channel is open, or on proof (six blocks) that another transaction spent its old channel, when the never-funded new channel is dropped. A new channel's record goes to its provider whether its move is in hand or in the list. No new export; no change at the signature.
    // "phase11-v397".to_string()  // v397 (S73 Sat 2026-11-28, DP 11:13 "Go with Way 2." and "Agreed, do this." on a speed choice at the close): WAY 2 OF A CHANGE OF PROVIDER — the old channel's cooperative close pays the new channel's funding: one transaction, nothing returns on-chain. lij_core::move_close: the one record (opening, named, held, signed, saved, released, done / failed) and THE RULE AT THE SIGNATURE — a closing transaction is signed only when the wallet's output pays an address of the 12 words, or the new channel's funding script of the move on record with the amount to the sat, the record released, and the transaction the one first seen. node.rs: move_close_begin (a channel its provider opened, from engine v395 on, nothing in flight), the tick's steps, a freeze on receiving while the move goes, move_close_release, move_close_abandon; the new channel is opened as a channel a Mix pool pays for, with the new provider (UCID_MOVE_FUNDED_BIT). The closed record of the old channel says moved_into; a channel says move_funded and shutdown_script_fixed. close_channel_at_rate: a closing fee rate of the wallet user's choice on a channel the wallet opened. The closed-channel record follows the coin scan (confirmed at once, with the address number the close paid) and says how the closing address came to be (close_address_fixed_at_open, close_address_index). LDK copy: a read-only mark on ChannelDetails (lij_shutdown_script_set). Exports: move_close_begin, move_close_json, move_close_release, move_close_abandon, close_channel_at_rate.
    // "phase11-v396".to_string()  // v396 (S73 Fri 2026-11-27, DP 22:51 "Yes. Do this." — on "repair it as its own small engine change (the counter raised after every on-chain scan), with a test"): THE ADDRESS COUNTER FOLLOWS THE CHAIN. One counter hands out every address number on the receive branch of the 12 words (a new channel's keys, a destination, a sweep, and since v395 the closing address at a close). After a restore from an older backup, or from the 12 words alone (the counter starts at 0), nothing raised it to what the chain had already shown except the on-chain Receive sheet when opened; a close or a new channel soon after such a restore could be given an address the wallet had used before (no coin lost; a privacy cost). Now, after every on-chain scan, the counter is raised to one past the highest receive-branch number at which the scan's record holds a coin (tier2_wallet::next_receive_index, signer.rs raise_index_floor_to_chain; the call sits in the scan because the record is encrypted at rest and the signer cannot read it). Never lowered. Not covered, and cannot be: an address shown to someone and never paid. Test: signer.rs v396_after_a_restore_the_counter_follows_the_chain_and_a_close_reuses_no_address.
    // "phase11-v395".to_string()  // v395 (S73 Fri 2026-11-27, DP 2026-11-26 13:50 "Agreed on 1, 2 & 3", 2026-11-27 15:38 "Go on the nice items in the order" — read as the next items of the agreed order): THE CLOSING ADDRESS IS CHOSEN AT THE CLOSE. New channels are opened and accepted with commit_upfront_shutdown_pubkey = false (four places in node.rs: the restore path, the first start, the open a pool pays for, the open the wallet's own coins pay for); when a cooperative close begins LDK asks the signer, which hands out the next address of the 12 words on the same counter. Channels open before v395 keep the address fixed at their opening. No call takes an address from outside. Tests: lij_close_script_tests.rs in the LDK copy (the close asks at the close, whichever side begins; a channel of the old way keeps its address; a close by force never asks) and signer.rs v395_… (a restore from the words derives the address). Also: the test v361_an_onchain_pay… no longer fails one run in 32.
    // "phase11-v394".to_string()  // v394 (S73 Thu 2026-11-26, DP 11:43 "Maybe we make it so the wallet can handle having a channel open from the new provider during a switch only"; his eight rulings of 12:11; 13:08 "Work to finish Way 1" — docs/design/balance-transfer/balance-transfer-r2.md): THE PROVIDER THIS WALLET IS MOVING TO. A balance transfer between providers ("pay across") sends everything the wallet can send from its channel with the provider in use to a NEW provider, which opens a channel to the wallet and passes the payment on over it. Until now the engine refused a channel opened by any provider but the one in use, so that payment could only fail. lij-core move_target.rs: ONE record — the provider, the move's payment hash, the least amount taken on it — kept in storage, over by itself after a day, cleared when that provider becomes the provider in use. For that provider, for the length of the move and for nothing else: (1) its channel is taken or refused by the same three rules as a channel from the provider in use (words-recoverable type, the app in front, zero confirmations); (2) its "the funding was given up" message is acted on, and IT is asked what became of a held funding (the provider in use is not asked about another provider's channel); (3) the new channel's record goes to it, and the retry queue waits while a move is named; (4) the move's own payment is taken only when at least the agreed amount arrives — less is sent back, and the wallet's own payment returns with it. New exports: move_target_set(record, hash, least amount), move_target_clear(), move_json(). No change to how a send is built, to the provider in use, or to any channel that is open. Tests: lij-core move_target (5) and, in the patched LDK's own test tools, lij_move_tests.rs (2: one payment hash out through the old provider and in through the new one — taken, and not taken).
    // "phase11-v393".to_string()  // v393 (S72 Thu 2026-11-26, DP 07:44 "To your Questions: 1. Yes 2. Yes 3. Yes" and his two new items — docs/design/routes/sigcheck-r2.md, docs/design/channels/force-close-wait-r1.md, docs/design/subscriptions/refund-close-r2.md): (1) THE WALLET'S LOCK ANSWERS "BUSY"; IT NEVER TRAPS. In the browser a call that takes the wallet while another holds it across a network wait made std's Mutex panic ("cannot recursively acquire mutex") — a trap the page saw as "unreachable", the call lost. Every lock of the wallet now goes through WalletLock: free, it is taken; held, the caller gets an ordinary WALLET_BUSY error. list_lsps and switch_lsp read the registry WITHOUT the wallet (they held it through the whole read). (2) REGISTRIES THAT SIGN, KNOWN BEFORE ANY ANSWER: registry_must_sign — the page names the registries of its own table that sign, before the wallet starts; an unsigned record from one of them is refused at the first contact (until now only after one good signature had been seen from it). (3) close_waits_json: for each channel, the number of blocks this wallet's own output waits after ITS close transaction is in a block (the provider's to_self_delay) and whether the channel has anchors; maturing_balances_json says whose close transaction each amount comes out of. For the CHANNELS drill-down's row "Available to you". One read-only getter added to the vendored LDK (lij_holder_csv). (4) Subscriptions, format round 5: a refund's state "declined" is read and kept, and a declined refund takes no new address; an end that carried no address takes one later (test). Tests: v393_a_registry_named_as_signing_is_held_to_it_at_the_first_contact; the refund lines in s71_the_sidecars_answers_pass_the_wallets_checks.
    // "phase11-v392".to_string()  // v392 (S72 Wed 2026-11-25, DP 19:19 "'…does not check the signature itself', yes, but build in F"; 22:49 "Go on Sig check. Finish F." — docs/design/routes/sigcheck-r1.md): THE WALLET CHECKS A PROVIDER'S SIGNATURE ON ITS REGISTRY RECORD ITSELF. A provider signs its record with its node key; the registry checked that and did not hand the signature on, so a wallet took the list as given — the registry, or anything in the way, could change the addresses a wallet's web requests go to, the fees shown, or take the `rpc` word out (which sends a wallet back to web forms). lij-worker 0.25.0 hands on `signature` and `ts`. New module registry_check.rs: the signed text rebuilt from the record as listed (a Rust copy of canonicalRegisterMsg v1–v7, kept in step by a table the registry's own code makes — testdata/registry_vectors.json), the signer recovered the way the registry does it. One rule for both readers (check_list): a good record is used and HELD; a registry that has never sent a signature is read as before; a record that does not match, an older signed record than the held one, and an unsigned record from a registry that has signed are REFUSED and the held record of that provider is used — left out only when none is held. The first run fills the held records from the list the page had stored, so no provider a wallet knew is lost. fetch_lsp_registry (the start ladder, switch_lsp, list_lsps) passes every answer through it; the page's reader uses the same through registry_list_check. 12 new tests.
    // "phase11-v391".to_string()  // v391 (S72 Wed 2026-11-25, DP 20:56 "Agreed with all. Go."): SMALL LIGHTNING PAYMENTS ARE NOT REFUSED BY THE WALLET'S OWN CHANNEL AT LOW FEES, AND SUCH A REFUSAL IS NAMED. His 2,267-sat payment of 17:34 failed with "no route to the recipient": LDK caps the total of payments below the dust line in flight at the fee estimate × 10,000 — 2,530 sats at the fee floor, 27 above one payment of dust-line size (2,503) — counts the channel's own commitment fee above the estimate against it, and with no room for one more such payment reports that size as the channel's minimum; a route through that channel is then refused and LDK answers "RouteNotFound". (1) lij-core node.rs DUST_EXPOSURE_FEERATE_MULTIPLIER = 50,000 (about 12,650 sats at the fee floor), set for new channels in all four places a channel manager is made and given to OPEN channels by apply_dust_cap_to_open_channels (first tick, then once a minute; nothing else of a channel's settings is touched). (2) A payment below what every usable channel will send, fees included, is refused before a route is asked for, as own_channel_minimum:<msat>; LDK's refusal of a route is given the same name when that is its cause. The page says it in plain words. 4 tests.
    // "phase11-v390".to_string()  // v390 (S72 Wed 2026-11-25, DP 09:59 "all of F completed in as few steps as possible" — F2b, docs/design/routes/f2b-r2.md): A CHECK CONNECTION OPENED WHILE THE ENGINE LOADS IS NOT CLOSED WHEN THE WALLET IS INSTALLED. Found by the page's gate: the page opens the check connection as the engine begins to load, so that its handshake runs beside the load; installing the wallet closes every open socket (the v219 rule, for a replaced wallet's sockets), and the check connection's socket was among them — "closed before it was ready", and that start's checks went as web requests. close_all_sockets now leaves the one socket of the check connection: its bytes go to its own peer manager, never to a wallet's. Nothing else changes.
    // "phase11-v389".to_string()  // v389 (S72 Wed 2026-11-25, DP 09:59 "all of F completed in as few steps as possible" — F2b, docs/design/routes/f2b-r1.md): THE CHECK CONNECTION — a short Lightning connection to the provider under a key made for one start, for the checks a wallet makes BEFORE it connects as itself (its statement and the pass, its channel state file, its channel list). Those checks cannot go inside the wallet's own connection: the provider's node closes a channel by force the moment a wallet reconnects with an older state. A key with no channels has nothing to re-establish. lij-core check_conn.rs (new): a SECOND peer manager on a throwaway key manager — LDK's own handshake and encryption, none written by hand; no channel handler, no gossip, no onion messages; one handler that carries message 37913 to lijox_rpc.rs. The one-time key is refused if it were the wallet's or the provider's. lij-wasm: a WebSocket of its own whose first frame is the text lijox-check (adapter 0.145.0 then asks for no pass); it never takes the socket opened early for the wallet's own connection and never the pass; its bytes go to the check connection's peer manager without the wallet's lock. Three calls for the page: check_open, check_call, check_close (and check_ready). Nothing calls them until the page that follows.
    // "phase11-v388".to_string()  // v388 (S72 Wed 2026-11-25, DP 09:59 "all of F completed in as few steps as possible" — docs/design/routes/f4-r1.md §1): THE CHANNEL RECORD GOES INSIDE THE LIGHTNING CONNECTION when the provider in use serves lijox.channel_record there (adapter 0.144.0). registry_client.rs upload_channel_record asks lij_core::inside first: one request, the canonical record under `record`; the provider stores it under the connection's key, so no challenge is fetched and nothing is signed (it was two web requests). The answer is checked by the one function both forms now share (check_channel_post_answer: ok, and the stored record equal to the record sent, byte for byte). No answer inside: the record stays queued and the 30-second retry sends it again — never as a web request to a provider that serves the method inside. Both callers run as their own task, without the wallet's lock. Nothing else in the engine changes.
    // "phase11-v387".to_string()  // v387 (S72 Wed 2026-11-25, DP 09:59 "I do want everything move from the web form as possible in F, and all of F completed in as few steps as possible" — docs/design/routes/f3c-r1.md): THE ENGINE'S OWN RECEIVE PATH AND ITS PUSH SUBSCRIPTION GO INSIDE THE LIGHTNING CONNECTION when the provider in use serves them there (adapter 0.141.0 and 0.142.0). lij-core inside.rs (new): lij-wasm hands lij-core one function at start (lij-core cannot call lij-wasm); the channel terms (lijox.jit_info), the buy (lijox.jit_buy), the invoice's payment secret in both forms (lijox.register_secret) and the funding check (lijox.funding_status) ask it first. It goes inside only when the address the request was going to IS the provider in use (lijox_active_serves_at) and the method is on its list; otherwise the web request, as before. A refusal reads as the web request's did ("buy HTTP <status> — <body>"). No answer inside is a failure; the web request is not tried. register_push_subscription asks inside (lijox.push_subscribe: the connection's key is the proof — no challenge, no signature) BEFORE it takes the wallet's lock; its web form held the lock across the request. lijox_inside_raw is the one sender; lijox_inside (v384's three requests) reads it and keeps its shapes. NOT MOVED: the channel record (POST /lsps/registry/channels — no method for it at the provider yet) and the checks made before connecting. lij-core: +2 tests.
    // "phase11-v386".to_string()  // v386 (S72 Wed 2026-11-25, DP 03:03 "Let's figure out why that happened and why it wasn't caught, and put in a proper fix so it doesn't happen again"): THE END OF EVERY SENT LIGHTNING PAYMENT IS WRITTEN DOWN WHEN THE ENGINE LEARNS IT. Field: a 5,088-sat Lightning payment held by the recipient's provider came back while the phone was closed; the balance was right and the row still read "Held on the way". Read in the code: the engine kept a sent payment's end in memory only (payment_outcomes, for the send waiting on it); LDK drops its own record the moment the last HTLC fails back; so an end that came when no send was waiting left nothing for the page, which then waited on a 24-hour clock. lij-core sent_log.rs (new): one record per payment hash — "sent" with the preimage and the fee, or "failed" with LDK's reason — written from the PaymentSent and PaymentFailed events into the engine's own storage (lij_sent_log; 200 records, 30 days), as push_latch and onchain_pay_latch already do for their payments. "sent" is final; a "failed" is replaced by a later "sent". Export sent_outcomes_json (try_lock). Nothing else changed: no payment path, no timing. lij-core: +4 tests.
    // "phase11-v385".to_string()  // v385 (S72 Tue 2026-11-24, DP 16:23 "Go ahead and fix the engine at v385"): EVERY WAIT IN THE ENGINE IS ON THE BROWSER'S OWN TIMER. One function, lij_core::wait::sleep_ms (one setTimeout behind one Promise, taken from the global object; where there is no setTimeout the old Delay, so a wait is never shorter than asked), replaces wasm_timer::Delay in the ten places that waited on it: wait_for_outcome's 100-ms look at a sent payment's fate; perf_watch_htlc's 50 ms; lijox_inside's 250 ms (not connected), 20 ms (wallet busy) and its answer limit; the in-flight guard's 2 s; the fail-back drain's 100 ms; WasmEsploraHttp's request limit; the registry read's 8-s limit (lsp.rs); the scan's yield_now (tier2_sync.rs). No wait changed length. WHY: wasm-timer 0.2.5 serves all waits from one list by a chain of browser timers (vendor/wasm-timer/src/timer/global/wasm.rs) — a chain link that finds more than 20 handles on the list ends without setting the next timer, and one that finds the list empty sleeps 5 s — so a short wait could go unserved for seconds. Field, 16:06: the provider's LND settled a Lightning send 3.98 s after Send (its forwarding record) and the wallet showed it paid at 9.78 s; test browser: an 8,000-ms wait took 10,237 ms once in six. The library's state on the phone was not seen. wasm_timer stays for SystemTime (node.rs) and as sleep_ms's no-setTimeout case. lij-core: wait.rs (+1 test). Nothing else changed.
    // "phase11-v384".to_string()  // v384 (S72 Tue 2026-11-24, DP 11:42 "Go on building step 1, and finish F" — docs/design/routes/f3a-r1.md): THE SEND PATH'S THREE ASKS GO INSIDE THE LIGHTNING CONNECTION WHEN THE PROVIDER SERVES THEM THERE (F3a-1). The route request (POST /v1/route/build, six callers: a send, its further tries, each part of a payment in parts, the refit ask, both fee quotes), the outcome check (GET /v1/outcome, three callers) and the routing report (POST /v1/route/report) each ask lijox_inside first. When the method is on the list of the provider in use, the request goes as lijox.route_build / lijox.outcome / lijox.route_report in a Lightning custom message (LSPS0, type 37913) and is NOT sent as a web request: no answer or a refusal is the failure, in the web helper's own two error shapes. When it is not on the list, the web request goes exactly as before. The list is the provider's own lijox.hello answer, kept by the page and handed over with lijox_served_set(provider key, methods); the engine keeps no memory of its own. The routing report inside the connection carries no challenge and no signature (the provider knows whose connection it is), which saves its two web round trips. The wallet's lock is taken for the moment the list is read and the message queued, never while waiting: each of these callers already asked its provider without the lock. LijoxRpc::served_set / serves, LijNode::lijox_served_set / lijox_active_serves. No money moves by these three requests; the payment is the Lightning payment that follows.
    // "phase11-v383".to_string()  // v383 (S72 Tue 2026-11-24, DP 08:33 "We are starting at big one … Section F. Read and get going, and don't break things." — docs/design/routes/f2-r1.md): REQUESTS INSIDE THE LIGHTNING CONNECTION, THE WALLET'S SIDE OF THE PATH (F2a). (1) lij-core lijox_rpc.rs: LSPS0 (bLIP-50) — one Lightning message type, 37913, carrying one JSON-RPC 2.0 object; a request waits for its answer by id and takes it only from the peer it was sent to; JSON over 60,000 bytes goes as lijox.part messages (44,000-byte slices, at most 32); a request whose peer disconnects ends at once with the reason; rid_from makes the 32-hex rid a request that transfers money will carry. (2) The cooperative-chain handler — the peer manager's one custom message handler — gains one message kind, Lsps0: the reader takes 37913 whole, handle_custom_message gives it to LijoxRpc and never to the chain-data queue, and the path's queue is drained after the chain queue. The twelve chain-data kinds pass through the same lines as before; the PeerManager's type is unchanged. (3) LijNode::lijox_call_begin and the wasm export lijox_call(provider key, method, params JSON, timeout ms): resolves to {ok, status, body} — the body is what the request's web route answers, for an answer and for a refusal alike — or {path_error}; rejects not_connected / timeout / WALLET_BUSY. It holds the wallet's lock only while the message is queued. lijox_counts() for the Performance report. (4) A FRAME FROM THE PROVIDER THAT ARRIVES WHILE THE WALLET IS BUSY IS KEPT, NOT DROPPED (ws_transport handle_incoming_bytes → work_held_frames): frames go on a queue worked in arrival order; while the lock is held they wait and a 4-ms timer comes back for them; a frame whose socket closed meanwhile is let go. Until now such a frame was thrown away, which ended the connection (the bytes are encrypted in sequence). The Performance count is renamed "frames from the provider that waited: the wallet was busy". NOTHING IS MOVED BY THE ENGINE ITSELF IN THIS RELEASE: no request the engine makes (route build, JIT, outcome) and no check made before connecting uses the path; the page asks lijox.hello and sends the wallet's settings through it, only to a provider that says it serves them. Tests: 634 (17 new: the form, answers and refusals, the wrong peer, the deadline, the disconnect, parts both ways and every way they break, base64, the reader and the one drain).
    // "phase11-v382".to_string()  // v382 (S71 Fri 2026-11-20, DP 09:45 "'The choices are: catch up, or close on purpose.' Agreed. Carry on and go beyond A-E — approved." · 11:30 "Let's go and fold in." — incident 2026-11-20 r2 §4.1): THE STATEMENT AND THE PASS. A provider's node closes a channel by force the moment a wallet reconnects with an older state, and the provider cannot read the wallet's reconnect message; what can decide is the wallet's own record. (1) state_statement.rs (NEW) + node state_statement_json(at_ms): each live channel record's update number, signed with the node key over "lijox-state-v1:<key>:<at>:<sha256 of the fixed form>" — the twin of lijox-adapter 0.136.0 state-marks.js, with its pinned vector. The provider keeps the highest number stated per channel; a wallet that states a lower one is behind and gets no pass. (2) ws_pass(provider key, pass): the next socket toward that provider presents the pass as a text frame ("lijox-pass:" + 64 hex) before the handshake's first bytes — on a fresh socket and on the pre-opened one (v322) alike; good once; not presented when older than 75 s. The page asks for the statement and the pass (POST /v1/state) before each Lightning connection. Tests v382_* x4.
    // "phase11-v381".to_string()  // v381 (S71 Fri 2026-11-20, DP 09:45 "Carry on and go beyond A-E — approved" — incident 2026-11-20 r2): THE REFUSAL NAMES THE COPY THE REGISTRY HOLDS, AND THE PHONE READS IT. lij-worker 0.23.0 puts existing_fingerprint (and the number and date) beside the unchanged words of a refused upload. storage::parse_stale_refusal_fingerprint reads it; upload_copy settles a refusal from that one answer — the copy held is one of this phone's unanswered uploads: no conflict, a fresh copy goes up as the next number; any other copy: the conflict — with no second question (v380's question after a refusal could be answered from the registry's 30-s cache with an older copy; it still stands for a registry before 0.23.0). Tests v381_* x4.
    // "phase11-v380".to_string()  // v380 (S71 Fri 2026-11-20, DP 08:39 "Go ahead with the the writeup and A-E fixes" — incident 2026-11-20 r1, finding A): THE PHONE KNOWS ITS OWN UPLOAD WHILE IT STAYS OPEN. FOUND in the tapes of DP's phone: a routine cloud upload was stored as no. 7314 but its answer never reached the phone; the next upload, a new copy under the same number, replaced the note of the first and was refused; the refusal cleared the note; "Your cloud copy is newer than this phone" followed on a phone that held the newest state, and both channels were closed by force two taps later. (1) storage: the note keeps every copy sent under one number that got no answer (number + up to 8 fingerprints; one fingerprint is the v319 form byte for byte); backup_meta_is_own matches any of them; backup_unanswered, backup_refusal_may_be_own, backup_take_own. (2) storage::upload_copy (backup_now and maybe_backup both send through it; the steps are compiled and tested off the browser against a stand-in that keeps the registry's own rule) — before a copy goes up under a number that has an unanswered upload the cloud is asked what it holds (own: the number is taken, the copy goes up as the next number); a refusal naming that very number is asked about once more before it is a conflict (own: no conflict, a fresh copy goes up next; no usable answer — none at all, or a lower number because the registry reads through a cache of up to 30 s: no warning yet, asked again at the next upload, and the warning only once 8 uploads in a row brought no usable answer, the note kept for the next start); a copy that never left the phone (no challenge: no connection) leaves no note. maybe_backup's answer adds "own":N when a number was taken. (3) wallet::inject_state_blob drops the note — after any copy is loaded the cloud's copy is never read as this phone's own. A copy from another device still raises the warning. Tests v380_* x12.
    // "phase11-v379".to_string()  // v379 (S71 Thu 2026-11-19, DP 22:08 "1, 2, & 3 are go ... and go on the finer report"): (1) a channel's record carries confirmations_required — how many confirmations the other node asked for — and funded_by_this_wallet (a channel he funded on another provider said "~1 block" and was usable at the third); (2) THE FINER PERFORMANCE RECORD, a diagnostic that changes nothing the wallet does (lij_core::perf): every go of the engine's async work on the browser's thread is measured, and a go of 50 ms or more is written down with its call and step; each Lightning send's timeline (called, the provider asked and answering, handed to the channel, taken by the provider, the provider's answer, the outcome); a count of frames from the provider dropped because the wallet was busy. perf_report() / perf_clear(). outbound_htlc_stage() reads where a payment's HTLC stands.
    // "phase11-v378".to_string()  // v378 (S71 Thu 2026-11-19, DP 19:54 "Under the Plan name there should be an optional Plan description field, too."): LIJOX Subscriptions format round 4 — (1) a plan may carry a description, one line of up to 140 characters, INSIDE the signed terms as a seventeenth line of the terms string; a plan without one is signed exactly as before. (2) A change of terms that is offered and not accepted applies to every payment due at or after its start: the wallet pays none of those under the old terms (why_not_pay = "change_pending") — the code now does what the wallet's own words say ("If you do not accept, the plan ends when your paid month ends").
    // "phase11-v377".to_string()  // v377 (S71 Thu 2026-11-19, DP 14:47 "lijox-subscriptions private repo created. Go on all subscription work; you don't need my confirmations as we have already designed it" — docs/design/subscriptions/lijox-subscriptions-r2.md, build-plan-r1.md): LIJOX SUBSCRIPTIONS IN THE ENGINE. A subscription is an agreement with a merchant; NOTHING is ever sent automatically — the wallet sends each payment only when the wallet user taps Pay. Lightning only in this pass. New modules: subscriptions.rs (the paying wallet: the tagged hash, the shared secret K, each payment's tag, the signed and the tagged messages, the terms with the format's limits and the sixteen-line string they are signed as, the plan code and the plan's checks, due dates by the calendar, THE SIX CHECKS on an invoice — the payee is a node the signed terms name, the number is payable, the price is the agreed price, the millisats follow from it, the invoice's own amount and tag, and the plan key's signature on the payment hash — the merchant's answers read and checked (first due date, receipts, a change of terms kept only as an offer and refused when it breaks the notice, the rhythm or a kept price), the records with ONE PAYMENT NUMBER SENT ONCE, the sync after any restore, ending, reminder times at 09:00 on the phone's clock) and subs_seller.rs (a wallet user who sells: plans and receipts signed on the phone with the one selling key, each selling hash signed, and a payment on a selling hash TAKEN ONLY with a known subscriber's tag for an unpaid number — else sent back to the payer). key.rs: subs_key (per plan and count, from the 12 words), subs_seller_key, subs_seller_preimage — each its own HKDF salt. node.rs: the paid latch on PaymentSent (the preimage is the receipt), subs_reconciled (LDK's word and the invoice's life decide a payment on its way), the selling hashes (apart from the address pool, so the address path's claim never takes one), a payment on a selling hash held at PaymentClaimable, subs_seller_take, the record at PaymentClaimed; both stores encrypted at rest and in every backup; wallet.rs inject_state_blob marks every restored subscription for its sync. registry_client.rs: proof actions wake-schedule and subs-seller. Wasm: subs_code / subs_plan_review / subs_find_body / subs_find_done / subs_agree_body / subs_agree_done / subs_list / subs_status_url / subs_status_done / subs_invoice_url / subs_invoice_check / subs_pay_begin / subs_pay_failed / subs_end_body / subs_end_again / subs_end_done / subs_end_take_back / subs_accept_body / subs_accept_done / subs_sync_body / subs_sync_done / subs_adopt_terms / subs_forget / subs_signin / subs_wake_times / subs_seller_info / subs_seller_set_on / subs_seller_sign_plan / subs_seller_close_plan / subs_seller_prepare_hashes / subs_seller_work / subs_seller_take / subs_seller_check_end. The keys, K, the tags, the mac, the terms digest and the signatures were worked out a second time in plain Python and agree (the vectors of format round 3). 589 tests green (554 before).
    // "phase11-v376".to_string()  // v376 (S70 Wed 2026-11-18, DP 22:06 "Go" — docs/design/htlc/offline-sender-r1.md §4 B and -r2.md): A PAYMENT THIS WALLET SENT NO LONGER CLOSES ITS CHANNEL 3 BLOCKS PAST ITS EXPIRY. One change, in the LDK copy (lij/patches/lightning/src/chain/channelmonitor.rs, should_broadcast_holder_commitment_txn, LIJ PATCH v376): an outbound HTLC whose source is HTLCSource::OutboundRoute — a payment this node sent itself; a LiJ wallet never forwards, so every HTLC it sends — gets the grace LDK already gives an async payment, 4,032 blocks (about four weeks), before the wallet goes on-chain over it; LDK closes at 3 blocks (LATENCY_GRACE_PERIOD_BLOCKS). WHY: a wallet that was offline while its provider failed the payment back returned to a chain past the expiry and closed its own channel before the reconnect could deliver the fail (the new block number and the fail arrive on the same connection, in no fixed order); LDK gives the reason for that close as protecting the inbound HTLC behind a forward, and a wallet that only sends has none. A late fail returns the sats; a late settle means the payee was paid. UNCHANGED: a forwarded HTLC (PreviousHopData) keeps the 3-block rule; the wallet still goes on-chain to collect an incoming HTLC it holds the preimage for; the provider's own rule (LND collects on-chain 10 blocks below the expiry of a payment it has the preimage for while the wallet stays away) is the provider's and is not touched; nothing stored changes form. NOT COVERED: a wallet away longer than the expiry plus 4,032 blocks. TESTS in the LDK copy, ln/lij_own_send_tests.rs (5; four fail without the change): the late fail taken, dust included; the late settle taken; the close when the grace has run, not one block sooner; a forward still closes at 3. LDK's own suite on the copy: 14 of its tests assert the 3-block close for a sender's own payment and fail by design (listed in docs/ldk-patches.md); the one other failure is the old sweep one. No other engine file changed.
    // "phase11-v375".to_string()  // v375 (S70 Tue 2026-11-17, DP 11-16 07:55 "Some items to get fixing" — LDK 0.2.7 among them; brief S70-01 Task 1, branch ldk-027, docs/design/ldk/ldk-027-r1.md): LDK lightning 0.2.6 → 0.2.7. lij/patches/lightning is now the 0.2.7 crate (sha256 982ffb82…, equal to the crates.io index) with LiJ's own 16-file patch applied unchanged (363 lines added, 38 removed; no hunk rejected; the sorted change lines hash e6fe32b8… on 0.2.6 and on 0.2.7) and the same 4 js-sys lines in its Cargo.toml; lij-core and lij-wasm name 0.2.7; Cargo.lock moved by the one version line, vendor/ not at all. WHY: 0.2.7 fixes #5057 — a channel peer that acknowledged a state update, reconnected and pretended it had not, could make the node sign a second commitment at the same number (ln/channel.rs channel_reestablish, code this wallet runs against its provider). ALSO IN 0.2.7, read in the code: a force close now hands the monitor the HTLCs the peer had already failed (monitor_pending_failures, #5050) — on the no-broadcast close too: the list is applied before should_broadcast is looked at; a stale manager drops the blocked updates its monitor already applied before the stale check (#5046); HTLC-failed monitor events wait while an update is still being stored (never here: persist.rs answers Completed or UnrecoverableError, never InProgress). STORED STATE: one new odd field, (1, counterparty_failed_htlcs, optional_vec), on ChannelMonitorUpdateStep::ChannelForceClosed — state written by 0.2.6 reads in 0.2.7 (the field is optional) and state written by 0.2.7 reads in 0.2.6 (an unknown odd field is skipped); the monitor persister writes whole monitors only. No engine code changed. Checked: lij-core 554 tests pass (554 at v374), lij-core and lij-wasm check natively, gate-storage-keys passes; the wasm32 check and build are the branch harness's.
    // "phase11-v374".to_string()  // v374 (S70 Sun 2026-11-15, DP "Agree, and go with the build" — docs/design/watchtower/watchtower-r4-spam.md and -r5-voucher.md): THE VOUCHER — the wallet's side of who may use a tower. key.rs voucher_key: ONE key a wallet from the 12 words (HKDF, its own salt "LiJ-Voucher-key-v1"; not the node key, not a tower key). The wallet's own provider signs it once, at the wallet's first fee (the page asks with lsp_proof, the new action "tower-voucher", record "voucher:<voucher key>", and hands the answer to tower_voucher_set). tower.rs: every put and every status then carries `voucher: { key, issuer, issuer_sig, use_sig }`, the use line `lijox-voucher-use-v1|<the tower's node key>|<this wallet's key at that tower>` signed by the voucher key (BIP-340 over its SHA-256) — so a copied voucher is useless at any other tower or for any other key. New: tower_voucher_key, tower_voucher_set, tower_voucher_json. Nothing changes until a provider has vouched: with no voucher kept the requests are v373's, byte for byte. 14 tower tests (4 new); the use line was checked by the adapter's own tower-admit.js.
    // "phase11-v373".to_string()  // v373 (S69 Sat 2026-11-14, DP 09:52 "agreed" — "two towers per channel, picked at random once and then kept"): tower.rs — a channel's record carries its PICKS (the towers its items go to, two at most, never its own provider), set by the page with tower_set_picks; every waiting item goes to EACH pick and leaves the queue when all of them hold it (an item remembers which towers hold it); a put for a tower carries only items of channels that picked it and that it does not hold yet; replacing a pick sends what waits to the new one only; a closed channel is dropped at every tower that ever held its items. A channel with no picks yet behaves as v372 (any tower but its own provider's, one tower an item), so the page that is live keeps working until the page that picks is. summary carries picks and picks_max. 10 native tests (two_towers_a_channel_each_gets_every_item new).
    // "phase11-v372".to_string()  // v372 (S69 Fri 2026-11-13, DP "Go on both … Get them all done in one shot" — LIJOX WATCH DUTY W2, docs/lijox-watch-standard-r1.md §2): THE WALLET'S SIDE OF THE TOWER. New module tower.rs: each time the provider replaces a channel state the monitor persister (persist.rs, AFTER the monitor is written; it cannot fail or delay the update) notes the new state and, once a state is replaced, builds its penalty transaction for the provider's main output (LDK's build_to_local_justice_tx shape) to one address of the wallet's own per channel, signs it (sign_to_local_justice_tx) at 2× and 5× the next-block rate, and encrypts each under the old state's id (teos-v1: ChaCha20-Poly1305, key SHA-256 of the id, zero nonce — own Poly1305, checked on RFC 8439's value and on The Eye of Satoshi's test value) into an upload queue (at most 400 items; the oldest dropped and counted). key.rs tower_key: a BIP-340 key per tower from the 12 words. Requests signed here for the page to post: tower_put_request_json / tower_put_ack, tower_drop_request_json / tower_drop_ack, tower_status_request_json, tower_summary_json, tower_set_on. OFF until the page turns it on. 9 native tests; the put was verified and opened by the adapter's own tower.js. Not covered: HTLC outputs; states replaced before it was turned on.
    // "phase11-v371".to_string()  // v371 (S68 Thu 2026-11-12, DP's stepped test — MAX from a wallet on one provider to an address on another: "the recipient's wallet declined it … Yours did not leave"; the receiving provider's journal: "minted hold invoice 4493506 msat", never ACCEPTED; the same send at a whole-sat amount went through): THE EXACT MILLISATS ON A FORWARDED ROUTE. node.rs apply_lsp_route_and_send: the route is asked in whole sats, so its last hop carried the amount with the part of a sat dropped — less than the invoice, which the payee refuses. route_apply_exact_msat (2 native tests) puts the dropped part onto the last hop and one more millisat of fee onto each hop before it. This also pays any invoice whose amount is not a whole number of sats. The payment to the provider itself (v238) and the split (whole-sat parts, rounded up) are unchanged.
    // "phase11-v370".to_string()  // v370 (S68 Thu 2026-11-12, DP "Agree with your order" — found by reading, not seen failing): ONE PIECE MUST FIT WITH ITS FEE. node.rs mpp_decision chose the single path when the amount fitted the largest channel's ceiling WITHOUT the provider's forwarding fee; with two or more channels an amount inside that last fee's width passed Review (the total over all channels was enough), went out in one piece and was refused at submission, five times. mpp_single_fits (2 native tests): with several channels and a forwarded payment the fee must fit too, otherwise the split takes it; one channel and payments to the provider itself (no forwarding fee) are unchanged. No other change.
    // "phase11-v369".to_string()  // v369 (S68 Thu 2026-11-12, DP "Build the next engine. Go" — his phone, 08:37: "This copy is older than your channels" on a wallet with no channel activity, naming a channel closed long ago): THE CHANNEL STATE FILE'S COMPARISON, CORRECTED AT THE SOURCE (page v1109 filtered its answer). channel_state_file.rs compare(): only records this copy TRACKS (an update number above 0 from the live monitors) are compared — a record that is in the file but put away here, or kept but not counted, was read as "ahead in the file" (v365: `None => true`, `unwrap_or(&0)`); each row now carries "tracked". apply(): a record this copy does not keep is never made from the file, and a line for such a record refuses nothing. Tests in v365_compare_and_apply: the put-away record (same; local_newer when this copy is ahead elsewhere), the uncounted record, the real case still held (a tracked channel with a lower number), apply leaving a put-away record put away. No other change.
    // "phase11-v368".to_string()  // v368 (S68 Wed 2026-11-11, DP 21:46 "Go with the engine build now" — his field find: a 420,002-sat INVOICE of a wallet on the same provider whose two channels had 269,029 sats of room at most: "LND returned no routes" on every try; the provider's journal: "[SYNTH] no channel … can carry 420002 (best spendable 270927 across 2)"): THE PARTS THAT FIT BOTH ENDS. Adapter 0.127.1 answers such a route request `no_route` with `parts_sats` — sizes that each fit one of the receiving wallet's channels. send_loop: (a) the single path, on an empty route answer that carries parts_sats, lays those sizes over this wallet's own channels (node.rs mpp_refit → mpp_refit_parts, 5 native tests) and runs the split path with them; (b) the split path, when a shard's route answer is empty, asks once for the WHOLE amount and does the same. Once per send (refitted). Each part still asks its own route; send_mpp_from_responses, build_mpp_path and the internal split (v366/v367) are untouched. An older adapter sends no parts_sats — every send behaves as before.
    // "phase11-v367".to_string()  // v367 (S68 Wed 2026-11-11, DP 17:03 "make any corrections to the sharding issue code fix that you see that are missed"): the Session's review of v366 (the split send to the provider itself). The path itself matches the single path's v222 rule hop for hop — one correction: the excess under one sat that the whole-sat plan leaves over a millisat-exact invoice came off the LAST part, which can be a single sat; a part cut to under a sat is below the HTLC minimum and LDK refuses the whole send. It now comes off the LARGEST part (mpp_internal_part_amounts; tests v367_*). Nothing else changed.
    // "phase11-v366".to_string()  // v366 (S68 Wed 2026-11-11, DP 16:38 "Yes" — his field find: 520,000 sats to a Lightning address between two wallets on the same provider "went to shard mode, then failed", twice; the provider's journal showed each shard's route ask answered "destination is this LSP — answering empty"): A SPLIT SEND TO THE PROVIDER ITSELF. The single path has ignored that empty answer since v222 and built the one-hop route itself; the split path (v158) never got the rule — build_mpp_path's parser refused the empty answer ("LND returned no routes") before anything left the phone, so an address payment above the sender's largest channel could never be sent. Now: node.rs mpp_dest_is_lsp (the invoice's payee is the active provider) and send_mpp_internal (each planned part = ONE hop over its own channel, the invoice's final CLTV, no route asked, no forwarding fee; parts trimmed to the invoice's exact millisats by mpp_internal_part_amounts — 4 native tests); lib.rs send_loop's Multi branch asks mpp_dest_is_lsp once, skips the per-shard route asks and calls send_mpp_internal. The routed split path (send_mpp_from_responses, build_mpp_path) and the single path are untouched. No page change, no adapter change.
    // "phase11-v365".to_string()  // v365 (S68 Wed 2026-11-11, DP "Continue/go" — THE CHANNEL STATE FILE, docs/design/recovery/peer-storage-and-recovery-v0.4.md §2): the manager and one record per channel in ONE encrypted binary file of exactly 65,531 bytes (BOLT #1110's size) with the spill rule — a list line for every channel always, whole records smallest first while they fit, a record that does not fit stays in the LIJOX copy; channel_state_fp (compared with the holder on reconnect), channel_state_file_build_json (the manager saved first), channel_state_file_compare_json (same / local_newer / file_newer / file_newer_incomplete / conflict), and the static apply_channel_state_file (refused unless every record that is only a line equals this copy's). New module channel_state_file.rs, 4 tests. Nothing calls these yet — the page does from v1103.
    // "phase11-v364".to_string()  // v364 (S67 Thu 2026-11-05 00:xx, THE REVIEW'S FIXES on the wallet's half — DP 23:56 "Go ahead"; design docs/design/jit-trust/wallet-trusts-lsp-v0.3.md): (5) a never-funded drop marks its map entry `closed` only after the force close AND a manager save without the channel; only a `closed` entry's monitor is archived at boot or hidden from the kit, the balances and the sweeps; a boot that archived a monitor and then could not load the manager puts it back and loads once more (jit_funding::unarchive_after_failed_load); entries found open at boot are reconciled against the loaded manager. (6) the offline audit asks the active provider about ITS channels only, and its drop decisions are queued for the next synchronous tick, which judges the channel AGAIN on a fresh view (sats landed during the HTTP round trip → refused). (14) a provider record saying cancelled or orphan is judged like abandoned: nothing owned → the drop; sats owned → THE WATCH, red. ---- v363 (S67 Wed 2026-11-04, DP 22:17 "Go on all. Agreed across the board." — WALLET TRUSTS LSP, design docs/design/jit-trust/wallet-trusts-lsp-v0.1.md): the wallet's half of held JIT funding. Init/node feature bit 261 (LIJ_FUNDING_HOLD_FEATURE_BIT; 259 is DnsResolver in LDK 0.2's node context) tells a provider this wallet accepts a JIT channel whose funding is published only after its claim; the new peer message JitFundingAbandoned (type 32823 — funding txid + index) is judged by THE RULE (lij_core::jit_funding: sender = counterparty = active provider; inbound, zero-conf, no confirmation; the monitor's balance for us ZERO and no HTLC pending; the funding unknown to the wallet's books) and only then is the channel dropped — the persisted never_funded map first, then force_close_without_broadcasting_txn; the ChannelClosed handler files no close for it, every monitor reader (kit, balances, fingerprint, diagnostics, the reconcile walk) skips it, and `restore` archives its monitor key at the next boot. THE AUDIT (the message never came — the wallet was away): an inbound zero-conf channel with nothing owned and no HTLC whose funding is unknown to books and quorum for two hours (the CONFLICT-AUDIT's clock) is dropped the same way. THE WATCH: sats owned on a funding nobody has seen for 30 min — a tape line every 30 s and jit_funding_watch_json for the page. Tests: jit_funding (the rule, the watch, the map), roundtrip_jit_funding_abandoned (the wire bytes), the feature bits.
    // "phase11-v362".to_string()  // v362 (S66 Wed 2026-11-04, DP 16:19 "Both; the higher of the two; one decimal; proceed now" — LIGHTNING PAYS ON-CHAIN PHASE 2 + 3, design v0.7 and phase3-release-speedup-v0.1): FRACTIONAL FEE RATES — the provider's exact rates read from the new peer message FeeRatesKw (type 32821; sat/kw and the relay floor; the bundle's whole sat/vB stay the fallback), FeeQuote::from_fast_sat_per_kw, fee_rates_json with the three exact tiers floored at the relay floor and `relay_floor_vb` / `exact`; the release priced in sat per kilo-vbyte (onchain_pay_release_kvb; fee_at rounds up once; the floor 0.1 sat/vB), the quote's lock_rate_sat_kvb and release_rate_sat_kvb (the provider's six-block suggestion) kept on the record; THE SPEED-UP'S GROUND — the release and its FAST COPY at twice the rate (the whole reserve) built together, both kept (release_hex_fast — the Black start page's "send the faster one"), mark_released_v2 with released_at_block and release_replacements (a release on a `released` record is the replacement); the kit leg carries the fast copy.
    // "phase11-v361".to_string()  // v361 (S66 Mon 2026-11-02 → Tue 03, DP 23:12 "Go on Phase 1" — LIGHTNING PAYS ON-CHAIN, THE WALLET'S HALF; docs/design/onchain-pay/lightning-paying-onchain-v0.6.md): a wallet pays an on-chain address from its Lightning balance through its provider (adapter 0.120.0). The engine: onchain_pay.rs — the hand-over script OP_SIZE 32 EQUAL IF SHA256 H EQUALVERIFY W ELSE DROP T CLTV DROP L ENDIF CHECKSIG, byte for byte the adapter's (pinned against its vector), the release built and signed (SIGHASH_ALL, replaceable; the secret in the witness; the unused reserve back to the change chain), the lock report's check (the provider's address must be the one H, W, L and T make; T inside the agreed bounds); key.rs — the secret (HKDF, own salt) and the release key (m/525h/1h/<index>h), both derived by index, never stored; node.rs — the records in the state blob (lij_onchain_pay + its index ride the backup), prepare → record_quote (B under H with the lock's amount, A the provider's, L a key, the windows sane) → paying → locked (the report checked) → lock_seen (the wallet's OWN walk saw the lock) → released → done | returned | taken_back | failed, LDK's word on A and B latched, the kit's `onchain_pay` leg (the signed release rides it); tier2 — the hand-over scripts join the block-filter walk as CHAIN_HANDOVER extras whose outputs are EVENTS (Tier2View.handover: never a coin, never a balance), spends recorded with the secret when the witness carries one, rolled back and rebuilt with the walk; the walk re-reads from a reported lock's block once. PROOF_ACTIONS gains "onchain-pay". No state format change for older wallets (new keys only). // v360 (S66 Mon 2026-11-02, DP 21:28 "Go" — Black start, THE IN-FLIGHT PAYMENT COLLECT; Phase 0 of Lightning pays on-chain and the Push Key fix; docs/design/black-start/in-flight-collect-v0.1.md): every payment in flight on a channel's latest commitment (a Push Key's lock, a held payment, any send or receive caught mid-flight) gets a leg in the kit's channel entry under `htlcs` — the signed return (going out; valid from its expiry block) or claim (coming in, secret known; valid at once), its block, its wait after confirming (to_self_delay), and two pre-signed collects of its output to fresh m/84 addresses after the taproot coins' — by the same signer call as the close's collect, because BOLT 3 gives the HTLC transaction's output the to_local script (the LiJ patch's lij_htlc_legs beside lij_export_escape; lij-core's inflight.rs). `htlc_tx_hexes` stays for older /recover copies. No state format change; the fingerprint is unchanged (a commitment txid already moves with every HTLC). // v359 (S65 Wed 2026-10-28, DP's UX list — items 8/10 and the Register name): (1) THE BACKUP-DIRTY FLAG REMEMBERS ACROSS A RELOAD — storage::DirtyFlag mirrors the flag in storage (lij:backup_pending, written on the rising edge, deleted when taken; loaded at boot) with AtomicBool's method names, so every writer is unchanged; backup_pending() reads it, backup_take() takes it (the device save with the cloud copy Off) — the erase screen can say whether the last backup file is behind this phone. (2) "lnurl-display" joins PROOF_ACTIONS — a Register mode shop name travels to the provider under the node key's proof over "display:<name>:<sha256 hex of the UTF-8 text>" (adapter 0.119.1 puts it into the pay terms' text/plain; every sending wallet then shows the shop's own name). No state format change.
    // "phase11-v358".to_string()  // v358 (S64 Tue 2026-10-27, Kimi K3.1 Pro round 2 — F13 / F24 / K6a, DP's "then 3"): SIGNED WRITES SIGN THEIR EFFECT. (F13) the channel record's proof binds the whole canonical record (registry_client::channel_record_id — "<channel_id>:<sha256 over the other fields>", was the channel id alone); the push subscription's proof binds the subscription (push_subscription_record_id — "sub:<sha256 over endpoint, p256dh, auth>", bound nothing before); the Lightning-address registration's record covers each entry whole (hash:secret:expires:index per line, was the hash alone). (F24) "tapedrop" joins PROOF_ACTIONS — a tape is filed under a wallet's key only with that key's proof over "tapedrop:<tape_id>:<sha256 of the tape text>" (the page sends tape_json + the proof from v1074). (K6a) the cloud-copy push signs lij-backup-v2: the digest carries the copy's fingerprint and its number (storage::backup_digest_v2; the body says auth_v 2). Twins: adapter 0.119.0 (accepts the old forms for one release — it rides BEFORE this engine), worker 0.18.0 (v1 and v2). Vectors pinned on every side.
    // "phase11-v357".to_string()  // v357 (S64 Tue 2026-10-27, DP's iOS field find — the Offline room on a dead link sat at "reading the saved channel state · 90 %" / "almost done…" for ever, airplane mode included): the read of this phone's saved state had FINISHED ("ready" reported); what never came back was the ONE network call after it — LijWallet::auto_select_lsp's registry read, a bare `fetch` with no time limit that the Offline room's offline_start never silenced (the flag lived in lij-wasm, where only the esplora swap and the backup client read it). (1) OFFLINE_START moves to lij_core::lsp (lij-wasm re-exports the one cell) and the boot ladder reads nothing under it — the stored record stands (lsp::registry_read_skipped, tested). (2) The registry read races REGISTRY_READ_TIMEOUT_SECS (8 s; the WasmEsploraHttp pattern) on every path, so an ONLINE boot on a poor link no longer hangs on it either — "LSP registry fetch failed … using stored choice/default" and loyalty carries on. No page change.
    // "phase11-v356".to_string()  // v356 (S63 Mon 2026-10-26, Kimi K3.1 Pro's round 2 F9 — DP's (b) at 19:13): a fixed-amount JIT invoice's payment_secret is registered by HASH as well as by scid (lsps2_register_invoice_secret_with_scid, the promise's jit_scid beside it) so the adapter's B-19 (the early-arrival sibling rescue — specimen 3d832527) binds a shard of THIS payment that rides the wallet's existing real channel to THIS promise, and only when the registered secret equals the promise's (adapter 0.117.0); until now the hash store held plain invoices only and B-19 could only misfire. Best-effort: a miss never fails the invoice.
    // "phase11-v355".to_string()  // v355 (S63 Mon 2026-10-26, Kimi K3.1 Pro's round 2 — DP's rulings of 17:00/17:17): lsp_proof(endpoint, action, record_id) — the 0.112.0 proof for any action on lij_core's fixed list (heartbeat, lsps2-pending, client-prefs, push-claim, push-deliver, push-claim-status, lnurl-note): the page assembles the record from the body it sends, the engine signs the LSP's single-use challenge over it with the node key, the adapter (0.116.0) rebuilds the record and refuses anything else. F10: the awake proof (touchWalletActive only on a verified heartbeat / pending poll); F4/F6: a Push claim, delivery and claim-status read signed by the claimant's node key — a stranger with the hash can no longer squat the claim. lij-core test lsp_proof_actions_and_digest.
    // "phase11-v354".to_string()  // v354 (S63 Mon 2026-10-26, Kimi K3.1 Pro's round 2 and r9 §3d's last line): (1) W-4 — a Black start kit envelope whose nonce is not 12 bytes used to PANIC the engine (Nonce::from_slice asserts; with panic=abort the wallet mutex was never released — the engine dead for the rest of the page session, every push "busy"), plantable by any holder or, in full mode, any relay; BlackStartKeys::open checks the lengths and answers an error (lij-core test). (2) send_cancel(bolt11|hash): Stop DURING an extended run — the loop ends before its next try (the try that is out is LDK's to finish), the result says "stopped by you", can_continue false; a fresh send or a continue clears a stale Stop.
    // "phase11-v353".to_string()  // v353 (S63 Mon 2026-10-26, DP's opening list): (1) PATHFINDING, docs/design/pathfinding/pathfinding-r9.md §3a–§3d: THE SEND MEMORY — what a send learned lives in the engine, keyed by its payment hash (the refusing channel pairs, the refusing NODES, every try's hops and its refusal, the tries used; SEND_MEMORY, 32 sends); send_payment_with_retries starts it fresh, continue_payment(bolt11, …, more_tries) runs more tries from it (DP: after the 5th failure the page asks "Try 5 more / 10 more / Stop" — the attempt numbers continue, nothing refused is tried again), send_memory_json / send_memory_clear; the NODE-FIRST rule (§3c): the node that refused is avoided whole on the next ask (prepare_lsp_route_request_full → ignored_nodes, adapter 0.113.0 passes it to LND) unless it is this wallet's own provider, and when the provider finds no route that way the ask goes once more avoiding only the refusing channels; THE RECORD (§3b): every try logged with its hops (pubkey:scid:msat) and, on a refusal, the failed channel's amount (PaymentOutcome::PathFailed gains failed_amount_msat + path_hops); THE REPORT (§3a/§3e): route_report(bolt11|hash, endpoint, macaroon) — one signed report of every refusal to the provider (registry_client route_report_auth over "route-report" + the record_id twin route_report_record_id; the page calls it only with Privacy → LSP → Routing reports ON); the result JSON carries payment_hash / tries_used / can_continue / refusals. (2) The on-chain summary counts coins a Mix pool holds out of sendable_sats (mix_held_sats / mix_held_count; DP: the available amount must know what a pool holds). (3) W2: push_lock caps the lock's amount and timelock at what the quote showed (max_total_msat, max_cltv). lij-core: route_report_record_id vectors, the mix-held summary test.
    // "phase11-v352".to_string()  // v352 (S63 Sat, DP 2026-10-24 22:08 "Go on the next steps" — the external review's adapter F7): the wallet signs its Lightning-address register and release with its node key (lnurlp_auth; registry_client ACTION_LNURL_REGISTER / _RELEASE over the push-subscribe challenge) — adapter 0.112.0 refuses unsigned ones, no grace period (DP)
    // "phase11-v351".to_string()  // v351 (S62 Fri, DP 2026-10-23 23:11 "Agreed on all points" — /dev/fd0's merge request !1 at gitlab.com/1440000bytes/lightninginajar, the two Tatara fixes under his name): (1) tatara/machine.rs on_inputs checked the REFUSED set before the ownership proof — refused coins are the coins of members named in an earlier stop, seen on the relay by every member of that pool, so a fake registration carrying one from a throwaway key, no proof, stopped this phone's pool for free and named only the throwaway; the check now runs after every proof holds — only the coin's owner can trigger it, and is then rightly named; test a_refused_coin_registered_by_a_key_that_cannot_prove_it_is_ignored. (2) build_and_check's fee re-check compared whole sat/vB (rate_milli / 1000, the fraction lost, no cap) where Join compares thousandths (phone.rs, caps::within_fee_limit_milli) — the same comparison now. 486 green.
    // "phase11-v350".to_string()  // v350 (S61 Mon, DP 2026-10-19 21:31 "the wallet as a login … the scan flow recognizes the login QR, asks 'Log in to <site>?', done"): lnurl_auth_answer — LNURL-auth (LUD-04/05), the key per site from m/138'/…, the challenge signed; lij-core/src/lnurl_auth.rs, its linking keys pinned to an independent Python computation. · v349 (S61 Mon, DP 2026-10-19 "Get A done now" — Step A, THE DOORS INTO A PROVIDER; docs/design/routes/routes-r1.md): the registry record carries `routes` (lijox-register:v4; lij-worker 0.13.0, adapter 0.108.0) — every door into the same provider with the operator's signed word for what sits between the wallet and the box (direct: TLS ends on the operator's machine; cloudflare: Cloudflare's edge ends TLS). LspInfo.routes + LspInfo.reach (the word of the door applied). The wallet's Reach preference (WalletConfig.route_pref: direct-first (default) / never-cloudflare / cloudflare-first) is handed in at init and applied in ONE place, Node::connect_lsp — every path that connects a provider (the boot ladder, a switch, a restore) picks the first allowed door (lsp::pick_route: direct, then cloudflare, then a one-door record of unknown reach; never-cloudflare = direct only; a record with no allowed door is NOT connected and nothing is sent to it; tor is a word, never a door). The registry is a door too: under never-cloudflare a Cloudflare-reached registry (WalletConfig.worker_reach) is not read when the wallet has a persisted choice or a channel counterparty — a fresh wallet reads it once. New calls: switch_lsp_with(record_json) (no registry read), relink_active_lsp(endpoint) (another door of the active provider's own record: the addresses swapped, persisted, the peer link dropped so the monitor reconnects at the new wss_url), route_state_json() (the preference and the last connect's note). Tests v349_the_record_parses_with_and_without_routes, v349_the_preference_orders_the_doors, v349_a_one_door_record_is_used_last_and_refused_under_never, v349_apply_route_moves_the_three_addresses_and_keeps_the_list.
    // "phase11-v348".to_string()  // v348 (S60 Mon, DP 2026-10-19 "Go on 5-9" — the silentpayments.xyz review, sethforprivacy/silentpaymentsxyz#80, all four findings reproduced in the bytes): (1) THE RESTORE SWEPT FROM THE TIP — the sweep told a fresh view from an old one by the walk's position, but the walk opens at the tip before the sweep opens, so every restore looked like an old wallet; now the floor is RECORDED (Tier2View.sp_floor) at birth (tier2_wallet::birth) and by a rescan year (rescan_from), the sweep starts at the later of the index start and the floor, a sweep standing above its floor is pulled down once (coins stay), a view with no floor (walked before v287, or restored between v287 and v348) sweeps from SP_LAUNCH_HEIGHT 968,900 (DP: heal them all); (2) a height missing from the provider's tweak list is a gap, not an empty block — the batch is refused and the cursor holds; (3) K_max 2323 (was 10,000), the cap exercised by a test. Tests v348_a_restore_sweeps_from_its_birthday_even_though_the_walk_moved_first, v348_a_sweep_above_its_floor_is_pulled_down_once_and_never_up, v348_a_tweak_list_with_a_missing_height_holds_the_scan, v348_the_receiver_stops_at_k_max.
    // "phase11-v347".to_string()  // v347 (S59 Thu, DP 2026-10-15 17:56 — the relay listing: no pool named our network): THE WIRE NAME OF MAINNET. The public joinstr v2 code writes "mainnet" (peer.rs network_name) and refuses a pool whose network differs; this engine declared and announced "bitcoin" — a Joinstr user's mainnet pool was "another network" to us, and our rooms to them. caps::wire_network maps either spelling to "mainnet" on both sides of the check; the engine's own declaration and announcements say "mainnet"; the adapter 0.106.1 announces "mainnet"; the page compares the wire name. Test v347_mainnet_is_the_wire_name_and_bitcoin_still_reads. 474 green.
    // v346 (S59 Thu, DP 2026-10-15 17:13 "% loaded for the Black start"): the restore's progress — lij_core::progress reports each step of a restore from saved state (a monitor at a time, the manager, ready; the bytes of saved state read so far and in all) to window._lijRestoreProgress and pauses a timer tick so the page can paint; the Offline room shows "channel 3 of 18 · 17 %". Tests v346_steps_reach_the_sink_in_order_and_none_without_one, v346_a_restore_from_saved_state_reports_its_steps. 473 green.
    // v345 (S59 Thu — the 2b re-check, a): mix_public_join_again(attempt_id) — the join sent again (a fresh event, the same key) while it waits, so a host that dropped the first under its budget, or had not yet read the key named at `open`, hears it; eight sendings at most. // v344 (S59 Thu — the 2b security pass's engine fixes): the seat is claimed only once a public join or room is built (a refused announcement no longer locks the seat on the page — #1); mix_public_fits(seat, relay, event) = the full join check with no side effect, for the page's list; the v3 seat message carries the PROVIDER and the fee cap in THOUSANDTHS (the phone's own limit — #2, #7); a room that closes without this phone stops naming no one (#3); a "pool is full" from the pool key is advisory until the join's 90 s run out — a key holder could forge it (#4); stalled() never names this phone (#6); Notice::Room / MissedRoom (the hosted room's wake — #9); `open` for a room names the join key (open_room_body) so the join carries nothing — v342's token (P12) withdrawn (#4/#5); ws:// relays only on loopback. // v343 (S59 Thu, Phase 2b step 1b): mix_seat_new takes `public_ok` (the wallet's Public pools switch) — a provider's seat then signs the v3 seat message (public + its fee cap, 1.5× the rate at Join) for adapter 0.106.0's host; Seat.public_ok; store::seat_fee_cap. // v342 (S59 Thu, DP 2026-10-15 13:14 "Go" — Phase 2b step 1, the hosted join): mix_public_join takes an optional reserved-seat token (a 64-hex string from the provider's wake notice) and the join request carries it to the host (LiJ P12: Msg::JoinPool { lij_token }); without one the request is the public code's bytes. The adapter's host role and the page's wake handling follow. // v341 (S59 Thu morning, DP 2026-10-15 07:43 "Go on your suggestion for the coin check for public rooms" — the security review's recommendation 1): a public room's coin check (mix_attempt_coin_quorum) now needs TWO explorers that agree (independent::coin_check_agreed — each endpoint's own verdict from the transaction and its outspends; one voice or a split is no answer, and the attempt stops naming no one); it took the first explorer that answered. // v340 (S59, the security review at the close — DP 2026-10-14 23:45 "look for holes and doors"): (1) a message that fails to parse or check stops the pool only when a REGISTERED member sent it (then that member is named); from any other key — a stranger holding a public room's key, a one-time payout key — it is ignored (S1), where it used to stop everyone's attempt with no one named (machine.rs on()); a wrong-type payout is therefore ignored and the Payouts clock runs out; (2) funding signatures are taken only from the member that registered the input and only when they verify against the funding this phone built (phone.rs collect_witnesses + joinstr funding::verify_input; the record carries the prevouts) — they used to be taken from any key, unverified, first-wins; (3) a pool id this phone already holds a record for is refused at join (mix_refuse_known_pool) — a reused id would have replaced the record; (4) the phone's seen-set is bounded; (6) one seat runs one attempt at a time on this page (MIX_SEAT_OF). // v339 (S59, DP 2026-10-14 22:29 "can one leave a public pool before the hour is up?"): mix_attempt_leave — this phone leaves a running attempt on purpose before its coin signature (machine Input::Leave → the stop, an abort to the members who then move on at once; nothing moved, nobody named); the page offers it on a public room still filling. // v338 (S59, the clocks — DP 2026-10-14 21:39): a public room's registration phase lasts until its announcement's timeout + one step (machine.rs first_phase_until; phone.rs start), as the public code waits — not PHASE_S from this phone's own registration, which would have ended every public room this wallet opens or joins two minutes after the first registration. // v337 (S59, DP 2026-10-14 21:39 "Go ahead, let's build it" — the COMBINED list): a provider's on-chain seat may take a public room of its size (mix_public_join(seat_pk, relay, event) / mix_public_create(seat_pk, relay, rate, peers) take the relay the page watches; store::public_start no longer needs a public seat; AttemptStart.public marks the attempt); StoredRecord.public / RecordView.public (the record's "public pool" label, written by store::after from the phone); Out.members (the registrations in so far — a public room's "2 of 3"). // v336 (S59, DP 2026-10-14 20:21 "get busy with the next" — Phase 2a, public pools): the engine's public path. A PUBLIC SEAT (store Seat.public: no provider; `endpoint` the public relay; one per size; mix_seat_new {"public":true,"endpoint":"wss://…"} answers no provider body) joins a pool the page found on that relay by the public Joinstr code's handshake, inside the engine: mix_public_peek (the engine's strict read of an announcement — what the page lists), mix_public_join(seat_pk, pool_event) (the checks a LiJ join makes — size, fee limit, network, timeout; a provider's pool refused — BEFORE the join_pool request goes out under a key derived for this one pool; answers the request to post and the join's own filter), mix_public_event (the credentials → the phone, which then runs through mix_attempt_event/tick as any attempt; a reject or a replay reported), mix_public_timed_out (90 s, or the pool's own timeout), mix_public_create(seat_pk, rate, peers) (a public pool announced with no seats named; the phone answers join requests itself — credentials while seats remain, "pool is full" after, as the public code's creator; joiners never answer), mix_attempt_coin_quorum (a coin check with no provider: this wallet's own explorers — known and confirmed, the output as registered, unspent; no answer = no answer). The record is kept here as any pool's; there is no provider to back it up to and no forwarder: the payout rides the relay under its one-time key (the public code's way). The proof harness (jproof.rs) now drives this path: join at 2 and 1.5 sat/vB, create at 2 — complete. // v335 (S59, DP 2026-10-14 17:51 "Phase 2 … the compatibility proof with fractional fee rates first"): what the proof found, in the engine — (1) P11: the pool event's `public_key` is the pool's NOSTR key (32 bytes x-only), as the public Joinstr code writes and checks it; P8 had demanded a 33-byte point, so no public pool parsed and no LiJ pool would have been found by a public client (msg.rs parse_strict, phone.rs make_announcement/open_announcement, tests); (2) fee rates with up to three decimals are pool options (msg.rs, caps.rs phase1_pool, within_fee_limit_milli; the public demo runs at 1.5 sat/vB; DP 3(b)); (3) a public pool (machine.rs `public`, Common.public): other joinstr clients send no lij_view, so S3 covers the LiJ members' views, signing waits for every member's nonces, and a partial signature that does not verify names no one (tatara-engine-r2's "rule of their own — written then"); (4) the dead "close" route word of v334 is gone (adapter 0.105.1). The proof: the public Joinstr v2 code, built unchanged, as pool members through a capture relay against this engine — our seat joining its pool (rate 2 and 1.5) and its members joining ours (rate 2): every message type both ways, three funded pools, every exit chain complete (lij-core/src/tatara/jproof.rs, ignored tests). // v334 (S59, DP 2026-10-14 14:39 — the per-route sizes (item 20) and the RECENT line of a pool-funded channel): (1) mix_seat_new takes route "close" — a channel's coin, after its cooperative close, seated in the provider's close pools (adapter 0.105.0 TATARA_CLOSE_SIZES: their own queue and sizes, lifted from the on-chain list; channel sizes no longer need to be among the on-chain sizes either) — on-chain in every other respect, so the engine treats it as the chain route; (2) ChannelInfo.funding_height (the scid's block) and ClosedChannelRecord.pool_funded / funding_height, written at ChannelClosed from the UCID bit and the cached height: the page draws a pool-funded channel's "moved to Lightning" line from the channel records (the pool's exit pays no address of the wallet's, so the chain walk never sees it and no ChannelOpen row exists; the line used to be missing — DP: "Mixing from onchain into a lightning channel doesn't [show in RECENT]")
    // "phase11-v333".to_string()  // v333 (S59, DP 2026-10-14 "Bump stuck Mix exits is now-work"; spec v0.10 §6.4): SPEED UP A STUCK POOL — lij_core::tatara::bump: a child spending this phone's payout alone (P2TR key-path, the payout's own m/86 key) to a fresh m/86 address of this wallet's (marked mixed, as the payout was), with a fee that lifts every unconfirmed transaction of the chain up to this phone's exit — the funding and the exits before it — to the target rate (miners take a transaction by its ancestor fee rate, so the whole pool moves and every member benefits; the fee comes out of this phone's new coin). mix_bump_quote(id, sat_vb) asks the chain servers about each transaction of the chain and prices the child (the exits' fees exact from the record's bytes, the funding's from the pool's rate, now kept on the record — StoredRecord.rate_sat_vb; an older record reads it from its first exit); mix_bump(id, sat_vb) takes the quote afresh, builds, signs, broadcasts and records the child among the sends still confirming (TxKind::MixSpeedUp; the record view carries sped_up_txid/sped_up_fee_sats). Refused in words: a channel pool (its payout is a 2-of-2), another wallet's payout, an exit already in a block, a rate below today's, a coin too small, a funding not on the network, a speed-up already on its way. The settle check is untouched (the payout's exit settles the pool). Tests b1–b4 (the child's exact size 111 vB measured; the Schnorr signature verified against the payout's key). lij-core 451 + 1 ignored.
    // "phase11-v332".to_string()  // v332 (S58, DP's first channel pool 2026-10-13 23:27 "Go"): (1) the creating phone's strict parse of its own announcement (P8's allowlist) takes `payout_type` — a channel pool's event carries "p2wsh" and the list lacked it, so every create stopped with "unknown field in the pool event" (phone test p1b: the announcement round trip for a channel pool). (2) A seat keeps its coins' ledger rows (Seat.coin_rows) when it is taken; an attempt's start uses the ledger's row when the list holds it and the seat's copy when it does not (a rebuild or a reorg rollback rewrites the list and re-derives a coin within a minute — one phone's "the seat's coin is not in the wallet's ledger" cost the pool a retry); mix_attempt_create / mix_attempt_join answer a "note" for the Mix log when the copy was used.
    // "phase11-v331".to_string()  // v331 (S58, Phase 1b step 11c's engine half): the seat's route in the signed seat request — mix_seat_new takes "route" ("chain" | "channel"); seat_message_v1 / seat_body_v1 / ring_seat_digest / ring_seat_body carry the route (a chain seat signs exactly what it signed before; adapter 0.103.0 checks the same); ChannelInfo.pool_funded (the UCID bit) so Connections can say "Opening — waiting for the pool". lij-core 445 + 1 ignored.
    // "phase11-v330".to_string()  // v330 (S58, DP 2026-10-13 18:08 "Proceed with onchain to pool to channel (1b) now" — steps 11a/11b): THE CHANNEL ROUTE — joinstr P1 payout_type (p2tr | p2wsh; the vendored diff regenerated, the gate green); the pool machine's Channel phase (OpenChannel → PayoutGiven → the ring-signed registration; every payout checked against the pool's declared type; FundChannel names the exit that pays this phone's channel exactly the size; the coin signature waits for ChannelSaved; ChannelFailed stops with nobody named); the node's pool channels (UCID_POOL_FUNDED_BIT: open_pool_channel with the provider — static remote key, no anchors, private, a fresh nonce per attempt; FundingGenerationReady keeps the funding script for the pool instead of building a transaction; fund_pool_channel hands LDK the exit's outpoint (unsafe_manual_funding_transaction_generated); FundingTxBroadcastSafe = the provider's signature, saved once the manager is written; a stop before the coin signature drops the half-open channel, never filed as a close; a channel record wiped for "the coin went elsewhere" drops its channel); the wasm: mix_attempt_channel_open / mix_attempt_payout / mix_attempt_channel_saved / mix_attempt_channel, the tick carries the channel's news into the attempt. StoredRecord.channel, channel_id() = LDK's v1 id of the exit's outpoint (test r0); a channel record puts the funding row only. Tests c1–c3, r0, s1b. lij-core 445 + 1 ignored.
    // "phase11-v329".to_string()  // v329 (S58, DP 2026-10-13 17:12 — his first mainnet pool, three phones, in a block): THE POOL IS SEEN LIKE ANY SEND OF THIS WALLET'S, AND ITS RECORD NAMES ITS TRANSACTIONS — store::record_save puts the funding (this phone's coins reserved, its change back) and this phone's exit (received) among the sends still confirming (PendingTx, TxKind::Mix) the moment the record is written, so ONCHAIN RECENT and ONCHAIN COINS show the pool before its block; the rows go with the record, or at once when "Keep my coin out" spends the coin elsewhere (drop_pool_rows_for); records_view names the funding txid, every exit's txid, this phone's exit and output, the payout's address and the change (and a record's own funding row is not a keep-out); mix_tx_status asks the quorum whether a txid is known (tx_known: true / false / null) and, when known, whether it is in a block — the Mix screen's "Pull my coin back" shows only for a funding the network has not seen. The record keeps the change script and index (StoredRecord v329). Test s1b. lij-core 441 + 1 ignored.
    // "phase11-v328".to_string()  // v328 (S58, DP's first real pools 2026-10-13 11:44/11:55 — the cellular phone's coin checks never reached the second provider; the page counted "no answer" as "the coin failed", the phone blamed both members, refused their coins in every retry and its abort stopped the others; the boxes' journals, no phone log yet): A COIN CHECK WITH NO ANSWER BLAMES NO ONE — mix_attempt_coin takes an empty answer as "no provider answered" (Phone::coin_result Option<bool>; machine Input::CoinsChecked { bad, unanswered }): the attempt stops with "the coin checks got no answer from any provider", names nobody (nothing is refused later), and its abort stops the others without blame; the final re-check of one's own coin refuses to sign without an answer. Test p5b. lij-core 440 + 1 ignored.
    // "phase11-v327".to_string()  // v327 (S58, step 8 — the Mix screen's Confirming card): (1) mix_records answers each record's coins (inputs), their value (coin_sats) and its state from the wallet's own ledger and its sends still confirming — "waiting" (the funding is not in a block and nothing else spent the coin: "Keep my coin out of this pool" may be offered while no setup is running), "funded" (the funding spent it: the exits go out), "kept_out" (this wallet's own send took it: the pool can never use it; wiped once 6 deep). (2) mix_keep_out_quote(req) — what "Keep my coin out" costs before the person confirms: the coins' value, the fee for them alone to one address of this wallet's own (coin_quote's one-output Max of exactly those coins — the send's own arithmetic), what arrives; the same checks as the send, nothing written. (3) From Channel's quote: mix_quote with "close_sats" in place of "coins" quotes the coin a cooperative close of a channel with that balance will pay (the wallet's whole balance, to its own m/84 shutdown address — P2WPKH; LiJ's channels are provider-funded, the provider pays the close fee), with the no-change band (the balances that cover the pool at the fee limit and leave no change at today's rate — "bring this channel to between … and … sats first"); every quote names what goes to the miners when there is no change (to_miners_sats — v0.10 §5.3's "180 sats go to the miners"). (4) From Channel's waiting step: mix_close_join_add / mix_close_joins / mix_close_join_drop — a channel this phone is closing so its coin joins a pool ("Close channel and join"), sealed and on this phone only (never in a backup: after a restore the close's coin is an ordinary coin), one per channel and, like a seat, one per pool size. lij-core 439 + 1 ignored.
    // "phase11-v326".to_string()  // v326 (S58, step 8): (1) "Keep my coin out of this pool" (v0.10 §8 rule 10) — mix_keep_out sends a coin a signed pool's record holds (the funding never came), alone, to a new address of this wallet's own (the next change address, marked), which ends that attempt for good; the record is wiped once that send is 6 deep (the settle check: "the coin went elsewhere"). A seat's coin is not sent: leaving the seat frees it. (2) Every send's change now goes past the change indexes a pool's funding was given (next_change_index_marked — §5.3, §8 rule 1): no send puts its change on an address a pool's members saw. lij-core 435 + 1 ignored.
    // "phase11-v325".to_string()  // v325 (S58, step 8 — the Mix screen's engine needs): mix_quote (what Join shows: the pool size, the fee on top — rederive's own arithmetic at today's rate for the provider's largest pool — the change or none, and whether the coin covers the pool at the fee limit, 1.5 × today's rate); mix_records (the signed pools' records as the screen's "Confirming" cards — the size is the payout's own value); mix_send (a complete pool sent in order: the funding, then each exit — "already known" counts as sent, a refusal stops it); the ledger's coin rows say mix_held (a Mix pool holds the coin). lij-core 434 + 1 ignored.
    // "phase11-v324".to_string()  // v324 (S58, DP 2026-10-13 00:33 "Go ahead with Step 8" — the Mix's engine half; docs/design/mix/tatara-phone-r1.md): ONE PHONE'S ATTEMPT, FOR THE PAGE. The seats (sealed, this phone only, never in a backup): mix_seat_new (a fresh seat key, its coins held from Join, the /tatara/seat body signed by the node key), mix_seat_confirm, mix_seat_drop (the coins freed unless a record names one), mix_seats, mix_seat_body (check-in, leave, pause, resume, open, report, announce, backup — signed by the seat key), mix_notice (a provider's notice checked against its node key before anything in it is read). The attempt: mix_attempt_create — the pool made, its announcement carrying the pool's secret key sealed to each other opened seat's key (the provider passes it on and never holds the key; adapter 0.102.0 names the seats' keys) — and mix_attempt_join (the announcement opened and checked: its signature and author, this seat's copy, Phase 1's options and the provider's, the start's size, people and relay, the fee within the person's limit); then mix_attempt_event / _coin / _tick / _end, each answering what the page does next (the relay posts, the payout for the forwarder, the coin checks, funding signed, the complete funding, the stop and its report). The record is written before the funding signature; a stop before it wipes the record at once; the backup is marked dirty on either. A phone reads only what the relay holds, its own posts included (fed early, a lost payout carried it a step ahead and its timeout named members who did nothing wrong — found by a test). The payout is exactly the pool size; each member's change is what its coin leaves over the pool size, its exit-fee share and its funding fee (rederive's one arithmetic). lij-core 433 + 1 ignored: whole pools of 3 and 6 from the announcement to the complete funding, three wallets from Join to settlement.
    // "phase11-v323".to_string()  // v323 (S58, DP 2026-10-12 23:21 "I am good go proceed on Step 7. Go" — THE MIX'S WALLET SIDE, tatara-rollout-r3 step 7; spec v0.10 §5, §8, §9, §13; docs/design/mix/tatara-explained-r1.md): the engine room for the Mix, nothing on screen yet (step 8). (1) The Tatara key from the 12 words on a path of its own (HKDF "LiJ-Tatara-key-v1", pinned) — mix_tatara_pub(ts) answers its public half and the ring join message the node key signs. (2) A pool's payout: this wallet's next m/86 address, marked Mixed when handed out and never past index 479 (inside what a words-only restore watches), or another wallet's taproot address (the room DP asked for) — and its change at the next m/84 change index, marked so no later send or open reuses an address the pool saw: mix_hand_out(choice). (3) The coin hold (§8 rule 4): CoinMarks.mix_locks, read by every picker (Send, Max, chosen coins, quotes, channel opens), a held coin refused in its own words, Max reporting mix_locked_sats apart from the freezes; mix_hold(req), mix_reconcile(seat_coins) (§9 rule 7). (4) The attempt records (tatara_records): sealed at rest, in every backup while unsettled, the key deleted when none is left; the chain decides — mix_settle() sends a funded pool's exits in order (at most every 10 minutes), wipes a settled record (the payout 6 deep, or the coin spent elsewhere 6 deep) and frees its coins, marks the backup dirty; mix_record_wipe(id); mix_records_count(). (5) The Black start kit carries each unsettled attempt's signed exits alone (mix_exits; never carried from another copy's kit). (6) §13: mixed coins (any BIP86 coin) are in Send, Max and channel opens — last, alone when one is enough — and every quote flags a mixed coin beside another coin (MaxQuote/MultiQuote mixed_inputs+links_mixed, CoinQuote spend_mixed+spend_links_mixed, lsp_channel_open_pick). Inert today: no wallet holds a BIP86 coin and no record exists until the Mix screen (step 8). lij-core 424 + 1 ignored.
    // "phase11-v322".to_string()  // v322 (S58, DP 2026-10-12 20:18 "Go on Proposals 1, 2, and 3" — the CHAIN dot): THE CONNECTION OPENS WHILE THE CHECKS RUN. His v981 reports: connect started → socket open ~1 s (Cloudflare, the tunnel, TLS and the WebSocket upgrade), all of it after the provider check and the cloud check had finished. Now ws_preopen(url) opens the WebSocket to the provider as the checks start; it sends nothing (no Lightning handshake — the unknown-channel safety is untouched: LND only re-establishes channels after the Init exchange); connect_to_peer adopts it when it is still open or opening and under 60 s old (else it is closed and a fresh one opened, as before), and sends the handshake's first bytes at once. The adapter (0.96.0) opens its TCP connection to LND only when those first bytes arrive, so a pre-opened socket holds nothing at LND (LND drops a connection that sends no act one within 5 s — brontide handshakeReadTimeout). ws_preopen_drop() for a start the checks stop.
    // "phase11-v321".to_string()  // v321 (S58, DP 2026-10-12 16:42 — the CHAIN dot still slow on v978; his Performance report: socket open → first chain bundle 2,567 ms): THE CHAIN STREAM NO LONGER WAITS FOR THE TICK. FOUND in background_tick: (1) send what is queued, (2) handle arrived chain messages, (3) not subscribed → queue SubscribeChainData — so the subscribe went out on the NEXT tick and the provider's answer (12 ms at the provider) sat in the inbound queue until the tick after. Now: (a) the handler keeps the last SubscribeChainData and sends it again the moment the provider's peer connects (peer_connected runs inside the socket read, which is followed at once by process_events) — the tick still sends a fresh snapshot after, as before; (b) chain messages are handled right after the socket read (dispatch only updates the stream's state; funding confirmations still go to the tick). Tests v321_* (handler).
    // "phase11-v320".to_string()  // v320 (S57, DP 2026-10-08 22:53 "for Fixes we choose (a)… the note on the row should say self-claimed Push Key, and just show the transaction fee. (b)… put that in, too"): THE SELF-CLAIMED PUSH KEY IS PROVEN DURABLY. FOUND: a Push Key minted and claimed on the same wallet showed "Pushed · taken −1,003" and no incoming row — the lock and the delivery share the key's hash, and the page wrote a claimed payment's row only when no row of any kind carried the hash (two of DP's three 1,000-sat keys; the provider's journal shows both delivered over the existing channel, fee 0, taken, fee kept 3,000 msat — net −3 each; the third went to another wallet). The engine's part: push_in_json marks an accepted push "claimed" when its key has LEFT the preimage pool (push_accept puts it in; only the claim takes it out) — not only when this session saw PaymentClaimed — so the page can tell a self-claim on this phone, in a later session, or after a restore (the pool and the accepted list ride the blob). Test v320_an_accepted_push_whose_key_left_the_pool_reads_claimed (370 green). The page (v974) merges the two legs into one row: "Self-claimed Push Key", the delivery fee alone; and the claim sheet says when a key is the wallet's own and offers to cancel it instead (everything comes back, fee included).
    // "phase11-v319".to_string()  // v319 (S57, DP 2026-10-08 14:40 "Agreed on the fix for the cloud copy fingerprint. Go"): THE PHONE KNOWS ITS OWN UPLOAD. FOUND (DP's phone, 14:33 — "Your cloud copy is newer than this phone: cloud no. 6142, this phone no. 6141"): the phone had uploaded 6142 itself, the cloud stored it, the app was put away before the OK arrived, so the number was never committed (v309 commits on the OK alone) and at the next open the cloud's 6142 read as another copy's. Now: before each upload the phone NOTES the number and the fingerprint (sha256 of the sealed bytes) of the copy it sends (storage::backup_inflight_note, KEY_BACKUP_INFLIGHT); the cloud keeps the fingerprint of the copy it stores (worker 0.10.0) and answers it with the number; cloud_backup_meta adds "fingerprint" and "own" (backup_meta_is_own: number AND fingerprint equal the note); backup_adopt_own() takes the noted number (never one from the page) and clears the note. The note is cleared when the cloud answers (accepted or refused as older); a lost answer keeps it. The worker also accepts a resend of the very same copy as an OK, so the retry after a lost OK while the app is open is no false conflict. Tests v319_the_fingerprint_is_the_sha256_of_the_sealed_bytes_as_the_worker_takes_it, v319_the_note_is_made_before_the_upload_and_read_back_whole, v319_the_clouds_copy_is_this_phones_own_only_when_number_and_fingerprint_both_match, v319_meta_reads_the_fingerprint_when_the_worker_answers_one
    // "phase11-v318".to_string()  // v314–v318 (S57, DP 2026-10-07 21:36 "start building the wallet side now", 21:53 "Go on 1 & 2", 22:58 "Proceed with the scanner fix" + the kit sweeps, 23:10 the Mix mark): v314 lij_core::bip86 (BIP86 addresses, vectors); v315 lij_core::musig (the MuSig2 signer, musig2 0.4.1 vendored — not exported); v316 a BIP86 coin signs on the key path (held out of the automatic pick for DP's postmix rule); v317 THE WALK FINDS TAPROOT COINS AND THEIR SPENDS — both BIP86 branches in the net at a fifth of its width, tier2::tr_hits names a BIP86 script in a matched block's filter, a TrHint per (script, block), resolve_tr_spends re-reads the hinted block when the coin is met (a key-path witness names no key: before this a spent taproot coin read unspent after a words-only restore), the widen rule per branch; v318 the Black start kit's taproot leg (one pre-signed sweep per BIP86 coin to its own m/84 address; merged and trimmed with the silent-payment leg; the fingerprint counts them) and CoinMarks::mix_exits (DP: Mix exits on the main branch, marked; the marks ride the backup blob)
    // "phase11-v313".to_string()  // v313 (S57, DP 2026-10-07 17:55 on the recovery recheck item 1: "it's not just fewer channels, it is where anything is different. Let's not wear blinders. Write it well and thoughtfully — Go"): THE BLACK START KIT ACROSS COPIES — kit_merge (docs/design/black-start/kit-merge-r1.md): black_start_merge_plan_json / black_start_bundle_merged_json open the held kits with the kit key and merge them with this copy's kit entry by entry (carry a channel only a held kit has while its funding or delayed output is unspent; keep a held entry whose commitment number is higher than this copy's; unite silent-payment coins while unspent; seq = max(now, held + 1)); every kit entry carries its commitment_number; the patched LDK reader lij_commitment_obscure_factor
    // "phase11-v312".to_string()  // v312 (S57, DP 2026-10-07 17:55, ruling (a): "If a new LSP arrives to the marketplace and that LSP requires ANCHORS, it knows upfront, the user is aware, and JIT channels fail in plain sight"): the wallet refuses an inbound open whose channel type is not static remote key without anchors (node::channel_type_words_recoverable); the last refusal is readable (anchors_refused_json) so the page says why
    // "phase11-v311".to_string()  // v311 (S57, DP 2026-10-07 16:03 "Agreed", the recovery recheck item 4): the closed-channel log rides every backup (cloud copy and device file) — node::BUNDLE_SINGLE_KEYS gains closed_channel_log::KEY_CLOSED_CHANNELS. A restore while a cooperative close was still unconfirmed lost the coop hold, so LDK could broadcast its commitment over the cooperative close (the 2026-09-03 incident); the closed history and the saved cooperative-close transaction were lost too. Older copies without the key still load. Test v311_the_closed_channel_log_rides_every_backup.
    // "phase11-v310".to_string()  // v310 (S57, DP 2026-10-07 15:10 "Go with all other proposals (1, 3, etc.)"): cloud_backup_meta() — the cloud copy's number and date only (worker 0.9.0 POST /backup/meta, the same signed "backup-read" challenge), so the page can compare the cloud's number with this phone's before its first connection to the provider (Proposal 1) without pulling the whole sealed copy (~1.4 MB) at every unlock; storage::KvBackupClient::meta + parse_backup_meta (a worker without the route answers 404 = an error, never "no copy"); wallet::cloud_backup_meta. Tests v310_* ×2.
    // "phase11-v309".to_string()  // v309 (S56, DP 2026-10-06 17:47 "Go" on the cloud-copy guard — after the SA tester's channels vanished on a file load): THE CLOUD COPY IS GUARDED. (1) A copy's number is committed on the phone only once the cloud ACCEPTED it (or a device file was written with it) — storage::backup_version_peek / _commit; until now every snapshot wrote the next number first and a refused upload was retried 30 s later with the next one, so a phone that had loaded an older backup file counted past the cloud's number in about an hour and replaced newer channel state with older. (2) A refusal ("Stale backup rejected: existing vN") is read for the cloud's number (parse_stale_refusal), kept in BACKUP_CONFLICT, and STOPS the uploads until the person decides: backup_conflict() for the page, backup_replace_cloud() to take the cloud's number and upload this phone's state on purpose. (3) The cloud copy can be taken BEFORE any wallet is built — adopt_cloud_backup(words, cfg): pull + inject, the errors kinded NO_COPY / FETCH / CORRUPT — the restore screen's Continue and "Use the cloud copy" run it at the passphrase, like a device file (v952). (4) cloud_backup_info() — what the cloud holds for the running wallet (channels, number, date), nothing written; backup_probe adds saved_at_ms. (5) StateBlob carries saved_at_ms, plain — the date a warning shows for a file and for the cloud copy. (6) The cloud copy is marked out of date only when the channel manager's bytes CHANGED (cm_bytes_changed) — the 10-second save had marked it every time, so a full copy went up every 30 s the wallet was open. Tests v309_the_number_is_only_peeked_until_the_cloud_accepts_it, v309_a_refusal_names_the_clouds_number_and_nothing_else_does, v309_an_older_copy_without_a_date_still_opens_and_a_new_one_carries_its_date, v309_the_cloud_copy_is_marked_out_of_date_only_when_the_manager_changed (337 green).
    // "phase11-v308".to_string()  // v308 (S54, DP 2026-10-03 23:44 "This transaction did not have any change, but I did not use MAX … What happened with that first one? Can you track it from the code?" — 2026-10-04 00:03 "Go."): the send was right; the quote was not. With no coins chosen, coin_quote's fee_sats is what EVERY coin would need (650 at 2 sat/vB on DP's wallet) and Review showed it, while the send paid the picked coin's fee (282); and a leftover under 294 sats goes to the fee in silence (1fffda67…: 1,501 − 1,002 − 282 = 217 → fee 499, no change). Now one rule for what is left (onchain_send::settle_change) is shared by the builder and the quote; coin_quote reports send_fee_sats (exactly what the send pays, any leftover included) and folded_sats; change_sats is the change output itself (0 when folded); multi_quote reports folded_sats. fee_sats keeps its meaning. Tests v308_the_quote_shows_the_fee_the_send_pays_and_the_leftover_it_adds (DP's two sends replayed), v308_the_several_recipients_quote_names_the_leftover_too, v308_settle_change_is_one_rule.
    // "phase11-v307".to_string()  // v307 (S54, DP 2026-10-03 23:07 "What happens if someone sends a second subsequent payment to the address that was derived from a Silent Payment? Will it be seen?" — 23:09 "Yes, go ahead. Good coverage."): it was not — BIP-352's sum over a new transaction's inputs never gives that address again, and the scan watched the UNSPENT coins' scripts only, for their spends. Now the scan watches the script of every silent-payment coin it has found, spent or not (sp_scan::known_coin_scripts): an output paying one is a coin, spent with the same key (its stored tweak); the mempool leg checks the same keys (SpPending.reused); derive_history marks the line `reused` (a coin with the same tweak and label as an earlier one). Test v307_a_second_payment_to_a_found_silent_payment_address_is_found_even_after_the_first_was_spent.
    // "phase11-v306".to_string()  // v306 (S54, DP 2026-10-03 13:59 "Agreed" + 15:30 "It is a go to implement fully" — THE PAYMENT LINES: send = one line per transaction; receive = one line per address (or silent-payment label) per transaction; tap = the parts): the history keeps ONE row per transaction and a received row (Received, Onchain) carries `lines` — one per own address (chain, index) or sp1 label, each with its parts (vout, sats) in output order (tier2_wallet::recv_lines in derive_history); the sync names each ordinary line's address from the wallet's own scripts (name_line_addresses). A send to several keeps every recipient AS TYPED by txid (CoinMarks.send_dests — the marks ride the backup blob; the fee bump carries them to the replacement); tx_details answers "recipients" [{dest, value, sp}] (the record, else the pending send's dests). Tests v306_*.
    // "phase11-v305".to_string()  // v305 (S54, DP 2026-10-02 13:50 "Go ahead" — SEVERAL RECIPIENTS IN ONE SEND): one builder for every on-chain send (onchain_send::build_send_tx — plan_send → the outputs → the one signer; build_and_send / _all / _pinned are its one-recipient case, unchanged in what they do): up to 20 recipients (MAX_RECIPIENTS), each an address or an sp1 with an amount, or — the LAST only — no amount = everything left after the others and the fee (DP's Max rule); the recipients in order at vout 0 …, the change after them; DP's coin pick for the total (+ the fee for n + 1 outputs) or exactly the chosen coins; a recipient below the 294-sat output minimum refused when there are several. Silent payments: silent_payment::derive_output_scripts — one group per scan key, k = 0, 1 … in recipient order (two payments to one wallet, or to two of its labels, are two outputs it finds with one scan); the input arithmetic once. PendingTx.dests (every recipient, in order) → the RBF bump rebuilds every output from the same inputs (same k, same scripts); change at vout n. wasm: send_onchain_multi(req), onchain_multi_quote(req) (the builder's own plan: the amounts — the Max on the last —, the fee, the change, the coins, or the refusal in plain words). Gate: the BIP's SENDING vectors with several recipients (same recipient twice, several wallets, a plain + a labelled address, the change label) + v305_* (exact amounts and change last, the silent payment found by its receiver, k0/k1 to one wallet, Max on the last with no change and with chosen coins, the refusals, one recipient unchanged, the bump's re-derivation). 325 green.
    // "phase11-v304".to_string()  // v304 (S54, DP 2026-10-02 13:50 "Go ahead" — SILENT-PAYMENT LABELS): a label m (1..=10, SP_LABEL_MAX) is the BIP-352 labelled address B_m = B_spend + hash("BIP0352/Label", b_scan ‖ m)·G with the same scan key (SpKeys::label_tweak / label_address; m = 0, the change label, is never handed out). The scan checks the change label, every label made or found, and — after a restore from the words with no backup behind it (wallet.rs sets CoinMarks.sp_labels_unknown) — all ten: one more candidate per tweak per label at the filter stage. A coin found under a label carries it (OnchainUtxo.sp_label; its stored t already includes the label, so the spend, the RBF bump and the Black start kit sweep are unchanged); the derived history row lists the labels paid (sp_labels); a number found with no entry is kept nameless ("Label m"). The names, hidden flags and the unknown flag live in the marks record (sealed, rides the backup blob and survives a rescan); the Black start kit carries number + name (silent_payment_labels). FIXED: the change label was added to the even-y point of x(P_k) — wrong for half of all tweaks; a label is now added to the full point (the BIP's "label with odd parity"). wasm: sp_labels(), sp_label_create(name), sp_label_update({m,name?,hidden?}). Gate: the BIP's RECEIVING vectors (testdata/bip352_receive_vectors.json, 28 cases bar K_max: labels even/odd parity, a large label number, several outputs to a labelled address, the change label) + v304_* tests.
    // "phase11-v303".to_string()  // v303 (S54, DP 2026-10-02 10:11 "Fix all of these … Go."): bolt11_facts(bolt11) — a BOLT11 invoice's payee (the n field, else recovered from the signature), amount, payment hash, network and expiry, signature-checked by lightning-invoice (lij_core::invoice_facts); the page checks the chit's funding invoice with it before paying (amount = the chit's, payee = the provider). A free function: no wallet state, no lock. Tests v303_reads_payee_amount_hash_and_expiry, v303_amountless_and_refusals.
    // "phase11-v302".to_string()  // v302 (S54, DP 2026-10-01 22:34 "wire it in so it is robust and any fail has fallbacks" + 22:47 "Correct and agreed" to the "Only my server" switch): THE ADDRESS WATCHER IS WIRED. Until v302 the row saved a server the receive watch never read (since v118, 2026-06-13). watch_address_inbound(address, own_base, own_only) → IndependentClient::fetch_address_utxos_watch_via: the user's own Esplora first (cleaned by the filter-base rule: https, a host, optional port and path); if it does not answer (refusal, 404, unreadable, unreachable) the same check asks the public explorers in turn, and the own server rests 60 s (OWN_WATCH_REST_MS) so a dead server cannot cost every check its timeout; an answer ends the rest; a newly saved server is asked at once. own_only = no fallback (the check is an error, no explorer asked). A 404 is now "did not answer" everywhere in the watch (Blockstream and btcscan.org answer an unused address 200 [] — read 2026-10-01; the project's block-filter server answers the path 404 because it has no address route, and the old rule read that as "nothing paid"). watch_report() = how the last check went (answered_by own|public|"", own_error, own_resting); check_watch_server(base) = the row's Save check (/blocks/tip/height is a height, /address/<a never-funded probe>/utxo answers a list). Old pages call with one argument → no own server, as before. Tests v302_* (10).
    // "phase11-v301".to_string()  // v301 (S53, DP 2026-10-01 21:54 "go for 1-4"): the receive watch's address check (watch_address_inbound) asks ONE explorer per check, in turn, moving to the next only when one refuses or cannot be reached, and never touches an explorer's standing — a refused address check is most often "too many requests", not a wrong answer; trust stays with the tip-height rounds. Before: all four explorers on every check, every refusal counted towards demotion — ten watched addresses every 3 s talked the quorum down to one source and greyed the on-chain face's Send / Receive. fetch_address_utxos (all four, counted) unchanged. Tests: v301_watch_asks_one_explorer_and_takes_turns, v301_watch_refusal_moves_on_and_demotes_no_one, v301_watch_all_refuse_is_an_error_and_still_no_demotion.
    // "phase11-v300".to_string()  // v300 (S52, DP 00:23 "not a hard cap, unless it is super high and never will be hit unless there is something malicious" + 00:25 "if a wallet approaches 1000 transactions, some notification … delete old data or expand the size"): the kept transactions are stored COMPACTLY — the transaction without its signatures (the witness; the txid does not cover it, the check holds) plus its full weight (the fee rate stays exact), binary (LTX2), ~0.12 KB for an ordinary transaction (v298/v299: ~0.6 KB as hex in JSON; their store is read and rewritten). v299's 96 KB budget is gone: the ceiling is 1,000 transactions by default (~125 KB, ~0.5 MB of the browser's 5 MB on Safari) — a normal wallet never reaches it, spam could — with 256 KB per 1,000 as the size backstop and 16 KB per transaction. The user's ceiling (CoinMarks.tx_keep_cap; steps 1,000 / 2,000 / 4,000; rides the backup) and the page's notice at 90 %: tx_keep_status (count, cap, near, bytes, oldest_height, steps), tx_keep_set_cap, tx_keep_drop_before (the ledger untouched). drill_tx takes the kept weight. Tests: kept_compactly_checked_by_txid_weight_exact_heights_filled, v300_a_normal_wallet_never_reaches_the_ceiling_spam_does, v300_the_wallet_is_told_near_the_ceiling_and_can_expand_or_drop_old, v300_the_v298_json_store_is_read_and_kept_compactly. 296 green.
    // "phase11-v299".to_string()  // v299 (S52, DP 2026-10-01 00:21 "make sure the additional block data kept doesn't fill up the memory space"): the kept-transaction store (tier2_txs) is held to TX_STORE_BUDGET_BYTES = 96 KB of JSON (~190 K characters in localStorage — hex of the encrypted bytes — about 160 ordinary transactions); v298 capped only the count (5,000 ≈ 3 MB of JSON ≈ 6 M characters, past the 5 MB a site gets on Safari, beside the channel state). A transaction larger than TX_MAX_HEX (4 KB) is not kept; past the budget the lowest heights go first, never the entries being added; a write that fails deletes the store outright. Whatever is dropped reads its block again when tapped. Tests v299_the_store_never_grows_past_its_budget, v299_a_write_that_fails_removes_the_store. 294 green.
    // "phase11-v298".to_string()  // v298 (S52, DP 23:43 "Go on #2 and #3" — THE DRILL-DOWN FROM THE WALLET'S OWN DATA; THE sp1 OF A SEND): lij_core::tx_store — every own transaction (it creates a coin of ours, spends one, or is a spend the newest-first walk met first) is kept whole from the block the walk or the scan already downloads (capture_own_txs in fetch_and_apply and scan_batch; Tier2View.fresh_txs, never persisted with the view — save_view hands them to the store under tier2_txs, encrypted at rest; 5,000 kept, lowest heights dropped first); a send is kept at broadcast (SendResult.raw_hex, never sent to the page; the bump too). tx_details(txid, filter_base) asks NO explorer (until v298 every tap sent the txid to four): the kept transaction (checked against its txid), else for a ledger row from before v298 its block read once more from the wallet's block-filter server (reread_own_tx: the header's work checked, the block bound to it, every own transaction in it kept), else a pending transaction's bytes or a pending send's record; a transaction the ledger does not hold is looked up nowhere. drill_tx builds the details from the bytes and the ledger (an input's value from the ledger coin or the kept parent; someone else's input → no fee). #3: CoinMarks.sp_sends (txid → the sp1 a send was typed to; the marks ride the backup blob) → tx_details.sp_address. Tests: kept_whole_checked_by_txid_heights_filled_capped, v298_capture_keeps_only_the_wallets_own_transactions, v298_the_drill_down_reads_the_wallets_own_data. 292 green.
    // "phase11-v297".to_string()  // v297 (S52, found while wiring v296 — THREE REPAIRS TO THE SILENT-PAYMENT SCAN, each shown failing on the v296 bytes): (1) the scan opens ONCE (sp.from == 0): a server that answered 404 for a while (an index away, or another provider's server) re-opened a walked view's scan at the walk's top, so every block between where it stood and that top was never read; (2) a ledger rebuild (a new schema, a widened net) cleared every coin, the silent-payment coins too, and the scan kept its place, so they were never read again — rebuild_from_birthday now sends the scan back to its own start; (3) scan_batch tested every filter of a batch against the coins held at the batch's start: a coin paid and spent inside one batch of a catch-up (restore, rescan, resume) kept showing as unspent — now block by block, in order, a coin found joins the scripts from the next block on (and a coin paid and spent inside one block is read). Tests v297_a_scan_paused_by_a_server_without_the_index_resumes_where_it_was, v297_a_ledger_rebuild_reads_the_silent_payments_again, v297_a_coin_paid_and_spent_inside_one_batch_is_seen_spent. 289 green.
    // "phase11-v296".to_string()  // v296 (S52, DP 23:09 "#1: Go. Now, here" — EACH LIJOX PROVIDER MAY RUN ITS OWN BLOCK-FILTER SERVER): tier2_onchain_sync(birthday, filter_base, sp_base) — the walk reads the server the page passes (its own provider's when the directory lists one), the silent-payment scan reads sp_base (none = the walk's); a missing or unclean address = the project's server (tier2_sync::DEFAULT_FILTER_BASE, clean_filter_base: https, a host and an optional :port and path, 200 characters at most); until v296 one constant served every wallet. The summary names the servers read (filter_server, sp_server); the tape notes a change once; "block-filter server unreachable" names the host. Test filter_base_is_passed_in_or_the_default.
    // "phase11-v295".to_string()  // v295 (S52, DP 22:21 "All yes for 1-4" — the CHAIN tile stayed blocks behind after the iPhone woke): the provider's chain stream is asked again (1) on every (re)connect, never throttled, and a request that cannot be sent yet is kept (v249 dropped it under the 60-tick throttle); (2) when the app is in front again (note_foreground → a lock-free flag the tick takes) or after a 2-minute tick gap; (3) a check with no chain message within 5 s on a connection that still looks up drops the connection at once (at most once a minute) — the monitor reconnects and the reconnect re-subscribes — instead of waiting 10-20 s for LDK's keep-alive to notice; (4) the independent tip above the stream's for a minute → a check. node.rs background_tick (the stream block), StreamWatch, stream_behind_due; tests stream_watch_tests.
    // "phase11-v294".to_string()  // v294 (S52, DP 21:49 — "a silent-payment receive's ADDRESS in the drill-down says reading… and never fills"): tx_details counted as ours only the scripts of the m/84 net, so a silent-payment coin (m/352, a one-time taproot output) was nobody's — its receive had no address of record, and a send FROM it read as a receive with our change as the address. Now ours = the net's scripts OR an outpoint the wallet's own ledger holds as a coin (spent or not, the scan's unconfirmed ones too); inputs carry the outpoint they spend (Esplora's vin txid/vout). lij_core::tier2_wallet::tx_ownership; test drill_down_ownership_knows_silent_payment_coins.
    // "phase11-v293".to_string()  // v293 (S51, DP 22:57 "Go with O1" — THE SCAN YIELDS BY TIME): the silent-payment scan hands the screen back whenever 40 ms of work has passed (tier2_sync::YIELD_BUDGET_MS, checked before every block and between groups of 32 tweaks) instead of every 8 blocks; same work, same order, same results — the iPhone X readout showed every stall (longest 6.4 s) inside tier2_onchain_sync's scan runs. Test: candidate_scripts_in_groups_equal_the_whole.
    // "phase11-v292".to_string()  // v292 (S51, DP 16:43 "Go, run the gate and the cut" — THE 64-BIT MULTIPLY PATH): no Rust change; lij/.cargo/config.toml now hands the wasm32 C build USE_FORCE_WIDEMUL_INT64, so libsecp256k1 (pristine in vendor/) uses its 10x26 field / 8x32 scalar with native i64 products instead of the 5x52 / 4x64 path whose 128-bit products WebAssembly has to emulate through __multi3. Same results (gated: six builds, one identical output over every operation the wallet uses + BIP-340 vector 0); every curve operation ~2x faster in the browser — the silent-payment scan, the address walk's derivations, signing, ECDH, the kit. Reversible by deleting the [env] line.
    // "phase11-v291".to_string()  // v291 (S50, DP 23:04 "Go on Black start v291 engine" — THE BLACK START KIT'S SILENT-PAYMENT SWEEPS): for every unspent silent-payment coin the kit carries ONE pre-signed transaction moving that coin alone (never combined — DP) to a fresh m/84 receive address of the wallet's own (one address per coin: the kit's destination index + 1 + i, on the chain any BIP-84 wallet derives from the 12 words), at the kit's two rates (10 and 40 sat/vB; a coin too small for a rate gets nothing at that rate), signed by the one signer every spend shares (Schnorr on the taproot key-path), RBF-signalled so the high variant can replace the normal one, valid the moment it is broadcast; the kit's `silent_payments` list (+ a note when the ledger could not be read — the channels' half always exports); the push fingerprint includes the unspent silent-payment outpoints, so a coin arriving or leaving makes a push due (`silent_payments` count on the fingerprint). Test: two coins → two sweeps to consecutive fresh addresses, the small one normal-rate only, the Schnorr signature verifies, the high variant a replacement, spent and m/84 coins excluded. 281 green.
    // "phase11-v290".to_string()  // v290 (S50, DP's Nostur field test 21:52 — "NWC request from Nostur refused: this wallet speaks NIP-44 v2 only"): NIP-04 beside NIP-44. Nostur (and most NWC apps today) encrypt requests with the older scheme — AES-256-CBC under the raw ECDH x, base64 with "?iv=" — which v286 refused. Now the content's shape decides (a "?iv=" payload is NIP-04; a tag that names another scheme is refused as UNSUPPORTED_ENCRYPTION naming both), the request is decrypted either way, `Opened.encryption` says which, and the reply goes back in kind (a NIP-04 reply carries no encryption tag, per NIP-47); the info event lists "nip44_v2 nip04". AES-CBC rides the vendored `aes` (aes-gcm's) — no new crate; gated by the NIST SP 800-38A CBC-AES256 vector, a round trip, a wrong-key refusal, and an end-to-end NIP-04 request/reply. The wasm nwc_reply takes `encryption`. Also carries v289 (the row marker), which CI never shipped — its build's flip collided with v288's. 280 green.
    // "phase11-v289".to_string()  // v289 (S50, the SP receive page cut's one engine need): a derived ONCHAIN RECENT row carries `silent_payment_sats` — the sats that transaction paid to the wallet's sp1 address (its chain-352 coins), 0 on an ordinary row — so the face says "silent payment" on the row itself, spent or not, without matching coins. Test: the scan's found coin derives a row with 184,000 of 184,000. 279 green.
    // "phase11-v288".to_string()  // v288 (S50, DP 2026-09-28 21:10 on v287's words — "the wallet has a say", and "is it sweeping or scanning"): (1) the wallet-side SILENT-PAYMENT SWITCH — CoinMarks::sp_enabled (on by default; kept in the marks store, its own encrypted key, so a sync in flight cannot clobber it and a rescan keeps it), sp_set_enabled(bool) on the wasm surface, the sync still asks the provider what it offers but scans nothing while off, the summary's sp block carries `enabled`; (2) the words — the box builds the INDEX, the wallet's engine on the phone runs the SCAN (it reads hints and filters and checks; it never moves a coin — "sweep" stays the Black start kit's word): sp_scan::scan / scan_batch, SpScan.scanned_to / scanned_hash / scanned_filter_header (serde aliases read v287's swept_* names), the summary's `scanned_to`, every log line and note. 279 green.
    // "phase11-v287".to_string()  // v287 (S50, DP 2026-09-28 "When will receive silent payments be operational?" — SILENT PAYMENTS: RECEIVE, the walk; DP's five decisions 17:22): lij-core::sp_scan — the provider is asked once per sync whether it serves a tweak index (/sp/info, spcommit-v1; 404 = none, the wallet does nothing; "SP is an option for LSPs"); the sweep runs UPWARD from its start to the walk's top: the box's per-block tweaks × the wallet's scan key give the taproot scripts each could have paid, tested — with the scripts of the SP coins already held, so their spends are seen — against the same BIP158 filters the m/84 walk reads; a matching block is fetched hash-bound and merkle-checked, its coins land as chain 352 with their t_k, spends of known coins are marked by outpoint; every batch's headers are PoW-checked and linked to the previous batch and, at the top, to the walk's known block hash and filter header (one continuous chain); every served block's commitment is recomputed from its tweaks and a mismatch refuses the box (decision 2: one box = single_source); the start (decision 1): a fresh view sweeps from the later of the index start and the birthday, a wallet walked before v287 from today's top; the mempool leg once the sweep stands at the top (unconfirmed silent payments pending, dropped when they leave the pool, replaced by the coin when their block lands); a reorg rollback rolls the sweep back with the walk; 100 blocks per sync call (200 once the walk is done), the view saved after every batch so a closed app resumes; the summary carries `sp` (available, index_start, indexed_to, from, swept_to, top, done, waiting_for_index, single_source, pending, pending_sats, coins, note). No down-walk re-check is needed in this shape (decision 3's cost is nil; decision 4's is the sweep itself). Tests: a real silent payment mined into a PoW-valid block found through the filter, its spend seen in the next block, the mempool leg, a tampered commitment refused, a provider without the index, the rollback. 279 green. Page cut next (the sp1 address on Receive, the Privacy row, the bar's wording).
    // "phase11-v286".to_string()  // v286 (S50, DP 17:50 "start on NWC … separate and isolated work" — NWC CUT N1, THE ENGINE; nothing on the page yet): lij-core::nwc — NIP-44 v2 (ChaCha20 written out per RFC 8439 and gated by its vectors — no new crate; HMAC-SHA256 under HKDF; the padding; base64) gated by the official NIP-44 vectors (35 conversation keys, 32 message-key sets, 24 padded lengths, 10 encrypt/decrypt cases, 3 long messages, 24 must-fail cases); Nostr events (NIP-01 id, BIP-340 sign/verify); the connections — one per Nostr app, the service secret kept (lij_nwc, encrypted at rest with the coin ledger and riding the state blob so a restore on the same LSP keeps them), the client's public key only, the connection string handed out once; DP's limits (5,000 sats per payment, 20,000 per rolling day across every connection, 90-day expiry, 10-min request age; 10 connections) and the paid list; the duplicate check (same payee within 10 min, strongest with the amount); open_request (kind, author, `p`, signature, ±10-min skew, expiration tag, NIP-44 only → decrypt → pay_invoice checked against the invoice's network, expiry and amount and the limits — every refusal with its NIP-47 code; get_info passed through), the replies (23195), the info event (13194: pay_invoice, nip44_v2) and NIP-42 AUTH (22242). Wasm: nwc_list / nwc_add / nwc_end / nwc_forget / nwc_set_limits / nwc_open / nwc_reply / nwc_info_event / nwc_auth_event / nwc_record_paid. 273 tests green.
    // "phase11-v285".to_string()  // v285 (S50, DP 2026-09-28 17:22 "5. This cut" — CHANNEL OPENS FROM SILENT-PAYMENT COINS): a chain-352 coin with its t_k is a funding candidate like an m/84 coin (spendable_utxos / build_funding_tx_with / Max / the estimate / chosen coins); the funding transaction signs through the one signer every spend shares (onchain_send::sign_inputs — Schnorr on the taproot key-path sighash for the SP coin, BIP143 ECDSA for m/84; channel_open's own P2WPKH loop retired); the fee counts each input at its real size (58 vB taproot, 68 P2WPKH) in the estimate, the Max and the transaction; the AUTOMATIC pick tries the silent-payment coins alone first by DP's rule (his SP design ruling: "SP coins are prioritized as inputs to self-funded channel opens") and falls back to the rule over every coin when they cannot cover; chosen coins are exactly the chosen set as before. Tests: an open that takes the 50k SP coin over the larger 60k m/84 coin and whose Schnorr signature verifies; the fallback to the m/84 coin; a chosen mixed pair signed both ways; Max at real sizes. 266 green. No page change.
    // "phase11-v284".to_string()  // v284 (S50, SILENT PAYMENTS — RECEIVE, the engine groundwork; held until DP's decisions): the wallet's own SP keys (SpKeys: scan m/352'/{coin}'/0'/1'/0, spend /0'/0 — Cake's and Sparrow's paths; sp_address(); the change label; the receiver arithmetic — candidate scripts for a block's tweaks, find_in_block for k = 0, 1, 2 …, script_for / spend_secret from a stored t_k); chain 352 (CHAIN_SP) coins on the ledger carry their t_k (OnchainUtxo.sp_tweak) and the summary tags them silent_payment; a chain-352 coin SPENDS: gathered like any other, counted at its real 58-vB taproot size in every quote and the send itself, its key b_spend + t_k (negated for an odd P_k), signed Schnorr on the taproot key-path sighash (SIGHASH_DEFAULT, Prevouts::All) by the one signer every path now shares (a plain send, all-out, chosen coins, and the RBF bump); a spend FROM an SP coin to an SP address counts it as a taproot input in the BIP-352 sender arithmetic. Tests: the mixed-input signing (Schnorr + ECDSA both verified), the gather with a tweak, the sizes. No page change; the receive walk (tweaks → filter → block), the two-box commitment check and the down-walk rule come after the talk.
    // "phase11-v283".to_string()  // v283 (S50, coin control, cut 3b — the dust warning's numbers): onchain_quote also answers what the send WOULD spend for an amount (the chosen set, or the automatic pick) and the change it would leave — tiny_change when that change is a coin (≥ the 294-sat dust floor) worth less than max(1,000 sats, five times one input's cost at this rate); the page warns before the confirm (DP 2026-09-28: "dust as an output should have a warning before proceeding").
    // "phase11-v282".to_string()  // v282 (S50, coin control, cut 3 — CHOSEN COINS): a send from exactly the coins the user chose (send_onchain_with: an amount with change, or all in one output; a frozen, unknown or short set is refused in plain words, nothing spent); the picker's quote (onchain_quote: chosen / needed / covered / short, and "Fill the rest for me" by DP's rule over the coins not chosen); a channel open from exactly the chosen coins (open_lsp_channel_with parks them under the open's nonce; FundingGenerationReady takes them by that nonce → build_funding_tx_with) and its estimate (lsp_channel_open_estimate_with). DP 2026-09-28: chosen = exact; the top-up is the user's tap, never silent.
    // "phase11-v281".to_string()  // v281 (S50, DP GO 2026-09-28 15:29 — COIN CONTROL, cut 1, the engine): the marks store (tier2_marks — frozen + note per coin, keyed by outpoint, its own encrypted key beside the view so a walk in flight cannot clobber it; packed in the backup blob; never rebuilt — a rescan keeps freezes, Erase wipes them); coin_mark(json); summary rows are CoinRow (tag received/change/channel_return/legacy + frozen + note) with frozen_sats / sendable_sats / frozen_count beside the unchanged spendable_sats; DP's pick rule in coin_select (the smallest single coin that covers amount + fee, else largest first) for plain sends AND self-funded opens, frozen coins never candidates; onchain_max (the exact one-output Max from the builder's own arithmetic; frozen figures) and send_onchain_all (everything sendable, one output, no change) — the page's Max moves onto them in cut 2.
    // "phase11-v280".to_string()  // v280 (S49, DP GO 2026-09-25 00:53 — PUSH KEY, step A, the engine): push module (the link fragment v1.<amount>.<expiry>.<lsp16>.<key b64url>, the pair check, the two records); RootKey::push_preimage (HKDF, own salt — derived, never stored); push_prepare (the pair at the next index, the record, the fragment), push_lock (pay the provider's hold invoice for the hash on the internal self-hop and RETURN once the HTLC is out — no 30-s wait; the record turns locked with its payment_id), push_mark (void), push_out_json (LDK's word folded in: taken / returned), push_out_preimage (Copy link re-derives), push_accept (a link's key against its hash, the hash registered inbound for the window, the key into the LNURLp pool so the one claim path claims the delivery), push_in_json; PaymentSent/PaymentFailed latch a push's fate; the three keys ride in the state blob. DP rulings: 72 h, recipient gets the exact amount (the sender's lock carries the delivery fee), void by node-key signature (adapter step).
    // "phase11-v279".to_string()  // v279 (S49, 2026-09-23 22:54 — the six refused address invoices, 0x400f from LiJ-Node): the LSP route's LAST hop always carries the invoice's final CLTV delta — the one-hop case (the LSP is the destination's direct peer, e.g. an LSP-2 wallet paying an @address held at LSP-1) used to take the first-hop rule and lock the LSP's forwarding delta (80) where the hold invoice asked 144. parse_lnd_route_response; a native test.
    // "phase11-v278".to_string()  // v278 (S48, DP 2026-09-23 00:20 — the 724-sat gap): the owned-at-close backfill reads "we funded" from the scanner's history too and redoes v277 backfills once (owned_backfill_ver); the event's figure is never redone. v277 (S48, DP 2026-09-22 23:37): the cancelled-open sweep's honest proof (history + a definitive quorum 404 + a persisted two-hour floor); ClosedChannelRecord.our_owned_msat_at_close from Event::ChannelClosed (+ the watcher's backfill from the closing tx); IndependentClient::tx_known. Was: v276 (S48, Black Start): black_start_fingerprint_json — SHA-256 of the sorted latest holder commitment txids (a read-only monitor accessor, no signing) so the page pushes a kit only when a channel's state moved
    // "phase11-v275".to_string()  // v275 (S48, DP GO 2026-09-22 18:15, BLACK START BS1): black_start module — the kit key (HKDF of the master key), the NIP-06 identity, the sealed envelope (AES-256-GCM, AAD-bound to the npub), the ECDSA holder body, the BIP-340 NIP-78 relay event; black_start_identity_json + black_start_bundle_json exports (read-only, from escape_export)
    // "phase11-v274".to_string()  // v274 (S48, DP GO 2026-09-22 14:58, the Sendable book): per channel inflight_out_msat + pending_out (hash, msat); sent_parts_json — the channel(s) each settled send left by (PaymentPathSuccessful); the closed-channel record keeps our_reserve_sats; owned_msat's doc corrected (an outbound HTLC in flight is still inside it)
    // "phase11-v273".to_string()  // v273 (S48, DP GO 2026-09-22 14:22, items 2 + 4): a claimed receive is recorded in msat with the counterparty skim and the HTLCs' channels (claimed_payments_json: msat, skim_msat, parts) — the page's ledger records the exact amount; sats stays
    // "phase11-v272".to_string()  // v272 (S48, DP GO 22:10, symmetric with v271): the scanner also keeps the node's record of CLOSING txids (closed-channel log + live sightings, noted at every sync, never cleared by a rebuild) and walks with log ∪ record — the log does not ride the cloud copy, so a reloaded phone's later rebuild would have tagged its opens but not its closes.
    // "phase11-v271".to_string()  // v271 (S48, DP GO 2026-09-21, running totals — "no patchwork"): the scanner keeps the node's record of funding txids (closed-channel log + live channels, noted at every sync, never cleared by a rebuild) and derives any net-outgoing funding tx as ChannelOpen under any walk — the S46 rebuild had dropped those tags, so pre-rebuild self-funded opens read as plain sends and the Lightning book lost its "+moved to Lightning" rows. Retroactive at the next sync.
    // "phase11-v270".to_string()  // v270 (S48, DP GO 2026-09-21, running totals): a send result carries fee_msat — LDK's fee_paid_msat, exact — beside the floored fee_sats, so the Lightning book keeps whole-msat rows and foots against owned_msat to the sat.
    // "phase11-v269".to_string()  // v269 (S48, DP GO 2026-09-21, running totals): every channel now reports owned_msat — LDK's exact value_to_self_msat (our side before the commitment fee, anchors and reserve are carved out; HTLCs in flight excluded), carried out through the vendored ChannelDetails (lij_value_to_self_msat), get_channels and the dump (with is_outbound). The Lightning running-total book foots against Σ owned_msat; the old outbound+reserve gross undercounted a channel we funded by the fee buffer. Read-only.
    // "phase11-v268".to_string()  // v268 (S48, DP): the words screen asks the cloud copy service BEFORE anything is written (backup_probe: found + channel count / none / no answer), and a device backup file can be loaded with the words alone (import_backup_file: no node, no network) so a phone with no connection can still reach its offline room and escape kit.
    // v267 (S47, DP GO): a self-funded open whose funding tx cannot be built is closed at once (force_close_without_broadcasting_txn on the temp channel; no funds moved, no close record) instead of dangling until LDK's unfunded timeout — and the failure (temp id, value, reason, time) is kept for the page (open_failures_json), so the retry loop stops and the "moving to Lightning" marks clear.
    // v266 (S47, DP: quorum stuck at 0/4 after a long phone sleep until a restart): a demoted independent endpoint was never asked again (rounds asked healthy endpoints only), so once all four were demoted nothing could reinstate one. Rounds now also ask demoted endpoints 60 s after their last failure, and all of them when none is healthy; broadcasts use the same list.
    // v265 (S47, DP GO): identify_own_output (the recover-close watch) searches the walk's 2,500-address net first, then the old window above the frontier; each outcome is one [recover-watch] line on the tape (not at the sources yet / our output #n, sats, chain, index / no output pays this wallet).
    // v264 (S47, DP's #20 run — the tape read "timeout after 5s" on every 501-filter batch; one batch = 18.8 MB): the walk's requests get their own 60 s limit (the 5 s stays for the independent height checks); 100 blocks per request, 5 per call; a call that fails part-way still returns the summary (balance + rows read so far) with `sync_error`; the walk's errors say "block-filter server:" instead of "LSP error:".
    // v263 (S47, DP field: on-chain sends failed "tier2 view parse" on both phones; the channel sheet said "Could not load balance"): v256 encrypted the on-chain view but four readers stayed on plain storage — send_onchain, bump_onchain_send, lsp_channel_open_estimate and the funding build (FundingGenerationReady). All four now read through tier2_wallet::encrypted (one key list).
    // v262 (DP's second dots read): the 7,500-key net is derived in slices with yields — the one-time 1–2 s boot freeze (the waiting dots standing still) is gone.
    // v261 (DP: the on-chain drill-down): tx_details(txid) — fee (sats, sat/vB), our inputs/outputs, the address of record, the output type, mempool or block + header time (recorded into the ledger so the face's row gains its clock).
    // v260 (DP's frozen-dots read): the walk yields to the browser between every 16 filters — a 500-filter batch against the 7,500-key net was seconds of unbroken CPU on the main thread, freezing every timer on the page (the balance's waiting dots since v256). Same work, the phone breathes.
    // v259 (DP: clock time under each on-chain amount): the walk records every fetched block's header time; derived rows carry `time` (unix seconds) so the face can show the clock without another read.
    // v258 (S46, DP's iOS read): the page's birthday is the ceiling on the ledger's birthday — a stored one above it (v744's first-channel bound) is lowered and the downward walk resumes; that bound hid 51,067 sats on the iOS below block 965,586.
    // v257 (S46, DP GO — the new process): ONE walk, newest-first, from the tip down to the birthday (a spend seen before its coin is held by the spender's own witness pubkey and lands when the coin appears; new blocks read forward at the top; reorg-checked every call); every sync call writes a note (ok or the failure reason) to the tape and the ledger for the face; rescan = an explicit rebuild from the tip down to the chosen year; the head/historic walk and its merge are gone.
    // v256 (S46, DP GO — ONE LEDGER): the on-chain ledger is rebuilt once from the birthday under a fixed 2,500-address net per branch (widened and rewalked when a coin sits within 100 of the edge); rows derived from the coins only (the old row list retired; kind tags in a txid map); rows ordered by height then txid; the ledger and the pending list encrypted at rest under the wallet's persistence key; a daily re-walk of the newest 144 blocks re-confirms spends by block filters (no coin or address ever queried); invariants checked on every summary.
    // v255 (S46, DP: "it doesn't make sense that the balance can be right but the rows wrong"): ONCHAIN RECENT rows are DERIVED from the output set the balance is summed from (every held or spent output yields its row; spent_txid recorded from now on; the persisted list supplies only kind tags and pre-v255 spends) — the two cannot disagree again, and a view damaged by v251's merge shows its rows without a rescan.
    // v254 (S46, DP's field read): the head/historic merge rolls the head range back (outputs, spend marks, rows) and replays it in height order — v251's merge dropped the head range's history rows while keeping its outputs (balance right, ONCHAIN RECENT missing the close return). A Rescan from Transaction tools regenerates a view damaged by v251–v253.
    // v253 (S46, DP's field read): the v252 widen-and-rewalk edge sat at the frontier, so every completed walk reset to 0 and walked again (the start-stop DP saw, and the rows it never reached); now the trigger is a used index in the window's last ten slots, once per frontier value. The summary carries the walk's shape (birthday, head_active, head_start, head_scanned_to) so the face can say which phase it is in and when it is done.
    // v252 (S46): identify_own_output(txid) — the wallet finds its own output in a transaction (a 200-wide window over its chains), so a recover-close return can be watched in the mempool by address without knowing the pin index.
    // v251 (S46, DP GO, the #20 run): the on-chain walk (1) keeps a used-index frontier that counts SPENT outputs — the unspent-only frontier left a restored wallet scanning 0..50 while its activity sat past 50 (DP's "large gap" vs BlueWallet); (2) scans the newest 1,500 blocks FIRST after a restore and merges with the historic walk (replaying the head's blocks so spends resolve); (3) walks at most 8 batches per call so the face can say "block X of Y"; (4) a fresh restore uses a 4× discovery window and rewalks wider if a used index reaches the window's edge.
    // v250 (S46, DP GO): forget_cloud_backup() — the wallet deletes its own cloud copy at the worker (POST /backup/forget, the same signed challenge as push/read); local state untouched. For the Privacy switch (Off = delete, "off means off") and the Erase gate's "delete the cloud copy too".
    // v249 (S46, DP GO — the stale-tip cause + the double connect): (1) the wallet re-subscribes to the LSP's chain stream on every LSP (re)connect and after 20 min of silence while connected — the LSP forgets a subscriber whose sends failed while the phone slept, and nothing here ever subscribed again (mark_disconnected was dead code), so the Android sat six blocks behind while open; (2) ONE SOCKET PER PEER — connect_to_peer refuses a second socket while one is handshaking or an LDK peer is up (the boot double-connect), and the read_event error path closes without freeing its own closure (the boot throw); (3) internal sends raise the self-hop CLTV by the lag between LND's height (adapter 0.76.1's /v1/outcome) and this wallet's tip.
    // v248 (S46, DP): quote_route_fee answers 0 for an INTERNAL destination (invoice minted on the active LSP's node — the static-address rail) — the same v222 test the send uses; the quote had applied the first-hop policy (~0.1%) to a payment the self-hop delivers for nothing.
    // v247 (S46): invoices carry a 144-block final CLTV — LDK 0.2.6 will not accept less than 42 and the 24 carried from 0.0.123 made every v241–v246 invoice unpayable by LND/WoS/the chit rail (LiJ senders use 144 regardless and hid it).
    // v246 (S46): the hold verdict is logged whatever it says (the tape carried nothing for a live answer); adapter 0.75.1 answers with two fresh liveness signals.
    // v245 (S46): the hold-verdict GET carries the route token (v244 sent it bare → Unauthorized → the old 30-s path; DP's curl receipt).
    // v244 (S46, DP GO): hold verdict for INTERNAL (LNURL pool-hash) sends — one GET to the LSP's /v1/outcome before the self-hop; owner offline → the page narrates HELD from the first second instead of a 30-s wait booked "failed". Adapter 0.75.0 answers owner_live + hold_cap_s.
    // v243 (S46, 2026-09-12): close-kind classification — HolderForceClosed is a struct variant since LDK 0.1; the bare-name pattern was a catch-all binding, so v241/v242 filed EVERY closure (cooperative ones included) as Force in CHANNELS. `{ .. }` restores the match. Records already written as Force by v241/v242 are re-labelled at the next boot (see fix_close_kind_v243).
    // v242 (S46, 2026-09-12): the wasm32 CLOCK SHIMS re-ported — v241 shipped without them; LDK 0.2.6's first SystemTime::now() in the tick panicked ("time not implemented on this platform"), the engine's lock stayed held, every later call failed (desktop F12 receipt). Every wall-clock read in the lightning crate now goes through util::time::lij_now / lij_since_epoch (browser clock on wasm32), and util::time::Instant is a browser-clock Instant on wasm32.
    // v241 (S46, DP GO 2026-09-12): LDK 0.0.123 → 0.2.6, bitcoin 0.30 → 0.32, toolchain stable 1.90.0, size-first release profile (7.9 MB). All ten LiJ hunks re-ported + force_close_without_broadcasting_txn re-exposed (lij_no_broadcast). Monitor keys, the pinned m/84 payment point and the old remote-key derivation preserved; inbound splices rejected (docs/ldk-0.2-splice-readiness.md). ONE-WAY: state written by v241 is unreadable by v240 and earlier.
    // v240 (S45, DP: #14): BIP-352 silent payments, SEND side — an sp1q… destination in send_onchain (and its RBF bump) pays a one-time taproot output derived from the selected inputs (lij_core::silent_payment; gated by the BIP's own vectors natively). Receiving not yet.
    // v239 (S45): ChannelInfo.spendable_msat — the spendable lens in millisats for the exact Max. // v238 (S45, DP "truly 0"): send_payment_with_retries takes an exact millisat override for a no-amount invoice (single path; MPP parts stay whole sats) via prepare_lsp_route_request_msat. // v237 (S45, DP): quote_route_fee_to_pubkey — a route quote to a node key with no invoice, so Max can price an LNURL address served by another LSP before any invoice is minted. // v236 (S45, DP): CPFP is a user dial — automatic mode default OFF (set_coop_cpfp_auto), manual Speed up via coop_cpfp(channel_id, send) with a plan mode that shows the fee before the tap; the shared coop_cpfp() applies the automatic gates for the hold loop. // v235 (S45, DP GO): CPFP for a slow cooperative close — after 3 blocks pending, when the sweep rate is well above what the coop tx pays, the wallet spends the coop tx's output to itself with a child that lifts the package (one attempt per 6 blocks; records carry cpfp_txid_hex / cpfp_last_height). // v234 (S45): the watcher also recognises our commitment by shape for records that predate v233 (a cooperative record whose confirmed spend is not its intended tx and pays none of our addresses). // v233 (S45, DP GO): cooperative-close hold — LDK's startup rule (monitor without a manager channel → broadcast the holder commitment) held for cooperative closes this wallet signed that are still pending; rebroadcast; 144-block ceiling; records carry the coop tx + holder commitment txid; the watcher keeps polling until a spend CONFIRMS (intended → actual), relabels a lost race as Force, follows the sweep. // v232 (S43, DP GO): a ProcessingError closure is filed as CloseKind::Force — LDK force-closes on it — so the page's close-inbound bridge shows the returning sats in the mempool as for every other force-close (0a80ac8d had shown nothing until the closing tx confirmed). Prior — v231 (S43, DP GO after the 0a80ac8d force-close was read from the tape): background_tick now hands LDK the LSP\u2019s tip BEFORE the confirmations, holds any confirmation from a block above the accepted tip in the bridge until the tip reaches it, and persists on the tip advance (manager_dirty) — the stored best block can no longer sit one below a funding block, the state that made a later boot\u2019s replay of an older funding block force-close a ready channel. Prior — v230 (S43, DP field 2026-09-02 — "Add to Lightning" at Max twice, the second while the first funding tx sat in the mempool): channel_open::spendable_utxos now excludes outpoints reserved by a pending open/send, exactly as build_funding_tx has since v191, so spendable_total and max_channel_value (the sheet's Available and Max) drop to what is truly fundable the moment a tx is broadcast. Prior — v229 (S43, DP GO — the robust static-address design, replacing the v228 patch): (1) LNURLp preimages are DERIVED from the master key by index (RootKey::lnurlp_preimage, HKDF-SHA256, own salt) — nothing to back up, a wallet restored from its words recomputes every preimage; the local pool is a cache, and a claim that misses the cache searches derived indices (8192+) before failing back. (2) Each hash is registered in this engine for 30 YEARS (was 30 days — the cliff that killed every static address older than a month) and the same `expires` rides to the LSP in the registration JSON so the two sides can never disagree; `index` rides too, and the page passes the LSP's next_index back as a start hint so a restored wallet continues the sequence. Pairs with adapter 0.67.0 (honors expires, cancels the held original on a definitive refusal, reads LND for in-flight truth). Prior — v228 (S43, DP field 2026-09-02 — a same-LSP send to a wallet restored on a new iPhone hung twice, "payment failed"; the provider's journal showed the LSP's 4 s belt bumping its own in-flight HTLCs): ROOT — the LNURLp preimage pool (lij_lnurlp_preimages, random per device, v195) was never in the backup bundle, so a restore on another device carried the channels and the registered hashes but not the preimages; every payment to the static address then arrived as a PaymentClaimable the wallet could not claim, and it hung until LDK's own expiry. FIX (1) the pool rides in the bundle (gather_state_blob; restores through the generic inject path). FIX (2) a readable pool that lacks the hash fails the HTLC back at once (fail_htlc_backwards after the closure) so the sender learns in a second; an unreadable pool keeps holding and looks again. Not caused by S43's speed work — the same hang existed on any version. Prior — v227 (S43, DP GO — same-LSP speed, engine half, under "extra careful nothing breaks at all"): (i) an internal send (dest == the active LSP) skips the route ask — the v222 self-hop never read the answer and adapter 0.62.1 answered a fixed empty body, which the engine now hands over verbatim; external destinations fetch exactly as before. (ii) a dispatched HTLC (every send_payment_with_route Ok arm: internal, external, MPP) is written to the wire immediately (pump_outbound = the tick's own pm.process_events) instead of waiting for the next tick. (iii) the ChannelManager event pass is extracted VERBATIM from background_tick into process_channel_events and ALSO run on the turn after inbound bytes (never inside the socket callback; try_lock, tick catches up otherwise) — a receiver claims when its HTLC lands, a sender learns "paid" when the fulfill arrives; events seen there flag manager_dirty so the next tick persists as before. Prior — v226 (S43, DP agreed — speed item 0, the cold-open first send): the boot's independent quorum round asked the four chain endpoints ONE AFTER ANOTHER with NO enforced timeout, and the Ready rule waited for the whole round, so the first send after a cold open failed "prepare" and retried on Ready ~2 s later (DP + Dan, 2026-09-01). Now: the four are asked concurrently (independent.rs query_all_each, FuturesUnordered), every WASM GET races a real 5 s timeout (REQUEST_TIMEOUT_SECS finally enforced), and the FIRST endpoint to answer reports early (SingleSource when nothing better stands, consensus height if empty, cold-start marked queried via a hook node.rs installs) so Ready lands on the first source that agrees with the LSP feed — the v225 floor — instead of after the slowest endpoint. Page v655 pairs (Ready retry poll 2 s → 0.5 s). Prior — v225 (S42, DP RULED — the v476 floor lands in the ENGINE): the send/Ready rule required 2 healthy independent chain sources; a phone at 1/4 (VPN, field 2026-09-01) could never reach Ready and every send sat at "finishing its chain check". Now ONE healthy source whose height agrees with the LSP's feed is enough for Ready (two agreeing sources); zero stays ReadOnly/dark. New QuorumState::SingleSource; the page keeps the on-chain face at 2-of-4. // v224 (S41, tester-zero DP): SELECTION LADDER — boot NEVER re-decides a provider (old auto_select re-ranked every boot; two tying providers broke on registry order and flipped funded wallets unpressed). Choice persisted by switch_lsp (full snapshot, registry-outage-proof) > channel counterparty > LiJ-Node default for fresh wallets > top viable listing only when the default is absent; LOYALTY OVER AVAILABILITY (a chosen/channeled provider down = no provider this session, never a substitute); connect failures no longer fail wallet BOOT; list_lsps stickiness armed (was comparing the wallet's own pubkey — never fired once). Prior — v223 (S39): escape-kit truth fields (per-monitor open + claimable_sats \u2014 the kit stops quoting dead commitments); archiver ungated from reconcile_done + resolved monitors leave the spend walk; dest_is_lsp on send silence events (0.57.0 item h). Prior \u2014 v222 internal LNURLp single-hop: dest==LSP ⇒ the prepend IS the route; LND's out-and-back same-channel answer to a self-dest+public-hints query is never parsed (DP field 5/5 cured). Prior — v221 device-file import (import_backup_blob → LijWallet::import_state_blob via node accessors — the cloud-restore inject path made public). Prior — v220 RECOVERY ARC: D3 blob carries on-chain view/pendings/counters (instant blob restores); tier2_rescan_from for imported foreign seeds (SegWit-activation floor 481,824 — wpkh cannot predate it, so 2009-era picks are honored, empty years skipped, failure impossible). Prior: v219 socket-id realm fix.
}

// ── Seed vault (passphrase-wrapped mnemonic) ─────────────────────────────────
//
// Wrap/unwrap the BIP39 mnemonic under a user-chosen passphrase. The passphrase
// is a local convenience lock — it does NOT modify the mnemonic or derived keys
// (see seed_vault module docs). Argon2id cost runs ~400 ms in browser; calls
// block the JS thread for that duration.


/// Wrap `mnemonic` under `passphrase`. Returns a hex-encoded blob suitable for
// ── Phase B (S32): OFFLINE START — engine-side courtesy flag. When set
// before construction: the Step-8a esplora swap is skipped (the stub
// stays — zero chain queries) and the backup client is hard-silenced at
// BOTH entries. Keys, derivation, and persisted state remain fully live.
// v357 (S64): the cell lives in lij_core::lsp now — the registry read in the boot ladder reads it too (it never
// could from here) — and this is that one cell; set_offline_start and every read below are unchanged.
pub use lij_core::lsp::OFFLINE_START;

/// v346 (S59 Thu, DP 2026-10-15 17:13 — "% loaded for the Black start"): the restore's progress, for the page. Each step
/// of a restore from saved state (lij_core::progress: "channels" per monitor, "manager", "ready", with the bytes of saved
/// state read so far and in all) calls `window._lijRestoreProgress(stage, done, total)` when the page defines it, then
/// waits one timer tick so the page can paint — the restore runs on the page's own thread and would otherwise show
/// nothing until the end. No function on the page: the steps cost a timer tick each and nothing else.
struct PageProgress;
impl lij_core::progress::RestoreProgress for PageProgress {
    fn report(&self, stage: &str, done: u64, total: u64) {
        let g = js_sys::global();
        if let Ok(f) = js_sys::Reflect::get(&g, &JsValue::from_str("_lijRestoreProgress")) {
            if let Some(f) = wasm_bindgen::JsCast::dyn_ref::<js_sys::Function>(&f) {
                let _ = f.call3(&JsValue::NULL, &JsValue::from_str(stage), &JsValue::from_f64(done as f64), &JsValue::from_f64(total as f64));
            }
        }
    }
    fn pause(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + '_>> {
        Box::pin(async {
            let p = js_sys::Promise::new(&mut |res, _rej| {
                let fired = match web_sys::window() { Some(w) => w.set_timeout_with_callback_and_timeout_and_arguments_0(&res, 0).is_ok(), None => false };
                if !fired { let _ = res.call0(&JsValue::NULL); }
            });
            let _ = wasm_bindgen_futures::JsFuture::from(p).await;
        })
    }
}
fn arm_restore_progress() { lij_core::progress::set_sink(Some(std::rc::Rc::new(PageProgress))); }
// v408 (S76 Wed 2026-12-09, DP 00:05): `set_bolt12_test` stood here — the test switch is gone; every wallet takes and
// sends onion messages (lij-core offers_stage0.rs, OnionSlot).
#[wasm_bindgen]
pub fn set_offline_start(v: bool) {
    OFFLINE_START.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// v322 (S58, DP 2026-10-12 20:18 — the CHAIN dot): open the WebSocket to the provider at `wss_url` now, while the
/// start-up checks run; nothing is sent on it until connect_to_peer adopts it. Best-effort: an error is only logged by
/// the page, which then connects as before.
#[wasm_bindgen]
pub fn ws_preopen(wss_url: &str) -> Result<(), JsValue> {
    ws_transport::preopen(wss_url)
}

/// v322: close the pre-opened socket (the start-up checks stopped the start).
#[wasm_bindgen]
pub fn ws_preopen_drop() {
    ws_transport::drop_preopen();
}

/// v389 (S72, F2b — docs/design/routes/f2b-r1.md): OPEN THE CHECK CONNECTION — a short Lightning connection to the
/// provider `provider_pubkey_hex` at `wss_url`, under a key made for this one start. `wallet_pubkey_hex` is the
/// wallet's own node key: the one-time key is refused if it were ever the same. Resolves to the one-time key (hex)
/// once the handshake is done and requests can be sent; rejects when the socket closes first or `timeout_ms` (1 to
/// 30 s) passes. THE WALLET'S LOCK IS NOT TAKEN — this connection is beside the wallet, not through it.
#[wasm_bindgen]
pub fn check_open(provider_pubkey_hex: String, wss_url: String, wallet_pubkey_hex: String, timeout_ms: u32) -> js_sys::Promise {
    timed_promise("check_open", async move {
        let (id, our) = ws_transport::open_check_websocket(&wss_url, &provider_pubkey_hex, &wallet_pubkey_hex)?;
        let mut left = timeout_ms.clamp(1_000, 30_000) as i64;
        loop {
            match ws_transport::check_slot() {
                Some(s) if s.id == id => {
                    if s.conn.ready() { return Ok(JsValue::from_str(&our)); }
                    if s.conn.is_closed() { return Err(JsValue::from_str("check_connection: closed before it was ready")); }
                }
                _ => return Err(JsValue::from_str("check_connection: closed before it was ready")),
            }
            if left <= 0 {
                ws_transport::check_close();
                return Err(JsValue::from_str("check_connection: not ready in time"));
            }
            lij_core::wait::sleep_ms(20).await;
            left -= 20;
        }
    })
}

/// v389: ONE REQUEST INSIDE THE CHECK CONNECTION. Resolves to the same JSON text as lijox_call —
/// {"ok","status","body"}, or {"ok":false,"status":0,"path_error":{…}} — and rejects with "not_connected" (no check
/// connection is open and ready), "timeout" (no answer within `timeout_ms`, 1 to 120 s) or the refusal of the params.
#[wasm_bindgen]
pub fn check_call(method: String, params_json: String, timeout_ms: u32) -> js_sys::Promise {
    timed_promise("check_call", async move {
        let slot = match ws_transport::check_slot() {
            Some(s) => s,
            None => return Err(JsValue::from_str("not_connected")),
        };
        let (id, rx) = slot.conn.call_json(&method, &params_json).map_err(|m| JsValue::from_str(&m))?;
        let timer = lij_core::wait::sleep_ms(timeout_ms.clamp(1_000, 120_000));
        futures::pin_mut!(timer);
        match futures::future::select(rx, timer).await {
            futures::future::Either::Left((Ok(outcome), _)) => Ok(JsValue::from_str(&outcome.to_json().to_string())),
            futures::future::Either::Left((Err(_), _)) => Err(JsValue::from_str("timeout")),   // the request was let go before an answer
            futures::future::Either::Right(_) => { slot.conn.cancel(&id); Err(JsValue::from_str("timeout")) }
        }
    })
}

/// v389: close the check connection (the checks are done, or the start was stopped). Nothing happens when none is open.
#[wasm_bindgen]
pub fn check_close() {
    ws_transport::check_close();
}

/// v389: true while a check connection is open and its handshake is done.
#[wasm_bindgen]
pub fn check_ready() -> bool {
    ws_transport::check_slot().map_or(false, |s| s.conn.ready())
}

/// v392 (S72, F — docs/design/routes/sigcheck-r1.md): a registry's answer, checked against each provider's own
/// signature — the page's reader passes every list through here before it stores or uses it (the engine's own reads
/// go through the same rule). `list_json`: the answer's `lsps` array. Returns `{"list":[…],"report":{…}}`: the list
/// to use, each record marked `sig_check` (`ok` | `none` | `held`; a held record carries `sig_why`: `bad` | `older` |
/// `unsigned`, and `sig_held_checked`), and the report (`registry`, `at_ms`, `signing`, `ok`, `none`, `held`,
/// `left_out`). Something that is not a list comes back as an empty list with `report.error`.
#[wasm_bindgen]
pub fn registry_list_check(registry_url: &str, list_json: &str) -> String {
    let list = match serde_json::from_str::<serde_json::Value>(list_json) {
        Ok(serde_json::Value::Array(a)) => a,
        _ => return serde_json::json!({ "list": [], "report": { "error": "not a list", "registry": lij_core::registry_check::registry_key(registry_url) } }).to_string(),
    };
    let (out, report) = lij_core::registry_check::check_list(&lij_core::registry_check::BrowserStore, registry_url, &list, lij_core::storage::now_ms());
    serde_json::json!({ "list": out, "report": report }).to_string()
}

/// v393: the page names the registries of its own table that sign (a JSON list of https addresses), BEFORE the wallet
/// starts — so the engine's own first read is held to it too. From then on an unsigned record from one of them is
/// refused at the first contact (registry_check::must_sign). Returns how many were newly marked; a list that does
/// not read marks none.
#[wasm_bindgen]
pub fn registry_must_sign(urls_json: &str) -> u32 {
    let urls: Vec<String> = serde_json::from_str(urls_json).unwrap_or_default();
    lij_core::registry_check::must_sign(&lij_core::registry_check::BrowserStore, &urls, lij_core::storage::now_ms()) as u32
}

/// v392: the text a provider signed for this record, as this engine rebuilds it (the registry's canonicalRegisterMsg)
/// — for the gates, which compare it with the registry's own function. Err: the text cannot be rebuilt.
#[wasm_bindgen]
pub fn registry_record_text(record_json: &str) -> Result<String, JsValue> {
    let rec = serde_json::from_str::<serde_json::Value>(record_json).map_err(|e| JsValue::from_str(&format!("not JSON: {e}")))?;
    lij_core::registry_check::canonical_register_text(&rec).map_err(|e| JsValue::from_str(&e))
}

/// v392: the report of the engine's OWN last read of a registry (the start ladder, switch_lsp, list_lsps) — the same
/// shape as `registry_list_check`'s report; "" before the first read.
#[wasm_bindgen]
pub fn registry_own_report() -> String {
    lij_core::registry_check::LAST_OWN_REPORT.lock().ok().and_then(|g| g.clone()).unwrap_or_default()
}

/// v382 (incident 2026-11-20 r2 §4.1): the provider's PASS for the next Lightning connection to that provider (its
/// node key in hex, the pass as 64 hex). The next socket opened toward that key presents it as a text frame
/// ("lijox-pass:" + the pass) before the handshake's first bytes; the provider's tunnel takes it before anything is
/// opened to its node (lijox-adapter 0.136.0). Given only to a provider that made the pass — an older adapter would
/// take the frame for Lightning bytes. Good once; not presented when older than 75 s. false = not 64 hex, nothing kept.
#[wasm_bindgen]
pub fn ws_pass(pubkey_hex: &str, pass_hex: &str) -> bool {
    ws_transport::set_pass(pubkey_hex, pass_hex)
}

/// v303 (S54, DP): what a BOLT11 invoice says, read and signature-checked — {"payee","amount_msat"|null,"payment_hash",
/// "network","expires_at"}; an error names why it does not decode. The page checks an invoice with it before paying.
#[wasm_bindgen]
pub fn bolt11_facts(bolt11: &str) -> Result<String, JsValue> {
    let f = lij_core::invoice_facts::invoice_facts(bolt11).map_err(|e| JsValue::from_str(&e))?;
    serde_json::to_string(&f).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// v208: broadcast routing — true routes each tx to one endpoint at a time
/// (rotating, stop at first acceptance); false fans to all healthy endpoints.
#[wasm_bindgen]
pub fn set_broadcast_one(v: bool) {
    lij_core::independent::BROADCAST_ONE.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// v209: standalone cloud-backup gate (DP privacy pane). true silences the
/// backup client at every entry — nothing leaves the device — independent of
/// offline_start. Mirrors the OFFLINE_START pattern.
pub static BACKUP_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// v309 (S56): the cloud's number when it refused this phone's copy as older (0 = no refusal). While set, the
/// automatic uploads stop; the page shows it and the person decides (adopt the cloud copy, or replace it).
pub static BACKUP_CONFLICT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
// v309: one sink's answer is read for a refusal — the cloud's number kept, the uploads stopped. (v380: read inside
// upload_copy, where a refusal is first asked about when the cloud's copy can be this phone's own.)
// v319 (S57, DP 2026-10-08 14:40 "Go"): before a copy goes up, its number and fingerprint are noted on the phone — if
// the OK never comes back (the app put away mid-upload), the next open can tell the cloud's copy is this phone's own.
// (v380: the note is made inside lij_core::storage::upload_copy.)

// ── v380 (S71 Fri 2026-11-20, incident 2026-11-20 finding A): ONE UPLOAD, WITH THE PHONE'S OWN UNANSWERED UPLOADS KNOWN.
// backup_now and maybe_backup both send through this. The steps are lij_core::storage::upload_copy (compiled and
// tested off the browser); here only BACKUP_CONFLICT is kept in step with what it found. ──
/// v404 (docs/design/public-keys/public-keys-repair-r3.md §3): settle which backup key this wallet uses, before a cloud
/// request — lij_core::storage::backup_settle_identity (compiled and tested off the browser). Nothing is asked in an
/// offline start or with the cloud copy switched off: the wallet then stays as it is until a start that may ask.
async fn settle_backup_identity(client: &lij_core::storage::KvBackupClient, signer: &lij_core::key::RootKey) {
    if signer.backup_is_moved() { return; }
    if OFFLINE_START.load(std::sync::atomic::Ordering::Relaxed) || BACKUP_OFF.load(std::sync::atomic::Ordering::Relaxed) {
        // the mark alone needs no request
        if lij_core::storage::backup_moved_mark(&LocalStorage) { signer.set_backup_moved(); }
        return;
    }
    let cloud = lij_core::storage::WalletIdentityCloud { client, root: signer };
    let how = lij_core::storage::backup_settle_identity(&LocalStorage, &cloud, signer).await;
    log::info!("[v404] backup key settled: {how}");
}

async fn upload_copy(
    blob: lij_core::storage::StateBlob,
    signer: &lij_core::key::RootKey,
    sinks: &[lij_core::storage::BackupSink],
    client: &lij_core::storage::KvBackupClient,
) -> lij_core::storage::Uploaded {
    // v404: which backup key this wallet uses is settled before the copy goes up (a wallet from before v404 moves at
    // its first cloud request — nothing is uploaded for the move itself), and the copy's label is that key's.
    settle_backup_identity(client, signer).await;
    let mut blob = blob;
    if let Ok(label) = signer.backup_label() { blob.pubkey_hex = label; }
    let cloud = lij_core::storage::WalletCloud { sinks, client, signer };
    let up = lij_core::storage::upload_copy(&LocalStorage, blob, &cloud).await;
    if up.ok > 0 || up.again {
        BACKUP_CONFLICT.store(0, std::sync::atomic::Ordering::Relaxed);
    } else if up.conflict > 0 {
        // v309: the cloud's number kept, the automatic uploads stopped — the person decides
        BACKUP_CONFLICT.store(up.conflict, std::sync::atomic::Ordering::Relaxed);
    }
    up
}
/// v302 (S54): the last receive-watch check's report (watch_report) — kept outside the wallet lock.
static WATCH_REPORT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

// ── v353 (S63, pathfinding r9 §3b/§3c/§3d — DP 2026-10-25: "the engine keeps the memory"): THE SEND MEMORY ──
// What one send has learned, keyed by its payment hash: the channel pairs that refused (ignored_pairs on the next
// ask), the nodes that refused (ignored_nodes — the node-first rule), every try's hops and its failure, the tries
// used. send_payment_with_retries starts it fresh; continue_payment runs more tries from it (the page's "Try 5
// more" after the 5th failure); route_report hands it to the provider signed; send_memory_clear drops it (Stop, the
// screen closing, the invoice expiring). Bounded at 32 sends — the oldest goes.
#[derive(Clone, Debug, serde::Serialize)]
struct SendTry {
    attempt: u32,
    /// (pubkey hex, scid, msat carried over that hop's channel) from the route the try went out on
    hops: Vec<(String, u64, u64)>,
    /// the refusal: from, to (hex), scid, msat on that channel, "temporary" | "permanent"; None while the try runs or on success
    failed: Option<(String, String, u64, u64, String)>,
}
#[derive(Clone, Debug, Default, serde::Serialize)]
struct SendMemory {
    #[serde(skip)] pairs: Vec<(Vec<u8>, Vec<u8>)>,
    #[serde(skip)] nodes: Vec<Vec<u8>>,
    tries_used: u32,
    tries: Vec<SendTry>,
    succeeded: bool,
    permanent: bool,
    held: bool,
    /// v354 (§3d): the user pressed Stop during an extended run — honoured between tries (an HTLC that is out is
    /// LDK's to finish); no question follows a stopped send
    #[serde(default)] stopped: bool,
    started_ms: f64,
    ended_ms: f64,
}
static SEND_MEMORY: std::sync::Mutex<Vec<(String, SendMemory)>> = std::sync::Mutex::new(Vec::new());
const SEND_MEMORY_CAP: usize = 32;
/// v354 (S63, r9 §3d — "a Stop button stays on screen during the extended run"): the hashes whose running send the
/// page asked to stop. Read and consumed at the head of the next try; cleared when a fresh send or a continue starts.
static SEND_CANCEL: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
fn send_cancel_set(hash_hex: &str) { if let Ok(mut v) = SEND_CANCEL.lock() { if !v.iter().any(|h| h == hash_hex) { v.push(hash_hex.to_string()); } while v.len() > SEND_MEMORY_CAP { v.remove(0); } } }
fn send_cancel_take(hash_hex: &str) -> bool { match SEND_CANCEL.lock() { Ok(mut v) => { let n = v.len(); v.retain(|h| h != hash_hex); v.len() != n } Err(_) => false } }
fn send_memory_put(hash_hex: &str, m: SendMemory) {
    if let Ok(mut v) = SEND_MEMORY.lock() {
        v.retain(|(h, _)| h != hash_hex);
        v.push((hash_hex.to_string(), m));
        while v.len() > SEND_MEMORY_CAP { v.remove(0); }
    }
}
fn send_memory_get(hash_hex: &str) -> Option<SendMemory> {
    SEND_MEMORY.lock().ok().and_then(|v| v.iter().find(|(h, _)| h == hash_hex).map(|(_, m)| m.clone()))
}
fn send_memory_drop(hash_hex: &str) -> bool {
    match SEND_MEMORY.lock() { Ok(mut v) => { let n = v.len(); v.retain(|(h, _)| h != hash_hex); v.len() != n } Err(_) => false }
}
/// The hops of the first route in a route/build answer — (pub_key hex, chan_id, amt_to_forward_msat) — for the record.
fn route_answer_hops(response_text: &str) -> Vec<(String, u64, u64)> {
    let v: serde_json::Value = match serde_json::from_str(response_text) { Ok(v) => v, Err(_) => return Vec::new() };
    v.get("routes").and_then(|r| r.as_array()).and_then(|a| a.first()).and_then(|r| r.get("hops")).and_then(|h| h.as_array())
        .map(|hops| hops.iter().map(|h| (
            h.get("pub_key").and_then(|p| p.as_str()).unwrap_or("").to_ascii_lowercase(),
            h.get("chan_id").and_then(|c| c.as_str()).and_then(|c| c.parse::<u64>().ok()).or_else(|| h.get("chan_id").and_then(|c| c.as_u64())).unwrap_or(0),
            h.get("amt_to_forward_msat").and_then(|a| a.as_str()).and_then(|a| a.parse::<u64>().ok()).or_else(|| h.get("amt_to_forward_msat").and_then(|a| a.as_u64())).unwrap_or(0),
        )).collect())
        .unwrap_or_default()
}
/// v368: the part sizes (whole sats) a provider put into a "no route" answer — each fits one of the receiving wallet's channels.
fn route_answer_parts_sats(response_text: &str) -> Option<Vec<u64>> {
    let v: serde_json::Value = serde_json::from_str(response_text).ok()?;
    let a = v.get("parts_sats").or_else(|| v.get("lijox_parts_sats"))?.as_array()?;
    let out: Vec<u64> = a.iter().filter_map(|x| x.as_u64()).collect();
    if out.len() >= 2 && out.len() == a.len() { Some(out) } else { None }
}
/// v368: one route request for the WHOLE amount, read only for its parts_sats, laid over this wallet's channels.
thread_local! {
    /// v384: every method name that some provider's handed list carries — a copy read WITHOUT the wallet's lock.
    /// With no list handed (every wallet before a provider on adapter 0.138.0 has spoken) a request does not touch
    /// the lock here at all and goes as the web request it always was.
    static LIJOX_SERVED_NAMES: std::cell::RefCell<std::collections::HashMap<String, Vec<String>>> = std::cell::RefCell::new(std::collections::HashMap::new());
}

/// v384 (S72, F3a-1 — DP 2026-11-24 "Go on building step 1, and finish F"; docs/design/routes/f3a-r1.md): ONE OF THE
/// ENGINE'S OWN REQUESTS TO THE PROVIDER IN USE, INSIDE THE LIGHTNING CONNECTION WHEN THAT PROVIDER SERVES IT THERE.
///   None           the method is not on the provider's list, or there is no provider in use: the caller sends its
///                  web request, exactly as before.
///   Some(Ok(text)) the provider's answer — the body its web route answers, as JSON text.
///   Some(Err(..))  no answer, or a refusal. THE WEB REQUEST IS NOT TRIED: a method a provider serves inside the
///                  connection is not sent to it as a web request, so nobody who carries the web requests can turn
///                  the wallet back. The error's text has the web helper's two shapes ("HTTP 502: …", "Fetch
///                  failed: …"), so each caller reads it as it reads a web failure.
/// THE WALLET'S LOCK is taken only for the moment the list is read and the message queued — never while this waits.
/// The answer is a frame from the provider, and a frame needs the lock to be read: a caller must not hold the lock
/// around this call. Not connected: it waits up to 8 s for the connection (a look every 250 ms), then fails — the
/// payment that would follow needs that connection too.
async fn lijox_inside(inner: &Arc<WalletLock>, method: &str, params_json: &str, timeout_ms: u64) -> Option<lij_core::error::LijResult<String>> {
    // v387: the same request as before, read from the one function below (the three callers of v384 read these shapes)
    match lijox_inside_raw(inner, None, method, params_json, timeout_ms).await {
        None => None,
        Some(Err(e)) => Some(Err(e)),
        Some(Ok(a)) if a.ok => Some(Ok(a.text)),
        Some(Ok(a)) => {
            let why = serde_json::from_str::<serde_json::Value>(&a.text).ok().and_then(|v| v.get("error").and_then(|e| e.as_str()).map(|s| s.to_string())).unwrap_or_else(|| "refused by the provider".to_string());
            Some(Err(lij_core::error::LijError::Lsp(format!("HTTP {}: {}", a.status, why))))
        }
    }
}

/// v413 (BOLT 12 Step 3, the paying side): HOW A HOLD ENDED, in the provider's own word, as a refusal code for the
/// page: held_cancelled (the wallet user cancelled it), held_ran_out (the payee's wallet did not open in the hold's
/// time), held_sent_on_refused (the provider let it go and it was refused on the way or by the payee),
/// held_not_taken: <why> (the provider sent it back when it came in), held_returned (the provider gave no word).
/// In every case the payment is back with this wallet.
async fn hold_end_code(inner: &Arc<WalletLock>, hash_hex: &str) -> String {
    let body = match lijox_inside(inner, "lijox.offer_hold_state", &serde_json::json!({ "payment_hash": hash_hex }).to_string(), 8_000).await {
        Some(Ok(t)) => serde_json::from_str::<serde_json::Value>(&t).unwrap_or_else(|_| serde_json::json!({})),
        _ => serde_json::json!({}),
    };
    match body.get("state").and_then(|s| s.as_str()).unwrap_or("") {
        "cancelled" => "held_cancelled".to_string(),
        "ran_out" => "held_ran_out".to_string(),
        "let_go" => "held_sent_on_refused".to_string(),
        "refused" => format!("held_not_taken: {}", lij_core::offers::plain_words(body.get("why").and_then(|w| w.as_str()).unwrap_or("the provider gave no reason"))),
        _ => "held_returned".to_string(),
    }
}

/// v387 (S72, F3b-2): THE REQUEST ITSELF, with the provider's answer as it came — `ok`, the web route's status, the
/// body as JSON text. `endpoint`, when given, must be the web address of the provider in use (a request the engine
/// was about to send to another address is not turned into a request to the provider in use): then None, and the
/// caller sends its web request. lij-core's own requests come here through the function handed to it at start
/// (`lij_core::inside`).
async fn lijox_inside_raw(inner: &Arc<WalletLock>, endpoint: Option<&str>, method: &str, params_json: &str, timeout_ms: u64) -> Option<lij_core::error::LijResult<lij_core::inside::Answer>> {
    use lij_core::lijox_rpc::RpcOutcome;
    use lij_core::error::LijError;
    use lij_core::inside::Answer;
    use lij_core::wait::sleep_ms;   // v385: the browser's own timer (lij-core wait.rs)
    let fail = |m: String| Some(Err(LijError::Lsp(m)));
    // no provider's list names this method: the web request, and the wallet's lock is not touched
    if !LIJOX_SERVED_NAMES.with(|m| m.borrow().values().any(|v| v.iter().any(|x| x == method))) { return None; }
    let (mut busy, mut waited) = (0u32, 0u32);
    let (id, rx, rpc) = loop {
        // Some(Ok(begun)) · Some(Err(None)) not connected · Some(Err(Some(why))) refused by the engine · None the wallet is busy this instant
        let step = match inner.try_lock() {
            Err(_) => None,
            Ok(wallet) => {
                let node = wallet.node();
                let served = match endpoint { Some(ep) => node.lijox_active_serves_at(ep, method), None => node.lijox_active_serves(method) };
                let pk = match served { Some(pk) => pk, None => return None };
                Some(match node.lijox_call_begin(&pk, method, params_json) {
                    Ok(x) => Ok(x),
                    Err(e) => { let m = e.to_string(); if m.ends_with("not_connected") { Err(None) } else { Err(Some(m)) } }
                })
            }
        };
        match step {
            Some(Ok(x)) => break x,
            Some(Err(Some(m))) => return fail(format!("Fetch failed: {m}")),
            Some(Err(None)) => {
                waited += 1;
                if waited > 32 { return fail("Fetch failed: not connected to the provider (waited 8 s)".into()); }
                sleep_ms(250).await;
            }
            None => {
                busy += 1;
                if busy > 300 { return fail("Fetch failed: the wallet was busy for 6 s".into()); }
                sleep_ms(20).await;
            }
        }
    };
    let timer = sleep_ms(timeout_ms.clamp(1_000, 120_000) as u32);
    futures::pin_mut!(timer);
    match futures::future::select(rx, timer).await {
        futures::future::Either::Left((Ok(RpcOutcome::Answer { ok: true, body, .. }), _)) => Some(Ok(Answer { ok: true, status: 200, text: body.to_string() })),
        futures::future::Either::Left((Ok(RpcOutcome::Answer { status, body, .. }), _)) =>
            Some(Ok(Answer { ok: false, status: if (100..=599).contains(&status) { status as u16 } else { 502 }, text: body.to_string() })),
        futures::future::Either::Left((Ok(RpcOutcome::PathError { code, message }), _)) => fail(format!("Fetch failed: inside the connection the provider answered {code}: {message}")),
        futures::future::Either::Left((Err(_), _)) => fail("Fetch failed: the request was let go before an answer".into()),
        futures::future::Either::Right(_) => { rpc.cancel(&id); fail(format!("Fetch failed: no answer inside the connection in {} s", timeout_ms.clamp(1_000, 120_000) / 1000)) }
    }
}

/// v387: THE FUNCTION lij-core IS HANDED WHEN A WALLET STARTS (lij_core::inside). lij-core's own provider requests — the
/// channel terms, the buy, the invoice's secret, the funding check — ask it first; it sends them inside the Lightning
/// connection when the address they were going to IS the provider in use and that provider serves the method there.
fn hand_inside_to_core(inner: &Arc<WalletLock>) {
    let inner = inner.clone();
    lij_core::inside::set_hook(std::rc::Rc::new(move |endpoint: String, method: String, params: String, timeout_ms: u64| {
        let inner = inner.clone();
        Box::pin(async move { lijox_inside_raw(&inner, Some(&endpoint), &method, &params, timeout_ms).await }) as lij_core::inside::AskFuture
    }));
}

/// v384: POST /v1/route/build, or `lijox.route_build` inside the connection when the provider in use serves it there.
/// The body is the same either way; so is the answer's text.
async fn provider_route_build(inner: &Arc<WalletLock>, url: &str, macaroon_hex: &str, body: &str) -> lij_core::error::LijResult<String> {
    match lijox_inside(inner, "lijox.route_build", body, 15_000).await {
        Some(r) => r,
        None => lij_core::node::fetch_post_with_macaroon(url, macaroon_hex, body).await,
    }
}

/// v384: GET /v1/outcome?hash=, or `lijox.outcome` inside the connection when the provider in use serves it there.
async fn provider_outcome(inner: &Arc<WalletLock>, base: &str, hash_hex: &str, macaroon_hex: &str) -> lij_core::error::LijResult<String> {
    match lijox_inside(inner, "lijox.outcome", &serde_json::json!({ "hash": hash_hex }).to_string(), 8_000).await {
        Some(r) => r,
        None => lij_core::node::fetch_get_with_macaroon(&format!("{base}/v1/outcome?hash={hash_hex}"), macaroon_hex).await,
    }
}

async fn refit_ask(
    inner: &Arc<WalletLock>, bolt11: &str, route_endpoint: &str, route_macaroon_hex: &str,
    total_sats: u64, amount_sats_override: Option<u64>,
) -> Option<Vec<lij_core::node::MppPart>> {
    let (url, body) = {
        let wallet = inner.lock().ok()?;
        let p = wallet.node().prepare_lsp_route_request(bolt11, route_endpoint, &[], Some(total_sats)).ok()?;
        (p.url, p.request_body)
    };
    let resp = provider_route_build(inner, &url, route_macaroon_hex, &body).await.ok()?;   // v384
    let sizes = route_answer_parts_sats(&resp)?;
    let wallet = inner.lock().ok()?;
    match wallet.node().mpp_refit(bolt11, amount_sats_override, &sizes) {
        Ok(p) => Some(p),
        Err(e) => { log::warn!("[v368] the provider's part sizes {:?} could not be laid over our channels: {}", sizes, e); None }
    }
}
fn route_answer_count(response_text: &str) -> usize {
    serde_json::from_str::<serde_json::Value>(response_text).ok()
        .and_then(|v| v.get("routes").and_then(|r| r.as_array()).map(|a| a.len())).unwrap_or(0)
}
/// v353 (§3d): the result JSON with the memory's facts beside it — the page asks "Try 5 more?" when can_continue.
fn payment_result_json_with_memory(hash_hex: &str, success: bool, preimage: Option<String>, fee_msat: Option<u64>, error: Option<String>) -> JsValue {
    let base = payment_result_json(success, preimage, fee_msat, error);
    let text = base.as_string().unwrap_or_default();
    let mut v: serde_json::Value = match serde_json::from_str(&text) { Ok(v) => v, Err(_) => return base };
    if let Some(m) = send_memory_get(hash_hex) {
        let can_continue = !success && !m.permanent && !m.held && !m.stopped && m.tries.iter().any(|t| t.failed.is_some());   // v354: never after a Stop
        if let Some(o) = v.as_object_mut() {
            o.insert("payment_hash".into(), serde_json::Value::String(hash_hex.to_string()));
            o.insert("tries_used".into(), serde_json::Value::from(m.tries_used));
            o.insert("can_continue".into(), serde_json::Value::Bool(can_continue));
            o.insert("refusals".into(), serde_json::Value::from(m.tries.iter().filter(|t| t.failed.is_some()).count()));
        }
    }
    JsValue::from_str(&v.to_string())
}
/// v256 (S46, DP: "Encrypt it"): the tier-2 ledger and the pending list live encrypted
/// at rest under the wallet's persistence key — the same key the channel blobs use.
// ── S71: LIJOX Subscriptions — helpers of the wasm surface ──
/// A refusal as the page reads it: JSON text {"code","reason"}.
fn subs_err(code: &str, reason: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&serde_json::json!({ "code": code, "reason": reason.to_string() }).to_string())
}
/// Is the send loop still trying this payment hash? (Its memory exists and has no end time.)
fn subs_in_run(hash_hex: &str) -> bool { send_memory_get(hash_hex).map(|m| m.ended_ms == 0.0).unwrap_or(false) }
fn subs_plan_key_bytes(plan_key_hex: &str) -> Result<[u8; 32], JsValue> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(plan_key_hex, &mut b).map_err(|e| subs_err("PLAN", format!("the plan key does not read: {e}")))?;
    Ok(b)
}
/// The plan code and the plan fetched from it, both checked.
fn subs_checked_plan(code: &str, plan_json: &str) -> Result<(lij_core::subscriptions::PlanCode, lij_core::subscriptions::Plan), JsValue> {
    let pc = lij_core::subscriptions::parse_plan_code(code).map_err(|e| subs_err("PLAN", e))?;
    let plan = lij_core::subscriptions::check_plan(plan_json, &pc.host).map_err(|e| subs_err("PLAN", e))?;
    Ok((pc, plan))
}
/// K for a record: this wallet's key for the plan and the plan key.
fn subs_k(root_key: &lij_core::key::RootKey, r: &lij_core::subscriptions::SubRecord) -> Result<[u8; 32], JsValue> {
    let sk = root_key.subs_key(&subs_plan_key_bytes(&r.plan.plan_key)?, &r.plan.plan_id, r.c);
    lij_core::subscriptions::shared_secret(&sk, &r.plan.plan_key).map_err(|e| subs_err("WALLET", e))
}
/// The six checks on the merchant's invoice answer for the record's next unpaid payment, under the terms that
/// payment is paid under. The merchant's own error code is passed on; a failed check is the code INVOICE.
fn subs_check_invoice(root_key: &lij_core::key::RootKey, s: &lij_core::subscriptions::Store, sub_key: &str, answer_json: &str) -> Result<lij_core::subscriptions::CheckedInvoice, JsValue> {
    let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
    lij_core::subscriptions::read_answer(answer_json).map_err(|e| subs_err(&e.code, e.reason))?;
    let now = lij_core::tier2_wallet::now_ms() / 1000;
    if let Some(why) = r.why_not_pay(now) { return Err(subs_err("WALLET", why)); }
    let n = r.first_unpaid();
    let due = r.due(n).ok_or_else(|| subs_err("WALLET", "this payment has no due date"))?;
    let k = subs_k(root_key, r)?;
    lij_core::subscriptions::check_invoice(&r.plan.plan_id, &r.plan.plan_key, r.terms_at(n), &k, n, due, now, answer_json).map_err(|e| subs_err("INVOICE", e))
}
/// `lijoxsubs-auth://<merchant-host>/<path>?k1=<64 hex>&plan_id=…` → (host, path, k1, plan_id).
fn subs_signin_parts(code: &str) -> Result<(String, String, String, String), String> {
    if code.len() > 512 || code.chars().any(|c| c.is_control() || c.is_whitespace()) { return Err("not a sign-in code".into()); }
    let rest = if code.len() >= 17 && code[..17].eq_ignore_ascii_case("lijoxsubs-auth://") { &code[17..] } else { return Err("not a sign-in code".into()) };
    let (hp, query) = rest.split_once('?').ok_or("the sign-in code carries no k1")?;
    let (host, path) = match hp.find('/') { Some(i) => (&hp[..i], &hp[i..]), None => (hp, "/") };
    let host = host.to_ascii_lowercase();
    if host.is_empty() || host.contains('@') || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':') { return Err("the sign-in code names no host".into()); }
    if !path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~')) { return Err("the sign-in code's path does not read".into()); }
    let get = |k: &str| query.split('&').find_map(|kv| kv.strip_prefix(k).and_then(|v| v.strip_prefix('='))).unwrap_or("").to_string();
    let (k1, plan_id) = (get("k1").to_ascii_lowercase(), get("plan_id"));
    if k1.len() != 64 || !k1.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("the sign-in code's k1 is not 64 hex characters".into()); }
    if !lij_core::subscriptions::name_ok(&plan_id, 40) { return Err("the sign-in code names no plan".into()); }
    Ok((host, path.to_string(), k1, plan_id))
}
impl LijWalletHandle {
    /// The root key and the wallet's encrypted storage.
    fn subs_handles(&self) -> Result<(Arc<lij_core::key::RootKey>, Arc<dyn lij_core::storage::LijStorage>), JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| subs_err("WALLET", format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        Ok((root_key, storage))
    }
    /// One change to the subscriptions, saved; answers the card of `sub_key`.
    fn subs_edit(&self, sub_key: &str, f: impl FnOnce(&mut lij_core::subscriptions::Store, u64) -> Result<(), String>) -> Result<String, JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        f(&mut s, now).map_err(|e| subs_err("WALLET", e))?;
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(s.find(sub_key).map(|r| r.card(now)).unwrap_or(serde_json::Value::Null).to_string())
    }
}

fn t2_storage(root_key: &lij_core::key::RootKey) -> Arc<dyn lij_core::storage::LijStorage> {
    Arc::new(lij_core::tier2_wallet::encrypted(LocalStorage, root_key.encryption_key()))   // v263: one key list, shared with node.rs
}

thread_local! {
    /// Step 8 (S58): the attempts running on this page, by the provider's attempt id — memory only (their secret numbers
    /// are never written: §9 rule 1); a reload ends them (§8 rule 0: never resume).
    static MIX_PHONES: std::cell::RefCell<std::collections::HashMap<String, lij_core::tatara::phone::Phone>> = std::cell::RefCell::new(std::collections::HashMap::new());
    /// Phase 1b (step 11b): the pool channel of each running attempt — the node's nonce (LijNode::pool_channels).
    static MIX_POOL_CHANNELS: std::cell::RefCell<std::collections::HashMap<String, u32>> = std::cell::RefCell::new(std::collections::HashMap::new());
    /// v336 (Phase 2a): public joins waiting for their credentials, by attempt id; the phone replaces the join once
    /// the credentials come (then it lives in MIX_PHONES).
    static MIX_JOINS: std::cell::RefCell<std::collections::HashMap<String, lij_core::tatara::phone::PublicJoin>> = std::cell::RefCell::new(std::collections::HashMap::new());
    /// v340 (S59 security review, finding 6): the seat each live attempt or join belongs to — one seat runs ONE attempt
    /// at a time (a provider pool and a public room for the same coin can never both be signed).
    static MIX_SEAT_OF: std::cell::RefCell<std::collections::HashMap<String, String>> = std::cell::RefCell::new(std::collections::HashMap::new());
}

/// v340: refuse a second live attempt for a seat; remember this one.
fn mix_seat_claim(attempt_id: &str, seat_pk: &str) -> Result<(), JsValue> {
    MIX_SEAT_OF.with(|m| {
        let mut m = m.borrow_mut();
        if m.iter().any(|(a, s)| s == seat_pk && a != attempt_id) {
            return Err(JsValue::from_str("this seat is already in a pool on this page"));
        }
        m.insert(attempt_id.to_string(), seat_pk.to_string());
        Ok(())
    })
}

/// v340: a pool id this phone already holds a record for is refused (finding 3).
fn mix_refuse_known_pool(storage: &dyn lij_core::storage::LijStorage, pool_id: &str) -> Result<(), JsValue> {
    if lij_core::tatara::store::record_exists(storage, pool_id).map_err(|e| JsValue::from_str(&e.to_string()))? {
        return Err(JsValue::from_str("a pool with this id is already on this phone's record — refused"));
    }
    Ok(())
}

/// Step 8: the sealed store.
fn mix_storage(inner: &Arc<WalletLock>) -> Result<Arc<dyn lij_core::storage::LijStorage>, JsValue> {
    let (root_key, _independent, _network) = {
        let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.onchain_handles()
    };
    Ok(t2_storage(&root_key))
}

/// Step 8: the root key, the sealed store and the backup's dirty flag.
fn mix_handles(inner: &Arc<WalletLock>) -> Result<(Arc<lij_core::key::RootKey>, Arc<dyn lij_core::storage::LijStorage>, Arc<lij_core::storage::DirtyFlag>), JsValue> {
    let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
    let (root_key, _independent, _network) = wallet.onchain_handles();
    let storage = t2_storage(&root_key);
    Ok((root_key, storage, wallet.node().backup_dirty_handle()))
}

/// v333: the speed-up quote with the chain servers asked about each transaction of the chain (tx_known, then fetch_tx
/// for its block) — and a speed-up already confirming for this payout answered as a problem.
async fn mix_bump_quote_inner(storage: &dyn lij_core::storage::LijStorage, independent: Arc<lij_core::independent::IndependentClient>, id: &str, target_sat_vb: u64) -> Result<lij_core::tatara::bump::BumpQuote, JsValue> {
    let rec = lij_core::tatara::records::load(storage).map_err(|e| JsValue::from_str(&e.to_string()))?
        .into_iter().find(|r| r.id == id).ok_or_else(|| JsValue::from_str("no such pool"))?;
    // what the servers say about each transaction of the chain up to this phone's exit
    let mut seen: std::collections::HashMap<String, Option<bool>> = std::collections::HashMap::new();
    let ids: Vec<String> = {
        let mut v = vec![rec.funding().map_err(|e| JsValue::from_str(&e.to_string()))?.compute_txid().to_string()];
        let (mine, _) = rec.my_exit().map_err(|e| JsValue::from_str(&e.to_string()))?;
        let mine = mine.compute_txid().to_string();
        for e in rec.exits().map_err(|e| JsValue::from_str(&e.to_string()))? { let t = e.compute_txid().to_string(); v.push(t.clone()); if t == mine { break; } }
        v
    };
    for t in &ids {
        let known = independent.tx_known(t).await;
        let c = match known {
            Some(true) => match independent.fetch_tx(t).await { Ok(x) => Some(x.confirmed), Err(_) => None },
            Some(false) => Some(false),
            None => None,
        };
        seen.insert(t.clone(), c);
    }
    let mut q = lij_core::tatara::bump::bump_quote(&rec, &|t: &str| seen.get(t).copied().flatten(), target_sat_vb).map_err(|e| JsValue::from_str(&e.to_string()))?;
    if q.problem.is_none() {
        if seen.get(&ids[0]).copied().flatten().is_none() && independent.tx_known(&ids[0]).await == Some(false) {
            q.problem = Some("The pool's funding is not on the network, so a speed-up cannot help. If it never arrives, you can pull your coin back.".into());
        } else {
            let pending = lij_core::tier2_wallet::load_pending(storage);
            if let Some(p) = pending.iter().find(|p| p.kind == lij_core::tier2_wallet::TxKind::MixSpeedUp && p.spent_outpoints.iter().any(|(t, v)| t.eq_ignore_ascii_case(&q.exit_txid) && *v == q.exit_vout)) {
                q.problem = Some(format!("A speed-up is already on its way ({}).", &p.txid[..12]));
            }
        }
    }
    Ok(q)
}

fn mix_now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Step 8: one step of a running attempt, then its saves (store::after — the record written before the signature); the
/// backup marked dirty when a record was written or wiped. Phase 1b (step 11b): the pool channel's side of the step —
/// the exit the machine named is handed to LDK as the channel's funding (fund_channel; a refusal stops the attempt),
/// and a stop before this phone's coin signature drops the half-open channel (§6.2.4).
fn mix_step<E: std::fmt::Display>(attempt_id: &str, storage: &dyn lij_core::storage::LijStorage, dirty: &lij_core::storage::DirtyFlag, inner: &Arc<WalletLock>,
    f: impl FnOnce(&mut lij_core::tatara::phone::Phone, u64) -> Result<lij_core::tatara::phone::Out, E>) -> Result<String, JsValue> {
    let now = mix_now();
    MIX_PHONES.with(|m| {
        let mut m = m.borrow_mut();
        let p = m.get_mut(attempt_id).ok_or_else(|| JsValue::from_str("no such attempt on this page"))?;
        let mut out = f(p, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let nonce = MIX_POOL_CHANNELS.with(|c| c.borrow().get(attempt_id).copied());
        if let (Some((txid, vout)), Some(n)) = (out.fund_channel.clone(), nonce) {
            let r = inner.lock().map_err(|e| format!("Lock error: {e}")).and_then(|w| w.node().fund_pool_channel(n, &txid, vout).map_err(|e| e.to_string()));
            if let Err(e) = r {
                log::warn!("[mix] the pool's exit could not fund the channel: {e}");
                let o2 = p.channel_failed(&format!("the exit could not fund it: {e}"), now).map_err(|e| JsValue::from_str(&e.to_string()))?;
                out.merge(o2);
            }
        }
        if let (Some(st), Some(n)) = (out.stopped.as_ref(), nonce) {
            if st.channel_opened && !p.signed() {
                match inner.lock().map_err(|e| format!("Lock error: {e}")).and_then(|w| w.node().drop_pool_channel(n, "the pool stopped before this phone signed").map_err(|e| e.to_string())) {
                    Ok(dropped) => log::info!("[mix] the attempt stopped: its channel {}", if dropped { "dropped" } else { "was already gone" }),
                    Err(e) => log::warn!("[mix] the attempt stopped, but its channel could not be dropped: {e}"),
                }
                MIX_POOL_CHANNELS.with(|c| { c.borrow_mut().remove(attempt_id); });
            }
        }
        let (out, d) = lij_core::tatara::store::after(storage, p, out, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
        if d { dirty.store(true, std::sync::atomic::Ordering::Relaxed); }
        serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
    })
}

thread_local! {
    /// v323 (Mix step 7): when this page last sent each funded pool's exits (ms) — again at most every 10 minutes.
    static MIX_LAST_SEND: std::cell::RefCell<std::collections::HashMap<String, f64>> = std::cell::RefCell::new(std::collections::HashMap::new());
}

thread_local! {
    /// v296: the block-filter servers the last sync read — a change is written to the tape once, not every 15 s.
    static T2_SERVERS: std::cell::RefCell<(String, String)> = std::cell::RefCell::new((String::new(), String::new()));
}
/// v296: write the servers to the tape when they change (the first sync of a page load included).
fn t2_note_servers(base: &str, sp_base: &str) {
    T2_SERVERS.with(|c| {
        let mut c = c.borrow_mut();
        if c.0 != base || c.1 != sp_base {
            let def = lij_core::tier2_sync::DEFAULT_FILTER_BASE;
            log::info!("[tier2] v296 block-filter server: {base}{} · silent-payment index: {sp_base}{}",
                if base == def { " (the default)" } else { "" }, if sp_base == def { " (the default)" } else { "" });
            *c = (base.to_string(), sp_base.to_string());
        }
    });
}

/// v298 (S52, DP #2 and #3): a send this wallet has just broadcast — its raw bytes into the tx store (the drill-down
/// reads them while it is unconfirmed and after), and, when it was typed to an sp1 address, that address into the
/// marks by txid (the chain shows only the one-time taproot output the sp1 address made).
fn t2_note_send(storage: &dyn lij_core::storage::LijStorage, txid: &str, raw_hex: &str, dest: Option<&str>, dests: &[(String, u64)]) {
    if dests.len() > 1 {   // v306: a send to several — every recipient as typed, for the drill-down after the block
        let mut m = lij_core::tier2_wallet::load_marks(storage).unwrap_or_default();
        m.send_dests.insert(txid.to_string(), dests.to_vec());
        if let Err(e) = lij_core::tier2_wallet::save_marks(storage, &m) { log::warn!("[tier2] v306 recipients record ({txid}): {e}"); }
    }
    if !raw_hex.is_empty() {
        if let Err(e) = lij_core::tx_store::put(storage, &[(txid.to_string(), 0, raw_hex.to_string())]) {
            log::warn!("[tier2] v298 tx store (send {txid}): {e}");
        }
    }
    if let Some(d) = dest.map(|d| d.trim()) {
        let low = d.to_ascii_lowercase();
        if low.starts_with("sp1") || low.starts_with("tsp1") {
            let mut m = lij_core::tier2_wallet::load_marks(storage).unwrap_or_default();
            m.sp_sends.insert(txid.to_string(), d.to_string());
            if let Err(e) = lij_core::tier2_wallet::save_marks(storage, &m) { log::warn!("[tier2] v298 sp1 record ({txid}): {e}"); }
        }
    }
}

thread_local! {
    /// v256: the derived script net (2,500 per branch = 7,500 keys) is built once per net
    /// width per page, not on every 15-second sync.
    static T2_SCRIPTS: std::cell::RefCell<Option<(u32, Arc<lij_core::tier2::WalletScripts>)>> = std::cell::RefCell::new(None);
}
async fn t2_scripts(root_key: &lij_core::key::RootKey, network: bitcoin::Network, width: u32) -> Result<Arc<lij_core::tier2::WalletScripts>, JsValue> {
    if let Some(hit) = T2_SCRIPTS.with(|c| c.borrow().as_ref().filter(|(w, _)| *w == width).map(|(_, s)| s.clone())) {
        return Ok(hit);
    }
    // v262: derived in slices with yields — the one-time 1–2 s freeze at boot is gone
    let built = Arc::new(
        lij_core::tier2::WalletScripts::build_fixed_async(root_key, network, width)
            .await
            .map_err(|e| JsValue::from_str(&e.to_string()))?,
    );
    T2_SCRIPTS.with(|c| *c.borrow_mut() = Some((width, built.clone())));
    Ok(built)
}

#[wasm_bindgen]
pub fn set_backup_off(v: bool) {
    BACKUP_OFF.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// localStorage. Throws on empty mnemonic or Argon2 failure.
#[wasm_bindgen]
pub fn wrap_mnemonic(mnemonic: &str, passphrase: &str) -> Result<String, JsValue> {
    let blob = lij_core::seed_vault::wrap(mnemonic, passphrase)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(hex::encode(blob))
}

/// Unwrap a hex-encoded blob produced by [`wrap_mnemonic`]. Returns the
/// mnemonic string. Throws on bad hex, short blob, wrong passphrase,
/// tampered data, or version mismatch — error messages disambiguate.
#[wasm_bindgen]
pub fn unwrap_mnemonic(blob_hex: &str, passphrase: &str) -> Result<String, JsValue> {
    let blob = hex::decode(blob_hex)
        .map_err(|e| JsValue::from_str(&format!("invalid hex: {e}")))?;
    lij_core::seed_vault::unwrap(&blob, passphrase)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}



/// Suggest BIP39 English words matching a prefix. Returns up to `max` matches,
/// lexicographically sorted (the wordlist is pre-sorted). Case-insensitive.
/// Returns empty vec for empty prefix or no matches.
#[wasm_bindgen]
pub fn bip39_suggest(prefix: &str, max: usize) -> Vec<JsValue> {
    if prefix.is_empty() {
        return Vec::new();
    }
    let needle = prefix.to_lowercase();
    let words = bip39::Language::English.word_list();
    words.iter()
        .filter(|w| w.starts_with(&needle))
        .take(max)
        .map(|w| JsValue::from_str(w))
        .collect()
}



/// Validate a full BIP39 mnemonic string (word validity + checksum).
/// Accepts 12, 15, 18, 21, or 24-word phrases. Returns Ok on valid, Err with
/// descriptive message on invalid word, wrong count, or checksum mismatch.
#[wasm_bindgen]
pub fn validate_mnemonic(phrase: &str) -> Result<(), JsValue> {
    let trimmed = phrase.split_whitespace().collect::<Vec<_>>().join(" ");
    bip39::Mnemonic::parse_normalized(&trimmed)
        .map(|_| ())
        .map_err(|e| JsValue::from_str(&format!("{e}")))
}

/// Given 11 valid BIP39 words and 7 binary bits ("0"s and "1"s), compute the
/// 12th (checksum) word that completes a valid mnemonic.
///
/// BIP39 encodes a 12-word mnemonic as 128 bits entropy + 4-bit checksum,
/// packed as 12 × 11-bit word indices. The 12th word's 11 bits are
/// [7 user bits] || [4 checksum bits], where the checksum is the first 4
/// bits of SHA256(entropy).
///
/// This exposes the "secret binary path" for seed reset: a user who types
/// 7 bits into the 12th field gets the deterministic checksum word back.
#[wasm_bindgen]
pub fn checksum_word_for_bits(
    first_eleven: Vec<JsValue>,
    seven_bits: &str,
) -> Result<String, JsValue> {
    use sha2::{Digest, Sha256};

    // Validate input shape
    if first_eleven.len() != 11 {
        return Err(JsValue::from_str(&format!(
            "expected 11 words, got {}", first_eleven.len()
        )));
    }
    if seven_bits.len() != 7 {
        return Err(JsValue::from_str(&format!(
            "expected 7 bits, got {} characters", seven_bits.len()
        )));
    }
    if !seven_bits.chars().all(|c| c == '0' || c == '1') {
        return Err(JsValue::from_str("bits must be 0 or 1"));
    }

    let wordlist = bip39::Language::English.word_list();

    // Extract each word's index (0..2048) from the wordlist
    let mut indices: Vec<u16> = Vec::with_capacity(11);
    for (i, v) in first_eleven.iter().enumerate() {
        let word = v.as_string()
            .ok_or_else(|| JsValue::from_str(&format!("word {} not a string", i + 1)))?;
        let idx = wordlist.iter().position(|w| *w == word.as_str())
            .ok_or_else(|| JsValue::from_str(&format!(
                "word {} (\"{}\") is not in BIP39 English wordlist", i + 1, word
            )))?;
        indices.push(idx as u16);
    }

    // Build the 121 bits of word indices, then append 7 user bits → 128 bits entropy.
    // Pack indices MSB-first, 11 bits each.
    let mut bits: Vec<u8> = Vec::with_capacity(128);
    for idx in &indices {
        for shift in (0..11).rev() {
            bits.push(((idx >> shift) & 1) as u8);
        }
    }
    for c in seven_bits.chars() {
        bits.push(if c == '1' { 1 } else { 0 });
    }
    // We now have exactly 128 bits = 16 bytes of entropy
    debug_assert_eq!(bits.len(), 128);
    let mut entropy = [0u8; 16];
    for (i, bit) in bits.iter().enumerate() {
        entropy[i / 8] |= bit << (7 - (i % 8));
    }

    // Checksum = first 4 bits of SHA256(entropy)
    let mut hasher = Sha256::new();
    hasher.update(&entropy);
    let hash = hasher.finalize();
    let checksum_nibble = (hash[0] >> 4) & 0x0F;

    // 12th-word index = (7 user bits << 4) | 4 checksum bits
    let mut user_bits_val: u16 = 0;
    for c in seven_bits.chars() {
        user_bits_val = (user_bits_val << 1) | (if c == '1' { 1 } else { 0 });
    }
    let word_idx = (user_bits_val << 4) | checksum_nibble as u16;

    Ok(wordlist[word_idx as usize].to_string())
}



/// Derive the authoritative Lightning node pubkey from a BIP39 mnemonic.
/// Mirrors what LijNode does in ~3ms instead of ~3s — skips LDK setup,
/// LSP registry fetch, chain monitor init. Used for seed-verification in
/// the forgot-passphrase reset flow.
#[wasm_bindgen]
pub fn pubkey_from_mnemonic(mnemonic: &str, network: &str) -> Result<String, JsValue> {
    use lij_core::key::RootKey;
    use lightning::sign::{KeysManager, NodeSigner, Recipient};

    let mnemonic_parsed: bip39::Mnemonic = mnemonic.parse()
        .map_err(|e| JsValue::from_str(&format!("Invalid mnemonic: {e}")))?;

    let btc_network = match network {
        "bitcoin" => bitcoin::Network::Bitcoin,
        "testnet" => bitcoin::Network::Testnet,
        "signet"  => bitcoin::Network::Signet,
        "regtest" => bitcoin::Network::Regtest,
        _ => return Err(JsValue::from_str(&format!("Unknown network: {network}"))),
    };

    let root_key = RootKey::from_mnemonic(&mnemonic_parsed, btc_network)
        .map_err(|e| JsValue::from_str(&format!("Key derivation failed: {e}")))?;

    let seed = root_key.lightning_node_key()
        .map_err(|e| JsValue::from_str(&format!("Lightning key derivation failed: {e}")))?
        .private_key.secret_bytes();

    // Timestamps don't affect node_id (KeysManager derives it from seed alone),
    // but the API requires them. Use a fixed value for determinism.
    let keys_manager = KeysManager::new(&seed, 0, 0, false /* 0.2: old remote-key derivation — LiJ pins to_remote itself */);

    let node_id = keys_manager.get_node_id(Recipient::Node)
        .map_err(|_| JsValue::from_str("Failed to get node pubkey"))?;

    Ok(hex::encode(node_id.serialize()))
}

// ── LSPS2 client (Phase B — v0.16 adapter compatible) ──────────────────────

/// Fetch LSPS2 service terms from an LSP endpoint.
///
/// JS receives the parsed [Lsps2GetInfoResponse] as a JSON string.
/// Errors (HTTP failure, parse failure) are thrown as JS exceptions.
///
/// # Example (JS)
/// ```javascript
/// const json = await window.lij_wasm.lsps2_get_info(
///   "https://lijox-lsp.lightning-mod.com",
///   route_macaroon_from_registry,
/// );
/// const info = JSON.parse(json);
/// console.log(info.human_summary);
/// ```
#[wasm_bindgen]
pub fn lsps2_get_info(endpoint: &str, route_macaroon: &str) -> js_sys::Promise {
    let endpoint = endpoint.to_string();
    let route_macaroon = route_macaroon.to_string();
    timed_promise("lsps2_get_info", async move {
        let info = lij_core::lsps2::fetch_lsps2_info(&endpoint, &route_macaroon)
            .await
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let json = serde_json::to_string(&info)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(JsValue::from_str(&json))
    })
}

/// Buy an LSPS2 JIT channel promise for inbound `payment_size_msat`.
///
/// JS receives the parsed [Lsps2BuyResponse] as a JSON string. The
/// returned `jit_channel_scid` must be embedded as a route_hint in the
/// BOLT11 invoice the wallet generates for the upcoming receive (Phase C).
/// Promise expires after `promise_expires_at` ms — wallet must call again
/// if expired.
///
/// # Example (JS)
/// ```javascript
/// const json = await window.lij_wasm.lsps2_buy_promise(
///   endpoint, route_macaroon, BigInt(50_000_000)
/// );
/// const promise = JSON.parse(json);
/// embedRouteHint(promise.jit_channel_scid, promise.lsp_pubkey);
/// ```
#[wasm_bindgen]
/// v0.16 Phase B + Phase A.1: free-function wrapper for LSPS2 /buy.
/// client_pubkey is REQUIRED — adapter v0.18+ uses it to determine where
/// to open the JIT channel when a matching HTLC arrives. Must be the
/// wallet's 66-hex-char node pubkey.
pub fn lsps2_buy_promise(
    endpoint: &str,
    route_macaroon: &str,
    payment_size_msat: u64,
    client_pubkey: &str,
) -> js_sys::Promise {
    let endpoint = endpoint.to_string();
    let route_macaroon = route_macaroon.to_string();
    let client_pubkey = client_pubkey.to_string();
    timed_promise("lsps2_buy_promise", async move {
        let resp = lij_core::lsps2::lsps2_buy(&endpoint, &route_macaroon, Some(payment_size_msat), &client_pubkey)
            .await
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let json = serde_json::to_string(&resp)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(JsValue::from_str(&json))
    })
}

// ── Wallet handle ────────────────────────────────────────────────────────────

#[wasm_bindgen]
pub struct LijWalletHandle {
    inner: Arc<WalletLock>,
}

#[wasm_bindgen]
impl LijWalletHandle {
    #[wasm_bindgen(static_method_of = LijWalletHandle)]
    pub fn create(config_json: &str) -> js_sys::Promise {
        let config_json = config_json.to_string();

        timed_promise("create", async move {
            let config: WalletConfig = serde_json::from_str(&config_json)
                .map_err(|e| JsValue::from_str(&format!("Invalid config: {e}")))?;

            let storage = Arc::new(LocalStorage);

            let (wallet, created) = LijWallet::create(config, storage)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            let handle = LijWalletHandle {
                inner: Arc::new(WalletLock::new(wallet)),
            };
            hand_inside_to_core(&handle.inner);   // v387: lij-core's own provider requests can go inside the connection

            set_current_wallet_inner(handle.inner.clone());
            // Step 8a: swap StubEsploraHttp for the real WasmEsploraHttp now
            // that the wallet is fully constructed.
            {
                let w = handle.inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                if !OFFLINE_START.load(std::sync::atomic::Ordering::Relaxed) {
                    w.node().set_independent_http(std::sync::Arc::new(WasmEsploraHttp::new()));
                } // Phase B: offline_start keeps the stub — zero network
            }

            let result_json = serde_json::to_string(&created)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            let global = js_sys::global();
            let handle_val = JsValue::from(handle);
            js_sys::Reflect::set(
                &global,
                &JsValue::from_str("_lijWalletInstance"),
                &handle_val,
            ).map_err(|e| JsValue::from_str(&format!("Failed to store handle: {:?}", e)))?;

            Ok(JsValue::from_str(&result_json))
        })
    }

    #[wasm_bindgen(static_method_of = LijWalletHandle)]
    pub fn restore(mnemonic: &str, config_json: &str) -> js_sys::Promise {
        let mnemonic = mnemonic.to_string();
        let config_json = config_json.to_string();

        timed_promise("restore", async move {
            let config: WalletConfig = serde_json::from_str(&config_json)
                .map_err(|e| JsValue::from_str(&format!("Invalid config: {e}")))?;

            let storage = Arc::new(LocalStorage);

            arm_restore_progress();   // v346: the page hears each step of the read of the saved state
            let (wallet, restored) = LijWallet::restore(&mnemonic, config, storage)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            let handle = LijWalletHandle {
                inner: Arc::new(WalletLock::new(wallet)),
            };
            hand_inside_to_core(&handle.inner);   // v387: lij-core's own provider requests can go inside the connection

            set_current_wallet_inner(handle.inner.clone());
            // Step 8a: swap StubEsploraHttp for the real WasmEsploraHttp now
            // that the wallet is fully constructed.
            {
                let w = handle.inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                if !OFFLINE_START.load(std::sync::atomic::Ordering::Relaxed) {
                    w.node().set_independent_http(std::sync::Arc::new(WasmEsploraHttp::new()));
                } // Phase B: offline_start keeps the stub — zero network
            }

            let result_json = serde_json::to_string(&restored)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            let global = js_sys::global();
            let handle_val = JsValue::from(handle);
            js_sys::Reflect::set(
                &global,
                &JsValue::from_str("_lijWalletInstance"),
                &handle_val,
            ).map_err(|e| JsValue::from_str(&format!("Failed to store handle: {:?}", e)))?;

            Ok(JsValue::from_str(&result_json))
        })
    }

    /// v268 (S48, DP): the words screen's question, asked BEFORE anything is written — see
    /// LijWallet::backup_probe. Resolves to {"found":true,"channels":n,"version":v} or
    /// {"found":false}; REJECTS with the reason when the service gave no answer (no
    /// connection, service down) — the page treats that as a third outcome, never as "none".
    #[wasm_bindgen]
    pub fn backup_probe(mnemonic: &str, config_json: &str) -> js_sys::Promise {
        let mnemonic = mnemonic.to_string();
        let config_json = config_json.to_string();
        timed_promise("backup_probe", async move {
            let config: WalletConfig = serde_json::from_str(&config_json)
                .map_err(|e| JsValue::from_str(&format!("Invalid config: {e}")))?;
            let r = LijWallet::backup_probe(&mnemonic, &config)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let json = match r {
                Some((channels, version, saved_at_ms)) => format!("{{\"found\":true,\"channels\":{channels},\"version\":{version},\"saved_at_ms\":{saved_at_ms}}}"),
                None => "{\"found\":false}".to_string(),
            };
            Ok(JsValue::from_str(&json))
        })
    }

    /// v309 (S56, DP 2026-10-06 "Go"): the cloud copy for these words, pulled and written with the words alone — no
    /// node built, nothing running that could write over it. The restore screen's Continue and "Use the cloud copy"
    /// run it at the passphrase, the way a device file is loaded (v952). Resolves to
    /// {"channels":n,"version":v,"saved_at_ms":t}; REJECTS with "NO_COPY", "FETCH: …" (no answer — nothing was changed)
    /// or "CORRUPT: …" (the copy does not open — nothing was written).
    #[wasm_bindgen]
    pub fn adopt_cloud_backup(mnemonic: &str, config_json: &str) -> js_sys::Promise {
        let mnemonic = mnemonic.to_string();
        let config_json = config_json.to_string();
        timed_promise("adopt_cloud_backup", async move {
            let config: WalletConfig = serde_json::from_str(&config_json)
                .map_err(|e| JsValue::from_str(&format!("Invalid config: {e}")))?;
            let storage = LocalStorage;
            let (channels, version, saved_at_ms) = LijWallet::adopt_cloud_backup(&mnemonic, &config, &storage)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            BACKUP_CONFLICT.store(0, std::sync::atomic::Ordering::Relaxed);
            Ok(JsValue::from_str(&format!("{{\"channels\":{channels},\"version\":{version},\"saved_at_ms\":{saved_at_ms}}}")))
        })
    }

    /// v268 (S48, DP): a device backup file opened with the words only — no node built, no
    /// network — so the restore flow can take a file before any state exists on the device,
    /// and a phone with no connection can still reach its offline room. Writes the file's
    /// channel state; the page reloads after. Returns {"channels":n}.
    #[wasm_bindgen]
    pub fn import_backup_file(mnemonic: &str, config_json: &str, blob_json: &str) -> Result<String, JsValue> {
        let config: WalletConfig = serde_json::from_str(config_json)
            .map_err(|e| JsValue::from_str(&format!("Invalid config: {e}")))?;
        let blob: lij_core::storage::StateBlob = serde_json::from_str(blob_json)
            .map_err(|_e| JsValue::from_str("Not a LiJ backup file."))?;
        let storage = LocalStorage;
        let n = LijWallet::import_backup_file(mnemonic, &config, &storage, &blob)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(format!("{{\"channels\":{n}}}"))
    }

    /// v365 (S68, the channel state file): write a held file's manager and records into storage with the words alone,
    /// no wallet built — see LijWallet::apply_channel_state_file. Returns {"records":n}.
    #[wasm_bindgen]
    pub fn apply_channel_state_file(mnemonic: &str, config_json: &str, file_hex: &str) -> Result<String, JsValue> {
        let config: WalletConfig = serde_json::from_str(config_json)
            .map_err(|e| JsValue::from_str(&format!("Invalid config: {e}")))?;
        let file = hex::decode(file_hex.trim()).map_err(|_| JsValue::from_str("channel state file: not hex"))?;
        let storage = LocalStorage;
        let n = LijWallet::apply_channel_state_file(mnemonic, &config, &storage, &file)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(format!("{{\"records\":{n}}}"))
    }

    /// v365: this copy's channel state fingerprint ("" = no channel state yet). Read-only.
    #[wasm_bindgen]
    pub fn channel_state_fp(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().channel_state_fp().map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v382 (incident 2026-11-20 r2 §4.1): this wallet's signed statement of its channel records' update numbers at
    /// `at_ms` — the body of POST /v1/state ({"node_pubkey","at","channels","signature"}), or "null". The page adds
    /// "want_pass" and sends it to the provider before a Lightning connection and after a change of state. Read-only.
    #[wasm_bindgen]
    pub fn state_statement_json(&self, at_ms: f64) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().state_statement_json(at_ms.max(0.0) as u64).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    // ── v372 (S69): LIJOX watch duty W2 — the wallet's side of the tower (lij-core tower.rs). The page does the HTTP. ──
    /// Turn the tower uploads on or off. Off empties what waits.
    #[wasm_bindgen]
    pub fn tower_set_on(&self, on: bool) -> Result<(), JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_set_on(on).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// {"on","queued","lost","out_max","channels":[{"chan","lsp","towers","uploaded","last_s","closed","waiting"}]}
    #[wasm_bindgen]
    pub fn tower_summary_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_summary_json().map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// The next put for the tower of that provider (its node key, hex): {"body","ids","chan"} or "null".
    #[wasm_bindgen]
    pub fn tower_put_request_json(&self, tower_id_hex: String, now_s: f64) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_put_request_json(&tower_id_hex, now_s.max(0.0) as u64).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    #[wasm_bindgen]
    pub fn tower_put_ack(&self, ids_json: String, chan: String, tower_id_hex: String, now_s: f64) -> Result<(), JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_put_ack(&ids_json, &chan, &tower_id_hex, now_s.max(0.0) as u64).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// v373: set the towers a channel's items go to — a JSON list of provider node keys, two at most, never the
    /// channel's own provider. Returns the picks as kept.
    #[wasm_bindgen]
    pub fn tower_set_picks(&self, chan: String, picks_json: String) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_set_picks(&chan, &picks_json).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// The next drop for that tower (a closed channel whose items it holds): {"body","chan"} or "null".
    #[wasm_bindgen]
    pub fn tower_drop_request_json(&self, tower_id_hex: String, now_s: f64) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_drop_request_json(&tower_id_hex, now_s.max(0.0) as u64).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    #[wasm_bindgen]
    pub fn tower_drop_ack(&self, chan: String, tower_id_hex: String) -> Result<(), JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_drop_ack(&chan, &tower_id_hex).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// A signed status request for that tower.
    #[wasm_bindgen]
    pub fn tower_status_request_json(&self, tower_id_hex: String, now_s: f64) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_status_request_json(&tower_id_hex, now_s.max(0.0) as u64).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// v374: this wallet's voucher key (x-only hex) — what its own provider is asked to sign, once (the ask is proven
    /// with lsp_proof, action "tower-voucher", record "voucher:<this key>").
    #[wasm_bindgen]
    pub fn tower_voucher_key(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_voucher_key().map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// v374: keep the provider's answer (its node key and its signature on the voucher key).
    #[wasm_bindgen]
    pub fn tower_voucher_set(&self, issuer_hex: String, issuer_sig: String) -> Result<(), JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_voucher_set(&issuer_hex, &issuer_sig).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// v374: {"key": the voucher key, "issuer": the provider that vouched, or null}.
    #[wasm_bindgen]
    pub fn tower_voucher_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().tower_voucher_json().map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v365: build the channel state file now — see node::channel_state_file_build_json. Saves the manager first.
    #[wasm_bindgen]
    pub fn channel_state_file_build_json(&self, min_version: f64) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().channel_state_file_build_json(if min_version.is_finite() && min_version > 0.0 { min_version as u64 } else { 0 }).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v365: a held file against this copy — see channel_state_file::compare. Read-only.
    #[wasm_bindgen]
    pub fn channel_state_file_compare_json(&self, file_hex: String) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().channel_state_file_compare_json(&file_hex).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen]
    pub fn get_balance(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("get_balance", async move {
            let wallet = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            let balance = wallet.get_balance()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let json = serde_json::to_string(&balance)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    #[wasm_bindgen]
    pub fn send_payment(&self, bolt11: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let bolt11 = bolt11.to_string();
        timed_promise("send_payment", async move {
            let wallet = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            let result = wallet.send_payment(&bolt11)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let json = serde_json::to_string(&result)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Manually push the current encrypted wallet state to all enabled backup
    /// sinks (scenario-A backup). Returns `{"ok":true}`. This is the "Back up
    /// now" action and our round-trip test entrypoint; automatic triggers will
    /// reuse the same `LijWallet::backup()` path.
    #[wasm_bindgen]
    pub fn backup_now(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("backup_now", async move {
            // Snapshot what the push needs while holding the lock, then RELEASE
            // it before any network I/O. Holding the wallet mutex across the
            // push's `.await` lets a background tick re-enter and panic the
            // single-threaded WASM mutex.
            // v380: the copy goes up through upload_copy (the phone's own unanswered uploads are known there). When
            // the cloud's copy turned out to be this phone's own only after this copy was refused, a fresh copy is
            // taken and sent once more — the person asked for an upload now.
            let mut ok = 0u32;
            let mut last_err: Option<String> = None;
            for round in 0..2 {
                let (prep, client) = {
                    let wallet = inner
                        .lock()
                        .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                    (
                        wallet
                            .prepare_backup()
                            .map_err(|e| JsValue::from_str(&e.to_string()))?,
                        wallet.backup_client_and_signer().0,
                    )
                };
                let (blob, signer, sinks) = match prep {
                    Some(t) => t,
                    None => return Ok(JsValue::from_str("{\"ok\":true,\"pushed\":0}")),
                };
                // Network push happens with NO wallet lock held.
                let up = upload_copy(blob, &signer, &sinks, &client).await;
                let again = up.again;
                ok = up.ok;
                last_err = up.last_err;
                if !(again && round == 0) { break; }
            }
            if ok == 0 {
                if let Some(e) = last_err {
                    return Err(JsValue::from_str(&format!("backup: all sinks failed: {e}")));
                }
            }
            Ok(JsValue::from_str(&format!("{{\"ok\":true,\"pushed\":{ok}}}")))
        })
    }

    /// v309 (S56): the cloud's number when it refused this phone's copy as older; 0 = no refusal. The page shows it
    /// once and offers "Use the cloud copy" (adopt_cloud_backup at the next unlock) or "Replace the cloud copy with this
    /// phone" (backup_replace_cloud).
    #[wasm_bindgen]
    pub fn backup_conflict(&self) -> u64 {
        BACKUP_CONFLICT.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// v309 (S56): the person's decision to replace a newer cloud copy with this phone's state — the cloud's number
    /// is taken as the phone's (the next copy is one above it) and one upload runs now.
    #[wasm_bindgen]
    pub fn backup_replace_cloud(&self) -> js_sys::Promise {
        let n = BACKUP_CONFLICT.load(std::sync::atomic::Ordering::Relaxed);
        if n > 0 { let _ = lij_core::storage::backup_version_commit(&LocalStorage, n); }
        BACKUP_CONFLICT.store(0, std::sync::atomic::Ordering::Relaxed);
        self.backup_now()
    }

    /// v309 (S56): what the cloud holds for this wallet — {"found":true,"channels":n,"version":v,"saved_at_ms":t} or
    /// {"found":false}; REJECTS when the service gave no answer. Nothing is written. The warning before a device file
    /// is loaded compares the file's date and number with these.
    #[wasm_bindgen]
    pub fn cloud_backup_info(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("cloud_backup_info", async move {
            let (client, signer) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.backup_client_and_signer()
            };
            settle_backup_identity(&client, &*signer).await;   // v404
            let r = LijWallet::cloud_backup_info(&client, &*signer)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let json = match r {
                Some((channels, version, saved_at_ms)) => format!("{{\"found\":true,\"channels\":{channels},\"version\":{version},\"saved_at_ms\":{saved_at_ms}}}"),
                None => "{\"found\":false}".to_string(),
            };
            Ok(JsValue::from_str(&json))
        })
    }

    /// v310 (S57, DP 2026-10-07 "Go with … 1"): the cloud copy's number and date only — {"found":true,"version":v,
    /// "saved_at_ms":t} or {"found":false}; REJECTS when the service gave no answer (or has no /backup/meta). The page
    /// compares the number with this phone's before the first connection to the provider; nothing is pulled or written.
    /// v319 (S57, DP 2026-10-08 14:40 "Go"): the answer adds "fingerprint" (the stored copy's, or null) and "own" —
    /// true when the cloud's copy is THIS PHONE'S OWN UPLOAD: its number and fingerprint are the ones this phone noted
    /// before an upload whose OK never arrived (the app put away mid-upload). The page then takes the number
    /// (backup_adopt_own) and connects with no warning; a copy this phone never sent reads own:false as before.
    #[wasm_bindgen]
    pub fn cloud_backup_meta(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("cloud_backup_meta", async move {
            let (client, signer) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.backup_client_and_signer()
            };
            settle_backup_identity(&client, &*signer).await;   // v404
            let r = LijWallet::cloud_backup_meta(&client, &*signer)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let json = match r {
                Some(m) => {
                    let note = lij_core::storage::backup_inflight(&LocalStorage).unwrap_or(None);
                    let own = lij_core::storage::backup_meta_is_own(&m, note.as_ref());
                    let fp = match &m.fingerprint { Some(f) => format!("\"{f}\""), None => "null".to_string() };
                    if own { log::info!("[v319] the cloud copy no. {} is this phone's own upload (its OK never arrived)", m.version); }
                    format!("{{\"found\":true,\"version\":{},\"saved_at_ms\":{},\"fingerprint\":{fp},\"own\":{own}}}", m.version, m.saved_at_ms)
                }
                None => "{\"found\":false}".to_string(),
            };
            Ok(JsValue::from_str(&json))
        })
    }

    /// v319: take the number of this phone's own outstanding upload as the phone's (the cloud holds that copy; its OK
    /// was lost) — the note is read, its number committed (upward only), the note cleared. Returns the number taken,
    /// 0 when no note stands. Never takes a number from the page: only the one this phone itself sent.
    #[wasm_bindgen]
    pub fn backup_adopt_own(&self) -> u64 {
        match lij_core::storage::backup_inflight(&LocalStorage) {
            Ok(Some((version, _fp))) => {
                let _ = lij_core::storage::backup_version_commit(&LocalStorage, version);
                let _ = lij_core::storage::backup_inflight_clear(&LocalStorage);
                BACKUP_CONFLICT.store(0, std::sync::atomic::Ordering::Relaxed);
                log::info!("[v319] took no. {version} — this phone's own upload");
                version
            }
            _ => 0,
        }
    }

    /// Auto-backup tick: if channel state changed since the last push, snapshot
    /// it under the lock, release, then push to enabled sinks UNLOCKED. Cheap
    /// no-op when nothing changed; the frontend calls this on a slow debounce
    /// interval. Never holds the wallet mutex across the push's `.await`.
    /// v250 (S46, DP GO): delete this wallet's cloud copy at every enabled sink.
    /// Local state is untouched; the caller decides what follows (the Privacy
    /// switch turning Off, or the Erase gate's "delete the cloud copy too").
    /// Answers {"ok":true,"forgotten":N,"existed":bool}; an error if every sink refused.
    #[wasm_bindgen]
    pub fn forget_cloud_backup(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("forget_cloud_backup", async move {
            let ((signer, sinks), client) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                (wallet.backup_sinks_and_signer(), wallet.backup_client_and_signer().0)
            };
            if sinks.is_empty() {
                return Ok(JsValue::from_str("{\"ok\":true,\"forgotten\":0,\"existed\":false}"));
            }
            // v404: the forget is signed by the key in use. Asked for by the wallet user, so it is not held back by the
            // cloud switch being off (that is when it is asked for); an offline start sends nothing, as before.
            if !signer.backup_is_moved() && !OFFLINE_START.load(std::sync::atomic::Ordering::Relaxed) {
                let cloud = lij_core::storage::WalletIdentityCloud { client: &client, root: &*signer };
                let how = lij_core::storage::backup_settle_identity(&LocalStorage, &cloud, &*signer).await;
                log::info!("[v404] backup key settled before the forget: {how}");
            }
            let mut ok = 0u32;
            let mut existed = false;
            let mut last_err: Option<String> = None;
            for sink in &sinks {
                match sink.forget(&*signer).await {
                    Ok(e) => { ok += 1; existed |= e; }
                    Err(e) => last_err = Some(e.to_string()),
                }
            }
            if ok == 0 {
                if let Some(e) = last_err {
                    return Err(JsValue::from_str(&format!("forget: all sinks failed: {e}")));
                }
            }
            log::info!("[v250] cloud backup forgotten at {ok} sink(s), existed={existed}");
            Ok(JsValue::from_str(&format!("{{\"ok\":true,\"forgotten\":{ok},\"existed\":{existed}}}")))
        })
    }

    /// v359 (S65, DP's item 8 — the erase screen with the cloud copy Off): has the wallet's state changed since the
    /// last backup took the flag? Reads the mirrored flag (storage::DirtyFlag; survives a reload). With the cloud copy
    /// On the push takes it within a tick, so this answers "false" almost always; with the cloud copy Off only
    /// backup_take (the device save) takes it — "true" then means the last backup file may be behind this phone.
    #[wasm_bindgen]
    pub fn backup_pending(&self) -> Result<bool, JsValue> {
        let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        Ok(wallet.node().backup_dirty_handle().load(std::sync::atomic::Ordering::Relaxed))
    }

    /// v359: "Save backup to device" took the state — the page calls this right after export_backup_blob succeeded and
    /// ONLY with the cloud copy Off (with it On the cloud push owns the flag). Answers what the flag was.
    #[wasm_bindgen]
    pub fn backup_take(&self) -> Result<bool, JsValue> {
        let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        Ok(wallet.node().take_backup_dirty())
    }

    #[wasm_bindgen]
    pub fn maybe_backup(&self) -> js_sys::Promise {
        // Phase B: offline_start hard-silences the backup client.
        if OFFLINE_START.load(std::sync::atomic::Ordering::Relaxed)
            || BACKUP_OFF.load(std::sync::atomic::Ordering::Relaxed) {   // v209
            return js_sys::Promise::resolve(&JsValue::UNDEFINED);
        }
        // v309: a refused upload (the cloud holds a newer copy) stops the automatic uploads until the person decides
        let conflict = BACKUP_CONFLICT.load(std::sync::atomic::Ordering::Relaxed);
        if conflict > 0 {
            return js_sys::Promise::resolve(&JsValue::from_str(&format!("{{\"ok\":false,\"conflict\":{conflict}}}")));
        }
        let inner = self.inner.clone();
        timed_promise("maybe_backup", async move {
            let (prep, client) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                (
                    wallet
                        .prepare_backup_if_dirty()
                        .map_err(|e| JsValue::from_str(&e.to_string()))?,
                    wallet.backup_client_and_signer().0,
                )
            };
            let (blob, signer, sinks, dirty) = match prep {
                Some(t) => t,
                None => return Ok(JsValue::from_str("{\"ok\":true,\"pushed\":0}")),
            };
            // Push with NO wallet lock held. On failure re-mark dirty to retry
            // next tick; on success leave it as cleared at snapshot (a concurrent
            // state change during the push will already have re-dirtied it).
            // v380: through upload_copy — the phone's own unanswered uploads are known there. `again` = the cloud's
            // copy was this phone's own, found after this copy was refused: a fresh copy goes up at the next tick.
            let up = upload_copy(blob, &signer, &sinks, &client).await;
            if up.unanswered || up.again { dirty.store(true, std::sync::atomic::Ordering::Relaxed); }
            let own = if up.own > 0 { format!(",\"own\":{}", up.own) } else { String::new() };
            Ok(JsValue::from_str(&format!("{{\"ok\":true,\"pushed\":{},\"conflict\":{}{own}}}", up.ok, up.conflict)))
        })
    }

    /// Abandon all channels WITHOUT broadcasting (safe recovery from a stale
    /// restore). Call this BEFORE reconnecting to peers to avoid the
    /// data-loss-protect panic on channel_reestablish. Returns channels closed.
    #[wasm_bindgen]
    pub fn force_close_all_without_broadcasting(&self) -> Result<u32, JsValue> {
        let wallet = self
            .inner
            .lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet
            .force_close_all_without_broadcasting()
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Read-only on-chain wallet summary (D, increment 1): scans the BIP84
    /// spendable chain + legacy m/525 residue and returns balance, UTXOs, and a
    /// fresh receive address as JSON. Snapshots handles under the lock, then
    /// runs the scan UNLOCKED (network I/O), like the backup path.
    #[wasm_bindgen]
    pub fn onchain_summary(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("onchain_summary", async move {
            let (root_key, independent, network) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            let summary =
                lij_core::onchain_scan::onchain_summary(&root_key, independent, network)
                    .await
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let json = summary
                .to_json()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Tier 2 (privacy-default) on-chain sync: pull compact block filters from
    /// the node, match them LOCALLY against our scripts, fetch and verify only
    /// the blocks that hit, and assemble the UTXO set + history + balances
    /// entirely client-side — the node never learns which scripts are ours.
    /// Persists across sessions and resumes from the saved cursor. `birthday`
    /// is the wallet's creation height, used only when no cursor exists yet.
    /// Returns Tier2Summary JSON.
    /// v296 (S52, DP 23:09 "#1: Go"): `filter_base` = the block-filter server the walk reads (the page passes its
    /// own provider's when the LIJOX directory lists one); `sp_base` = the server whose silent-payment index the
    /// scan reads (none = the walk's server). Either missing or not a plain https address = the project's server
    /// (tier2_sync::DEFAULT_FILTER_BASE). Servers are interchangeable: filters and headers are the chain's own
    /// (PoW-checked, linked to the walk's record), blocks are hash-bound — a change of server mid-walk is safe.
    /// The summary names the two servers used (`filter_server`, `sp_server`).
    #[wasm_bindgen]
    pub fn tier2_onchain_sync(&self, birthday: f64, filter_base: Option<String>, sp_base: Option<String>) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("tier2_onchain_sync", async move {
            let (root_key, network, live_funding, live_closing, handover_extras, handover_rewalk) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let (rk, _independent, net) = wallet.onchain_handles();
                // v271: the live channels' funding txids — the node's record, read under the
                // same lock the handles come from (no second lock later, across awaits)
                // v272: and a live channel's closing txid once its funding spend is sighted
                let (lf, lc): (Vec<String>, Vec<String>) = wallet.node().get_channels().map(|cs| {
                    let mut f = Vec::new(); let mut c = Vec::new();
                    for ch in cs { if let Some(t) = ch.funding_txid { f.push(t); } if let Some(t) = ch.closing_txid { c.push(t); } }
                    (f, c)
                }).unwrap_or_default();
                // v361: the hand-over scripts of the open on-chain pays join the net (events, never coins), and a lock
                // just reported asks the walk to re-read from its block in case the walk already passed it
                let extras = wallet.node().onchain_pay_extras();
                let rewalk = wallet.node().onchain_pay_rewalk_from();
                (rk, net, lf, lc, extras, rewalk)
            };
            // v296: the servers come from the page per call (was one constant, the project's server, for every wallet)
            let base_owned = lij_core::tier2_sync::filter_base_or_default(filter_base.as_deref());
            let sp_base_owned = match sp_base.as_deref() { Some(s) => lij_core::tier2_sync::filter_base_or_default(Some(s)), None => base_owned.clone() };
            let base: &str = base_owned.as_str();
            let sp_base: &str = sp_base_owned.as_str();
            t2_note_servers(base, sp_base);
            let http: Arc<dyn lij_core::independent::EsploraHttp> =
                Arc::new(WasmEsploraHttp::for_filter_walk());   // v264: 60 s per request, errors name the filter server
            let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&root_key);   // v256: encrypted at rest

            lij_core::perf::step("read the stored on-chain record");   // v379
            let mut view = lij_core::tier2_wallet::load_view(storage.as_ref())
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            if lij_core::tier2_wallet::birth(&mut view, birthday as u32) {   // v348: the silent-payment floor is written at birth, before the walk moves
                log::info!("[tier2] v348 a new view: birthday {} (the silent-payment sweep may start there)", view.cursor.birthday);
            }
            // v258 (DP's iOS read): the page's birthday is the CEILING. A stored birthday above it
            // (v744's first-channel bound raised one to 965,586 and hid 51,067 sats below it) is
            // lowered, and a walk that had reported complete resumes from its low block down.
            let ceiling = birthday as u32;
            if ceiling > 0 && view.cursor.birthday > ceiling {
                log::warn!("[tier2] v258 birthday {} is above the page's {}: lowering it; the walk resumes downward", view.cursor.birthday, ceiling);
                view.cursor.birthday = ceiling;
            }
            if let Some(d) = view.down.as_mut() {
                if d.done && d.low > view.cursor.birthday { d.done = false; }
            }
            let now_ms = js_sys::Date::now() as u64;
            // v256 (DP: one ledger): a view built under older rules is rebuilt from scratch —
            // coins, spend marks, rows and tags re-derived by the walk; only the birthday kept.
            if view.schema < lij_core::tier2_wallet::VIEW_SCHEMA {
                log::info!("[tier2] v256 ledger rebuild: schema {} -> {}, walking again from {} under the {}-address net",
                    view.schema, lij_core::tier2_wallet::VIEW_SCHEMA, view.cursor.birthday, lij_core::tier2_wallet::NET_WIDTH);
                lij_core::tier2_wallet::rebuild_from_birthday(&mut view, now_ms);
                lij_core::tier2_wallet::save_view(storage.as_ref(), &view).map_err(|e| JsValue::from_str(&e.to_string()))?;
            }
            if view.net_width < lij_core::tier2_wallet::NET_WIDTH { view.net_width = lij_core::tier2_wallet::NET_WIDTH; }
            // v271: note every funding txid the node knows (closed-channel log + live channels) so a
            // funding tx this wallet paid for derives as ChannelOpen under any walk — the S46 rebuild
            // had dropped those tags and the Lightning book lost its "+moved to Lightning" rows.
            {
                let mut fund = lij_core::closed_channel_log::ClosedChannelLog::funding_txids(storage.as_ref());
                fund.extend(live_funding.iter().cloned());
                let grew_f = lij_core::tier2_wallet::note_funding_txids(&mut view, fund);
                let grew_c = lij_core::tier2_wallet::note_closing_txids(&mut view, live_closing.iter().cloned());   // v272 (the log's own closing txids are noted inside sync_down)
                if grew_f || grew_c {
                    log::info!("[tier2] v271/v272: records now hold {} funding / {} closing txids", view.funding_txids.len(), view.closing_txids.len());
                    lij_core::tier2_wallet::save_view(storage.as_ref(), &view).map_err(|e| JsValue::from_str(&e.to_string()))?;
                }
            }

            let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
            // v256: the fixed net — every branch watched from index 0 to net_width (2,500).
            lij_core::perf::step("make the wallet's addresses to look for");   // v379
            let scripts = t2_scripts(&root_key, network, view.net_width).await?;
            // v361: plus the hand-over scripts (a new set; the cached net is shared and untouched)
            let scripts = if handover_extras.is_empty() { scripts } else { Arc::new(scripts.with_extras(&handover_extras)) };
            if let Some(from) = handover_rewalk {
                if view.cursor.scanned_to >= from && from > view.cursor.birthday {
                    log::info!("[tier2] v361: re-reading blocks {}..{} for an on-chain pay's lock", from, view.cursor.scanned_to);
                    lij_core::tier2_wallet::rollback(&mut view, from.saturating_sub(1));
                    lij_core::tier2_wallet::save_view(storage.as_ref(), &view).map_err(|e| JsValue::from_str(&e.to_string()))?;
                }
                if let Ok(w) = inner.lock() { w.node().onchain_pay_rewalk_done(); }
            }

            lij_core::perf::step("ask the filter server for the newest block");   // v379
            let tip = match lij_core::tier2_sync::fetch_tip(&http, base).await {
                Ok(t) => t,
                Err(e) => {
                    // v257: the failure is written down where the face and the tape can read it
                    let msg = format!("block-filter server unreachable ({}): {}", base.trim_start_matches("https://"), e.to_string().trim_start_matches("Network error: "));   // v296: names the server
                    log::warn!("[tier2] sync failed: {msg}");
                    view.last_sync = Some(lij_core::tier2_wallet::SyncNote { at_ms: now_ms, ok: false, note: msg.clone() });
                    let _ = lij_core::tier2_wallet::save_view(storage.as_ref(), &view);
                    return Err(JsValue::from_str(&msg));
                }
            };

            // v256: the daily tail verification — once a day, when caught up, the newest 144
            // blocks are rolled back and re-walked, so every recent spend is re-confirmed
            // against the chain. Filters are fetched by block; no address or coin leaves the phone.
            // v257: the daily tail verification — once a day, when the walk is complete, the
            // newest 144 blocks are rolled back and re-read (the forward step re-walks them).
            let walk_done = view.down.as_ref().map(|d| d.done).unwrap_or(false) && view.cursor.scanned_to >= tip.height;
            let down_done_at_start = view.down.as_ref().map(|d| d.done).unwrap_or(false);   // v415: was the history read before this call began?
            if walk_done && view.last_tail_verify_ms > 0 && now_ms.saturating_sub(view.last_tail_verify_ms) >= 86_400_000 {
                let to = tip.height.saturating_sub(lij_core::tier2_wallet::TAIL_VERIFY_BLOCKS).max(view.cursor.birthday);
                log::info!("[tier2] v257 tail verify: re-reading blocks {}..{}", to + 1, tip.height);
                lij_core::tier2_wallet::rollback(&mut view, to);
                view.last_tail_verify_ms = now_ms;
                lij_core::tier2_wallet::save_view(storage.as_ref(), &view).map_err(|e| JsValue::from_str(&e.to_string()))?;
            }
            if view.last_tail_verify_ms == 0 { view.last_tail_verify_ms = now_ms; }

            lij_core::perf::step("walk the block filters");   // v379
            // v257: ONE walk, newest-first; up to 8 batches per call; every call leaves a note
            // (the tape and the face read it), success or failure.
            let t0 = js_sys::Date::now();
            let walked = lij_core::tier2_wallet::sync_down(
                &http,
                base,
                &*scripts,
                &mut view,
                storage.as_ref(),
                tip.height,
                &tip.hash,
                lij_core::tier2_sync::DEFAULT_BATCH,
                lij_core::tier2_sync::BATCHES_PER_CALL,   // v264: 5 × 100 blocks (was 8 × 500)
            )
            .await;
            let took = (js_sys::Date::now() - t0) as u64;
            // v264 (S47): a walk that fails part-way no longer withholds what it has read — the
            // batches before the failure are already saved; the summary goes to the page with the
            // reason in `sync_error`, and the page paints the balance and rows under "Paused".
            let mut walk_error: Option<String> = None;
            match walked {
                Ok((_b, n)) => {
                    log::info!("[tier2] sync ok: {n} · {took} ms");
                    view.last_sync = Some(lij_core::tier2_wallet::SyncNote { at_ms: now_ms, ok: true, note: n });
                }
                Err(e) => {
                    let msg = e.to_string().trim_start_matches("Network error: ").to_string();
                    log::warn!("[tier2] sync failed: {msg} · {took} ms");
                    view.last_sync = Some(lij_core::tier2_wallet::SyncNote { at_ms: now_ms, ok: false, note: msg.clone() });
                    let _ = lij_core::tier2_wallet::save_view(storage.as_ref(), &view);
                    walk_error = Some(msg);
                }
            };

            lij_core::perf::step("silent payments: scan");   // v379
            // v287 (S50, SILENT PAYMENTS — RECEIVE): the silent-payment SCAN rides the same call, after
            // the walk. The provider is asked once per call whether it serves a tweak index (/sp/info;
            // 404 = no silent-payment receive here, nothing else happens); then up to 100 blocks (200
            // once the walk is done) are scanned upward from the scan's start towards the walk's top —
            // the box's tweaks × the scan key against the block filters the walk already reads; a
            // matching block is fetched (hash-bound, merkle-checked) and its coins land on the
            // ledger as chain 352 with their t_k. When the scan stands at the top the mempool leg
            // runs (unconfirmed payments → "received · pending"). Never fatal: a failure is noted
            // where the face reads it (sp.note) and the next call tries again.
            // v288 (DP: "the wallet has a say"): the wallet's own switch (marks.sp_enabled) — off = the
            // provider is still asked (so the face can say what it offers) but nothing is scanned.
            if walk_error.is_none() {
                let t1 = js_sys::Date::now();
                let sp_on = lij_core::tier2_wallet::load_marks(storage.as_ref()).map(|m| m.sp_enabled).unwrap_or(true);
                match lij_core::sp_scan::refresh_info(&http, sp_base, &mut view).await {
                    Ok(()) => {
                        let available = view.sp.as_ref().map(|s| s.available).unwrap_or(false);
                        // v415 (S77, DP's item 2: the bar read "Reading on-chain history · 100%" for a long while before it
                        // turned to silent payments): THE CALL THAT FINISHES THE HISTORY HANDS BACK AT ONCE. It scans no
                        // silent-payment block; the page hears "history complete" at that moment and the next call scans.
                        let just_finished = !down_done_at_start && view.down.as_ref().map(|d| d.done).unwrap_or(false);
                        if available && sp_on && !just_finished {
                            let walk_done = view.down.as_ref().map(|d| d.done).unwrap_or(false);
                            let max_batches = if walk_done { 2 } else { 1 };
                            match lij_core::sp_scan::scan(&http, sp_base, &root_key, &mut view, storage.as_ref(), 100, max_batches).await {
                                Ok((b, n)) => {
                                    if b > 0 { log::info!("[sp] {n} · {} ms", (js_sys::Date::now() - t1) as u64); }
                                    let at_top = view.sp.as_ref().map(|s| s.scanned_to >= view.cursor.scanned_to.min(s.indexed_to)).unwrap_or(false);
                                    if at_top {
                                        match lij_core::sp_scan::mempool(&http, sp_base, &root_key, &mut view, storage.as_ref(), now_ms).await {
                                            Ok(found) => { if found > 0 { log::info!("[sp] {found} silent payment(s) pending in the mempool"); } }
                                            Err(e) => {
                                                let msg = format!("silent payments: mempool: {}", e.to_string().trim_start_matches("Network error: "));
                                                log::warn!("[sp] {msg}");
                                                if let Some(sp) = view.sp.as_mut() { sp.last_note = msg; }
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    let msg = format!("silent payments: scan paused: {}", e.to_string().trim_start_matches("Network error: "));
                                    log::warn!("[sp] {msg} · {} ms", (js_sys::Date::now() - t1) as u64);
                                    if let Some(sp) = view.sp.as_mut() { sp.last_note = msg; }
                                    let _ = lij_core::tier2_wallet::save_view(storage.as_ref(), &view);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let msg = format!("silent payments: {}", e.to_string().trim_start_matches("Network error: "));
                        log::warn!("[sp] {msg}");
                        if let Some(sp) = view.sp.as_mut() { sp.last_note = msg; }
                    }
                }
            }

            lij_core::perf::step("after the walk: the widen rule and the checks");   // v379
            // v257: the widen rule — a coin within NET_WIDEN_MARGIN of the net's far edge on any
            // branch means blocks already read may hold coins past it: widen and rebuild.
            let walk_done = view.down.as_ref().map(|d| d.done).unwrap_or(false);
            if walk_done {
                let hot = lij_core::tier2_wallet::net_is_hot(&view);   // v317: each branch at its own width (m/86 at a fifth)
                if hot {
                    log::warn!("[tier2] a coin sits within {} of the net's edge ({}): widening to {} and reading again",
                        lij_core::tier2_wallet::NET_WIDEN_MARGIN, view.net_width, view.net_width + lij_core::tier2_wallet::NET_WIDTH);
                    view.net_width += lij_core::tier2_wallet::NET_WIDTH;
                    lij_core::tier2_wallet::rebuild_from_birthday(&mut view, now_ms);
                    lij_core::tier2_wallet::save_view(storage.as_ref(), &view).map_err(|e| JsValue::from_str(&e.to_string()))?;
                }
            }
            lij_core::tier2_wallet::reconcile_pending(storage.as_ref(), &mut view)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            lij_core::tier2_wallet::save_view(storage.as_ref(), &view)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            // v191 (S29): CONFLICT-DEAD RELEASE — zombie pendings whose
            // input the chain shows spent can never confirm; their folded
            // change is phantom balance. Release + witness each.
            let conflicts = lij_core::tier2_wallet::release_conflicted_pending(
                storage.as_ref(),
                &view,
            )
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
            for (dead_txid, phantom_chg) in &conflicts {
                log::warn!(
                    "[CONFLICT-AUDIT] released dead pending {} (phantom change {} sats)",
                    &dead_txid[..16.min(dead_txid.len())],
                    phantom_chg
                );
            }

            lij_core::perf::step("reconcile the sweeper");   // v379
            // v102: reconcile the OutputSweeper against confirmed sweep txs.
            //
            // The sweeper regenerates each unconfirmed sweep every block (locktime
            // = current height -> a new txid each time), so it never recognizes its
            // own sweep landing and sits at "sweeping" forever, double-counting the
            // swept funds (already in spendable) in the maturing alert. Feed it the
            // REAL confirmed sweep txs from the blocks this scan covers:
            // is_spent_in() on the sweeper matches each to the source descriptor it
            // spends (no txid/value heuristic) and advances sweeping -> confirming,
            // which the UI excludes. Gated on there actually being a "sweeping"
            // output, so the common path costs nothing. Non-fatal: a transient
            // block-fetch failure must never fail the sync (the next one retries).
            let needs_sweeper_reconcile = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().sweeper_pending_first_count() > 0
            };
            if needs_sweeper_reconcile {
                // Candidate sweep destinations: unspent chain-0 view UTXOs (the
                // sweeper always sweeps to m/84'/0'/0'/0/n = CHAIN_RECEIVE). We
                // accept only txs whose txid is one of these already-validated
                // rows, so a bad block server cannot inject a false confirmation.
                let mut wanted: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                let mut heights: Vec<u32> = Vec::new();
                for u in &view.utxos {
                    if u.spent_height.is_none() && u.chain == lij_core::tier2::CHAIN_RECEIVE {
                        wanted.insert(u.txid.clone());
                        heights.push(u.height);
                    }
                }
                heights.sort_unstable();
                heights.dedup();
                if !wanted.is_empty() {
                    if let Ok(confirmed) = lij_core::tier2_wallet::fetch_confirmed_txs(
                        &http, base, &heights, &wanted,
                    )
                    .await
                    {
                        if !confirmed.is_empty() {
                            if let Ok(wallet) = inner.lock() {
                                wallet.node().reconcile_sweeper_confirmations(&confirmed);
                            }
                        }
                    }
                }
            }
            let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());

            lij_core::perf::step("coin checks");   // v379
            // v190 (S29): UTXO-set invariant — heal duplicates (keep first),
            // witness-log the cull, persist the healed view, and surface the
            // count to the audit line. A clean view is a no-op.
            let view_dupes = lij_core::tier2_wallet::dedupe_utxos(&mut view);
            if view_dupes > 0 {
                log::warn!(
                    "[VIEW-AUDIT] healed {} duplicate utxo entr(ies) — persisted",
                    view_dupes
                );
                lij_core::tier2_wallet::save_view(storage.as_ref(), &view)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
            }

            // v396 (DP 2026-11-27 22:51 "Yes. Do this."): THE ADDRESS COUNTER FOLLOWS THE CHAIN — after every on-chain scan the counter that
            // hands out address numbers on the receive branch is raised to one past the highest number at which this scan's record holds a
            // coin (signer.rs raise_index_floor_to_chain). Never lowered. A failure here never fails the scan.
            if let Ok(wallet) = inner.lock() {
                match wallet.node().signer_provider().raise_index_floor_to_chain(&view) {
                    Ok(Some(n)) => log::info!("[tier2] v396: the address counter raised to {n} — the chain shows a coin at receive number {}", n - 1),
                    Ok(None) => {}
                    Err(e) => log::warn!("[tier2] v396: the address counter could not be raised: {e}"),
                }
                // v397 (DP 2026-11-28 "The four additions are good"): the closed-channel records follow the scan — a close whose coin
                // this scan holds in a block is marked confirmed now, not on the watcher's later turn, and learns its address number
                match wallet.node().closed_records_follow_the_scan(&view) {
                    Ok(0) => {}
                    Ok(n) => log::info!("[tier2] v397: {n} closed-channel record(s) marked confirmed from this scan"),
                    Err(e) => log::warn!("[tier2] v397: the closed-channel records could not follow the scan: {e}"),
                }
            }

            // v361: what the walk saw at the hand-over addresses → the on-chain pays' states (lock seen / done / taken back)
            if !handover_extras.is_empty() && !view.handover.is_empty() {
                if let Ok(w) = inner.lock() {
                    let n = w.node().onchain_pay_note_events(&view.handover, view.cursor.scanned_to);
                    if n > 0 { log::info!("[tier2] v361: {n} on-chain pay record(s) moved by the walk"); }
                }
            }
            lij_core::perf::step("build the answer for the page");   // v379
            let marks = lij_core::tier2_wallet::load_marks(storage.as_ref()).unwrap_or_default();   // v281: freezes and notes onto the rows
            let mut sum = lij_core::tier2_wallet::summary(&view, &pending, tip.height, &marks);
            // v306: each received line's address, named from the wallet's own scripts (cached per width)
            if let Ok(sc) = t2_scripts(&root_key, network, view.net_width).await {
                lij_core::tier2_wallet::name_line_addresses(&mut sum.history, &sc, network);
            }
            let json = sum
                .to_json()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let json = json.replacen(
                '{',
                &format!(
                    "{{\"view_dupes\":{},\"conflicts\":{},\"sync_error\":{},\"filter_server\":{},\"sp_server\":{},",
                    view_dupes,
                    conflicts.len(),
                    serde_json::to_string(&walk_error).unwrap_or_else(|_| "null".into()),   // v264
                    serde_json::to_string(base).unwrap_or_else(|_| "null".into()),      // v296: the servers this call read
                    serde_json::to_string(sp_base).unwrap_or_else(|_| "null".into())
                ),
                1,
            );
            Ok(JsValue::from_str(&json))
        })
    }

    /// On-chain send (option D, increment 2): P2WPKH spend from the m/84
    /// spendable chain, change to m/84'/{coin}'/0'/1/0. `amount_sats` is a JS
    /// number (f64 is exact up to 2^53, far above the 2.1e15-sat supply cap);
    /// `fee_rate_sat_per_kw` is LDK sat/kilo-weight (use FeeQuote::on_chain_sweep).
    /// S45 (DP): plan (send=false) or send (send=true) a CPFP child for a
    /// pending cooperative close — the user's Speed up on the on-chain face.
    /// Always forced (the user's tap skips the automatic mode's gates).
    /// Returns JSON {ok, can, reason, child_fee_sats, parent_rate_vb, target_vb, txid}.
    #[wasm_bindgen]
    pub fn coop_cpfp(&self, channel_id_hex: &str, send: bool) -> js_sys::Promise {
        let inner = self.inner.clone();
        let cid = channel_id_hex.to_string();
        timed_promise("coop_cpfp", async move {
            let h = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().coop_cpfp_handles()
            };
            let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&h.root_key);   // v256
            let j = lij_core::node::coop_cpfp(storage, h, &cid, send, true)
                .await
                .map_err(|e| JsValue::from_str(&format!("{e}")))?;
            Ok(JsValue::from_str(&j))
        })
    }

    /// v415 (S77, DP's item 3): "Faster" at a mutual close. The plan (`send == false`) or the speed-up itself, ONLY
    /// WHEN IT IS DUE — the chain is asked first whether the close has confirmed; nothing is due while no block has
    /// passed since the close and its own fee rate is at or above the fast rate (lij_core::node::coop_fast_due).
    /// The answer has coop_cpfp's shape; `can` is false with the reason while nothing is due.
    pub fn coop_cpfp_when_due(&self, channel_id_hex: &str, send: bool) -> js_sys::Promise {
        let inner = self.inner.clone();
        let cid = channel_id_hex.to_string();
        timed_promise("coop_cpfp_when_due", async move {
            let h = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().coop_cpfp_handles()
            };
            let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&h.root_key);
            let j = lij_core::node::coop_cpfp_mode(storage, h, &cid, send, true, true)
                .await
                .map_err(|e| JsValue::from_str(&format!("{e}")))?;
            Ok(JsValue::from_str(&j))
        })
    }

    /// Lock-prepare-unlock: snapshot handles under the lock, then build/sign/
    /// broadcast with the lock released (network I/O). Returns SendResult JSON.
    #[wasm_bindgen]
    pub fn send_onchain(
        &self,
        dest: &str,
        amount_sats: f64,
        fee_rate_sat_per_kw: u32,
    ) -> js_sys::Promise {
        let inner = self.inner.clone();
        let dest = dest.to_string();
        timed_promise("send_onchain", async move {
            if !(amount_sats.is_finite() && amount_sats >= 1.0) {
                return Err(JsValue::from_str(
                    "amount must be a positive whole number of sats",
                ));
            }
            let amount = amount_sats as u64;
            let (root_key, independent, network) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            // Plain-send coins now come from the canonical Tier-2 view (the same
            // source as channel funding and the displayed balance), not a live
            // scan. Load the view + pending once: they pick the next change index
            // (rotation) AND supply the spendable set to build_and_send.
            let (view, pending, marks) = {
                let storage = t2_storage(&root_key);   // v263: the view is encrypted at rest (v256) — plain storage could not parse it
                let view = lij_core::tier2_wallet::load_view(storage.as_ref())
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
                let marks = lij_core::tier2_wallet::load_marks(storage.as_ref())
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;   // v281: a freeze the send must honour
                (view, pending, marks)
            };
            let change_index = lij_core::tier2_wallet::next_change_index_marked(&view, &pending, &marks);   // v326 (Mix step 8): past every change index a pool was given
            let result = lij_core::onchain_send::build_and_send(
                &root_key,
                independent,
                network,
                &dest,
                amount,
                fee_rate_sat_per_kw,
                change_index,
                &view,
                &pending,
                &marks,
            )
            .await
            .map_err(|e| JsValue::from_str(&e.to_string()))?;

            // Own-send immediate view: reserve the spent inputs so spendable
            // drops now (before confirmation); reconciled when Tier-2 sees it.
            // Written to the dedicated pending key (decoupled from the synced
            // view, so a concurrent sync can't clobber it).
            {
                let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&root_key);   // v256
                let delta = -((result.amount_sats as i64) + (result.fee_sats as i64));
                if let Err(e) = lij_core::tier2_wallet::record_pending(
                    storage.as_ref(),
                    lij_core::tier2_wallet::PendingTx {
                        txid: result.txid.clone(),
                        spent_outpoints: result.spent_outpoints.clone(),
                        delta_sats: delta,
                        direction: lij_core::tier2_wallet::TxDirection::Sent,
                        kind: lij_core::tier2_wallet::TxKind::Onchain,
                        created_at_ms: lij_core::tier2_wallet::now_ms(),
                        change_outpoint: result.change_outpoint.clone(),
                        change_value_sats: result.change_sats,
                        change_index: result.change_index,
                        broadcast_seen: false,
                        // Build #4: sends rebuild from v166 metadata; byte
                        // persistence for sends is staged separately.
                        raw_tx_hex: None,
                        dest_addr: Some(dest.clone()),
                        dest_sats: Some(amount),
                        fee_sats: Some(result.fee_sats),
                        fee_rate_sat_per_kw: Some(fee_rate_sat_per_kw),
                        dests: Vec::new(),
                    },
                ) {
                    log::error!("record pending on-chain send failed: {e}");
                }
                t2_note_send(storage.as_ref(), &result.txid, &result.raw_hex, Some(dest.as_str()), &[]);   // v298
            }

            let json = result
                .to_json()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v281 (S50, coin control — Max): send everything sendable to `dest` in one output
    /// (every unfrozen, unreserved coin; amount = total − the one-output fee; no change).
    /// The page's Max calls this instead of guessing an amount for send_onchain.
    #[wasm_bindgen]
    pub fn send_onchain_all(&self, dest: &str, fee_rate_sat_per_kw: u32) -> js_sys::Promise {
        let inner = self.inner.clone();
        let dest = dest.to_string();
        timed_promise("send_onchain_all", async move {
            let (root_key, independent, network) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            let (view, pending, marks) = {
                let storage = t2_storage(&root_key);
                let view = lij_core::tier2_wallet::load_view(storage.as_ref())
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
                let marks = lij_core::tier2_wallet::load_marks(storage.as_ref())
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                (view, pending, marks)
            };
            let change_index = lij_core::tier2_wallet::next_change_index_marked(&view, &pending, &marks);   // v326 (Mix step 8): past every change index a pool was given
            let result = lij_core::onchain_send::build_and_send_all(
                &root_key,
                independent,
                network,
                &dest,
                fee_rate_sat_per_kw,
                change_index,
                &view,
                &pending,
                &marks,
            )
            .await
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
            // The same immediate-view record as send_onchain: reserve the inputs now.
            {
                let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&root_key);
                let delta = -((result.amount_sats as i64) + (result.fee_sats as i64));
                if let Err(e) = lij_core::tier2_wallet::record_pending(
                    storage.as_ref(),
                    lij_core::tier2_wallet::PendingTx {
                        txid: result.txid.clone(),
                        spent_outpoints: result.spent_outpoints.clone(),
                        delta_sats: delta,
                        direction: lij_core::tier2_wallet::TxDirection::Sent,
                        kind: lij_core::tier2_wallet::TxKind::Onchain,
                        created_at_ms: lij_core::tier2_wallet::now_ms(),
                        change_outpoint: None,
                        change_value_sats: 0,
                        change_index: result.change_index,
                        broadcast_seen: false,
                        raw_tx_hex: None,
                        dest_addr: Some(dest.clone()),
                        dest_sats: Some(result.amount_sats),
                        fee_sats: Some(result.fee_sats),
                        fee_rate_sat_per_kw: Some(fee_rate_sat_per_kw),
                        dests: Vec::new(),
                    },
                ) {
                    log::error!("record pending on-chain send-all failed: {e}");
                }
                t2_note_send(storage.as_ref(), &result.txid, &result.raw_hex, Some(dest.as_str()), &[]);   // v298
            }
            let json = result
                .to_json()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v282 (S50, coin control cut 3 — chosen coins): a send from EXACTLY the coins the user
    /// chose. `req` is JSON {"dest", "fee_rate_sat_per_kw", "inputs": [{"txid","vout"}, …],
    /// and either "amount_sats" (change to m/84) or "all": true (everything in those coins,
    /// one output)}. A frozen or unknown coin, or coins that do not cover amount + fee, is an
    /// error in plain words — nothing is spent. Returns SendResult JSON like send_onchain.
    #[wasm_bindgen]
    pub fn send_onchain_with(&self, req: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let req = req.to_string();
        timed_promise("send_onchain_with", async move {
            #[derive(serde::Deserialize)]
            struct Pin { txid: String, vout: u32 }
            #[derive(serde::Deserialize)]
            struct Req { dest: String, fee_rate_sat_per_kw: u32, #[serde(default)] amount_sats: Option<f64>, #[serde(default)] all: bool, #[serde(default)] inputs: Vec<Pin> }
            let r: Req = serde_json::from_str(&req).map_err(|e| JsValue::from_str(&format!("send_onchain_with: bad request: {e}")))?;
            let pins: Vec<(String, u32)> = r.inputs.iter().map(|p| (p.txid.to_ascii_lowercase(), p.vout)).collect();
            if pins.is_empty() {
                return Err(JsValue::from_str("send_onchain_with: no coins chosen"));
            }
            let (root_key, independent, network) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            let (view, pending, marks) = {
                let storage = t2_storage(&root_key);
                let view = lij_core::tier2_wallet::load_view(storage.as_ref())
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
                let marks = lij_core::tier2_wallet::load_marks(storage.as_ref())
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                (view, pending, marks)
            };
            let change_index = lij_core::tier2_wallet::next_change_index_marked(&view, &pending, &marks);   // v326 (Mix step 8): past every change index a pool was given
            let result = if r.all {
                lij_core::onchain_send::build_and_send_all_pinned(&root_key, independent, network, &r.dest, r.fee_rate_sat_per_kw, change_index, &view, &pending, &marks, &pins).await
            } else {
                let amount = match r.amount_sats { Some(a) if a.is_finite() && a >= 1.0 => a as u64, _ => return Err(JsValue::from_str("amount must be a positive whole number of sats")) };
                lij_core::onchain_send::build_and_send_pinned(&root_key, independent, network, &r.dest, amount, r.fee_rate_sat_per_kw, change_index, &view, &pending, &marks, Some(&pins)).await
            }
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
            {
                let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&root_key);
                let delta = -((result.amount_sats as i64) + (result.fee_sats as i64));
                if let Err(e) = lij_core::tier2_wallet::record_pending(
                    storage.as_ref(),
                    lij_core::tier2_wallet::PendingTx {
                        txid: result.txid.clone(),
                        spent_outpoints: result.spent_outpoints.clone(),
                        delta_sats: delta,
                        direction: lij_core::tier2_wallet::TxDirection::Sent,
                        kind: lij_core::tier2_wallet::TxKind::Onchain,
                        created_at_ms: lij_core::tier2_wallet::now_ms(),
                        change_outpoint: result.change_outpoint.clone(),
                        change_value_sats: result.change_sats,
                        change_index: result.change_index,
                        broadcast_seen: false,
                        raw_tx_hex: None,
                        dest_addr: Some(r.dest.clone()),
                        dest_sats: Some(result.amount_sats),
                        fee_sats: Some(result.fee_sats),
                        fee_rate_sat_per_kw: Some(r.fee_rate_sat_per_kw),
                        dests: Vec::new(),
                    },
                ) {
                    log::error!("record pending on-chain chosen-coin send failed: {e}");
                }
                t2_note_send(storage.as_ref(), &result.txid, &result.raw_hex, Some(r.dest.as_str()), &[]);   // v298
            }
            let json = result
                .to_json()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v305 (S54, DP 2026-10-02 13:50 "Go ahead" — SEVERAL RECIPIENTS IN ONE SEND): `req` is JSON {"recipients":
    /// [{"dest","amount_sats"?}], "fee_rate_sat_per_kw", "inputs"?: [{"txid","vout"}]} — a missing amount on the LAST
    /// recipient = everything left after the others and the fee (Max); chosen coins = exactly those. One transaction:
    /// the recipients in order (vout 0 …), then the change. Returns SendResult JSON with "recipients" [{dest,
    /// amount_sats}]. The pending record carries every recipient so a fee bump rebuilds them all.
    #[wasm_bindgen]
    pub fn send_onchain_multi(&self, req: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let req = req.to_string();
        timed_promise("send_onchain_multi", async move {
            #[derive(serde::Deserialize)]
            struct Pin { txid: String, vout: u32 }
            #[derive(serde::Deserialize)]
            struct R { dest: String, #[serde(default)] amount_sats: Option<f64> }
            #[derive(serde::Deserialize)]
            struct Req { recipients: Vec<R>, fee_rate_sat_per_kw: u32, #[serde(default)] inputs: Option<Vec<Pin>> }
            let r: Req = serde_json::from_str(&req).map_err(|e| JsValue::from_str(&format!("send_onchain_multi: bad request: {e}")))?;
            let mut recipients = Vec::with_capacity(r.recipients.len());
            for (i, x) in r.recipients.iter().enumerate() {
                let amount = match x.amount_sats {
                    None => None,
                    Some(a) if a.is_finite() && a >= 1.0 && a.fract() == 0.0 => Some(a as u64),
                    Some(_) => return Err(JsValue::from_str(&format!("recipient {}: the amount must be a positive whole number of sats", i + 1))),
                };
                recipients.push(lij_core::onchain_send::Recipient { dest: x.dest.trim().to_string(), amount_sats: amount });
            }
            let pins: Option<Vec<(String, u32)>> = r.inputs.map(|v| v.into_iter().map(|p| (p.txid.to_ascii_lowercase(), p.vout)).collect());
            if matches!(pins.as_ref(), Some(p) if p.is_empty()) {
                return Err(JsValue::from_str("send_onchain_multi: no coins chosen"));
            }
            let (root_key, independent, network) = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            let (view, pending, marks) = {
                let storage = t2_storage(&root_key);
                let view = lij_core::tier2_wallet::load_view(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
                let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
                let marks = lij_core::tier2_wallet::load_marks(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
                (view, pending, marks)
            };
            let change_index = lij_core::tier2_wallet::next_change_index_marked(&view, &pending, &marks);   // v326 (Mix step 8): past every change index a pool was given
            let result = lij_core::onchain_send::build_and_send_multi(&root_key, independent, network, &recipients, r.fee_rate_sat_per_kw, change_index, &view, &pending, &marks, pins.as_deref())
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            {
                let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&root_key);
                let first = result.recipients.first().cloned();
                if let Err(e) = lij_core::tier2_wallet::record_pending(
                    storage.as_ref(),
                    lij_core::tier2_wallet::PendingTx {
                        txid: result.txid.clone(),
                        spent_outpoints: result.spent_outpoints.clone(),
                        delta_sats: -((result.amount_sats as i64) + (result.fee_sats as i64)),
                        direction: lij_core::tier2_wallet::TxDirection::Sent,
                        kind: lij_core::tier2_wallet::TxKind::Onchain,
                        created_at_ms: lij_core::tier2_wallet::now_ms(),
                        change_outpoint: result.change_outpoint.clone(),
                        change_value_sats: result.change_sats,
                        change_index: result.change_index,
                        broadcast_seen: false,
                        raw_tx_hex: None,
                        dest_addr: first.as_ref().map(|f| f.dest.clone()),
                        dest_sats: first.as_ref().map(|f| f.amount_sats),
                        fee_sats: Some(result.fee_sats),
                        fee_rate_sat_per_kw: Some(r.fee_rate_sat_per_kw),
                        dests: if result.recipients.len() > 1 { result.recipients.iter().map(|p| (p.dest.clone(), p.amount_sats)).collect() } else { Vec::new() },
                    },
                ) {
                    log::error!("record pending on-chain send to several failed: {e}");
                }
                // v298: kept whole; the first sp1 recipient (if any) noted for the drill-down
                let sp1 = result.recipients.iter().map(|p| p.dest.clone()).find(|d| { let l = d.to_ascii_lowercase(); l.starts_with("sp1") || l.starts_with("tsp1") });
                let all: Vec<(String, u64)> = result.recipients.iter().map(|p| (p.dest.clone(), p.amount_sats)).collect();   // v306
                t2_note_send(storage.as_ref(), &result.txid, &result.raw_hex, sp1.as_deref(), &all);
            }
            let json = result.to_json().map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v305: the quote for send_onchain_multi — the SAME plan the builder makes (no keys, no network): {"amounts" (the
    /// last = its Max when its amount is missing), "total_sats", "fee_sats", "change_sats", "inputs", "spend",
    /// "sat_per_vb", "problem" (the builder's refusal in plain words, else null)}. `req` as send_onchain_multi's.
    #[wasm_bindgen]
    pub fn onchain_multi_quote(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Pin { txid: String, vout: u32 }
        #[derive(serde::Deserialize)]
        struct R { dest: String, #[serde(default)] amount_sats: Option<f64> }
        #[derive(serde::Deserialize)]
        struct Req { recipients: Vec<R>, fee_rate_sat_per_kw: u32, #[serde(default)] inputs: Option<Vec<Pin>> }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("onchain_multi_quote: bad request: {e}")))?;
        let recipients: Vec<lij_core::onchain_send::Recipient> = r.recipients.iter().map(|x| lij_core::onchain_send::Recipient {
            dest: x.dest.trim().to_string(),
            amount_sats: x.amount_sats.filter(|a| a.is_finite() && *a >= 0.0).map(|a| a as u64),
        }).collect();
        let pins: Option<Vec<(String, u32)>> = r.inputs.map(|v| v.into_iter().map(|p| (p.txid.to_ascii_lowercase(), p.vout)).collect());
        let (root_key, _independent, network) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let view = lij_core::tier2_wallet::load_view(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
        let marks = lij_core::tier2_wallet::load_marks(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::onchain_send::multi_quote(&recipients, network, r.fee_rate_sat_per_kw, &view, &pending, &marks, pins.as_deref())
            .to_json()
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v282 (S50, coin control cut 3): the picker's quote. `req` is JSON {"dest", "fee_rate_sat_per_kw",
    /// "inputs"?: [{"txid","vout"}], "amount_sats"?, "fill"?: bool} → CoinQuote JSON (chosen, chosen_sats,
    /// max_sats, need_sats, covered, short_sats, fill [...], fill_covers, sendable_sats, frozen_sats,
    /// problem). Storage only, no network.
    #[wasm_bindgen]
    pub fn onchain_quote(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Pin { txid: String, vout: u32 }
        #[derive(serde::Deserialize)]
        struct Req { #[serde(default)] dest: String, fee_rate_sat_per_kw: u32, #[serde(default)] inputs: Option<Vec<Pin>>, #[serde(default)] amount_sats: Option<f64>, #[serde(default)] fill: bool }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("onchain_quote: bad request: {e}")))?;
        let pins: Option<Vec<(String, u32)>> = r.inputs.map(|v| v.into_iter().map(|p| (p.txid.to_ascii_lowercase(), p.vout)).collect());
        let amount = r.amount_sats.filter(|a| a.is_finite() && *a >= 1.0).map(|a| a as u64);
        let (root_key, _independent, network) = {
            let wallet = self
                .inner
                .lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        let view = lij_core::tier2_wallet::load_view(storage.as_ref())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
        let marks = lij_core::tier2_wallet::load_marks(storage.as_ref())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::onchain_send::coin_quote(&r.dest, network, r.fee_rate_sat_per_kw, &view, &pending, &marks, pins.as_deref(), amount, r.fill)
            .to_json()
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v281 (S50, coin control): the exact Max at this fee rate — what a one-output send
    /// of every sendable coin delivers, from the builder's own candidate set and fee
    /// arithmetic (MaxQuote JSON: max_sats, fee_sats, inputs, total_sats, frozen_sats,
    /// frozen_count, sat_per_vb). `dest` may be empty while the user is still typing.
    /// Storage only, no network.
    #[wasm_bindgen]
    pub fn onchain_max(&self, dest: &str, fee_rate_sat_per_kw: u32) -> Result<String, JsValue> {
        let (root_key, _independent, network) = {
            let wallet = self
                .inner
                .lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        let view = lij_core::tier2_wallet::load_view(storage.as_ref())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
        let marks = lij_core::tier2_wallet::load_marks(storage.as_ref())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::onchain_send::max_sendable(dest, network, fee_rate_sat_per_kw, &view, &pending, &marks)
            .to_json()
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v281 (S50, coin control): mark one coin. `req` is JSON {"txid","vout", "frozen"?:
    /// bool, "note"?: string} — a field left out is left alone; a note is cleaned and
    /// capped at 120 code points in the engine. Answers the coin's mark as stored (JSON
    /// {"txid","vout","frozen","note","ts_ms"}) plus "frozen_count". Written to the
    /// marks store (its own encrypted key — a sync in flight cannot clobber it).
    #[wasm_bindgen]
    pub fn coin_mark(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { txid: String, vout: u32, frozen: Option<bool>, note: Option<String> }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("coin_mark: bad request: {e}")))?;
        if r.txid.len() != 64 || !r.txid.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(JsValue::from_str("coin_mark: txid must be 64 hex characters"));
        }
        let (root_key, _independent, _network) = {
            let wallet = self
                .inner
                .lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        let mut marks = lij_core::tier2_wallet::load_marks(storage.as_ref())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let now = lij_core::tier2_wallet::now_ms();
        if let Some(f) = r.frozen {
            marks.set_frozen(&r.txid, r.vout, f, now);
        }
        if let Some(n) = r.note.as_deref() {
            marks.set_note(&r.txid, r.vout, n, now);
        }
        lij_core::tier2_wallet::save_marks(storage.as_ref(), &marks)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let m = marks.get(&r.txid, r.vout).cloned().unwrap_or_default();
        log::info!("[coin] mark {}:{} frozen={} note={}ch", &r.txid[..12], r.vout, m.frozen, m.note.chars().count());
        let out = serde_json::json!({
            "txid": r.txid.to_ascii_lowercase(),
            "vout": r.vout,
            "frozen": m.frozen,
            "note": m.note,
            "ts_ms": m.ts_ms,
            "frozen_count": marks.frozen_count(),
        });
        Ok(out.to_string())
    }

    // ── v323 (S58, Mix step 7 — tatara-rollout-r3 step 7; spec v0.10 §5, §8, §9, §13): the wallet's side of a Mix. The
    // engine room only: the page drives an attempt in step 8. Every call below works on the sealed store (t2_storage). ──

    /// The Tatara key's public half (33 bytes, hex) — what Mix on registers with the provider (door 1). From the 12 words
    /// on a path of its own (DP 23:21), never stored. Answers JSON {"tatara_pk", "join_message"} for `ts` (seconds): the
    /// page has the node key sign join_message (sign_message) and sends both.
    #[wasm_bindgen]
    pub fn mix_tatara_pub(&self, ts: u64) -> Result<String, JsValue> {
        let (root_key, _independent, _network) = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let pk = lij_core::tatara::client::tatara_pk(&root_key.tatara_key()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let pk_hex = hex::encode(pk);
        Ok(serde_json::json!({ "tatara_pk": pk_hex, "join_message": lij_core::tatara::client::ring_join_message(&pk_hex, ts) }).to_string())
    }

    /// A new attempt's payout and change, handed out and marked together. `choice` is JSON {"to":"this_wallet"} or
    /// {"to":"outside","address":"bc1p…"} (another wallet's taproot address — the room DP asked for; the screen comes
    /// later). Answers {"payout_address","payout_spk_hex","payout_index","change_index","change_spk_hex"} or a refusal
    /// in plain words.
    #[wasm_bindgen]
    pub fn mix_hand_out(&self, choice: &str) -> Result<String, JsValue> {
        let c: lij_core::tatara::wallet::PayoutChoice = serde_json::from_str(choice).map_err(|e| JsValue::from_str(&format!("mix_hand_out: bad request: {e}")))?;
        let (root_key, _independent, _network) = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        let h = lij_core::tatara::store::hand_out(storage.as_ref(), &root_key, &c).map_err(|e| JsValue::from_str(&e.to_string()))?;
        log::info!("[mix] handed out payout {} and change {}", h.payout_index.map(|i| format!("m/86 #{i}")).unwrap_or_else(|| "to another wallet".into()), h.change_index);
        serde_json::to_string(&h).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Hold coins for a Mix, or free them. `req` JSON {"coins":[["txid",vout],…],"hold":true|false}. Freeing leaves a coin
    /// an unsettled attempt record names held (only its settlement frees it). Answers {"held","freed"}.
    #[wasm_bindgen]
    pub fn mix_hold(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { coins: Vec<(String, u32)>, hold: bool }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("mix_hold: bad request: {e}")))?;
        if r.coins.iter().any(|(t, _)| t.len() != 64 || !t.chars().all(|c| c.is_ascii_hexdigit())) {
            return Err(JsValue::from_str("mix_hold: each txid must be 64 hex characters"));
        }
        let (root_key, _independent, _network) = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        let (held, freed) = if r.hold {
            lij_core::tatara::store::lock(storage.as_ref(), &r.coins, lij_core::tier2_wallet::now_ms()).map_err(|e| JsValue::from_str(&e.to_string()))?;
            (r.coins.len(), 0)
        } else {
            (0, lij_core::tatara::store::unlock(storage.as_ref(), &r.coins).map_err(|e| JsValue::from_str(&e.to_string()))?.len())
        };
        log::info!("[mix] hold: {held} held, {freed} freed");
        Ok(serde_json::json!({ "held": held, "freed": freed }).to_string())
    }

    /// Wipe an attempt record and free its coins — at once for an attempt that ended before this phone's coin
    /// signature (§9 rule 3). Marks the backup dirty (a record wiped is an upload trigger); the page pushes a clean kit
    /// twice when this answers true.
    #[wasm_bindgen]
    pub fn mix_record_wipe(&self, id: &str) -> Result<bool, JsValue> {
        let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        let (root_key, _independent, _network) = wallet.onchain_handles();
        let storage = t2_storage(&root_key);
        let gone = lij_core::tatara::store::record_wipe(storage.as_ref(), id).map_err(|e| JsValue::from_str(&e.to_string()))?;
        if gone {
            wallet.node().backup_dirty_handle().store(true, std::sync::atomic::Ordering::Relaxed);
            log::info!("[mix] record wiped (ended before the coin signature)");
        }
        Ok(gone)
    }

    /// How many attempt records this phone keeps (0 = the settle pass has nothing to do).
    #[wasm_bindgen]
    pub fn mix_records_count(&self) -> Result<u32, JsValue> {
        let (root_key, _independent, _network) = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        Ok(lij_core::tatara::records::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?.len() as u32)
    }

    /// At start and after a restore (§9 rule 7): the holds become exactly the coins a seat on this phone
    /// (`seat_coins` JSON [["txid",vout],…]) or an unsettled record names. Answers {"freed","added"}.
    #[wasm_bindgen]
    pub fn mix_reconcile(&self, seat_coins: &str) -> Result<String, JsValue> {
        let coins: Vec<(String, u32)> = serde_json::from_str(seat_coins).map_err(|e| JsValue::from_str(&format!("mix_reconcile: bad request: {e}")))?;
        let (root_key, _independent, _network) = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        let (freed, added) = lij_core::tatara::store::reconcile(storage.as_ref(), &coins, lij_core::tier2_wallet::now_ms()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        if !freed.is_empty() || !added.is_empty() { log::info!("[mix] holds reconciled: {} freed, {} added", freed.len(), added.len()); }
        Ok(serde_json::json!({ "freed": freed.len(), "added": added.len() }).to_string())
    }

    /// The chain decides (§8 rule 6; §9 rule 4 — a restored record is watched, never resumed): every record is checked
    /// against the wallet's ledger — its exits SENT, in order, once its funding spent this phone's coin (again at most
    /// every 10 minutes until the payout is settled; "already known" is fine), WIPED once settled (its coins freed, the
    /// backup marked dirty), or watched. A payout to another wallet's address is not in this wallet's ledger: the depth
    /// of EVERY exit of that pool is asked of the chain servers, so the question does not single out the payout. Answers
    /// the report JSON {"send":[[id,[hex…]]…],"wiped":[[id,why]…],"watching","unreadable","sent":[[id,accepted,refused]…]};
    /// the page pushes a clean kit twice when "wiped" is not empty.
    #[wasm_bindgen]
    pub fn mix_settle(&self) -> js_sys::Promise {
        let (root_key, independent, dirty) = match self.inner.try_lock() {
            Ok(w) => { let (r, i, _n) = w.onchain_handles(); (r, i, w.node().backup_dirty_handle()) }
            Err(_) => return js_sys::Promise::reject(&JsValue::from_str("WALLET_BUSY")),
        };
        let inner = self.inner.clone();
        timed_promise("mix_settle", async move {
            let storage = t2_storage(&root_key);
            let recs = lij_core::tatara::records::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
            if recs.is_empty() {
                return Ok(JsValue::from_str(&serde_json::to_string(&lij_core::tatara::store::SettleReport::default()).unwrap_or_default()));
            }
            let first = lij_core::tatara::store::settle_pass(storage.as_ref(), &|_| None).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let mut wiped = first.wiped.clone();
            // another wallet's payout: ask the depth of every exit of its pool
            let outside: Vec<&lij_core::tatara::records::StoredRecord> = recs.iter()
                .filter(|r| r.payout_index.is_none() && first.send.iter().any(|(id, _)| *id == r.id))
                .collect();
            let report = if outside.is_empty() { first } else {
                let mut depths: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
                if let Ok(tip) = independent.fetch_tip_height().await {
                    for r in &outside {
                        for h in &r.exits_hex {
                            let Ok(tx) = bitcoin::consensus::encode::deserialize_hex::<bitcoin::Transaction>(h) else { continue };
                            let txid = tx.compute_txid().to_string();
                            if let Ok(t) = independent.fetch_tx(&txid).await {
                                if let (true, Some(bh)) = (t.confirmed, t.block_height) { depths.insert(txid, tip.saturating_sub(bh).saturating_add(1)); }
                            }
                        }
                    }
                }
                let second = lij_core::tatara::store::settle_pass(storage.as_ref(), &|t| depths.get(t).copied()).map_err(|e| JsValue::from_str(&e.to_string()))?;
                wiped.extend(second.wiped.clone());
                lij_core::tatara::store::SettleReport { wiped: wiped.clone(), ..second }
            };
            let now = js_sys::Date::now();
            let mut sent: Vec<(String, usize, usize)> = Vec::new();
            for (id, txs) in &report.send {
                let due = MIX_LAST_SEND.with(|m| m.borrow().get(id).map_or(true, |t| now - *t >= 600_000.0));
                if !due { continue; }
                MIX_LAST_SEND.with(|m| { m.borrow_mut().insert(id.clone(), now); });
                let (mut ok, mut no) = (0usize, 0usize);
                for h in txs {
                    let Ok(bytes) = hex::decode(h) else { no += 1; continue };
                    match independent.broadcast_raw_tx(&bytes).await {
                        Ok(()) => ok += 1,
                        Err(e) if e.to_string().to_ascii_lowercase().contains("already") => ok += 1,
                        Err(e) => { no += 1; log::warn!("[mix] an exit was refused: {e}"); }
                    }
                }
                log::info!("[mix] exits sent for a funded pool: {ok} accepted, {no} refused");
                sent.push((id.clone(), ok, no));
            }
            if !report.wiped.is_empty() {
                dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                for (id, why) in &report.wiped {
                    log::info!("[mix] record wiped — {why}");
                    // Phase 1b (§6.3.4): a channel record whose coin went elsewhere — the pool's funding can never reach
                    // the chain, so the channel it would have funded is dropped (closed without broadcasting)
                    if why.contains("went elsewhere") {
                        if let Some(cid) = recs.iter().find(|r| r.id == *id).and_then(|r| r.channel_id()) {
                            match inner.lock().map_err(|e| format!("Lock error: {e}")).and_then(|w| w.node().drop_pool_channel_by_id(&cid, "the pool's coin went elsewhere, 6 blocks deep").map_err(|e| e.to_string())) {
                                Ok(true) => log::info!("[mix] the pool channel {cid} dropped with its record"),
                                Ok(false) => log::info!("[mix] the pool channel {cid} is not a channel to drop (open, or gone)"),
                                Err(e) => log::warn!("[mix] the pool channel {cid} could not be dropped: {e}"),
                            }
                        }
                    }
                }
            }
            let mut out = serde_json::to_value(&report).map_err(|e| JsValue::from_str(&e.to_string()))?;
            if let Some(o) = out.as_object_mut() { o.insert("sent".into(), serde_json::json!(sent)); }
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// v323 (§13): what an open WOULD spend — `req` JSON {"channel_sats","fee_rate_sat_per_vb","inputs"?:[{"txid","vout"}]}
    /// — answers {"inputs","fee_sats","mixed_inputs","links_mixed"} (the sheet's mixed-coin warning: links_mixed) or
    /// {"problem"} in plain words. The open's own pick.
    #[wasm_bindgen]
    pub fn lsp_channel_open_pick(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Pin { txid: String, vout: u32 }
        #[derive(serde::Deserialize)]
        struct Req { channel_sats: u64, fee_rate_sat_per_vb: f64, #[serde(default)] inputs: Option<Vec<Pin>> }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("lsp_channel_open_pick: bad request: {e}")))?;
        let pins: Option<Vec<(String, u32)>> = r.inputs.map(|v| v.into_iter().map(|p| (p.txid.to_ascii_lowercase(), p.vout)).collect());
        let (root_key, _independent, _network) = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        let rate = ((r.fee_rate_sat_per_vb * 250.0).round() as u32).max(250);
        match lij_core::channel_open::funding_pick_quote(storage.as_ref(), r.channel_sats, rate, pins.as_deref()) {
            Ok(q) => serde_json::to_string(&q).map_err(|e| JsValue::from_str(&e.to_string())),
            Err(e) => Ok(serde_json::json!({ "problem": e.to_string() }).to_string()),
        }
    }

    // ── step 8 (S58, DP 2026-10-13 00:33 "Go ahead with Step 8"): the Mix's seats and attempts, for the page. The logic
    // is lij-core's (tatara::store, tatara::phone — tested natively as whole pools of 3 and 6 and three wallets from Join
    // to settlement); these only carry JSON. ──

    /// Join: a seat on the provider's waiting list. `req` JSON {"provider_pk","endpoint","size","coins":[["txid",vout]…],
    /// "payout":{"to":"this_wallet"}|{"to":"outside","address"},"rate_at_join","ts"}. The seat's key is fresh; the coins
    /// are held from now. Answers {"seat_pk","body"} — POST body to the provider's /tatara/seat, signed by the node key.
    #[wasm_bindgen]
    pub fn mix_seat_new(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { #[serde(default)] provider_pk: String, endpoint: String, size: u64, coins: Vec<(String, u32)>, payout: lij_core::tatara::wallet::PayoutChoice, rate_at_join: u64, ts: u64, #[serde(default)] route: Option<String>, #[serde(default)] public: bool, #[serde(default)] public_ok: bool }   // v336: `public` + `endpoint` the relay · v343: `public_ok` — a provider's seat may take a room the provider hosts
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("mix_seat_new: bad request: {e}")))?;
        // Phase 1b: the route — "chain" (the payout on-chain) or "channel" (the payout this wallet's channel's funding)
        // v335 (S59, DP 16:19 — the close pools were stepped back; a closed channel's coin sits in the on-chain pools): the
        // route is "chain" or "channel"; v334's "close" word is gone with adapter 0.105.1 (which answers it 400)
        let route = match r.route.as_deref().unwrap_or("chain") { "chain" => "chain", "channel" => "channel", other => return Err(JsValue::from_str(&format!("mix_seat_new: no such route: {other}"))) }.to_string();
        let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        let (root_key, _independent, _network) = wallet.onchain_handles();
        let storage = t2_storage(&root_key);
        let seat = lij_core::tatara::store::Seat {
            seat_id: String::new(), seat_secret_hex: String::new(), seat_pk: String::new(),
            provider_pk: r.provider_pk.to_ascii_lowercase(), endpoint: r.endpoint, size: r.size, route,
            coins: r.coins.into_iter().map(|(t, v)| (t.to_ascii_lowercase(), v)).collect(), coin_rows: vec![], payout: r.payout, rate_at_join: r.rate_at_join, since_ms: 0,
            public: r.public,   // v336   // v332: seat_new copies the rows
            public_ok: r.public_ok && !r.public,   // v343
        };
        let seat = lij_core::tatara::store::seat_new(storage.as_ref(), seat, &lij_core::tatara::store::fresh32(), lij_core::tier2_wallet::now_ms())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        if seat.public {
            // v336: no provider to ask — the seat stands on its own; the page watches the relay for a pool of its size
            log::info!("[mix] a public seat taken for {} sats on {} — its coin held", seat.size, seat.endpoint);
            return Ok(serde_json::json!({ "seat_pk": seat.seat_pk, "body": serde_json::Value::Null }).to_string());
        }
        let node_pk = wallet.node_pubkey().map_err(|e| JsValue::from_str(&e.to_string()))?;
        let body = lij_core::tatara::store::seat_request(&seat, &node_pk, r.ts, &|m| wallet.sign_message(m))
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        log::info!("[mix] seat taken for {} sats{} — its coin held", seat.size, if seat.route == "channel" { " (a channel pool)" } else { "" });
        Ok(serde_json::json!({ "seat_pk": seat.seat_pk, "body": body }).to_string())
    }

    /// The provider answered the seat request: its id.
    #[wasm_bindgen]
    pub fn mix_seat_confirm(&self, seat_pk: &str, seat_id: &str) -> Result<(), JsValue> {
        let storage = mix_storage(&self.inner)?;
        lij_core::tatara::store::seat_confirm(storage.as_ref(), seat_pk, seat_id).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Leave (or a refused or removed seat): the seat goes, its coins are freed (unless an unsettled record names one).
    #[wasm_bindgen]
    pub fn mix_seat_drop(&self, seat_pk: &str) -> Result<bool, JsValue> {
        let storage = mix_storage(&self.inner)?;
        let gone = lij_core::tatara::store::seat_drop(storage.as_ref(), seat_pk).map_err(|e| JsValue::from_str(&e.to_string()))?;
        if gone.is_some() { log::info!("[mix] seat left — its coin freed"); }
        Ok(gone.is_some())
    }

    /// This phone's seats, without their secrets: [{"seat_pk","seat_id","provider_pk","endpoint","size","route","coins",
    /// "payout","rate_at_join","since_ms"}…].
    #[wasm_bindgen]
    pub fn mix_seats(&self) -> Result<String, JsValue> {
        let storage = mix_storage(&self.inner)?;
        let all = lij_core::tatara::store::seats(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let v: Vec<serde_json::Value> = all.iter().map(|s| serde_json::json!({
            "seat_pk": s.seat_pk, "seat_id": s.seat_id, "provider_pk": s.provider_pk, "endpoint": s.endpoint, "size": s.size,
            "route": s.route, "coins": s.coins, "payout": s.payout, "rate_at_join": s.rate_at_join, "since_ms": s.since_ms,
        })).collect();
        Ok(serde_json::Value::Array(v).to_string())
    }

    /// A seat's request to its provider, signed by the seat key: `ask` JSON {"action": checkin|leave|pause|resume|open|
    /// report|announce|backup, "attempt_id"?, "outcome"?, "announcement"?, "funding_hex"?, "exits"?}. Answers the POST body.
    #[wasm_bindgen]
    pub fn mix_seat_body(&self, seat_pk: &str, ask: &str, ts: u64) -> Result<String, JsValue> {
        let a: lij_core::tatara::store::SeatAsk = serde_json::from_str(ask).map_err(|e| JsValue::from_str(&format!("mix_seat_body: bad request: {e}")))?;
        let storage = mix_storage(&self.inner)?;
        let seat = lij_core::tatara::store::seat_by_pk(storage.as_ref(), seat_pk).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let b = lij_core::tatara::store::seat_body(&seat, &a, ts).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(b.to_string())
    }

    /// A provider's notice {body, sig} for a seat, checked against the seat's provider's node key before anything in it
    /// is read. Answers the notice (JSON, "type" first) or an error.
    #[wasm_bindgen]
    pub fn mix_notice(&self, seat_pk: &str, body: &str, sig: &str) -> Result<String, JsValue> {
        let storage = mix_storage(&self.inner)?;
        let seat = lij_core::tatara::store::seat_by_pk(storage.as_ref(), seat_pk).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let n = lij_core::tatara::store::read_notice(&seat, body, sig).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&n).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// The creating phone ("create" notice): `start` JSON {"seat_pk","attempt_id","size","peers","relay","sizes",
    /// "max_fee_sat_vb","refused"?}, the pool's fee rate, and the other opened seats' keys (JSON array). Answers {"out",
    /// "announcement","relay_filter","pool_pk"} — the page hands the announcement to the provider (announce), then joins
    /// the relay with the token.
    #[wasm_bindgen]
    pub fn mix_attempt_create(&self, start: &str, fee_rate_sat_vb: u32, seat_pks: &str) -> Result<String, JsValue> {
        let st: lij_core::tatara::store::AttemptStart = serde_json::from_str(start).map_err(|e| JsValue::from_str(&format!("mix_attempt_create: bad request: {e}")))?;
        let others: Vec<String> = serde_json::from_str(seat_pks).map_err(|e| JsValue::from_str(&format!("mix_attempt_create: bad seat keys: {e}")))?;
        let (root_key, storage, dirty) = mix_handles(&self.inner)?;
        let now = mix_now();
        mix_seat_claim(&st.attempt_id, &st.seat_pk)?;   // v340
        let (_seat, c, note) = lij_core::tatara::store::attempt_common(storage.as_ref(), &root_key, &st, now).map_err(|e| JsValue::from_str(&e.to_string()))?;   // v332: the ledger note
        let (mut phone, ann, out) = lij_core::tatara::phone::Phone::create(c, fee_rate_sat_vb as u64, &others).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let (out, d) = lij_core::tatara::store::after(storage.as_ref(), &mut phone, out, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
        if d { dirty.store(true, std::sync::atomic::Ordering::Relaxed); }
        let filter = phone.relay_filter();
        let pool_pk = phone.pool_pk().to_string();
        MIX_PHONES.with(|m| { m.borrow_mut().insert(st.attempt_id.clone(), phone); });
        log::info!("[mix] pool created for attempt {}", &st.attempt_id[..8.min(st.attempt_id.len())]);
        Ok(serde_json::json!({ "out": out, "announcement": ann, "relay_filter": filter, "pool_pk": pool_pk, "note": note }).to_string())
    }

    /// A joining phone ("announcement" notice): `start` as for create, and the announcement. Answers {"out",
    /// "relay_filter","pool_pk"} — or the refusal in plain words (a pool not the provider's, fees above the limit…).
    #[wasm_bindgen]
    pub fn mix_attempt_join(&self, start: &str, announcement: &str) -> Result<String, JsValue> {
        let st: lij_core::tatara::store::AttemptStart = serde_json::from_str(start).map_err(|e| JsValue::from_str(&format!("mix_attempt_join: bad request: {e}")))?;
        let (root_key, storage, dirty) = mix_handles(&self.inner)?;
        let now = mix_now();
        mix_seat_claim(&st.attempt_id, &st.seat_pk)?;   // v340
        if let Ok(ev) = serde_json::from_str::<lij_core::nwc::Event>(announcement) { if let Ok(pe) = serde_json::from_str::<serde_json::Value>(&ev.content) { if let Some(id) = pe.get("id").and_then(|x| x.as_str()) { mix_refuse_known_pool(storage.as_ref(), id)?; } } }   // v340 (finding 3)
        let (seat, c, note) = lij_core::tatara::store::attempt_common(storage.as_ref(), &root_key, &st, now).map_err(|e| JsValue::from_str(&e.to_string()))?;   // v332: the ledger note
        let sk = lij_core::tatara::store::seat_secret(&seat).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let (mut phone, out) = lij_core::tatara::phone::Phone::join(c, announcement, &sk).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let (out, d) = lij_core::tatara::store::after(storage.as_ref(), &mut phone, out, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
        if d { dirty.store(true, std::sync::atomic::Ordering::Relaxed); }
        let filter = phone.relay_filter();
        let pool_pk = phone.pool_pk().to_string();
        MIX_PHONES.with(|m| { m.borrow_mut().insert(st.attempt_id.clone(), phone); });
        log::info!("[mix] joined the pool of attempt {}", &st.attempt_id[..8.min(st.attempt_id.len())]);
        Ok(serde_json::json!({ "out": out, "relay_filter": filter, "pool_pk": pool_pk, "note": note }).to_string())
    }

    /// v336 (Phase 2a): a public seat joins a pool the page found on its relay (a signed kind-2022 event: the public
    /// Joinstr code's, or another LiJ's public pool). The engine checks the pool against the seat before anything is
    /// sent (its size, the fee limit, the network, its timeout; a provider's pool is refused — that goes through the
    /// provider), then answers {"out" (the join request to post), "relay_filter" (the join's own key: subscribe to it),
    /// "attempt_id", "pool_id", "pool_pk", "note"}. The credentials then come through mix_public_event.
    #[wasm_bindgen]
    pub fn mix_public_join(&self, seat_pk: &str, relay: &str, pool_event: &str) -> Result<String, JsValue> {   // v344: the hosted room's join carries nothing — the join key is named to the provider at `open` (v342's token withdrawn, review 2b #4/#5)
        let (root_key, storage, _dirty) = mix_handles(&self.inner)?;
        let now = mix_now();
        let seat = lij_core::tatara::store::seat_by_pk(storage.as_ref(), seat_pk).map_err(|e| JsValue::from_str(&e.to_string()))?;
        // v337 (DP 21:39, the combined list): any on-chain seat may take a public room — a provider's seat included;
        // `relay` is the public relay the page found the room on (a public seat's own endpoint when it is one)
        let relay = if seat.public { seat.endpoint.clone() } else { relay.trim().to_string() };
        let pe = lij_core::tatara::phone::public_pool_summary(pool_event).map_err(|e| JsValue::from_str(&format!("mix_public_join: {e:#}")))?;
        let st = lij_core::tatara::store::public_start(&seat, &relay, &pe.id, pe.peers).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let attempt_id = st.attempt_id.clone();
        let busy = MIX_JOINS.with(|m| m.borrow().contains_key(&attempt_id)) || MIX_PHONES.with(|m| m.borrow().contains_key(&attempt_id));
        if busy { return Err(JsValue::from_str("mix_public_join: this pool is already being joined")); }
        mix_refuse_known_pool(storage.as_ref(), &pe.id)?;   // v340 (finding 3)
        // v344 (review 2b #1): the seat is claimed only once the join is built — a refused announcement (a stranger's
        // room of the wrong shape) used to leave the claim behind and lock the seat out of every later pool on this page
        let (_seat, c, note) = lij_core::tatara::store::attempt_common(storage.as_ref(), &root_key, &st, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let (join, out) = lij_core::tatara::phone::PublicJoin::new(c, pool_event).map_err(|e| JsValue::from_str(&format!("{e:#}")))?;
        mix_seat_claim(&attempt_id, &st.seat_pk)?;          // v340 (finding 6)
        let filter = join.relay_filter();
        let (pool_id, pool_pk) = (join.pool_id().to_string(), join.pool_pk().to_string());
        let join_pk = join.join_pk().to_string();
        MIX_JOINS.with(|m| { m.borrow_mut().insert(attempt_id.clone(), join); });
        log::info!("[mix] a public join request goes out for pool {}", &pool_id[..8.min(pool_id.len())]);
        Ok(serde_json::json!({ "out": out, "relay_filter": filter, "attempt_id": attempt_id, "pool_id": pool_id, "pool_pk": pool_pk, "join_pk": join_pk, "note": note }).to_string())   // v344: `join_pk` — named to the provider at `open` for a hosted room
    }

    /// v345: the join sent again (a fresh event from the same key) while it waits — every 20 s or so within the 90 s.
    /// Answers {"out"} to post, or an error when the join is gone or was sent enough.
    #[wasm_bindgen]
    pub fn mix_public_join_again(&self, attempt_id: &str) -> Result<String, JsValue> {
        let now = mix_now();
        let out = MIX_JOINS.with(|m| { let mut m = m.borrow_mut(); match m.get_mut(attempt_id) { Some(j) => j.again(now).map_err(|e| JsValue::from_str(&format!("{e:#}"))), None => Err(JsValue::from_str("no such public join on this page")) } })?;
        Ok(serde_json::json!({ "out": out }).to_string())
    }

    /// v344 (review 2b #1): would this seat take this room? The full check a join runs (the announcement's signature and
    /// options, the size, the fee against the seat's limit, the route, the network) with no side effect — the page lists
    /// and auto-joins only rooms that pass, so a stranger's odd-shaped announcement never costs a seat anything.
    #[wasm_bindgen]
    pub fn mix_public_fits(&self, seat_pk: &str, relay: &str, pool_event: &str) -> Result<String, JsValue> {
        let (root_key, storage, _dirty) = mix_handles(&self.inner)?;
        let now = mix_now();
        let seat = lij_core::tatara::store::seat_by_pk(storage.as_ref(), seat_pk).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let relay = if seat.public { seat.endpoint.clone() } else { relay.trim().to_string() };
        let verdict = (|| -> Result<(), String> {
            let pe = lij_core::tatara::phone::public_pool_summary(pool_event).map_err(|e| format!("{e:#}"))?;
            let st = lij_core::tatara::store::public_start(&seat, &relay, &pe.id, pe.peers).map_err(|e| e.to_string())?;
            if lij_core::tatara::store::record_exists(storage.as_ref(), &pe.id).map_err(|e| e.to_string())? { return Err("a pool this wallet already holds a record for".into()); }
            let (_seat, c, _note) = lij_core::tatara::store::attempt_common(storage.as_ref(), &root_key, &st, now).map_err(|e| e.to_string())?;
            lij_core::tatara::phone::public_pool_fits(&c, pool_event).map_err(|e| format!("{e:#}"))
        })();
        Ok(match verdict { Ok(()) => serde_json::json!({ "fits": true }), Err(why) => serde_json::json!({ "fits": false, "why": why }) }.to_string())
    }

    /// v336: what a pool announcement the page found on a public relay says (the engine's strict parse: a pool it would
    /// refuse is an error here, so the page lists only pools it can join) — {"id","pool_pk","peers","denomination",
    /// "fee_rate","timeout","network","lij"}.
    #[wasm_bindgen]
    pub fn mix_public_peek(&self, pool_event: &str) -> Result<String, JsValue> {
        let s = lij_core::tatara::phone::public_pool_summary(pool_event).map_err(|e| JsValue::from_str(&format!("{e:#}")))?;
        Ok(serde_json::to_string(&s).map_err(|e| JsValue::from_str(&e.to_string()))?)
    }

    /// v336: an event read under a public join's filter. Answers {"joined": bool, "rejected": bool, "out", and when
    /// joined "relay_filter" (the pool's — switch the subscription) and "pool_pk"}; once joined the attempt runs through
    /// mix_attempt_event / mix_attempt_tick as any other. A join that is neither is still waiting.
    #[wasm_bindgen]
    pub fn mix_public_event(&self, attempt_id: &str, event: &str) -> Result<String, JsValue> {
        let (_root_key, storage, dirty) = mix_handles(&self.inner)?;
        let now = mix_now();
        let join = MIX_JOINS.with(|m| m.borrow_mut().remove(attempt_id)).ok_or_else(|| JsValue::from_str("no such public join on this page"))?;
        match join.relay_event(event, now).map_err(|e| JsValue::from_str(&format!("{e:#}")))? {
            lij_core::tatara::phone::Joined::Waiting(j) => { let refused = j.was_refused(); MIX_JOINS.with(|m| { m.borrow_mut().insert(attempt_id.to_string(), j); }); Ok(serde_json::json!({ "joined": false, "rejected": false, "refused_heard": refused }).to_string()) }   // v344: a refusal is advisory — the join waits its 90 s (mix_public_timed_out then says "the pool said it is full")
            lij_core::tatara::phone::Joined::Rejected => { MIX_SEAT_OF.with(|m| { m.borrow_mut().remove(attempt_id); }); log::info!("[mix] the public pool refused the join"); Ok(serde_json::json!({ "joined": false, "rejected": true }).to_string()) }
            lij_core::tatara::phone::Joined::Phone(mut phone, out) => {
                let (out, d) = lij_core::tatara::store::after(storage.as_ref(), &mut phone, out, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
                if d { dirty.store(true, std::sync::atomic::Ordering::Relaxed); }
                let filter = phone.relay_filter();
                let pool_pk = phone.pool_pk().to_string();
                MIX_PHONES.with(|m| { m.borrow_mut().insert(attempt_id.to_string(), phone); });
                log::info!("[mix] joined the public pool of attempt {}", &attempt_id[..16.min(attempt_id.len())]);
                Ok(serde_json::json!({ "joined": true, "rejected": false, "out": out, "relay_filter": filter, "pool_pk": pool_pk }).to_string())
            }
        }
    }

    /// v339 (DP 2026-10-14 22:29): this phone leaves a running attempt on purpose — before its coin signature. The
    /// members are told at once (an abort), the attempt stops with nothing moved and nobody named; the record, if
    /// written, is wiped. Answers the Out JSON (its `stopped`). After the coin signature nothing happens.
    #[wasm_bindgen]
    pub fn mix_attempt_leave(&self, attempt_id: &str) -> Result<String, JsValue> {
        let (_root_key, storage, dirty) = mix_handles(&self.inner)?;
        mix_step(attempt_id, storage.as_ref(), &dirty, &self.inner, |p, now| p.leave(now))
    }

    /// v336: a public join's clock — answers the reason (and forgets the join) when it has waited too long or the pool's
    /// own time ran out; null while it may still be answered.
    #[wasm_bindgen]
    pub fn mix_public_timed_out(&self, attempt_id: &str) -> Result<JsValue, JsValue> {
        let now = mix_now();
        let why = MIX_JOINS.with(|m| m.borrow().get(attempt_id).and_then(|j| j.timed_out(now)));
        match why {
            Some(w) => { MIX_JOINS.with(|m| { m.borrow_mut().remove(attempt_id); }); MIX_SEAT_OF.with(|m| { m.borrow_mut().remove(attempt_id); }); Ok(JsValue::from_str(&w)) }
            None => Ok(JsValue::NULL),
        }
    }

    /// v336: a public seat creates a pool on its relay — `peers` people, `fee_rate_sat_vb` (within the seat's own fee
    /// limit). Answers {"out", "announcement" (post it on the relay as ["EVENT", e]), "relay_filter", "attempt_id",
    /// "pool_id", "pool_pk", "note"}; the phone answers the join requests itself through mix_attempt_event.
    #[wasm_bindgen]
    pub fn mix_public_create(&self, seat_pk: &str, relay: &str, fee_rate_sat_vb: u32, peers: u32) -> Result<String, JsValue> {
        let (root_key, storage, dirty) = mix_handles(&self.inner)?;
        let now = mix_now();
        let seat = lij_core::tatara::store::seat_by_pk(storage.as_ref(), seat_pk).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let relay = if seat.public { seat.endpoint.clone() } else { relay.trim().to_string() };   // v337: any on-chain seat
        if !(2..=12).contains(&peers) { return Err(JsValue::from_str("mix_public_create: a pool is 2 to 12 people")); }
        let pool_tag = hex::encode(&lij_core::tatara::store::fresh32()[..8]);
        let st = lij_core::tatara::store::public_start(&seat, &relay, &pool_tag, peers as usize).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let (_seat, c, note) = lij_core::tatara::store::attempt_common(storage.as_ref(), &root_key, &st, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let (mut phone, ann, out) = lij_core::tatara::phone::Phone::create_public(c, fee_rate_sat_vb as u64).map_err(|e| JsValue::from_str(&format!("{e:#}")))?;
        mix_seat_claim(&st.attempt_id, &st.seat_pk)?;   // v340 · v344: after the pool is built (review 2b #1)
        let (out, d) = lij_core::tatara::store::after(storage.as_ref(), &mut phone, out, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
        if d { dirty.store(true, std::sync::atomic::Ordering::Relaxed); }
        let filter = phone.relay_filter();
        let (pool_id, pool_pk) = (phone.record_id().to_string(), phone.pool_pk().to_string());
        let attempt_id = st.attempt_id.clone();
        MIX_PHONES.with(|m| { m.borrow_mut().insert(attempt_id.clone(), phone); });
        log::info!("[mix] a public pool created ({peers} people) for attempt {}", &attempt_id[..16.min(attempt_id.len())]);
        Ok(serde_json::json!({ "out": out, "announcement": ann, "relay_filter": filter, "attempt_id": attempt_id, "pool_id": pool_id, "pool_pk": pool_pk, "note": note }).to_string())
    }

    /// v336 (Phase 2a): a coin check with no provider — this wallet's own explorers (the independent quorum) answer
    /// for one coin the Out asked about: known and confirmed, the output as registered (value and script), unspent.
    /// No answer from the explorers = no answer (the attempt stops naming no one, as with a provider's silence).
    /// Answers the Out JSON after the result reaches the attempt.
    #[wasm_bindgen]
    pub fn mix_attempt_coin_quorum(&self, attempt_id: &str, ask: &str) -> js_sys::Promise {
        let a: lij_core::tatara::phone::CoinAsk = match serde_json::from_str(ask) { Ok(a) => a, Err(e) => return js_sys::Promise::reject(&JsValue::from_str(&format!("mix_attempt_coin_quorum: bad ask: {e}"))) };
        let independent = match self.inner.try_lock() {
            Ok(w) => w.onchain_handles().1,
            Err(_) => return js_sys::Promise::reject(&JsValue::from_str("WALLET_BUSY")),
        };
        let inner = self.inner.clone();
        let attempt_id = attempt_id.to_string();
        timed_promise("mix_attempt_coin_quorum", async move {
            let txid = a.txid.to_ascii_lowercase();
            // v341 (the security review's recommendation 1): two explorers must agree; one alone, or a split, is no answer
            let ok: Option<bool> = independent.coin_check_agreed(&txid, a.vout, a.amount_sat, &a.script_pubkey_hex).await;
            match ok {
                Some(false) => log::warn!("[mix] a member's coin failed the wallet's own coin check (two explorers agree)"),
                None => log::warn!("[mix] the coin check got no agreed answer from the explorers"),
                _ => {}
            }
            let (_root_key, storage, dirty) = mix_handles(&inner)?;
            let s = mix_step(&attempt_id, storage.as_ref(), &dirty, &inner, |p, now| p.coin_result(&a.txid, a.vout, ok, now))?;
            Ok(JsValue::from_str(&s))
        })
    }

    /// An event the page read from the pool's relay. Answers the Out JSON ({"relay","payout","checks","save"(null),
    /// "funding_signed","complete","stopped","phase"}).
    #[wasm_bindgen]
    pub fn mix_attempt_event(&self, attempt_id: &str, event: &str) -> Result<String, JsValue> {
        let (_root_key, storage, dirty) = mix_handles(&self.inner)?;
        mix_step(attempt_id, storage.as_ref(), &dirty, &self.inner, |p, now| p.relay_event(event, now))
    }

    /// A coin check's answer (the filter server's /coin JSON through a provider) for one coin the Out asked about. v328:
    /// an empty answer (or "{}") = no provider answered — the attempt stops without naming anyone (a phone that cannot
    /// reach an answerer is the one with the problem); only an answer that came back can fail a coin.
    #[wasm_bindgen]
    pub fn mix_attempt_coin(&self, attempt_id: &str, ask: &str, answer: &str) -> Result<String, JsValue> {
        let a: lij_core::tatara::phone::CoinAsk = serde_json::from_str(ask).map_err(|e| JsValue::from_str(&format!("mix_attempt_coin: bad ask: {e}")))?;
        let t = answer.trim();
        let ok = if t.is_empty() || t == "{}" { log::warn!("[mix] a coin check got no answer"); None } else { Some(lij_core::tatara::phone::coin_answer_ok(&a, answer)) };
        if ok == Some(false) { log::warn!("[mix] a member's coin failed the coin check"); }
        let (_root_key, storage, dirty) = mix_handles(&self.inner)?;
        mix_step(attempt_id, storage.as_ref(), &dirty, &self.inner, |p, now| p.coin_result(&a.txid, a.vout, ok, now))
    }

    /// Phase 1b (v0.10 §6.2.1; step 11a): the answer to an Out's `open_channel` — the opened channel's funding script
    /// (P2WSH, hex) is this phone's payout; the registration goes out.
    #[wasm_bindgen]
    pub fn mix_attempt_payout(&self, attempt_id: &str, funding_spk_hex: &str) -> Result<String, JsValue> {
        let spk = bitcoin::ScriptBuf::from_bytes(hex::decode(funding_spk_hex.trim()).map_err(|e| JsValue::from_str(&format!("mix_attempt_payout: not hex: {e}")))?);
        let (_root_key, storage, dirty) = mix_handles(&self.inner)?;
        mix_step(attempt_id, storage.as_ref(), &dirty, &self.inner, |p, now| p.payout_given(spk.clone(), now))
    }

    /// Phase 1b (§6.2.3; step 11a): the answer to an Out's `fund_channel` — the channel is saved with the provider's
    /// first-commitment signature; the coin signature may follow.
    #[wasm_bindgen]
    pub fn mix_attempt_channel_saved(&self, attempt_id: &str) -> Result<String, JsValue> {
        let (_root_key, storage, dirty) = mix_handles(&self.inner)?;
        mix_step(attempt_id, storage.as_ref(), &dirty, &self.inner, |p, now| p.channel_saved(now))
    }

    /// The clock, every second or so while the attempt runs. Phase 1b: and the pool channel's news from the node —
    /// its funding script (→ the payout registered), the provider's signature with the manager written (→ the coin
    /// signature may follow), a close (→ the attempt stops).
    #[wasm_bindgen]
    pub fn mix_attempt_tick(&self, attempt_id: &str) -> Result<String, JsValue> {
        let (_root_key, storage, dirty) = mix_handles(&self.inner)?;
        let nonce = MIX_POOL_CHANNELS.with(|c| c.borrow().get(attempt_id).copied());
        let pc: Option<lij_core::node::PoolChannel> = match nonce {
            Some(n) => { let w = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; serde_json::from_str(&w.node().pool_channel_json(n)).ok() }
            None => None,
        };
        mix_step(attempt_id, storage.as_ref(), &dirty, &self.inner, |p, now| -> Result<lij_core::tatara::phone::Out, String> {
            let mut out = p.tick(now).map_err(|e| e.to_string())?;
            if let Some(pc) = pc {
                let phase = out.phase.clone();
                if let Some(why) = pc.closed.as_ref().filter(|_| !p.signed() && phase != "stopped" && phase != "done") {
                    out.merge(p.channel_failed(&format!("the channel closed ({why})"), now).map_err(|e| e.to_string())?);
                } else if phase == "opening_channel" {
                    if let Some(h) = pc.script.as_ref() {
                        let spk = bitcoin::ScriptBuf::from_bytes(hex::decode(h).map_err(|e| e.to_string())?);
                        out.merge(p.payout_given(spk, now).map_err(|e| e.to_string())?);
                    }
                } else if phase == "funding" && pc.saved {
                    out.merge(p.channel_saved(now).map_err(|e| e.to_string())?);
                }
            }
            Ok(out)
        })
    }

    /// Phase 1b (§6.2.1; step 11b): the answer to an Out's `open_channel` — open a channel of that size with the
    /// provider for this attempt (the node's pool channel; its funding script reaches the attempt on the next tick).
    /// A refusal (no provider connection, LDK's) stops the attempt; answers the Out JSON either way.
    #[wasm_bindgen]
    pub fn mix_attempt_channel_open(&self, attempt_id: &str, sats: u64) -> Result<String, JsValue> {
        let (_root_key, storage, dirty) = mix_handles(&self.inner)?;
        let opened = { let w = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; w.node().open_pool_channel(sats) };
        match opened {
            Ok(n) => {
                MIX_POOL_CHANNELS.with(|c| { c.borrow_mut().insert(attempt_id.to_string(), n); });
                log::info!("[mix] attempt {}: pool channel #{n} opening ({sats} sats)", &attempt_id[..8.min(attempt_id.len())]);
                mix_step(attempt_id, storage.as_ref(), &dirty, &self.inner, |p, now| p.tick(now))
            }
            Err(e) => {
                log::warn!("[mix] the channel for the pool could not be opened: {e}");
                mix_step(attempt_id, storage.as_ref(), &dirty, &self.inner, |p, now| p.channel_failed(&e.to_string(), now))
            }
        }
    }

    /// Phase 1b: the attempt's pool channel as the node sees it (PoolChannel JSON), or null — for the Mix screen.
    #[wasm_bindgen]
    pub fn mix_attempt_channel(&self, attempt_id: &str) -> Result<String, JsValue> {
        let nonce = MIX_POOL_CHANNELS.with(|c| c.borrow().get(attempt_id).copied());
        match nonce {
            Some(n) => { let w = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; Ok(w.node().pool_channel_json(n)) }
            None => Ok("null".into()),
        }
    }

    /// The attempt is over for this page (done, stopped, or the app moved on): its keys leave memory.
    #[wasm_bindgen]
    pub fn mix_attempt_end(&self, attempt_id: &str) -> bool {
        MIX_JOINS.with(|m| { m.borrow_mut().remove(attempt_id); });   // v336: a waiting public join ends too
        MIX_SEAT_OF.with(|m| { m.borrow_mut().remove(attempt_id); });   // v340: the seat is free for another attempt
        MIX_POOL_CHANNELS.with(|c| { c.borrow_mut().remove(attempt_id); });   // the channel itself stays in the manager
        MIX_PHONES.with(|m| m.borrow_mut().remove(attempt_id).is_some())
    }

    /// v325: what Join shows — `req` JSON {"size","coins":[["txid",vout]…],"fee_rate_sat_vb","peers"}: {"size","coin_sats",
    /// "fee_sats","change_sats","covers","need_at_limit_sats","peers","fee_rate_sat_vb"} (covers = the coins cover the
    /// pool at the fee limit, 1.5 × today's rate) — or {"problem"} in plain words. v327: and "to_miners_sats" (with no
    /// change, what is left of the coin goes to the miners — named); and From Channel: {"size","close_sats",…} in place
    /// of "coins" quotes the coin a cooperative close of a channel with that balance will pay, with "no_change_band"
    /// ([low, top] — the balance that covers the pool at the limit and leaves no change at today's rate) when one exists.
    #[wasm_bindgen]
    pub fn mix_quote(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { size: u64, #[serde(default)] coins: Vec<(String, u32)>, #[serde(default)] close_sats: Option<u64>, fee_rate_sat_vb: u64, peers: usize }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("mix_quote: bad request: {e}")))?;
        if let (Some(v), true) = (r.close_sats, r.coins.is_empty()) {
            return match lij_core::tatara::store::quote_close(r.size, v, r.fee_rate_sat_vb, r.peers.clamp(3, 6)) {
                Ok(q) => serde_json::to_string(&q).map_err(|e| JsValue::from_str(&e.to_string())),
                Err(e) => Ok(serde_json::json!({ "problem": e.to_string() }).to_string()),
            };
        }
        let (root_key, storage, _dirty) = mix_handles(&self.inner)?;
        match lij_core::tatara::store::quote(storage.as_ref(), &root_key, r.size, &r.coins, r.fee_rate_sat_vb, r.peers.clamp(3, 6)) {
            Ok(q) => serde_json::to_string(&q).map_err(|e| JsValue::from_str(&e.to_string())),
            Err(e) => Ok(serde_json::json!({ "problem": e.to_string() }).to_string()),
        }
    }

    /// v326 (v0.10 §8 rule 10): "Keep my coin out of this pool" — `req` JSON {"coins":[["txid",vout]…],"fee_rate_sat_per_kw"}:
    /// a coin a signed pool's record holds (the funding never came) is sent, alone, to a new address of this wallet's own
    /// (the next change address), which ends that attempt for good; the record is wiped once that send is 6 deep. Only
    /// when no setup is running (the page offers it then). Answers the send's result (SendResult JSON).
    #[wasm_bindgen]
    pub fn mix_keep_out(&self, req: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let req = req.to_string();
        timed_promise("mix_keep_out", async move {
            #[derive(serde::Deserialize)]
            struct Req { coins: Vec<(String, u32)>, fee_rate_sat_per_kw: u32 }
            let r: Req = serde_json::from_str(&req).map_err(|e| JsValue::from_str(&format!("mix_keep_out: bad request: {e}")))?;
            let pins: Vec<(String, u32)> = r.coins.iter().map(|(t, v)| (t.to_ascii_lowercase(), *v)).collect();
            let (root_key, independent, network) = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            let storage = t2_storage(&root_key);
            let (dest, change_index, free) = lij_core::tatara::store::keep_out_plan(storage.as_ref(), &root_key, &pins)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let view = lij_core::tier2_wallet::load_view(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
            let result = lij_core::onchain_send::build_and_send_all_pinned(&root_key, independent, network, &dest, r.fee_rate_sat_per_kw, change_index, &view, &pending, &free, &pins)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let delta = -(result.fee_sats as i64);
            if let Err(e) = lij_core::tier2_wallet::record_pending(
                storage.as_ref(),
                lij_core::tier2_wallet::PendingTx {
                    txid: result.txid.clone(),
                    spent_outpoints: result.spent_outpoints.clone(),
                    delta_sats: delta,
                    direction: lij_core::tier2_wallet::TxDirection::SelfTransfer,
                    kind: lij_core::tier2_wallet::TxKind::Onchain,
                    created_at_ms: lij_core::tier2_wallet::now_ms(),
                    change_outpoint: result.change_outpoint.clone(),
                    change_value_sats: result.change_sats,
                    change_index: result.change_index,
                    broadcast_seen: false,
                    raw_tx_hex: None,
                    dest_addr: Some(dest.clone()),
                    dest_sats: Some(result.amount_sats),
                    fee_sats: Some(result.fee_sats),
                    fee_rate_sat_per_kw: Some(r.fee_rate_sat_per_kw),
                    dests: Vec::new(),
                },
            ) {
                log::error!("record pending keep-out send failed: {e}");
            }
            t2_note_send(storage.as_ref(), &result.txid, &result.raw_hex, Some(dest.as_str()), &[]);
            match lij_core::tatara::store::drop_pool_rows_for(storage.as_ref(), &pins) {   // v329: the pool's rows leave ONCHAIN RECENT at once
                Ok(n) => log::info!("[mix] a signed pool's coin kept out: sent to a new address of this wallet ({n} pool's rows dropped)"),
                Err(e) => log::warn!("[mix] kept out, but the pool's rows could not be dropped: {e}"),
            }
            let json = result.to_json().map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v327 (From Channel — "Close channel and join"): a channel this phone is closing so that its coin joins a pool —
    /// `req` JSON {"channel_id","provider_pk","endpoint","size","payout":{"to":"this_wallet"},"rate_at_join","balance_sats"}.
    /// Sealed, this phone only; one per channel and, like a seat, one per pool size. The page starts the cooperative close
    /// itself and, once the close is in a block, takes the seat with its coin (mix_seat_new) and drops this.
    #[wasm_bindgen]
    pub fn mix_close_join_add(&self, req: &str) -> Result<(), JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { channel_id: String, provider_pk: String, endpoint: String, size: u64, payout: lij_core::tatara::wallet::PayoutChoice, rate_at_join: u64, balance_sats: u64 }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("mix_close_join_add: bad request: {e}")))?;
        let (_root, storage, _dirty) = mix_handles(&self.inner)?;
        let cj = lij_core::tatara::store::CloseJoin { channel_id: r.channel_id, provider_pk: r.provider_pk, endpoint: r.endpoint, size: r.size, payout: r.payout, rate_at_join: r.rate_at_join, balance_sats: r.balance_sats, since_ms: lij_core::tier2_wallet::now_ms() };
        lij_core::tatara::store::close_join_add(storage.as_ref(), cj).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v327: the close-joins on this phone, JSON [{"channel_id","provider_pk","endpoint","size","payout","rate_at_join",
    /// "balance_sats","since_ms"}…].
    #[wasm_bindgen]
    pub fn mix_close_joins(&self) -> Result<String, JsValue> {
        let (_root, storage, _dirty) = mix_handles(&self.inner)?;
        let all = lij_core::tatara::store::close_joins(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&all).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v327: drop a close-join (its seat taken, the person left, or the coin cannot cover the pool) — true if it existed.
    #[wasm_bindgen]
    pub fn mix_close_join_drop(&self, channel_id: &str) -> Result<bool, JsValue> {
        let (_root, storage, _dirty) = mix_handles(&self.inner)?;
        lij_core::tatara::store::close_join_drop(storage.as_ref(), channel_id).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v327: what "Keep my coin out of this pool" costs — `req` JSON {"coins":[["txid",vout]…],"fee_rate_sat_per_kw"} →
    /// {"coin_sats","fee_sats","arrives_sats","sat_per_vb"} or {"problem"} in plain words; nothing written (the send itself,
    /// mix_keep_out, hands out the address).
    #[wasm_bindgen]
    pub fn mix_keep_out_quote(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { coins: Vec<(String, u32)>, fee_rate_sat_per_kw: u32 }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("mix_keep_out_quote: bad request: {e}")))?;
        let (root_key, storage, _dirty) = mix_handles(&self.inner)?;
        match lij_core::tatara::store::keep_out_quote(storage.as_ref(), &root_key, &r.coins, r.fee_rate_sat_per_kw) {
            Ok(q) => serde_json::to_string(&q).map_err(|e| JsValue::from_str(&e.to_string())),
            Err(e) => Ok(serde_json::json!({ "problem": e.to_string() }).to_string()),
        }
    }

    /// v333 (S59, DP 2026-10-14 "Bump stuck Mix exits is now-work"; spec v0.10 §6.4): what a speed-up of a record's pool
    /// costs at `target_sat_vb` — the unconfirmed part of the chain (the funding and the exits up to this phone's, each
    /// asked of the chain servers), the fee it carries, the child's fee that lifts it to the target, and what the new
    /// coin carries. Nothing written. Answers the quote JSON (tatara::bump::BumpQuote; "problem" set when no child can
    /// be offered — a channel pool, another wallet's payout, an exit already in a block, a rate below today's, a coin too
    /// small, a speed-up already on its way).
    #[wasm_bindgen]
    pub fn mix_bump_quote(&self, record_id: &str, target_sat_vb: u64) -> js_sys::Promise {
        let id = record_id.to_string();
        let (root_key, independent) = match self.inner.try_lock() {
            Ok(w) => { let (r, i, _) = w.onchain_handles(); (r, i) },
            Err(_) => return js_sys::Promise::reject(&JsValue::from_str("WALLET_BUSY")),
        };
        timed_promise("mix_bump_quote", async move {
            let storage = t2_storage(&root_key);
            let q = mix_bump_quote_inner(storage.as_ref(), independent, &id, target_sat_vb).await?;
            Ok(JsValue::from_str(&serde_json::to_string(&q).map_err(|e| JsValue::from_str(&e.to_string()))?))
        })
    }

    /// v333: the speed-up itself — the quote taken afresh, this phone's payout spent alone to a fresh m/86 address of
    /// this wallet's (marked mixed, as the payout was), signed with the payout's own key, broadcast, and recorded among
    /// the sends still confirming (TxKind::MixSpeedUp — the row reads "Mix speed-up"). The record's settle check is
    /// untouched: the payout's exit still settles the pool. Answers {"txid","child_fee_sats","arrives_sats","address"}.
    #[wasm_bindgen]
    pub fn mix_bump(&self, record_id: &str, target_sat_vb: u64) -> js_sys::Promise {
        let id = record_id.to_string();
        let (root_key, independent, network, dirty) = match self.inner.try_lock() {
            Ok(w) => { let (r, i, n) = w.onchain_handles(); (r, i, n, w.node().backup_dirty_handle()) },
            Err(_) => return js_sys::Promise::reject(&JsValue::from_str("WALLET_BUSY")),
        };
        timed_promise("mix_bump", async move {
            let storage = t2_storage(&root_key);
            let q = mix_bump_quote_inner(storage.as_ref(), independent.clone(), &id, target_sat_vb).await?;
            if let Some(p) = &q.problem { return Err(JsValue::from_str(p)); }
            let rec = lij_core::tatara::records::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?
                .into_iter().find(|r| r.id == id).ok_or_else(|| JsValue::from_str("no such pool"))?;
            // the new coin's address: the next m/86 receive index, marked mixed (the payout's own rule — wallet::next_payout)
            let view = lij_core::tier2_wallet::load_view(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let mut marks = lij_core::tier2_wallet::load_marks(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let p = lij_core::tatara::wallet::next_payout(&root_key, &view, &mut marks).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let (tx, raw) = lij_core::tatara::bump::build_bump(&root_key, &rec, &q, &p.script).map_err(|e| JsValue::from_str(&e.to_string()))?;
            independent.broadcast_raw_tx(&raw).await.map_err(|e| JsValue::from_str(&e.to_string()))?;
            lij_core::tier2_wallet::save_marks(storage.as_ref(), &marks).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let txid = tx.compute_txid().to_string();
            let raw_hex = hex::encode(&raw);
            if let Err(e) = lij_core::tier2_wallet::record_pending(
                storage.as_ref(),
                lij_core::tier2_wallet::PendingTx {
                    txid: txid.clone(),
                    spent_outpoints: vec![(q.exit_txid.clone(), q.exit_vout)],
                    delta_sats: -(q.child_fee_sats as i64),
                    direction: lij_core::tier2_wallet::TxDirection::SelfTransfer,
                    kind: lij_core::tier2_wallet::TxKind::MixSpeedUp,
                    created_at_ms: lij_core::tier2_wallet::now_ms(),
                    change_outpoint: None,
                    change_value_sats: 0,
                    change_index: 0,
                    broadcast_seen: false,
                    raw_tx_hex: Some(raw_hex.clone()),
                    dest_addr: Some(p.address.clone()),
                    dest_sats: Some(q.arrives_sats),
                    fee_sats: Some(q.child_fee_sats),
                    fee_rate_sat_per_kw: Some((target_sat_vb as u32).saturating_mul(250)),
                    dests: Vec::new(),
                },
            ) {
                log::error!("record pending speed-up failed: {e}");
            }
            t2_note_send(storage.as_ref(), &txid, &raw_hex, Some(p.address.as_str()), &[]);
            dirty.store(true, std::sync::atomic::Ordering::Relaxed);   // the marks moved (a new mixed index)
            let _ = network;
            log::info!("[mix] speed-up {txid}: the payout of pool {} spent to m/86 #{} with a {}-sat fee (the chain lifted to {} sat/vB)", id, p.index.unwrap_or(0), q.child_fee_sats, target_sat_vb);
            Ok(JsValue::from_str(&serde_json::json!({ "txid": txid, "child_fee_sats": q.child_fee_sats, "arrives_sats": q.arrives_sats, "address": p.address }).to_string()))
        })
    }

    /// v325: the attempt records as the Mix screen shows them: [{"id","size","payout_index","saved_ms"}…]. v327: and
    /// "inputs" (this phone's coins in the pool), "coin_sats", "state" ("waiting" | "funded" | "kept_out").
    #[wasm_bindgen]
    pub fn mix_records(&self) -> Result<String, JsValue> {
        let storage = mix_storage(&self.inner)?;
        let network = { let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; wallet.onchain_handles().2 };
        let v = lij_core::tatara::store::records_view(storage.as_ref(), network).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&v).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v329: is this transaction known to the network? Asks the independent quorum (tx_known): {"known": true}
    /// with "confirmed" and "height" (null in the mempool) — {"known": false} when a reachable server said definitively
    /// that it has no such transaction — {"known": null} when the quorum could not answer (proves nothing). The Mix
    /// screen offers "Pull my coin back" only on a definite false.
    #[wasm_bindgen]
    pub fn mix_tx_status(&self, txid: &str) -> js_sys::Promise {
        let txid = txid.trim().to_ascii_lowercase();
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) { return js_sys::Promise::reject(&JsValue::from_str("mix_tx_status: not a txid")); }
        let independent = match self.inner.try_lock() {
            Ok(w) => w.onchain_handles().1,
            Err(_) => return js_sys::Promise::reject(&JsValue::from_str("WALLET_BUSY")),
        };
        timed_promise("mix_tx_status", async move {
            let known = independent.tx_known(&txid).await;
            let (confirmed, height) = if known == Some(true) {
                match independent.fetch_tx(&txid).await { Ok(t) => (t.confirmed, t.block_height), Err(_) => (false, None) }
            } else { (false, None) };
            Ok(JsValue::from_str(&serde_json::json!({ "known": known, "confirmed": confirmed, "height": height }).to_string()))
        })
    }

    /// v325: send a complete pool — the funding, then each exit, in order (`txs` JSON ["hex"…]); "already known" counts as
    /// sent; stops at the first refusal (the next spends it). Answers [{"ok","error"}…].
    #[wasm_bindgen]
    pub fn mix_send(&self, txs: &str) -> js_sys::Promise {
        let list: Vec<String> = match serde_json::from_str(txs) { Ok(v) => v, Err(e) => return js_sys::Promise::reject(&JsValue::from_str(&format!("mix_send: bad request: {e}"))) };
        let independent = match self.inner.try_lock() {
            Ok(w) => w.onchain_handles().1,
            Err(_) => return js_sys::Promise::reject(&JsValue::from_str("WALLET_BUSY")),
        };
        timed_promise("mix_send", async move {
            let mut out: Vec<serde_json::Value> = Vec::new();
            for h in &list {
                let Ok(bytes) = hex::decode(h) else { out.push(serde_json::json!({ "ok": false, "error": "not hex" })); break };
                match independent.broadcast_raw_tx(&bytes).await {
                    Ok(()) => out.push(serde_json::json!({ "ok": true })),
                    Err(e) if e.to_string().to_ascii_lowercase().contains("already") => out.push(serde_json::json!({ "ok": true, "already": true })),
                    Err(e) => { out.push(serde_json::json!({ "ok": false, "error": e.to_string() })); break; }
                }
            }
            let n_ok = out.iter().filter(|v| v["ok"] == true).count();
            log::info!("[mix] sent {n_ok} of {} pool transactions", list.len());
            Ok(JsValue::from_str(&serde_json::Value::Array(out).to_string()))
        })
    }

    /// v284 (S50, silent payments — receive, the engine groundwork): the wallet's own
    /// silent-payment address (BIP-352, keys m/352'/{coin}'/0'/1'/0 scan and /0'/0 spend —
    /// Cake's and Sparrow's paths, so the 12 words restore the coins anywhere). Derived on
    /// the spot from the words, never stored. Answers JSON {"address","scan_pub","spend_pub"}.
    /// Not surfaced on the page until the receive walk ships (DP: nothing pushed before the
    /// remaining decisions are talked through).
    #[wasm_bindgen]
    pub fn sp_address(&self) -> Result<String, JsValue> {
        let (root_key, _independent, _network) = {
            let wallet = self
                .inner
                .lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let keys = lij_core::silent_payment::SpKeys::from_root(&root_key)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let out = serde_json::json!({
            "address": keys.address(),
            "scan_pub": hex::encode(keys.scan_pub.serialize()),
            "spend_pub": hex::encode(keys.spend_pub.serialize()),
        });
        Ok(out.to_string())
    }

    /// v304 (S54, DP 2026-10-02 13:50 "Go ahead"): the silent-payment labels — number, name, hidden, the label's own
    /// sp1 address, and what it has received (coins paid to it, spent or not). JSON {"labels":[{m,name,hidden,
    /// created_ms,address,payments,received_sats}],"max":10,"used":n,"unknown":bool} — `unknown` = a words-only
    /// restore checking all ten; a nameless label (found after that restore) shows as "Label m".
    #[wasm_bindgen]
    pub fn sp_labels(&self) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let marks = lij_core::tier2_wallet::load_marks(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let view = lij_core::tier2_wallet::load_view(storage.as_ref()).unwrap_or_default();
        let keys = lij_core::silent_payment::SpKeys::from_root(&root_key).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let labels: Vec<serde_json::Value> = marks.sp_labels.iter().map(|l| {
            let paid: Vec<&lij_core::tier2_wallet::OnchainUtxo> = view.utxos.iter().filter(|u| u.sp_label == Some(l.m)).collect();
            serde_json::json!({
                "m": l.m, "name": l.name, "hidden": l.hidden, "created_ms": l.created_ms,
                "address": keys.label_address(&secp, l.m).unwrap_or_default(),
                "payments": paid.len(),
                "received_sats": paid.iter().map(|u| u.value_sats).sum::<u64>(),
            })
        }).collect();
        let main: Vec<&lij_core::tier2_wallet::OnchainUtxo> = view.utxos.iter().filter(|u| u.chain == lij_core::tier2::CHAIN_SP && u.sp_label.is_none()).collect();
        Ok(serde_json::json!({
            "labels": labels,
            "max": lij_core::silent_payment::SP_LABEL_MAX,
            "used": marks.sp_labels.len(),
            "unknown": marks.sp_labels_unknown,
            "main": { "address": keys.address(), "payments": main.len(), "received_sats": main.iter().map(|u| u.value_sats).sum::<u64>() },
        }).to_string())
    }

    /// v304: make a label — the next number (never reused), a cleaned name (40 code points at most), ten at most.
    /// Answers {"m","name","address"}. Saved in the marks (they ride the backup); the scan checks it from the next sync.
    #[wasm_bindgen]
    pub fn sp_label_create(&self, name: &str) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut marks = lij_core::tier2_wallet::load_marks(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let m = marks.sp_label_create(name, lij_core::tier2_wallet::now_ms()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::tier2_wallet::save_marks(storage.as_ref(), &marks).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let keys = lij_core::silent_payment::SpKeys::from_root(&root_key).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let address = keys.label_address(&bitcoin::secp256k1::Secp256k1::new(), m).map_err(|e| JsValue::from_str(&e.to_string()))?;
        log::info!("[sp] label {m} made");
        Ok(serde_json::json!({ "m": m, "name": marks.sp_label(m).map(|l| l.name.clone()).unwrap_or_default(), "address": address }).to_string())
    }

    /// v304: rename and/or hide a label — `req` JSON {"m", "name"?, "hidden"?}. No delete (a label handed out can still be
    /// paid; a hidden one is still checked and its payments still tagged). Answers {"m","name","hidden"}.
    #[wasm_bindgen]
    pub fn sp_label_update(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { m: u32, name: Option<String>, hidden: Option<bool> }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("sp_label_update: bad request: {e}")))?;
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut marks = lij_core::tier2_wallet::load_marks(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let l = marks.sp_label_update(r.m, r.name.as_deref(), r.hidden).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::tier2_wallet::save_marks(storage.as_ref(), &marks).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(serde_json::json!({ "m": l.m, "name": l.name, "hidden": l.hidden }).to_string())
    }

    /// v288 (S50, DP 21:10 "the wallet has a say"): the wallet-side silent-payment switch. Lives in
    /// the marks store (its own encrypted key — a sync in flight cannot clobber it; a rescan keeps
    /// it). Off = the engine runs no silent-payment scan and the page shows no sp1 address; on = the
    /// scan resumes where it stopped at the next sync. Answers JSON {"enabled"}.
    #[wasm_bindgen]
    pub fn sp_set_enabled(&self, enabled: bool) -> Result<String, JsValue> {
        let (root_key, _independent, _network) = {
            let wallet = self
                .inner
                .lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.onchain_handles()
        };
        let storage = t2_storage(&root_key);
        let mut marks = lij_core::tier2_wallet::load_marks(storage.as_ref())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        marks.sp_enabled = enabled;
        lij_core::tier2_wallet::save_marks(storage.as_ref(), &marks)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        log::info!("[sp] the silent-payment switch is now {}", if enabled { "on" } else { "off" });
        Ok(serde_json::json!({ "enabled": enabled }).to_string())
    }

    // ── v286 (S50, NWC cut N1): the engine's NWC surface. The page owns the relay websocket
    // and the UI; every key, every decrypt and every signature stays here. The store lives
    // under the ledger's encryption at rest and rides the state blob. ──

    /// The connections and limits, for Dials → NWC. JSON {"conns":[{id,name,service_pk,
    /// client_pk,relay,created_ms,expires_ms,last_used_ms,ended}], "limits":{…},
    /// "paid_today_sats", "live"}. Secrets never appear.
    #[wasm_bindgen]
    pub fn nwc_list(&self) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let now = lij_core::tier2_wallet::now_ms();
        if s.expire(now) > 0 { let _ = lij_core::nwc::save(storage.as_ref(), &s); }
        let conns: Vec<serde_json::Value> = s.conns.iter().map(|c| serde_json::json!({
            "id": c.id, "name": c.name, "service_pk": c.service_pk, "client_pk": c.client_pk, "relay": c.relay,
            "created_ms": c.created_ms, "expires_ms": c.expires_ms, "last_used_ms": c.last_used_ms, "ended": c.ended,
            "instant": c.instant,   // v419: "Answer at once" for this connection
        })).collect();
        Ok(serde_json::json!({
            "conns": conns,
            "instant_on": s.instant_on, "off_pending": s.off_pending,   // v419: the wallet user's choice, and the provider still to be told Off
            "limits": s.limits(),
            "paid_today_sats": (s.paid_today_msat(now) + 999) / 1000,
            "live": s.live(now).count(),
        }).to_string())
    }

    /// A new connection for one app: `req` = JSON {"name","relay"}. Answers {id,name,
    /// service_pk,client_pk,uri,info_event} — the uri carries the client secret and is shown
    /// once; the info event (13194) is what the page publishes to the relay.
    #[wasm_bindgen]
    pub fn nwc_add(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { name: String, relay: String }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("nwc_add: bad request: {e}")))?;
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let now = lij_core::tier2_wallet::now_ms();
        s.expire(now);
        let added = s.add(&r.name, &r.relay, now).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let c = s.get(added.id).ok_or_else(|| JsValue::from_str("nwc_add: lost"))?;
        let info = lij_core::nwc::info_event(c, now / 1000).map_err(|e| JsValue::from_str(&e.to_string()))?;
        log::info!("[nwc] connection {} added ({})", added.id, added.name);
        Ok(serde_json::json!({
            "id": added.id, "name": added.name, "service_pk": added.service_pk, "client_pk": added.client_pk,
            "uri": added.uri, "info_event": info,
        }).to_string())
    }

    /// End a connection: `reason` = "revoked" (the user), "switched" (an LSP switch — pass id 0
    /// to end every live one). The secret is dropped at once.
    #[wasm_bindgen]
    pub fn nwc_end(&self, id: u32, reason: &str) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let n = if id == 0 { s.end_all(reason) } else { s.end(id, reason).map_err(|e| JsValue::from_str(&e.to_string()))?; 1 };
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        log::info!("[nwc] {n} connection(s) ended: {reason}");
        Ok(serde_json::json!({ "ended": n }).to_string())
    }

    /// Drop an ended connection's row from the list.
    #[wasm_bindgen]
    pub fn nwc_forget(&self, id: u32) -> Result<(), JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        s.forget(id);
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// The Dials: JSON {"per_payment_sats","per_day_sats","connection_days","request_ttl_secs"}.
    #[wasm_bindgen]
    pub fn nwc_set_limits(&self, req: &str) -> Result<String, JsValue> {
        let l: lij_core::nwc::Limits = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("nwc_set_limits: bad request: {e}")))?;
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        s.set_limits(l).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&s.limits()).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Open a request event (kind 23194) fetched from the relay. The connection is found by
    /// the event's `p` tag. Answers the `Opened` record (the request's method, invoice, amount,
    /// payee, and either `refusal` {code,message} or nothing — then the page fills Send), or
    /// an error when the event is not ours / malformed / too old (the page drops it).
    #[wasm_bindgen]
    pub fn nwc_open(&self, event_json: &str) -> Result<String, JsValue> {
        let ev: lij_core::nwc::Event = serde_json::from_str(event_json).map_err(|e| JsValue::from_str(&format!("nwc_open: not an event: {e}")))?;
        let (root_key, _i, network) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let now = lij_core::tier2_wallet::now_ms();
        let p = ev.tags.iter().find(|t| t.len() >= 2 && t[0] == "p").map(|t| t[1].clone()).unwrap_or_default();
        let c = s.by_service_pk(&p, now).ok_or_else(|| JsValue::from_str("nwc_open: no live connection for this request"))?;
        let opened = lij_core::nwc::open_request(&s, c, &ev, network, now / 1000).map_err(|e| JsValue::from_str(&e.to_string()))?;
        // v419: THE NWC FEE CAP — a pay_invoice request that is not refused is a payment a Nostr app asked for: its
        // payment hash goes on the engine's list, so the send that pays it names the cap and holds its route to it
        if opened.method == "pay_invoice" && opened.refusal.is_none() {
            if let (Some(h), Some(a)) = (opened.payment_hash.as_deref(), opened.amount_msat) { lij_core::nwc::fee_cap_note(h, a, now); }
        }
        serde_json::to_string(&opened).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// A reply (kind 23195) for the page to publish: `req` = JSON {"conn_id","request_id",
    /// "result_type", "result": {…} | null, "error": {"code","message"} | null, "encryption"?}.
    /// v290: `encryption` is the opened request's ("nip44_v2" | "nip04") — the reply goes back in kind.
    #[wasm_bindgen]
    pub fn nwc_reply(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { conn_id: u32, request_id: String, result_type: String, result: Option<serde_json::Value>, error: Option<serde_json::Value>, #[serde(default)] encryption: Option<String> }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("nwc_reply: bad request: {e}")))?;
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let c = s.get(r.conn_id).ok_or_else(|| JsValue::from_str("nwc_reply: no such connection"))?;
        let content = match (r.error, r.result) {
            (Some(e), _) => lij_core::nwc::error_json(&r.result_type, e.get("code").and_then(|v| v.as_str()).unwrap_or("OTHER"), e.get("message").and_then(|v| v.as_str()).unwrap_or("")),
            (None, Some(v)) => lij_core::nwc::result_json(&r.result_type, v),
            (None, None) => return Err(JsValue::from_str("nwc_reply: neither result nor error")),
        };
        let enc = r.encryption.as_deref().unwrap_or(lij_core::nwc::ENCRYPTION);
        let ev = lij_core::nwc::reply_event(c, &r.request_id, &content, lij_core::tier2_wallet::now_ms() / 1000, enc).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&ev).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// The info event (13194) for a connection, re-signed now (the page republishes it when
    /// the relay lost it).
    #[wasm_bindgen]
    pub fn nwc_info_event(&self, id: u32) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let c = s.get(id).ok_or_else(|| JsValue::from_str("nwc_info_event: no such connection"))?;
        let ev = lij_core::nwc::info_event(c, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&ev).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// The NIP-42 AUTH event (22242) answering the relay's challenge as connection `id`.
    #[wasm_bindgen]
    pub fn nwc_auth_event(&self, id: u32, relay: &str, challenge: &str) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let c = s.get(id).ok_or_else(|| JsValue::from_str("nwc_auth_event: no such connection"))?;
        let ev = lij_core::nwc::auth_event(c, relay, challenge, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&ev).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Record an NWC payment once its preimage is in hand: `req` = JSON {"conn_id","msat",
    /// "payee","payment_hash"}. Feeds the daily total and the duplicate check.
    #[wasm_bindgen]
    pub fn nwc_record_paid(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { conn_id: u32, msat: u64, payee: String, payment_hash: String }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("nwc_record_paid: bad request: {e}")))?;
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let now = lij_core::tier2_wallet::now_ms();
        s.record_paid(r.conn_id, r.msat, &r.payee, &r.payment_hash, now);
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::nwc::fee_cap_drop(&r.payment_hash);   // v419: the payment has its result
        Ok(serde_json::json!({ "paid_today_sats": (s.paid_today_msat(now) + 999) / 1000 }).to_string())
    }

    // ── v419 (S78 Thu 2026-12-17, DP's rulings of that day and "Go. Build and get it done here." —
    // docs/design/nwc/nwc-instant-ok-r6.md): THE PROVIDER ANSWERS A ZAP AT ONCE — the engine's surface. The page
    // owns the switches' look and the relay; the keys' message is built, encrypted and sent HERE and no key crosses to
    // the page; a zap the provider answered is taken over, kept and judged here; the page pays it through the
    // wallet's one send. ──

    /// The NWC fee cap, for the wallet user's information: {"floor_sats","percent"} (nwc::fee_cap_msat's two numbers).
    #[wasm_bindgen]
    pub fn nwc_fee_cap(&self) -> String {
        serde_json::json!({ "floor_sats": lij_core::nwc::FEE_CAP_FLOOR_MSAT / 1000, "percent": lij_core::nwc::FEE_CAP_PERCENT }).to_string()
    }

    /// The wallet user's choice "Let my provider answer zaps for me". `provider_pubkey`: the provider in use — noted
    /// when the choice is turned Off, until that provider has been told (nwc_instant_sync).
    #[wasm_bindgen]
    pub fn nwc_instant_set_choice(&self, on: bool, provider_pubkey: &str) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        s.set_instant_choice(on, provider_pubkey);
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        log::info!("[nwc] answer at once: the wallet's choice is {}", if on { "On" } else { "Off" });
        Ok(serde_json::json!({ "instant_on": s.instant_on, "off_pending": s.off_pending }).to_string())
    }

    /// "Answer at once" for one connection.
    #[wasm_bindgen]
    pub fn nwc_instant_set_conn(&self, id: u32, on: bool) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        s.set_instant_conn(id, on).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(serde_json::json!({ "id": id, "instant": on }).to_string())
    }

    /// THE KEYS' MESSAGE, built, encrypted and sent by the engine itself, to the provider IN USE, inside the Lightning
    /// connection (lijox_inside: never a web request; `None` = that provider does not serve the method). It asks the
    /// provider's memory key, encrypts { on, conns, limits, ts } to it (NIP-44 v2, a one-time key), and sends
    /// lijox.nwc_instant_set — once more with a fresh key when the provider answers stale_key (it restarted).
    /// → {"ok","offered","held","push","sent"} — `offered` false: the provider does not offer it (its switch is off,
    /// its box did not pass its own check, or its release has no such method); null: not known (not reached).
    /// NO KEY IS IN THE ANSWER, IN A LOG LINE OR ANYWHERE THE PAGE CAN READ.
    #[wasm_bindgen]
    pub fn nwc_instant_sync(&self, timeout_ms: u32) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("nwc_instant_sync", async move {
            let wait = (timeout_ms as u64).clamp(1_000, 60_000);
            let say = |v: serde_json::Value| -> Result<JsValue, JsValue> { Ok(JsValue::from_str(&v.to_string())) };
            let refused = |m: String| -> serde_json::Value {
                if m.contains("nwc_instant_off") || m.contains("unknown method") { serde_json::json!({ "ok": false, "offered": false, "why": "off" }) }
                else { serde_json::json!({ "ok": false, "offered": serde_json::Value::Null, "error": m }) }
            };
            for round in 0..2u8 {
                let key_text = match lijox_inside(&inner, "lijox.nwc_instant_key", "{}", wait).await {
                    None => return say(serde_json::json!({ "ok": false, "offered": false, "why": "not_served" })),
                    Some(Err(e)) => return say(refused(e.to_string())),
                    Some(Ok(t)) => t,
                };
                let key = serde_json::from_str::<serde_json::Value>(&key_text).ok().and_then(|v| v.get("key").and_then(|k| k.as_str()).map(|s| s.to_string())).unwrap_or_default();
                if key.len() != 64 { return say(serde_json::json!({ "ok": false, "offered": serde_json::Value::Null, "error": "the provider's key is not a key" })); }
                let (params, sent) = {
                    let (root_key, _i, _n) = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
                    let storage = t2_storage(&root_key);
                    let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
                    let now = lij_core::tier2_wallet::now_ms();
                    s.expire(now);
                    lij_core::nwc::instant_set_params(&s, &key, now).map_err(|e| JsValue::from_str(&e.to_string()))?
                };
                match lijox_inside(&inner, "lijox.nwc_instant_set", &params.to_string(), wait).await {
                    None => return say(serde_json::json!({ "ok": false, "offered": false, "why": "not_served" })),
                    Some(Err(e)) => {
                        let m = e.to_string();
                        if m.contains("stale_key") && round == 0 { continue; }
                        return say(refused(m));
                    }
                    Some(Ok(t)) => {
                        let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_else(|_| serde_json::json!({}));
                        let held = v.get("held").and_then(|h| h.as_u64()).unwrap_or(0);
                        let push = v.get("push").and_then(|p| p.as_bool()).unwrap_or(false);
                        if sent == 0 {   // the provider has been told Off (or that nothing is switched on): nothing is pending
                            let (root_key, _i, _n) = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
                            let storage = t2_storage(&root_key);
                            let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
                            if s.off_pending.is_some() { s.off_pending = None; let _ = lij_core::nwc::save(storage.as_ref(), &s); }
                        }
                        log::info!("[nwc] answer at once: the provider holds {} key(s) of this wallet", held);
                        return say(serde_json::json!({ "ok": true, "offered": true, "held": held, "push": push, "sent": sent }));
                    }
                }
            }
            say(serde_json::json!({ "ok": false, "offered": serde_json::Value::Null, "error": "stale_key" }))
        })
    }

    /// A zap the provider answered is taken over. `req`: {"event": <the request event>, "until_s": <the provider's
    /// hold ends>}. Opened whatever its age, kept before this returns. → the held zap WITHOUT its invoice.
    #[wasm_bindgen]
    pub fn nwc_instant_take(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { event: lij_core::nwc::Event, until_s: u64 }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("nwc_instant_take: bad request: {e}")))?;
        let (root_key, _i, network) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let now = lij_core::tier2_wallet::now_ms();
        let p = r.event.tags.iter().find(|t| t.len() >= 2 && t[0] == "p").map(|t| t[1].clone()).unwrap_or_default();
        let c = s.by_service_pk(&p, now).cloned().ok_or_else(|| JsValue::from_str("nwc_instant_take: no live connection for this request"))?;
        let z = s.take(&c, &r.event, network, now, r.until_s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(serde_json::json!({ "request_id": z.request_id, "conn_id": z.conn_id, "app": z.app, "amount_msat": z.amount_msat, "state": z.state, "until_s": z.until_s }).to_string())
    }

    /// The held zaps that may be paid now, oldest first — each with its invoice, for the wallet's one send. A zap past
    /// its time or over a limit changes state here and is not handed out. The fee cap of each one is noted.
    #[wasm_bindgen]
    pub fn nwc_instant_next(&self) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let before = s.held.clone();
        let out = s.instant_next(lij_core::tier2_wallet::now_ms());
        if s.held != before { lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?; }
        serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// How a held zap's payment ended. `req`: {"request_id","paid": bool,"why"?: "fee:<fee>:<cap>" | "failed" | …}.
    #[wasm_bindgen]
    pub fn nwc_instant_result(&self, req: &str) -> Result<String, JsValue> {
        #[derive(serde::Deserialize)]
        struct Req { request_id: String, paid: bool, #[serde(default)] why: Option<String> }
        let r: Req = serde_json::from_str(req).map_err(|e| JsValue::from_str(&format!("nwc_instant_result: bad request: {e}")))?;
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let z = s.instant_result(&r.request_id, r.paid, r.why.map(|w| w.chars().take(80).collect()), lij_core::tier2_wallet::now_ms()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(serde_json::json!({ "request_id": z.request_id, "state": z.state, "why": z.why }).to_string())
    }

    /// The provider has been told how this zap ended (lijox.nwc_instant_done answered).
    #[wasm_bindgen]
    pub fn nwc_instant_reported(&self, request_id: &str) -> Result<(), JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        s.instant_reported(request_id);
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Retry — the wallet user's tap on a zap that was not paid.
    #[wasm_bindgen]
    pub fn nwc_instant_retry(&self, request_id: &str) -> Result<(), JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        s.instant_retry(request_id, lij_core::tier2_wallet::now_ms()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Dismiss — the wallet user's tap on the row of a zap that was not paid or expired.
    #[wasm_bindgen]
    pub fn nwc_instant_dismiss(&self, request_id: &str) -> Result<(), JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        s.instant_dismiss(request_id);
        lij_core::nwc::save(storage.as_ref(), &s).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// What the page draws and still has to tell: {"instant_on","off_pending","rows":[{request_id, conn_id, app,
    /// amount_msat, payment_hash, state, why, taken_ms, until_s, can_retry}], "unreported":[[request_id, outcome]…]}.
    /// Rows are the zaps that are not paid: waiting, not paid, expired. No invoice is in it.
    #[wasm_bindgen]
    pub fn nwc_instant_rows(&self) -> Result<String, JsValue> {
        let (root_key, _i, _n) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let storage = t2_storage(&root_key);
        let mut s = lij_core::nwc::load(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let now = lij_core::tier2_wallet::now_ms();
        if s.instant_expire(now) > 0 { let _ = lij_core::nwc::save(storage.as_ref(), &s); }
        let rows: Vec<serde_json::Value> = s.held.iter().filter(|z| z.state != lij_core::nwc::ZAP_PAID).map(|z| serde_json::json!({
            "request_id": z.request_id, "conn_id": z.conn_id, "app": z.app, "amount_msat": z.amount_msat, "payment_hash": z.payment_hash,
            "state": z.state, "why": z.why, "taken_ms": z.taken_ms, "until_s": z.until_s, "can_retry": z.can_retry(now / 1000),
        })).collect();
        Ok(serde_json::json!({ "instant_on": s.instant_on, "off_pending": s.off_pending, "rows": rows, "unreported": s.instant_unreported() }).to_string())
    }

    // ── S71 (DP 2026-11-19 14:47 "Go on all subscription work"): LIJOX SUBSCRIPTIONS — the engine's surface ──────────
    // The page carries every request to the merchant's server and to the provider; every key, every signature, every
    // check and every record stays here. A refusal is thrown as JSON text {"code","reason"}: the merchant's own code
    // (format §15) when its server refused, WALLET when this wallet did, PLAN / INVOICE when what the merchant sent
    // does not pass the wallet's checks. Nothing here sends a payment: the page sends the checked invoice through
    // the ordinary send, and only after the wallet user tapped Pay.

    /// A scanned or pasted code. {"kind":"plan","url","host","signup"} for `lijoxsubs://…`;
    /// {"kind":"signin","host","path","k1","plan_id"} for `lijoxsubs-auth://…`.
    pub fn subs_code(&self, code: &str) -> Result<String, JsValue> {
        let t = code.trim();
        if t.len() >= 17 && t[..17].eq_ignore_ascii_case("lijoxsubs-auth://") {
            let (host, path, k1, plan_id) = subs_signin_parts(t).map_err(|e| subs_err("WALLET", e))?;
            return Ok(serde_json::json!({ "kind": "signin", "host": host, "path": path, "k1": k1, "plan_id": plan_id }).to_string());
        }
        let c = lij_core::subscriptions::parse_plan_code(t).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "kind": "plan", "url": c.url, "host": c.host, "signup": c.signup }).to_string())
    }

    /// The plan the page fetched from a plan code, checked, with what Review shows: {plan, host, signup, c, sub_key,
    /// terms_digest, existing:[{sub_key,c,state}], first_due_preview, schedule:[{n,due,price}], find:[c…]}.
    /// `c` is the count this wallet would use for a NEW subscription; `find` lists the counts (0–2) the wallet holds
    /// no record for — the page asks the merchant about each (subs_find_body) before Agree is offered, so a
    /// subscription whose records were lost is found again instead of made twice (format §10).
    pub fn subs_plan_review(&self, code: &str, plan_json: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let (pc, plan) = subs_checked_plan(code, plan_json)?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let mine: Vec<&lij_core::subscriptions::SubRecord> = s.subs.iter().filter(|r| r.plan.plan_key == plan.plan_key && r.plan.plan_id == plan.plan_id).collect();
        let mut c = 0u32; while mine.iter().any(|r| r.c == c) { c += 1; }
        let pk = subs_plan_key_bytes(&plan.plan_key)?;
        let sub_key = lij_core::subscriptions::public_hex(&root_key.subs_key(&pk, &plan.plan_id, c)).map_err(|e| subs_err("WALLET", e))?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let fp = &plan.terms.first_payment;
        let first_due = match fp.rule.as_str() { "on_date" => fp.date.unwrap_or(now), "after_days" => now + fp.days.unwrap_or(0) as u64 * 86_400, _ => now };
        let schedule: Vec<serde_json::Value> = (1..=4u32).filter(|n| plan.terms.payments.map(|p| *n <= p).unwrap_or(true))
            .map(|n| serde_json::json!({ "n": n, "due": lij_core::subscriptions::due(first_due, &plan.terms.every, n), "price": { "unit": plan.terms.price.unit, "amount": plan.terms.price_for(n) } })).collect();
        Ok(serde_json::json!({
            "plan": plan, "host": pc.host, "signup": pc.signup, "c": c, "sub_key": sub_key, "terms_digest": plan.terms.digest_hex(),
            "existing": mine.iter().map(|r| serde_json::json!({ "sub_key": r.sub_key, "c": r.c, "state": r.state })).collect::<Vec<_>>(),
            "first_due_preview": first_due, "schedule": schedule,
            "find": (0..=2u32).filter(|i| !mine.iter().any(|r| r.c == *i)).collect::<Vec<_>>(),
        }).to_string())
    }

    /// Lost records, words kept (format §10): the sync request for this wallet's key number `c` of the plan —
    /// {url, body}. The merchant answers UNKNOWN_SUBSCRIBER for a key it has never seen.
    pub fn subs_find_body(&self, code: &str, plan_json: &str, c: u32) -> Result<String, JsValue> {
        let (root_key, _storage) = self.subs_handles()?;
        let (_pc, plan) = subs_checked_plan(code, plan_json)?;
        if c > 2 { return Err(subs_err("WALLET", "the wallet looks for a lost subscription under its first three keys for a plan")); }
        let sk = root_key.subs_key(&subs_plan_key_bytes(&plan.plan_key)?, &plan.plan_id, c);
        let body = lij_core::subscriptions::sync_body(&sk, &plan.plan_id, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": format!("{}/sync", plan.server), "body": body }).to_string())
    }

    /// The merchant's answer to subs_find_body. UNKNOWN_SUBSCRIBER → {"found":false}. A subscription the merchant
    /// holds under this key → its record is written again from the answer (the payments it lists as paid, the first
    /// due date, the terms it is under) and {"found":true,"card":…} is answered. Any other refusal is thrown.
    pub fn subs_find_done(&self, code: &str, plan_json: &str, c: u32, answer_json: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let (pc, plan) = subs_checked_plan(code, plan_json)?;
        let v = match lij_core::subscriptions::read_answer(answer_json) {
            Ok(v) => v,
            Err(e) if e.code == "UNKNOWN_SUBSCRIBER" => return Ok(serde_json::json!({ "found": false }).to_string()),
            Err(e) => return Err(subs_err(&e.code, e.reason)),
        };
        let sk = root_key.subs_key(&subs_plan_key_bytes(&plan.plan_key)?, &plan.plan_id, c);
        let sub_key = lij_core::subscriptions::public_hex(&sk).map_err(|e| subs_err("WALLET", e))?;
        let view = lij_core::subscriptions::read_sync(&plan.plan_key, &v).map_err(|e| subs_err("BAD_ANSWER", e))?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        if s.find(&sub_key).is_none() {
            s.add(lij_core::subscriptions::SubRecord {
                sub_key: sub_key.clone(), c, plan: plan.clone(), host: pc.host.clone(), signup: pc.signup.clone(), receipt: None, first_due: view.first_due, agreed_at: now,
                state: "active".into(), payments: Vec::new(), needs_sync: true, plan_url: pc.url.clone(), last: None, change: None, accepted: None, terms_behind: None, behind: None, end: None, past_terms: Vec::new(), moved: Vec::new(),
            }).map_err(|e| subs_err("WALLET", e))?;
        }
        s.apply_sync_view(&sub_key, &view, now).map_err(|e| subs_err("WALLET", e))?;
        s.tidy(now);
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        log::info!("[subs] a subscription to {} was found again at the merchant under key {} of this wallet", plan.plan_id, c);
        let card = s.find(&sub_key).map(|r| r.card(now)).unwrap_or(serde_json::Value::Null);
        Ok(serde_json::json!({ "found": true, "card": card }).to_string())
    }

    /// The agreement, signed with this wallet's key for the plan: {url, body, c, sub_key}. Made when the wallet user
    /// taps Agree. No payment is made by agreeing.
    pub fn subs_agree_body(&self, code: &str, plan_json: &str, c: u32) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let (pc, plan) = subs_checked_plan(code, plan_json)?;
        let sk = root_key.subs_key(&subs_plan_key_bytes(&plan.plan_key)?, &plan.plan_id, c);
        let sub_key = lij_core::subscriptions::public_hex(&sk).map_err(|e| subs_err("WALLET", e))?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        if s.find(&sub_key).is_some() { return Err(subs_err("WALLET", "this wallet holds a subscription under this key already")); }
        let body = lij_core::subscriptions::agree_body(&sk, &plan, pc.signup.as_deref(), lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": format!("{}/agree", plan.server), "body": body, "c": c, "sub_key": sub_key }).to_string())
    }

    /// The merchant's answer to the agreement: its first due date must follow the terms and its receipt must be the
    /// plan key's; then the subscription is on record. Answers the card.
    pub fn subs_agree_done(&self, code: &str, plan_json: &str, c: u32, answer_json: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let (pc, plan) = subs_checked_plan(code, plan_json)?;
        let v = lij_core::subscriptions::read_answer(answer_json).map_err(|e| subs_err(&e.code, e.reason))?;
        let sk = root_key.subs_key(&subs_plan_key_bytes(&plan.plan_key)?, &plan.plan_id, c);
        let sub_key = lij_core::subscriptions::public_hex(&sk).map_err(|e| subs_err("WALLET", e))?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let agreed = lij_core::subscriptions::check_agreed(&plan, &sub_key, &v, now).map_err(|e| subs_err("BAD_ANSWER", e))?;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        s.add(lij_core::subscriptions::SubRecord {
            sub_key: sub_key.clone(), c, plan: plan.clone(), host: pc.host, signup: pc.signup, receipt: agreed.receipt, first_due: agreed.first_due, agreed_at: now,
            state: "active".into(), payments: Vec::new(), needs_sync: false, plan_url: pc.url, last: None, change: None, accepted: None, terms_behind: None, behind: None, end: None, past_terms: Vec::new(), moved: Vec::new(),
        }).map_err(|e| subs_err("WALLET", e))?;
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        log::info!("[subs] agreed: {} at {} (key {} of this wallet for the plan)", plan.plan_id, plan.server, c);
        Ok(s.find(&sub_key).map(|r| r.card(now)).unwrap_or(serde_json::Value::Null).to_string())
    }

    /// Every subscription's card, with LDK's word folded in for a payment on its way: {"subs":[…],"now"}.
    pub fn subs_list(&self) -> Result<String, JsValue> {
        let s = {
            let wallet = self.inner.lock().map_err(|e| subs_err("WALLET", format!("Lock error: {e}")))?;
            wallet.node().subs_reconciled(&subs_in_run).map_err(|e| subs_err("WALLET", e))?
        };
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        Ok(serde_json::json!({ "subs": s.subs.iter().map(|r| r.card(now)).collect::<Vec<_>>(), "now": now }).to_string())
    }

    /// The status request for one subscription — tagged, so it names no key: {url, n}. Asked at each notice and
    /// when Pay is tapped; nothing else is asked on a schedule (format §5).
    pub fn subs_status_url(&self, sub_key: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
        let n = r.first_unpaid();
        let k = subs_k(&root_key, r)?;
        Ok(serde_json::json!({ "url": format!("{}/status?{}", r.plan.server, lij_core::subscriptions::tagged_query(&r.plan.plan_id, &k, n)), "n": n }).to_string())
    }

    /// The merchant's status answer, taken in (a change of terms is kept only as an OFFER). Answers the card.
    /// UNKNOWN_TAG — the merchant's payment number is not this wallet's — marks the subscription for its sync and
    /// is thrown, so the page asks the sync next.
    pub fn subs_status_done(&self, sub_key: &str, answer_json: &str) -> Result<String, JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let v = match lij_core::subscriptions::read_answer(answer_json) {
            Ok(v) => v,
            Err(e) => {
                if e.code == "UNKNOWN_TAG" || e.code == "ALREADY_PAID" {
                    if let Some(r) = s.subs.iter_mut().find(|r| r.sub_key == sub_key) { r.needs_sync = true; }
                    lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
                }
                return Err(subs_err(&e.code, e.reason));
            }
        };
        let view = { let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?; lij_core::subscriptions::read_status(&r.plan, &r.sub_key, r.first_due, &v).map_err(|e| subs_err("BAD_ANSWER", e))? };
        s.apply_status(sub_key, &view, now).map_err(|e| subs_err("WALLET", e))?;
        s.tidy(now);
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(s.find(sub_key).map(|r| r.card(now)).unwrap_or(serde_json::Value::Null).to_string())
    }

    /// The invoice request for the next unpaid payment — tagged: {url, n}. Refused here when Pay cannot be offered
    /// (the reason is the card's `why_not_pay`).
    pub fn subs_invoice_url(&self, sub_key: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
        if let Some(why) = r.why_not_pay(lij_core::tier2_wallet::now_ms() / 1000) { return Err(subs_err("WALLET", why)); }
        let n = r.first_unpaid();
        let k = subs_k(&root_key, r)?;
        Ok(serde_json::json!({ "url": format!("{}/invoice?{}", r.plan.server, lij_core::subscriptions::tagged_query(&r.plan.plan_id, &k, n)), "n": n }).to_string())
    }

    /// The merchant's invoice answer put through THE SIX CHECKS (format §6), for Review. Nothing is recorded.
    /// Answers the checked invoice {pr, n, payment_hash, payee, amount_msat, price_unit, price_amount, sat_per_unit,
    /// period_from, period_to, hold_s, expires_at}; a failed check is thrown with the code INVOICE.
    pub fn subs_invoice_check(&self, sub_key: &str, answer_json: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let inv = subs_check_invoice(&root_key, &s, sub_key, answer_json)?;
        serde_json::to_string(&inv).map_err(|e| subs_err("WALLET", e))
    }

    /// The wallet user tapped Pay on Review. The answer is checked AGAIN (never a page's copy of a check), and the
    /// payment number is recorded as on its way — refused when that number is paid or on its way already, and while
    /// the subscription waits for its sync after a restore. Answers {pr, payment_hash, amount_msat, n}: the page
    /// sends `pr` through the ordinary send. The outcome is then LDK's word (the record follows it by itself).
    pub fn subs_pay_begin(&self, sub_key: &str, answer_json: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let inv = subs_check_invoice(&root_key, &s, sub_key, answer_json)?;
        s.begin_payment(sub_key, &inv, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("WALLET", e))?;
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        log::info!("[subs] payment {} of {} is on its way (hash {}…)", inv.n, sub_key.get(..12).unwrap_or(sub_key), &inv.payment_hash[..16]);
        Ok(serde_json::json!({ "pr": inv.pr, "payment_hash": inv.payment_hash, "amount_msat": inv.amount_msat, "n": inv.n }).to_string())
    }

    /// The page's report that a send ended without paying. true when the record was turned back at once (LDK holds
    /// nothing on that hash and no try is running); false when it stays on its way.
    pub fn subs_pay_failed(&self, payment_hash: &str) -> Result<bool, JsValue> {
        let wallet = self.inner.lock().map_err(|e| subs_err("WALLET", format!("Lock error: {e}")))?;
        wallet.node().subs_pay_failed(payment_hash, &subs_in_run).map_err(|e| subs_err("WALLET", e))
    }

    /// The end the wallet user asked for, signed: {url, body}. `when` is "now" or "paid_period_end"; `refund_to` is
    /// JSON {"lnaddr":…} | {"pr":…} | {"addr":…} or "" (only a plan whose terms refund unused time takes one). The
    /// request is kept on the record and made again by subs_end_again at each open until the merchant answers OK.
    pub fn subs_end_body(&self, sub_key: &str, when: &str, refund_to: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let rt: Option<lij_core::subscriptions::RefundTo> = if refund_to.trim().is_empty() { None } else { Some(serde_json::from_str(refund_to).map_err(|e| subs_err("WALLET", format!("the refund address does not read: {e}")))?) };
        let (url, body) = {
            let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
            if rt.is_some() && r.plan.terms.ending.refund != "unused_time" { return Err(subs_err("WALLET", "this plan's terms give no refund")); }
            let sk = root_key.subs_key(&subs_plan_key_bytes(&r.plan.plan_key)?, &r.plan.plan_id, r.c);
            (format!("{}/end", r.plan.server), lij_core::subscriptions::end_body(&sk, &r.plan.plan_id, when, rt.as_ref(), now).map_err(|e| subs_err("WALLET", e))?)
        };
        // an end already on record: this is a NEW ADDRESS for a refund the merchant could not deliver (its status says
        // `expired`); otherwise the end is asked for the first time
        if s.find(sub_key).map(|r| r.end.is_some()).unwrap_or(false) {
            let rt = rt.ok_or_else(|| subs_err("WALLET", "the end was asked for already"))?;
            s.refund_readdress(sub_key, rt, now).map_err(|e| subs_err("WALLET", e))?;
        } else {
            s.end_asked(sub_key, when, rt, now).map_err(|e| subs_err("WALLET", e))?;
        }
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": url, "body": body }).to_string())
    }

    /// The same end, signed again with the time now — for the repeat at an open. {url, body}, or "null" when no end
    /// is waiting for the merchant's answer.
    pub fn subs_end_again(&self, sub_key: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
        let Some(e) = r.end.as_ref().filter(|e| !e.acked) else { return Ok("null".into()) };
        let sk = root_key.subs_key(&subs_plan_key_bytes(&r.plan.plan_key)?, &r.plan.plan_id, r.c);
        let body = lij_core::subscriptions::end_body(&sk, &r.plan.plan_id, &e.when, e.refund_to.as_ref(), lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": format!("{}/end", r.plan.server), "body": body }).to_string())
    }

    /// The merchant's answer to the end. Answers the card.
    pub fn subs_end_done(&self, sub_key: &str, answer_json: &str) -> Result<String, JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let v = lij_core::subscriptions::read_answer(answer_json).map_err(|e| subs_err(&e.code, e.reason))?;
        let (ends, refund) = lij_core::subscriptions::read_end(&v).map_err(|e| subs_err("BAD_ANSWER", e))?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        s.end_acked(sub_key, ends, refund, now).map_err(|e| subs_err("WALLET", e))?;
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(s.find(sub_key).map(|r| r.card(now)).unwrap_or(serde_json::Value::Null).to_string())
    }

    /// The wallet user took back an end the merchant has not answered. Answers the card.
    pub fn subs_end_take_back(&self, sub_key: &str) -> Result<String, JsValue> {
        self.subs_edit(sub_key, |s, _now| s.end_taken_back(sub_key))
    }

    /// Accept the change of terms the merchant offers, signed: {url, body}.
    pub fn subs_accept_body(&self, sub_key: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
        let c = r.change.as_ref().ok_or_else(|| subs_err("WALLET", "no change is offered"))?;
        let sk = root_key.subs_key(&subs_plan_key_bytes(&r.plan.plan_key)?, &r.plan.plan_id, r.c);
        let body = lij_core::subscriptions::accept_body(&sk, &r.plan.plan_id, &c.terms, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": format!("{}/accept", r.plan.server), "body": body }).to_string())
    }

    /// The merchant's answer to the accept: its receipt over the new terms must be the plan key's. The new terms
    /// then apply from their start, and never to a payment due before it. Answers the card.
    pub fn subs_accept_done(&self, sub_key: &str, answer_json: &str) -> Result<String, JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let v = lij_core::subscriptions::read_answer(answer_json).map_err(|e| subs_err(&e.code, e.reason))?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let receipt = {
            let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
            let c = r.change.as_ref().ok_or_else(|| subs_err("WALLET", "no change is offered"))?;
            lij_core::subscriptions::check_accepted(&r.plan.plan_id, &r.plan.plan_key, &c.terms, &r.sub_key, &v).map_err(|e| subs_err("BAD_ANSWER", e))?
        };
        s.accept_change(sub_key, receipt, now).map_err(|e| subs_err("WALLET", e))?;
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(s.find(sub_key).map(|r| r.card(now)).unwrap_or(serde_json::Value::Null).to_string())
    }

    /// The sync request, signed: {url, body}. Asked once per subscription after any restore, and when the merchant's
    /// payment number is not this wallet's.
    pub fn subs_sync_body(&self, sub_key: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
        let sk = root_key.subs_key(&subs_plan_key_bytes(&r.plan.plan_key)?, &r.plan.plan_id, r.c);
        let body = lij_core::subscriptions::sync_body(&sk, &r.plan.plan_id, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": format!("{}/sync", r.plan.server), "body": body }).to_string())
    }

    /// The merchant's sync answer, taken in: what it holds as paid is paid here too, and Pay may be offered again.
    /// Answers the card.
    pub fn subs_sync_done(&self, sub_key: &str, answer_json: &str) -> Result<String, JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let v = lij_core::subscriptions::read_answer(answer_json).map_err(|e| subs_err(&e.code, e.reason))?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let view = { let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?; lij_core::subscriptions::read_sync(&r.plan.plan_key, &v).map_err(|e| subs_err("BAD_ANSWER", e))? };
        s.apply_sync_view(sub_key, &view, now).map_err(|e| subs_err("WALLET", e))?;
        s.tidy(now);
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(s.find(sub_key).map(|r| r.card(now)).unwrap_or(serde_json::Value::Null).to_string())
    }

    /// The plan fetched again (from the card's `plan_url`) holds the terms the merchant says this subscription is
    /// under: they become the record's. For a merchant whose sync answer does not carry the terms itself.
    pub fn subs_adopt_terms(&self, sub_key: &str, plan_json: &str) -> Result<String, JsValue> {
        let host = { let (_k, storage) = self.subs_handles()?; lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?.find(sub_key).map(|r| r.host.clone()).ok_or_else(|| subs_err("WALLET", "no such subscription"))? };
        let plan = lij_core::subscriptions::check_plan(plan_json, &host).map_err(|e| subs_err("PLAN", e))?;
        self.subs_edit(sub_key, |s, now| s.adopt_terms(sub_key, &plan, now))
    }

    /// v418: THE WALLET USER'S TAP on terms the merchant holds this subscription under and this wallet could not show
    /// it had signed for (the card's `behind`): they become the record's terms. Answers the card.
    pub fn subs_behind_use(&self, sub_key: &str) -> Result<String, JsValue> {
        self.subs_edit(sub_key, |s, now| s.behind_use(sub_key, now))
    }

    /// An ended subscription is taken off the list. Answers the list.
    pub fn subs_forget(&self, sub_key: &str) -> Result<String, JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        s.forget(sub_key).map_err(|e| subs_err("WALLET", e))?;
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        self.subs_list()
    }

    /// Sign-in on the merchant's website (format §11): the code the page showed, answered with this wallet's key for
    /// that plan — {url, merchant_name, plan_name}; the page calls the url. Only for a plan this wallet subscribes
    /// to, and only on that plan's own host.
    pub fn subs_signin(&self, code: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let (host, path, k1, plan_id) = subs_signin_parts(code.trim()).map_err(|e| subs_err("WALLET", e))?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.subs.iter().filter(|r| r.host == host && r.plan.plan_id == plan_id).max_by_key(|r| (r.state != "ended", r.c))
            .ok_or_else(|| subs_err("WALLET", "this wallet holds no subscription to that plan on that site"))?;
        let sk = root_key.subs_key(&subs_plan_key_bytes(&r.plan.plan_key)?, &r.plan.plan_id, r.c);
        let (sub_key, sig) = lij_core::subscriptions::signin(&sk, &host, &k1).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": format!("https://{host}{path}?k1={k1}&sub_key={sub_key}&sig={sig}"), "merchant_name": r.plan.terms.merchant_name, "plan_name": r.plan.terms.plan_name }).to_string())
    }

    /// The reminder times for the wallet's own provider (format §12): {times:[…], record_id}. `utc_offset_min` is the
    /// phone's offset east of UTC in minutes. The page signs `record_id` (lsp_proof, action wake-schedule) and posts
    /// the list; an empty list deletes what the provider holds. The provider is told times only.
    pub fn subs_wake_times(&self, utc_offset_min: i32) -> Result<String, JsValue> {
        use sha2::{Digest, Sha256};
        let (_root_key, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let times = s.reminder_times(lij_core::tier2_wallet::now_ms() / 1000, utc_offset_min as i64 * 60);
        let joined = times.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(",");
        Ok(serde_json::json!({ "times": times, "record_id": format!("wake:{}:{}", times.len(), hex::encode(Sha256::digest(joined.as_bytes()))) }).to_string())
    }

    // ── A wallet user who sells ("Plans you sell", format §13) ──

    /// The seller's side as the page shows it: {on, plan_key, next_index, plans:[{plan_id, closed, versions:[{terms,
    /// terms_sig, terms_digest, made_at}]}], subscribers, waiting, received}.
    pub fn subs_seller_info(&self) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let mut s = lij_core::subs_seller::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        if s.age_out(lij_core::tier2_wallet::now_ms() / 1000) { lij_core::subs_seller::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?; }
        let plans: Vec<serde_json::Value> = s.plans.iter().map(|p| serde_json::json!({ "plan_id": p.plan_id, "closed": p.closed,
            "versions": p.versions.iter().map(|v| serde_json::json!({ "terms": v.terms, "terms_sig": v.terms_sig, "terms_digest": v.terms.digest_hex(), "made_at": v.made_at })).collect::<Vec<_>>() })).collect();
        Ok(serde_json::json!({ "on": s.on, "plan_key": lij_core::subscriptions::public_hex(&root_key.subs_seller_key()).map_err(|e| subs_err("WALLET", e))?, "next_index": s.next_index,
            "plans": plans, "subscribers": s.subscribers, "waiting": s.waiting, "received": s.received, "node": s.plans_node(), "former_nodes": s.former_nodes() }).to_string())
    }

    pub fn subs_seller_set_on(&self, on: bool) -> Result<(), JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let mut s = lij_core::subs_seller::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        s.on = on;
        lij_core::subs_seller::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))
    }

    /// A new plan, or a new version of one, signed with the selling key. `terms_json` is the draft (its version, its
    /// pay_by and its nodes are set here: a LiJ seller's plan is paid by Lightning to `provider_node`). Answers what
    /// the sidecar publishes: {plan_id, plan_key, terms, terms_sig, terms_digest}.
    pub fn subs_seller_sign_plan(&self, plan_id: &str, terms_json: &str, provider_node: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let mut draft: serde_json::Value = serde_json::from_str(terms_json).map_err(|e| subs_err("PLAN", format!("the terms do not read: {e}")))?;
        // the three terms the engine sets are filled in so the draft reads as terms
        draft["terms_version"] = 1.into(); draft["pay_by"] = serde_json::json!(["lightning"]); draft["lightning"] = serde_json::json!({ "nodes": [provider_node] });
        if let Some(o) = draft.as_object_mut() { o.remove("onchain"); }
        let terms: lij_core::subscriptions::Terms = serde_json::from_value(draft).map_err(|e| subs_err("PLAN", format!("the terms do not read: {e}")))?;
        let seller_sk = root_key.subs_seller_key();
        let mut s = lij_core::subs_seller::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let signed = s.sign_plan(&seller_sk, plan_id, terms, provider_node, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("PLAN", e))?;
        lij_core::subs_seller::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "plan_id": plan_id, "plan_key": lij_core::subscriptions::public_hex(&seller_sk).map_err(|e| subs_err("WALLET", e))?,
            "terms": signed.terms, "terms_sig": signed.terms_sig, "terms_digest": signed.terms.digest_hex() }).to_string())
    }

    /// A plan stops (or again starts) taking new subscribers. The subscribers it has are not touched.
    pub fn subs_seller_close_plan(&self, plan_id: &str, closed: bool) -> Result<(), JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let mut s = lij_core::subs_seller::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        s.plans.iter_mut().find(|p| p.plan_id == plan_id).ok_or_else(|| subs_err("WALLET", "no such plan"))?.closed = closed;
        lij_core::subs_seller::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))
    }

    /// `count` new selling hashes for the provider, each signed with the selling key: JSON [{hash, secret, expires,
    /// index, sig}]. The page registers them under the wallet's selling name (lnurlp_auth, action lnurl-register).
    pub fn subs_seller_prepare_hashes(&self, count: u32, start_hint: Option<u32>) -> Result<String, JsValue> {
        let wallet = self.inner.lock().map_err(|e| subs_err("WALLET", format!("Lock error: {e}")))?;
        wallet.node().subs_seller_prepare_hashes(count, start_hint).map_err(|e| subs_err("WALLET", e))
    }

    /// The sidecar's list of this seller's subscribers, checked one by one (each agreement's own signature, under
    /// terms this phone signed), and the work that follows: {plan_key, receipts:[…], tags:[…], refused:[…],
    /// subscribers}. The page hands `receipts` and `tags` back to the sidecar.
    pub fn subs_seller_work(&self, state_json: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let state: serde_json::Value = serde_json::from_str(state_json).map_err(|e| subs_err("BAD_ANSWER", format!("the sidecar's list does not read: {e}")))?;
        let mut s = lij_core::subs_seller::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let out = s.work(&root_key.subs_seller_key(), &state).map_err(|e| subs_err("WALLET", e))?;
        lij_core::subs_seller::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(out.to_string())
    }

    /// THE SELLER'S DECISION on a payment held on a selling hash: taken only when `description` (what the provider
    /// says the invoice on that hash was) carries a known subscriber's tag for a payment number that subscriber has
    /// not paid; else sent back to the payer. `description` empty = the provider named none. JSON as
    /// lij_core::node::subs_seller_take.
    pub fn subs_seller_take(&self, hash: &str, description: &str, invoice_msat: f64, last: bool) -> Result<String, JsValue> {
        let wallet = self.inner.lock().map_err(|e| subs_err("WALLET", format!("Lock error: {e}")))?;
        let d = if description.is_empty() { None } else { Some(description) };
        wallet.node().subs_seller_take(hash, d, invoice_msat.max(0.0) as u64, last).map_err(|e| subs_err("WALLET", e))
    }

    /// A subscriber's end, checked before the seller is shown a refund to pay: {when, refund_to}. The end must carry
    /// the subscription key's own signature — the sidecar's word alone moves no money.
    pub fn subs_seller_check_end(&self, plan_id: &str, end_json: &str) -> Result<String, JsValue> {
        let end: serde_json::Value = serde_json::from_str(end_json).map_err(|e| subs_err("BAD_ANSWER", e))?;
        let (when, refund_to) = lij_core::subs_seller::check_end(plan_id, &end).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "when": when, "refund_to": refund_to }).to_string())
    }

    // ── v417 (format round 6; DP 2026-12-15 "agreed with all six. Go."): a seller's plans move to another provider ──

    /// The `move-in` request for the NEW provider's sidecar: every version of every plan signed again for
    /// `new_node`, with its dates. Nothing is kept on this phone by this call.
    pub fn subs_seller_move_in(&self, new_node: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subs_seller::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        Ok(s.move_in_request(&root_key.subs_seller_key(), new_node).map_err(|e| subs_err("PLAN", e))?.to_string())
    }

    /// The subscribers of one plan as carried entries, each signed with the selling key ({entries, refused}).
    /// `state_json` is the OLD sidecar's `state` answer, or "" to use this phone's own records.
    pub fn subs_seller_carried(&self, plan_id: &str, state_json: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subs_seller::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let state: Option<serde_json::Value> = if state_json.trim().is_empty() { None } else { Some(serde_json::from_str(state_json).map_err(|e| subs_err("BAD_ANSWER", format!("the sidecar's list does not read: {e}")))?) };
        Ok(s.carried(&root_key.subs_seller_key(), plan_id, state.as_ref()).map_err(|e| subs_err("WALLET", e))?.to_string())
    }

    /// The new provider's sidecar holds the moved plans: from here they are this phone's plans. True when anything
    /// changed.
    pub fn subs_seller_move_keep(&self, new_node: &str) -> Result<bool, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let mut s = lij_core::subs_seller::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let changed = s.move_keep(&root_key.subs_seller_key(), new_node).map_err(|e| subs_err("PLAN", e))?;
        if changed { lij_core::subs_seller::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?; }
        Ok(changed)
    }

    /// The "moved" record of one plan, signed with the selling key: where it is served now and the node paid now.
    pub fn subs_seller_moved_record(&self, plan_id: &str, server: &str, node: &str) -> Result<String, JsValue> {
        let (root_key, _storage) = self.subs_handles()?;
        Ok(lij_core::subscriptions::sign_moved(&root_key.subs_seller_key(), plan_id, server, &node.to_ascii_lowercase(), lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("PLAN", e))?.to_string())
    }

    /// The "closed" record of one plan, signed with the selling key: the seller ended it.
    pub fn subs_seller_closed_record(&self, plan_id: &str) -> Result<String, JsValue> {
        let (root_key, _storage) = self.subs_handles()?;
        Ok(lij_core::subscriptions::sign_closed(&root_key.subs_seller_key(), plan_id, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("PLAN", e))?.to_string())
    }

    /// The Nostr event that carries a record of this seller's plan, written and signed by the selling key.
    pub fn subs_seller_notice_event(&self, plan_id: &str, record_json: &str) -> Result<String, JsValue> {
        let (root_key, _storage) = self.subs_handles()?;
        let record: serde_json::Value = serde_json::from_str(record_json).map_err(|e| subs_err("WALLET", format!("the record does not read: {e}")))?;
        lij_core::subscriptions::notice_event(&root_key.subs_seller_key(), plan_id, &record, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("WALLET", e))
    }

    /// A SUBSCRIBER'S WALLET FOLLOWS A "MOVED" RECORD, step 1: the record is checked against the plan key, and the
    /// sync request for the NEW server is signed. → {url, body, server, node}. Nothing is changed.
    pub fn subs_moved_begin(&self, sub_key: &str, record_json: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
        let rec = lij_core::subscriptions::read_moved(record_json, &r.plan.plan_id, &r.plan.plan_key).map_err(|e| subs_err("MOVED", e))?;
        if r.moved.last().map(|m| rec.ts <= m.ts).unwrap_or(false) { return Err(subs_err("MOVED", "this wallet followed a newer moved record already")); }
        let sk = root_key.subs_key(&subs_plan_key_bytes(&r.plan.plan_key)?, &r.plan.plan_id, r.c);
        let body = lij_core::subscriptions::sync_body(&sk, &r.plan.plan_id, lij_core::tier2_wallet::now_ms() / 1000).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": format!("{}/sync", rec.server), "body": body, "server": rec.server, "node": rec.node }).to_string())
    }

    /// Step 2: the new server's sync answer. The plan's server and terms are replaced only when every check of
    /// `take_moved` holds; anything else leaves the record as it was. Answers the card.
    pub fn subs_moved_done(&self, sub_key: &str, record_json: &str, answer_json: &str) -> Result<String, JsValue> {
        let (_root_key, storage) = self.subs_handles()?;
        let v = lij_core::subscriptions::read_answer(answer_json).map_err(|e| subs_err(&e.code, e.reason))?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let (rec, view, later) = {
            let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
            (lij_core::subscriptions::read_moved(record_json, &r.plan.plan_id, &r.plan.plan_key).map_err(|e| subs_err("MOVED", e))?,
             lij_core::subscriptions::read_sync(&r.plan.plan_key, &v).map_err(|e| subs_err("BAD_ANSWER", e))?,
             lij_core::subscriptions::read_later(&r.plan.plan_key, &v).map_err(|e| subs_err("BAD_ANSWER", e))?)
        };
        s.take_moved(sub_key, &rec, &view, later.as_ref(), now).map_err(|e| subs_err("MOVED", e))?;
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(s.find(sub_key).map(|r| r.card(now)).unwrap_or(serde_json::Value::Null).to_string())
    }

    /// A "closed" record of the plan key, found when the plan server does not answer: the subscription has ended.
    pub fn subs_closed_take(&self, sub_key: &str, record_json: &str) -> Result<String, JsValue> {
        let ts = {
            let (_k, storage) = self.subs_handles()?;
            let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
            let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
            lij_core::subscriptions::read_closed(record_json, &r.plan.plan_id, &r.plan.plan_key).map_err(|e| subs_err("MOVED", e))?
        };
        self.subs_edit(sub_key, |s, now| s.take_closed(sub_key, ts, now))
    }

    /// What this subscription's wallet asks a Nostr relay for when its plan server does not answer.
    pub fn subs_notice_filter(&self, sub_key: &str) -> Result<String, JsValue> {
        let (_k, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
        Ok(lij_core::subscriptions::notice_filter(&r.plan.plan_id, &r.plan.plan_key).to_string())
    }

    /// An event a relay answered with, checked: it must be the plan key's own event for this plan. → the record it
    /// carries, as text (a moved record goes to subs_moved_begin, a closed one to subs_closed_take).
    pub fn subs_notice_read(&self, sub_key: &str, event_json: &str) -> Result<String, JsValue> {
        let (_k, storage) = self.subs_handles()?;
        let s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
        lij_core::subscriptions::read_notice(event_json, &r.plan.plan_id, &r.plan.plan_key).map_err(|e| subs_err("MOVED", e))
    }

    /// The seller ended this subscription and owes a refund: the address it is to be paid to, signed like any end.
    /// `refund_to` is JSON {"lnaddr":…} | {"pr":…} | {"addr":…}. → {url, body}; kept and repeated by subs_end_again
    /// until the merchant answers (subs_end_done).
    pub fn subs_refund_address_body(&self, sub_key: &str, refund_to: &str) -> Result<String, JsValue> {
        let (root_key, storage) = self.subs_handles()?;
        let now = lij_core::tier2_wallet::now_ms() / 1000;
        let mut s = lij_core::subscriptions::load(storage.as_ref()).map_err(|e| subs_err("WALLET", e))?;
        let rt: lij_core::subscriptions::RefundTo = serde_json::from_str(refund_to).map_err(|e| subs_err("WALLET", format!("the refund address does not read: {e}")))?;
        let (url, body) = {
            let r = s.find(sub_key).ok_or_else(|| subs_err("WALLET", "no such subscription"))?;
            let sk = root_key.subs_key(&subs_plan_key_bytes(&r.plan.plan_key)?, &r.plan.plan_id, r.c);
            (format!("{}/end", r.plan.server), lij_core::subscriptions::end_body(&sk, &r.plan.plan_id, "now", Some(&rt), now).map_err(|e| subs_err("WALLET", e))?)
        };
        s.refund_address_after_end(sub_key, rt, now).map_err(|e| subs_err("WALLET", e))?;
        lij_core::subscriptions::save(storage.as_ref(), &s).map_err(|e| subs_err("WALLET", e))?;
        Ok(serde_json::json!({ "url": url, "body": body }).to_string())
    }

    /// v166 (#29-4b): raw pending list for the bump UI (storage-only).
    pub fn list_pending_json(&self) -> Result<String, JsValue> {
        let storage = LocalStorage;
        let pending = lij_core::tier2_wallet::load_pending(&storage);
        serde_json::to_string(&pending).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v166 (#29-4b): RBF-replace one of OUR pending on-chain sends at a
    /// higher fee. Same inputs, same destination; the delta comes out of the
    /// change. The engine enforces BIP-125 economics and answers with
    /// actionable minimum/maximum sat/vB messages on violation.
    pub fn bump_onchain_send(&self, old_txid: String, new_fee_rate_sat_per_kw: u32) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("bump_onchain_send", async move {
            let (root_key, independent, network) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            let storage = t2_storage(&root_key);   // v263: the view is encrypted at rest (v256)
            let view = lij_core::tier2_wallet::load_view(storage.as_ref())
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
            let prev = pending
                .iter()
                .find(|p| p.txid == old_txid)
                .ok_or_else(|| JsValue::from_str(
                    "that send is not pending anymore — it may have confirmed; refresh",
                ))?;
            let result = lij_core::onchain_send::build_and_send_bump(
                &root_key,
                independent,
                network,
                prev,
                new_fee_rate_sat_per_kw,
                &view,
                &pending,
            )
            .await
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let dest_addr_keep = prev.dest_addr.clone();
            let dest_sats_keep = prev.dest_sats;
            let dests_keep = prev.dests.clone();   // v305: every recipient rides the replacement's record
            {
                let storage2: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&root_key);   // v256
                t2_note_send(storage2.as_ref(), &result.txid, &result.raw_hex, dest_addr_keep.as_deref(), &dests_keep);   // v298: the replacement, kept whole; its sp1 too · v306: its recipients
                let mut list = lij_core::tier2_wallet::load_pending(storage2.as_ref());
                list.retain(|p| p.txid != old_txid);
                list.push(lij_core::tier2_wallet::PendingTx {
                    txid: result.txid.clone(),
                    spent_outpoints: result.spent_outpoints.clone(),
                    delta_sats: -((result.amount_sats as i64) + (result.fee_sats as i64)),
                    direction: lij_core::tier2_wallet::TxDirection::Sent,
                    kind: lij_core::tier2_wallet::TxKind::Onchain,
                    created_at_ms: lij_core::tier2_wallet::now_ms(),
                    broadcast_seen: false,
                    raw_tx_hex: None,
                    change_outpoint: result.change_outpoint.clone(),
                    change_value_sats: result.change_sats,
                    change_index: result.change_index,
                    dest_addr: dest_addr_keep,
                    dest_sats: dest_sats_keep,
                    fee_sats: Some(result.fee_sats),
                    fee_rate_sat_per_kw: Some(new_fee_rate_sat_per_kw),
                    dests: dests_keep,
                });
                lij_core::tier2_wallet::save_pending(storage2.as_ref(), &list)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
            }
            let body = result
                .to_json()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&format!(
                "{{\"replaced\":\"{}\",\"result\":{}}}",
                old_txid, body
            )))
        })
    }

    /// v105 dev/recovery tool: roll the Tier-2 scan cursor back so the next
    /// background sync re-walks blocks from `from_height` (inclusive) to tip.
    /// Use when a block was scanned before its matching script entered the
    /// watch window (e.g. a sweep paid an address past the old gap) — the
    /// counter-aware window above makes the re-walk actually match this time.
    /// Pure storage operation (no wallet lock). Floors at the birthday; no-op
    /// if the cursor is already at or below the target. Returns the persisted
    /// cursor as JSON. Balances/history may look odd for the few seconds the
    /// re-walk takes; the next completed sync restores full truth.
    #[wasm_bindgen]
    pub fn tier2_rescan_from(&self, from_height: f64) -> Result<String, JsValue> {
        // v257 (DP: rescan = rebuild, explicit): clear the ledger and read again from the tip
        // down to the chosen height (or the existing birthday if it is lower). The next sync
        // call opens the walk; the face shows it from the first batch.
        if !(from_height.is_finite() && from_height >= 1.0) {
            return Err(JsValue::from_str("from_height must be a positive block height"));
        }
        let storage: Arc<dyn lij_core::storage::LijStorage> = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            t2_storage(&wallet.onchain_handles().0)
        };
        let mut view = lij_core::tier2_wallet::load_view(storage.as_ref())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let h = from_height as u32;
        let old_birthday = lij_core::tier2_wallet::rescan_from(&mut view, h, js_sys::Date::now() as u64);   // v348: the silent-payment floor follows the chosen height
        lij_core::tier2_wallet::save_view(storage.as_ref(), &view)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        log::info!("[tier2] v257 rescan: ledger cleared; reading again from the tip down to {} (was {})", view.cursor.birthday, old_birthday);
        Ok(format!(r#"{{"ok":true,"birthday":{},"previous_birthday":{}}}"#, view.cursor.birthday, old_birthday))
    }

    #[wasm_bindgen]
    pub fn peek_channel_index(&self) -> Result<f64, JsValue> {
        let wallet = self
            .inner
            .lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        let v = wallet
            .node()
            .signer_provider()
            .peek_index()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(v as f64)
    }

    /// Session 23 Option B (allocator unification, the other direction):
    /// the frontend reserves receive-index territory. Raises the shared
    /// allocator floor to index+1 on the LIVE counter instance, so the
    /// signer can never issue an index at or below a shown/used receive
    /// address. No-op when the allocator is already past it.
    #[wasm_bindgen]
    pub fn reserve_onchain_index(&self, index: f64) -> Result<(), JsValue> {
        if !(index.is_finite() && index >= 0.0) {
            return Err(JsValue::from_str("index must be a non-negative integer"));
        }
        let idx = index as u32;
        let floor = idx
            .checked_add(1)
            .ok_or_else(|| JsValue::from_str("index overflow"))?;
        let wallet = self
            .inner
            .lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet
            .node()
            .signer_provider()
            .raise_index_floor(floor)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Session 23 (1b engine half): version of the last vault push, read
    /// from KEY_BACKUP_VERSION (u64 BE). Returns 0 when no push has ever
    /// happened. Feeds the standing Backup drilldown row
    /// ("vault · vNNN · synced").
    #[wasm_bindgen]
    pub fn last_backup_version(&self) -> Result<f64, JsValue> {
        match lij_core::storage::LijStorage::get(
            &LocalStorage,
            lij_core::storage::KEY_BACKUP_VERSION,
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))?
        {
            Some(bytes) if bytes.len() == 8 => {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(&bytes);
                Ok(u64::from_be_bytes(buf) as f64)
            }
            Some(_) => Err(JsValue::from_str("backup version malformed")),
            None => Ok(0.0),
        }
    }

    /// Network-free receive address at `index` (BIP84 m/84'/{coin}'/0'/0/index).
    /// Synchronous + offline: derives from the seed only, so receiving never
    /// depends on a chain scan. The frontend persists the index and reconciles
    /// it upward whenever a scan succeeds, advancing per receive to avoid reuse.
    #[wasm_bindgen]
    pub fn next_receive_address(&self, index: f64) -> Result<String, JsValue> {
        if !(index.is_finite() && index >= 0.0) {
            return Err(JsValue::from_str("index must be a non-negative integer"));
        }
        let idx = index as u32;
        let wallet = self
            .inner
            .lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        let (root_key, _independent, network) = wallet.onchain_handles();
        lij_core::onchain_scan::receive_address_at(&root_key, idx, network)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Chunk 1 (receive watcher): query a single watched address for incoming
    /// outputs — INCLUDING 0-conf mempool ones — via the independent Esplora
    /// quorum. The confirmed-block BIP158 scanner is mempool-blind by design, so
    /// this is the ONLY mempool-aware path, deliberately narrow: it is called
    /// only for an address the user is actively awaiting payment on (an open
    /// expectation row), never across the whole wallet. Returns a JSON array of
    /// { txid, vout, value_sats, confirmed } — the frontend turns unconfirmed
    /// entries into a pending-inbound alert-bar amount and flips the awaiting
    /// row; confirmed entries are left for the scanner to fold in normally.
    ///
    /// Privacy note: this reveals the queried address to the quorum endpoints.
    /// That address was just shown to a payer, the query only fires for actively
    /// awaited addresses, and the endpoint is user-configurable (own node →
    /// zero leak). The wallet-wide BIP158 model is untouched.
    ///
    /// v302 (S54): `own_base` = the Address watcher row's own Esplora server (None = the public explorers in
    /// turn, as v301); `own_only` = the row's "Only my server" switch (no fallback). The report of each check is
    /// kept for watch_report(). A page from before v302 passes the address alone — no own server, as before.
    #[wasm_bindgen]
    pub fn watch_address_inbound(&self, address: String, own_base: Option<String>, own_only: Option<bool>) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("watch_address_inbound", async move {
            let independent = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let (_rk, independent, _net) = wallet.onchain_handles();
                independent
            };
            let res = independent
                .fetch_address_utxos_watch_via(&address, own_base.as_deref(), own_only.unwrap_or(false))   // v302: own server first, the explorers as the fallback
                .await;
            if let Ok(mut r) = WATCH_REPORT.lock() { *r = independent.last_watch_report().to_json(); }
            let utxos = res.map_err(|e| JsValue::from_str(&e.to_string()))?;
            // Hand the frontend the raw per-output truth; it owns the
            // pending-inbound bookkeeping and dedup against the scanner.
            let items: Vec<String> = utxos
                .iter()
                .map(|u| {
                    format!(
                        "{{\"txid\":\"{}\",\"vout\":{},\"value_sats\":{},\"confirmed\":{}}}",
                        u.txid, u.vout, u.value_sats, u.confirmed
                    )
                })
                .collect();
            Ok(JsValue::from_str(&format!("[{}]", items.join(","))))
        })
    }

    /// v302 (S54): how the last receive-watch check went — {"answered_by":"own"|"public"|"","own_set",
    /// "own_error"|null,"own_resting","at_ms"}; "{}" before the first check. Read without the wallet lock.
    #[wasm_bindgen]
    pub fn watch_report(&self) -> String {
        WATCH_REPORT.lock().map(|r| if r.is_empty() { "{}".to_string() } else { r.clone() }).unwrap_or_else(|_| "{}".to_string())
    }

    /// v302 (S54): the Address watcher row's Save check — resolves to the server's tip height when `base` is a
    /// clean https address answering as an Esplora server (/blocks/tip/height, then /address/<a never-funded probe
    /// address>/utxo); rejects with the reason otherwise. Nothing of the user's is sent.
    #[wasm_bindgen]
    pub fn check_watch_server(&self, base: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("check_watch_server", async move {
            let (independent, network) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let (_rk, independent, network) = wallet.onchain_handles();
                (independent, network)
            };
            let tip = independent
                .check_watch_server(&base, network)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_f64(tip as f64))
        })
    }

    /// On-chain transaction history for the RECENT list. The trusted-node source
    /// was removed with the shim; this returns an empty list until Tier 2
    /// (client-side BIP158 filter matching) reconstructs history locally. Kept so
    /// the frontend RECENT wiring stays stable across the transition.
    /// v252 (S46, DP's #20 run): given a transaction id, find the output that pays one of
    /// THIS wallet's addresses (receive/change/legacy chains, a 200-wide window from the
    /// used frontier) and answer {"found":true,"address":..,"vout":n,"value_sats":..}. Used
    /// after recover-close: the LSP names the closing txid, the wallet finds its own
    /// output and opens a receive expectation on that address, so the 0-conf watcher shows
    /// the return in the mempool and the confirmed card on the block. A words-only restore
    /// does not know the pin index; this finds it from the transaction itself.
    #[wasm_bindgen]
    pub fn identify_own_output(&self, txid: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("identify_own_output", async move {
            let (root_key, independent, network) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&root_key);   // v256
            let view = lij_core::tier2_wallet::load_view(storage.as_ref())
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
            let short = txid.get(..12).unwrap_or(&txid).to_string();
            let tx = match independent.fetch_tx(&txid).await {
                Ok(t) => t,
                Err(e) => {
                    // v265 (S47, DP): every step of the recover-close watch is on the tape
                    log::warn!("[recover-watch] closing tx {short}…: not at the independent sources yet ({e})");
                    return Err(JsValue::from_str(&e.to_string()));
                }
            };
            // v265 (S47, DP): search the walk's fixed net first (every branch, 0..2,500 — the same
            // addresses the walk watches, cached), then the old sliding window above the frontier.
            let fixed = t2_scripts(&root_key, network, view.net_width.max(lij_core::tier2_wallet::NET_WIDTH)).await?;
            let sliding = lij_core::tier2::WalletScripts::build_sliding(
                &root_key,
                network,
                view.net_width.max(lij_core::tier2_wallet::NET_WIDTH),
                lij_core::tier2_wallet::next_index_for_chain(&view, &pending, lij_core::tier2::CHAIN_RECEIVE)
                    .max(lij_core::persisted_counter::peek_persisted(storage.as_ref())),
                lij_core::tier2_wallet::next_index_for_chain(&view, &pending, lij_core::tier2::CHAIN_CHANGE),
                lij_core::tier2_wallet::next_index_for_chain(&view, &pending, lij_core::tier2::CHAIN_LEGACY),
            )
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
            for (i, v) in tx.vouts.iter().enumerate() {
                let bytes = match hex::decode(&v.scriptpubkey) { Ok(b) => b, Err(_) => continue };
                let spk = bitcoin::ScriptBuf::from_bytes(bytes);
                if let Some((chain, index)) = fixed.owner_of(&spk).or_else(|| sliding.owner_of(&spk)) {
                    let addr = bitcoin::Address::from_script(&spk, network)
                        .map(|a| a.to_string())
                        .unwrap_or_default();
                    log::info!("[recover-watch] closing tx {short}…: our output #{i}, {} sats (chain {chain}, index {index})", v.value);
                    return Ok(JsValue::from_str(&format!(
                        r#"{{"found":true,"address":"{}","vout":{},"value_sats":{}}}"#, addr, i, v.value)));
                }
            }
            log::warn!("[recover-watch] closing tx {short}…: no output pays this wallet ({} outputs checked against {} addresses per branch)", tx.vouts.len(), view.net_width.max(lij_core::tier2_wallet::NET_WIDTH));
            Ok(JsValue::from_str(r#"{"found":false}"#))
        })
    }

    /// v261 (DP: the on-chain drill-down): everything the panel shows for one transaction — fee (sats,
    /// sat/vB), the inputs and outputs with which are ours, the counterparty address, the output type, mempool
    /// or block (with the header time). Answers JSON:
    /// {"txid","fee_sats","vsize","sat_vb","confirmed","height","time","our_in","our_out",
    ///  "address","address_type","outputs":[{"address","value","ours","type"}],"source","sp_address"}
    /// v298 (S52, DP 22:48 "build the drill-down from the block the wallet already downloaded" + 23:43 "Go on #2 and
    /// #3"): the details come from the wallet's own data — NO explorer is asked (until v298 every tap sent the txid
    /// to four public explorers). In order: the transaction kept whole (the walk and the scan keep every own
    /// transaction from its block; a send is kept at broadcast); else, for a ledger row from before v298, its block
    /// read once more from the wallet's block-filter server (`filter_base`: the page's lijFilterBases().walk; the
    /// header's work checked, the block bound to it, the transaction authentic by its txid; every own transaction in
    /// that block kept); else a pending transaction's own bytes, or a pending send's record (destination, fee). A
    /// transaction the ledger does not hold is looked up nowhere. `source` says which; `fee_sats` is 0 when an input
    /// is someone else's (its value is not the wallet's to know). `sp_address` (#3): the sp1 address a send from
    /// this phone was typed to — the chain shows only the taproot output it made.
    #[wasm_bindgen]
    pub fn tx_details(&self, txid: String, filter_base: Option<String>) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("tx_details", async move {
            let (root_key, _independent, network) = {
                let wallet = inner
                    .lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.onchain_handles()
            };
            let storage: Arc<dyn lij_core::storage::LijStorage> = t2_storage(&root_key);
            let txid = txid.trim().to_ascii_lowercase();
            let mut view = lij_core::tier2_wallet::load_view(storage.as_ref())
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
            let pend = pending.iter().find(|p| p.txid == txid).cloned();
            let marks = lij_core::tier2_wallet::load_marks(storage.as_ref()).unwrap_or_default();
            let is_sp1 = |d: &str| { let l = d.trim().to_ascii_lowercase(); l.starts_with("sp1") || l.starts_with("tsp1") };
            let sp_address: Option<String> = marks.sp_sends.get(&txid).cloned()
                .or_else(|| pend.as_ref().and_then(|p| p.dest_addr.clone()).filter(|d| is_sp1(d)));
            // v306: a send to several — every recipient as typed (the record, else the pending send's)
            let recipients: Vec<serde_json::Value> = marks.send_dests.get(&txid).cloned()
                .or_else(|| pend.as_ref().map(|p| p.dests.clone()).filter(|d| !d.is_empty()))
                .unwrap_or_default()
                .iter()
                .map(|(d, v)| serde_json::json!({ "dest": d, "value": v, "sp": is_sp1(d) }))
                .collect();
            let ledger_h = lij_core::tier2_wallet::ledger_height_of(&view, &txid);
            let mut source = "ledger";
            // v300: a kept transaction comes without its signatures, its full weight beside it
            let mut found: Option<(bitcoin::Transaction, u32, Option<u64>)> = lij_core::tx_store::get(storage.as_ref(), &txid).map(|k| (k.tx, k.height, Some(k.weight)));
            if found.is_none() {
                if let Some(h) = ledger_h {
                    let base = lij_core::tier2_sync::filter_base_or_default(filter_base.as_deref());
                    let http: Arc<dyn lij_core::independent::EsploraHttp> = Arc::new(WasmEsploraHttp::for_filter_walk());
                    found = lij_core::tier2_wallet::reread_own_tx(&http, &base, storage.as_ref(), &txid, h)
                        .await
                        .map_err(|e| JsValue::from_str(&e.to_string()))?
                        .map(|(t, h)| (t, h, None));
                    source = "block";
                    view = lij_core::tier2_wallet::load_view(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;   // the block time the re-read noted
                }
            }
            if found.is_none() {
                if let Some(p) = pend.as_ref() {
                    if let Some(t) = p.raw_tx_hex.as_deref().and_then(|hx| lij_core::tx_store::decode_checked(hx, &txid)) {
                        found = Some((t, 0, None)); source = "pending";
                    }
                }
            }
            let (tx, kept_h, kept_w) = match found {
                Some(x) => x,
                None => {
                    // a pending send recorded before v298 (no bytes kept): what this phone wrote down when it sent
                    if let Some(p) = pend.as_ref() {
                        let dest = p.dest_addr.clone().filter(|d| !is_sp1(d));
                        let out = serde_json::json!({
                            "txid": txid, "fee_sats": p.fee_sats.unwrap_or(0), "vsize": 0, "sat_vb": 0.0,
                            "confirmed": false, "height": null, "time": null, "our_in": 0, "our_out": 0,
                            "address": dest, "address_type": "", "outputs": [], "source": "pending-record", "sp_address": sp_address, "recipients": recipients,
                        });
                        return Ok(JsValue::from_str(&out.to_string()));
                    }
                    return Err(JsValue::from_str("not in this wallet's ledger — no lookup made"));
                }
            };
            let width = view.net_width.max(lij_core::tier2_wallet::NET_WIDTH);
            let scripts = t2_scripts(&root_key, network, width).await?;
            let ours = |spk_hex: &str| -> bool {
                match hex::decode(spk_hex) {
                    Ok(b) if !b.is_empty() => scripts.owner_of(&bitcoin::ScriptBuf::from_bytes(b)).is_some(),
                    _ => false,
                }
            };
            let store = lij_core::tx_store::load(storage.as_ref());
            let parents = |id: &str| -> Option<bitcoin::Transaction> {
                store.tx(id)
                    .or_else(|| pending.iter().find(|q| q.txid == id).and_then(|q| q.raw_tx_hex.as_deref()).and_then(|hx| lij_core::tx_store::decode_checked(hx, id)))
            };
            let height = ledger_h.or(if kept_h > 0 { Some(kept_h) } else { None });
            let (etx, fee_known) = lij_core::tier2_wallet::drill_tx(&view, &pending, &parents, &tx, network, height, kept_w);
            // v294 (S52, DP 21:49): ours = the m/84 net's scripts OR an outpoint the ledger holds as a coin — a
            // silent-payment coin (m/352) is never in the net (lij_core::tier2_wallet::tx_ownership).
            let own = lij_core::tier2_wallet::tx_ownership(&view, &etx, &ours);
            let (our_in, our_out) = (own.our_in, own.our_out);
            let mut outs = Vec::new();
            for (n, o) in etx.vouts.iter().enumerate() {
                outs.push(serde_json::json!({ "address": o.address, "value": o.value, "ours": own.outs_ours.get(n).copied().unwrap_or(false), "type": o.script_type }));
            }
            let fee = if fee_known { etx.fee } else { 0 };
            let vsize = if etx.weight > 0 { (etx.weight + 3) / 4 } else { 0 };
            let sat_vb = if vsize > 0 && fee > 0 { (fee as f64) / (vsize as f64) } else { 0.0 };
            // the address of record: a send → the output that isn't ours; a receive → our output;
            // a self-move (channel funding) → our funding output
            let pick = own.pick.and_then(|n| etx.vouts.get(n));
            let (address, address_type) = match pick { Some(o) => (o.address.clone(), o.script_type.clone()), None => (None, String::new()) };
            let out = serde_json::json!({
                "txid": etx.txid, "fee_sats": fee, "vsize": vsize, "sat_vb": (sat_vb * 10.0).round() / 10.0,
                "confirmed": etx.confirmed, "height": etx.block_height, "time": etx.block_time,
                "our_in": our_in, "our_out": our_out, "address": address, "address_type": address_type, "outputs": outs,
                "source": source, "sp_address": sp_address, "recipients": recipients,
            });
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// v300 (S52, DP 00:25 "if a wallet approaches 1000 transactions, some notification to the user should happen that
    /// lets them either delete old data or expand the size"): the kept transactions' state for the page —
    /// {"count","cap","near","bytes","oldest_height","steps"}; `near` = 90 % of the ceiling.
    #[wasm_bindgen]
    pub fn tx_keep_status(&self) -> Result<String, JsValue> {
        let storage: Arc<dyn lij_core::storage::LijStorage> = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            t2_storage(&wallet.onchain_handles().0)
        };
        serde_json::to_string(&lij_core::tx_store::status(storage.as_ref())).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v300: "expand the size" — the ceiling, one of the offered steps (1,000 / 2,000 / 4,000); a lower one trims the
    /// oldest at once. Answers the new status.
    #[wasm_bindgen]
    pub fn tx_keep_set_cap(&self, cap: u32) -> Result<String, JsValue> {
        let storage: Arc<dyn lij_core::storage::LijStorage> = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            t2_storage(&wallet.onchain_handles().0)
        };
        let st = lij_core::tx_store::set_cap(storage.as_ref(), cap as usize).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&st).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v300: "delete old data" — the kept transactions from blocks below `height` go (their rows read their block again
    /// when tapped); coins, balance and history are not touched. Answers how many went.
    #[wasm_bindgen]
    pub fn tx_keep_drop_before(&self, height: u32) -> Result<u32, JsValue> {
        let storage: Arc<dyn lij_core::storage::LijStorage> = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            t2_storage(&wallet.onchain_handles().0)
        };
        lij_core::tx_store::drop_before(storage.as_ref(), height).map(|n| n as u32).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen]
    pub fn onchain_history(&self) -> js_sys::Promise {
        timed_promise("onchain_history", async move { Ok::<JsValue, JsValue>(JsValue::from_str("[]")) })
    }

    /// Phase 10b — Send via LSP-provided route (Routing as a Service).
    ///
    /// Today's signature takes route_endpoint and route_macaroon as parameters.
    /// JS callers must look these up themselves (e.g., from a hardcoded test
    /// constant or from the wallet's active LSP record).
    ///
    /// FUTURE — LIJOX MARKETPLACE INTEGRATION:
    /// When the LIJOX marketplace UI ships and the user selects an LSP, the
    /// active LSP record will carry `route_endpoint` and `route_macaroon`
    /// (already added to LspInfo struct). At that point this method should be
    /// changed to:
    ///   pub fn send_payment_via_lsp_route(&self, bolt11: &str) -> js_sys::Promise
    /// and read the credentials from `wallet.active_lsp()` internally.
    /// See lsp.rs LspInfo for the field definitions.
    ///
    /// v8: refactored to release the wallet mutex during the HTTP fetch.
    /// Pattern: lock-prepare-unlock, fetch (no lock), lock-apply-unlock. Mirrors
    /// open_channel's structure. Required to prevent the mutex_no_threads panic
    /// observed in session 14 when LDK background_tick tried to acquire the
    /// wallet lock during a long-running Phase 10b POST.
    #[wasm_bindgen]
    pub fn send_payment_via_lsp_route(
        &self,
        bolt11: &str,
        route_endpoint: &str,
        route_macaroon_hex: &str,
    ) -> js_sys::Promise {
        let inner = self.inner.clone();
        let bolt11 = bolt11.to_string();
        let route_endpoint = route_endpoint.to_string();
        let route_macaroon_hex = route_macaroon_hex.to_string();
        timed_promise("send_payment_via_lsp_route", async move {
            // Phase 1: lock, prepare, release
            let prep = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node()
                    .prepare_lsp_route_request(&bolt11, &route_endpoint, &[], None)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?
            }; // mutex released here

            // Phase 2: HTTP fetch WITHOUT the wallet lock held
            let response_text = provider_route_build(&inner,   // v384
                &prep.url,
                &route_macaroon_hex,
                &prep.request_body,
            )
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            // Phase 3: lock, apply, release
            let result = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node()
                    .apply_lsp_route_and_send(&response_text, &prep)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?
            };

            let json = serde_json::to_string(&result)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v8: Send a Lightning payment via Phase 10b LSP routing with automatic
    /// retry-on-path-failure. On each attempt, the wallet asks the LSP for a
    /// route, submits the HTLC with a FRESH PaymentId, then polls the per-
    /// payment outcome map for the final result. If the result is PathFailed
    /// (a hop bounced the HTLC with temporary_channel_failure or similar), the
    /// failed (from, to) pubkey pair is appended to the excluded-pairs list,
    /// the old PaymentId is abandoned in LDK's OutboundPayments, and the next
    /// attempt asks the LSP to route around the failed hop with a new id.
    ///
    /// Up to `max_retries` attempts. Returns the final PaymentResult — either
    /// success (Sent), permanent failure (Failed or PathFailed with
    /// payment_failed_permanently=true), or "retries exhausted" if all
    /// max_retries attempts had path failures.
    ///
    /// Mutex discipline: the wallet lock is acquired briefly for prepare,
    /// apply, and abandon, then released for the HTTP fetch AND for the
    /// outcome polling loop. Background_tick and WS handlers can run while we
    /// wait, which is required for LDK to process the PaymentSent/PathFailed/
    /// Failed events from the peer messages and populate the outcome map.
    #[wasm_bindgen]
    pub fn send_payment_with_retries(
        &self,
        bolt11: &str,
        route_endpoint: &str,
        route_macaroon_hex: &str,
        max_retries: u32,
        progress_callback: &js_sys::Function,
        amount_sats_override: Option<u64>,
        amount_msat_override: Option<u64>,
    ) -> js_sys::Promise {
        let inner = self.inner.clone();
        let bolt11 = bolt11.to_string();
        let route_endpoint = route_endpoint.to_string();
        let route_macaroon_hex = route_macaroon_hex.to_string();
        let max_retries = max_retries.max(1); // at least one attempt
        // S45 (DP, "truly 0"): an exact millisat amount for a no-amount invoice.
        // It rides the single-path prepare only; MPP parts stay whole sats. The
        // sats override is derived from it when the page gives only msat.
        let amount_sats_override: Option<u64> = amount_sats_override.or(amount_msat_override.map(|m| m / 1000));
        let progress_callback = progress_callback.clone();
        timed_promise("send_payment_with_retries", async move {
            // v353 (S63, §3d): a fresh send starts with a fresh memory (a second press after a Stop learns nothing
            // from the first — the page's "Try N more" is continue_payment, which keeps it)
            send_memory_drop(&payment_hash_hex_of(&bolt11).unwrap_or_default());
            send_cancel_take(&payment_hash_hex_of(&bolt11).unwrap_or_default());   // v354: a fresh send, no stale Stop
            send_loop(inner, bolt11, route_endpoint, route_macaroon_hex, 1, max_retries, progress_callback, amount_sats_override, amount_msat_override).await
        })
    }

    /// v353 (S63, pathfinding r9 §3d — DP 2026-10-25 "after the 5th failed try, the wallet asks the user whether to keep
    /// trying (5 or 10 more), and the failed paths are not forgotten"): more tries of a send whose memory this engine
    /// holds. Every pair and node that refused stays avoided; new refusals join them; the attempt numbers continue
    /// ("6 of 10"). Refused when nothing is remembered for the invoice (a reload, a Stop, a success).
    pub fn continue_payment(
        &self,
        bolt11: &str,
        route_endpoint: &str,
        route_macaroon_hex: &str,
        more_tries: u32,
        progress_callback: &js_sys::Function,
        amount_sats_override: Option<u64>,
        amount_msat_override: Option<u64>,
    ) -> js_sys::Promise {
        let inner = self.inner.clone();
        let bolt11 = bolt11.to_string();
        let route_endpoint = route_endpoint.to_string();
        let route_macaroon_hex = route_macaroon_hex.to_string();
        let more_tries = more_tries.max(1);
        let amount_sats_override: Option<u64> = amount_sats_override.or(amount_msat_override.map(|m| m / 1000));
        let progress_callback = progress_callback.clone();
        timed_promise("continue_payment", async move {
            let hash_hex = match payment_hash_hex_of(&bolt11) { Some(h) => h, None => return Ok(payment_result_json(false, None, None, Some("continue: the invoice does not parse".into()))) };
            let used = match send_memory_get(&hash_hex) {
                Some(m) if !m.succeeded => m.tries_used,
                Some(_) => return Ok(payment_result_json(false, None, None, Some("continue: this payment already succeeded".into()))),
                None => return Ok(payment_result_json(false, None, None, Some("continue: nothing is remembered for this invoice — start the send again".into()))),
            };
            log::info!("[v353] continue_payment: {} more tr{} after {} used", more_tries, if more_tries == 1 { "y" } else { "ies" }, used);
            send_cancel_take(&hash_hex);   // v354: the user asked for more — a stale Stop does not apply
            send_loop(inner, bolt11, route_endpoint, route_macaroon_hex, used + 1, used + more_tries, progress_callback, amount_sats_override, amount_msat_override).await
        })
    }

    /// v353 (§3d): what this engine remembers of a send — JSON {tries_used, tries:[{attempt, hops, failed}], succeeded,
    /// permanent, held, started_ms, ended_ms} or null.
    pub fn send_memory_json(&self, bolt11_or_hash: &str) -> Result<String, JsValue> {
        let h = if bolt11_or_hash.len() == 64 && bolt11_or_hash.chars().all(|c| c.is_ascii_hexdigit()) { bolt11_or_hash.to_ascii_lowercase() } else { payment_hash_hex_of(bolt11_or_hash).unwrap_or_default() };
        Ok(send_memory_get(&h).map(|m| serde_json::to_string(&m).unwrap_or_else(|_| "null".into())).unwrap_or_else(|| "null".into()))
    }

    /// v354 (S63, r9 §3d): Stop DURING an extended run — the running loop ends before its next try (the try that is
    /// out finishes on its own: an HTLC in flight is LDK's to settle or fail back). The result then says "stopped by
    /// you", can_continue false. Answers whether a memory (a run) exists for the invoice.
    pub fn send_cancel(&self, bolt11_or_hash: &str) -> Result<bool, JsValue> {
        let h = if bolt11_or_hash.len() == 64 && bolt11_or_hash.chars().all(|c| c.is_ascii_hexdigit()) { bolt11_or_hash.to_ascii_lowercase() } else { payment_hash_hex_of(bolt11_or_hash).unwrap_or_default() };
        if h.is_empty() { return Ok(false); }
        send_cancel_set(&h);
        log::info!("[v354] send_cancel: {}… — the loop stops before its next try", &h[..16.min(h.len())]);
        Ok(send_memory_get(&h).is_some())
    }

    /// v353 (§3d): the memory is dropped — Stop, the Send screen closing, the invoice expiring. Answers whether one was held.
    pub fn send_memory_clear(&self, bolt11_or_hash: &str) -> Result<bool, JsValue> {
        let h = if bolt11_or_hash.len() == 64 && bolt11_or_hash.chars().all(|c| c.is_ascii_hexdigit()) { bolt11_or_hash.to_ascii_lowercase() } else { payment_hash_hex_of(bolt11_or_hash).unwrap_or_default() };
        Ok(send_memory_drop(&h))
    }

    /// v353 (S63, pathfinding r9 §3a/§3e — DP 2026-10-25): ONE signed routing report to the provider after a send ends,
    /// from the memory: every refusal (from, to, scid, msat, temporary|permanent) of every try, signed by the node key
    /// over a single-use challenge (the 0.112.0 shape: sha256("lij-registry-v1" ‖ "route-report" ‖ nonce ‖ pubkey ‖
    /// record_id), record_id = "<hash>:<count>:<sha256 of the sorted refusal lines>"). The adapter (0.113.0) writes the
    /// temporary refusals into its own LND's routing memory. The page calls this only with Privacy → LSP → Routing
    /// reports ON — Off means nothing is sent (§3e). Answers {ok, sent, refusals, status, body} as JSON; the memory is
    /// kept (the page clears it) so a "Try more" after a report still knows the failed paths.
    pub fn route_report(&self, bolt11_or_hash: &str, route_endpoint: &str, route_macaroon_hex: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let key = bolt11_or_hash.to_string();
        let route_endpoint = route_endpoint.to_string();
        let route_macaroon_hex = route_macaroon_hex.to_string();
        timed_promise("route_report", async move {
            let h = if key.len() == 64 && key.chars().all(|c| c.is_ascii_hexdigit()) { key.to_ascii_lowercase() } else { payment_hash_hex_of(&key).unwrap_or_default() };
            let m = match send_memory_get(&h) { Some(m) => m, None => return Ok(JsValue::from_str(r#"{"ok":false,"sent":false,"error":"nothing remembered for this invoice"}"#)) };
            let refusals: Vec<serde_json::Value> = m.tries.iter().filter_map(|t| t.failed.as_ref().map(|(from, to, scid, msat, code)| serde_json::json!({
                "attempt": t.attempt, "from": from, "to": to, "scid": scid.to_string(), "amount_msat": msat.to_string(), "code": code,
            }))).collect();
            if refusals.is_empty() { return Ok(JsValue::from_str(r#"{"ok":true,"sent":false,"refusals":0,"note":"no refusal to report"}"#)); }
            let refusals_json = serde_json::Value::Array(refusals.clone()).to_string();
            // v384 (F3a-1): inside the connection the report needs no challenge and no signature — the provider knows
            // whose connection it is. The web form below is sent only to a provider that does not serve it there.
            let inside_body = serde_json::json!({ "payment_hash": h, "tries_used": m.tries_used, "succeeded": m.succeeded, "failures": refusals }).to_string();
            if let Some(r) = lijox_inside(&inner, "lijox.route_report", &inside_body, 10_000).await {
                return Ok(JsValue::from_str(&match r {
                    Ok(t) => {
                        log::info!("[v384] routing report sent inside the connection: {} refusal(s) for {}… — provider: {}", refusals.len(), &h[..16.min(h.len())], t.chars().take(200).collect::<String>());
                        serde_json::json!({ "ok": true, "sent": true, "refusals": refusals.len(), "body": t, "form": "connection" })
                    }
                    Err(e) => serde_json::json!({ "ok": false, "sent": false, "refusals": refusals.len(), "error": e.to_string(), "form": "connection" }),
                }.to_string()));
            }
            let km = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().keys_manager_arc()
            };
            let auth_json = match lij_core::registry_client::route_report_auth(&km, &route_endpoint, &h, &refusals_json).await {
                Ok(j) => j,
                Err(e) => return Ok(JsValue::from_str(&serde_json::json!({ "ok": false, "sent": false, "error": format!("challenge/signature: {e}") }).to_string())),
            };
            let auth: serde_json::Value = serde_json::from_str(&auth_json).unwrap_or(serde_json::Value::Null);
            let body = serde_json::json!({
                "client_pubkey": auth.get("node_pubkey").cloned().unwrap_or(serde_json::Value::Null),
                "node_pubkey": auth.get("node_pubkey").cloned().unwrap_or(serde_json::Value::Null),
                "nonce": auth.get("nonce").cloned().unwrap_or(serde_json::Value::Null),
                "signature": auth.get("signature").cloned().unwrap_or(serde_json::Value::Null),
                "payment_hash": h,
                "tries_used": m.tries_used,
                "succeeded": m.succeeded,
                "failures": refusals,
            }).to_string();
            let url = format!("{}/v1/route/report", route_endpoint.trim_end_matches('/'));
            match lij_core::node::fetch_post_with_macaroon(&url, &route_macaroon_hex, &body).await {
                Ok(t) => {
                    log::info!("[v353] routing report sent: {} refusal(s) for {}… — provider: {}", refusals.len(), &h[..16.min(h.len())], t.chars().take(200).collect::<String>());
                    Ok(JsValue::from_str(&serde_json::json!({ "ok": true, "sent": true, "refusals": refusals.len(), "body": t }).to_string()))
                }
                Err(e) => Ok(JsValue::from_str(&serde_json::json!({ "ok": false, "sent": false, "refusals": refusals.len(), "error": e.to_string() }).to_string())),
            }
        })
    }
}

/// v353: the payment hash of an invoice, hex, lowercased.
fn payment_hash_hex_of(bolt11: &str) -> Option<String> {
    // BOLT 12 Step 1: the handle of an offer's invoice (`offerpay:<request id>`) names the kept invoice's payment hash
    if let Some(h) = lij_core::offers::handle_payment_hash(bolt11) { return h.map(hex::encode); }
    lij_core::invoice_facts::invoice_facts(bolt11).ok().map(|f| f.payment_hash.to_ascii_lowercase())
}

/// v353 (S63): the single-path retry loop of send_payment_with_retries, lifted out so continue_payment can run more
/// tries of the same send from its memory. Tries `first_attempt..=last_attempt`; the MPP gate and the in-flight guard
/// run once at the start, as before.
#[allow(clippy::too_many_arguments)]
async fn send_loop(
    inner: Arc<WalletLock>,
    bolt11: String,
    route_endpoint: String,
    route_macaroon_hex: String,
    first_attempt: u32,
    last_attempt: u32,
    progress_callback: js_sys::Function,
    amount_sats_override: Option<u64>,
    amount_msat_override: Option<u64>,
) -> Result<JsValue, JsValue> {
    let max_retries = last_attempt;
    // BOLT 12 Step 1: an offer's invoice carries its own amount — a typed amount never rides with the handle
    let (amount_sats_override, amount_msat_override) = if lij_core::offers::handle_id(&bolt11).is_some() { (None, None) } else { (amount_sats_override, amount_msat_override) };
    let hash_hex = payment_hash_hex_of(&bolt11).unwrap_or_default();
    // v413 (BOLT 12 Step 3, the paying side — docs/design/bolt12/step3-r3.md sections 3 and 4): A PAYMENT ON A STATIC
    // INVOICE IS HELD AT THIS WALLET'S OWN PROVIDER until the payee's wallet opens. Some: what the provider is asked
    // to hold (the payment hash, the amount, the hold's blocks, the payee's routes for "a payment is waiting").
    // None — every other payment: nothing below that names `held_async` runs.
    let held_async: Option<serde_json::Value> = {
        let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        let t = wallet.node().offer_hold_facts_json(&bolt11);
        if t.is_empty() { None } else { serde_json::from_str(&t).ok() }
    };
    lij_core::perf::send_mark(&hash_hex, if first_attempt > 1 { "more tries asked for" } else { "send called" });   // v379
    let mut mem = send_memory_get(&hash_hex).unwrap_or_else(|| SendMemory { started_ms: js_sys::Date::now(), ..Default::default() });
    mem.ended_ms = 0.0;
    send_memory_put(&hash_hex, mem.clone());
    // v368: the provider's part sizes, laid over our channels — set once, then the send starts again on the split path
    let mut forced_parts: Option<Vec<lij_core::node::MppPart>> = None;
    let mut refitted = false;
    // v403 (B): the rounds in which the parts were re-sized for the fees of their routes (MPP_FEE_REFITS_MAX at most)
    let mut fee_refits: u32 = 0;
    'refit: loop {
            use lij_core::node::PaymentOutcome;

            // v10: emit progress events to JS so the wallet UI can render
            // per-attempt telemetry (attempt number, exclusion count, outcome).
            // The callback receives a single JSON string argument; JS parses
            // and renders. Errors from the callback are swallowed so a buggy
            // UI handler can never break the payment flow.
            let emit = |json: String| {
                let _ = progress_callback.call1(
                    &wasm_bindgen::JsValue::NULL,
                    &wasm_bindgen::JsValue::from_str(&json),
                );
            };

            // ── MPP gate (v158) ───────────────────────────────────────────────
            // Decide single-path vs multipath up front. `Single` falls through to
            // the unchanged retry loop below; every other outcome is handled and
            // RETURNS here. Multipath assembles one shard per usable channel and
            // submits a single send_payment_with_route (one payment_hash).
            let mpp_decision = if let Some(p) = forced_parts.take() {
                Ok(lij_core::node::MppDecision::Multi(p))   // v368
            } else {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().mpp_decision(&bolt11, amount_sats_override)
            };
            match mpp_decision {
                Ok(lij_core::node::MppDecision::Single) => {
                    // fall through to the single-path retry loop below.
                }
                Ok(lij_core::node::MppDecision::NoMppSupport) => {
                    // v413: a held payment is one payment over one channel — said in its own words
                    if held_async.is_some() {
                        return Ok(payment_result_json(false, None, None, Some(lij_core::offers::refusal("held_needs_one_channel"))));
                    }
                    emit(r#"{"phase":"no_mpp_support"}"#.to_string());
                    return Ok(payment_result_json(false, None, None, Some(
                        "recipient does not support split (MPP) payments — consolidate liquidity or request a smaller invoice".to_string())));
                }
                Ok(lij_core::node::MppDecision::ExceedsTotal { sendable_msat }) => {
                    let sendable_sats = sendable_msat / 1000;
                    emit(format!(r#"{{"phase":"exceeds_total","sendable_sats":{}}}"#, sendable_sats));
                    return Ok(payment_result_json(false, None, None, Some(format!(
                        "amount exceeds your total sendable across all channels (~{} sats)", sendable_sats))));
                }
                Ok(lij_core::node::MppDecision::Multi(parts)) => {
                    let shard_count = parts.len();
                    log::info!("[MPP] multipath send: {} shard(s)", shard_count);
                    emit(format!(r#"{{"phase":"mpp_start","shards":{}}}"#, shard_count));
                    let mut responses: Vec<(String, u64)> = Vec::with_capacity(shard_count);
                    // v366 (S68, DP's field find 2026-11-11): the payee is the provider itself (a Lightning-address
                    // invoice) — no route is asked; each part is one hop over its own channel (send_mpp_internal).
                    let mpp_internal = {
                        let wallet = inner.lock()
                            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                        wallet.node().mpp_dest_is_lsp(&bolt11)
                    };
                    if mpp_internal { log::info!("[MPP] v366: destination is the provider — {} one-hop shard(s), no route asked", shard_count); }
                    for (i, part) in parts.iter().enumerate() {
                        let part_sats = part.part_msat / 1000;
                        emit(format!(
                            r#"{{"phase":"mpp_shard","shard":{},"shards":{},"sats":{}}}"#,
                            i + 1, shard_count, part_sats));
                        if mpp_internal { continue; }
                        // lock: build THIS shard's route-build body (part amount)
                        let (url, body) = {
                            let wallet = inner.lock()
                                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                            match wallet.node().prepare_lsp_route_request(
                                &bolt11, &route_endpoint, &[], Some(part_sats))
                            {
                                Ok(p) => (p.url, p.request_body),
                                Err(e) => {
                                    emit(r#"{"phase":"mpp_error"}"#.to_string());
                                    return Ok(payment_result_json(false, None, None, Some(
                                        format!("MPP shard {} prepare failed: {}", i + 1, e))));
                                }
                            }
                        };
                        // fetch (lock released)
                        let resp = match provider_route_build(&inner,   // v384
                            &url, &route_macaroon_hex, &body).await
                        {
                            Ok(t) => t,
                            Err(e) => {
                                emit(r#"{"phase":"mpp_error"}"#.to_string());
                                return Ok(payment_result_json(false, None, None, Some(
                                    format!("MPP shard {} HTTP error: {}", i + 1, e))));
                            }
                        };
                        // v368: no route for this part — the receiving wallet may have no ONE channel for it. Ask once
                        // for the whole amount; if the provider answers with sizes that fit, start again with them.
                        if !refitted && route_answer_count(&resp) == 0 {
                            let total_sats: u64 = parts.iter().map(|p| p.part_msat / 1000).sum();
                            if let Some(fit) = refit_ask(&inner, &bolt11, &route_endpoint, &route_macaroon_hex, total_sats, amount_sats_override).await {
                                log::info!("[v368] shard {} had no route — the provider's sizes give {} part(s); starting the split again", i + 1, fit.len());
                                emit(format!(r#"{{"phase":"mpp_refit","shards":{}}}"#, fit.len()));
                                refitted = true;
                                forced_parts = Some(fit);
                                continue 'refit;
                            }
                        }
                        responses.push((resp, part.scid));
                    }
                    // lock: assemble all shards + send as ONE payment.
                    // v160: also grab the outcomes handle — submission is NOT
                    // success (review 1.1); truth comes from LDK events.
                    let (result, outcomes_handle) = {
                        let wallet = inner.lock()
                            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                        (
                            if mpp_internal { wallet.node().send_mpp_internal(&parts, &bolt11).map(|(r, pid)| lij_core::node::MppSend::Sent(r, pid)) }   // v366
                            else { wallet.node().send_mpp_from_responses(responses, &bolt11, fee_refits < lij_core::node::MPP_FEE_REFITS_MAX) },   // v403 (B)
                            wallet.node().payment_outcomes_handle(),
                        )
                    };
                    let payment_id = match result {
                        Ok(lij_core::node::MppSend::Sent(r, pid)) if r.success => pid,
                        Ok(lij_core::node::MppSend::Sent(r, _)) => {
                            // refused whole before anything left (v403 A), or LDK's own refusal — abandon already ran in core
                            emit(r#"{"phase":"mpp_failed","stage":"submit"}"#.to_string());
                            return Ok(payment_result_json(false, None, None, r.error));
                        }
                        // v403 (B): the parts did not fit their channels once the fees of their routes were known.
                        // NOTHING WAS SENT. The split starts again with the re-sized parts: their routes are asked
                        // for the new amounts and the same check is made on the answers.
                        Ok(lij_core::node::MppSend::Refit(p)) => {
                            fee_refits += 1;
                            log::info!("[v403] the parts are re-sized for the fees of their routes (round {} of {}): {} part(s); nothing was sent; asking the routes again",
                                fee_refits, lij_core::node::MPP_FEE_REFITS_MAX, p.len());
                            emit(format!(r#"{{"phase":"mpp_refit","shards":{},"why":"fees"}}"#, p.len()));
                            forced_parts = Some(p);
                            continue 'refit;
                        }
                        // v403 (B): it cannot be made to fit — refused whole; nothing was sent.
                        Ok(lij_core::node::MppSend::DoesNotFit { sendable_msat }) => {
                            let total_sats: u64 = parts.iter().map(|p| p.part_msat / 1000).sum();
                            let sendable_sats = sendable_msat / 1000;
                            let named = sendable_sats > 0 && sendable_sats < total_sats;
                            emit(format!(r#"{{"phase":"mpp_does_not_fit","sendable_sats":{}}}"#, if named { sendable_sats } else { 0 }));
                            let mut words = lij_core::node::MPP_DOES_NOT_FIT.to_string();
                            if named { words.push_str(&format!(". The most that fits for this payee now is about {} sats", sendable_sats)); }
                            return Ok(payment_result_json(false, None, None, Some(words)));
                        }
                        Err(e) => {
                            emit(r#"{"phase":"mpp_failed","stage":"submit"}"#.to_string());
                            return Ok(payment_result_json(false, None, None, Some(
                                format!("MPP send failed: {}", e))));
                        }
                    };

                    // Settlement poll: the recipient must assemble ALL shards
                    // before claiming; its MPP window (~60s) plus fail-back
                    // propagation bounds the wait — 120s covers the envelope.
                    emit(format!(r#"{{"phase":"mpp_settling","shards":{}}}"#, shard_count));
                    let outcome = wait_for_outcome(
                        outcomes_handle.clone(), payment_id, 120_000).await;
                    return match outcome {
                        Some(PaymentOutcome::Sent { preimage_hex, fee_paid_msat }) => {
                            log::info!("[MPP] settled: all shards claimed by recipient");
                            emit(r#"{"phase":"mpp_settled"}"#.to_string());
                            Ok(payment_result_json(true, preimage_hex,
                                fee_paid_msat, None))   // v270: msat through
                        }
                        Some(PaymentOutcome::PathFailed { failed_scid, is_permanent, .. }) => {
                            let scid_str = failed_scid.map(|s| s.to_string())
                                .unwrap_or_else(|| "none".into());
                            log::warn!("[MPP] shard path failed at scid={} permanent={}",
                                scid_str, is_permanent);
                            // v403 (D): WHAT IS TRUE AFTER ONE PART FAILED. The payment is given up (no part is
                            // sent again), so the receiving wallet can never have the whole of it and takes none
                            // of it. A part that reached it stays out until that wallet, or a node on the way,
                            // sends it back; LDK lists the payment for as long as one part is out. Until v403
                            // this said "funds returned to you" in both cases.
                            let still_out = {
                                let wallet = inner.lock()
                                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                                if let Err(e) = wallet.node().abandon_payment(payment_id) {
                                    log::warn!("[MPP] abandon_payment warning: {}", e);
                                }
                                outcomes_handle.lock().unwrap().remove(&payment_id);
                                wallet.node().payment_still_out(payment_id)
                            };
                            emit(format!(
                                r#"{{"phase":"mpp_failed","stage":"shard","scid":"{}","permanent":{},"returning":{}}}"#,
                                scid_str, is_permanent, still_out));
                            if still_out {
                                log::warn!("[MPP] one part could not be delivered; another part is still out and comes back when the receiving wallet or a node on the way returns it");
                                Ok(payment_result_json_returning(
                                    "part of this payment could not be delivered; the rest is on its way back to you".to_string()))
                            } else {
                                Ok(payment_result_json(false, None, None, Some(
                                    "this payment could not be delivered \u{2014} nothing was delivered and nothing is left on the way".to_string())))
                            }
                        }
                        Some(PaymentOutcome::Failed { reason }) => {
                            log::warn!("[MPP] payment terminally failed: {}", reason);
                            emit(r#"{"phase":"mpp_failed","stage":"terminal"}"#.to_string());
                            Ok(payment_result_json(false, None, None, Some(
                                format!("MPP payment failed: {}", reason))))
                        }
                        None => {
                            log::warn!("[MPP] settlement unconfirmed after 120s — abandoning, then waiting for the verdict (6a discipline)");
                            emit(r#"{"phase":"mpp_timeout"}"#.to_string());
                            {
                                let wallet = inner.lock()
                                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                                if let Err(e) = wallet.node().abandon_payment(payment_id) {
                                    log::warn!("[MPP] abandon_payment warning: {}", e);
                                }
                            }
                            // 6a (S36, sender concurrent-retry redesign): the
                            // same abandon-then-wait as single-path — shards
                            // may sit held and abandon cannot recall them; a
                            // blind user resend is the same-hash duplicate
                            // class. Wait for the verdict before reporting.
                            emit(r#"{"phase":"awaiting_release","mpp":true}"#.to_string());
                            let verdict = wait_for_outcome(
                                outcomes_handle.clone(), payment_id, 600_000).await;
                            match verdict {
                                Some(PaymentOutcome::Sent { preimage_hex, fee_paid_msat }) => {
                                    log::info!("[MPP] late settle after timeout — payment succeeded");
                                    emit(r#"{"phase":"mpp_settled"}"#.to_string());
                                    Ok(payment_result_json(true, preimage_hex,
                                        fee_paid_msat, None))   // v270: msat through
                                }
                                Some(_) => {
                                    // v403 (D): the first verdict may be ONE part's failure while another part is
                                    // still out — "funds returned to you" is said only when LDK holds none of it.
                                    let still_out = {
                                        let wallet = inner.lock()
                                            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                                        wallet.node().payment_still_out(payment_id)
                                    };
                                    if still_out {
                                        Ok(payment_result_json_returning(
                                            "part of this payment could not be delivered; the rest is on its way back to you".to_string()))
                                    } else {
                                        Ok(payment_result_json(false, None, None, Some(
                                            "split payment failed back — nothing was delivered; funds returned to you; safe to retry".to_string())))
                                    }
                                }
                                None => Ok(payment_result_json(false, None, None, Some(
                                    "split payment still unresolved after 10 more minutes — your sats are locked in flight, not lost; do NOT resend (check Activity)".to_string()))),
                            }
                        }
                    };
                }
                Err(e) => {
                    return Ok(payment_result_json(false, None, None, Some(
                        format!("MPP planning failed: {}", e))));
                }
            }

            // ── 6a (S36, sender concurrent-retry redesign) m2: pre-dispatch
            // in-flight probe. If LDK still tracks a PENDING outbound payment
            // for this invoice's hash (e.g. a page reload mid-hold), JOIN THE
            // WAIT — dispatching now would create a same-hash duplicate HTLC
            // (the S35 stacking class: one revealed preimage claims every
            // sibling). Poll until it resolves (≤10 min), then stop with
            // honest words: the in-loop verdict logic below only governs
            // attempts THIS call dispatched; an inherited in-flight payment
            // resolves to Activity, never to an auto-resend.
            {
                let preexisting = {
                    let wallet = inner.lock()
                        .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                    wallet.node().pending_payment_for_bolt11(&bolt11)
                };
                if let Some(pid_hex) = preexisting {
                    log::warn!("[6a-guard] in-flight HTLC already tracked for this invoice (payment_id={}) — waiting, not dispatching", pid_hex);
                    emit(r#"{"phase":"awaiting_release","inherited":true}"#.to_string());
                    let guard_started = js_sys::Date::now();
                    loop {
                        lij_core::wait::sleep_ms(2000).await;   // v385: the browser's own timer
                        let still = {
                            let wallet = inner.lock()
                                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                            wallet.node().pending_payment_for_bolt11(&bolt11)
                        };
                        if still.is_none() { break; }
                        if js_sys::Date::now() - guard_started > 600_000.0 {
                            return Ok(payment_result_json(false, None, None, Some(
                                "a previous attempt for this invoice is still in flight after 10 minutes — your sats are locked, not lost; do NOT resend; it will settle or fail back on its own (check Activity)".to_string())));
                        }
                    }
                    // Resolved — but WHICH way is not knowable from here
                    // (this call has no outcomes entry for an inherited id).
                    // Never auto-resend on ambiguity.
                    return Ok(payment_result_json(false, None, None, Some(
                        "a previous attempt for this invoice just resolved — check Activity before sending again (if the recipient was paid, the invoice is settled)".to_string())));
                }
            }

            // v353 (§3b/§3c/§3d): the pairs and nodes that refused live in the send's memory, so a continued send
            // (continue_payment) avoids everything the earlier tries learned
            let mut excluded_pairs: Vec<(Vec<u8>, Vec<u8>)> = mem.pairs.clone();
            let mut last_error: Option<String> = None;

            'attempts: for attempt in first_attempt..=last_attempt {
                // v354 (§3d): the user's Stop, honoured between tries
                if attempt > first_attempt && send_cancel_take(&hash_hex) {
                    log::info!("[v354] stopped by the user before try {} — no more tries", attempt);
                    mem.stopped = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                    emit(format!(r#"{{"phase":"stopped","attempt":{},"max_retries":{}}}"#, attempt, max_retries));
                    return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, Some("stopped by you — no more tries; your sats have not left".to_string())));
                }
                log::info!("[Phase10b-retry] attempt {}/{}, {} excluded pair(s), {} ignored node(s) so far",
                    attempt, max_retries, excluded_pairs.len(), mem.nodes.len());
                emit(format!(
                    r#"{{"phase":"attempt_start","attempt":{},"max_retries":{},"excluded":{},"ignored_nodes":{}}}"#,
                    attempt, max_retries, excluded_pairs.len(), mem.nodes.len()
                ));
                mem.tries_used = attempt;
                send_memory_put(&hash_hex, mem.clone());

                // ── Phase 1 + 2: prepare and the route ask — v353 (§3c): first avoiding every node that refused;
                // when the provider finds NO route that way, once more avoiding only those nodes' channels
                // (DP: "If LND then finds no route at all, ask again avoiding only that one channel")
                let mut nodes_relaxed = false;
                let (mut prep, dest_is_lsp, lsp_height, response_text) = loop {
                let nodes_now: Vec<Vec<u8>> = if nodes_relaxed { Vec::new() } else { mem.nodes.clone() };
                let prep = {
                    let wallet = inner.lock()
                        .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                    match wallet.node()
                        .prepare_lsp_route_request_full(&bolt11, &route_endpoint, &excluded_pairs, &nodes_now, amount_msat_override.or(amount_sats_override.map(|s| s.saturating_mul(1000)))) // B1: open-invoice amount ride; S45: msat-exact when the page gives its the single path; v353: the refusing nodes
                    {
                        Ok(p) => p,
                        Err(e) => {
                            // Prepare failure (e.g. invoice decode) — terminal.
                            emit(format!(
                                r#"{{"phase":"prepare_error","attempt":{},"max_retries":{}}}"#,
                                attempt, max_retries
                            ));
                            mem.permanent = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json(false, None, None,
                                Some(format!("prepare failed: {}", e))));
                        }
                    }
                };

                // v223 (S39, 0.57.0 item h): held-claim internal sends have
                // dest == the active LSP; stamp the silence-phase events so
                // the page narrates a HELD payment instead of a search.
                let dest_is_lsp = {
                    let wallet = inner.lock()
                        .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                    wallet.node().dest_is_active_lsp(&prep.dest_pubkey_hex)
                };

                let lsp_height: Option<u32>;   // v249: LND's height from the hold verdict (internal sends)

                // ── Phase 2: HTTP fetch WITHOUT lock ──────────────────────
                // v227 (S43, speed): an INTERNAL send (dest == the active LSP)
                // never needed the answer — apply_lsp_route_and_send's v222
                // branch builds the wallet→LSP self-hop before reading it, and
                // since adapter 0.62.1 the LSP answered this exact body. Skip
                // the round trip and hand that body over verbatim; everything
                // downstream (lsp_hold parse, apply) sees what it saw before.
                // External destinations take the fetch exactly as before.
                lij_core::perf::send_mark(&hash_hex, if dest_is_lsp { "invoice read; asking the provider whether the address's owner is online" } else { "invoice read; asking the provider for a route" });   // v379
                let response_text = if dest_is_lsp {
                    log::info!("[Phase10b-retry] internal send (dest == active LSP) — route ask skipped (v227)");
                    // v244 (S46, DP): the hold verdict for an INTERNAL send. The invoice was
                    // minted by the LSP (an LNURL pool hash), so route/build never sees it and
                    // no lsp_hold ever reached the page — the sender waited 30 s and booked
                    // "failed" while the HTLC was held. One small GET to the LSP's outcome
                    // oracle: owner offline → the same lsp_hold shape the external path gets,
                    // and the page narrates HELD from the first second. Any failure of the
                    // ask falls back to the old body (no verdict, the timeout narrates).
                    let hash_hex = hex::encode(prep.payment_hash.0);
                    let base = prep.url.split("/v1/").next().unwrap_or("").to_string();
                    let verdict = if base.is_empty() { None } else {
                        match provider_outcome(&inner, &base, &hash_hex, &route_macaroon_hex).await {
                            Ok(t) => serde_json::from_str::<serde_json::Value>(&t).ok(),
                            Err(e) => { log::warn!("[v244] hold verdict ask failed: {e}"); None }
                        }
                    };
                    // v246: the verdict is logged whatever it says (v245 logged only the offline
                    // case, so a 'live' answer left no trace on the tape).
                    if let Some(v) = verdict.as_ref() {
                        log::info!("[v244] hold verdict: owner_live={:?} peer={:?} heard_s={:?} cap_s={:?} height={:?}",
                            v.get("owner_live"), v.get("owner_peer"), v.get("owner_heard_s"), v.get("hold_cap_s"), v.get("height"));
                        lsp_height = v.get("height").and_then(|h| h.as_u64()).map(|h| h as u32);   // v249 (adapter 0.76.1)
                    } else { lsp_height = None; }
                    match verdict.as_ref().and_then(|v| v.get("owner_live")).and_then(|b| b.as_bool()) {
                        Some(false) => {
                            let cap = verdict.as_ref().and_then(|v| v.get("hold_cap_s")).and_then(|c| c.as_u64()).unwrap_or(3600);
                            log::info!("[v244] internal send: the hash's owner is offline — HOLD from the start (cap {cap}s)");
                            format!(r#"{{"ok":false,"error":"destination_is_lsp","routes":[],"internal":true,"lsp_hold":{{"active":true,"kind":"lnurlp","cap_s":{cap}}}}}"#)
                        }
                        _ => String::from(r#"{"ok":false,"error":"destination_is_lsp","routes":[],"internal":true}"#),
                    }
                } else { lsp_height = None; match provider_route_build(&inner,   // v384
                    &prep.url,
                    &route_macaroon_hex,
                    &prep.request_body,
                ).await {
                    Ok(t) => t,
                    Err(e) => {
                        // v353 (§3c): no route around the refusing nodes (the provider answers an error when LND finds
                        // no path) — ask once more avoiding only their channels, within this try
                        if !nodes_relaxed && !nodes_now.is_empty() {
                            log::warn!("[v353] no route avoiding {} node(s) ({}) — asking again avoiding only their channels", nodes_now.len(), e);
                            emit(format!(r#"{{"phase":"nodes_relaxed","attempt":{},"nodes":{}}}"#, attempt, nodes_now.len()));
                            nodes_relaxed = true;
                            continue;
                        }
                        last_error = Some(format!("HTTP error: {}", e));
                        log::warn!("[Phase10b-retry] {}", last_error.as_ref().unwrap());
                        emit(format!(
                            r#"{{"phase":"http_error","attempt":{},"max_retries":{}}}"#,
                            attempt, max_retries
                        ));
                        if attempt >= max_retries {
                            mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, last_error));
                        }
                        continue 'attempts;
                    }
                } };
                // v353 (§3c): an answer with no route while nodes were avoided — the same second ask
                if !dest_is_lsp && !nodes_relaxed && !nodes_now.is_empty() && route_answer_count(&response_text) == 0 {
                    log::warn!("[v353] the provider found no route avoiding {} node(s) — asking again avoiding only their channels", nodes_now.len());
                    emit(format!(r#"{{"phase":"nodes_relaxed","attempt":{},"nodes":{}}}"#, attempt, nodes_now.len()));
                    nodes_relaxed = true;
                    continue;
                }
                break (prep, dest_is_lsp, lsp_height, response_text);
                };
                // v368: no route for the whole amount, and the provider says the sizes that fit the receiving wallet's
                // channels — nothing has been sent; go to the split path with those sizes over our own channels
                if !dest_is_lsp && !refitted && held_async.is_none() && route_answer_count(&response_text) == 0 {   // v413: a held payment is never split
                    if let Some(sizes) = route_answer_parts_sats(&response_text) {
                        let fit = {
                            let wallet = inner.lock()
                                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                            wallet.node().mpp_refit(&bolt11, amount_sats_override, &sizes)
                        };
                        match fit {
                            Ok(p) => {
                                log::info!("[v368] no route for the whole amount — the provider's sizes {:?} give {} part(s); going to the split path", sizes, p.len());
                                emit(format!(r#"{{"phase":"mpp_refit","shards":{}}}"#, p.len()));
                                refitted = true;
                                forced_parts = Some(p);
                                continue 'refit;
                            }
                            Err(e) => log::warn!("[v368] the provider's part sizes {:?} could not be laid over our channels: {}", sizes, e),
                        }
                    }
                }
                let payment_id = prep.payment_id;
                // v353 (§3b): this try's route on record — the hops as the provider answered them (an internal send
                // has no route answer: its one hop is the provider)
                {
                    let hops = if dest_is_lsp { vec![(prep.dest_pubkey_hex.clone(), 0u64, prep.amount_msat)] } else { route_answer_hops(&response_text) };
                    log::info!("[route] try {}: hops=[{}]{}", attempt,
                        hops.iter().map(|(pk, scid, a)| format!("{}:{}:{}", &pk[..8.min(pk.len())], scid, a)).collect::<Vec<_>>().join(" -> "),
                        if nodes_relaxed { " (nodes relaxed — pairs only)" } else { "" });
                    mem.tries.retain(|t| t.attempt != attempt);
                    mem.tries.push(SendTry { attempt, hops, failed: None });
                    send_memory_put(&hash_hex, mem.clone());
                }

                // #29-hold (v167): adapter-signaled bounded hold — recipient
                // offline, LSP parks the HTLC (B-1/B-7). One HTLC, patient
                // wait, and NEVER a second attempt: retries against a held
                // payment stack duplicate HTLCs and manufacture false
                // failures while the money quietly settles (M3 evidence).
                let lsp_hold_cap_s: Option<u64> = (|| {
                    let parsed: serde_json::Value = serde_json::from_str(&response_text).ok()?;
                    let hold = parsed.get("lsp_hold")?;
                    if hold.get("active")?.as_bool()? { hold.get("cap_s")?.as_u64() } else { None }
                })();

                // v413 (BOLT 12 Step 3): THE HOLD IS ASKED FOR BEFORE ANYTHING IS SENT. The provider puts the payment
                // hash on its list for THIS wallet (lijox.offer_hold); only a payment with that hash coming in from
                // this wallet's own channel is then held there. No plain yes — the provider does not serve it, already
                // holds as many as it allows for one wallet, or does not answer — and NOTHING IS SENT. With the yes,
                // the payment below is one try, waited for as a held payment is (the hold's blocks at ten minutes each).
                let lsp_hold_cap_s: Option<u64> = match held_async.as_ref() {
                    None => lsp_hold_cap_s,
                    Some(facts) => {
                        let params = serde_json::json!({ "payment_hash": hash_hex, "amount_msat": facts["payee_msat"], "blocks": facts["blocks"], "waiting_routes": facts["waiting_routes"] }).to_string();
                        let refused: Option<String> = match lijox_inside(&inner, "lijox.offer_hold", &params, 15_000).await {
                            None => Some("hold_not_served".to_string()),
                            Some(Err(e)) => {
                                let t = e.to_string();
                                Some(if t.contains("too_many_held") { "hold_too_many".to_string() }
                                    else if t.contains("hold_not_served") || t.contains("unknown method") || t.contains("HTTP 404") { "hold_not_served".to_string() }
                                    else { format!("hold_refused: {}", lij_core::offers::plain_words(&t)) })
                            }
                            Some(Ok(t)) => {
                                if serde_json::from_str::<serde_json::Value>(&t).ok().and_then(|v| v.get("ok").and_then(|o| o.as_bool())) == Some(true) { None }
                                else { Some("hold_refused: the provider gave no plain yes".to_string()) }
                            }
                        };
                        if let Some(code) = refused {
                            log::warn!("[offer] the hold was not taken by the provider ({code}) — nothing is sent");
                            emit(format!(r#"{{"phase":"hold_refused","attempt":{},"max_retries":{}}}"#, attempt, max_retries));
                            mem.permanent = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, Some(lij_core::offers::refusal(&code))));
                        }
                        Some(facts["blocks"].as_u64().unwrap_or(lij_core::offers::HOLD_BLOCKS as u64).saturating_mul(600))
                    }
                };
                lij_core::perf::send_mark(&hash_hex, "the provider answered");   // v379
                // ── Phase 3: lock, apply (submit HTLC), get outcomes handle, release ──
                let (apply_result, outcomes_handle) = {
                    let wallet = inner.lock()
                        .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                    // v249 (S46, DP GO): an INTERNAL send builds its HTLC expiry from THIS wallet's
                    // LDK tip + 1 + the invoice's final CLTV (144); LND requires its OWN height +
                    // 144. DP's Android sat six blocks behind (the stream loss fixed alongside)
                    // and every internal send came back "recipient rejected". With the LSP's
                    // height in the verdict, raise the self-hop delta by the lag so the HTLC
                    // clears LND's floor whatever the phone's tip says — more expiry on a direct
                    // channel only widens the LSP's room to hold.
                    if let (true, Some(h), Some(b)) = (dest_is_lsp, lsp_height, wallet.node().ldk_best_block_height()) {
                        if h > b {
                            let lag = h - b;
                            prep.final_cltv_delta += lag;
                            log::warn!("[v249] LSP height {} is {} block(s) ahead of this wallet's tip {} — self-hop CLTV raised to {}", h, lag, b, prep.final_cltv_delta);
                        }
                    }
                    let result = wallet.node()
                        .apply_lsp_route_and_send(&response_text, &prep)
                        .map_err(|e| JsValue::from_str(&e.to_string()))?;
                    let handle = wallet.node().payment_outcomes_handle();
                    (result, handle)
                };

                if !apply_result.success {
                    // Synchronous failure from cm.send_payment_with_route —
                    // typically means an immediate validation rejection
                    // (insufficient capacity, route_not_found, etc.). No
                    // outcome event will fire for this attempt.
                    last_error = apply_result.error.clone();
                    log::warn!("[Phase10b-retry] synchronous send rejection: {:?}", last_error);
                    emit(format!(
                        r#"{{"phase":"sync_reject","attempt":{},"max_retries":{}}}"#,
                        attempt, max_retries
                    ));
                    // v419: the NWC fee cap's own refusals end the send at once. Nothing went out, and another try would
                    // ask for the same route: the number of route requests of a send does not grow because of the cap.
                    if last_error.as_deref().map(|e| e.starts_with("nwc_fee_over_cap:") || e.starts_with("nwc_no_route_in_cap:")).unwrap_or(false) {
                        mem.permanent = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                        return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, last_error));
                    }
                    if held_async.is_some() {   // v413: one try — nothing went out, and the provider's list is cleared
                        let _ = lijox_inside(&inner, "lijox.offer_hold_cancel", &serde_json::json!({ "payment_hash": hash_hex }).to_string(), 8_000).await;
                        mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                        return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, last_error));
                    }
                    if attempt >= max_retries {
                        mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                        return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, last_error));
                    }
                    continue;
                }

                lij_core::perf::send_mark(&hash_hex, "payment handed to the channel");   // v379
                perf_watch_htlc(inner.clone(), hash_hex.clone());
                // ── Phase 4: poll outcomes map WITHOUT lock ────────────────
                // Normal: 30s per attempt. HELD: the LSP told us it parked the
                // HTLC (recipient offline) — wait the full hold cap + 60s
                // grace; the upstream settle or watchdog-fail decides.
                let wait_ms = match lsp_hold_cap_s {
                    Some(cap) => {
                        if held_async.is_some() {   // v413: held at this wallet's OWN provider — the page says so, with Cancel
                            emit(format!(r#"{{"phase":"held","attempt":{},"cap_s":{},"async":true}}"#, attempt, cap));
                        } else {
                        emit(format!(
                            r#"{{"phase":"held","attempt":{},"cap_s":{}}}"#,
                            attempt, cap));
                        }
                        cap.saturating_add(60) * 1000
                    }
                    None => 30000,
                };
                let outcome = wait_for_outcome(outcomes_handle.clone(), payment_id, wait_ms).await;
                lij_core::perf::send_mark(&hash_hex, match &outcome {   // v379
                    Some(PaymentOutcome::Sent { .. }) => "outcome: paid",
                    Some(PaymentOutcome::PathFailed { .. }) => "outcome: this path refused",
                    Some(PaymentOutcome::Failed { .. }) => "outcome: failed",
                    None => "outcome: none yet (the wait ran out)",
                });

                match outcome {
                    Some(PaymentOutcome::Sent { preimage_hex, fee_paid_msat }) => {
                        log::info!("[Phase10b-retry] PAYMENT SUCCEEDED on attempt {}/{}",
                            attempt, max_retries);
                        emit(format!(
                            r#"{{"phase":"succeeded","attempt":{},"max_retries":{}}}"#,
                            attempt, max_retries
                        ));
                        mem.succeeded = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());   // v353: kept for the report; the page clears it
                        return Ok(payment_result_json_with_memory(
                            &hash_hex,
                            true,
                            preimage_hex,
                            fee_paid_msat,   // v270: msat through
                            None,
                        ));
                    }
                    Some(PaymentOutcome::PathFailed {
                        failed_scid,
                        failed_from_pubkey,
                        failed_to_pubkey,
                        is_permanent,
                        failed_amount_msat,
                        path_hops,
                    }) => {
                        let scid_str = failed_scid.map(|s| s.to_string()).unwrap_or_else(|| "none".into());
                        // v353 (§3b): the refusal on this try's record (LDK's path is the truth of what went out)
                        if let Some(t) = mem.tries.iter_mut().find(|t| t.attempt == attempt) {
                            if !path_hops.is_empty() { t.hops = path_hops.clone(); }
                            t.failed = Some((
                                failed_from_pubkey.as_ref().map(hex::encode).unwrap_or_default(),
                                failed_to_pubkey.as_ref().map(hex::encode).unwrap_or_default(),
                                failed_scid.unwrap_or(0),
                                failed_amount_msat.unwrap_or(0),
                                if is_permanent { "permanent".to_string() } else { "temporary".to_string() },
                            ));
                        }
                        last_error = Some(format!(
                            "path failed at scid={} (attempt {}/{}{})",
                            scid_str, attempt, max_retries,
                            if is_permanent { ", permanent" } else { "" }
                        ));
                        log::warn!("[Phase10b-retry] {}", last_error.as_ref().unwrap());
                        emit(format!(
                            r#"{{"phase":"path_failed","attempt":{},"max_retries":{},"scid":"{}","permanent":{}}}"#,
                            attempt, max_retries, scid_str, is_permanent
                        ));

                        if held_async.is_some() {   // v413: the provider that held it says how the hold ended
                            let how = hold_end_code(&inner, &hash_hex).await;
                            log::warn!("[offer] the held payment came back: {how}");
                            mem.held = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, Some(lij_core::offers::refusal(&how))));
                        }
                        if lsp_hold_cap_s.is_some() {
                            // Held payments never retry: the failure IS the
                            // hold's verdict (recipient stayed offline past
                            // the window); the sats are already returned.
                            log::warn!("[Phase10b-retry] held payment failed — recipient stayed offline; not retrying");
                            mem.held = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, Some(
                                "recipient stayed offline — the held payment expired and your sats were returned".to_string())));
                        }
                        if is_permanent {
                            log::warn!("[Phase10b-retry] permanent failure — not retrying");
                            mem.permanent = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, last_error));
                        }

                        if let (Some(from), Some(to)) = (failed_from_pubkey, failed_to_pubkey) {
                            log::info!("[Phase10b-retry] adding exclusion: from={}… to={}…",
                                hex::encode(&from[..8.min(from.len())]),
                                hex::encode(&to[..8.min(to.len())]));
                            // v353 (§3c, DP agreed 2026-10-25): the node that refused is avoided whole on the next
                            // ask — unless it is this wallet's own provider, whose channels are the only way out
                            // (then the pair alone, as before)
                            let from_hex = hex::encode(&from);
                            let is_provider = {
                                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                                wallet.node().dest_is_active_lsp(&from_hex)
                            };
                            if !is_provider && !mem.nodes.iter().any(|n| *n == from) {
                                log::info!("[v353] node-first: {}… refused — the whole node is avoided on the next ask", &from_hex[..16]);
                                mem.nodes.push(from.clone());
                            }
                            excluded_pairs.push((from, to));
                            mem.pairs = excluded_pairs.clone();
                        } else {
                            log::warn!("[Phase10b-retry] no exclusion data (failed scid=0 or self-channel) — retry may hit same path");
                        }
                        send_memory_put(&hash_hex, mem.clone());

                        // Abandon the old payment_id in LDK so its Retryable
                        // state is cleaned up. This fires PaymentFailed for
                        // the old id (our handler records it, then we drain
                        // it below). Without abandon, the OutboundPayments
                        // map grows by one entry per retry attempt.
                        {
                            let wallet = inner.lock()
                                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                            if let Err(e) = wallet.node().abandon_payment(payment_id) {
                                log::warn!("[Phase10b-retry] abandon_payment warning: {}", e);
                            }
                            // Also drop the old outcome entry to prevent map growth
                            outcomes_handle.lock().unwrap().remove(&payment_id);
                        }

                        if attempt >= max_retries {
                            mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, last_error));
                        }
                        // continue loop for next attempt
                    }
                    Some(PaymentOutcome::Failed { reason }) => {
                        // v9: RetriesExhausted is LDK's internal retry budget,
                        // not a terminal payment failure. node.rs PaymentFailed
                        // handler preserves the prior PathFailed in this case,
                        // so we usually take the PathFailed arm above. This is
                        // a safety net for cases where Failed somehow arrives
                        // without a prior PathFailed (shouldn't happen in
                        // practice but defensive coding here costs nothing).
                        if reason.contains("RetriesExhausted") && attempt < max_retries && lsp_hold_cap_s.is_none() {
                            last_error = Some(format!(
                                "LDK retries exhausted (attempt {}/{}) — retrying without specific exclusion",
                                attempt, max_retries));
                            log::warn!("[Phase10b-retry] {}", last_error.as_ref().unwrap());
                            {
                                let wallet = inner.lock()
                                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                                if let Err(e) = wallet.node().abandon_payment(payment_id) {
                                    log::warn!("[Phase10b-retry] abandon_payment warning: {}", e);
                                }
                                outcomes_handle.lock().unwrap().remove(&payment_id);
                            }
                            continue;
                        }
                        if held_async.is_some() {   // v413: as above — the provider says how the hold ended
                            let how = hold_end_code(&inner, &hash_hex).await;
                            log::warn!("[offer] the held payment failed ({reason}): {how}");
                            mem.held = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, Some(lij_core::offers::refusal(&how))));
                        }
                        log::warn!("[Phase10b-retry] PaymentFailed (terminal): {}", reason);
                        emit(format!(
                            r#"{{"phase":"terminal_failure","attempt":{},"max_retries":{}}}"#,
                            attempt, max_retries
                        ));
                        mem.permanent = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                        return Ok(payment_result_json_with_memory(&hash_hex, false, None, None,
                            Some(format!("terminal failure: {}", reason))));
                    }
                    None => {
                        if lsp_hold_cap_s.is_some() {
                            // Held wait elapsed without any event — treat as
                            // the hold expiring; never a second attempt.
                            emit(format!(r#"{{"phase":"held_expired","attempt":{}}}"#, attempt));
                            let wallet = inner.lock()
                                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                            let _ = wallet.node().abandon_payment(payment_id);
                            outcomes_handle.lock().unwrap().remove(&payment_id);
                            mem.held = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, Some(
                                "hold window elapsed — recipient did not return; your sats return automatically".to_string())));
                        }
                        last_error = Some(format!(
                            "timeout waiting for outcome (attempt {}/{}, 30s elapsed)",
                            attempt, max_retries));
                        log::warn!("[Phase10b-retry] {}", last_error.as_ref().unwrap());
                        emit(format!(
                            r#"{{"phase":"timeout","attempt":{},"max_retries":{},"dest_is_lsp":{}}}"#,
                            attempt, max_retries, dest_is_lsp
                        ));

                        // ── 6a (S36, sender concurrent-retry redesign) m1:
                        // ABANDON-THEN-WAIT. Silence ≠ failure: the HTLC may
                        // be parked at an interceptor (unsignaled hold), and
                        // abandon_payment cannot recall an in-flight HTLC —
                        // it only stops LDK's own retries; the terminal
                        // PaymentFailed fires ONLY once every HTLC has
                        // actually failed back. The old code deleted its map
                        // entry and re-dispatched immediately — a fresh
                        // full-amount HTLC per 30s of silence (the S35
                        // five-sibling stack; one revealed preimage claims
                        // every sibling). Now: abandon, KEEP the entry, wait
                        // for the verdict; only a confirmed fail-back
                        // permits a retry.
                        {
                            let wallet = inner.lock()
                                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                            if let Err(e) = wallet.node().abandon_payment(payment_id) {
                                log::warn!("[Phase10b-retry] abandon_payment (timeout) warning: {}", e);
                            }
                            // outcomes entry deliberately NOT removed — it is
                            // the release signal we are about to wait on.
                        }
                        emit(format!(
                            r#"{{"phase":"awaiting_release","attempt":{},"max_retries":{},"dest_is_lsp":{}}}"#,
                            attempt, max_retries, dest_is_lsp
                        ));
                        let verdict = wait_for_outcome(
                            outcomes_handle.clone(), payment_id, 600_000).await;
                        match verdict {
                            Some(PaymentOutcome::Sent { preimage_hex, fee_paid_msat }) => {
                                // Late settle: the "stuck" HTLC was a held
                                // payment that completed — success, and the
                                // exact case where a blind retry double-pays.
                                log::info!("[6a-guard] late settle after timeout — payment succeeded");
                                emit(format!(r#"{{"phase":"late_settle","attempt":{}}}"#, attempt));
                                mem.succeeded = true; mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                                return Ok(payment_result_json_with_memory(&hash_hex, true, preimage_hex,
                                    fee_paid_msat, None));   // v270: msat through
                            }
                            Some(PaymentOutcome::PathFailed { .. }) => {
                                // PaymentPathFailed IS the fail-back receipt:
                                // the HTLC came home. Drain the trailing
                                // PaymentFailed(UserAbandoned) the abandon
                                // above will fire for this id, then retry.
                                log::info!("[6a-guard] fail-back confirmed after timeout — retry permitted");
                                emit(format!(r#"{{"phase":"release_confirmed","attempt":{}}}"#, attempt));
                                {
                                    for _ in 0..15 {
                                        lij_core::wait::sleep_ms(100).await;   // v385: the browser's own timer
                                        if outcomes_handle.lock().unwrap().remove(&payment_id).is_some() { break; }
                                    }
                                }
                            }
                            Some(PaymentOutcome::Failed { .. }) => {
                                // Terminal PaymentFailed: every HTLC for this
                                // id resolved failed. Retry is safe.
                                log::info!("[6a-guard] terminal fail-back confirmed after timeout — retry permitted");
                                emit(format!(r#"{{"phase":"release_confirmed","attempt":{}}}"#, attempt));
                            }
                            None => {
                                // Ten further minutes and the HTLC is STILL
                                // neither settled nor failed back. Honest
                                // stop — the invariant forbids another
                                // dispatch while it hangs.
                                return Ok(payment_result_json(false, None, None, Some(
                                    "previous attempt still unresolved after 10 minutes — your sats are locked in flight, not lost; do NOT resend; it will settle or fail back on its own (check Activity)".to_string())));
                            }
                        }

                        if attempt >= max_retries {
                            mem.ended_ms = js_sys::Date::now(); send_memory_put(&hash_hex, mem.clone());
                            return Ok(payment_result_json_with_memory(&hash_hex, false, None, None, last_error));
                        }
                        // continue — retry without specific exclusion
                    }
                }
            }

            // Loop fell through (shouldn't happen — every branch returns).
            send_memory_put(&hash_hex, mem.clone());
            return Ok(payment_result_json(false, None, None,
                last_error.or_else(|| Some("retry loop exhausted".into()))));
    }
}

#[wasm_bindgen]
impl LijWalletHandle {

    /// S45 (DP): the same quote for a PUBKEY destination with no invoice —
    /// Max pricing a route to another LSP's node (an LNURL address that LSP
    /// serves) before any invoice is minted. Records any lsp_first_hop_policy
    /// sighting like quote_route_fee. Resolves to the same JSON shape.
    #[wasm_bindgen]
    pub fn quote_route_fee_to_pubkey(
        &self,
        dest_pubkey_hex: &str,
        route_endpoint: &str,
        route_macaroon_hex: &str,
        amount_sats: u64,
    ) -> js_sys::Promise {
        let dest = dest_pubkey_hex.to_string();
        let endpoint = route_endpoint.to_string();
        let mac = route_macaroon_hex.to_string();
        let inner = self.inner.clone();   // v384: the route request asks the wallet which form the provider serves
        timed_promise("quote_route_fee_to_pubkey", async move {
            let (url, body) = lij_core::node::prepare_route_quote_to_pubkey(&dest, &endpoint, amount_sats)
                .map_err(|e| JsValue::from_str(&format!("{e}")))?;
            let response_text = provider_route_build(&inner, &url, &mac, &body).await   // v384
                .map_err(|e| JsValue::from_str(&format!("quote fetch: {}", e)))?;
            let amount_msat = amount_sats.saturating_mul(1000);
            let fee_msat = lij_core::node::quote_total_fee_msat_from_response(&response_text, amount_msat);
            let synth = serde_json::from_str::<serde_json::Value>(&response_text).ok()
                .and_then(|v| v.get("_synth").and_then(|s| s.as_bool()))
                .unwrap_or(false);
            let policy_seen = lij_core::node::LSP_FEE_SEEN.load(std::sync::atomic::Ordering::Relaxed);
            Ok(JsValue::from_str(&format!(
                r#"{{"fee_msat":{},"fee_sats":{},"amount_msat":{},"policy_seen":{},"synth":{}}}"#,
                fee_msat, (fee_msat + 999) / 1000, amount_msat, policy_seen, synth)))
        })
    }

    /// v216 (S36, O6 fee headroom → exact-fee): the scan-time quote. Runs the
    /// SAME route-build the send path uses (pure QueryRoutes proxy — verified
    /// side-effect-free in adapter code), records any lsp_first_hop_policy
    /// sighting into the exact-fee cache, and returns the total sender fee
    /// for this invoice/amount. The throwaway PaymentId from prepare is never
    /// applied. Resolves to JSON:
    ///   {"fee_msat":N,"fee_sats":N,"amount_msat":N,"policy_seen":bool,"synth":bool}
    #[wasm_bindgen]
    pub fn quote_route_fee(
        &self,
        bolt11: &str,
        route_endpoint: &str,
        route_macaroon_hex: &str,
        amount_sats_override: Option<u64>,
    ) -> js_sys::Promise {
        let inner = self.inner.clone();
        let bolt11 = bolt11.to_string();
        let route_endpoint = route_endpoint.to_string();
        let route_macaroon_hex = route_macaroon_hex.to_string();
        timed_promise("quote_route_fee", async move {
            // Amount first: invoice-fixed or override (open invoices) — core
            // helper, lij-wasm carries no lightning-invoice dep of its own.
            let amount_msat: u64 = lij_core::node::invoice_amount_msat(&bolt11, amount_sats_override)
                .map_err(|e| JsValue::from_str(&format!("{}", e)))?;
            // Prepare under lock (brief), release before network — v8 discipline.
            let (prep, internal) = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let prep = wallet.node()
                    .prepare_lsp_route_request(&bolt11, &route_endpoint, &[], amount_sats_override)
                    .map_err(|e| JsValue::from_str(&format!("quote prepare: {}", e)))?;
                // v248 (S46, DP): an INTERNAL destination (the invoice was minted on the active LSP's
                // own node — the static-address rail) is paid over the single wallet→LSP hop with
                // ZERO routing fee (v222: the self-hop's fee_msat is the delivered amount). The quote
                // applied the LSP's first-hop policy to it and showed ~0.1% for a payment that costs
                // nothing; the send itself was always right. Same test the send uses (v222_self_dest).
                let internal = wallet.node().active_lsp()
                    .map(|a| a.info.pubkey.eq_ignore_ascii_case(&prep.dest_pubkey_hex))
                    .unwrap_or(false);
                (prep, internal)
            };
            if internal {
                let policy_seen = lij_core::node::LSP_FEE_SEEN
                    .load(std::sync::atomic::Ordering::Relaxed);
                // BOLT 12 Step 1: an offer's invoice whose hidden route starts at the provider — no open route's fee,
                // the hidden route's fee is the whole fee; the amount shown is the payee's (an invoice: 0 and unchanged)
                let (amount_msat, fee_msat) = lij_core::node::offer_quote_view(&bolt11, amount_msat, 0);
                return Ok(JsValue::from_str(&format!(
                    r#"{{"fee_msat":{},"fee_sats":{},"amount_msat":{},"policy_seen":{},"synth":false,"internal":true}}"#,
                    fee_msat, (fee_msat + 999) / 1000, amount_msat, policy_seen)));
            }
            let response_text = provider_route_build(&inner,   // v384
                &prep.url, &route_macaroon_hex, &prep.request_body).await
                .map_err(|e| JsValue::from_str(&format!("quote fetch: {}", e)))?;
            let fee_msat = lij_core::node::quote_total_fee_msat_from_response(
                &response_text, amount_msat);
            let synth = serde_json::from_str::<serde_json::Value>(&response_text).ok()
                .and_then(|v| v.get("_synth").and_then(|s| s.as_bool()))
                .unwrap_or(false);
            let policy_seen = lij_core::node::LSP_FEE_SEEN
                .load(std::sync::atomic::Ordering::Relaxed);
            // BOLT 12 Step 1: an offer's invoice — the amount shown is the payee's, the fee the open route's and the
            // hidden route's together (an invoice: both unchanged)
            let (amount_msat, fee_msat) = lij_core::node::offer_quote_view(&bolt11, amount_msat, fee_msat);
            Ok(JsValue::from_str(&format!(
                r#"{{"fee_msat":{},"fee_sats":{},"amount_msat":{},"policy_seen":{},"synth":{}}}"#,
                fee_msat, (fee_msat + 999) / 1000, amount_msat, policy_seen, synth)))
        })
    }

    #[wasm_bindgen]
    pub fn create_invoice(
        &self,
        amount_sats: Option<u64>,
        memo: &str,
        expiry_seconds: u64,
        lsp_endpoint: Option<String>,
        lsp_route_macaroon: Option<String>,
    ) -> js_sys::Promise {
        let inner = self.inner.clone();
        let memo = memo.to_string();
        timed_promise("create_invoice", async move {
            // Build under lock (sync, brief), release before any network I/O
            // -- the v8 mutex discipline.
            let result = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.create_invoice(amount_sats, &memo, expiry_seconds)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?
            };
            // v168: best-effort hash-keyed secret registration so held
            // forwards can trampoline (B-10) with the sender offline. NEVER
            // fails the invoice -- a miss just means legacy RESUME semantics.
            if let (Some(ep), Some(mac), Some(amt)) = (lsp_endpoint, lsp_route_macaroon, amount_sats) {
                if let Err(e) = lij_core::lsps2::lsps2_register_invoice_secret(
                    &ep, &mac, &result.payment_hash, &result.payment_secret, amt * 1000,
                ).await {
                    log::warn!("v168: invoice-secret registration failed (non-fatal): {}", e);
                }
            }
            let json = serde_json::to_string(&result)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v0.16 Phase C: create a Lightning invoice with an LSPS2 JIT channel
    /// route_hint.
    ///
    /// Three-phase flow with proper mutex discipline (matches v8 send-path
    /// pattern that fixed mutex_no_threads panics):
    ///   1. lsps2 get_info — network round-trip, NO wallet lock held
    ///   2. lsps2 buy      — network round-trip, NO wallet lock held
    ///   3. build invoice  — sync, wallet lock held briefly
    ///
    /// JS receives the parsed InvoiceWithJitResult as a JSON string. Errors
    /// (network failure, validation failure, lock failure) are thrown as JS
    /// exceptions.
    ///
    /// # Example (JS)
    /// ```javascript
    /// const r = await wallet.create_invoice_with_jit(
    ///   BigInt(50000), "Coffee", BigInt(600),
    ///   "https://lijox-lsp.lightning-mod.com", route_macaroon,
    /// );
    /// const result = JSON.parse(r);
    /// displayInvoice(result.invoice.bolt11);
    /// displayFeeBreakdown(result.jit.human_summary);
    /// ```
    #[wasm_bindgen]
    pub fn create_invoice_with_jit(
        &self,
        amount_sats: u64,
        memo: &str,
        expiry_seconds: u64,
        lsp_endpoint: &str,
        lsp_route_macaroon: &str,
    ) -> js_sys::Promise {
        let inner = self.inner.clone();
        let memo = memo.to_string();
        let endpoint = lsp_endpoint.to_string();
        let macaroon = lsp_route_macaroon.to_string();
        timed_promise("create_invoice_with_jit", async move {
            // Phase 0 (NEW for D.2): fetch wallet pubkey BRIEFLY under lock,
            // then release before any network I/O. Pubkey is needed by the
            // adapter v0.18+ /lsps2/buy endpoint to know where to open the
            // JIT channel when a matching HTLC arrives.
            let client_pubkey = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error (pubkey): {e}")))?;
                wallet.node_pubkey()
                    .map_err(|e| JsValue::from_str(&e.to_string()))?
            }; // lock released

            // Phase 1: fetch service terms WITHOUT wallet lock
            let info = lij_core::lsps2::fetch_lsps2_info(&endpoint, &macaroon)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            // Phase 2: buy the JIT promise WITHOUT wallet lock (passing our pubkey)
            // v217 (S36, O5 full balance availability): the prefund rides INSIDE
            // payment_size — sized from get_info's ADVISORY, verified against the
            // buy's BINDING stamp. Loose overage instead would strand an MPP
            // payer's last shard beyond the completeness gross and our own A6
            // (duplicate-retry shard guard) would bounce it. A governor flip
            // between the two calls = one rebuy at the stamped value; a second
            // disagreement = final fallback with no prefund. Abandoned promises
            // simply expire adapter-side.
            let amount_msat = amount_sats * 1000;
            let mut prefund_msat = info.prefund_msat_u64();
            let mut buy = lij_core::lsps2::lsps2_buy(
                &endpoint, &macaroon, Some(amount_msat + prefund_msat), &client_pubkey)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            if buy.prefund_msat_u64() != prefund_msat {
                let stamped = buy.prefund_msat_u64();
                log::warn!("[O5] prefund advisory {} != binding stamp {} — rebuying at the stamp", prefund_msat, stamped);
                prefund_msat = stamped;
                buy = lij_core::lsps2::lsps2_buy(
                    &endpoint, &macaroon, Some(amount_msat + prefund_msat), &client_pubkey)
                    .await
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                if buy.prefund_msat_u64() != prefund_msat {
                    log::warn!("[O5] stamp moved again — final fallback: no prefund this invoice");
                    prefund_msat = 0;
                    buy = lij_core::lsps2::lsps2_buy(
                        &endpoint, &macaroon, Some(amount_msat), &client_pubkey)
                        .await
                        .map_err(|e| JsValue::from_str(&e.to_string()))?;
                    if buy.prefund_msat_u64() != 0 { buy.prefund_msat = Some("0".to_string()); }
                }
            }

            // Phase 3: build invoice WITH wallet lock (sync, brief)
            let result = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error (build): {e}")))?;
                wallet.build_invoice_with_jit_promise(amount_sats, &memo, expiry_seconds, &info, buy)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?
            }; // lock released

            // Phase 4 (Option B): register the invoice's payment_secret with the
            // LSP BEFORE returning, so it is in place before the payer can pay.
            // The LSP needs it to rebuild the final hop in sendToRouteV2 (it can't
            // read it from the onion -- penultimate hop). total_msat is the NET the
            // wallet will receive (== amount_msat); the LSP deducts its open fee
            // from the inflated invoice and forwards exactly this.
            // v217 (O5): the registered total is the NET the wallet will receive
            // — amount + prefund — the adapter rebuilds the final hop's mpp
            // total from THIS number, so it must match create_inbound exactly.
            lij_core::lsps2::lsps2_register_secret(
                &endpoint,
                &macaroon,
                &result.jit.jit_channel_scid,
                &result.payment_secret_hex,
                amount_msat + prefund_msat,
            )
            .await
            .map_err(|e| JsValue::from_str(&e.to_string()))?;

            // v356 (S63, Kimi round 2 F9 — DP's (b)): the same secret registered by HASH too, with the promise's scid
            // beside it, so the adapter's B-19 can bind a shard of this payment that rides an existing real channel
            // to THIS promise (and only when the secret matches). Best-effort — a miss never fails the invoice.
            if let Err(e) = lij_core::lsps2::lsps2_register_invoice_secret_with_scid(
                &endpoint,
                &macaroon,
                &result.invoice.payment_hash,
                &result.payment_secret_hex,
                amount_msat + prefund_msat,
                Some(&result.jit.jit_channel_scid),
            ).await {
                log::warn!("v356: JIT invoice-secret-by-hash registration failed (non-fatal): {}", e);
            }

            let json = serde_json::to_string(&result)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v188 (S27): OPEN-AMOUNT JIT invoice — zero-amount sibling of
    /// create_invoice_with_jit. Same Phase 0-4 choreography; buy carries
    /// NO payment_size (variable mode); register_secret sends total_msat=0
    /// (the variable sentinel — adapter fills the real total at flush).
    #[wasm_bindgen]
    /// v195 (S30): LNURLp hash pool — generates preimages inside the wallet,
    /// persists them, and returns JSON [{hash, secret}] for LSP registration.
    /// Preimages never cross this boundary.
    /// v229: `start_hint` = the LSP's next_index for this name (the page passes
    /// it from the register probe; undefined/None when the LSP is older).
    // ── v280 (S49, DP GO — Push Key, step A) ─────────────────────────────────────────────────
    /// The sender's first step. JSON {index, hash, preimage, amount_sats, expiry, window_secs, fragment}.
    pub fn push_prepare(&self, amount_sats: u64, window_secs: u64, lsp_pubkey_hex: &str) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        wallet.node().push_prepare(amount_sats, window_secs, lsp_pubkey_hex).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// The sender pays the provider's hold invoice for the push's hash — the INTERNAL self-hop (the
    /// invoice is the active provider's own) — and returns as soon as the HTLC is out: the lock is
    /// meant to sit for the window, so there is nothing to wait for here. LDK's later word (settled =
    /// taken, failed back = returned) reaches the record through the event latch and push_out_json.
    /// JSON {ok, payment_id, hash} or {ok:false, error}.
    /// v353 (S63, the first outside review's W2): the lock pays only what the sender was shown — `max_total_msat`
    /// (the push's amount + the fee the quote showed) and `max_cltv` (the quote's timelock + a little slack) cap the
    /// provider's invoice; a provider asking more, or a timelock past the cap, is refused before anything is sent.
    /// An older page passes neither and the lock behaves as before.
    pub fn push_lock(&self, bolt11: &str, route_endpoint: &str, route_macaroon_hex: &str, max_total_msat: Option<f64>, max_cltv: Option<u32>) -> js_sys::Promise {
        let inner = self.inner.clone();
        let bolt11 = bolt11.to_string();
        let route_endpoint = route_endpoint.to_string();
        let route_macaroon_hex = route_macaroon_hex.to_string();
        timed_promise("push_lock", async move {
            let fail = |m: String| Ok(JsValue::from_str(&serde_json::json!({ "ok": false, "error": m }).to_string()));
            let (mut prep, dest_is_lsp, hash_hex) = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let prep = match wallet.node().prepare_lsp_route_request_msat(&bolt11, &route_endpoint, &[], None) {
                    Ok(p) => p,
                    Err(e) => return fail(format!("prepare failed: {e}")),
                };
                let dest_is_lsp = wallet.node().dest_is_active_lsp(&prep.dest_pubkey_hex);
                let hash_hex = hex::encode(prep.payment_hash.0);
                (prep, dest_is_lsp, hash_hex)
            };
            if !dest_is_lsp { return fail("the lock invoice is not from this wallet's provider".into()); }
            // v353 (W2): the amount and the timelock against what the quote showed
            if let Some(cap) = max_total_msat.filter(|c| c.is_finite() && *c > 0.0) {
                if prep.amount_msat as f64 > cap {
                    return fail(format!("the lock asks {} msat; the quote showed {} — refusing to pay more than you were shown", prep.amount_msat, cap as u64));
                }
            }
            if let Some(cap) = max_cltv.filter(|c| *c > 0) {
                if prep.final_cltv_delta > cap {
                    return fail(format!("the lock's timelock is {} blocks; the quote showed at most {} — refusing", prep.final_cltv_delta, cap));
                }
            }
            // the record must exist and be ours (prepared) — a foreign invoice is refused
            {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let out: Vec<serde_json::Value> = serde_json::from_str(&wallet.node().push_out_json()).unwrap_or_default();
                let known = out.iter().any(|r| r.get("hash").and_then(|h| h.as_str()) == Some(hash_hex.as_str()));
                if !known { return fail("this invoice is not for a push this wallet prepared".into()); }
            }
            // v249: the provider's height, so the self-hop clears LND's floor whatever the phone's tip says
            let base = prep.url.split("/v1/").next().unwrap_or("").to_string();
            let lsp_height: Option<u32> = if base.is_empty() { None } else {
                match provider_outcome(&inner, &base, &hash_hex, &route_macaroon_hex).await {
                    Ok(t) => serde_json::from_str::<serde_json::Value>(&t).ok().and_then(|v| v.get("height").and_then(|h| h.as_u64()).map(|h| h as u32)),
                    Err(_) => None,
                }
            };
            let payment_id_hex = hex::encode(prep.payment_id.0);
            let result = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                if let (Some(h), Some(b)) = (lsp_height, wallet.node().ldk_best_block_height()) {
                    if h > b { prep.final_cltv_delta += h - b; }
                }
                let r = match wallet.node().apply_lsp_route_and_send(r#"{"ok":false,"error":"destination_is_lsp","routes":[],"internal":true}"#, &prep) {
                    Ok(r) => r,
                    Err(e) => return fail(format!("send failed: {e}")),
                };
                if r.success {
                    if let Err(e) = wallet.node().push_mark(&hash_hex, "locked", Some(&payment_id_hex)) { log::warn!("[push] mark locked failed: {e}"); }
                }
                r
            };
            if !r_success(&result) { return fail(result.error.clone().unwrap_or_else(|| "send rejected".into())); }
            Ok(JsValue::from_str(&serde_json::json!({ "ok": true, "payment_id": payment_id_hex, "hash": hash_hex }).to_string()))
        })
    }

    /// The page reports a void (the provider failed the unclaimed HTLC back on the sender's signed ask).
    pub fn push_mark(&self, hash_hex: &str, status: &str, payment_id_hex: Option<String>) -> Result<(), JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        wallet.node().push_mark(hash_hex, status, payment_id_hex.as_deref()).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    pub fn push_out_json(&self) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        Ok(wallet.node().push_out_json())
    }

    /// "Copy link" later: the key re-derived from the record's index.
    pub fn push_out_preimage(&self, hash_hex: &str) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        wallet.node().push_out_preimage(hash_hex).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// The recipient: a pasted or opened link. JSON {hash, secret, expires, amount_sats, lsp_prefix};
    /// the page registers (hash, secret) with this wallet's provider and asks the holder to deliver.
    pub fn push_accept(&self, fragment: &str) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        wallet.node().push_accept(fragment).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    pub fn push_in_json(&self) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        Ok(wallet.node().push_in_json())
    }

    // ── v361 (S66, DP 23:12 "Go on Phase 1" — LIGHTNING PAYS ON-CHAIN, the wallet's half; design v0.6) ──────────
    /// Step 1: the next index → {index, hash, release_pubkey}; the page asks the provider for a quote with them.
    pub fn onchain_pay_prepare(&self, recipient_address: &str) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        wallet.node().onchain_pay_prepare(recipient_address).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// Step 2: the provider's quote (its JSON as it came), checked, becomes the record (`quoted`). The reserve's return
    /// address is the change chain's next unused index (past every reserve index already handed out). Returns the record.
    pub fn onchain_pay_record_quote(&self, index: u32, quote_json: &str, recipient_address: &str, amount_sats: u64, release_fee_sats: u64, reserve_sats: u64, provider_pubkey_hex: &str, endpoint: &str) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        let (root_key, _i, _n) = wallet.onchain_handles();
        let storage = t2_storage(&root_key);
        let view = lij_core::tier2_wallet::load_view(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let pending = lij_core::tier2_wallet::load_pending(storage.as_ref());
        let reserve_index = lij_core::tier2_wallet::next_index_for_chain(&view, &pending, lij_core::tier2::CHAIN_CHANGE).max(wallet.node().onchain_pay_reserve_floor());
        wallet.node().onchain_pay_record_quote(index, quote_json, recipient_address, amount_sats, release_fee_sats, reserve_sats, provider_pubkey_hex, endpoint, reserve_index).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// The page's marks: `paying` (with the two payment ids), `failed`, `returned` (with a reason).
    pub fn onchain_pay_mark(&self, hash_hex: &str, state: &str, a_payment_id: Option<String>, b_payment_id: Option<String>, reason: Option<String>) -> Result<(), JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        wallet.node().onchain_pay_mark(hash_hex, state, a_payment_id.as_deref(), b_payment_id.as_deref(), reason.as_deref()).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// The provider's status row for this payment ({T, handover_address, lock_txids, lock_vout, lock_block, …}), checked
    /// against the address H, W, L and T make before it is believed. Returns the record.
    pub fn onchain_pay_lock_report(&self, hash_hex: &str, report_json: &str) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        wallet.node().onchain_pay_lock_report(hash_hex, report_json).map_err(|e| JsValue::from_str(&e.to_string()))
    }
    /// Every on-chain pay, newest first (LDK's word on A and B folded in).
    pub fn onchain_pay_status_json(&self) -> Result<String, JsValue> {
        let wallet = self.inner.try_lock().map_err(|_| JsValue::from_str("WALLET_BUSY"))?;
        Ok(wallet.node().onchain_pay_status_json())
    }
    /// THE RELEASE: built and signed by the engine from the lock its own walk saw (`lock_seen`), sent through the
    /// independent quorum, marked `released`. `rate_sat_vb` 0 = the quoted release fee over the size. The tip is the
    /// walk's own top (never the provider's word). Returns {hash, txid, hex, rate_sat_vb, fee_sats, reserve_returned_sats,
    /// stop_release_block, broadcast: "ok" | "<why>"}; the page hands `hex` to the provider's /release too.
    pub fn onchain_pay_release(&self, hash_hex: &str, rate_sat_vb: u64) -> js_sys::Promise {
        let inner = self.inner.clone();
        let hash_hex = hash_hex.to_string();
        timed_promise("onchain_pay_release", async move {
            let (built, independent) = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let (root_key, independent, _n) = wallet.onchain_handles();
                let storage = t2_storage(&root_key);
                let view = lij_core::tier2_wallet::load_view(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
                let tip = view.cursor.scanned_to;
                (wallet.node().onchain_pay_release(&hash_hex, rate_sat_vb, tip).map_err(|e| JsValue::from_str(&e.to_string()))?, independent)
            };
            let mut v: serde_json::Value = serde_json::from_str(&built).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let hex_s = v["hex"].as_str().unwrap_or("").to_string();
            let txid = v["txid"].as_str().unwrap_or("").to_string();
            let rate = v["rate_sat_vb"].as_u64().unwrap_or(0);
            let bytes = hex::decode(&hex_s).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let broadcast = match independent.broadcast_raw_tx(&bytes).await {
                Ok(()) => "ok".to_string(),
                Err(e) if e.to_string().to_ascii_lowercase().contains("already") => "ok".to_string(),
                Err(e) => e.to_string(),
            };
            {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                // marked released whatever the quorum said: the provider's /release carries the same bytes (the page's next step)
                wallet.node().onchain_pay_mark_released(&hash_hex, &txid, &hex_s, rate).map_err(|e| JsValue::from_str(&e.to_string()))?;
            }
            if broadcast != "ok" { log::warn!("[onchain-pay] the release {}… was not taken by the quorum: {broadcast} — the provider's door carries it", &txid[..16.min(txid.len())]); }
            v["broadcast"] = serde_json::Value::String(broadcast);
            Ok(JsValue::from_str(&v.to_string()))
        })
    }
    /// v362 (Phase 2 — fractional rates; Phase 3 — the speed-up): the same as `onchain_pay_release`, the rate in sat per
    /// KILO-vbyte (1.2 sat/vB = 1200). The engine builds the release and its fast copy at twice the rate; the main one is
    /// broadcast through the quorum and both are kept on the record (mark_released_v2, with the walk's tip — the block the
    /// first release went out at, and the replacement count). On a `released` record this IS the replacement. Returns the
    /// engine's JSON plus `broadcast`.
    pub fn onchain_pay_release_kvb(&self, hash_hex: &str, rate_sat_kvb: u64) -> js_sys::Promise {
        let inner = self.inner.clone();
        let hash_hex = hash_hex.to_string();
        timed_promise("onchain_pay_release_kvb", async move {
            let (built, independent, tip) = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let (root_key, independent, _n) = wallet.onchain_handles();
                let storage = t2_storage(&root_key);
                let view = lij_core::tier2_wallet::load_view(storage.as_ref()).map_err(|e| JsValue::from_str(&e.to_string()))?;
                let tip = view.cursor.scanned_to;
                (wallet.node().onchain_pay_release_kvb(&hash_hex, rate_sat_kvb, tip).map_err(|e| JsValue::from_str(&e.to_string()))?, independent, tip)
            };
            let mut v: serde_json::Value = serde_json::from_str(&built).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let hex_s = v["hex"].as_str().unwrap_or("").to_string();
            let txid = v["txid"].as_str().unwrap_or("").to_string();
            let rate = v["rate_sat_kvb"].as_u64().unwrap_or(0);
            let hex_fast = v["hex_fast"].as_str().map(|s| s.to_string());
            let txid_fast = v["txid_fast"].as_str().map(|s| s.to_string());
            let bytes = hex::decode(&hex_s).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let broadcast = match independent.broadcast_raw_tx(&bytes).await {
                Ok(()) => "ok".to_string(),
                Err(e) if e.to_string().to_ascii_lowercase().contains("already") => "ok".to_string(),
                Err(e) => e.to_string(),
            };
            {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().onchain_pay_mark_released_v2(&hash_hex, &txid, &hex_s, rate, hex_fast.as_deref(), txid_fast.as_deref(), tip).map_err(|e| JsValue::from_str(&e.to_string()))?;
            }
            if broadcast != "ok" { log::warn!("[onchain-pay] the release {}… was not taken by the quorum: {broadcast} — the provider's door carries it", &txid[..16.min(txid.len())]); }
            v["broadcast"] = serde_json::Value::String(broadcast);
            Ok(JsValue::from_str(&v.to_string()))
        })
    }

    /// Payment A or B of an on-chain pay (`which` = "a" | "b"): the record's own invoice (checked at record_quote; the
    /// page cannot substitute one), paid to the provider on the internal self-hop like a Push Key's lock, returning as
    /// soon as the HTLC is out — both are hold invoices (A settles when the lock goes, B when the release is in a block).
    /// The amount is capped at the record's; the timelock at B's quoted expiry + 6. The record turns `paying` with the
    /// payment id. JSON {ok, payment_id, hash} or {ok:false, error}.
    pub fn onchain_pay_pay(&self, hash_hex: &str, which: &str, route_endpoint: &str, route_macaroon_hex: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let hash_hex = hash_hex.trim().to_ascii_lowercase();
        let which = which.trim().to_ascii_lowercase();
        let route_endpoint = route_endpoint.to_string();
        let route_macaroon_hex = route_macaroon_hex.to_string();
        timed_promise("onchain_pay_pay", async move {
            let fail = |m: String| Ok(JsValue::from_str(&serde_json::json!({ "ok": false, "error": m }).to_string()));
            if which != "a" && which != "b" { return fail("which must be a or b".into()); }
            let (mut prep, dest_is_lsp, inv_hash, cap_msat, max_cltv) = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let rec: serde_json::Value = match wallet.node().onchain_pay_record_json(&hash_hex) { Ok(j) => serde_json::from_str(&j).unwrap_or(serde_json::Value::Null), Err(e) => return fail(e.to_string()) };
                let state = rec["state"].as_str().unwrap_or("");
                if state != "quoted" && state != "paying" { return fail(format!("not open for paying ({state})")); }
                let bolt11 = rec[if which == "a" { "a_bolt11" } else { "b_bolt11" }].as_str().unwrap_or("").to_string();
                let cap_msat = if which == "a" { (rec["provider_fee_sats"].as_u64().unwrap_or(0) + rec["lock_fee_sats"].as_u64().unwrap_or(0)) * 1000 } else { rec["lock_sats"].as_u64().unwrap_or(0) * 1000 };
                let max_cltv = if which == "a" { 40 + 6 } else { rec["refund_blocks"].as_u64().unwrap_or(144) as u32 + 40 + 6 + 20 };
                let prep = match wallet.node().prepare_lsp_route_request_msat(&bolt11, &route_endpoint, &[], None) {
                    Ok(p) => p,
                    Err(e) => return fail(format!("prepare failed: {e}")),
                };
                let dest_is_lsp = wallet.node().dest_is_active_lsp(&prep.dest_pubkey_hex);
                let inv_hash = hex::encode(prep.payment_hash.0);
                (prep, dest_is_lsp, inv_hash, cap_msat, max_cltv)
            };
            if !dest_is_lsp { return fail("the invoice is not from this wallet's provider".into()); }
            if which == "b" && inv_hash != hash_hex { return fail("payment B is not under this payment's hash".into()); }
            if prep.amount_msat > cap_msat { return fail(format!("the invoice asks {} msat; the record allows {} — refusing", prep.amount_msat, cap_msat)); }
            if prep.final_cltv_delta > max_cltv { return fail(format!("the invoice's timelock is {} blocks; at most {} — refusing", prep.final_cltv_delta, max_cltv)); }
            // v249: the provider's height, so the self-hop clears LND's floor whatever the phone's tip says
            let base = prep.url.split("/v1/").next().unwrap_or("").to_string();
            let lsp_height: Option<u32> = if base.is_empty() { None } else {
                match provider_outcome(&inner, &base, &inv_hash, &route_macaroon_hex).await {
                    Ok(t) => serde_json::from_str::<serde_json::Value>(&t).ok().and_then(|v| v.get("height").and_then(|h| h.as_u64()).map(|h| h as u32)),
                    Err(_) => None,
                }
            };
            let payment_id_hex = hex::encode(prep.payment_id.0);
            let result = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                if let (Some(h), Some(b)) = (lsp_height, wallet.node().ldk_best_block_height()) {
                    if h > b { prep.final_cltv_delta += h - b; }
                }
                let r = match wallet.node().apply_lsp_route_and_send(r#"{"ok":false,"error":"destination_is_lsp","routes":[],"internal":true}"#, &prep) {
                    Ok(r) => r,
                    Err(e) => return fail(format!("send failed: {e}")),
                };
                if r.success {
                    let (a, b) = if which == "a" { (Some(payment_id_hex.as_str()), None) } else { (None, Some(payment_id_hex.as_str())) };
                    if let Err(e) = wallet.node().onchain_pay_mark(&hash_hex, "paying", a, b, None) { log::warn!("[onchain-pay] mark paying failed: {e}"); }
                }
                r
            };
            if !r_success(&result) { return fail(result.error.clone().unwrap_or_else(|| "send rejected".into())); }
            Ok(JsValue::from_str(&serde_json::json!({ "ok": true, "payment_id": payment_id_hex, "hash": hash_hex, "which": which }).to_string()))
        })
    }

    /// A link's facts without accepting it (the claim sheet before the tap). JSON or an error string.
    pub fn push_link_parse(fragment: &str) -> Result<String, JsValue> {
        let l = lij_core::push::parse_fragment(fragment).map_err(|e| JsValue::from_str(&e))?;
        Ok(serde_json::json!({ "amount_sats": l.amount_sats, "expiry": l.expiry, "lsp_prefix": l.lsp_prefix, "hash": l.hash_hex }).to_string())
    }

    pub fn lnurlp_prepare_hashes(&self, count: u32, start_hint: Option<u32>) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("lnurlp_prepare_hashes", async move {
            let wallet = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error (lnurlp): {e}")))?;
            wallet
                .lnurlp_prepare_hashes(count, start_hint)
                .map(|s| JsValue::from_str(&s))
                .map_err(|e| JsValue::from_str(&e.to_string()))
        })
    }

    pub fn create_open_invoice_with_jit(
        &self,
        memo: &str,
        expiry_seconds: u64,
        lsp_endpoint: &str,
        lsp_route_macaroon: &str,
    ) -> js_sys::Promise {
        let inner = self.inner.clone();
        let memo = memo.to_string();
        let endpoint = lsp_endpoint.to_string();
        let macaroon = lsp_route_macaroon.to_string();
        timed_promise("create_open_invoice_with_jit", async move {
            let client_pubkey = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error (pubkey): {e}")))?;
                wallet.node_pubkey()
                    .map_err(|e| JsValue::from_str(&e.to_string()))?
            };

            let info = lij_core::lsps2::fetch_lsps2_info(&endpoint, &macaroon)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            let buy = lij_core::lsps2::lsps2_buy(&endpoint, &macaroon, None, &client_pubkey)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            let result = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error (build): {e}")))?;
                wallet.build_open_invoice_with_jit_promise(&memo, expiry_seconds, &info, buy)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?
            };

            lij_core::lsps2::lsps2_register_secret(
                &endpoint,
                &macaroon,
                &result.jit.jit_channel_scid,
                &result.payment_secret_hex,
                0, // VARIABLE SENTINEL — adapter fills real total at quiescence flush
            )
            .await
            .map_err(|e| JsValue::from_str(&e.to_string()))?;

            let json = serde_json::to_string(&result)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    #[wasm_bindgen]
    pub fn node_pubkey(&self) -> Result<String, JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.node_pubkey()
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v184: node-key message signing (LND signmessage-compatible zbase32).
    /// Serves the LIJOX delegate slip/void digests. Sync, no I/O.
    #[wasm_bindgen]
    pub fn sign_message(&self, msg: &str) -> Result<String, JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.sign_message(msg)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen]
    pub fn list_lsps(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("list_lsps", async move {
            // v393: the registry is read WITHOUT the wallet. Until now this call held the wallet through the whole
            // read (up to the read's own time limit), and every engine call the page made in that time was lost.
            // The wallet is taken twice, each time for a moment with no wait inside: for the registry's address,
            // and to rank the answer against the provider in use.
            let url = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?
                .registry_url();
            let listed = lij_core::lsp::fetch_lsp_registry(&url)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let lsps = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?
                .rank_listed(&listed);
            let json = serde_json::to_string(&lsps)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Step 3.6 (F4): synchronous accessor for the currently-active LSP.
    /// Returns the LSP's info as a JSON string, or None when no LSP is set.
    ///
    /// Unlike list_lsps(), this does NOT do an HTTP fetch — it reads from
    /// in-memory state under the wallet mutex, then releases the lock before
    /// returning. Safe to call from polling loops without risking the
    /// "cannot recursively acquire mutex" panic that hit Step 3.5's hot-fix
    /// when getActiveLsp() tried list_lsps() as a fallback.
    ///
    /// The frontend's getActiveLsp() helper already calls this binding; once
    /// this method ships, the LSP fields on Cards 2 and 3 will populate and
    /// the LSP relationship card on the Connection screen will render.
    /// v400 (first-provider round 1): what ties this wallet to a provider — {needs_choice, known, kept_choice,
    /// channels, active} (JSON). `needs_choice` is true only for a wallet with no kept choice, no channel and no
    /// provider in use. WALLET_BUSY when the engine cannot be asked this instant.
    #[wasm_bindgen]
    pub fn provider_choice_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.provider_choice_json())
    }

    #[wasm_bindgen]
    pub fn active_lsp_json(&self) -> Result<Option<String>, JsValue> {
        // Phase 3.8.B: try_lock to avoid recursive-mutex panic when an async
        // user action is holding the lock. JS treats WALLET_BUSY as a
        // skip-this-tick signal; UI keeps last-known state.
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        match wallet.active_lsp() {
            Some(active) => {
                let json = serde_json::to_string(&active.info)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                Ok(Some(json))
            }
            None => Ok(None),
        }
    }

    // ── Channel close operations ────────────────────────────────────────

    /// Initiate a cooperative close. Synchronous from JS perspective —
    /// returns once shutdown is sent. Actual close confirmation arrives
    /// later via the closed-channels list.
    #[wasm_bindgen]
    pub fn close_channel(&self, channel_id_hex: &str) -> Result<(), JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.close_channel(channel_id_hex)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v397 (DP 2026-11-28 "Agreed, do this." — a speed choice at the close for a channel the wallet opened): the
    /// cooperative close asking for a closing fee of at least `sat_per_vb`. It counts only where this wallet pays the
    /// closing fee (a channel it opened); on a channel the provider opened the provider pays and names the fee.
    /// 0 = `close_channel`.
    #[wasm_bindgen]
    pub fn close_channel_at_rate(&self, channel_id_hex: &str, sat_per_vb: u32) -> Result<(), JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.node().close_channel_at_rate(channel_id_hex, sat_per_vb)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    // ── v397 (S73, DP 2026-11-28 "Go with Way 2."): WAY 2 OF A CHANGE OF PROVIDER — the old channel's cooperative close
    // pays the new channel's funding (lij_core::move_close; docs/design/balance-transfer/balance-transfer-r4.md, -r5.md)

    /// BEGIN. `lsp_json` is the registry record of the provider the wallet moves to (the wallet must be connected to
    /// it: `connect_to_peer`); `old_channel_id_hex` the channel to move — one its provider opened, from engine v395
    /// on, with no payment in flight. Answers the record (`move_close_json`). The steps then go by themselves up to
    /// "saved"; the page pushes the Black start kit when that is on and calls `move_close_release`.
    #[wasm_bindgen]
    pub fn move_close_begin(&self, lsp_json: &str, old_channel_id_hex: &str) -> Result<String, JsValue> {
        let target: lij_core::lsp::LspInfo = serde_json::from_str(lsp_json)
            .map_err(|e| JsValue::from_str(&format!("not a provider record: {e}")))?;
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().move_close_begin(target, old_channel_id_hex).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v399 — BEGIN, for a channel THIS WALLET opened. The wallet pays that channel's closing fee, so the fee is fixed
    /// here, in whole sats, before anything is opened or closed (`move_close_own_fee` gives the figure for a rate).
    /// The new channel's size is the wallet's balance in the old channel less this fee, to the sat; the library signs
    /// the closing transaction at this fee and no other. Everything after the begin is as in `move_close_begin`.
    #[wasm_bindgen]
    pub fn move_close_begin_own(&self, lsp_json: &str, old_channel_id_hex: &str, closing_fee_sats: u32) -> Result<String, JsValue> {
        let target: lij_core::lsp::LspInfo = serde_json::from_str(lsp_json)
            .map_err(|e| JsValue::from_str(&format!("not a provider record: {e}")))?;
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().move_close_begin_own(target, old_channel_id_hex, closing_fee_sats as u64).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v399: the fixed closing fee, in whole sats, for a rate in sats per virtual byte (the closing transaction is
    /// reckoned at `lij_core::move_close::OWN_CLOSE_VBYTES` virtual bytes).
    #[wasm_bindgen]
    pub fn move_close_own_fee(&self, sat_per_vb: u32) -> u32 {
        lij_core::move_close::own_close_fee_sats(sat_per_vb as u64).min(u32::MAX as u64) as u32
    }

    /// The move's record — `null` when none, else `{"new_provider","new_provider_name","old_provider",
    /// "old_channel_id","amount_sats","new_channel_id","funding_script","promised_txid","promised_vout","state",
    /// "failed_why","began_unix","held_unix","live","hold_deadline_secs"}`; `state` is one of opening, named, held,
    /// signed, saved, released, done, failed.
    #[wasm_bindgen]
    pub fn move_close_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        Ok(wallet.node().move_close_json())
    }

    /// RELEASE (only from "saved"): the wallet signs the closing transaction it noted — the one transaction of the
    /// move. After this the move cannot be given up.
    #[wasm_bindgen]
    pub fn move_close_release(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().move_close_release().map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// GIVE THE MOVE UP (before the release). The new channel, never funded, is dropped. If the old channel's close
    /// was already asked for, it is not signed for the new channel and ends by the wallet's own close by force.
    #[wasm_bindgen]
    pub fn move_close_abandon(&self, why: &str) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().move_close_abandon(why).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v416 (F2): the old channels of moves that stopped after their close was asked for, closed on this phone
    /// without publishing — `[]` when none, else `[{"channel_id","provider","funding_txo","sats","why",
    /// "stopped_unix","asked_unix","ask_failed","published_unix","spent_by","confirmed","publish_from_unix",
    /// "wait_secs","now_unix"}]`. `publish_from_unix`: when this wallet publishes its own transaction if nobody has
    /// closed the channel before (null once a transaction that closes it is seen).
    #[wasm_bindgen]
    pub fn move_stops_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        Ok(wallet.node().move_stops_json())
    }

    /// v416 (F2): the page's word after it asked the old provider to close one channel (`funding_txo`): `ok` — the
    /// provider took the request, the wallet waits `wait_secs` from now; not `ok` — the wallet publishes its own
    /// transaction at its next look. Answers the stops.
    #[wasm_bindgen]
    pub fn move_stop_asked(&self, channel_id_hex: &str, ok: bool) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().move_stop_asked(channel_id_hex, ok).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Force close a channel. Destructive — UI must confirm first.
    #[wasm_bindgen]
    pub fn force_close(&self, channel_id_hex: &str) -> Result<(), JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.force_close(channel_id_hex)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Force-close ONE channel without broadcasting any tx. For a stranded
    /// open whose funding never confirmed (LDK's no-progress watchdog keeps
    /// dropping the peer over it). Broadcasts nothing — safe for an
    /// unconfirmed funding. Destructive — UI must confirm first.
    #[wasm_bindgen]
    pub fn force_close_without_broadcasting(&self, channel_id_hex: &str) -> Result<(), JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.force_close_without_broadcasting(channel_id_hex)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Step 3 (S30): drop a tier-2 pending tx by txid — the dead-funding
    /// janitor's executioner. The UI judges (Esplora outspend verdicts on the
    /// record's spent_outpoints); this removes the record so
    /// rebroadcast-until-seen stops and its input reservation releases.
    /// Returns {"removed":bool}.
    #[wasm_bindgen]
    pub fn drop_pending_tx(&self, txid_hex: &str) -> Result<String, JsValue> {
        let storage: std::sync::Arc<dyn lij_core::storage::LijStorage> = {
            let wallet = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            t2_storage(&wallet.onchain_handles().0)   // v256
        };
        let removed = lij_core::tier2_wallet::drop_pending_tx(storage.as_ref(), txid_hex)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(format!("{{\"removed\":{}}}", removed))
    }

    /// End relationship with an LSP. Returns JSON array of per-channel
    /// outcomes: [{ "channel_id_hex": "...", "ok": true/false, "error": "..." }, ...]
    #[wasm_bindgen]
    pub fn end_lsp_relationship(&self, lsp_pubkey_hex: &str) -> Result<String, JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        let results = wallet.end_lsp_relationship(lsp_pubkey_hex)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let mapped: Vec<serde_json::Value> = results.into_iter().map(|(cid, r)| {
            match r {
                Ok(()) => serde_json::json!({
                    "channel_id_hex": cid,
                    "ok": true,
                }),
                Err(e) => serde_json::json!({
                    "channel_id_hex": cid,
                    "ok": false,
                    "error": e.to_string(),
                }),
            }
        }).collect();
        serde_json::to_string(&mapped)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Return the closed-channel log as JSON.
    #[wasm_bindgen]
    pub fn list_closed_channels(&self) -> Result<String, JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        let records = wallet.list_closed_channels()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&records)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Maturing on-chain outputs from channel closes still tracked by the
    /// OutputSweeper. Each entry is a force-close to_local (or other spendable)
    /// output that has not yet fully landed in the spendable balance. The UI
    /// sums these for the balance-card "maturing" subtext and groups them by
    /// channel for per-close detail. Returns a JSON array; "[]" before the
    /// sweeper is initialized (the narrow pre-init window) or when nothing is
    /// maturing.
    ///
    /// Each entry: { value_sats, status, delayed_until_height, confirmation_height, channel_id }
    ///   status "pending_broadcast" — sweep tx not yet broadcast. CSV-locked
    ///     while delayed_until_height is in the future; blocks-remaining =
    ///     delayed_until_height - tip (the UI computes this against its tip).
    ///   status "sweeping"          — sweep tx broadcast, awaiting first
    ///     confirmation (≈1 block out).
    ///   status "confirming"        — sweep tx confirmed; the funds are landing
    ///     in the spendable balance via the normal Tier-2 scan, so the UI does
    ///     NOT count these as still-maturing (avoids double-counting).
    #[wasm_bindgen]
    pub fn maturing_outputs(&self) -> Result<String, JsValue> {
        use lightning::sign::SpendableOutputDescriptor as SOD;
        use lightning::util::sweep::OutputSpendStatus as OSS;
        use serde_json::json;
        // try_lock: this is called from the balance refresh path, which runs
        // alongside the background tick — never block it (mirrors get_channels
        // / active_lsp_json). A momentary WALLET_BUSY just retries next refresh.
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        let sweeper = match wallet.node().output_sweeper() {
            Some(s) => s,
            None => return Ok("[]".to_string()),
        };
        let outputs = sweeper.tracked_spendable_outputs();
        let arr: Vec<serde_json::Value> = outputs
            .iter()
            .map(|o| {
                // bitcoin 0.30: TxOut.value is u64 sats across all descriptor variants.
                // Also surface the variant + destination scriptPubKey (hex) so we
                // can tell a coop StaticOutput paying m/84 from one paying the
                // m/525 P2WSH anchor script (the v128-exclusion diagnosis).
                let (value_sats, descriptor_type, dest_spk): (u64, &str, String) = match &o.descriptor {
                    SOD::StaticOutput { output, .. } =>
                        (output.value.to_sat(), "StaticOutput", hex::encode(output.script_pubkey.as_bytes())),
                    SOD::DelayedPaymentOutput(d) =>
                        (d.output.value.to_sat(), "DelayedPaymentOutput", hex::encode(d.output.script_pubkey.as_bytes())),
                    SOD::StaticPaymentOutput(d) =>
                        (d.output.value.to_sat(), "StaticPaymentOutput", hex::encode(d.output.script_pubkey.as_bytes())),
                };
                let (status, delayed_until_height, confirmation_height): (&str, Option<u32>, Option<u32>) =
                    match &o.status {
                        OSS::PendingInitialBroadcast { delayed_until_height } => {
                            ("pending_broadcast", *delayed_until_height, None)
                        }
                        OSS::PendingFirstConfirmation { .. } => ("sweeping", None, None),
                        OSS::PendingThresholdConfirmations { confirmation_height, .. } => {
                            ("confirming", None, Some(*confirmation_height))
                        }
                    };
                json!({
                    "value_sats": value_sats,
                    "descriptor_type": descriptor_type,
                    "dest_spk": dest_spk,
                    "status": status,
                    "delayed_until_height": delayed_until_height,
                    "confirmation_height": confirmation_height,
                    // ChannelId Display is lowercase hex — matches get_channels'
                    // channel_id / closed-record channel_id_hex for UI linkage.
                    "channel_id": o.channel_id.as_ref().map(|c| c.to_string()),
                })
            })
            .collect();
        serde_json::to_string(&arr).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// TEMP diagnostic: dump the SpendableOutputs event log — every descriptor
    /// (incl. v128-excluded StaticOutputs) seen at the event handler, with
    /// variant + value + destination script. Confirms what an anchors coop
    /// close emits. Returns a JSON array of objects. No wallet lock needed
    /// (thread_local). Remove with the rest of the temp diagnostics.
    #[wasm_bindgen]
    pub fn spendable_outputs_log(&self) -> String {
        let lines = lij_core::node::spendable_log_dump();
        format!("[{}]", lines.join(","))
    }

    /// TEMP diagnostic: dump the close-event log — every ChannelClosed reason and
    /// every coop/force close invocation, with timestamps, so the close SEQUENCE
    /// for a channel is visible. Remove with the rest of the temp diagnostics.
    #[wasm_bindgen]
    pub fn close_event_log(&self) -> String {
        let lines = lij_core::node::close_event_dump();
        format!("[{}]", lines.join(","))
    }

    /// TEMP diagnostic: why matured sweeps aren't broadcasting — broadcaster queue
    /// depth + failures, and the sweeper's internal height vs the real tip.
    #[wasm_bindgen]
    pub fn sweeper_broadcast_diag(&self, real_tip: u32) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().sweeper_broadcast_diag(real_tip))
    }

    /// TEMP diagnostic: replicate the sweeper's spend_outputs to find which step
    /// fails (fee / change-script / signing) and the fee-vs-value numbers.
    #[wasm_bindgen]
    pub fn sweeper_spend_attempt_diag(&self, real_tip: u32) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().sweeper_spend_attempt_diag(real_tip))
    }
    #[wasm_bindgen]
    pub fn outstanding_close_attempts(&self) -> Result<String, JsValue> {
        // Phase 3.8.B: try_lock — see active_lsp_json comment.
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        let snapshot = wallet.outstanding_close_attempts_snapshot()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&snapshot)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Pre-maturity closing funds (ChannelMonitor claimable, CSV-locked).
    /// See node::maturing_balances_json.
    #[wasm_bindgen]
    pub fn maturing_balances_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().maturing_balances_json())
    }

    /// v393: the wait a channel's money has after a close by force — `[{"channel_id","own_close_delay","anchors"}]`
    /// (node::close_waits_json). WALLET_BUSY when the engine cannot be asked this instant.
    #[wasm_bindgen]
    pub fn close_waits_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().close_waits_json())
    }

    /// v206: payments CLAIMED this session, as `[{"hash":"<hex>","sats":N}]`.
    /// The frontend ledger completes a pending receive only when its
    /// payment_hash appears here — an authoritative claim signal that replaces
    /// the balance-delta heuristic. See node::claimed_payments_json.
    #[wasm_bindgen]
    /// v267: self-funded opens whose funding tx could not be built this session (see
    /// node::open_failures_json). try_lock — the page asks again on WALLET_BUSY.
    pub fn open_failures_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().open_failures_json())
    }

    #[wasm_bindgen]
    /// v274: the channel(s) each settled outbound payment left by (see node::sent_parts_json).
    /// try_lock — the page asks again on WALLET_BUSY.
    pub fn sent_parts_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().sent_parts_json())
    }

    pub fn claimed_payments_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().claimed_payments_json())
    }

    /// S21 build #1 (ledger reconciler): expose LDK's recent outbound
    /// payments for the startup RECENT backfill. JSON array of
    /// {state, payment_id, payment_hash?, total_msat?}. try_lock — the
    /// frontend retries on a stagger, never blocks the UI thread.
    /// v189 (S29): abandon a stuck outbound payment by PaymentId hex, as
    /// reported by list_recent_payments_json. Makes ledger retirement
    /// terminal in LDK, so Pass-2 backfill can never resurrect a ghost
    /// after a history clear.
    #[wasm_bindgen]
    pub fn abandon_payment_by_id(&self, payment_id_hex: &str) -> Result<(), JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().abandon_payment_by_id_hex(payment_id_hex)
            .map_err(|e| JsValue::from_str(&format!("{:?}", e)))?;
        Ok(())
    }

    /// v386: the ends of this wallet's sent Lightning payments as the engine wrote them down when it learned them
    /// (lij-core sent_log.rs) — `[{hash, state: "sent" | "failed", at, preimage?, fee_msat?, reason?}]`, newest
    /// first. Unlike list_recent_payments_json (LDK's own tracking, which drops a payment the moment it fails back),
    /// this is there after a restart and whenever the page comes to look. try_lock, as its neighbour.
    #[wasm_bindgen]
    pub fn sent_outcomes_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().sent_outcomes_json())
    }

    #[wasm_bindgen]
    pub fn list_recent_payments_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().recent_payments_json())
    }

    /// S21 item 2 (persistence audit): true when load-time stamps showed the
    /// manager stale vs monitors (interrupted save). Frontend surfaces honest
    /// copy; LDK's protective FC is expected behavior in this state.
    #[wasm_bindgen]
    pub fn persist_skew_at_load(&self) -> bool {
        match self.inner.try_lock() {
            Ok(w) => w.node().persist_skew_at_load(),
            Err(_) => false,
        }
    }

    /// Build #4 confirmation instrument: pending-record audit vs the
    /// independent quorum. Async — the wallet lock is dropped before any
    /// network I/O.
    #[wasm_bindgen]
    pub async fn pending_onchain_audit_json(&self) -> Result<String, JsValue> {
        let (storage, indep) = {
            let wallet = match self.inner.try_lock() {
                Ok(w) => w,
                Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
            };
            wallet.node().audit_handles()
        };
        Ok(lij_core::node::pending_onchain_audit(storage, indep).await)
    }

    /// v403 (C, D): the incoming payments in parts of which a part has arrived and the rest has not, as the engine
    /// has them written down — `[{"hash","got_msat","total_msat","parts","first_seen"}]`, the oldest first. The
    /// engine sends such a payment back to its sender once it has waited 180 seconds by the clock and the wallet
    /// has been connected for 15 seconds with no further part (lij-core parts_wait.rs). "" while the wallet is busy.
    #[wasm_bindgen]
    pub fn parts_waiting_json(&self) -> String {
        match self.inner.try_lock() {
            Ok(w) => w.node().parts_waiting_json(),
            Err(_) => String::new(),
        }
    }

    /// v173: the planner's own sendable ceiling — the ONE number every send
    /// surface quotes (identical math to mpp_plan's total_usable_sats).
    #[wasm_bindgen]
    pub fn max_sendable_sats(&self) -> u64 {
        match self.inner.try_lock() {
            Ok(w) => w.node().max_sendable_sats(),
            Err(_) => 0,
        }
    }

    /// FOREGROUND HINT: force the next background tick to re-scan for closes,
    /// regardless of cadence phase. Best-effort — silently skips if the wallet
    /// is busy (a walk is likely already in flight). See node::note_foreground.
    #[wasm_bindgen]
    pub fn note_foreground(&self) {
        lij_core::node::request_stream_check();   // v295 (S52): the stream check, lock-free — taken by the next tick
        if let Ok(wallet) = self.inner.try_lock() {
            wallet.node().note_foreground();
        }
    }

    /// BACKGROUND HINT (D-1 JIT safety): clears the channel-acceptance gate so a
    /// backgrounded/offline wallet refuses inbound JIT opens it couldn't claim
    /// into. The wallet lock is never held across an await, so try_lock is free
    /// at the visibilitychange callback boundary; the event also fires before any
    /// grace-period background tick can process an OpenChannelRequest.
    #[wasm_bindgen]
    pub fn note_background(&self) {
        if let Ok(wallet) = self.inner.try_lock() {
            wallet.node().note_background();
        }
    }

    /// DIAGNOSTICS: monitor census + spend-walker liveness for the on-device
    /// status pane (iOS has no console). See node::diagnostics_json.
    #[wasm_bindgen]
    pub fn diagnostics_json(&self) -> Result<String, JsValue> {
        // try_lock — called from the status-pane refresh alongside the
        // background tick; never block it (mirrors maturing_outputs).
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().diagnostics_json())
    }

    #[wasm_bindgen]
    pub fn switch_lsp(&self, lsp_pubkey: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let lsp_pubkey = lsp_pubkey.to_string();
        timed_promise("switch_lsp", async move {
            // v393: the registry is read WITHOUT the wallet (see list_lsps); the wallet is taken for the switch
            // itself, which has no network wait inside (the same step as switch_lsp_with).
            let url = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?
                .registry_url();
            let target = lij_core::lsp::fetch_lsp_registry(&url)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?
                .into_iter()
                .find(|l| l.pubkey == lsp_pubkey)
                .ok_or_else(|| JsValue::from_str(&format!("LSP error: LSP not found in registry: {lsp_pubkey}")))?;
            let mut wallet = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.switch_lsp_with(target)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::undefined())
        })
    }

    /// v349 (S61, Step A — routes-r1 §3/§6.3): switch to a provider from a record the page holds (one registry
    /// record as GET /lsps serves it, JSON) — no registry read by the engine; the door is chosen in connect_lsp by the
    /// Reach preference. Rejects with the plain reason when no door is allowed.
    #[wasm_bindgen]
    pub fn switch_lsp_with(&self, lsp_json: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let parsed: Result<lij_core::lsp::LspInfo, _> = serde_json::from_str(lsp_json);
        timed_promise("switch_lsp_with", async move {
            let target = parsed.map_err(|e| JsValue::from_str(&format!("not a provider record: {e}")))?;
            let mut wallet = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.switch_lsp_with(target)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::undefined())
        })
    }

    /// v349: move the active provider to another of its own doors — the one with this `endpoint` (from the stored
    /// record's `routes`, allowed by the preference). Swaps the addresses in the active record, persists, drops the
    /// peer link so the page's monitor reconnects at the new `wss_url`. Answers the applied record (JSON). Synchronous
    /// (no network); WALLET_BUSY when the engine cannot be asked this instant.
    #[wasm_bindgen]
    pub fn relink_active_lsp(&self, endpoint: &str) -> Result<String, JsValue> {
        let mut wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        let applied = wallet.relink_active_lsp(endpoint).map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&applied).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v394 (the balance transfer — docs/design/balance-transfer/balance-transfer-r2.md): name the provider this wallet
    /// is moving to. `lsp_json` is that provider's registry record as the page holds it and has checked it;
    /// `payment_hash` is the move's payment hash (64 hex); `min_msat` is the least this wallet takes on that hash, as
    /// decimal text (a millisat amount can pass what a JS number holds exactly). For the length of the move the engine
    /// takes a channel that provider opens — under the rules of a channel from the provider in use — and takes the
    /// move's payment only when at least `min_msat` arrives. Nothing else changes: no payment is sent, no channel is
    /// touched, the provider in use stays. One move at a time: a second call replaces the record. Synchronous;
    /// WALLET_BUSY when the engine cannot be asked this instant.
    #[wasm_bindgen]
    pub fn move_target_set(&self, lsp_json: &str, payment_hash: &str, min_msat: &str) -> Result<(), JsValue> {
        let target: lij_core::lsp::LspInfo = serde_json::from_str(lsp_json)
            .map_err(|e| JsValue::from_str(&format!("not a provider record: {e}")))?;
        let min: u64 = min_msat.trim().parse()
            .map_err(|_| JsValue::from_str("min_msat is not a whole number of millisats"))?;
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().move_target_set(target, payment_hash, min).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v394: end the move's record — the move is done, or it was given up. Safe when none is stored. (The engine
    /// clears it by itself when that provider becomes the provider in use, and stops honouring it after a day.)
    #[wasm_bindgen]
    pub fn move_target_clear(&self) -> Result<(), JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().move_target_clear().map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v394: the move's record for the page — `null` when none, else `{"pubkey","name","payment_hash","min_msat",
    /// "set_at_ms","live","ends_at_ms","arrived_msat","refused_msat"}`. `arrived_msat` is what the engine took on the
    /// move's hash; `refused_msat` is what it sent back as too little.
    #[wasm_bindgen]
    pub fn move_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().move_json())
    }

    /// v349: the Reach preference the engine is applying (`direct-first` / `never-cloudflare` / `cloudflare-first`)
    /// and what the last connect decided about doors — `{"pref": "...", "note": "..."|null}`. The page's card reads
    /// the note when the engine named no provider.
    #[wasm_bindgen]
    pub fn route_state_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        let n = wallet.node();
        Ok(serde_json::json!({ "pref": n.route_pref(), "note": n.route_note() }).to_string())
    }

    /// v350 (S61, DP 2026-10-19: the wallet as a login — LNURL-auth): the answer for a site's login challenge. `login_url`
    /// is the URL the LNURL decoded to (https, carrying tag=login and k1); the key is made for that site's host alone
    /// (LUD-05, m/138'/…), the challenge signed with it (LUD-04). Returns JSON {"domain", "key", "sig"} — the page
    /// fetches `login_url&sig=…&key=…` itself. Nothing is paid, nothing else leaves the wallet.
    pub fn lnurl_auth_answer(&self, login_url: &str, k1_hex: &str) -> Result<String, JsValue> {
        let domain = lij_core::lnurl_auth::domain_of(login_url).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let (root_key, _independent, _network) = self.inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?.onchain_handles();
        let a = lij_core::lnurl_auth::sign(&root_key, &domain, k1_hex).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(serde_json::json!({ "domain": domain, "key": a.key, "sig": a.sig }).to_string())
    }

    /// Register a Web Push wake subscription (D-1 2c offline-receive). Takes the
    /// browser PushSubscription serialized to JSON; signs the `push-subscribe`
    /// challenge with the node key and POSTs to the active LSP. The returned
    /// Promise resolves on success and rejects with the error string on failure.
    /// v352 (S63, the external review's adapter F7): the proof for a signed Lightning-address register or release.
    /// `action` is "lnurl-register" (with the hashes JSON the page is about to send; "[]" for a probe) or
    /// "lnurl-release". The engine GETs the LSP's single-use challenge and signs it with the node key over the action, the
    /// nonce, the pubkey and the record (name + count + a digest of the hashes; the name alone for a release). Resolves
    /// to `{node_pubkey, nonce, signature}` for the page to put in its POST body. The key never leaves the engine; the
    /// wallet lock is held only to clone the signer, never across the network.
    #[wasm_bindgen]
    pub fn lnurlp_auth(&self, endpoint: String, action: String, name: String, hashes_json: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("lnurlp_auth", async move {
            let km = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().keys_manager_arc()
            };
            let json = lij_core::registry_client::lnurlp_auth(&km, &endpoint, &action, &name, &hashes_json)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// v355 (S63, Kimi round 2 — DP's F10 and F4/F6 rulings): THE PROOF, generalised. Signs the LSP's single-use challenge
    /// over an action from lij_core's fixed list (heartbeat, lsps2-pending, client-prefs, push-claim, push-deliver,
    /// push-claim-status, lnurl-note) and a record_id the page assembles from the body it is about to send; the adapter
    /// rebuilds the record and refuses anything else. Resolves to `{node_pubkey, nonce, signature}`. An action off the
    /// list is refused in the engine — the key is never a general signing oracle.
    #[wasm_bindgen]
    pub fn lsp_proof(&self, endpoint: String, action: String, record_id: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("lsp_proof", async move {
            let km = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().keys_manager_arc()
            };
            let json = lij_core::registry_client::lsp_proof(&km, &endpoint, &action, &record_id)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }

    #[wasm_bindgen]
    pub fn register_push_subscription(&self, subscription_json: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("register_push_subscription", async move {
            // v387 (F3c): inside the Lightning connection when the provider in use serves it there — the connection's
            // key is the proof, so no challenge is fetched and nothing is signed. Asked BEFORE the lock is taken: the
            // web form below holds the wallet's lock across its request, and a request inside the connection needs
            // that lock free.
            if let Ok(sub) = serde_json::from_str::<serde_json::Value>(&subscription_json) {
                let params = serde_json::json!({ "subscription": sub }).to_string();
                match lijox_inside(&inner, "lijox.push_subscribe", &params, 10_000).await {
                    Some(Ok(_)) => return Ok(JsValue::undefined()),
                    Some(Err(e)) => return Err(JsValue::from_str(&e.to_string())),
                    None => {}
                }
            }
            let wallet = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            wallet.register_push_subscription(&subscription_json)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::undefined())
        })
    }

    #[wasm_bindgen]
    pub fn backup(&self) -> js_sys::Promise {
        // Delegate to the lock-safe path (snapshot under lock, push unlocked).
        // The frontend may call this automatically after payments/channel events,
        // so it must not hold the wallet mutex across the push's .await.
        self.backup_now()
    }

    #[wasm_bindgen]
    /// v209: the SAME ciphertext the cloud sink receives, returned to the page
    /// for a manual device download. Forces a fresh snapshot via the dirty
    /// handle; state is unchanged, so the next auto-backup is a cheap no-op.
    #[wasm_bindgen]
    pub fn export_backup_blob(&self) -> Result<String, JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.node().backup_dirty_handle().store(true, std::sync::atomic::Ordering::Relaxed);
        let prep = wallet.prepare_backup_if_dirty()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        match prep {
            Some((blob, _signer, _sinks, _dirty)) => {
                let _ = wallet.node().commit_backup_version(blob.version);   // v309: a device file carries this number — it is the phone's
                serde_json::to_string(&blob).map_err(|e| JsValue::from_str(&e.to_string()))
            }
            None => Err(JsValue::from_str("no backup state yet")),
        }
    }

    /// v221 (DP fire-and-forget): device-file backup import — parses the v209
    /// export's StateBlob JSON and injects through the same generic path the
    /// cloud restore uses (wrong-seed files fail decryption). Returns
    /// {"keys":N}; the page gates live channels and reloads — state applies
    /// on the reboot.
    #[wasm_bindgen]
    pub fn import_backup_blob(&self, blob_json: &str) -> Result<String, JsValue> {
        let blob: lij_core::storage::StateBlob = serde_json::from_str(blob_json)
            .map_err(|_e| JsValue::from_str("Not a LiJ backup file."))?;
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        let n = wallet.import_state_blob(&blob)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(format!("{{\"keys\":{n}}}"))
    }

    /// v210 (quorum wiring): set the independent quorum endpoint list at
    /// runtime. urls_json = JSON array of https base URLs (LSP defaults ∪
    /// wallet additions, page-merged, additive-only). Empty = rejected.
    #[wasm_bindgen]
    pub fn set_quorum_endpoints(&self, urls_json: &str) -> Result<(), JsValue> {
        let urls: Vec<String> = serde_json::from_str(urls_json)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        if urls.is_empty() { return Err(JsValue::from_str("empty endpoint list")); }
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().set_independent_endpoints(urls);
        Ok(())
    }

    /// v211 (ESCAPE KIT): per-channel signed latest holder commitment
    /// ("THE CLOSE") + pre-signed to_local sweep ("THE COLLECT",
    /// nSequence = to_self_delay, two feerates — no RBF after the fact),
    /// destination = PEEKED m/84 allocator index. Read-only by
    /// constitution: nothing broadcast, nothing queued, counter not
    /// advanced, state unchanged. Runs on the offline read-only instance.
    /// Returns the kit as a JSON string.
    #[wasm_bindgen]
    /// v275 (Black Start): the NIP-06 identity — {"npub","pubkey"}. try_lock — WALLET_BUSY.
    pub fn black_start_identity_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().black_start_identity_json().map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen]
    /// v276 (Black Start): the kit's fingerprint — {"fp","channels"}; cheap, no signing. try_lock.
    pub fn black_start_fingerprint_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().black_start_fingerprint_json().map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v404 (the public key review, finding 8): the write word this wallet's Black start kit carries to ONE holder —
    /// node::black_start_write_word. `holder_pubkey_hex`: that holder's node public key. Read-only; nothing is stored.
    #[wasm_bindgen]
    pub fn black_start_write_word(&self, holder_pubkey_hex: &str) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().black_start_write_word(holder_pubkey_hex).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    // ── v405, BOLT 12 STAGE 0 had the test panel's calls here (arm the drop, make a test offer). v408 took them out
    //    with the test switch; the Record's two calls stay below. ──

    // ── BOLT 12 Step 1 (prepared, not released; docs/design/bolt12/step1-r1.md) ──

    /// What an offer says (JSON): payable or why not, description, issuer, amount, expiry, the first node(s).
    #[wasm_bindgen]
    pub fn offer_facts(&self, text: &str) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        Ok(wallet.node().offer_facts_json(text))
    }

    /// BOLT 12 Step 1, 1b: BEFORE AN OFFER IS ASKED — is the provider connected to the offer's first node? Asks the
    /// provider for its peers that take onion messages (`lijox.onion_peers`, inside the Lightning connection) and,
    /// when the first node is not among them, asks it ONCE to connect to that node (`lijox.onion_connect`), then
    /// looks again. Resolves to JSON: `{"served":false}` when the provider in use has no such method (an adapter
    /// before 0.149.0 — the ask then goes ahead as in Stage 0), else lij-core's `offer_reach_json` answer with
    /// `"served":true`, `"connect_tried"` and, when a call failed, `"error"`. The wallet's lock is held only while
    /// the answers are read.
    #[wasm_bindgen]
    pub fn offer_reach(&self, text: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("offer_reach", async move {
            let read = |answer: Option<String>| -> Result<serde_json::Value, JsValue> {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let view = wallet.node().offer_reach_json(&text, answer.as_deref());
                Ok(serde_json::from_str::<serde_json::Value>(&view).unwrap_or_else(|_| serde_json::json!({})))
            };
            let peers = match lijox_inside(&inner, "lijox.onion_peers", "{}", 8_000).await {
                None => return Ok(JsValue::from_str(r#"{"served":false}"#)),
                Some(Err(e)) => {
                    let mut v = read(None)?;
                    v["served"] = true.into(); v["connect_tried"] = false.into(); v["error"] = e.to_string().into();
                    return Ok(JsValue::from_str(&v.to_string()));
                }
                Some(Ok(t)) => t,
            };
            let mut v = read(Some(peers))?;
            v["served"] = true.into();
            v["connect_tried"] = false.into();
            let connect_to = v.get("connect_to").and_then(|c| c.as_str()).map(|c| c.to_string());
            if let Some(node) = connect_to {
                v["connect_tried"] = true.into();
                match lijox_inside(&inner, "lijox.onion_connect", &serde_json::json!({ "node": node }).to_string(), 25_000).await {
                    Some(Ok(_)) => {
                        // the provider's peers once more, now that it has connected
                        match lijox_inside(&inner, "lijox.onion_peers", "{}", 8_000).await {
                            Some(Ok(t)) => { v = read(Some(t))?; v["served"] = true.into(); v["connect_tried"] = true.into(); }
                            Some(Err(e)) => { v["error"] = e.to_string().into(); }
                            None => {}
                        }
                    }
                    Some(Err(e)) => { v["error"] = e.to_string().into(); }
                    None => { v["error"] = "the provider does not connect to nodes for its wallets".into(); }
                }
            }
            Ok(JsValue::from_str(&v.to_string()))
        })
    }

    // ── v409, BOLT 12 STEP 2a — THIS WALLET'S OWN OFFER, paid while the wallet is closed (docs/design/bolt12/
    //    step2a-r3.md 5.5–5.7; lij-core offers_recv.rs). The provider is asked INSIDE the Lightning connection
    //    (lijox.offer_entries / offer_put / offer_issued / offer_invoice, adapter 0.150.1 with its offers helper). ──

    /// Where this wallet's own offer stands (JSON): can / why / offer / stock_is_current / waiting. Asks nobody.
    #[wasm_bindgen]
    pub fn offer_recv_state(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        Ok(wallet.node().offer_recv_state_json())
    }

    /// v410 (step2a-r6.md): this wallet's code for an amount (msat; 0: the payer chooses) and a memo. Nothing is asked
    /// of anyone; the same inputs give the same code. Errors: `offer_recv: no_offer` (no first code yet), and the
    /// reasons the wallet cannot have a code at all.
    #[wasm_bindgen]
    pub fn offer_recv_code(&self, amount_msat: f64, memo: String) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        let msat = if amount_msat.is_finite() && amount_msat > 0.0 { amount_msat as u64 } else { 0 };
        wallet.node().offer_recv_code(msat, &memo).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v411 (Step 2b, D12): THE WALLET USER'S SWITCH "A payment to my multiple use invoice may open a new channel" and
    /// their limit for the opening fee in sats (0 keeps the limit). Kept in the wallet; the next `offer_recv_sync`
    /// hands them to the provider's helper. Resolves to the state (as `offer_recv_state`).
    #[wasm_bindgen]
    pub fn offer_recv_set_jit(&self, on: bool, fee_limit_sats: f64) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        let sats = if fee_limit_sats.is_finite() && fee_limit_sats > 0.0 { fee_limit_sats as u64 } else { 0 };
        wallet.node().offer_recv_set_jit(on, sats).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v410 (F2): is this code one this wallet made? False while the wallet is busy.
    #[wasm_bindgen]
    pub fn offer_is_mine(&self, text: String) -> bool {
        match self.inner.try_lock() { Ok(w) => w.node().offer_is_mine(&text), Err(_) => false }
    }

    /// Is a payment waiting for its amount check? One atomic read — the page's tick asks this and nothing else while
    /// nothing waits.
    #[wasm_bindgen]
    pub fn offer_recv_waits(&self) -> bool { lij_core::offers_recv::waits() }

    /// What was issued for a payment taken on this wallet's offer — `{"amount_msat","note"}` — or "" (also when the
    /// wallet is busy this instant).
    #[wasm_bindgen]
    pub fn offer_recv_paid(&self, hash_hex: &str) -> String {
        match self.inner.try_lock() { Ok(w) => w.node().offer_recv_paid_json(hash_hex), Err(_) => String::new() }
    }

    /// KEEP THE PROVIDER'S HELPER SUPPLIED. In order: can this wallet have such a code (a usable channel, a provider
    /// that passes onion messages and serves the calls) — else nothing is asked; what the helper holds for this wallet;
    /// this wallet's offer (its own kept one; else the helper's when it is this wallet's — a restored wallet; else a
    /// new one, registered with a full stock); the stock made again when what it was made from changed, or topped up
    /// when fewer than 20 entries are free. Resolves with the state (as `offer_recv_state`) plus `synced` and, when
    /// something stood in the way, `error`.
    /// `make` false: when neither this wallet nor the helper holds an offer of this wallet's, NOTHING is made or handed
    /// over (the wallet's user has not asked for such a code yet); true: the offer is made then.
    #[wasm_bindgen]
    pub fn offer_recv_sync(&self, make: bool) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("offer_recv_sync", async move {
            // v412 (BOLT 12 Step 3): what the provider's helper said of static invoices at this sync — does it take one,
            // and the end of the one it holds for this wallet (0: none)
            let said: std::cell::Cell<(bool, u64)> = std::cell::Cell::new((false, 0));
            let first: Result<JsValue, JsValue> = async {
            use lij_core::offers_recv::{STOCK, TOP_UP_UNDER};
            let state = |synced: bool, error: Option<String>| -> Result<JsValue, JsValue> {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                let mut v: serde_json::Value = serde_json::from_str(&wallet.node().offer_recv_state_json()).unwrap_or_else(|_| serde_json::json!({}));
                v["synced"] = synced.into();
                if let Some(e) = error { v["error"] = e.into(); }
                Ok(JsValue::from_str(&v.to_string()))
            };
            let read = || -> Result<serde_json::Value, JsValue> {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                Ok(serde_json::from_str::<serde_json::Value>(&wallet.node().offer_recv_state_json()).unwrap_or_else(|_| serde_json::json!({})))
            };
            let prepare = |count: u32, helper_next: u64| -> Result<Result<serde_json::Value, String>, JsValue> {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                Ok(wallet.node().offer_recv_prepare(count, helper_next).map_err(|e| e.to_string())
                    .map(|t| serde_json::from_str::<serde_json::Value>(&t).ok().and_then(|v| v.get("entries").cloned()).unwrap_or_else(|| serde_json::json!([]))))
            };
            let handed = || -> Result<(), JsValue> {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().offer_recv_stock_handed();
                Ok(())
            };
            // 1. can this wallet have such a code at all?
            // v411 (Step 2b, D15): a wallet that lacks ONLY a channel still asks its provider's helper (step 2) — the
            // helper's word decides whether a payment on a code may open one, and with it the wallet can have the code.
            let st = read()?;
            let can = st.get("can").and_then(|c| c.as_bool()) == Some(true);
            if !can && st.get("lacks_only_a_channel").and_then(|c| c.as_bool()) != Some(true) { return state(false, None); }
            // 2. what the helper holds for this wallet
            let held = match lijox_inside(&inner, "lijox.offer_entries", "{}", 10_000).await {
                None => return state(false, Some("not_served".into())),
                Some(Err(e)) => return state(false, Some(e.to_string())),
                Some(Ok(t)) => serde_json::from_str::<serde_json::Value>(&t).unwrap_or_else(|_| serde_json::json!({})),
            };
            let helper_next = held.get("next_index").and_then(|n| n.as_u64()).unwrap_or(0);
            // v410: the helper's own word on whether it answers a code for an amount and a memo (lijox-offers 0.2.0).
            // v411: and on whether a payment on a code may open a new channel here (lijox-offers 0.3.0); its next
            // entry number for this wallet is kept too (a restored wallet's own number is 0 until then).
            {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().offer_recv_note_helper(held.get("codes").and_then(|c| c.as_bool()) == Some(true), held.get("jit").and_then(|c| c.as_bool()) == Some(true), helper_next);
                // v412: the helper's word on static invoices (lijox-offers 0.4.0; a helper before it names neither)
                let offered = held.get("async").and_then(|c| c.as_bool()) == Some(true);
                said.set((offered, held.get("static_until").and_then(|n| n.as_u64()).unwrap_or(0)));
                wallet.node().offer_recv_note_async(offered);
            }
            // v411: the wallet user's switch and fee limit go to the helper with everything handed over, and by
            // themselves when the helper holds other values (a helper that names none in its answer is not sent any)
            let settings: serde_json::Value = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                serde_json::from_str(&wallet.node().offer_recv_settings_json()).unwrap_or_else(|_| serde_json::json!({}))
            };
            let with_settings = |mut v: serde_json::Value| -> serde_json::Value {
                if let (Some(o), Some(set)) = (v.as_object_mut(), settings.as_object()) { for (k, x) in set { o.insert(k.clone(), x.clone()); } }
                v
            };
            let settings_differ = held.get("jit_on").is_some() && (held.get("jit_on") != settings.get("jit_on") || held.get("fee_limit_msat") != settings.get("fee_limit_msat"));
            let st = if can { st } else {
                let again = read()?;
                if again.get("can").and_then(|c| c.as_bool()) != Some(true) {
                    // A WALLET WITH NO CHANNEL WHOSE USER TURNED THE SWITCH OFF cannot have the code — but its helper may
                    // still hold its offer with the switch On, and would go on answering with invoices whose payment
                    // opens a channel this wallet then refuses. The helper is told the switch before anything else.
                    if settings_differ && held.get("has_offer").and_then(|b| b.as_bool()) == Some(true) {
                        let _ = lijox_inside(&inner, "lijox.offer_entries", &with_settings(serde_json::json!({ "entries": [] })).to_string(), 10_000).await;
                    }
                    return state(false, None);
                }
                again
            };
            let helper_offer = held.get("offer").and_then(|o| o.as_str()).unwrap_or("").trim().to_string();
            let has_offer = held.get("has_offer").and_then(|b| b.as_bool()).unwrap_or(false) && !helper_offer.is_empty();
            let free = held.get("free").and_then(|n| n.as_u64()).unwrap_or(0).min(u32::MAX as u64) as u32;
            // 3. this wallet's offer
            let mut offer = st.get("offer").and_then(|o| o.as_str()).unwrap_or("").to_string();
            if offer.is_empty() && has_offer {
                let adopted = { let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; wallet.node().offer_recv_adopt(&helper_offer) };
                if adopted { offer = helper_offer.clone(); }
            }
            if offer.is_empty() && !make { return state(false, None); }
            if offer.is_empty() || !has_offer || helper_offer != offer {
                // the provider's channel nodes, for the route [channel node → provider] (without them the offer has its one route)
                if let Some(Ok(t)) = lijox_inside(&inner, "lijox.onion_peers", "{}", 8_000).await { let _ = lij_core::offers_stage0::set_provider_peers(&t); }
                let made = { let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; wallet.node().offer_recv_make().map_err(|e| e.to_string()) };
                let made: serde_json::Value = match made { Ok(t) => serde_json::from_str(&t).unwrap_or_else(|_| serde_json::json!({})), Err(e) => return state(false, Some(e)) };
                let entries = match prepare(STOCK, helper_next)? { Ok(e) => e, Err(e) => return state(false, Some(e)) };
                let params = with_settings(serde_json::json!({ "offer": made.get("offer").cloned().unwrap_or_default(), "secret": made.get("secret").cloned().unwrap_or_default(), "entries": entries })).to_string();
                return match lijox_inside(&inner, "lijox.offer_put", &params, 20_000).await {
                    Some(Ok(_)) => { handed()?; state(true, None) }
                    Some(Err(e)) => state(false, Some(e.to_string())),
                    None => state(false, Some("not_served".into())),
                };
            }
            // 4. the stock: made again when what it was made from changed; topped up when fewer than 20 are free
            let current = read()?.get("stock_is_current").and_then(|c| c.as_bool()) == Some(true);
            if !current || free < TOP_UP_UNDER {
                let count = if current { STOCK.saturating_sub(free).max(1) } else { STOCK };
                let entries = match prepare(count, helper_next)? { Ok(e) => e, Err(e) => return state(false, Some(e)) };
                let params = with_settings(serde_json::json!({ "entries": entries, "replace": !current })).to_string();
                return match lijox_inside(&inner, "lijox.offer_entries", &params, 20_000).await {
                    Some(Ok(_)) => { if !current { handed()?; } state(true, None) }
                    Some(Err(e)) => state(false, Some(e.to_string())),
                    None => state(false, Some("not_served".into())),
                };
            }
            // v411: nothing else was due — the wallet user's switch or limit alone, when the helper holds other values
            if settings_differ {
                let params = with_settings(serde_json::json!({ "entries": [] })).to_string();
                return match lijox_inside(&inner, "lijox.offer_entries", &params, 10_000).await {
                    Some(Ok(_)) => state(true, None),
                    Some(Err(e)) => state(false, Some(e.to_string())),
                    None => state(false, Some("not_served".into())),
                };
            }
            state(true, None)
            }.await;
            // v412 (BOLT 12 Step 3 — docs/design/bolt12/step3-r3.md section 2, step3-r5.md): THE STATIC INVOICE. After a
            // sync that went through, at a provider whose helper takes one: made again when it is due (never made, a
            // day old, the channel or the provider's channel node changed, or the helper holds none with two days
            // left) and handed over inside the Lightning connection (lijox.offer_static). A wallet with no usable
            // channel makes none. Nothing of the sync above depends on it: what it answers is what the page gets.
            let synced = first.as_ref().ok().and_then(|v| v.as_string()).and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .map(|v| v.get("synced").and_then(|s| s.as_bool()) == Some(true)).unwrap_or(false);
            let (offered, helper_until) = said.get();
            if synced && offered {
                let due = { let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; wallet.node().offer_recv_static_due(helper_until) };
                if due {
                    let made = { let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; wallet.node().offer_recv_static().map_err(|e| e.to_string()) };
                    match made {
                        Ok(t) => {
                            let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_else(|_| serde_json::json!({}));
                            let params = serde_json::json!({ "static_invoice": v.get("static_invoice").cloned().unwrap_or_default(), "path_keys": v.get("path_keys").cloned().unwrap_or_else(|| serde_json::json!([])) }).to_string();
                            match lijox_inside(&inner, "lijox.offer_static", &params, 20_000).await {
                                Some(Ok(_)) => {
                                    let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                                    wallet.node().offer_recv_static_handed(v.get("made_from").and_then(|m| m.as_str()).unwrap_or(""));
                                    log::info!("[v412] this wallet's static invoice was handed to the provider's helper");
                                }
                                Some(Err(e)) => log::warn!("[v412] the provider's helper did not take the static invoice: {e}"),
                                None => log::warn!("[v412] this provider does not serve lijox.offer_static"),
                            }
                        }
                        Err(e) => log::info!("[v412] no static invoice now: {e}"),
                    }
                }
            }
            first
        })
    }

    /// THE AMOUNT CHECK of each payment that waits on this wallet's offer: the helper's record for its hash is asked
    /// (lijox.offer_issued) and the engine takes the payment or sends it back (offer_recv_take). Resolves with
    /// `[{"hash", "taken"|"ask_again"|"sent_back": true, …}]` — empty when nothing waits.
    #[wasm_bindgen]
    pub fn offer_recv_settle(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("offer_recv_settle", async move {
            let waiting: Vec<String> = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                serde_json::from_str::<serde_json::Value>(&wallet.node().offer_recv_waiting_json()).ok()
                    .and_then(|v| v.as_array().map(|a| a.iter().filter_map(|w| w.get("hash").and_then(|h| h.as_str()).map(|h| h.to_string())).take(10).collect()))
                    .unwrap_or_default()
            };
            let mut out: Vec<serde_json::Value> = Vec::new();
            for h in waiting {
                let body = match lijox_inside(&inner, "lijox.offer_issued", &serde_json::json!({ "hash": h }).to_string(), 8_000).await { Some(Ok(t)) => t, _ => String::new() };
                let took = { let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?; wallet.node().offer_recv_take(&h, &body).map_err(|e| e.to_string()) };
                let mut v: serde_json::Value = match took { Ok(t) => serde_json::from_str(&t).unwrap_or_else(|_| serde_json::json!({})), Err(e) => serde_json::json!({ "error": e }) };
                v["hash"] = h.into();
                out.push(v);
            }
            Ok(JsValue::from_str(&serde_json::Value::Array(out).to_string()))
        })
    }

    /// D8 — ASK AN OFFER OF A WALLET AT THIS WALLET'S OWN PROVIDER, inside the Lightning connection. Resolves with the
    /// request's id when the provider answered there (an invoice, checked and kept for Review — or a refusal in the
    /// payee's words; `offer_state` says which), and with "" when this offer is not such a case or the provider gave no
    /// answer there: the page then asks by onion message (`offer_ask`). Rejects with "offer:<code>" as `offer_ask` does.
    #[wasm_bindgen]
    pub fn offer_ask_inside(&self, text: String, amount_msat: f64, quantity: f64, note: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("offer_ask_inside", async move {
            let begun = {
                let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
                wallet.node().offer_ask_inside_begin(&text, amount_msat.max(0.0) as u64, quantity.max(0.0) as u64, &note).map_err(|e| JsValue::from_str(&e.to_string()))?
            };
            let Some(begun) = begun else { return Ok(JsValue::from_str("")) };
            let begun: serde_json::Value = serde_json::from_str(&begun).unwrap_or_else(|_| serde_json::json!({}));
            let id = begun.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
            let request = begun.get("request").and_then(|r| r.as_str()).unwrap_or("").to_string();
            let answer = lijox_inside_raw(&inner, None, "lijox.offer_invoice", &serde_json::json!({ "request": request }).to_string(), 15_000).await;
            let mut static_hex = String::new();   // v413: the payee's wallet is closed — its static invoice came beside the invoice
            let (invoice, refused) = match answer {
                Some(Ok(a)) => {
                    let body: serde_json::Value = serde_json::from_str(&a.text).unwrap_or_else(|_| serde_json::json!({}));
                    if a.ok { static_hex = body.get("static_invoice").and_then(|i| i.as_str()).unwrap_or("").to_string(); }
                    if a.ok { (body.get("invoice").and_then(|i| i.as_str()).unwrap_or("").to_string(), None) }
                    else if body.get("error").and_then(|e| e.as_str()) == Some("refused") { (String::new(), Some(body.get("words").and_then(|w| w.as_str()).unwrap_or("This code cannot be paid right now").to_string())) }
                    else { (String::new(), None) }
                }
                _ => (String::new(), None),
            };
            let wallet = inner.lock().map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            if let Some(words) = refused { wallet.node().offer_ask_inside_refused(&id, &words); return Ok(JsValue::from_str(&id)); }
            // v413: the static invoice first (D23) — kept, the payment is held at the provider until the payee's wallet
            // opens; not kept (not for this request, or run out): the invoice beside it is used as before
            if !static_hex.is_empty() && wallet.node().offer_ask_inside_static(&id, &static_hex) { return Ok(JsValue::from_str(&id)); }
            Ok(JsValue::from_str(if wallet.node().offer_ask_inside_answer(&id, &invoice) { &id } else { "" }))
        })
    }

    /// v413 (BOLT 12 Step 3, the paying side): CANCEL A PAYMENT THAT IS HELD AT THIS WALLET'S PROVIDER. The provider
    /// takes the payment hash off its list and, when the payment is there, sends it back to this wallet. Resolves with
    /// the provider's answer (`{"ok":true,"state":"cancelled" | "not_held" | "let_go"}` — "let_go": it has already gone
    /// on to the payee and cannot be called back). Rejects when the provider does not answer.
    #[wasm_bindgen]
    pub fn offer_hold_cancel(&self, payment_hash: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("offer_hold_cancel", async move {
            match lijox_inside(&inner, "lijox.offer_hold_cancel", &serde_json::json!({ "payment_hash": payment_hash.trim().to_lowercase() }).to_string(), 15_000).await {
                Some(Ok(t)) => Ok(JsValue::from_str(&t)),
                Some(Err(e)) => Err(JsValue::from_str(&e.to_string())),
                None => Err(JsValue::from_str(&lij_core::offers::refusal("hold_not_served"))),
            }
        })
    }

    /// v413: what this wallet's provider says of a payment it holds for this wallet (`{"state":"listed" | "held" |
    /// "let_go" | "cancelled" | "ran_out" | "refused" | "unknown", "blocks_left":n, …}`), for the row's own page.
    #[wasm_bindgen]
    pub fn offer_hold_state(&self, payment_hash: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("offer_hold_state", async move {
            match lijox_inside(&inner, "lijox.offer_hold_state", &serde_json::json!({ "payment_hash": payment_hash.trim().to_lowercase() }).to_string(), 10_000).await {
                Some(Ok(t)) => Ok(JsValue::from_str(&t)),
                Some(Err(e)) => Err(JsValue::from_str(&e.to_string())),
                None => Err(JsValue::from_str(&lij_core::offers::refusal("hold_not_served"))),
            }
        })
    }

    /// Ask an offer for its invoice; the request's id. A refusal reads "offer:<code>"; nothing was sent.
    #[wasm_bindgen]
    pub fn offer_ask(&self, text: &str, amount_msat: f64, quantity: f64, note: &str) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        wallet.node().offer_ask(text, amount_msat.max(0.0) as u64, quantity.max(0.0) as u64, note).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Where a request stands (JSON): asked / invoice (with its facts) / refused (with the payee's words) / no_answer.
    #[wasm_bindgen]
    pub fn offer_state(&self, id_hex: &str) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        Ok(wallet.node().offer_state_json(id_hex))
    }

    /// Stage 0: the record of onion messages out and in, and whether the test switch was on at this start. With the
    /// wallet busy the record alone is given (it is its own; it needs no lock).
    #[wasm_bindgen]
    pub fn bolt12_stage0_log_json(&self) -> String {
        match self.inner.try_lock() {
            Ok(w) => w.node().bolt12_stage0_log_json(),
            Err(_) => lij_core::offers_stage0::log().json(),
        }
    }

    /// Stage 0: each channel's facts for a hidden route through the provider.
    #[wasm_bindgen]
    pub fn bolt12_stage0_channels_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        Ok(wallet.node().bolt12_stage0_channels_json())
    }

    #[wasm_bindgen]
    /// v275 (Black Start): the sealed, signed push — see node::black_start_bundle_json. Read-only.
    pub fn black_start_bundle_json(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().black_start_bundle_json().map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen]
    /// v313 (the kit across copies): which outpoints the chain must be asked about before a merge — see
    /// node::black_start_merge_plan_json. Read-only.
    pub fn black_start_merge_plan_json(&self, held_json: String) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().black_start_merge_plan_json(&held_json).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen]
    /// v313: the merged, sealed, signed push — see node::black_start_bundle_merged_json. Read-only.
    pub fn black_start_bundle_merged_json(&self, held_json: String, chain_json: String) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().black_start_bundle_merged_json(&held_json, &chain_json).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen]
    pub fn escape_export(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().escape_export()
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// v379 (S71): the engine's own record of time — JSON {long_ms, stretches:[{at, ms, call, step}],
    /// sends:[{hash8, marks:[[what, at]]}], counts:{what: n}} (lij_core::perf). Read by Diagnostics → Performance.
    pub fn perf_report(&self) -> String { lij_core::perf::report_json() }

    /// v383 (S72, DP 2026-11-24 on "Section F"; docs/design/routes/f2-r1.md): ONE REQUEST TO THE PROVIDER INSIDE THE
    /// LIGHTNING CONNECTION (LSPS0, message 37913). Resolves to the JSON text {"ok","status","body"} — the same shape
    /// for an answer and for a refusal, the body being what the request's web route answers — or, when the path itself
    /// failed, {"ok":false,"status":0,"path_error":{"code","message"}}. Rejects with "not_connected" (the provider is
    /// not connected: nothing was sent), "timeout" (no answer within `timeout_ms`, 1 to 120 s), "WALLET_BUSY" (try
    /// again in a moment) or the engine's refusal of the request. THE WALLET'S LOCK IS HELD ONLY WHILE THE MESSAGE IS
    /// QUEUED, never while this waits: the answer arrives as a frame from the provider, and a frame waits for the lock.
    #[wasm_bindgen]
    pub fn lijox_call(&self, provider_pubkey: String, method: String, params_json: String, timeout_ms: u32) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("lijox_call", async move {
            let (id, rx, rpc) = {
                let wallet = match inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
                wallet.node().lijox_call_begin(&provider_pubkey, &method, &params_json).map_err(|e| {
                    let m = e.to_string();
                    JsValue::from_str(if m.ends_with("not_connected") { "not_connected" } else { &m })
                })?
            };
            let wait = timeout_ms.clamp(1_000, 120_000) as i32;
            let timer = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::new(&mut |res, _rej| {
                let fired = match web_sys::window() { Some(w) => w.set_timeout_with_callback_and_timeout_and_arguments_0(&res, wait).is_ok(), None => false };
                if !fired { let _ = res.call0(&JsValue::NULL); }
            }));
            futures::pin_mut!(timer);
            match futures::future::select(rx, timer).await {
                futures::future::Either::Left((Ok(outcome), _)) => Ok(JsValue::from_str(&outcome.to_json().to_string())),
                futures::future::Either::Left((Err(_), _)) => Err(JsValue::from_str("timeout")),   // the request was let go before an answer
                futures::future::Either::Right(_) => { rpc.cancel(&id); Err(JsValue::from_str("timeout")) }
            }
        })
    }

    /// v384 (F3a-1): THE PAGE HANDS OVER WHAT A PROVIDER SERVES INSIDE THE CONNECTION — `methods_json` is a JSON array
    /// of method names, that provider's own `lijox.hello` answer as the page keeps it. The engine's own requests to
    /// the provider in use (the route request, the route report, the outcome check) then go inside the connection
    /// for the methods on the list and are not sent as web requests. The whole list for that provider is replaced;
    /// "[]" means it serves none. → how many names are kept. Rejects with "WALLET_BUSY" (try again in a moment).
    #[wasm_bindgen]
    pub fn lijox_served_set(&self, provider_pubkey: &str, methods_json: &str) -> Result<u32, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        let n = wallet.node().lijox_served_set(provider_pubkey, methods_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let names: Vec<String> = serde_json::from_str(methods_json).unwrap_or_default();
        LIJOX_SERVED_NAMES.with(|m| { m.borrow_mut().insert(provider_pubkey.trim().to_ascii_lowercase(), names); });   // the copy read without the lock (lijox_inside)
        Ok(n as u32)
    }

    /// v383: the path's counts — JSON {sent, answered, refused, path_errors, ended_by_disconnect, cancelled, parts_out,
    /// parts_in, ignored, waiting}. Read by Diagnostics → Performance.
    #[wasm_bindgen]
    pub fn lijox_counts(&self) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() { Ok(w) => w, Err(_) => return Err(JsValue::from_str("WALLET_BUSY")) };
        Ok(wallet.node().lijox_counts_json())
    }
    /// v379: both records emptied.
    pub fn perf_clear(&self) { lij_core::perf::clear() }

    pub fn get_channels(&self) -> Result<String, JsValue> {
        // Phase 3.8.B: try_lock — see active_lsp_json comment.
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        let channels = wallet.get_channels()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&channels)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Step 3.6 diagnostic: returns full LDK ChannelDetails as a JSON
    /// string. Use from F12 console for inspection when the slim
    /// get_channels() output isn't enough.
    #[wasm_bindgen]
    pub fn dump_channel_details_json(&self) -> Result<String, JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.node().dump_channel_details_json()
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// S24 Build 13: per-channel close values (see lij-core close_values_json).
    #[wasm_bindgen]
    pub fn close_values_json(&self) -> Result<String, JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        Ok(wallet.node().close_values_json())
    }

    #[wasm_bindgen]
    pub fn get_chain_status(&self) -> Result<String, JsValue> {
        use serde_json::json;

        // Phase 3.8.B: try_lock — see active_lsp_json comment.
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };

        let sync_state = wallet.node().get_sync_state();
        let overall_color = match sync_state.dot_color() {
            lij_core::sync_state::DotColor::Green => "green",
            lij_core::sync_state::DotColor::Yellow => "yellow",
            lij_core::sync_state::DotColor::Red => "red",
        };

        let coop_subscribed = wallet.node().cooperative_subscribed();
        let coop_height = wallet.node().cooperative_block_height();
        let coop_last_update_ts = wallet.node().cooperative_last_update_ts();  // Step 3.6 (F7)
        let coop_color = if coop_subscribed && coop_height.is_some() {
            "green"
        } else if coop_subscribed {
            "yellow"
        } else {
            "red"
        };

        let healthy = wallet.node().independent_healthy_count();
        let total = wallet.node().independent_total_count();
        let indep_height = wallet.node().independent_block_height();  // Step 3.6 (F5)
        let quorum_state = wallet.node().independent_quorum_state();
        let quorum_str = match quorum_state {
            lij_core::independent::QuorumState::Healthy => "Healthy",
            lij_core::independent::QuorumState::SlightDisagreement => "SlightDisagreement",
            lij_core::independent::QuorumState::SingleSource => "SingleSource",   // v225
            lij_core::independent::QuorumState::NoQuorum => "NoQuorum",
            lij_core::independent::QuorumState::TotalDisagreement => "TotalDisagreement",
            lij_core::independent::QuorumState::InsufficientEndpoints => "InsufficientEndpoints",
        };
        // Two-layer dot color (step 8d):
        //   1. Quorum state hard-overrides — TotalDisagreement is always red.
        //   2. Otherwise, percentage of healthy endpoints determines color:
        //      ≥80% healthy → green
        //      50-79% healthy → yellow
        //      <50% healthy → red
        // This way a path with 3/5 healthy endpoints reads as "degraded but
        // working" rather than "all good".
        let healthy_pct = if total > 0 {
            (healthy * 100) / total
        } else {
            0
        };
        let indep_color = if matches!(quorum_state, lij_core::independent::QuorumState::TotalDisagreement) {
            // Adversarial disagreement always trumps percentage — never green.
            "red"
        } else if healthy_pct >= 80 {
            "green"
        } else if healthy_pct >= 50 {
            "yellow"
        } else {
            "red"
        };

        let endpoint_status = wallet.node().independent_endpoint_status();
        // Step 3.6 (F6): destructure the 4-tuple including latency_ms.
        let endpoints_json: Vec<_> = endpoint_status.iter().map(|(url, h, f, l)| {
            json!({
                "url": url,
                "healthy": h,
                "failures": f,
                "latency_ms": l,
            })
        }).collect();

        let result = json!({
            "overall": {
                "state": format!("{:?}", sync_state),
                "color": overall_color,
                "display": sync_state.display(),
            },
            "cooperative": {
                "subscribed": coop_subscribed,
                "block_height": coop_height,
                "color": coop_color,
                "last_update_ts": coop_last_update_ts,  // Step 3.6 (F7)
            },
            "independent": {
                "healthy_count": healthy,
                "total_count": total,
                "quorum": quorum_str,
                "color": indep_color,
                "endpoints": endpoints_json,
                "block_height": indep_height,  // Step 3.6 (F5)
            },
        });

        Ok(result.to_string())
    }


    /// Request a channel from the active LSP via LSPS1.
    /// Returns JSON with channel_point (funding txid:output_index) once adapter replies.
    ///
    /// @param inbound_sats - Channel capacity in satoshis (adapter enforces min/max)
    /// @returns Promise<string> - JSON { channel_id, confirmations_required }
    ///
    /// Implementation note: extracts all needed data from the wallet INSIDE the mutex
    /// (synchronous, fast), then releases the lock BEFORE doing the HTTP call.
    /// Holding the lock across an `.await` deadlocks with background_tick.
    #[wasm_bindgen]
    pub fn open_channel(&self, inbound_sats: u64) -> js_sys::Promise {
        let inner = self.inner.clone();

        timed_promise("open_channel", async move {
            // Step 1 — extract channel request data while holding the lock (no await inside)
            let (worker_url, lsp_info, client_pubkey) = {
                let wallet = inner.lock()
                    .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;

                let active = wallet.active_lsp()
                    .ok_or_else(|| JsValue::from_str("No active LSP — call auto_select_lsp first"))?;

                let worker_url = wallet.worker_url().to_string();
                let lsp_info = active.info.clone();
                let client_pubkey = wallet.node_pubkey()
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;

                (worker_url, lsp_info, client_pubkey)
            };  // <-- mutex released here

            // Step 2 — build request and make HTTP call WITHOUT holding the lock
            use lij_core::lsp::{Lsps1ChannelRequest, LspClient};
            let request = Lsps1ChannelRequest {
                inbound_liquidity_sats: inbound_sats,
                client_pubkey,
                client_host: "wss://lijox-ws.lightning-mod.com".to_string(),
                is_browser_node: true,
                refund_onchain_address: None,
            };

            let client = LspClient::new(lsp_info);
            let response = client.request_channel(&worker_url, request)
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            let result = serde_json::json!({
                "channel_id": response.channel_id,
                "confirmations_required": response.confirmations_required,
                "status": "opening"
            });
            Ok(JsValue::from_str(&result.to_string()))
        })
    }

    /// Open an OUTBOUND channel to the active LSP, funded from on-chain balance.
    /// `amount_sats` is the channel capacity; `fee_rate_sat_per_vb` is the
    /// on-chain fee rate for the funding transaction. Returns a status JSON
    /// immediately; the channel opens asynchronously (watch background_tick /
    /// channel list for ChannelReady). The funding tx is built + signed by the
    /// wallet from its Tier-2 UTXOs and broadcast by LDK — not the adapter.
    #[wasm_bindgen]
    pub fn open_lsp_channel(&self, amount_sats: u64, fee_rate_sat_per_vb: f64) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("open_lsp_channel", async move {
            let wallet = inner
                .lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            let status = wallet
                .open_channel_to_lsp(amount_sats, fee_rate_sat_per_vb)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&status))
        })
    }

    /// v282 (S50, coin control cut 3): the same open, funded from EXACTLY the chosen coins.
    /// `req` is JSON {"amount_sats", "fee_rate_sat_per_vb", "inputs": [{"txid","vout"}, …]}.
    /// The coins wait under the open's nonce for LDK's funding event (seconds); a frozen,
    /// unknown or short set fails the open there, in plain words, and nothing is spent.
    #[wasm_bindgen]
    pub fn open_lsp_channel_with(&self, req: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let req = req.to_string();
        timed_promise("open_lsp_channel_with", async move {
            #[derive(serde::Deserialize)]
            struct Pin { txid: String, vout: u32 }
            #[derive(serde::Deserialize)]
            struct Req { amount_sats: f64, fee_rate_sat_per_vb: f64, #[serde(default)] inputs: Vec<Pin> }
            let r: Req = serde_json::from_str(&req).map_err(|e| JsValue::from_str(&format!("open_lsp_channel_with: bad request: {e}")))?;
            let pins: Vec<(String, u32)> = r.inputs.iter().map(|p| (p.txid.to_ascii_lowercase(), p.vout)).collect();
            if pins.is_empty() {
                return Err(JsValue::from_str("open_lsp_channel_with: no coins chosen"));
            }
            if !(r.amount_sats.is_finite() && r.amount_sats >= 1.0) {
                return Err(JsValue::from_str("channel size must be a positive whole number of sats"));
            }
            let wallet = inner
                .lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            let status = wallet
                .open_channel_to_lsp_with(r.amount_sats as u64, r.fee_rate_sat_per_vb, Some(pins))
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&status))
        })
    }

    /// v282: the + Add channel estimate for the CHOSEN coins — `req` JSON {"fee_rate_sat_per_vb",
    /// "inputs"?: [{"txid","vout"}]}; max_channel_sats is what exactly those coins can open.
    /// A frozen or unknown choice answers {"problem": "…"} with max_channel_sats 0.
    #[wasm_bindgen]
    pub fn lsp_channel_open_estimate_with(&self, req: &str) -> js_sys::Promise {
        #[derive(serde::Deserialize)]
        struct Pin { txid: String, vout: u32 }
        #[derive(serde::Deserialize)]
        struct Req { fee_rate_sat_per_vb: f64, #[serde(default)] inputs: Option<Vec<Pin>> }
        let r: Req = match serde_json::from_str(req) { Ok(r) => r, Err(e) => return js_sys::Promise::reject(&JsValue::from_str(&format!("lsp_channel_open_estimate_with: bad request: {e}"))) };
        let pins: Option<Vec<(String, u32)>> = r.inputs.map(|v| v.into_iter().map(|p| (p.txid.to_ascii_lowercase(), p.vout)).collect());
        let root_key = match self.inner.try_lock() {
            Ok(w) => w.onchain_handles().0,
            Err(_) => return js_sys::Promise::reject(&JsValue::from_str("WALLET_BUSY")),
        };
        timed_promise("lsp_channel_open_estimate_with", async move {
            let storage = t2_storage(&root_key);
            let fee_rate_sat_per_kw = ((r.fee_rate_sat_per_vb * 250.0).round() as u32).max(250);
            let spendable = lij_core::channel_open::spendable_total(storage.as_ref())
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let (max, problem) = match lij_core::channel_open::max_channel_value_with(storage.as_ref(), fee_rate_sat_per_kw, pins.as_deref()) {
                Ok(m) => (m, None),
                Err(e) if pins.is_some() => (0u64, Some(e.to_string())),
                Err(e) => return Err(JsValue::from_str(&e.to_string())),
            };
            let result = serde_json::json!({
                "spendable_sats": spendable,
                "max_channel_sats": max,
                "anchor_reserve_sats": lij_core::channel_open::ANCHOR_FEE_RESERVE_SATS,
                "min_channel_sats": lij_core::channel_open::LDK_MIN_CHANNEL_SATS,
                "chosen": pins.as_ref().map(|p| p.len()).unwrap_or(0),
                "problem": problem,
            });
            Ok(JsValue::from_str(&result.to_string()))
        })
    }

    /// v165 (#29-4a): current fee-rate tiers for the speed picker (JSON).
    pub fn get_fee_rates(&self) -> Result<String, JsValue> {
        let wallet = self
            .inner
            .lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        Ok(wallet.fee_rates_json())
    }

    /// Estimate for the + Add channel UI: spendable on-chain, the MAX channel
    /// value openable at this fee rate (spendable − funding fee − anchor
    /// reserve), and the floor/reserve constants. Reads the Tier-2 view from
    /// local storage; needs no wallet lock.
    #[wasm_bindgen]
    pub fn lsp_channel_open_estimate(&self, fee_rate_sat_per_vb: f64) -> js_sys::Promise {
        // v263: the view is encrypted at rest (v256) — the key comes from the wallet (try_lock:
        // a busy wallet answers WALLET_BUSY and the page asks again).
        let root_key = match self.inner.try_lock() {
            Ok(w) => w.onchain_handles().0,
            Err(_) => return js_sys::Promise::reject(&JsValue::from_str("WALLET_BUSY")),
        };
        timed_promise("lsp_channel_open_estimate", async move {
            let storage = t2_storage(&root_key);
            let fee_rate_sat_per_kw = ((fee_rate_sat_per_vb * 250.0).round() as u32).max(250);
            let spendable = lij_core::channel_open::spendable_total(storage.as_ref())
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let max = lij_core::channel_open::max_channel_value(storage.as_ref(), fee_rate_sat_per_kw)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let result = serde_json::json!({
                "spendable_sats": spendable,
                "max_channel_sats": max,
                "anchor_reserve_sats": lij_core::channel_open::ANCHOR_FEE_RESERVE_SATS,
                "min_channel_sats": lij_core::channel_open::LDK_MIN_CHANNEL_SATS,
            });
            Ok(JsValue::from_str(&result.to_string()))
        })
    }

    /// Connect to a Lightning peer over WebSocket.
    #[wasm_bindgen]
    pub fn connect_to_peer(&self, pubkey_hex: &str, wss_url: &str) -> js_sys::Promise {
        let inner = self.inner.clone();
        let pubkey_hex = pubkey_hex.to_string();
        let wss_url = wss_url.to_string();

        timed_promise("connect_to_peer", async move {
            let wallet = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;

            // v249 (S46, DP): ONE SOCKET PER PEER. The page's boot path and the pulse's
            // peer wave both called this within a second, so every boot opened two sockets
            // to the LSP; LDK closed the second ("Got second connection … closing"), the
            // read_event error path then freed the executing closure (the boot-time
            // "closure invoked recursively or after being dropped"), and LND, which keeps
            // the NEWER connection, could be left holding the socket LDK had just closed.
            // Now: an LDK peer already connected -> nothing to do; a socket to this peer
            // still CONNECTING, or OPEN for under 20 s (handshake in flight) -> nothing to
            // do; an OPEN socket older than that with no LDK peer behind it is a zombie ->
            // closed here, and a fresh socket is opened.
            let pk_lower = pubkey_hex.to_lowercase();
            let pk_short = pk_lower[..16.min(pk_lower.len())].to_string();
            if let Ok(peers) = wallet.list_peers() {
                if peers.iter().any(|p| p.eq_ignore_ascii_case(&pk_lower)) {
                    log::info!("connect_to_peer: {pk_short}… already connected (LDK peer up) — no second socket");
                    return Ok(JsValue::from_str(r#"{"status":"already_connected"}"#));
                }
            }
            match ws_transport::socket_state_for_peer(&pk_lower) {
                Some((id, ready_state, age_ms)) if ready_state == web_sys::WebSocket::CONNECTING || (ready_state == web_sys::WebSocket::OPEN && age_ms < 20_000.0) => {
                    log::info!("connect_to_peer: socket {id} to {pk_short}… still handshaking ({} ms) — no second socket", age_ms as u64);
                    return Ok(JsValue::from_str(&format!(r#"{{"socket_id":{id},"status":"connecting"}}"#)));
                }
                Some((id, ready_state, age_ms)) if ready_state == web_sys::WebSocket::OPEN => {
                    log::warn!("connect_to_peer: socket {id} to {pk_short}… open {} s with no LDK peer behind it — closing the zombie, opening fresh", (age_ms / 1000.0) as u64);
                    ws_transport::close_socket(id);
                }
                _ => {}
            }

            let (socket_id, first_bytes) = wallet.begin_peer_connection(&pubkey_hex)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            ws_transport::open_websocket(&wss_url, socket_id, first_bytes, &pubkey_hex)?;

            let result = serde_json::json!({
                "socket_id": socket_id,
                "status": "connecting",
                "note": "Noise_XK handshake in progress. Call list_peers() after a moment to verify."
            });
            Ok(JsValue::from_str(&result.to_string()))
        })
    }

    /// Background tick — JS calls every second to keep LDK alive.
    /// Handles peer keepalives, channel maintenance, and event processing.
    #[wasm_bindgen]
    /// S30 (v199): read the chain flight recorder — the ChainCoordinator's
    /// event ledger (tip advances, stale drops, confirmations, independent
    /// observations, with heights). Read-only diagnosis surface.
    #[wasm_bindgen]
    pub fn chain_events_json(&self, limit: u32) -> Result<String, JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().chain_events_json(limit as usize)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// S30 (v197) fix-probe: explicit outbound pump. The codebase pumps
    /// process_events after inbound bytes, after disconnects, and on the
    /// background tick — but never immediately after locally INITIATING an
    /// action. A channel open is the one purely self-initiated message in
    /// the system; it must not wait for borrowed timing to reach the wire.
    /// `do_timer` also fires the peer keepalive tick, extending short iOS
    /// sessions through the multi-message funding handshake.
    #[wasm_bindgen]
    pub fn pump_peer(&self, do_timer: bool) -> Result<(), JsValue> {
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        let pm = wallet.node().peer_manager()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        if do_timer { pm.timer_tick_occurred(); }
        pm.process_events();
        Ok(())
    }

    pub fn background_tick(&self, tick_count: u64) -> Result<(), JsValue> {
        let _perf = lij_core::perf::scope("background_tick");   // v379
        // Phase 3.8.B: try_lock — see active_lsp_json comment.
        let wallet = match self.inner.try_lock() {
            Ok(w) => w,
            Err(_) => return Err(JsValue::from_str("WALLET_BUSY")),
        };
        wallet.node().background_tick(tick_count)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Dev tool: manually mark a funding transaction as confirmed at a
    /// given height. Synthesizes block headers and notifies LDK's chain
    /// listeners — pre-Neutrino workaround for the stuck-channel case.
    /// Returns the channels list as JSON after the confirmation is processed.
    #[wasm_bindgen]
    pub fn mark_funding_confirmed(
        &self,
        funding_tx_hex: &str,
        confirmed_at_height: u32,
    ) -> Result<String, JsValue> {
        let wallet = self.inner.lock()
            .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
        wallet.node()
            .mark_funding_confirmed(funding_tx_hex, confirmed_at_height)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let channels = wallet.node().get_channels()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&channels)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// List currently connected Lightning peers.
    #[wasm_bindgen]
    pub fn list_peers(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        timed_promise("list_peers", async move {
            let wallet = inner.lock()
                .map_err(|e| JsValue::from_str(&format!("Lock error: {e}")))?;
            let peers = wallet.list_peers()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let json = serde_json::to_string(&peers)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&json))
        })
    }
}

// ── HTTP fetch helper ────────────────────────────────────────────────────────

pub mod fetch {
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{Request, RequestInit, RequestMode, Response};

    pub async fn get(url: &str, auth_token: Option<&str>) -> Result<String, String> {
        let mut opts = RequestInit::new();
        opts.method("GET");
        opts.mode(RequestMode::Cors);

        let request = Request::new_with_str_and_init(url, &opts)
            .map_err(|e| format!("Request build error: {:?}", e))?;

        if let Some(token) = auth_token {
            request.headers()
                .set("Authorization", &format!("Bearer {token}"))
                .map_err(|e| format!("Header error: {:?}", e))?;
        }

        let window = web_sys::window().ok_or("No window")?;
        let resp_value = JsFuture::from(window.fetch_with_request(&request))
            .await
            .map_err(|e| format!("Fetch error: {:?}", e))?;

        let resp: Response = resp_value.dyn_into()
            .map_err(|_| "Response cast error".to_string())?;

        let text = JsFuture::from(
            resp.text().map_err(|e| format!("Text error: {:?}", e))?
        )
        .await
        .map_err(|e| format!("Text await error: {:?}", e))?;

        text.as_string().ok_or("Response is not a string".into())
    }

    pub async fn post(url: &str, body: &str, auth_token: Option<&str>) -> Result<String, String> {
        let mut opts = RequestInit::new();
        opts.method("POST");
        opts.mode(RequestMode::Cors);
        opts.set_body(&JsValue::from_str(body));

        let request = Request::new_with_str_and_init(url, &opts)
            .map_err(|e| format!("Request build error: {:?}", e))?;

        request.headers()
            .set("Content-Type", "application/json")
            .map_err(|e| format!("Header error: {:?}", e))?;

        if let Some(token) = auth_token {
            request.headers()
                .set("Authorization", &format!("Bearer {token}"))
                .map_err(|e| format!("Header error: {:?}", e))?;
        }

        let window = web_sys::window().ok_or("No window")?;
        let resp_value = JsFuture::from(window.fetch_with_request(&request))
            .await
            .map_err(|e| format!("Fetch error: {:?}", e))?;

        let resp: Response = resp_value.dyn_into()
            .map_err(|_| "Response cast error".to_string())?;

        let text = JsFuture::from(
            resp.text().map_err(|e| format!("Text error: {:?}", e))?
        )
        .await
        .map_err(|e| format!("Text await error: {:?}", e))?;

        text.as_string().ok_or("Response is not a string".into())
    }

    /// Like get() but returns (status, body) so callers can distinguish
    /// 4xx tx-validity rejects from network failures. Used by the
    /// EsploraHttp trait impl which needs the status code.
    pub async fn get_with_status(url: &str) -> Result<(u16, String), String> {
        let mut opts = RequestInit::new();
        opts.method("GET");
        opts.mode(RequestMode::Cors);

        let request = Request::new_with_str_and_init(url, &opts)
            .map_err(|e| format!("Request build error: {:?}", e))?;

        let window = web_sys::window().ok_or("No window")?;
        let resp_value = JsFuture::from(window.fetch_with_request(&request))
            .await
            .map_err(|e| format!("Fetch error: {:?}", e))?;

        let resp: Response = resp_value.dyn_into()
            .map_err(|_| "Response cast error".to_string())?;

        let status = resp.status();
        let text = JsFuture::from(
            resp.text().map_err(|e| format!("Text error: {:?}", e))?
        )
        .await
        .map_err(|e| format!("Text await error: {:?}", e))?;

        let body = text.as_string().ok_or("Response is not a string".to_string())?;
        Ok((status, body))
    }

    pub async fn post_with_status(
        url: &str,
        body: &str,
        content_type: &str,
    ) -> Result<(u16, String), String> {
        let mut opts = RequestInit::new();
        opts.method("POST");
        opts.mode(RequestMode::Cors);
        opts.set_body(&JsValue::from_str(body));

        let request = Request::new_with_str_and_init(url, &opts)
            .map_err(|e| format!("Request build error: {:?}", e))?;

        request.headers()
            .set("Content-Type", content_type)
            .map_err(|e| format!("Header error: {:?}", e))?;

        let window = web_sys::window().ok_or("No window")?;
        let resp_value = JsFuture::from(window.fetch_with_request(&request))
            .await
            .map_err(|e| format!("Fetch error: {:?}", e))?;

        let resp: Response = resp_value.dyn_into()
            .map_err(|_| "Response cast error".to_string())?;

        let status = resp.status();
        let text = JsFuture::from(
            resp.text().map_err(|e| format!("Text error: {:?}", e))?
        )
        .await
        .map_err(|e| format!("Text await error: {:?}", e))?;

        let body = text.as_string().ok_or("Response is not a string".to_string())?;
        Ok((status, body))
    }
}

// ── Core HTTP bridge ─────────────────────────────────────────────────────────

#[wasm_bindgen]
pub async fn fetch_lsp_registry(worker_url: &str) -> Result<String, JsValue> {
    let url = format!("{}/lsps", worker_url);
    fetch::get(&url, None).await.map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub async fn push_backup(worker_url: &str, auth_token: &str, blob_json: &str) -> Result<(), JsValue> {
    // Phase B: belt+suspenders — no backup HTTP in offline_start, ever.
    // v209: BACKUP_OFF silences the same choke — every backup path exits here.
    if OFFLINE_START.load(std::sync::atomic::Ordering::Relaxed)
        || BACKUP_OFF.load(std::sync::atomic::Ordering::Relaxed) { return Ok(()); }
    let url = format!("{}/backup", worker_url);
    fetch::post(&url, blob_json, Some(auth_token))
        .await.map(|_| ()).map_err(|e| JsValue::from_str(&e))
}

// v404: `pull_backup` is gone — it asked `GET <worker>/backup/<public key>`, the key in an address; the worker has had
// no such route for many releases and the page never called it (the public key review, finding 1).

#[wasm_bindgen]
pub async fn register_lsp(worker_url: &str, registration_json: &str) -> Result<(), JsValue> {
    let url = format!("{}/lsps/register", worker_url);
    fetch::post(&url, registration_json, None)
        .await.map(|_| ()).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub async fn health_check_lsp(endpoint: &str) -> bool {
    let url = format!("{}/health", endpoint);
    fetch::get(&url, None).await.is_ok()
}

// ── WebSocket transport ──────────────────────────────────────────────────────

pub mod ws_transport {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen::JsCast;
    use web_sys::{BinaryType, CloseEvent, ErrorEvent, MessageEvent, WebSocket};

    use lij_core::peer::SocketDispatcher;

    pub struct WsEntry {
        pub ws: WebSocket,
        /// v249: the peer this socket was opened toward (lowercase hex) and when — the
        /// connect guard refuses a second socket to the same peer while one is still
        /// handshaking or already serves an LDK peer.
        pub pubkey: String,
        pub opened_ms: f64,
        pub _on_open: Closure<dyn FnMut()>,
        pub _on_message: Closure<dyn FnMut(MessageEvent)>,
        pub _on_close: Closure<dyn FnMut(CloseEvent)>,
        pub _on_error: Closure<dyn FnMut(ErrorEvent)>,
    }

    thread_local! {
        pub static WS_MAP: RefCell<HashMap<u64, WsEntry>> = RefCell::new(HashMap::new());
    }

    // v383 (S72): frames from the provider that wait for the wallet's lock, in arrival order (handle_incoming_bytes),
    // and whether the timer that comes back for them is set.
    thread_local! {
        static HELD_FRAMES: RefCell<std::collections::VecDeque<(u64, Vec<u8>)>> = RefCell::new(std::collections::VecDeque::new());
        static HELD_RETRY: std::cell::Cell<bool> = std::cell::Cell::new(false);
    }

    /// v322 (S58, DP 2026-10-12 20:18 — the CHAIN dot): one WebSocket opened toward the provider while the start-up checks
    /// run. It carries nothing until connect_to_peer adopts it (open_websocket below) and sends the handshake's first bytes.
    pub struct Preopen {
        pub url: String,
        pub ws: WebSocket,
        pub opened_ms: f64,
        pub closed: std::rc::Rc<std::cell::Cell<bool>>,
        pub _on_open: Closure<dyn FnMut()>,
        pub _on_close: Closure<dyn FnMut(CloseEvent)>,
        pub _on_error: Closure<dyn FnMut(ErrorEvent)>,
    }

    thread_local! {
        pub static PREOPEN: RefCell<Option<Preopen>> = RefCell::new(None);
    }

    thread_local! {
        /// v382: the pass for the next socket opened toward a provider — (the provider's key in lowercase hex, the pass,
        /// when it was set, ms).
        pub static NEXT_PASS: RefCell<Option<(String, String, f64)>> = RefCell::new(None);
    }
    /// v382: a pass older than this is not presented (the provider's are good for 90 s).
    pub const PASS_MAX_AGE_MS: f64 = 75_000.0;
    /// v382: the text frame that carries the pass (lijox-adapter ws-tunnel.js names the same).
    pub const PASS_FRAME: &str = "lijox-pass:";

    /// v382: keep the pass for the next socket toward `pubkey_hex`. false (and nothing kept) when it is not 64 hex.
    pub fn set_pass(pubkey_hex: &str, pass_hex: &str) -> bool {
        let ok = pass_hex.len() == 64 && pass_hex.chars().all(|c| c.is_ascii_hexdigit());
        NEXT_PASS.with(|p| {
            *p.borrow_mut() = if ok { Some((pubkey_hex.to_lowercase(), pass_hex.to_lowercase(), js_sys::Date::now())) } else { None };
        });
        ok
    }

    /// v382: the pass kept for a socket toward `pubkey_hex`, taken (good once). None when none is kept for that key,
    /// or the one kept is too old.
    fn take_pass(pubkey_hex: &str) -> Option<String> {
        let want = pubkey_hex.to_lowercase();
        NEXT_PASS.with(|p| {
            let mut slot = p.borrow_mut();
            let hit = matches!(slot.as_ref(), Some((pk, _, _)) if *pk == want);
            if !hit { return None; }
            let (_, pass, at) = slot.take()?;
            if js_sys::Date::now() - at <= PASS_MAX_AGE_MS { Some(pass) } else { None }
        })
    }

    /// A pre-opened socket older than this is not adopted (it is closed and a fresh one opened).
    pub const PREOPEN_MAX_AGE_MS: f64 = 60_000.0;

    /// Unset a pre-opened socket's handlers before its closures are dropped, so the browser never calls a dropped one.
    fn unhook(p: &Preopen) {
        p.ws.set_onopen(None);
        p.ws.set_onclose(None);
        p.ws.set_onerror(None);
        p.ws.set_onmessage(None);
    }

    pub fn preopen(url: &str) -> Result<(), JsValue> {
        if !(url.starts_with("wss://") || url.starts_with("ws://127.0.0.1")) {
            return Err(JsValue::from_str("ws_preopen: not a wss:// address"));
        }
        let keep = PREOPEN.with(|x| {
            x.borrow().as_ref().map_or(false, |p| p.url == url && !p.closed.get() && js_sys::Date::now() - p.opened_ms < PREOPEN_MAX_AGE_MS)
        });
        if keep {
            return Ok(());
        }
        drop_preopen();
        let ws = WebSocket::new(url).map_err(|e| JsValue::from_str(&format!("WebSocket::new failed: {:?}", e)))?;
        ws.set_binary_type(BinaryType::Arraybuffer);
        let opened_ms = js_sys::Date::now();
        let closed = std::rc::Rc::new(std::cell::Cell::new(false));
        let on_open = Closure::wrap(Box::new(move || {
            log::info!("WebSocket pre-opened to the provider in {} ms (waiting for the start-up checks)", (js_sys::Date::now() - opened_ms) as u64);
        }) as Box<dyn FnMut()>);
        let c2 = closed.clone();
        let on_close = Closure::wrap(Box::new(move |e: CloseEvent| {
            c2.set(true);
            log::info!("pre-opened WebSocket closed before use: code={}", e.code());
        }) as Box<dyn FnMut(CloseEvent)>);
        let on_error = Closure::wrap(Box::new(move |_e: ErrorEvent| {
            log::warn!("pre-opened WebSocket error (a fresh socket will be opened at connect)");
        }) as Box<dyn FnMut(ErrorEvent)>);
        ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));
        ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));
        ws.set_onerror(Some(on_error.as_ref().unchecked_ref()));
        PREOPEN.with(|x| {
            *x.borrow_mut() = Some(Preopen { url: url.to_string(), ws, opened_ms, closed, _on_open: on_open, _on_close: on_close, _on_error: on_error });
        });
        Ok(())
    }

    /// Close and forget the pre-opened socket, if any (a start the checks stopped, or a stale one).
    pub fn drop_preopen() {
        if let Some(p) = PREOPEN.with(|x| x.borrow_mut().take()) {
            unhook(&p);
            let _ = p.ws.close();
            drop(p);
        }
    }

    /// Take the pre-opened socket for `url` when it can still be used: (the socket, already open, its age in ms).
    fn adopt_preopen(url: &str) -> Option<(WebSocket, bool, f64)> {
        let now = js_sys::Date::now();
        let taken = PREOPEN.with(|x| {
            let mut b = x.borrow_mut();
            let usable = b.as_ref().map_or(false, |p| {
                let rs = p.ws.ready_state();
                p.url == url && !p.closed.get() && now - p.opened_ms < PREOPEN_MAX_AGE_MS && (rs == WebSocket::OPEN || rs == WebSocket::CONNECTING)
            });
            if usable { b.take() } else { None }
        });
        match taken {
            Some(p) => {
                unhook(&p);
                let ws = p.ws.clone();
                let open = ws.ready_state() == WebSocket::OPEN;
                let age = now - p.opened_ms;
                drop(p);
                Some((ws, open, age))
            }
            None => {
                drop_preopen();
                None
            }
        }
    }

    pub struct WsDispatcher;

    impl SocketDispatcher for WsDispatcher {
        fn send(&self, id: u64, data: &[u8]) -> usize {
            WS_MAP.with(|map| {
                if let Some(entry) = map.borrow().get(&id) {
                    match entry.ws.send_with_u8_array(data) {
                        Ok(_) => data.len(),
                        Err(e) => {
                            log::warn!("WebSocket send failed for id {id}: {:?}", e);
                            0
                        }
                    }
                } else {
                    log::warn!("WebSocket send for unknown id {id}");
                    0
                }
            })
        }

        fn disconnect(&self, id: u64) {
            // Don't remove the WsEntry here — that would drop the closures
            // (on_open/on_message/on_close/on_error) before the browser fires
            // on_close, causing "closure invoked after being dropped" when
            // the asynchronous close event arrives. Just close the WebSocket;
            // the on_close handler (which defers WS_MAP removal via
            // spawn_local — see open_websocket below) is the sole removal
            // path. Pre-Phase-13 this method did `remove` then `close`,
            // which raced the browser.
            let ws_opt = WS_MAP.with(|map| {
                map.borrow().get(&id).map(|e| e.ws.clone())
            });
            if let Some(ws) = ws_opt {
                let _ = ws.close();
                log::info!("WebSocket {id} disconnected by LDK");
            }
        }
    }

    pub fn open_websocket(url: &str, id: u64, first_bytes: Vec<u8>, pubkey_hex: &str) -> Result<(), JsValue> {
        // v322: the socket opened while the start-up checks ran, when it is still usable; else a fresh one, as before
        let (ws, already_open, preopened_ms) = match adopt_preopen(url) {
            Some((ws, open, age)) => (ws, open, Some(age)),
            None => (
                WebSocket::new(url).map_err(|e| JsValue::from_str(&format!("WebSocket::new failed: {:?}", e)))?,
                false,
                None,
            ),
        };
        ws.set_binary_type(BinaryType::Arraybuffer);

        // v382: the provider's pass for this connection, when the page was given one — presented as a text frame BEFORE
        // the handshake's first bytes (the provider's tunnel takes it before anything is opened to its node)
        let pass = take_pass(pubkey_hex);
        let pass_open = pass.clone();

        let ws_clone_open = ws.clone();
        let first_bytes_clone = first_bytes.clone();
        let on_open = Closure::wrap(Box::new(move || {
            log::info!("WebSocket {id} opened, sending {} initial bytes", first_bytes_clone.len());
            if let Some(p) = pass_open.as_ref() {
                if let Err(e) = ws_clone_open.send_with_str(&format!("{PASS_FRAME}{p}")) {
                    log::error!("Failed to present the pass: {:?}", e);
                }
            }
            if let Err(e) = ws_clone_open.send_with_u8_array(&first_bytes_clone) {
                log::error!("Failed to send initial bytes: {:?}", e);
            }
        }) as Box<dyn FnMut()>);
        ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));

        let on_message = Closure::wrap(Box::new(move |e: MessageEvent| {
            let data = match e.data().dyn_into::<js_sys::ArrayBuffer>() {
                Ok(buf) => js_sys::Uint8Array::new(&buf).to_vec(),
                Err(_) => {
                    log::warn!("WebSocket {id} received non-binary frame, ignoring");
                    return;
                }
            };
            handle_incoming_bytes(id, data);
        }) as Box<dyn FnMut(MessageEvent)>);
        ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

        let on_close = Closure::wrap(Box::new(move |e: CloseEvent| {
            log::info!("WebSocket {id} closed: code={}, reason={}", e.code(), e.reason());
            handle_disconnect(id);
            // Defer the WS_MAP removal out of this closure: removing the
            // WsEntry would drop the very closure currently executing
            // (_on_close field owns this Box<dyn FnMut>), which wasm-bindgen
            // detects as a use-after-free and throws "closure invoked
            // recursively or after being dropped". spawn_local queues the
            // removal as a microtask so the closure can return cleanly first.
            wasm_bindgen_futures::spawn_local(async move {
                WS_MAP.with(|map| { map.borrow_mut().remove(&id); });
            });
        }) as Box<dyn FnMut(CloseEvent)>);
        ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));

        let on_error = Closure::wrap(Box::new(move |e: ErrorEvent| {
            // v164: browsers fire a PLAIN Event on ws.onerror — the ErrorEvent
            // typing is a lie, so e.message() returns undefined and the
            // wasm-bindgen string glue crashes (passStringToWasm0 reading
            // .length of undefined) on every WS handshake failure. Read the
            // field defensively; the CloseEvent that follows carries the
            // actionable code/reason anyway.
            let msg = js_sys::Reflect::get(e.as_ref(), &wasm_bindgen::JsValue::from_str("message"))
                .ok()
                .and_then(|v| v.as_string())
                .unwrap_or_else(|| "(no message)".to_string());
            log::error!("WebSocket {id} error: {msg}");
        }) as Box<dyn FnMut(ErrorEvent)>);
        ws.set_onerror(Some(on_error.as_ref().unchecked_ref()));

        let entry = WsEntry {
            ws,
            pubkey: pubkey_hex.to_lowercase(),
            opened_ms: js_sys::Date::now(),
            _on_open: on_open,
            _on_message: on_message,
            _on_close: on_close,
            _on_error: on_error,
        };
        // v219 (DEFECT B, F2 belt): under realm-global ids a collision is
        // impossible by construction — but if one EVER appears, never drop the
        // old quartet synchronously (its socket's async events may still be in
        // flight). Take it out, close the socket, defer the drop past this
        // turn, and shout.
        WS_MAP.with(|map| {
            if let Some(old) = map.borrow_mut().remove(&id) {
                log::error!("WS_MAP collision on id {id} — should be impossible under realm-global ids; closing stale socket, deferring drop. Investigate.");
                let _ = old.ws.close();
                wasm_bindgen_futures::spawn_local(async move { drop(old); });
            }
        });
        let ws_now = entry.ws.clone();
        WS_MAP.with(|map| { map.borrow_mut().insert(id, entry); });
        if already_open {
            // v322: adopted open — the open event has passed, so the handshake's first bytes go now (the line keeps the
            // page's "socket open" bookend)
            log::info!("WebSocket {id} opened, sending {} initial bytes (pre-opened {} ms before)", first_bytes.len(), preopened_ms.unwrap_or(0.0) as u64);
            if let Some(p) = pass.as_ref() {
                if let Err(e) = ws_now.send_with_str(&format!("{PASS_FRAME}{p}")) {
                    log::error!("Failed to present the pass: {:?}", e);
                }
            }
            if let Err(e) = ws_now.send_with_u8_array(&first_bytes) {
                log::error!("Failed to send initial bytes: {:?}", e);
            }
        } else if let Some(age) = preopened_ms {
            log::info!("WebSocket {id} adopts the socket pre-opened {} ms before (still opening)", age as u64);
        }
        Ok(())
    }

    /// v249: the newest socket toward a peer — (id, readyState, age ms) — or None.
    pub fn socket_state_for_peer(pubkey_lower: &str) -> Option<(u64, u16, f64)> {
        WS_MAP.with(|map| {
            map.borrow().iter()
                .filter(|(_, e)| e.pubkey == pubkey_lower)
                .max_by(|a, b| a.1.opened_ms.partial_cmp(&b.1.opened_ms).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(id, e)| (*id, e.ws.ready_state(), js_sys::Date::now() - e.opened_ms))
        })
    }

    /// v249: close one socket; it leaves WS_MAP via its own on_close (the sanctioned path).
    pub fn close_socket(id: u64) {
        let ws_opt = WS_MAP.with(|map| map.borrow().get(&id).map(|e| e.ws.clone()));
        if let Some(ws) = ws_opt { let _ = ws.close(); }
    }

    /// v219 (DEFECT B, F4 hygiene): close every open socket. Called before a
    /// new wallet instance is installed in the slot, so a replaced instance's
    /// sockets stop routing bytes into the NEW PeerManager. Each entry leaves
    /// WS_MAP via its own on_close path — the sanctioned removal — so no
    /// closure is dropped while its events are in flight.
    pub fn close_all_sockets() {
        // v390 (F2b, docs/design/routes/f2b-r2.md §2 "when it is opened"): THE CHECK CONNECTION'S SOCKET IS LEFT OPEN.
        // It is not the wallet's: its bytes go to the check connection's own peer manager and never to a wallet's, so
        // the reason for this close (v219: a replaced wallet's sockets must not feed the new peer manager) does not
        // hold for it. The page opens the check connection while the engine loads; installing the wallet closed it.
        let keep = check_slot().map(|s| s.id);
        let sockets: Vec<web_sys::WebSocket> = WS_MAP.with(|map| {
            map.borrow().iter().filter(|(id, _)| Some(**id) != keep).map(|(_, e)| e.ws.clone()).collect()
        });
        if !sockets.is_empty() {
            log::info!("Closing {} lingering WebSocket(s) before wallet install", sockets.len());
        }
        for ws in sockets { let _ = ws.close(); }
    }

    // ── v389 (S72, F2b — docs/design/routes/f2b-r1.md §2): THE CHECK CONNECTION'S SOCKET ──
    // A WebSocket of its own to the provider's route. Its first frame is the text "lijox-check" (the provider's tunnel
    // then asks for no pass), then the handshake of a connection made under a key for this one start
    // (lij_core::check_conn). It never takes the socket opened early for the wallet's own connection, and never the
    // pass. Its bytes go to the check connection's own peer manager — not to the wallet's, and without the wallet's
    // lock. One check connection at a time.
    pub struct CheckSlot {
        pub id: u64,
        pub conn: lij_core::check_conn::CheckConn,
    }

    thread_local! {
        static CHECK: RefCell<Option<std::rc::Rc<CheckSlot>>> = RefCell::new(None);
    }

    /// The check connection that is open now, if any.
    pub fn check_slot() -> Option<std::rc::Rc<CheckSlot>> {
        CHECK.with(|c| c.borrow().clone())
    }

    /// Close the check connection, if one is open. What waits on it ends with the reason.
    pub fn check_close() {
        let slot = CHECK.with(|c| c.borrow_mut().take());
        if let Some(s) = slot {
            s.conn.closed();
            close_socket(s.id);
        }
    }

    fn check_incoming(id: u64, bytes: Vec<u8>) {
        let slot = match check_slot() {
            Some(s) if s.id == id => s,
            _ => return,   // bytes for a check connection that is gone
        };
        if let Err(e) = slot.conn.read(&bytes) {
            log::warn!("check connection {id}: {e}");
            close_socket(id);
        }
    }

    fn check_closed(id: u64) {
        let slot = CHECK.with(|c| {
            let mut c = c.borrow_mut();
            let hit = matches!(c.as_ref(), Some(s) if s.id == id);
            if hit { c.take() } else { None }
        });
        if let Some(s) = slot {
            s.conn.closed();
        }
    }

    /// Open a check connection toward the provider `provider_hex` at `url`. → (its socket number, the one-time key).
    pub fn open_check_websocket(url: &str, provider_hex: &str, wallet_key_hex: &str) -> Result<(u64, String), JsValue> {
        if !(url.starts_with("wss://") || url.starts_with("ws://127.0.0.1")) {
            return Err(JsValue::from_str("check_open: not a wss:// address"));
        }
        check_close();
        let (conn, first_bytes) = lij_core::check_conn::CheckConn::open_hex(provider_hex, wallet_key_hex)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let id = conn.socket_id();
        let our = conn.our_key().to_string();

        let ws = WebSocket::new(url).map_err(|e| JsValue::from_str(&format!("WebSocket::new failed: {:?}", e)))?;
        ws.set_binary_type(BinaryType::Arraybuffer);

        let ws_open = ws.clone();
        let on_open = Closure::wrap(Box::new(move || {
            log::info!("check connection {id}: socket open, the check frame and {} first bytes go out", first_bytes.len());
            if let Err(e) = ws_open.send_with_str(lij_core::check_conn::CHECK_FRAME) {
                log::error!("check connection {id}: the check frame was not sent: {:?}", e);
            }
            if let Err(e) = ws_open.send_with_u8_array(&first_bytes) {
                log::error!("check connection {id}: the first bytes were not sent: {:?}", e);
            }
        }) as Box<dyn FnMut()>);
        ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));

        let on_message = Closure::wrap(Box::new(move |e: MessageEvent| {
            let data = match e.data().dyn_into::<js_sys::ArrayBuffer>() {
                Ok(buf) => js_sys::Uint8Array::new(&buf).to_vec(),
                Err(_) => return,
            };
            check_incoming(id, data);
        }) as Box<dyn FnMut(MessageEvent)>);
        ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

        let on_close = Closure::wrap(Box::new(move |e: CloseEvent| {
            log::info!("check connection {id} closed: code={}, reason={}", e.code(), e.reason());
            check_closed(id);
            // the entry leaves WS_MAP on a later turn, never inside its own closure (the v219 rule)
            wasm_bindgen_futures::spawn_local(async move {
                WS_MAP.with(|map| { map.borrow_mut().remove(&id); });
            });
        }) as Box<dyn FnMut(CloseEvent)>);
        ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));

        let on_error = Closure::wrap(Box::new(move |_e: ErrorEvent| {
            log::error!("check connection {id}: socket error");   // the close event that follows carries the code
        }) as Box<dyn FnMut(ErrorEvent)>);
        ws.set_onerror(Some(on_error.as_ref().unchecked_ref()));

        let entry = WsEntry {
            ws,
            pubkey: "check".to_string(),   // NOT the provider's key: the one-socket-per-peer rule counts the wallet's own sockets only
            opened_ms: js_sys::Date::now(),
            _on_open: on_open,
            _on_message: on_message,
            _on_close: on_close,
            _on_error: on_error,
        };
        WS_MAP.with(|map| { map.borrow_mut().insert(id, entry); });
        CHECK.with(|c| { *c.borrow_mut() = Some(std::rc::Rc::new(CheckSlot { id, conn })); });
        Ok((id, our))
    }

    /// v383 (S72, docs/design/routes/f2-r1.md §7.3): A FRAME THAT ARRIVES WHILE THE WALLET IS BUSY IS KEPT, NOT DROPPED.
    /// Until v383 a frame that came while the wallet's lock was held was thrown away (the Phase 3.8.D band-aid); the
    /// bytes are encrypted in sequence, so that ended the connection and the wallet reconnected. Every frame now goes
    /// on a queue and the queue is worked in order: a frame leaves it only when the lock is free and it is being
    /// processed. While the lock is held the queue waits and a 4-ms timer tries again.
    fn handle_incoming_bytes(id: u64, bytes: Vec<u8>) {
        HELD_FRAMES.with(|q| q.borrow_mut().push_back((id, bytes)));
        work_held_frames();
    }

    fn work_held_frames() {
        use lij_core::peer::LijSocketDescriptor;
        loop {
            if HELD_FRAMES.with(|q| q.borrow().is_empty()) { return; }
            let _perf = lij_core::perf::scope("lightning_message");   // v379

            let inner = match crate::current_wallet_inner() {
                Some(i) => i,
                None => {
                    let n = HELD_FRAMES.with(|q| { let mut q = q.borrow_mut(); let n = q.len(); q.clear(); n });
                    log::error!("Received {n} frame(s) but no wallet instance");
                    return;
                }
            };

            // The lock is tried, never waited for: an engine call may hold it across its own network wait.
            let wallet = match inner.try_lock() {
                Ok(w) => w,
                Err(crate::WalletLockError::Poisoned) => {
                    HELD_FRAMES.with(|q| q.borrow_mut().clear());
                    log::error!("Wallet lock poisoned"); return;
                }
                Err(crate::WalletLockError::Busy) => {
                    if !HELD_RETRY.with(|c| c.replace(true)) {
                        lij_core::perf::count("frames from the provider that waited: the wallet was busy");   // v379 counted these as dropped
                        let cb = wasm_bindgen::closure::Closure::once_into_js(|| {
                            HELD_RETRY.with(|c| c.set(false));
                            work_held_frames();
                        });
                        let armed = match web_sys::window() {
                            Some(w) => w.set_timeout_with_callback_and_timeout_and_arguments_0(cb.unchecked_ref::<js_sys::Function>(), 4).is_ok(),
                            None => false,
                        };
                        if !armed {
                            // no timer to come back on: the frames cannot wait — let them go as before v383 (the connection ends and is made again)
                            HELD_RETRY.with(|c| c.set(false));
                            let n = HELD_FRAMES.with(|q| { let mut q = q.borrow_mut(); let n = q.len(); q.clear(); n });
                            log::warn!("wallet busy and no timer: {n} frame(s) let go");
                        }
                    }
                    return;
                }
            };

            let Some((id, bytes)) = HELD_FRAMES.with(|q| q.borrow_mut().pop_front()) else { return; };
            // a frame for a socket that has closed while it waited is let go
            if !WS_MAP.with(|map| map.borrow().contains_key(&id)) {
                log::debug!("WS id {id}: its socket closed while {} bytes waited — let go", bytes.len());
                continue;
            }

            let pm = match wallet.node().peer_manager() {
                Ok(p) => p,
                Err(e) => { log::error!("PeerManager unavailable: {e}"); continue; }
            };

            let mut descriptor = LijSocketDescriptor::new(id);
            match pm.read_event(&mut descriptor, &bytes) {
                Ok(_pause_read) => {}
                Err(e) => {
                    log::warn!("read_event error on id {id}: {:?}", e);
                    // v249: CLOSE ONLY. This runs inside the socket's own on_message closure;
                    // removing the WsEntry here dropped that closure while it executed — the
                    // "closure invoked recursively or after being dropped" throw on every boot
                    // that opened two sockets. The on_close handler removes the entry on a
                    // later microtask (the v219 rule); LDK's socket_disconnected for a
                    // descriptor it already dropped is a no-op by its own contract.
                    let ws_opt = WS_MAP.with(|map| map.borrow().get(&id).map(|e| e.ws.clone()));
                    if let Some(ws) = ws_opt { let _ = ws.close(); }
                    // what else waits for that socket goes with it
                    HELD_FRAMES.with(|q| q.borrow_mut().retain(|(i, _)| *i != id));
                    continue;
                }
            }

            pm.process_events();
            // v321 (S58, DP 2026-10-12 — the CHAIN dot): the provider's chain messages are handled now, not on the next tick
            // (the first ChainDataBundle waited up to a second in the inbound queue — DP's Performance report: socket open →
            // bundle handled 2,567 ms while the provider answers the subscribe in 12 ms).
            wallet.node().cooperative_process_inbound_now();
            drop(wallet);

            // v227 (S43, speed): run the ChannelManager event pass on the NEXT
            // turn — never inside this socket callback — so a receiver claims the
            // moment its HTLC lands and a sender learns "paid" the moment the
            // fulfill arrives, instead of on the 1-second tick. Same routine the
            // tick runs (process_channel_events); it only runs sooner.
            crate::schedule_early_event_pass();
        }
    }

    fn handle_disconnect(id: u64) {
        use lij_core::peer::LijSocketDescriptor;

        let inner = match crate::current_wallet_inner() {
            Some(i) => i,
            None => return,
        };

        // Phase 3.8.D v1 (band-aid): try_lock instead of blocking lock.
        // See handle_incoming_bytes for rationale.
        let wallet = match inner.try_lock() {
            Ok(w) => w,
            Err(crate::WalletLockError::Poisoned) => return,
            Err(crate::WalletLockError::Busy) => {
                log::warn!("WS id {id}: wallet busy, deferring disconnect notification (Phase 3.8.D band-aid)");
                return;
            }
        };

        if let Ok(pm) = wallet.node().peer_manager() {
            let descriptor = LijSocketDescriptor::new(id);
            pm.socket_disconnected(&descriptor);
            pm.process_events();
        }
    }
}
// ─────────────────────────────────────────────────────────────────────────────
// Step 8a: WasmEsploraHttp — real EsploraHttp implementation using web_sys::fetch
// ─────────────────────────────────────────────────────────────────────────────

pub struct WasmEsploraHttp {
    /// v264: per-client request limit — 5 s for the independent sources, 60 s for the
    /// on-chain walk against the block-filter server.
    timeout_secs: u64,
    /// v264: the walk's client names itself in its errors ("block-filter server: …").
    filter_walk: bool,
}

impl WasmEsploraHttp {
    pub fn new() -> Self { Self { timeout_secs: lij_core::independent::REQUEST_TIMEOUT_SECS, filter_walk: false } }
    /// v264 (S47, DP's #20 run: "timeout after 5s" on every 501-filter batch): the walk's client.
    pub fn for_filter_walk() -> Self { Self { timeout_secs: lij_core::tier2_sync::WALK_TIMEOUT_SECS, filter_walk: true } }
}

impl lij_core::independent::EsploraHttp for WasmEsploraHttp {
    fn get<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = lij_core::error::LijResult<lij_core::independent::HttpResponse>> + 'a>> {
        Box::pin(async move {
            // v226 (S43, speed item 0): the trait promises REQUEST_TIMEOUT_SECS
            // and this impl never enforced it — a stalled endpoint held a
            // quorum round (and the cold-start Ready rule behind it) until the
            // browser gave up. Race the fetch against a 5 s delay; on timeout
            // the fetch future is dropped and the endpoint records a failure.
            use futures::future::{select, Either};
            let secs = self.timeout_secs;
            let timeout = lij_core::wait::sleep_ms(lij_core::wait::secs_to_ms(secs));   // v385: the browser's own timer
            let walk = self.filter_walk;
            // v264: the walk's errors name the block-filter server (the "LSP error:" label was wrong there)
            let fail = |why: String| {
                if walk {
                    lij_core::error::LijError::Network(format!("block-filter server: {why} ({})", url.splitn(4, '/').nth(3).map(|p| format!("/{p}")).unwrap_or_default()))
                } else {
                    lij_core::error::LijError::Lsp(format!("WasmEsploraHttp GET {url}: {why}"))
                }
            };
            match select(Box::pin(fetch::get_with_status(url)), Box::pin(timeout)).await {
                Either::Left((Ok((status, body)), _)) => Ok(lij_core::independent::HttpResponse { status, body }),
                Either::Left((Err(e), _)) => Err(fail(format!("{e}"))),
                Either::Right((_, _)) => Err(fail(format!("no answer within {secs} s"))),
            }
        })
    }

    fn post<'a>(
        &'a self,
        url: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = lij_core::error::LijResult<lij_core::independent::HttpResponse>> + 'a>> {
        Box::pin(async move {
            // Esplora's POST /tx accepts hex-encoded text. The body is already
            // hex from independent.rs::broadcast_to_quorum (which calls hex::encode).
            let body_str = std::str::from_utf8(body)
                .map_err(|e| lij_core::error::LijError::Lsp(format!("body utf8: {e}")))?;
            match fetch::post_with_status(url, body_str, content_type).await {
                Ok((status, resp)) => Ok(lij_core::independent::HttpResponse { status, body: resp }),
                Err(e) => Err(lij_core::error::LijError::Lsp(format!("WasmEsploraHttp POST {url}: {e}"))),
            }
        })
    }
}

// ============================================================================
// Phase 3.7.J — wasm binding for zombie monitor cleanup
// ============================================================================
//
// Exposes LijNode::purge_force_closed_monitor (defined in lij-core, added in
// Phase 3.7.H) to JavaScript so the wallet's DevTools console can clean up
// zombie ChannelMonitor entries — force-closed channels whose underlying
// outputs were already swept on chain but whose persistence records cause
// redundant chain_filter re-registration and broadcaster claim re-attempts
// on each wallet restart.
//
// JS usage:
//   await wallet.purge_force_closed_monitor("<funding_txid_hex>", <vout>);
//   // returns true if archived, false if no monitor existed.
#[wasm_bindgen]
impl LijWalletHandle {
    /// Archive a force-closed ChannelMonitor by funding outpoint.
    /// Returns true if a monitor was archived, false if none existed at the
    /// given outpoint. Throws on invalid txid hex or storage failure.
    #[wasm_bindgen]
    pub fn purge_force_closed_monitor(
        &self,
        funding_txid_hex: &str,
        output_index: u32,
    ) -> Result<bool, JsValue> {
        let txid = funding_txid_hex
            .parse::<bitcoin::Txid>()
            .map_err(|e| {
                JsValue::from_str(&format!(
                    "Invalid funding_txid_hex (expected 64 hex chars): {e}"
                ))
            })?;
        let wallet = self.inner.lock().map_err(|e| {
            JsValue::from_str(&format!("Lock error: {e}"))
        })?;
        wallet
            .node()
            .purge_force_closed_monitor(txid, output_index)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }
}


// ── v8 module-level helpers ───────────────────────────────────────────────
//
// Both used by send_payment_with_retries:
//   - wait_for_outcome: poll the per-payment outcome map with timeout, no
//     wallet lock held (event handler populates the map; we just observe).
//   - payment_result_json: serialize a PaymentResult to a JsValue, the shape
//     doSend() in wallet/index.html v8 expects.

/// Poll the outcome map for the given PaymentId, sleeping briefly between
/// checks. Returns Some(outcome) when an entry is found (and removes it from
/// the map), or None on timeout.
///
/// The lock is held ONLY during the map check (microseconds), then released
/// for the sleep — keeps background_tick free to run.
/// v379 (S71, the finer Performance report): watches one outgoing payment's HTLC on this wallet's own channel and writes
/// two lines into the send's timeline — "taken by the provider" (both sides hold the HTLC; the provider can pass it on)
/// and "the provider's answer arrived" (paid or refused, on its way out of the channel). A look every 50 ms, for 30 s
/// at most, ending with the outcome. It reads; it changes nothing. A look is skipped when the wallet is busy.
fn perf_watch_htlc(inner: Arc<WalletLock>, hash_hex: String) {
    if hash_hex.is_empty() { return; }
    wasm_bindgen_futures::spawn_local(lij_core::perf::timed("perf_watch_htlc", async move {
        let (mut seen, mut taken) = (false, false);
        for _ in 0..600 {
            let st = match inner.try_lock() { Ok(w) => Some(w.node().outbound_htlc_stage(&hash_hex)), Err(_) => None };
            match st {
                Some(Some(s)) => {
                    seen = true;
                    if s >= 1 && !taken { taken = true; lij_core::perf::send_mark(&hash_hex, "taken by the provider"); }
                    if s >= 2 { lij_core::perf::send_mark(&hash_hex, "the provider's answer arrived"); return; }
                }
                Some(None) if seen => {
                    // gone between two looks: taken and answered inside 50 ms, or closed out
                    if !taken { lij_core::perf::send_mark(&hash_hex, "taken by the provider"); }
                    lij_core::perf::send_mark(&hash_hex, "the provider's answer arrived");
                    return;
                }
                _ => {}
            }
            if lij_core::perf::send_has(&hash_hex, "outcome:") && !seen { return; }
            lij_core::wait::sleep_ms(50).await;   // v385: the browser's own timer
        }
    }));
}

async fn wait_for_outcome(
    outcomes: std::sync::Arc<std::sync::Mutex<
        std::collections::HashMap<
            lightning::ln::channelmanager::PaymentId,
            lij_core::node::PaymentOutcome,
        >,
    >>,
    payment_id: lightning::ln::channelmanager::PaymentId,
    timeout_ms: u64,
) -> Option<lij_core::node::PaymentOutcome> {
    // v385 (S72): the look-again wait is the browser's own timer (lij-core wait.rs). Until v384 it was the timer
    // library's shared list, which could leave a 100-ms wait unserved for seconds — the wallet then showed a paid
    // Lightning payment as paid seconds after the provider had settled it.
    let start_ms = js_sys::Date::now();
    let poll_interval_ms: u32 = 100;

    loop {
        // Brief lock: check + remove if present.
        {
            let mut map = match outcomes.lock() {
                Ok(m) => m,
                Err(_) => return None, // poisoned mutex — treat as timeout
            };
            if let Some(outcome) = map.remove(&payment_id) {
                return Some(outcome);
            }
        } // mutex released before sleep

        let elapsed = js_sys::Date::now() - start_ms;
        if elapsed >= timeout_ms as f64 {
            return None;
        }

        // Wait before the next look.
        lij_core::wait::sleep_ms(poll_interval_ms).await;
    }
}

/// Convenience: serialize a PaymentResult to a JsValue for return to JS.
/// v270 (running totals): the fee arrives in MILLISATS (LDK's fee_paid_msat) and goes out both
/// ways — fee_msat exact for the Lightning book, fee_sats (floored) for every older reader.
/// v280: PaymentResult's success flag, read without moving the struct.
fn r_success(r: &lij_core::types::PaymentResult) -> bool { r.success }

/// v403 (D): a failed result of a payment in parts of which a part is still out and on its way back — the usual
/// result with "returning": true, so the page says so by a fact and not by the wording of the error.
fn payment_result_json_returning(error: String) -> JsValue {
    let base = payment_result_json(false, None, None, Some(error));
    let text = base.as_string().unwrap_or_default();
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(mut v) => {
            if let Some(o) = v.as_object_mut() { o.insert("returning".into(), serde_json::Value::Bool(true)); }
            JsValue::from_str(&v.to_string())
        }
        Err(_) => base,
    }
}

fn payment_result_json(
    success: bool,
    preimage: Option<String>,
    fee_msat: Option<u64>,
    error: Option<String>,
) -> JsValue {
    let result = lij_core::types::PaymentResult {
        success,
        preimage,
        fee_sats: fee_msat.map(|m| m / 1000),
        fee_msat,
        error,
    };
    match serde_json::to_string(&result) {
        Ok(s) => JsValue::from_str(&s),
        Err(_) => JsValue::from_str(
            r#"{"success":false,"preimage":null,"fee_sats":null,"fee_msat":null,"error":"serde_json failure"}"#,
        ),
    }
}


// ── Phase C-1 (S32): AIRGAPPED PSBT SIGNER — pure key math, no wallet
// state, fully functional under offline_start. A coordinator (Sparrow
// watch-only over our xpub) builds the PSBT with bip32_derivation hints;
// we sign every input whose fingerprint+path derive to this seed's keys
// and hand the rest back untouched. BIP39 passphrase empty (house
// standard). PSBT travels as HEX both ways (page converts base64↔hex,
// sidestepping the crate's base64 feature gate).
#[wasm_bindgen]
pub fn sign_psbt_hex(mnemonic: &str, psbt_hex: &str) -> Result<String, JsValue> {
    use bitcoin::bip32::ExtendedPrivKey;
    use bitcoin::psbt::Psbt;
    use bitcoin::secp256k1::Secp256k1;
    let m = bip39::Mnemonic::parse_normalized(mnemonic.trim())
        .map_err(|e| JsValue::from_str(&format!("mnemonic: {e}")))?;
    let seed = m.to_seed("");
    let secp = Secp256k1::new();
    let root = ExtendedPrivKey::new_master(bitcoin::Network::Bitcoin, &seed)
        .map_err(|e| JsValue::from_str(&format!("xprv: {e}")))?;
    // Hand-rolled hex (DP-confirmed): no trait dependence — the pinned
    // toolchain's hashes generation dropped ToHex (E0432/E0599 in CI).
    let ph = psbt_hex.trim();
    if ph.is_empty() || ph.len() % 2 != 0 || !ph.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(JsValue::from_str("hex: invalid"));
    }
    let bytes: Vec<u8> = (0..ph.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&ph[i..i + 2], 16).unwrap_or(0))
        .collect();
    let mut psbt = Psbt::deserialize(&bytes)
        .map_err(|e| JsValue::from_str(&format!("psbt: {e}")))?;
    let mut signed_inputs = match psbt.sign(&root, &secp) {
        Ok(map) => map.len(),
        Err((map, _errs)) => map.len(),
    };
    // v205 FALLBACK: some coordinators (BlueWallet watch-only) write a NULL
    // or foreign master fingerprint (DP field: 00000000 vs ours), so the
    // fingerprint match finds nothing. Trust the PATH: derive our child at
    // the hint path; if its pubkey equals the hint pubkey it is provably our
    // input, and we sign the p2wpkh input manually.
    {
        use bitcoin::sighash::{SighashCache, EcdsaSighashType};
        let txclone = psbt.unsigned_tx.clone();
        let mut adds: Vec<(usize, bitcoin::PublicKey, bitcoin::secp256k1::ecdsa::Signature)> = Vec::new();
        {
            let mut cache = SighashCache::new(&txclone);
            for i in 0..psbt.inputs.len() {
                let hints: Vec<(bitcoin::secp256k1::PublicKey, bitcoin::bip32::DerivationPath)> =
                    psbt.inputs[i].bip32_derivation.iter().map(|(pk, (_fp, path))| (*pk, path.clone())).collect();
                let wu = match psbt.inputs[i].witness_utxo.as_ref() { Some(o) => o.clone(), None => continue };
                if !wu.script_pubkey.is_p2wpkh() { continue; }
                for (hint_pk, path) in hints.iter() {
                    let child = match root.derive_priv(&secp, path) { Ok(c) => c, Err(_) => continue };
                    let sk = child.private_key;
                    let pk = bitcoin::PublicKey::new(sk.public_key(&secp));
                    let our_wph = bitcoin::WPubkeyHash::from_raw_hash(bitcoin::hashes::Hash::hash(&pk.inner.serialize()));
                    let sb = wu.script_pubkey.as_bytes();
                    let spk_ok = sb.len() == 22 && &sb[2..22] == &our_wph[..];  // v206: match by witness program hash of the derived key
                    let _ = hint_pk;
                    if !spk_ok { continue; }
                    if psbt.inputs[i].partial_sigs.contains_key(&pk) { continue; }
                    // v205c: VENDORED API AS-READ — spk.p2wpkh_script_code()
                    // builds the BIP143 scriptCode; segwit_signature_hash is
                    // the cache method this crate actually ships.
                    // 0.32: the sighash helper takes the scriptPubKey and derives the BIP143 script code
                    let sh = match cache.p2wpkh_signature_hash(i, &wu.script_pubkey, wu.value, EcdsaSighashType::All) {
                        Ok(s) => s, Err(_) => continue };
                    let msg = match bitcoin::secp256k1::Message::from_slice(sh.as_ref()) { Ok(m2) => m2, Err(_) => continue };
                    let sig = secp.sign_ecdsa(&msg, &sk);
                    adds.push((i, pk, sig));
                }
            }
        }
        for (i, pk, sig) in adds.into_iter() {
            let esig = bitcoin::ecdsa::Signature { signature: sig, sighash_type: EcdsaSighashType::All };   // 0.32 field names
            psbt.inputs[i].partial_sigs.insert(pk, esig);
            signed_inputs += 1;
        }
    }
    if signed_inputs == 0 {
        return Err(JsValue::from_str("no inputs matched this seed's keys (checked fingerprint and derived pubkey)"));
    }
    Ok(psbt.serialize().iter().map(|b| format!("{:02x}", b)).collect::<String>())
}


// ── Phase C-3 (S32): OFFLINE RECEIVE ADDRESS — pure key math. Derives the
// standard house path m/84'/0'/0'/0/{index} to a p2wpkh address. The page
// owns index continuity via lij_onchain_recv_index (the same key the
// online wallet already reads). BIP39 passphrase empty (house standard).
#[wasm_bindgen]
pub fn derive_receive_address(mnemonic: &str, index: u32) -> Result<String, JsValue> {
    use bitcoin::bip32::{DerivationPath, ExtendedPrivKey};
    use bitcoin::secp256k1::Secp256k1;
    use std::str::FromStr;
    let m = bip39::Mnemonic::parse_normalized(mnemonic.trim())
        .map_err(|e| JsValue::from_str(&format!("mnemonic: {e}")))?;
    let seed = m.to_seed("");
    let secp = Secp256k1::new();
    let root = ExtendedPrivKey::new_master(bitcoin::Network::Bitcoin, &seed)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let path = DerivationPath::from_str(&format!("m/84'/0'/0'/0/{index}"))
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let child = root.derive_priv(&secp, &path)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let pk = bitcoin::PublicKey::new(child.private_key.public_key(&secp));
    let addr = bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(pk.inner), bitcoin::Network::Bitcoin);   // 0.32: infallible
    Ok(addr.to_string())
}


// ── S33 B2 rider: ACCOUNT ZPUB EXPORT — pure key math, no state. Derives the
// account node m/84'/0'/0', serializes the xpub, and re-versions the four
// prefix bytes to zpub (0x04b24746) so watch-only coordinators (Sparrow,
// BlueWallet, Electrum) import it directly. Kills the golden-gate step-0:
// no more typing the 12 words into an offline machine to build a watcher.
/// v213 (evil-LSP reserve dial): the reserve the user demands the LSP keep
/// on its side, ppm, NEW channels only. Clamped 0..=50_000 (5% cap); 0 =
/// LDK's 1,000-sat floor. Free fn — callable before any wallet exists so
/// the boot re-apply lands ahead of create/restore (JIT accepts read the
/// ChannelManager config captured at construction). Returns the APPLIED
/// (clamped) value.
#[wasm_bindgen]
pub fn set_lsp_reserve_ppm(ppm: u32) -> u32 {
    let clamped = ppm.min(50_000);
    lij_core::node::LSP_RESERVE_PPM.store(clamped, std::sync::atomic::Ordering::Relaxed);
    clamped
}

/// v216 (S36, O6 fee headroom → exact-fee): the user's fee-race margin in
/// sats — subtracted once at the aggregate inside max_sendable_sats. Page
/// persists (WALLET → Controls dial) and boot-applies before any wallet
/// exists (free fn, LSP-reserve pattern). Clamped 0..=5,000. Returns applied.
/// S45 (DP): Dials → Speed up slow closes — Off / Automatic (default Off).
#[wasm_bindgen]
pub fn set_coop_cpfp_auto(on: bool) -> bool {
    lij_core::node::COOP_CPFP_AUTO.store(on, std::sync::atomic::Ordering::Relaxed);
    on
}

/// v312 (S57, DP ruling (a)): the last inbound open refused because its channel type was anchors —
/// {"at_ms": n, "funding_sats": n}; at_ms 0 = none since this page loaded.
#[wasm_bindgen]
pub fn anchors_refused_json() -> String {
    format!("{{\"at_ms\":{},\"funding_sats\":{}}}",
        lij_core::node::ANCHORS_REFUSED_AT_MS.load(std::sync::atomic::Ordering::Relaxed),
        lij_core::node::ANCHORS_REFUSED_SATS.load(std::sync::atomic::Ordering::Relaxed))
}

/// v363 (wallet trusts LSP — THE WATCH): sats this wallet owns in inbound zero-conf channels whose funding nobody has
/// seen for 30 minutes (the provider took the payment and has not published), the channel count, since when (unix ms;
/// 0 = nothing to say), and the channels dropped as never funded since this page loaded.
#[wasm_bindgen]
pub fn jit_funding_watch_json() -> String {
    use std::sync::atomic::Ordering::Relaxed;
    format!("{{\"unpublished_sats\":{},\"unpublished_channels\":{},\"since_ms\":{},\"never_funded_drops\":{}}}",
        lij_core::node::JIT_UNPUBLISHED_SATS.load(Relaxed),
        lij_core::node::JIT_UNPUBLISHED_CHANNELS.load(Relaxed),
        lij_core::node::JIT_UNPUBLISHED_SINCE_MS.load(Relaxed),
        lij_core::node::JIT_NEVER_FUNDED_DROPS.load(Relaxed))
}

#[wasm_bindgen]
pub fn set_fee_margin_sats(sats: u32) -> u32 {
    let clamped = sats.min(5_000);
    lij_core::node::FEE_MARGIN_SATS.store(clamped as u64, std::sync::atomic::Ordering::Relaxed);
    clamped
}

#[wasm_bindgen]
pub fn derive_account_zpub(mnemonic: &str) -> Result<String, JsValue> {
    use bitcoin::bip32::{DerivationPath, ExtendedPrivKey, ExtendedPubKey};
    use bitcoin::secp256k1::Secp256k1;
    use std::str::FromStr;
    let m = bip39::Mnemonic::parse_normalized(mnemonic.trim())
        .map_err(|e| JsValue::from_str(&format!("mnemonic: {e}")))?;
    let seed = m.to_seed("");
    let secp = Secp256k1::new();
    let root = ExtendedPrivKey::new_master(bitcoin::Network::Bitcoin, &seed)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let path = DerivationPath::from_str("m/84'/0'/0'")
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let acct = root.derive_priv(&secp, &path)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let xpub = ExtendedPubKey::from_priv(&secp, &acct);
    let mut data = xpub.encode();
    // zpub version bytes per SLIP-132 (BIP84 mainnet public).
    data[0] = 0x04; data[1] = 0xb2; data[2] = 0x47; data[3] = 0x46;
    Ok(bitcoin::base58::encode_check(&data))   // 0.32 name
}


// ── S32 FORENSICS: PSBT KEY-MATCH PROBE — no signing, no state. Reports
// our master fingerprint and, per input, every bip32_derivation keysource
// (fingerprint + path) the coordinator recorded, with a match flag. Built
// because a sign attempt returned byte-identical output while claiming
// success — the data, not a theory, will name the mechanism.
#[wasm_bindgen]
pub fn psbt_probe(mnemonic: &str, psbt_hex: &str) -> Result<String, JsValue> {
    use bitcoin::bip32::ExtendedPrivKey;
    use bitcoin::psbt::Psbt;
    use bitcoin::secp256k1::Secp256k1;
    let m = bip39::Mnemonic::parse_normalized(mnemonic.trim())
        .map_err(|e| JsValue::from_str(&format!("mnemonic: {e}")))?;
    let seed = m.to_seed("");
    let secp = Secp256k1::new();
    let root = ExtendedPrivKey::new_master(bitcoin::Network::Bitcoin, &seed)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let our_fp = root.fingerprint(&secp).to_string();
    let ph = psbt_hex.trim();
    if ph.is_empty() || ph.len() % 2 != 0 || !ph.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(JsValue::from_str("hex: invalid"));
    }
    let bytes: Vec<u8> = (0..ph.len()).step_by(2)
        .map(|i| u8::from_str_radix(&ph[i..i + 2], 16).unwrap_or(0)).collect();
    let psbt = Psbt::deserialize(&bytes)
        .map_err(|e| JsValue::from_str(&format!("psbt: {e}")))?;
    let mut inputs = Vec::new();
    for (idx, inp) in psbt.inputs.iter().enumerate() {
        let mut entries = Vec::new();
        for (pk, (fp, path)) in inp.bip32_derivation.iter() {
            let derived = root.derive_priv(&secp, path).ok()
                .map(|c| bitcoin::PublicKey::new(c.private_key.public_key(&secp)).inner.to_string())
                .unwrap_or_else(|| "derive_failed".to_string());
            entries.push(serde_json::json!({
                "pubkey": pk.to_string(),
                "derived_pubkey": derived,
                "derived_matches_hint": derived == pk.to_string(),
                "fingerprint": fp.to_string(),
                "path": path.to_string(),
                "fp_matches_ours": fp.to_string() == our_fp,
            }));
        }
        let has_wu = inp.witness_utxo.is_some();
        let is_wpkh = inp.witness_utxo.as_ref().map(|o| o.script_pubkey.is_p2wpkh()).unwrap_or(false);
        inputs.push(serde_json::json!({
            "input": idx,
            "partial_sigs": inp.partial_sigs.len(),
            "has_witness_utxo": has_wu,
            "is_p2wpkh": is_wpkh,
            "derivations": entries,
        }));
    }
    let out = serde_json::json!({ "our_master_fp": our_fp, "inputs": inputs });
    Ok(out.to_string())
}
