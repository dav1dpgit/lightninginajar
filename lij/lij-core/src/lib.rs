// lij-core: Lightning-in-a-Jar core library
// Forked from MutinyWallet/mutiny-node (MIT License)
//
// What we kept:    LDK channel management, key generation, invoice handling,
//                  BDK on-chain wallet, Rapid Gossip Sync
//
// What we removed: Nostr, Fedimint, hardcoded Voltage/Zeus LSP endpoints,
//                  Mutiny VSS (Spiral) backup service, social features
//
// What we added:   Configurable LSP registry (any Umbrel clearnet node),
//                  Cloudflare KV backup endpoint (your Worker),
//                  Open LSP switching via LSPS1/LSPS2 protocol

pub mod perf;   // v379 (S71): the engine's own record of long stretches and of each send's timeline — a diagnostic
pub mod error;
pub mod key;
pub mod persisted_counter;
pub mod signer;
pub mod storage;
pub mod lsp;
pub mod lsps2;
pub mod node;
pub mod push;   // v280 (S49): Push Key — the pure half (link, pair, records)
pub mod offers;          // BOLT 12 STEP 1 — the wallet pays an offer (docs/design/bolt12/step1-r1.md); prepared, not released
pub mod offers_recv;     // v409, BOLT 12 STEP 2a — this wallet's own offer, paid while the wallet is closed (docs/design/bolt12/step2a-r3.md)
pub mod offers_stage0;   // BOLT 12 STAGE 0 — TEST BRANCH ONLY (docs/design/bolt12/stage0-r1.md)
pub mod parts_wait;   // v403 (S74): the parts of a payment that wait for the rest, and when they go back — by the clock
pub mod peer;
pub mod persist;
pub mod channel_state_file;   // v365 (S68): the channel state file — the manager and the channel records in one 65,531-byte encrypted file (BOLT #1110's size), with the spill rule
pub mod state_statement;   // v382 (S71): the wallet's signed statement of its channel records' update numbers — the provider keeps the highest and gives no pass to a wallet behind it
pub mod seed_vault;
pub mod wallet;
pub mod types;
pub mod broadcaster;
pub mod fee_estimator;
pub mod chain_filter;
pub mod cooperative_chain_msg;
pub mod cooperative_chain_handler;
pub mod sent_log;
pub mod inside;   // v386 (S72): the end of every sent Lightning payment, written down when the engine learns it
pub mod wait;   // v385 (S72): every wait in the engine, on the browser's own timer — one function
pub mod lijox_rpc;   // v383 (S72): requests inside the Lightning connection — LSPS0, message 37913 (docs/design/routes/f2-r1.md)
pub mod check_conn;   // v389 (S72, F2b): the checks before connecting, on a short connection under a one-time key
pub mod registry_check;   // v392 (S72, F): the wallet's own check of a provider's signature on its registry record (docs/design/routes/sigcheck-r1.md)
pub mod chain_coordinator;
pub mod cooperative_chain_bridge;
pub mod independent;
pub mod http_stub;
pub mod sync_state;
pub mod priority_scan;
pub mod cold_start;
pub mod onchain_scan;
pub mod onchain_send;
pub mod coin_select;   // v281 (S50, coin control): DP's one pick rule — smallest single coin that covers, else largest first
pub mod silent_payment;
pub mod sp_scan;   // v287 (S50, SP receive): the upward sweep over the box's tweak index + the mempool leg
pub mod tx_store;   // v298 (S52, DP #2): the wallet's own transactions, kept whole — the drill-down reads them, no explorer asked
pub mod invoice_facts;   // v303 (S54, DP): a BOLT11 invoice's payee, amount, hash — read and signature-checked, for the page to check before paying
pub mod nwc;   // v286 (S50, NWC cut N1): NIP-44 v2, Nostr events, the connections and limits — the pure half
pub mod lnurl_auth;   // v350 (S61): LNURL-auth — the wallet as a login (LUD-04/05), the pure half
pub mod channel_open;
pub mod tier2;
pub mod tier2_sync;
pub mod tier2_wallet;
pub mod close_attempt;
pub mod closed_channel_log;
pub mod closed_channel_watcher;
pub mod sweeper;
pub mod registry_client;
pub mod black_start;   // v275 (S48, DP): BLACK START BS1 — the sealed, signed escape kit (docs/black-start-standard.md)
pub mod kit_merge;   // v313 (S57, DP 17:55): the Black start kit across copies (docs/design/black-start/kit-merge-r1.md)
pub mod bip86;   // v314 (S57, DP 21:36 — joinstr-fit-r5, the wallet side, step 1): BIP86 taproot addresses for pool exits
pub mod musig;   // v315 (S57, DP 21:53 "Go on 1 & 2" — joinstr-fit-r5 step 2): the wallet's MuSig2 signer (BIP-327), nonces once, in memory only
pub mod tatara;   // S58 (DP 2026-10-12 19:11 "Go on Step 3"): LIJOX's Tatara — the pool core's checks (S4, S5, S6, S10); not yet used by the wallet
pub mod progress;   // v346 (S59 Thu, DP 17:13): the restore's progress — the Offline room's and the boot's read of the saved channel state, step by step, for the page to show
pub mod cancelled_open;   // v277 (S48, DP): the cancelled-open sweep's honest proof (history + quorum + a two-hour floor)
pub mod move_close;   // v397 (S73, DP 2026-11-28 "Go with Way 2."): the old channel's cooperative close pays the new channel's funding — the one record and THE RULE AT THE SIGNATURE (docs/design/balance-transfer/balance-transfer-r4.md, -r5.md)
pub mod move_target;   // v394 (S73, the balance transfer between providers): the provider this wallet is moving to — one record, for the length of the move (docs/design/balance-transfer/balance-transfer-r2.md)
pub mod inflight;   // v360 (S66, DP 21:28 "Go"): Black start — the in-flight payment collect (the kit's `htlcs` leg); docs/design/black-start/in-flight-collect-v0.1.md
pub mod jit_funding;   // v363 (S67, DP 2026-11-04 "Go on all"): wallet trusts LSP — the never-funded JIT channel rule, the audit, the watch; docs/design/jit-trust/wallet-trusts-lsp-v0.1.md §6
pub mod onchain_pay;   // v361 (S66, DP 23:12 "Go on Phase 1"): Lightning pays on-chain — the wallet's pure half (the hand-over script, the release, the record); docs/design/onchain-pay/lightning-paying-onchain-v0.6.md
pub mod tower;   // v372 (S69, DP "Go on both"): LIJOX watch duty W2 — the wallet's side of the tower: penalty transactions at two fee rates, encrypted for a tower (teos-v1), the upload queue, a key per tower from the 12 words; docs/lijox-watch-standard-r1.md §2
pub mod subscriptions;   // S71 (DP 2026-11-19 14:47 "Go on all subscription work"): LIJOX Subscriptions — the pure half (docs/design/subscriptions/lijox-subscriptions-r2.md)
pub mod subs_seller;      // S71: a LiJ wallet user who sells — the seller's records, signatures and the take-or-send-back decision (format §13)

