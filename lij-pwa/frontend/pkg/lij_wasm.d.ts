/* tslint:disable */
/* eslint-disable */

export class LijWalletHandle {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * S21 build #1 (ledger reconciler): expose LDK's recent outbound
     * payments for the startup RECENT backfill. JSON array of
     * {state, payment_id, payment_hash?, total_msat?}. try_lock — the
     * frontend retries on a stagger, never blocks the UI thread.
     * v189 (S29): abandon a stuck outbound payment by PaymentId hex, as
     * reported by list_recent_payments_json. Makes ledger retirement
     * terminal in LDK, so Pass-2 backfill can never resurrect a ghost
     * after a history clear.
     */
    abandon_payment_by_id(payment_id_hex: string): void;
    active_lsp_json(): string | undefined;
    /**
     * v309 (S56, DP 2026-10-06 "Go"): the cloud copy for these words, pulled and written with the words alone — no
     * node built, nothing running that could write over it. The restore screen's Continue and "Use the cloud copy"
     * run it at the passphrase, the way a device file is loaded (v952). Resolves to
     * {"channels":n,"version":v,"saved_at_ms":t}; REJECTS with "NO_COPY", "FETCH: …" (no answer — nothing was changed)
     * or "CORRUPT: …" (the copy does not open — nothing was written).
     */
    static adopt_cloud_backup(mnemonic: string, config_json: string): Promise<any>;
    /**
     * v365 (S68, the channel state file): write a held file's manager and records into storage with the words alone,
     * no wallet built — see LijWallet::apply_channel_state_file. Returns {"records":n}.
     */
    static apply_channel_state_file(mnemonic: string, config_json: string, file_hex: string): string;
    background_tick(tick_count: bigint): void;
    backup(): Promise<any>;
    /**
     * v319: take the number of this phone's own outstanding upload as the phone's (the cloud holds that copy; its OK
     * was lost) — the note is read, its number committed (upward only), the note cleared. Returns the number taken,
     * 0 when no note stands. Never takes a number from the page: only the one this phone itself sent.
     */
    backup_adopt_own(): bigint;
    /**
     * v309 (S56): the cloud's number when it refused this phone's copy as older; 0 = no refusal. The page shows it
     * once and offers "Use the cloud copy" (adopt_cloud_backup at the next unlock) or "Replace the cloud copy with this
     * phone" (backup_replace_cloud).
     */
    backup_conflict(): bigint;
    /**
     * Manually push the current encrypted wallet state to all enabled backup
     * sinks (scenario-A backup). Returns `{"ok":true}`. This is the "Back up
     * now" action and our round-trip test entrypoint; automatic triggers will
     * reuse the same `LijWallet::backup()` path.
     */
    backup_now(): Promise<any>;
    /**
     * v359 (S65, DP's item 8 — the erase screen with the cloud copy Off): has the wallet's state changed since the
     * last backup took the flag? Reads the mirrored flag (storage::DirtyFlag; survives a reload). With the cloud copy
     * On the push takes it within a tick, so this answers "false" almost always; with the cloud copy Off only
     * backup_take (the device save) takes it — "true" then means the last backup file may be behind this phone.
     */
    backup_pending(): boolean;
    /**
     * v268 (S48, DP): the words screen's question, asked BEFORE anything is written — see
     * LijWallet::backup_probe. Resolves to {"found":true,"channels":n,"version":v} or
     * {"found":false}; REJECTS with the reason when the service gave no answer (no
     * connection, service down) — the page treats that as a third outcome, never as "none".
     */
    static backup_probe(mnemonic: string, config_json: string): Promise<any>;
    /**
     * v309 (S56): the person's decision to replace a newer cloud copy with this phone's state — the cloud's number
     * is taken as the phone's (the next copy is one above it) and one upload runs now.
     */
    backup_replace_cloud(): Promise<any>;
    /**
     * v359: "Save backup to device" took the state — the page calls this right after export_backup_blob succeeded and
     * ONLY with the cloud copy Off (with it On the cloud push owns the flag). Answers what the flag was.
     */
    backup_take(): boolean;
    /**
     * v275 (Black Start): the sealed, signed push — see node::black_start_bundle_json. Read-only.
     */
    black_start_bundle_json(): string;
    /**
     * v313: the merged, sealed, signed push — see node::black_start_bundle_merged_json. Read-only.
     */
    black_start_bundle_merged_json(held_json: string, chain_json: string): string;
    /**
     * v276 (Black Start): the kit's fingerprint — {"fp","channels"}; cheap, no signing. try_lock.
     */
    black_start_fingerprint_json(): string;
    /**
     * v211 (ESCAPE KIT): per-channel signed latest holder commitment
     * ("THE CLOSE") + pre-signed to_local sweep ("THE COLLECT",
     * nSequence = to_self_delay, two feerates — no RBF after the fact),
     * destination = PEEKED m/84 allocator index. Read-only by
     * constitution: nothing broadcast, nothing queued, counter not
     * advanced, state unchanged. Runs on the offline read-only instance.
     * Returns the kit as a JSON string.
     * v275 (Black Start): the NIP-06 identity — {"npub","pubkey"}. try_lock — WALLET_BUSY.
     */
    black_start_identity_json(): string;
    /**
     * v313 (the kit across copies): which outpoints the chain must be asked about before a merge — see
     * node::black_start_merge_plan_json. Read-only.
     */
    black_start_merge_plan_json(held_json: string): string;
    /**
     * v404 (the public key review, finding 8): the write word this wallet's Black start kit carries to ONE holder —
     * node::black_start_write_word. `holder_pubkey_hex`: that holder's node public key. Read-only; nothing is stored.
     */
    black_start_write_word(holder_pubkey_hex: string): string;
    /**
     * Stage 0: each channel's facts for a hidden route through the provider.
     */
    bolt12_stage0_channels_json(): string;
    /**
     * Stage 0: the record of onion messages out and in, and whether the test switch was on at this start. With the
     * wallet busy the record alone is given (it is its own; it needs no lock).
     */
    bolt12_stage0_log_json(): string;
    /**
     * v166 (#29-4b): RBF-replace one of OUR pending on-chain sends at a
     * higher fee. Same inputs, same destination; the delta comes out of the
     * change. The engine enforces BIP-125 economics and answers with
     * actionable minimum/maximum sat/vB messages on violation.
     */
    bump_onchain_send(old_txid: string, new_fee_rate_sat_per_kw: number): Promise<any>;
    /**
     * Background tick — JS calls every second to keep LDK alive.
     * Handles peer keepalives, channel maintenance, and event processing.
     * S30 (v199): read the chain flight recorder — the ChainCoordinator's
     * event ledger (tip advances, stale drops, confirmations, independent
     * observations, with heights). Read-only diagnosis surface.
     */
    chain_events_json(limit: number): string;
    /**
     * v365: build the channel state file now — see node::channel_state_file_build_json. Saves the manager first.
     */
    channel_state_file_build_json(min_version: number): string;
    /**
     * v365: a held file against this copy — see channel_state_file::compare. Read-only.
     */
    channel_state_file_compare_json(file_hex: string): string;
    /**
     * v365: this copy's channel state fingerprint ("" = no channel state yet). Read-only.
     */
    channel_state_fp(): string;
    /**
     * v302 (S54): the Address watcher row's Save check — resolves to the server's tip height when `base` is a
     * clean https address answering as an Esplora server (/blocks/tip/height, then /address/<a never-funded probe
     * address>/utxo); rejects with the reason otherwise. Nothing of the user's is sent.
     */
    check_watch_server(base: string): Promise<any>;
    claimed_payments_json(): string;
    /**
     * Initiate a cooperative close. Synchronous from JS perspective —
     * returns once shutdown is sent. Actual close confirmation arrives
     * later via the closed-channels list.
     */
    close_channel(channel_id_hex: string): void;
    /**
     * v397 (DP 2026-11-28 "Agreed, do this." — a speed choice at the close for a channel the wallet opened): the
     * cooperative close asking for a closing fee of at least `sat_per_vb`. It counts only where this wallet pays the
     * closing fee (a channel it opened); on a channel the provider opened the provider pays and names the fee.
     * 0 = `close_channel`.
     */
    close_channel_at_rate(channel_id_hex: string, sat_per_vb: number): void;
    /**
     * TEMP diagnostic: dump the close-event log — every ChannelClosed reason and
     * every coop/force close invocation, with timestamps, so the close SEQUENCE
     * for a channel is visible. Remove with the rest of the temp diagnostics.
     */
    close_event_log(): string;
    /**
     * S24 Build 13: per-channel close values (see lij-core close_values_json).
     */
    close_values_json(): string;
    /**
     * v393: the wait a channel's money has after a close by force — `[{"channel_id","own_close_delay","anchors"}]`
     * (node::close_waits_json). WALLET_BUSY when the engine cannot be asked this instant.
     */
    close_waits_json(): string;
    /**
     * v309 (S56): what the cloud holds for this wallet — {"found":true,"channels":n,"version":v,"saved_at_ms":t} or
     * {"found":false}; REJECTS when the service gave no answer. Nothing is written. The warning before a device file
     * is loaded compares the file's date and number with these.
     */
    cloud_backup_info(): Promise<any>;
    /**
     * v310 (S57, DP 2026-10-07 "Go with … 1"): the cloud copy's number and date only — {"found":true,"version":v,
     * "saved_at_ms":t} or {"found":false}; REJECTS when the service gave no answer (or has no /backup/meta). The page
     * compares the number with this phone's before the first connection to the provider; nothing is pulled or written.
     * v319 (S57, DP 2026-10-08 14:40 "Go"): the answer adds "fingerprint" (the stored copy's, or null) and "own" —
     * true when the cloud's copy is THIS PHONE'S OWN UPLOAD: its number and fingerprint are the ones this phone noted
     * before an upload whose OK never arrived (the app put away mid-upload). The page then takes the number
     * (backup_adopt_own) and connects with no warning; a copy this phone never sent reads own:false as before.
     */
    cloud_backup_meta(): Promise<any>;
    /**
     * v281 (S50, coin control): mark one coin. `req` is JSON {"txid","vout", "frozen"?:
     * bool, "note"?: string} — a field left out is left alone; a note is cleaned and
     * capped at 120 code points in the engine. Answers the coin's mark as stored (JSON
     * {"txid","vout","frozen","note","ts_ms"}) plus "frozen_count". Written to the
     * marks store (its own encrypted key — a sync in flight cannot clobber it).
     */
    coin_mark(req: string): string;
    /**
     * Connect to a Lightning peer over WebSocket.
     */
    connect_to_peer(pubkey_hex: string, wss_url: string): Promise<any>;
    /**
     * v353 (S63, pathfinding r9 §3d — DP 2026-10-25 "after the 5th failed try, the wallet asks the user whether to keep
     * trying (5 or 10 more), and the failed paths are not forgotten"): more tries of a send whose memory this engine
     * holds. Every pair and node that refused stays avoided; new refusals join them; the attempt numbers continue
     * ("6 of 10"). Refused when nothing is remembered for the invoice (a reload, a Stop, a success).
     */
    continue_payment(bolt11: string, route_endpoint: string, route_macaroon_hex: string, more_tries: number, progress_callback: Function, amount_sats_override?: bigint | null, amount_msat_override?: bigint | null): Promise<any>;
    /**
     * On-chain send (option D, increment 2): P2WPKH spend from the m/84
     * spendable chain, change to m/84'/{coin}'/0'/1/0. `amount_sats` is a JS
     * number (f64 is exact up to 2^53, far above the 2.1e15-sat supply cap);
     * `fee_rate_sat_per_kw` is LDK sat/kilo-weight (use FeeQuote::on_chain_sweep).
     * S45 (DP): plan (send=false) or send (send=true) a CPFP child for a
     * pending cooperative close — the user's Speed up on the on-chain face.
     * Always forced (the user's tap skips the automatic mode's gates).
     * Returns JSON {ok, can, reason, child_fee_sats, parent_rate_vb, target_vb, txid}.
     */
    coop_cpfp(channel_id_hex: string, send: boolean): Promise<any>;
    /**
     * v415 (S77, DP's item 3): "Faster" at a mutual close. The plan (`send == false`) or the speed-up itself, ONLY
     * WHEN IT IS DUE — the chain is asked first whether the close has confirmed; nothing is due while no block has
     * passed since the close and its own fee rate is at or above the fast rate (lij_core::node::coop_fast_due).
     * The answer has coop_cpfp's shape; `can` is false with the reason while nothing is due.
     */
    coop_cpfp_when_due(channel_id_hex: string, send: boolean): Promise<any>;
    static create(config_json: string): Promise<any>;
    create_invoice(amount_sats: bigint | null | undefined, memo: string, expiry_seconds: bigint, lsp_endpoint?: string | null, lsp_route_macaroon?: string | null): Promise<any>;
    /**
     * v0.16 Phase C: create a Lightning invoice with an LSPS2 JIT channel
     * route_hint.
     *
     * Three-phase flow with proper mutex discipline (matches v8 send-path
     * pattern that fixed mutex_no_threads panics):
     *   1. lsps2 get_info — network round-trip, NO wallet lock held
     *   2. lsps2 buy      — network round-trip, NO wallet lock held
     *   3. build invoice  — sync, wallet lock held briefly
     *
     * JS receives the parsed InvoiceWithJitResult as a JSON string. Errors
     * (network failure, validation failure, lock failure) are thrown as JS
     * exceptions.
     *
     * # Example (JS)
     * ```javascript
     * const r = await wallet.create_invoice_with_jit(
     *   BigInt(50000), "Coffee", BigInt(600),
     *   "https://lijox-lsp.lightning-mod.com", route_macaroon,
     * );
     * const result = JSON.parse(r);
     * displayInvoice(result.invoice.bolt11);
     * displayFeeBreakdown(result.jit.human_summary);
     * ```
     */
    create_invoice_with_jit(amount_sats: bigint, memo: string, expiry_seconds: bigint, lsp_endpoint: string, lsp_route_macaroon: string): Promise<any>;
    create_open_invoice_with_jit(memo: string, expiry_seconds: bigint, lsp_endpoint: string, lsp_route_macaroon: string): Promise<any>;
    /**
     * DIAGNOSTICS: monitor census + spend-walker liveness for the on-device
     * status pane (iOS has no console). See node::diagnostics_json.
     */
    diagnostics_json(): string;
    /**
     * Step 3 (S30): drop a tier-2 pending tx by txid — the dead-funding
     * janitor's executioner. The UI judges (Esplora outspend verdicts on the
     * record's spent_outpoints); this removes the record so
     * rebroadcast-until-seen stops and its input reservation releases.
     * Returns {"removed":bool}.
     */
    drop_pending_tx(txid_hex: string): string;
    /**
     * Step 3.6 diagnostic: returns full LDK ChannelDetails as a JSON
     * string. Use from F12 console for inspection when the slim
     * get_channels() output isn't enough.
     */
    dump_channel_details_json(): string;
    /**
     * End relationship with an LSP. Returns JSON array of per-channel
     * outcomes: [{ "channel_id_hex": "...", "ok": true/false, "error": "..." }, ...]
     */
    end_lsp_relationship(lsp_pubkey_hex: string): string;
    escape_export(): string;
    /**
     * v209: the SAME ciphertext the cloud sink receives, returned to the page
     * for a manual device download. Forces a fresh snapshot via the dirty
     * handle; state is unchanged, so the next auto-backup is a cheap no-op.
     */
    export_backup_blob(): string;
    /**
     * Force close a channel. Destructive — UI must confirm first.
     */
    force_close(channel_id_hex: string): void;
    /**
     * Abandon all channels WITHOUT broadcasting (safe recovery from a stale
     * restore). Call this BEFORE reconnecting to peers to avoid the
     * data-loss-protect panic on channel_reestablish. Returns channels closed.
     */
    force_close_all_without_broadcasting(): number;
    /**
     * Force-close ONE channel without broadcasting any tx. For a stranded
     * open whose funding never confirmed (LDK's no-progress watchdog keeps
     * dropping the peer over it). Broadcasts nothing — safe for an
     * unconfirmed funding. Destructive — UI must confirm first.
     */
    force_close_without_broadcasting(channel_id_hex: string): void;
    /**
     * Auto-backup tick: if channel state changed since the last push, snapshot
     * it under the lock, release, then push to enabled sinks UNLOCKED. Cheap
     * no-op when nothing changed; the frontend calls this on a slow debounce
     * interval. Never holds the wallet mutex across the push's `.await`.
     * v250 (S46, DP GO): delete this wallet's cloud copy at every enabled sink.
     * Local state is untouched; the caller decides what follows (the Privacy
     * switch turning Off, or the Erase gate's "delete the cloud copy too").
     * Answers {"ok":true,"forgotten":N,"existed":bool}; an error if every sink refused.
     */
    forget_cloud_backup(): Promise<any>;
    get_balance(): Promise<any>;
    get_chain_status(): string;
    get_channels(): string;
    /**
     * v165 (#29-4a): current fee-rate tiers for the speed picker (JSON).
     */
    get_fee_rates(): string;
    /**
     * On-chain transaction history for the RECENT list. The trusted-node source
     * was removed with the shim; this returns an empty list until Tier 2
     * (client-side BIP158 filter matching) reconstructs history locally. Kept so
     * the frontend RECENT wiring stays stable across the transition.
     * v252 (S46, DP's #20 run): given a transaction id, find the output that pays one of
     * THIS wallet's addresses (receive/change/legacy chains, a 200-wide window from the
     * used frontier) and answer {"found":true,"address":..,"vout":n,"value_sats":..}. Used
     * after recover-close: the LSP names the closing txid, the wallet finds its own
     * output and opens a receive expectation on that address, so the 0-conf watcher shows
     * the return in the mempool and the confirmed card on the block. A words-only restore
     * does not know the pin index; this finds it from the transaction itself.
     */
    identify_own_output(txid: string): Promise<any>;
    /**
     * v221 (DP fire-and-forget): device-file backup import — parses the v209
     * export's StateBlob JSON and injects through the same generic path the
     * cloud restore uses (wrong-seed files fail decryption). Returns
     * {"keys":N}; the page gates live channels and reloads — state applies
     * on the reboot.
     */
    import_backup_blob(blob_json: string): string;
    /**
     * v268 (S48, DP): a device backup file opened with the words only — no node built, no
     * network — so the restore flow can take a file before any state exists on the device,
     * and a phone with no connection can still reach its offline room. Writes the file's
     * channel state; the page reloads after. Returns {"channels":n}.
     */
    static import_backup_file(mnemonic: string, config_json: string, blob_json: string): string;
    /**
     * Session 23 (1b engine half): version of the last vault push, read
     * from KEY_BACKUP_VERSION (u64 BE). Returns 0 when no push has ever
     * happened. Feeds the standing Backup drilldown row
     * ("vault · vNNN · synced").
     */
    last_backup_version(): number;
    /**
     * v383 (S72, DP 2026-11-24 on "Section F"; docs/design/routes/f2-r1.md): ONE REQUEST TO THE PROVIDER INSIDE THE
     * LIGHTNING CONNECTION (LSPS0, message 37913). Resolves to the JSON text {"ok","status","body"} — the same shape
     * for an answer and for a refusal, the body being what the request's web route answers — or, when the path itself
     * failed, {"ok":false,"status":0,"path_error":{"code","message"}}. Rejects with "not_connected" (the provider is
     * not connected: nothing was sent), "timeout" (no answer within `timeout_ms`, 1 to 120 s), "WALLET_BUSY" (try
     * again in a moment) or the engine's refusal of the request. THE WALLET'S LOCK IS HELD ONLY WHILE THE MESSAGE IS
     * QUEUED, never while this waits: the answer arrives as a frame from the provider, and a frame waits for the lock.
     */
    lijox_call(provider_pubkey: string, method: string, params_json: string, timeout_ms: number): Promise<any>;
    /**
     * v383: the path's counts — JSON {sent, answered, refused, path_errors, ended_by_disconnect, cancelled, parts_out,
     * parts_in, ignored, waiting}. Read by Diagnostics → Performance.
     */
    lijox_counts(): string;
    /**
     * v384 (F3a-1): THE PAGE HANDS OVER WHAT A PROVIDER SERVES INSIDE THE CONNECTION — `methods_json` is a JSON array
     * of method names, that provider's own `lijox.hello` answer as the page keeps it. The engine's own requests to
     * the provider in use (the route request, the route report, the outcome check) then go inside the connection
     * for the methods on the list and are not sent as web requests. The whole list for that provider is replaced;
     * "[]" means it serves none. → how many names are kept. Rejects with "WALLET_BUSY" (try again in a moment).
     */
    lijox_served_set(provider_pubkey: string, methods_json: string): number;
    /**
     * Return the closed-channel log as JSON.
     */
    list_closed_channels(): string;
    list_lsps(): Promise<any>;
    /**
     * List currently connected Lightning peers.
     */
    list_peers(): Promise<any>;
    /**
     * v166 (#29-4b): raw pending list for the bump UI (storage-only).
     */
    list_pending_json(): string;
    list_recent_payments_json(): string;
    /**
     * v350 (S61, DP 2026-10-19: the wallet as a login — LNURL-auth): the answer for a site's login challenge. `login_url`
     * is the URL the LNURL decoded to (https, carrying tag=login and k1); the key is made for that site's host alone
     * (LUD-05, m/138'/…), the challenge signed with it (LUD-04). Returns JSON {"domain", "key", "sig"} — the page
     * fetches `login_url&sig=…&key=…` itself. Nothing is paid, nothing else leaves the wallet.
     */
    lnurl_auth_answer(login_url: string, k1_hex: string): string;
    /**
     * Register a Web Push wake subscription (D-1 2c offline-receive). Takes the
     * browser PushSubscription serialized to JSON; signs the `push-subscribe`
     * challenge with the node key and POSTs to the active LSP. The returned
     * Promise resolves on success and rejects with the error string on failure.
     * v352 (S63, the external review's adapter F7): the proof for a signed Lightning-address register or release.
     * `action` is "lnurl-register" (with the hashes JSON the page is about to send; "[]" for a probe) or
     * "lnurl-release". The engine GETs the LSP's single-use challenge and signs it with the node key over the action, the
     * nonce, the pubkey and the record (name + count + a digest of the hashes; the name alone for a release). Resolves
     * to `{node_pubkey, nonce, signature}` for the page to put in its POST body. The key never leaves the engine; the
     * wallet lock is held only to clone the signer, never across the network.
     */
    lnurlp_auth(endpoint: string, action: string, name: string, hashes_json: string): Promise<any>;
    lnurlp_prepare_hashes(count: number, start_hint?: number | null): Promise<any>;
    /**
     * Estimate for the + Add channel UI: spendable on-chain, the MAX channel
     * value openable at this fee rate (spendable − funding fee − anchor
     * reserve), and the floor/reserve constants. Reads the Tier-2 view from
     * local storage; needs no wallet lock.
     */
    lsp_channel_open_estimate(fee_rate_sat_per_vb: number): Promise<any>;
    /**
     * v282: the + Add channel estimate for the CHOSEN coins — `req` JSON {"fee_rate_sat_per_vb",
     * "inputs"?: [{"txid","vout"}]}; max_channel_sats is what exactly those coins can open.
     * A frozen or unknown choice answers {"problem": "…"} with max_channel_sats 0.
     */
    lsp_channel_open_estimate_with(req: string): Promise<any>;
    /**
     * v323 (§13): what an open WOULD spend — `req` JSON {"channel_sats","fee_rate_sat_per_vb","inputs"?:[{"txid","vout"}]}
     * — answers {"inputs","fee_sats","mixed_inputs","links_mixed"} (the sheet's mixed-coin warning: links_mixed) or
     * {"problem"} in plain words. The open's own pick.
     */
    lsp_channel_open_pick(req: string): string;
    /**
     * v355 (S63, Kimi round 2 — DP's F10 and F4/F6 rulings): THE PROOF, generalised. Signs the LSP's single-use challenge
     * over an action from lij_core's fixed list (heartbeat, lsps2-pending, client-prefs, push-claim, push-deliver,
     * push-claim-status, lnurl-note) and a record_id the page assembles from the body it is about to send; the adapter
     * rebuilds the record and refuses anything else. Resolves to `{node_pubkey, nonce, signature}`. An action off the
     * list is refused in the engine — the key is never a general signing oracle.
     */
    lsp_proof(endpoint: string, action: string, record_id: string): Promise<any>;
    /**
     * Dev tool: manually mark a funding transaction as confirmed at a
     * given height. Synthesizes block headers and notifies LDK's chain
     * listeners — pre-Neutrino workaround for the stuck-channel case.
     * Returns the channels list as JSON after the confirmation is processed.
     */
    mark_funding_confirmed(funding_tx_hex: string, confirmed_at_height: number): string;
    /**
     * Pre-maturity closing funds (ChannelMonitor claimable, CSV-locked).
     * See node::maturing_balances_json.
     */
    maturing_balances_json(): string;
    /**
     * Maturing on-chain outputs from channel closes still tracked by the
     * OutputSweeper. Each entry is a force-close to_local (or other spendable)
     * output that has not yet fully landed in the spendable balance. The UI
     * sums these for the balance-card "maturing" subtext and groups them by
     * channel for per-close detail. Returns a JSON array; "[]" before the
     * sweeper is initialized (the narrow pre-init window) or when nothing is
     * maturing.
     *
     * Each entry: { value_sats, status, delayed_until_height, confirmation_height, channel_id }
     *   status "pending_broadcast" — sweep tx not yet broadcast. CSV-locked
     *     while delayed_until_height is in the future; blocks-remaining =
     *     delayed_until_height - tip (the UI computes this against its tip).
     *   status "sweeping"          — sweep tx broadcast, awaiting first
     *     confirmation (≈1 block out).
     *   status "confirming"        — sweep tx confirmed; the funds are landing
     *     in the spendable balance via the normal Tier-2 scan, so the UI does
     *     NOT count these as still-maturing (avoids double-counting).
     */
    maturing_outputs(): string;
    /**
     * v173: the planner's own sendable ceiling — the ONE number every send
     * surface quotes (identical math to mpp_plan's total_usable_sats).
     */
    max_sendable_sats(): bigint;
    maybe_backup(): Promise<any>;
    /**
     * Phase 1b: the attempt's pool channel as the node sees it (PoolChannel JSON), or null — for the Mix screen.
     */
    mix_attempt_channel(attempt_id: string): string;
    /**
     * Phase 1b (§6.2.1; step 11b): the answer to an Out's `open_channel` — open a channel of that size with the
     * provider for this attempt (the node's pool channel; its funding script reaches the attempt on the next tick).
     * A refusal (no provider connection, LDK's) stops the attempt; answers the Out JSON either way.
     */
    mix_attempt_channel_open(attempt_id: string, sats: bigint): string;
    /**
     * Phase 1b (§6.2.3; step 11a): the answer to an Out's `fund_channel` — the channel is saved with the provider's
     * first-commitment signature; the coin signature may follow.
     */
    mix_attempt_channel_saved(attempt_id: string): string;
    /**
     * A coin check's answer (the filter server's /coin JSON through a provider) for one coin the Out asked about. v328:
     * an empty answer (or "{}") = no provider answered — the attempt stops without naming anyone (a phone that cannot
     * reach an answerer is the one with the problem); only an answer that came back can fail a coin.
     */
    mix_attempt_coin(attempt_id: string, ask: string, answer: string): string;
    /**
     * v336 (Phase 2a): a coin check with no provider — this wallet's own explorers (the independent quorum) answer
     * for one coin the Out asked about: known and confirmed, the output as registered (value and script), unspent.
     * No answer from the explorers = no answer (the attempt stops naming no one, as with a provider's silence).
     * Answers the Out JSON after the result reaches the attempt.
     */
    mix_attempt_coin_quorum(attempt_id: string, ask: string): Promise<any>;
    /**
     * The creating phone ("create" notice): `start` JSON {"seat_pk","attempt_id","size","peers","relay","sizes",
     * "max_fee_sat_vb","refused"?}, the pool's fee rate, and the other opened seats' keys (JSON array). Answers {"out",
     * "announcement","relay_filter","pool_pk"} — the page hands the announcement to the provider (announce), then joins
     * the relay with the token.
     */
    mix_attempt_create(start: string, fee_rate_sat_vb: number, seat_pks: string): string;
    /**
     * The attempt is over for this page (done, stopped, or the app moved on): its keys leave memory.
     */
    mix_attempt_end(attempt_id: string): boolean;
    /**
     * An event the page read from the pool's relay. Answers the Out JSON ({"relay","payout","checks","save"(null),
     * "funding_signed","complete","stopped","phase"}).
     */
    mix_attempt_event(attempt_id: string, event: string): string;
    /**
     * A joining phone ("announcement" notice): `start` as for create, and the announcement. Answers {"out",
     * "relay_filter","pool_pk"} — or the refusal in plain words (a pool not the provider's, fees above the limit…).
     */
    mix_attempt_join(start: string, announcement: string): string;
    /**
     * v339 (DP 2026-10-14 22:29): this phone leaves a running attempt on purpose — before its coin signature. The
     * members are told at once (an abort), the attempt stops with nothing moved and nobody named; the record, if
     * written, is wiped. Answers the Out JSON (its `stopped`). After the coin signature nothing happens.
     */
    mix_attempt_leave(attempt_id: string): string;
    /**
     * Phase 1b (v0.10 §6.2.1; step 11a): the answer to an Out's `open_channel` — the opened channel's funding script
     * (P2WSH, hex) is this phone's payout; the registration goes out.
     */
    mix_attempt_payout(attempt_id: string, funding_spk_hex: string): string;
    /**
     * The clock, every second or so while the attempt runs. Phase 1b: and the pool channel's news from the node —
     * its funding script (→ the payout registered), the provider's signature with the manager written (→ the coin
     * signature may follow), a close (→ the attempt stops).
     */
    mix_attempt_tick(attempt_id: string): string;
    /**
     * v333: the speed-up itself — the quote taken afresh, this phone's payout spent alone to a fresh m/86 address of
     * this wallet's (marked mixed, as the payout was), signed with the payout's own key, broadcast, and recorded among
     * the sends still confirming (TxKind::MixSpeedUp — the row reads "Mix speed-up"). The record's settle check is
     * untouched: the payout's exit still settles the pool. Answers {"txid","child_fee_sats","arrives_sats","address"}.
     */
    mix_bump(record_id: string, target_sat_vb: bigint): Promise<any>;
    /**
     * v333 (S59, DP 2026-10-14 "Bump stuck Mix exits is now-work"; spec v0.10 §6.4): what a speed-up of a record's pool
     * costs at `target_sat_vb` — the unconfirmed part of the chain (the funding and the exits up to this phone's, each
     * asked of the chain servers), the fee it carries, the child's fee that lifts it to the target, and what the new
     * coin carries. Nothing written. Answers the quote JSON (tatara::bump::BumpQuote; "problem" set when no child can
     * be offered — a channel pool, another wallet's payout, an exit already in a block, a rate below today's, a coin too
     * small, a speed-up already on its way).
     */
    mix_bump_quote(record_id: string, target_sat_vb: bigint): Promise<any>;
    /**
     * v327 (From Channel — "Close channel and join"): a channel this phone is closing so that its coin joins a pool —
     * `req` JSON {"channel_id","provider_pk","endpoint","size","payout":{"to":"this_wallet"},"rate_at_join","balance_sats"}.
     * Sealed, this phone only; one per channel and, like a seat, one per pool size. The page starts the cooperative close
     * itself and, once the close is in a block, takes the seat with its coin (mix_seat_new) and drops this.
     */
    mix_close_join_add(req: string): void;
    /**
     * v327: drop a close-join (its seat taken, the person left, or the coin cannot cover the pool) — true if it existed.
     */
    mix_close_join_drop(channel_id: string): boolean;
    /**
     * v327: the close-joins on this phone, JSON [{"channel_id","provider_pk","endpoint","size","payout","rate_at_join",
     * "balance_sats","since_ms"}…].
     */
    mix_close_joins(): string;
    /**
     * A new attempt's payout and change, handed out and marked together. `choice` is JSON {"to":"this_wallet"} or
     * {"to":"outside","address":"bc1p…"} (another wallet's taproot address — the room DP asked for; the screen comes
     * later). Answers {"payout_address","payout_spk_hex","payout_index","change_index","change_spk_hex"} or a refusal
     * in plain words.
     */
    mix_hand_out(choice: string): string;
    /**
     * Hold coins for a Mix, or free them. `req` JSON {"coins":[["txid",vout],…],"hold":true|false}. Freeing leaves a coin
     * an unsettled attempt record names held (only its settlement frees it). Answers {"held","freed"}.
     */
    mix_hold(req: string): string;
    /**
     * v326 (v0.10 §8 rule 10): "Keep my coin out of this pool" — `req` JSON {"coins":[["txid",vout]…],"fee_rate_sat_per_kw"}:
     * a coin a signed pool's record holds (the funding never came) is sent, alone, to a new address of this wallet's own
     * (the next change address), which ends that attempt for good; the record is wiped once that send is 6 deep. Only
     * when no setup is running (the page offers it then). Answers the send's result (SendResult JSON).
     */
    mix_keep_out(req: string): Promise<any>;
    /**
     * v327: what "Keep my coin out of this pool" costs — `req` JSON {"coins":[["txid",vout]…],"fee_rate_sat_per_kw"} →
     * {"coin_sats","fee_sats","arrives_sats","sat_per_vb"} or {"problem"} in plain words; nothing written (the send itself,
     * mix_keep_out, hands out the address).
     */
    mix_keep_out_quote(req: string): string;
    /**
     * A provider's notice {body, sig} for a seat, checked against the seat's provider's node key before anything in it
     * is read. Answers the notice (JSON, "type" first) or an error.
     */
    mix_notice(seat_pk: string, body: string, sig: string): string;
    /**
     * v336: a public seat creates a pool on its relay — `peers` people, `fee_rate_sat_vb` (within the seat's own fee
     * limit). Answers {"out", "announcement" (post it on the relay as ["EVENT", e]), "relay_filter", "attempt_id",
     * "pool_id", "pool_pk", "note"}; the phone answers the join requests itself through mix_attempt_event.
     */
    mix_public_create(seat_pk: string, relay: string, fee_rate_sat_vb: number, peers: number): string;
    /**
     * v336: an event read under a public join's filter. Answers {"joined": bool, "rejected": bool, "out", and when
     * joined "relay_filter" (the pool's — switch the subscription) and "pool_pk"}; once joined the attempt runs through
     * mix_attempt_event / mix_attempt_tick as any other. A join that is neither is still waiting.
     */
    mix_public_event(attempt_id: string, event: string): string;
    /**
     * v344 (review 2b #1): would this seat take this room? The full check a join runs (the announcement's signature and
     * options, the size, the fee against the seat's limit, the route, the network) with no side effect — the page lists
     * and auto-joins only rooms that pass, so a stranger's odd-shaped announcement never costs a seat anything.
     */
    mix_public_fits(seat_pk: string, relay: string, pool_event: string): string;
    /**
     * v336 (Phase 2a): a public seat joins a pool the page found on its relay (a signed kind-2022 event: the public
     * Joinstr code's, or another LiJ's public pool). The engine checks the pool against the seat before anything is
     * sent (its size, the fee limit, the network, its timeout; a provider's pool is refused — that goes through the
     * provider), then answers {"out" (the join request to post), "relay_filter" (the join's own key: subscribe to it),
     * "attempt_id", "pool_id", "pool_pk", "note"}. The credentials then come through mix_public_event.
     */
    mix_public_join(seat_pk: string, relay: string, pool_event: string): string;
    /**
     * v345: the join sent again (a fresh event from the same key) while it waits — every 20 s or so within the 90 s.
     * Answers {"out"} to post, or an error when the join is gone or was sent enough.
     */
    mix_public_join_again(attempt_id: string): string;
    /**
     * v336: what a pool announcement the page found on a public relay says (the engine's strict parse: a pool it would
     * refuse is an error here, so the page lists only pools it can join) — {"id","pool_pk","peers","denomination",
     * "fee_rate","timeout","network","lij"}.
     */
    mix_public_peek(pool_event: string): string;
    /**
     * v336: a public join's clock — answers the reason (and forgets the join) when it has waited too long or the pool's
     * own time ran out; null while it may still be answered.
     */
    mix_public_timed_out(attempt_id: string): any;
    /**
     * v325: what Join shows — `req` JSON {"size","coins":[["txid",vout]…],"fee_rate_sat_vb","peers"}: {"size","coin_sats",
     * "fee_sats","change_sats","covers","need_at_limit_sats","peers","fee_rate_sat_vb"} (covers = the coins cover the
     * pool at the fee limit, 1.5 × today's rate) — or {"problem"} in plain words. v327: and "to_miners_sats" (with no
     * change, what is left of the coin goes to the miners — named); and From Channel: {"size","close_sats",…} in place
     * of "coins" quotes the coin a cooperative close of a channel with that balance will pay, with "no_change_band"
     * ([low, top] — the balance that covers the pool at the limit and leaves no change at today's rate) when one exists.
     */
    mix_quote(req: string): string;
    /**
     * At start and after a restore (§9 rule 7): the holds become exactly the coins a seat on this phone
     * (`seat_coins` JSON [["txid",vout],…]) or an unsettled record names. Answers {"freed","added"}.
     */
    mix_reconcile(seat_coins: string): string;
    /**
     * Wipe an attempt record and free its coins — at once for an attempt that ended before this phone's coin
     * signature (§9 rule 3). Marks the backup dirty (a record wiped is an upload trigger); the page pushes a clean kit
     * twice when this answers true.
     */
    mix_record_wipe(id: string): boolean;
    /**
     * v325: the attempt records as the Mix screen shows them: [{"id","size","payout_index","saved_ms"}…]. v327: and
     * "inputs" (this phone's coins in the pool), "coin_sats", "state" ("waiting" | "funded" | "kept_out").
     */
    mix_records(): string;
    /**
     * How many attempt records this phone keeps (0 = the settle pass has nothing to do).
     */
    mix_records_count(): number;
    /**
     * A seat's request to its provider, signed by the seat key: `ask` JSON {"action": checkin|leave|pause|resume|open|
     * report|announce|backup, "attempt_id"?, "outcome"?, "announcement"?, "funding_hex"?, "exits"?}. Answers the POST body.
     */
    mix_seat_body(seat_pk: string, ask: string, ts: bigint): string;
    /**
     * The provider answered the seat request: its id.
     */
    mix_seat_confirm(seat_pk: string, seat_id: string): void;
    /**
     * Leave (or a refused or removed seat): the seat goes, its coins are freed (unless an unsettled record names one).
     */
    mix_seat_drop(seat_pk: string): boolean;
    /**
     * Join: a seat on the provider's waiting list. `req` JSON {"provider_pk","endpoint","size","coins":[["txid",vout]…],
     * "payout":{"to":"this_wallet"}|{"to":"outside","address"},"rate_at_join","ts"}. The seat's key is fresh; the coins
     * are held from now. Answers {"seat_pk","body"} — POST body to the provider's /tatara/seat, signed by the node key.
     */
    mix_seat_new(req: string): string;
    /**
     * This phone's seats, without their secrets: [{"seat_pk","seat_id","provider_pk","endpoint","size","route","coins",
     * "payout","rate_at_join","since_ms"}…].
     */
    mix_seats(): string;
    /**
     * v325: send a complete pool — the funding, then each exit, in order (`txs` JSON ["hex"…]); "already known" counts as
     * sent; stops at the first refusal (the next spends it). Answers [{"ok","error"}…].
     */
    mix_send(txs: string): Promise<any>;
    /**
     * The chain decides (§8 rule 6; §9 rule 4 — a restored record is watched, never resumed): every record is checked
     * against the wallet's ledger — its exits SENT, in order, once its funding spent this phone's coin (again at most
     * every 10 minutes until the payout is settled; "already known" is fine), WIPED once settled (its coins freed, the
     * backup marked dirty), or watched. A payout to another wallet's address is not in this wallet's ledger: the depth
     * of EVERY exit of that pool is asked of the chain servers, so the question does not single out the payout. Answers
     * the report JSON {"send":[[id,[hex…]]…],"wiped":[[id,why]…],"watching","unreadable","sent":[[id,accepted,refused]…]};
     * the page pushes a clean kit twice when "wiped" is not empty.
     */
    mix_settle(): Promise<any>;
    /**
     * The Tatara key's public half (33 bytes, hex) — what Mix on registers with the provider (door 1). From the 12 words
     * on a path of its own (DP 23:21), never stored. Answers JSON {"tatara_pk", "join_message"} for `ts` (seconds): the
     * page has the node key sign join_message (sign_message) and sends both.
     */
    mix_tatara_pub(ts: bigint): string;
    /**
     * v329: is this transaction known to the network? Asks the independent quorum (tx_known): {"known": true}
     * with "confirmed" and "height" (null in the mempool) — {"known": false} when a reachable server said definitively
     * that it has no such transaction — {"known": null} when the quorum could not answer (proves nothing). The Mix
     * screen offers "Pull my coin back" only on a definite false.
     */
    mix_tx_status(txid: string): Promise<any>;
    /**
     * GIVE THE MOVE UP (before the release). The new channel, never funded, is dropped. If the old channel's close
     * was already asked for, it is not signed for the new channel and ends by the wallet's own close by force.
     */
    move_close_abandon(why: string): string;
    /**
     * BEGIN. `lsp_json` is the registry record of the provider the wallet moves to (the wallet must be connected to
     * it: `connect_to_peer`); `old_channel_id_hex` the channel to move — one its provider opened, from engine v395
     * on, with no payment in flight. Answers the record (`move_close_json`). The steps then go by themselves up to
     * "saved"; the page pushes the Black start kit when that is on and calls `move_close_release`.
     */
    move_close_begin(lsp_json: string, old_channel_id_hex: string): string;
    /**
     * v399 — BEGIN, for a channel THIS WALLET opened. The wallet pays that channel's closing fee, so the fee is fixed
     * here, in whole sats, before anything is opened or closed (`move_close_own_fee` gives the figure for a rate).
     * The new channel's size is the wallet's balance in the old channel less this fee, to the sat; the library signs
     * the closing transaction at this fee and no other. Everything after the begin is as in `move_close_begin`.
     */
    move_close_begin_own(lsp_json: string, old_channel_id_hex: string, closing_fee_sats: number): string;
    /**
     * The move's record — `null` when none, else `{"new_provider","new_provider_name","old_provider",
     * "old_channel_id","amount_sats","new_channel_id","funding_script","promised_txid","promised_vout","state",
     * "failed_why","began_unix","held_unix","live","hold_deadline_secs"}`; `state` is one of opening, named, held,
     * signed, saved, released, done, failed.
     */
    move_close_json(): string;
    /**
     * v399: the fixed closing fee, in whole sats, for a rate in sats per virtual byte (the closing transaction is
     * reckoned at `lij_core::move_close::OWN_CLOSE_VBYTES` virtual bytes).
     */
    move_close_own_fee(sat_per_vb: number): number;
    /**
     * RELEASE (only from "saved"): the wallet signs the closing transaction it noted — the one transaction of the
     * move. After this the move cannot be given up.
     */
    move_close_release(): string;
    /**
     * v394: the move's record for the page — `null` when none, else `{"pubkey","name","payment_hash","min_msat",
     * "set_at_ms","live","ends_at_ms","arrived_msat","refused_msat"}`. `arrived_msat` is what the engine took on the
     * move's hash; `refused_msat` is what it sent back as too little.
     */
    move_json(): string;
    /**
     * v416 (F2): the page's word after it asked the old provider to close one channel (`funding_txo`): `ok` — the
     * provider took the request, the wallet waits `wait_secs` from now; not `ok` — the wallet publishes its own
     * transaction at its next look. Answers the stops.
     */
    move_stop_asked(channel_id_hex: string, ok: boolean): string;
    /**
     * v416 (F2): the old channels of moves that stopped after their close was asked for, closed on this phone
     * without publishing — `[]` when none, else `[{"channel_id","provider","funding_txo","sats","why",
     * "stopped_unix","asked_unix","ask_failed","published_unix","spent_by","confirmed","publish_from_unix",
     * "wait_secs","now_unix"}]`. `publish_from_unix`: when this wallet publishes its own transaction if nobody has
     * closed the channel before (null once a transaction that closes it is seen).
     */
    move_stops_json(): string;
    /**
     * v394: end the move's record — the move is done, or it was given up. Safe when none is stored. (The engine
     * clears it by itself when that provider becomes the provider in use, and stops honouring it after a day.)
     */
    move_target_clear(): void;
    /**
     * v394 (the balance transfer — docs/design/balance-transfer/balance-transfer-r2.md): name the provider this wallet
     * is moving to. `lsp_json` is that provider's registry record as the page holds it and has checked it;
     * `payment_hash` is the move's payment hash (64 hex); `min_msat` is the least this wallet takes on that hash, as
     * decimal text (a millisat amount can pass what a JS number holds exactly). For the length of the move the engine
     * takes a channel that provider opens — under the rules of a channel from the provider in use — and takes the
     * move's payment only when at least `min_msat` arrives. Nothing else changes: no payment is sent, no channel is
     * touched, the provider in use stays. One move at a time: a second call replaces the record. Synchronous;
     * WALLET_BUSY when the engine cannot be asked this instant.
     */
    move_target_set(lsp_json: string, payment_hash: string, min_msat: string): void;
    /**
     * Network-free receive address at `index` (BIP84 m/84'/{coin}'/0'/0/index).
     * Synchronous + offline: derives from the seed only, so receiving never
     * depends on a chain scan. The frontend persists the index and reconciles
     * it upward whenever a scan succeeds, advancing per receive to avoid reuse.
     */
    next_receive_address(index: number): string;
    node_pubkey(): string;
    /**
     * BACKGROUND HINT (D-1 JIT safety): clears the channel-acceptance gate so a
     * backgrounded/offline wallet refuses inbound JIT opens it couldn't claim
     * into. The wallet lock is never held across an await, so try_lock is free
     * at the visibilitychange callback boundary; the event also fires before any
     * grace-period background tick can process an OpenChannelRequest.
     */
    note_background(): void;
    /**
     * FOREGROUND HINT: force the next background tick to re-scan for closes,
     * regardless of cadence phase. Best-effort — silently skips if the wallet
     * is busy (a walk is likely already in flight). See node::note_foreground.
     */
    note_foreground(): void;
    /**
     * A new connection for one app: `req` = JSON {"name","relay"}. Answers {id,name,
     * service_pk,client_pk,uri,info_event} — the uri carries the client secret and is shown
     * once; the info event (13194) is what the page publishes to the relay.
     */
    nwc_add(req: string): string;
    /**
     * The NIP-42 AUTH event (22242) answering the relay's challenge as connection `id`.
     */
    nwc_auth_event(id: number, relay: string, challenge: string): string;
    /**
     * End a connection: `reason` = "revoked" (the user), "switched" (an LSP switch — pass id 0
     * to end every live one). The secret is dropped at once.
     */
    nwc_end(id: number, reason: string): string;
    /**
     * The NWC fee cap, for the wallet user's information: {"floor_sats","percent"} (nwc::fee_cap_msat's two numbers).
     */
    nwc_fee_cap(): string;
    /**
     * Drop an ended connection's row from the list.
     */
    nwc_forget(id: number): void;
    /**
     * The info event (13194) for a connection, re-signed now (the page republishes it when
     * the relay lost it).
     */
    nwc_info_event(id: number): string;
    /**
     * Dismiss — the wallet user's tap on the row of a zap that was not paid or expired.
     */
    nwc_instant_dismiss(request_id: string): void;
    /**
     * The held zaps that may be paid now, oldest first — each with its invoice, for the wallet's one send. A zap past
     * its time or over a limit changes state here and is not handed out. The fee cap of each one is noted.
     */
    nwc_instant_next(): string;
    /**
     * The provider has been told how this zap ended (lijox.nwc_instant_done answered).
     */
    nwc_instant_reported(request_id: string): void;
    /**
     * How a held zap's payment ended. `req`: {"request_id","paid": bool,"why"?: "fee:<fee>:<cap>" | "failed" | …}.
     */
    nwc_instant_result(req: string): string;
    /**
     * Retry — the wallet user's tap on a zap that was not paid.
     */
    nwc_instant_retry(request_id: string): void;
    /**
     * What the page draws and still has to tell: {"instant_on","off_pending","rows":[{request_id, conn_id, app,
     * amount_msat, payment_hash, state, why, taken_ms, until_s, can_retry}], "unreported":[[request_id, outcome]…]}.
     * Rows are the zaps that are not paid: waiting, not paid, expired. No invoice is in it.
     */
    nwc_instant_rows(): string;
    /**
     * The wallet user's choice "Let my provider answer zaps for me". `provider_pubkey`: the provider in use — noted
     * when the choice is turned Off, until that provider has been told (nwc_instant_sync).
     */
    nwc_instant_set_choice(on: boolean, provider_pubkey: string): string;
    /**
     * "Answer at once" for one connection.
     */
    nwc_instant_set_conn(id: number, on: boolean): string;
    /**
     * THE KEYS' MESSAGE, built, encrypted and sent by the engine itself, to the provider IN USE, inside the Lightning
     * connection (lijox_inside: never a web request; `None` = that provider does not serve the method). It asks the
     * provider's memory key, encrypts { on, conns, limits, ts } to it (NIP-44 v2, a one-time key), and sends
     * lijox.nwc_instant_set — once more with a fresh key when the provider answers stale_key (it restarted).
     * → {"ok","offered","held","push","sent"} — `offered` false: the provider does not offer it (its switch is off,
     * its box did not pass its own check, or its release has no such method); null: not known (not reached).
     * NO KEY IS IN THE ANSWER, IN A LOG LINE OR ANYWHERE THE PAGE CAN READ.
     */
    nwc_instant_sync(timeout_ms: number): Promise<any>;
    /**
     * A zap the provider answered is taken over. `req`: {"event": <the request event>, "until_s": <the provider's
     * hold ends>}. Opened whatever its age, kept before this returns. → the held zap WITHOUT its invoice.
     */
    nwc_instant_take(req: string): string;
    /**
     * The connections and limits, for Dials → NWC. JSON {"conns":[{id,name,service_pk,
     * client_pk,relay,created_ms,expires_ms,last_used_ms,ended}], "limits":{…},
     * "paid_today_sats", "live"}. Secrets never appear.
     */
    nwc_list(): string;
    /**
     * Open a request event (kind 23194) fetched from the relay. The connection is found by
     * the event's `p` tag. Answers the `Opened` record (the request's method, invoice, amount,
     * payee, and either `refusal` {code,message} or nothing — then the page fills Send), or
     * an error when the event is not ours / malformed / too old (the page drops it).
     */
    nwc_open(event_json: string): string;
    /**
     * Record an NWC payment once its preimage is in hand: `req` = JSON {"conn_id","msat",
     * "payee","payment_hash"}. Feeds the daily total and the duplicate check.
     */
    nwc_record_paid(req: string): string;
    /**
     * A reply (kind 23195) for the page to publish: `req` = JSON {"conn_id","request_id",
     * "result_type", "result": {…} | null, "error": {"code","message"} | null, "encryption"?}.
     * v290: `encryption` is the opened request's ("nip44_v2" | "nip04") — the reply goes back in kind.
     */
    nwc_reply(req: string): string;
    /**
     * The Dials: JSON {"per_payment_sats","per_day_sats","connection_days","request_ttl_secs"}.
     */
    nwc_set_limits(req: string): string;
    /**
     * Ask an offer for its invoice; the request's id. A refusal reads "offer:<code>"; nothing was sent.
     */
    offer_ask(text: string, amount_msat: number, quantity: number, note: string): string;
    /**
     * D8 — ASK AN OFFER OF A WALLET AT THIS WALLET'S OWN PROVIDER, inside the Lightning connection. Resolves with the
     * request's id when the provider answered there (an invoice, checked and kept for Review — or a refusal in the
     * payee's words; `offer_state` says which), and with "" when this offer is not such a case or the provider gave no
     * answer there: the page then asks by onion message (`offer_ask`). Rejects with "offer:<code>" as `offer_ask` does.
     */
    offer_ask_inside(text: string, amount_msat: number, quantity: number, note: string): Promise<any>;
    /**
     * What an offer says (JSON): payable or why not, description, issuer, amount, expiry, the first node(s).
     */
    offer_facts(text: string): string;
    /**
     * v413 (BOLT 12 Step 3, the paying side): CANCEL A PAYMENT THAT IS HELD AT THIS WALLET'S PROVIDER. The provider
     * takes the payment hash off its list and, when the payment is there, sends it back to this wallet. Resolves with
     * the provider's answer (`{"ok":true,"state":"cancelled" | "not_held" | "let_go"}` — "let_go": it has already gone
     * on to the payee and cannot be called back). Rejects when the provider does not answer.
     */
    offer_hold_cancel(payment_hash: string): Promise<any>;
    /**
     * v413: what this wallet's provider says of a payment it holds for this wallet (`{"state":"listed" | "held" |
     * "let_go" | "cancelled" | "ran_out" | "refused" | "unknown", "blocks_left":n, …}`), for the row's own page.
     */
    offer_hold_state(payment_hash: string): Promise<any>;
    /**
     * v410 (F2): is this code one this wallet made? False while the wallet is busy.
     */
    offer_is_mine(text: string): boolean;
    /**
     * BOLT 12 Step 1, 1b: BEFORE AN OFFER IS ASKED — is the provider connected to the offer's first node? Asks the
     * provider for its peers that take onion messages (`lijox.onion_peers`, inside the Lightning connection) and,
     * when the first node is not among them, asks it ONCE to connect to that node (`lijox.onion_connect`), then
     * looks again. Resolves to JSON: `{"served":false}` when the provider in use has no such method (an adapter
     * before 0.149.0 — the ask then goes ahead as in Stage 0), else lij-core's `offer_reach_json` answer with
     * `"served":true`, `"connect_tried"` and, when a call failed, `"error"`. The wallet's lock is held only while
     * the answers are read.
     */
    offer_reach(text: string): Promise<any>;
    /**
     * v410 (step2a-r6.md): this wallet's code for an amount (msat; 0: the payer chooses) and a memo. Nothing is asked
     * of anyone; the same inputs give the same code. Errors: `offer_recv: no_offer` (no first code yet), and the
     * reasons the wallet cannot have a code at all.
     */
    offer_recv_code(amount_msat: number, memo: string): string;
    /**
     * What was issued for a payment taken on this wallet's offer — `{"amount_msat","note"}` — or "" (also when the
     * wallet is busy this instant).
     */
    offer_recv_paid(hash_hex: string): string;
    /**
     * v411 (Step 2b, D12): THE WALLET USER'S SWITCH "A payment to my multiple use invoice may open a new channel" and
     * their limit for the opening fee in sats (0 keeps the limit). Kept in the wallet; the next `offer_recv_sync`
     * hands them to the provider's helper. Resolves to the state (as `offer_recv_state`).
     */
    offer_recv_set_jit(on: boolean, fee_limit_sats: number): string;
    /**
     * THE AMOUNT CHECK of each payment that waits on this wallet's offer: the helper's record for its hash is asked
     * (lijox.offer_issued) and the engine takes the payment or sends it back (offer_recv_take). Resolves with
     * `[{"hash", "taken"|"ask_again"|"sent_back": true, …}]` — empty when nothing waits.
     */
    offer_recv_settle(): Promise<any>;
    /**
     * Where this wallet's own offer stands (JSON): can / why / offer / stock_is_current / waiting. Asks nobody.
     */
    offer_recv_state(): string;
    /**
     * KEEP THE PROVIDER'S HELPER SUPPLIED. In order: can this wallet have such a code (a usable channel, a provider
     * that passes onion messages and serves the calls) — else nothing is asked; what the helper holds for this wallet;
     * this wallet's offer (its own kept one; else the helper's when it is this wallet's — a restored wallet; else a
     * new one, registered with a full stock); the stock made again when what it was made from changed, or topped up
     * when fewer than 20 entries are free. Resolves with the state (as `offer_recv_state`) plus `synced` and, when
     * something stood in the way, `error`.
     * `make` false: when neither this wallet nor the helper holds an offer of this wallet's, NOTHING is made or handed
     * over (the wallet's user has not asked for such a code yet); true: the offer is made then.
     */
    offer_recv_sync(make: boolean): Promise<any>;
    /**
     * Is a payment waiting for its amount check? One atomic read — the page's tick asks this and nothing else while
     * nothing waits.
     */
    offer_recv_waits(): boolean;
    /**
     * Where a request stands (JSON): asked / invoice (with its facts) / refused (with the payee's words) / no_answer.
     */
    offer_state(id_hex: string): string;
    onchain_history(): Promise<any>;
    /**
     * v281 (S50, coin control): the exact Max at this fee rate — what a one-output send
     * of every sendable coin delivers, from the builder's own candidate set and fee
     * arithmetic (MaxQuote JSON: max_sats, fee_sats, inputs, total_sats, frozen_sats,
     * frozen_count, sat_per_vb). `dest` may be empty while the user is still typing.
     * Storage only, no network.
     */
    onchain_max(dest: string, fee_rate_sat_per_kw: number): string;
    /**
     * v305: the quote for send_onchain_multi — the SAME plan the builder makes (no keys, no network): {"amounts" (the
     * last = its Max when its amount is missing), "total_sats", "fee_sats", "change_sats", "inputs", "spend",
     * "sat_per_vb", "problem" (the builder's refusal in plain words, else null)}. `req` as send_onchain_multi's.
     */
    onchain_multi_quote(req: string): string;
    /**
     * The provider's status row for this payment ({T, handover_address, lock_txids, lock_vout, lock_block, …}), checked
     * against the address H, W, L and T make before it is believed. Returns the record.
     */
    onchain_pay_lock_report(hash_hex: string, report_json: string): string;
    /**
     * The page's marks: `paying` (with the two payment ids), `failed`, `returned` (with a reason).
     */
    onchain_pay_mark(hash_hex: string, state: string, a_payment_id?: string | null, b_payment_id?: string | null, reason?: string | null): void;
    /**
     * Payment A or B of an on-chain pay (`which` = "a" | "b"): the record's own invoice (checked at record_quote; the
     * page cannot substitute one), paid to the provider on the internal self-hop like a Push Key's lock, returning as
     * soon as the HTLC is out — both are hold invoices (A settles when the lock goes, B when the release is in a block).
     * The amount is capped at the record's; the timelock at B's quoted expiry + 6. The record turns `paying` with the
     * payment id. JSON {ok, payment_id, hash} or {ok:false, error}.
     */
    onchain_pay_pay(hash_hex: string, which: string, route_endpoint: string, route_macaroon_hex: string): Promise<any>;
    /**
     * Step 1: the next index → {index, hash, release_pubkey}; the page asks the provider for a quote with them.
     */
    onchain_pay_prepare(recipient_address: string): string;
    /**
     * Step 2: the provider's quote (its JSON as it came), checked, becomes the record (`quoted`). The reserve's return
     * address is the change chain's next unused index (past every reserve index already handed out). Returns the record.
     */
    onchain_pay_record_quote(index: number, quote_json: string, recipient_address: string, amount_sats: bigint, release_fee_sats: bigint, reserve_sats: bigint, provider_pubkey_hex: string, endpoint: string): string;
    /**
     * THE RELEASE: built and signed by the engine from the lock its own walk saw (`lock_seen`), sent through the
     * independent quorum, marked `released`. `rate_sat_vb` 0 = the quoted release fee over the size. The tip is the
     * walk's own top (never the provider's word). Returns {hash, txid, hex, rate_sat_vb, fee_sats, reserve_returned_sats,
     * stop_release_block, broadcast: "ok" | "<why>"}; the page hands `hex` to the provider's /release too.
     */
    onchain_pay_release(hash_hex: string, rate_sat_vb: bigint): Promise<any>;
    /**
     * v362 (Phase 2 — fractional rates; Phase 3 — the speed-up): the same as `onchain_pay_release`, the rate in sat per
     * KILO-vbyte (1.2 sat/vB = 1200). The engine builds the release and its fast copy at twice the rate; the main one is
     * broadcast through the quorum and both are kept on the record (mark_released_v2, with the walk's tip — the block the
     * first release went out at, and the replacement count). On a `released` record this IS the replacement. Returns the
     * engine's JSON plus `broadcast`.
     */
    onchain_pay_release_kvb(hash_hex: string, rate_sat_kvb: bigint): Promise<any>;
    /**
     * Every on-chain pay, newest first (LDK's word on A and B folded in).
     */
    onchain_pay_status_json(): string;
    /**
     * v282 (S50, coin control cut 3): the picker's quote. `req` is JSON {"dest", "fee_rate_sat_per_kw",
     * "inputs"?: [{"txid","vout"}], "amount_sats"?, "fill"?: bool} → CoinQuote JSON (chosen, chosen_sats,
     * max_sats, need_sats, covered, short_sats, fill [...], fill_covers, sendable_sats, frozen_sats,
     * problem). Storage only, no network.
     */
    onchain_quote(req: string): string;
    /**
     * Read-only on-chain wallet summary (D, increment 1): scans the BIP84
     * spendable chain + legacy m/525 residue and returns balance, UTXOs, and a
     * fresh receive address as JSON. Snapshots handles under the lock, then
     * runs the scan UNLOCKED (network I/O), like the backup path.
     */
    onchain_summary(): Promise<any>;
    /**
     * Request a channel from the active LSP via LSPS1.
     * Returns JSON with channel_point (funding txid:output_index) once adapter replies.
     *
     * @param inbound_sats - Channel capacity in satoshis (adapter enforces min/max)
     * @returns Promise<string> - JSON { channel_id, confirmations_required }
     *
     * Implementation note: extracts all needed data from the wallet INSIDE the mutex
     * (synchronous, fast), then releases the lock BEFORE doing the HTTP call.
     * Holding the lock across an `.await` deadlocks with background_tick.
     */
    open_channel(inbound_sats: bigint): Promise<any>;
    /**
     * v206: payments CLAIMED this session, as `[{"hash":"<hex>","sats":N}]`.
     * The frontend ledger completes a pending receive only when its
     * payment_hash appears here — an authoritative claim signal that replaces
     * the balance-delta heuristic. See node::claimed_payments_json.
     * v267: self-funded opens whose funding tx could not be built this session (see
     * node::open_failures_json). try_lock — the page asks again on WALLET_BUSY.
     */
    open_failures_json(): string;
    /**
     * Open an OUTBOUND channel to the active LSP, funded from on-chain balance.
     * `amount_sats` is the channel capacity; `fee_rate_sat_per_vb` is the
     * on-chain fee rate for the funding transaction. Returns a status JSON
     * immediately; the channel opens asynchronously (watch background_tick /
     * channel list for ChannelReady). The funding tx is built + signed by the
     * wallet from its Tier-2 UTXOs and broadcast by LDK — not the adapter.
     */
    open_lsp_channel(amount_sats: bigint, fee_rate_sat_per_vb: number): Promise<any>;
    /**
     * v282 (S50, coin control cut 3): the same open, funded from EXACTLY the chosen coins.
     * `req` is JSON {"amount_sats", "fee_rate_sat_per_vb", "inputs": [{"txid","vout"}, …]}.
     * The coins wait under the open's nonce for LDK's funding event (seconds); a frozen,
     * unknown or short set fails the open there, in plain words, and nothing is spent.
     */
    open_lsp_channel_with(req: string): Promise<any>;
    outstanding_close_attempts(): string;
    /**
     * v403 (C, D): the incoming payments in parts of which a part has arrived and the rest has not, as the engine
     * has them written down — `[{"hash","got_msat","total_msat","parts","first_seen"}]`, the oldest first. The
     * engine sends such a payment back to its sender once it has waited 180 seconds by the clock and the wallet
     * has been connected for 15 seconds with no further part (lij-core parts_wait.rs). "" while the wallet is busy.
     */
    parts_waiting_json(): string;
    peek_channel_index(): number;
    /**
     * Build #4 confirmation instrument: pending-record audit vs the
     * independent quorum. Async — the wallet lock is dropped before any
     * network I/O.
     */
    pending_onchain_audit_json(): Promise<string>;
    /**
     * v379: both records emptied.
     */
    perf_clear(): void;
    /**
     * v379 (S71): the engine's own record of time — JSON {long_ms, stretches:[{at, ms, call, step}],
     * sends:[{hash8, marks:[[what, at]]}], counts:{what: n}} (lij_core::perf). Read by Diagnostics → Performance.
     */
    perf_report(): string;
    /**
     * S21 item 2 (persistence audit): true when load-time stamps showed the
     * manager stale vs monitors (interrupted save). Frontend surfaces honest
     * copy; LDK's protective FC is expected behavior in this state.
     */
    persist_skew_at_load(): boolean;
    /**
     * Step 3.6 (F4): synchronous accessor for the currently-active LSP.
     * Returns the LSP's info as a JSON string, or None when no LSP is set.
     *
     * Unlike list_lsps(), this does NOT do an HTTP fetch — it reads from
     * in-memory state under the wallet mutex, then releases the lock before
     * returning. Safe to call from polling loops without risking the
     * "cannot recursively acquire mutex" panic that hit Step 3.5's hot-fix
     * when getActiveLsp() tried list_lsps() as a fallback.
     *
     * The frontend's getActiveLsp() helper already calls this binding; once
     * this method ships, the LSP fields on Cards 2 and 3 will populate and
     * the LSP relationship card on the Connection screen will render.
     * v400 (first-provider round 1): what ties this wallet to a provider — {needs_choice, known, kept_choice,
     * channels, active} (JSON). `needs_choice` is true only for a wallet with no kept choice, no channel and no
     * provider in use. WALLET_BUSY when the engine cannot be asked this instant.
     */
    provider_choice_json(): string;
    /**
     * S30 (v197) fix-probe: explicit outbound pump. The codebase pumps
     * process_events after inbound bytes, after disconnects, and on the
     * background tick — but never immediately after locally INITIATING an
     * action. A channel open is the one purely self-initiated message in
     * the system; it must not wait for borrowed timing to reach the wire.
     * `do_timer` also fires the peer keepalive tick, extending short iOS
     * sessions through the multi-message funding handshake.
     */
    pump_peer(do_timer: boolean): void;
    /**
     * Archive a force-closed ChannelMonitor by funding outpoint.
     * Returns true if a monitor was archived, false if none existed at the
     * given outpoint. Throws on invalid txid hex or storage failure.
     */
    purge_force_closed_monitor(funding_txid_hex: string, output_index: number): boolean;
    /**
     * The recipient: a pasted or opened link. JSON {hash, secret, expires, amount_sats, lsp_prefix};
     * the page registers (hash, secret) with this wallet's provider and asks the holder to deliver.
     */
    push_accept(fragment: string): string;
    push_in_json(): string;
    /**
     * A link's facts without accepting it (the claim sheet before the tap). JSON or an error string.
     */
    static push_link_parse(fragment: string): string;
    /**
     * The sender pays the provider's hold invoice for the push's hash — the INTERNAL self-hop (the
     * invoice is the active provider's own) — and returns as soon as the HTLC is out: the lock is
     * meant to sit for the window, so there is nothing to wait for here. LDK's later word (settled =
     * taken, failed back = returned) reaches the record through the event latch and push_out_json.
     * JSON {ok, payment_id, hash} or {ok:false, error}.
     * v353 (S63, the first outside review's W2): the lock pays only what the sender was shown — `max_total_msat`
     * (the push's amount + the fee the quote showed) and `max_cltv` (the quote's timelock + a little slack) cap the
     * provider's invoice; a provider asking more, or a timelock past the cap, is refused before anything is sent.
     * An older page passes neither and the lock behaves as before.
     */
    push_lock(bolt11: string, route_endpoint: string, route_macaroon_hex: string, max_total_msat?: number | null, max_cltv?: number | null): Promise<any>;
    /**
     * The page reports a void (the provider failed the unclaimed HTLC back on the sender's signed ask).
     */
    push_mark(hash_hex: string, status: string, payment_id_hex?: string | null): void;
    push_out_json(): string;
    /**
     * "Copy link" later: the key re-derived from the record's index.
     */
    push_out_preimage(hash_hex: string): string;
    /**
     * v188 (S27): OPEN-AMOUNT JIT invoice — zero-amount sibling of
     * create_invoice_with_jit. Same Phase 0-4 choreography; buy carries
     * NO payment_size (variable mode); register_secret sends total_msat=0
     * (the variable sentinel — adapter fills the real total at flush).
     * v195 (S30): LNURLp hash pool — generates preimages inside the wallet,
     * persists them, and returns JSON [{hash, secret}] for LSP registration.
     * Preimages never cross this boundary.
     * v229: `start_hint` = the LSP's next_index for this name (the page passes
     * it from the register probe; undefined/None when the LSP is older).
     * The sender's first step. JSON {index, hash, preimage, amount_sats, expiry, window_secs, fragment}.
     */
    push_prepare(amount_sats: bigint, window_secs: bigint, lsp_pubkey_hex: string): string;
    /**
     * v216 (S36, O6 fee headroom → exact-fee): the scan-time quote. Runs the
     * SAME route-build the send path uses (pure QueryRoutes proxy — verified
     * side-effect-free in adapter code), records any lsp_first_hop_policy
     * sighting into the exact-fee cache, and returns the total sender fee
     * for this invoice/amount. The throwaway PaymentId from prepare is never
     * applied. Resolves to JSON:
     *   {"fee_msat":N,"fee_sats":N,"amount_msat":N,"policy_seen":bool,"synth":bool}
     */
    quote_route_fee(bolt11: string, route_endpoint: string, route_macaroon_hex: string, amount_sats_override?: bigint | null): Promise<any>;
    /**
     * S45 (DP): the same quote for a PUBKEY destination with no invoice —
     * Max pricing a route to another LSP's node (an LNURL address that LSP
     * serves) before any invoice is minted. Records any lsp_first_hop_policy
     * sighting like quote_route_fee. Resolves to the same JSON shape.
     */
    quote_route_fee_to_pubkey(dest_pubkey_hex: string, route_endpoint: string, route_macaroon_hex: string, amount_sats: bigint): Promise<any>;
    register_push_subscription(subscription_json: string): Promise<any>;
    /**
     * v349: move the active provider to another of its own doors — the one with this `endpoint` (from the stored
     * record's `routes`, allowed by the preference). Swaps the addresses in the active record, persists, drops the
     * peer link so the page's monitor reconnects at the new `wss_url`. Answers the applied record (JSON). Synchronous
     * (no network); WALLET_BUSY when the engine cannot be asked this instant.
     */
    relink_active_lsp(endpoint: string): string;
    /**
     * Session 23 Option B (allocator unification, the other direction):
     * the frontend reserves receive-index territory. Raises the shared
     * allocator floor to index+1 on the LIVE counter instance, so the
     * signer can never issue an index at or below a shown/used receive
     * address. No-op when the allocator is already past it.
     */
    reserve_onchain_index(index: number): void;
    static restore(mnemonic: string, config_json: string): Promise<any>;
    /**
     * v353 (S63, pathfinding r9 §3a/§3e — DP 2026-10-25): ONE signed routing report to the provider after a send ends,
     * from the memory: every refusal (from, to, scid, msat, temporary|permanent) of every try, signed by the node key
     * over a single-use challenge (the 0.112.0 shape: sha256("lij-registry-v1" ‖ "route-report" ‖ nonce ‖ pubkey ‖
     * record_id), record_id = "<hash>:<count>:<sha256 of the sorted refusal lines>"). The adapter (0.113.0) writes the
     * temporary refusals into its own LND's routing memory. The page calls this only with Privacy → LSP → Routing
     * reports ON — Off means nothing is sent (§3e). Answers {ok, sent, refusals, status, body} as JSON; the memory is
     * kept (the page clears it) so a "Try more" after a report still knows the failed paths.
     */
    route_report(bolt11_or_hash: string, route_endpoint: string, route_macaroon_hex: string): Promise<any>;
    /**
     * v349: the Reach preference the engine is applying (`direct-first` / `never-cloudflare` / `cloudflare-first`)
     * and what the last connect decided about doors — `{"pref": "...", "note": "..."|null}`. The page's card reads
     * the note when the engine named no provider.
     */
    route_state_json(): string;
    /**
     * v354 (S63, r9 §3d): Stop DURING an extended run — the running loop ends before its next try (the try that is
     * out finishes on its own: an HTLC in flight is LDK's to settle or fail back). The result then says "stopped by
     * you", can_continue false. Answers whether a memory (a run) exists for the invoice.
     */
    send_cancel(bolt11_or_hash: string): boolean;
    /**
     * v353 (§3d): the memory is dropped — Stop, the Send screen closing, the invoice expiring. Answers whether one was held.
     */
    send_memory_clear(bolt11_or_hash: string): boolean;
    /**
     * v353 (§3d): what this engine remembers of a send — JSON {tries_used, tries:[{attempt, hops, failed}], succeeded,
     * permanent, held, started_ms, ended_ms} or null.
     */
    send_memory_json(bolt11_or_hash: string): string;
    /**
     * Lock-prepare-unlock: snapshot handles under the lock, then build/sign/
     * broadcast with the lock released (network I/O). Returns SendResult JSON.
     */
    send_onchain(dest: string, amount_sats: number, fee_rate_sat_per_kw: number): Promise<any>;
    /**
     * v281 (S50, coin control — Max): send everything sendable to `dest` in one output
     * (every unfrozen, unreserved coin; amount = total − the one-output fee; no change).
     * The page's Max calls this instead of guessing an amount for send_onchain.
     */
    send_onchain_all(dest: string, fee_rate_sat_per_kw: number): Promise<any>;
    /**
     * v305 (S54, DP 2026-10-02 13:50 "Go ahead" — SEVERAL RECIPIENTS IN ONE SEND): `req` is JSON {"recipients":
     * [{"dest","amount_sats"?}], "fee_rate_sat_per_kw", "inputs"?: [{"txid","vout"}]} — a missing amount on the LAST
     * recipient = everything left after the others and the fee (Max); chosen coins = exactly those. One transaction:
     * the recipients in order (vout 0 …), then the change. Returns SendResult JSON with "recipients" [{dest,
     * amount_sats}]. The pending record carries every recipient so a fee bump rebuilds them all.
     */
    send_onchain_multi(req: string): Promise<any>;
    /**
     * v282 (S50, coin control cut 3 — chosen coins): a send from EXACTLY the coins the user
     * chose. `req` is JSON {"dest", "fee_rate_sat_per_kw", "inputs": [{"txid","vout"}, …],
     * and either "amount_sats" (change to m/84) or "all": true (everything in those coins,
     * one output)}. A frozen or unknown coin, or coins that do not cover amount + fee, is an
     * error in plain words — nothing is spent. Returns SendResult JSON like send_onchain.
     */
    send_onchain_with(req: string): Promise<any>;
    send_payment(bolt11: string): Promise<any>;
    /**
     * Phase 10b — Send via LSP-provided route (Routing as a Service).
     *
     * Today's signature takes route_endpoint and route_macaroon as parameters.
     * JS callers must look these up themselves (e.g., from a hardcoded test
     * constant or from the wallet's active LSP record).
     *
     * FUTURE — LIJOX MARKETPLACE INTEGRATION:
     * When the LIJOX marketplace UI ships and the user selects an LSP, the
     * active LSP record will carry `route_endpoint` and `route_macaroon`
     * (already added to LspInfo struct). At that point this method should be
     * changed to:
     *   pub fn send_payment_via_lsp_route(&self, bolt11: &str) -> js_sys::Promise
     * and read the credentials from `wallet.active_lsp()` internally.
     * See lsp.rs LspInfo for the field definitions.
     *
     * v8: refactored to release the wallet mutex during the HTTP fetch.
     * Pattern: lock-prepare-unlock, fetch (no lock), lock-apply-unlock. Mirrors
     * open_channel's structure. Required to prevent the mutex_no_threads panic
     * observed in session 14 when LDK background_tick tried to acquire the
     * wallet lock during a long-running Phase 10b POST.
     */
    send_payment_via_lsp_route(bolt11: string, route_endpoint: string, route_macaroon_hex: string): Promise<any>;
    /**
     * v8: Send a Lightning payment via Phase 10b LSP routing with automatic
     * retry-on-path-failure. On each attempt, the wallet asks the LSP for a
     * route, submits the HTLC with a FRESH PaymentId, then polls the per-
     * payment outcome map for the final result. If the result is PathFailed
     * (a hop bounced the HTLC with temporary_channel_failure or similar), the
     * failed (from, to) pubkey pair is appended to the excluded-pairs list,
     * the old PaymentId is abandoned in LDK's OutboundPayments, and the next
     * attempt asks the LSP to route around the failed hop with a new id.
     *
     * Up to `max_retries` attempts. Returns the final PaymentResult — either
     * success (Sent), permanent failure (Failed or PathFailed with
     * payment_failed_permanently=true), or "retries exhausted" if all
     * max_retries attempts had path failures.
     *
     * Mutex discipline: the wallet lock is acquired briefly for prepare,
     * apply, and abandon, then released for the HTTP fetch AND for the
     * outcome polling loop. Background_tick and WS handlers can run while we
     * wait, which is required for LDK to process the PaymentSent/PathFailed/
     * Failed events from the peer messages and populate the outcome map.
     */
    send_payment_with_retries(bolt11: string, route_endpoint: string, route_macaroon_hex: string, max_retries: number, progress_callback: Function, amount_sats_override?: bigint | null, amount_msat_override?: bigint | null): Promise<any>;
    /**
     * v386: the ends of this wallet's sent Lightning payments as the engine wrote them down when it learned them
     * (lij-core sent_log.rs) — `[{hash, state: "sent" | "failed", at, preimage?, fee_msat?, reason?}]`, newest
     * first. Unlike list_recent_payments_json (LDK's own tracking, which drops a payment the moment it fails back),
     * this is there after a restart and whenever the page comes to look. try_lock, as its neighbour.
     */
    sent_outcomes_json(): string;
    /**
     * v274: the channel(s) each settled outbound payment left by (see node::sent_parts_json).
     * try_lock — the page asks again on WALLET_BUSY.
     */
    sent_parts_json(): string;
    /**
     * v210 (quorum wiring): set the independent quorum endpoint list at
     * runtime. urls_json = JSON array of https base URLs (LSP defaults ∪
     * wallet additions, page-merged, additive-only). Empty = rejected.
     */
    set_quorum_endpoints(urls_json: string): void;
    /**
     * v184: node-key message signing (LND signmessage-compatible zbase32).
     * Serves the LIJOX delegate slip/void digests. Sync, no I/O.
     */
    sign_message(msg: string): string;
    /**
     * v284 (S50, silent payments — receive, the engine groundwork): the wallet's own
     * silent-payment address (BIP-352, keys m/352'/{coin}'/0'/1'/0 scan and /0'/0 spend —
     * Cake's and Sparrow's paths, so the 12 words restore the coins anywhere). Derived on
     * the spot from the words, never stored. Answers JSON {"address","scan_pub","spend_pub"}.
     * Not surfaced on the page until the receive walk ships (DP: nothing pushed before the
     * remaining decisions are talked through).
     */
    sp_address(): string;
    /**
     * v304: make a label — the next number (never reused), a cleaned name (40 code points at most), ten at most.
     * Answers {"m","name","address"}. Saved in the marks (they ride the backup); the scan checks it from the next sync.
     */
    sp_label_create(name: string): string;
    /**
     * v304: rename and/or hide a label — `req` JSON {"m", "name"?, "hidden"?}. No delete (a label handed out can still be
     * paid; a hidden one is still checked and its payments still tagged). Answers {"m","name","hidden"}.
     */
    sp_label_update(req: string): string;
    /**
     * v304 (S54, DP 2026-10-02 13:50 "Go ahead"): the silent-payment labels — number, name, hidden, the label's own
     * sp1 address, and what it has received (coins paid to it, spent or not). JSON {"labels":[{m,name,hidden,
     * created_ms,address,payments,received_sats}],"max":10,"used":n,"unknown":bool} — `unknown` = a words-only
     * restore checking all ten; a nameless label (found after that restore) shows as "Label m".
     */
    sp_labels(): string;
    /**
     * v288 (S50, DP 21:10 "the wallet has a say"): the wallet-side silent-payment switch. Lives in
     * the marks store (its own encrypted key — a sync in flight cannot clobber it; a rescan keeps
     * it). Off = the engine runs no silent-payment scan and the page shows no sp1 address; on = the
     * scan resumes where it stopped at the next sync. Answers JSON {"enabled"}.
     */
    sp_set_enabled(enabled: boolean): string;
    /**
     * TEMP diagnostic: dump the SpendableOutputs event log — every descriptor
     * (incl. v128-excluded StaticOutputs) seen at the event handler, with
     * variant + value + destination script. Confirms what an anchors coop
     * close emits. Returns a JSON array of objects. No wallet lock needed
     * (thread_local). Remove with the rest of the temp diagnostics.
     */
    spendable_outputs_log(): string;
    /**
     * v382 (incident 2026-11-20 r2 §4.1): this wallet's signed statement of its channel records' update numbers at
     * `at_ms` — the body of POST /v1/state ({"node_pubkey","at","channels","signature"}), or "null". The page adds
     * "want_pass" and sends it to the provider before a Lightning connection and after a change of state. Read-only.
     */
    state_statement_json(at_ms: number): string;
    /**
     * Accept the change of terms the merchant offers, signed: {url, body}.
     */
    subs_accept_body(sub_key: string): string;
    /**
     * The merchant's answer to the accept: its receipt over the new terms must be the plan key's. The new terms
     * then apply from their start, and never to a payment due before it. Answers the card.
     */
    subs_accept_done(sub_key: string, answer_json: string): string;
    /**
     * The plan fetched again (from the card's `plan_url`) holds the terms the merchant says this subscription is
     * under: they become the record's. For a merchant whose sync answer does not carry the terms itself.
     */
    subs_adopt_terms(sub_key: string, plan_json: string): string;
    /**
     * The agreement, signed with this wallet's key for the plan: {url, body, c, sub_key}. Made when the wallet user
     * taps Agree. No payment is made by agreeing.
     */
    subs_agree_body(code: string, plan_json: string, c: number): string;
    /**
     * The merchant's answer to the agreement: its first due date must follow the terms and its receipt must be the
     * plan key's; then the subscription is on record. Answers the card.
     */
    subs_agree_done(code: string, plan_json: string, c: number, answer_json: string): string;
    /**
     * v418: THE WALLET USER'S TAP on terms the merchant holds this subscription under and this wallet could not show
     * it had signed for (the card's `behind`): they become the record's terms. Answers the card.
     */
    subs_behind_use(sub_key: string): string;
    /**
     * A "closed" record of the plan key, found when the plan server does not answer: the subscription has ended.
     */
    subs_closed_take(sub_key: string, record_json: string): string;
    /**
     * A scanned or pasted code. {"kind":"plan","url","host","signup"} for `lijoxsubs://…`;
     * {"kind":"signin","host","path","k1","plan_id"} for `lijoxsubs-auth://…`.
     */
    subs_code(code: string): string;
    /**
     * The same end, signed again with the time now — for the repeat at an open. {url, body}, or "null" when no end
     * is waiting for the merchant's answer.
     */
    subs_end_again(sub_key: string): string;
    /**
     * The end the wallet user asked for, signed: {url, body}. `when` is "now" or "paid_period_end"; `refund_to` is
     * JSON {"lnaddr":…} | {"pr":…} | {"addr":…} or "" (only a plan whose terms refund unused time takes one). The
     * request is kept on the record and made again by subs_end_again at each open until the merchant answers OK.
     */
    subs_end_body(sub_key: string, when: string, refund_to: string): string;
    /**
     * The merchant's answer to the end. Answers the card.
     */
    subs_end_done(sub_key: string, answer_json: string): string;
    /**
     * The wallet user took back an end the merchant has not answered. Answers the card.
     */
    subs_end_take_back(sub_key: string): string;
    /**
     * Lost records, words kept (format §10): the sync request for this wallet's key number `c` of the plan —
     * {url, body}. The merchant answers UNKNOWN_SUBSCRIBER for a key it has never seen.
     */
    subs_find_body(code: string, plan_json: string, c: number): string;
    /**
     * The merchant's answer to subs_find_body. UNKNOWN_SUBSCRIBER → {"found":false}. A subscription the merchant
     * holds under this key → its record is written again from the answer (the payments it lists as paid, the first
     * due date, the terms it is under) and {"found":true,"card":…} is answered. Any other refusal is thrown.
     */
    subs_find_done(code: string, plan_json: string, c: number, answer_json: string): string;
    /**
     * An ended subscription is taken off the list. Answers the list.
     */
    subs_forget(sub_key: string): string;
    /**
     * The merchant's invoice answer put through THE SIX CHECKS (format §6), for Review. Nothing is recorded.
     * Answers the checked invoice {pr, n, payment_hash, payee, amount_msat, price_unit, price_amount, sat_per_unit,
     * period_from, period_to, hold_s, expires_at}; a failed check is thrown with the code INVOICE.
     */
    subs_invoice_check(sub_key: string, answer_json: string): string;
    /**
     * The invoice request for the next unpaid payment — tagged: {url, n}. Refused here when Pay cannot be offered
     * (the reason is the card's `why_not_pay`).
     */
    subs_invoice_url(sub_key: string): string;
    /**
     * Every subscription's card, with LDK's word folded in for a payment on its way: {"subs":[…],"now"}.
     */
    subs_list(): string;
    /**
     * A SUBSCRIBER'S WALLET FOLLOWS A "MOVED" RECORD, step 1: the record is checked against the plan key, and the
     * sync request for the NEW server is signed. → {url, body, server, node}. Nothing is changed.
     */
    subs_moved_begin(sub_key: string, record_json: string): string;
    /**
     * Step 2: the new server's sync answer. The plan's server and terms are replaced only when every check of
     * `take_moved` holds; anything else leaves the record as it was. Answers the card.
     */
    subs_moved_done(sub_key: string, record_json: string, answer_json: string): string;
    /**
     * What this subscription's wallet asks a Nostr relay for when its plan server does not answer.
     */
    subs_notice_filter(sub_key: string): string;
    /**
     * An event a relay answered with, checked: it must be the plan key's own event for this plan. → the record it
     * carries, as text (a moved record goes to subs_moved_begin, a closed one to subs_closed_take).
     */
    subs_notice_read(sub_key: string, event_json: string): string;
    /**
     * The wallet user tapped Pay on Review. The answer is checked AGAIN (never a page's copy of a check), and the
     * payment number is recorded as on its way — refused when that number is paid or on its way already, and while
     * the subscription waits for its sync after a restore. Answers {pr, payment_hash, amount_msat, n}: the page
     * sends `pr` through the ordinary send. The outcome is then LDK's word (the record follows it by itself).
     */
    subs_pay_begin(sub_key: string, answer_json: string): string;
    /**
     * The page's report that a send ended without paying. true when the record was turned back at once (LDK holds
     * nothing on that hash and no try is running); false when it stays on its way.
     */
    subs_pay_failed(payment_hash: string): boolean;
    /**
     * The plan the page fetched from a plan code, checked, with what Review shows: {plan, host, signup, c, sub_key,
     * terms_digest, existing:[{sub_key,c,state}], first_due_preview, schedule:[{n,due,price}], find:[c…]}.
     * `c` is the count this wallet would use for a NEW subscription; `find` lists the counts (0–2) the wallet holds
     * no record for — the page asks the merchant about each (subs_find_body) before Agree is offered, so a
     * subscription whose records were lost is found again instead of made twice (format §10).
     */
    subs_plan_review(code: string, plan_json: string): string;
    /**
     * The seller ended this subscription and owes a refund: the address it is to be paid to, signed like any end.
     * `refund_to` is JSON {"lnaddr":…} | {"pr":…} | {"addr":…}. → {url, body}; kept and repeated by subs_end_again
     * until the merchant answers (subs_end_done).
     */
    subs_refund_address_body(sub_key: string, refund_to: string): string;
    /**
     * The subscribers of one plan as carried entries, each signed with the selling key ({entries, refused}).
     * `state_json` is the OLD sidecar's `state` answer, or "" to use this phone's own records.
     */
    subs_seller_carried(plan_id: string, state_json: string): string;
    /**
     * A subscriber's end, checked before the seller is shown a refund to pay: {when, refund_to}. The end must carry
     * the subscription key's own signature — the sidecar's word alone moves no money.
     */
    subs_seller_check_end(plan_id: string, end_json: string): string;
    /**
     * A plan stops (or again starts) taking new subscribers. The subscribers it has are not touched.
     */
    subs_seller_close_plan(plan_id: string, closed: boolean): void;
    /**
     * The "closed" record of one plan, signed with the selling key: the seller ended it.
     */
    subs_seller_closed_record(plan_id: string): string;
    /**
     * The seller's side as the page shows it: {on, plan_key, next_index, plans:[{plan_id, closed, versions:[{terms,
     * terms_sig, terms_digest, made_at}]}], subscribers, waiting, received}.
     */
    subs_seller_info(): string;
    /**
     * The `move-in` request for the NEW provider's sidecar: every version of every plan signed again for
     * `new_node`, with its dates. Nothing is kept on this phone by this call.
     */
    subs_seller_move_in(new_node: string): string;
    /**
     * The new provider's sidecar holds the moved plans: from here they are this phone's plans. True when anything
     * changed.
     */
    subs_seller_move_keep(new_node: string): boolean;
    /**
     * The "moved" record of one plan, signed with the selling key: where it is served now and the node paid now.
     */
    subs_seller_moved_record(plan_id: string, server: string, node: string): string;
    /**
     * The Nostr event that carries a record of this seller's plan, written and signed by the selling key.
     */
    subs_seller_notice_event(plan_id: string, record_json: string): string;
    /**
     * `count` new selling hashes for the provider, each signed with the selling key: JSON [{hash, secret, expires,
     * index, sig}]. The page registers them under the wallet's selling name (lnurlp_auth, action lnurl-register).
     */
    subs_seller_prepare_hashes(count: number, start_hint?: number | null): string;
    subs_seller_set_on(on: boolean): void;
    /**
     * A new plan, or a new version of one, signed with the selling key. `terms_json` is the draft (its version, its
     * pay_by and its nodes are set here: a LiJ seller's plan is paid by Lightning to `provider_node`). Answers what
     * the sidecar publishes: {plan_id, plan_key, terms, terms_sig, terms_digest}.
     */
    subs_seller_sign_plan(plan_id: string, terms_json: string, provider_node: string): string;
    /**
     * THE SELLER'S DECISION on a payment held on a selling hash: taken only when `description` (what the provider
     * says the invoice on that hash was) carries a known subscriber's tag for a payment number that subscriber has
     * not paid; else sent back to the payer. `description` empty = the provider named none. JSON as
     * lij_core::node::subs_seller_take.
     */
    subs_seller_take(hash: string, description: string, invoice_msat: number, last: boolean): string;
    /**
     * The sidecar's list of this seller's subscribers, checked one by one (each agreement's own signature, under
     * terms this phone signed), and the work that follows: {plan_key, receipts:[…], tags:[…], refused:[…],
     * subscribers}. The page hands `receipts` and `tags` back to the sidecar.
     */
    subs_seller_work(state_json: string): string;
    /**
     * Sign-in on the merchant's website (format §11): the code the page showed, answered with this wallet's key for
     * that plan — {url, merchant_name, plan_name}; the page calls the url. Only for a plan this wallet subscribes
     * to, and only on that plan's own host.
     */
    subs_signin(code: string): string;
    /**
     * The merchant's status answer, taken in (a change of terms is kept only as an OFFER). Answers the card.
     * UNKNOWN_TAG — the merchant's payment number is not this wallet's — marks the subscription for its sync and
     * is thrown, so the page asks the sync next.
     */
    subs_status_done(sub_key: string, answer_json: string): string;
    /**
     * The status request for one subscription — tagged, so it names no key: {url, n}. Asked at each notice and
     * when Pay is tapped; nothing else is asked on a schedule (format §5).
     */
    subs_status_url(sub_key: string): string;
    /**
     * The sync request, signed: {url, body}. Asked once per subscription after any restore, and when the merchant's
     * payment number is not this wallet's.
     */
    subs_sync_body(sub_key: string): string;
    /**
     * The merchant's sync answer, taken in: what it holds as paid is paid here too, and Pay may be offered again.
     * Answers the card.
     */
    subs_sync_done(sub_key: string, answer_json: string): string;
    /**
     * The reminder times for the wallet's own provider (format §12): {times:[…], record_id}. `utc_offset_min` is the
     * phone's offset east of UTC in minutes. The page signs `record_id` (lsp_proof, action wake-schedule) and posts
     * the list; an empty list deletes what the provider holds. The provider is told times only.
     */
    subs_wake_times(utc_offset_min: number): string;
    /**
     * TEMP diagnostic: why matured sweeps aren't broadcasting — broadcaster queue
     * depth + failures, and the sweeper's internal height vs the real tip.
     */
    sweeper_broadcast_diag(real_tip: number): string;
    /**
     * TEMP diagnostic: replicate the sweeper's spend_outputs to find which step
     * fails (fee / change-script / signing) and the fee-vs-value numbers.
     */
    sweeper_spend_attempt_diag(real_tip: number): string;
    switch_lsp(lsp_pubkey: string): Promise<any>;
    /**
     * v349 (S61, Step A — routes-r1 §3/§6.3): switch to a provider from a record the page holds (one registry
     * record as GET /lsps serves it, JSON) — no registry read by the engine; the door is chosen in connect_lsp by the
     * Reach preference. Rejects with the plain reason when no door is allowed.
     */
    switch_lsp_with(lsp_json: string): Promise<any>;
    /**
     * Tier 2 (privacy-default) on-chain sync: pull compact block filters from
     * the node, match them LOCALLY against our scripts, fetch and verify only
     * the blocks that hit, and assemble the UTXO set + history + balances
     * entirely client-side — the node never learns which scripts are ours.
     * Persists across sessions and resumes from the saved cursor. `birthday`
     * is the wallet's creation height, used only when no cursor exists yet.
     * Returns Tier2Summary JSON.
     * v296 (S52, DP 23:09 "#1: Go"): `filter_base` = the block-filter server the walk reads (the page passes its
     * own provider's when the LIJOX directory lists one); `sp_base` = the server whose silent-payment index the
     * scan reads (none = the walk's server). Either missing or not a plain https address = the project's server
     * (tier2_sync::DEFAULT_FILTER_BASE). Servers are interchangeable: filters and headers are the chain's own
     * (PoW-checked, linked to the walk's record), blocks are hash-bound — a change of server mid-walk is safe.
     * The summary names the two servers used (`filter_server`, `sp_server`).
     */
    tier2_onchain_sync(birthday: number, filter_base?: string | null, sp_base?: string | null): Promise<any>;
    /**
     * v105 dev/recovery tool: roll the Tier-2 scan cursor back so the next
     * background sync re-walks blocks from `from_height` (inclusive) to tip.
     * Use when a block was scanned before its matching script entered the
     * watch window (e.g. a sweep paid an address past the old gap) — the
     * counter-aware window above makes the re-walk actually match this time.
     * Pure storage operation (no wallet lock). Floors at the birthday; no-op
     * if the cursor is already at or below the target. Returns the persisted
     * cursor as JSON. Balances/history may look odd for the few seconds the
     * re-walk takes; the next completed sync restores full truth.
     */
    tier2_rescan_from(from_height: number): string;
    tower_drop_ack(chan: string, tower_id_hex: string): void;
    /**
     * The next drop for that tower (a closed channel whose items it holds): {"body","chan"} or "null".
     */
    tower_drop_request_json(tower_id_hex: string, now_s: number): string;
    tower_put_ack(ids_json: string, chan: string, tower_id_hex: string, now_s: number): void;
    /**
     * The next put for the tower of that provider (its node key, hex): {"body","ids","chan"} or "null".
     */
    tower_put_request_json(tower_id_hex: string, now_s: number): string;
    /**
     * Turn the tower uploads on or off. Off empties what waits.
     */
    tower_set_on(on: boolean): void;
    /**
     * v373: set the towers a channel's items go to — a JSON list of provider node keys, two at most, never the
     * channel's own provider. Returns the picks as kept.
     */
    tower_set_picks(chan: string, picks_json: string): string;
    /**
     * A signed status request for that tower.
     */
    tower_status_request_json(tower_id_hex: string, now_s: number): string;
    /**
     * {"on","queued","lost","out_max","channels":[{"chan","lsp","towers","uploaded","last_s","closed","waiting"}]}
     */
    tower_summary_json(): string;
    /**
     * v374: {"key": the voucher key, "issuer": the provider that vouched, or null}.
     */
    tower_voucher_json(): string;
    /**
     * v374: this wallet's voucher key (x-only hex) — what its own provider is asked to sign, once (the ask is proven
     * with lsp_proof, action "tower-voucher", record "voucher:<this key>").
     */
    tower_voucher_key(): string;
    /**
     * v374: keep the provider's answer (its node key and its signature on the voucher key).
     */
    tower_voucher_set(issuer_hex: string, issuer_sig: string): void;
    /**
     * v261 (DP: the on-chain drill-down): everything the panel shows for one transaction — fee (sats,
     * sat/vB), the inputs and outputs with which are ours, the counterparty address, the output type, mempool
     * or block (with the header time). Answers JSON:
     * {"txid","fee_sats","vsize","sat_vb","confirmed","height","time","our_in","our_out",
     *  "address","address_type","outputs":[{"address","value","ours","type"}],"source","sp_address"}
     * v298 (S52, DP 22:48 "build the drill-down from the block the wallet already downloaded" + 23:43 "Go on #2 and
     * #3"): the details come from the wallet's own data — NO explorer is asked (until v298 every tap sent the txid
     * to four public explorers). In order: the transaction kept whole (the walk and the scan keep every own
     * transaction from its block; a send is kept at broadcast); else, for a ledger row from before v298, its block
     * read once more from the wallet's block-filter server (`filter_base`: the page's lijFilterBases().walk; the
     * header's work checked, the block bound to it, the transaction authentic by its txid; every own transaction in
     * that block kept); else a pending transaction's own bytes, or a pending send's record (destination, fee). A
     * transaction the ledger does not hold is looked up nowhere. `source` says which; `fee_sats` is 0 when an input
     * is someone else's (its value is not the wallet's to know). `sp_address` (#3): the sp1 address a send from
     * this phone was typed to — the chain shows only the taproot output it made.
     */
    tx_details(txid: string, filter_base?: string | null): Promise<any>;
    /**
     * v300: "delete old data" — the kept transactions from blocks below `height` go (their rows read their block again
     * when tapped); coins, balance and history are not touched. Answers how many went.
     */
    tx_keep_drop_before(height: number): number;
    /**
     * v300: "expand the size" — the ceiling, one of the offered steps (1,000 / 2,000 / 4,000); a lower one trims the
     * oldest at once. Answers the new status.
     */
    tx_keep_set_cap(cap: number): string;
    /**
     * v300 (S52, DP 00:25 "if a wallet approaches 1000 transactions, some notification to the user should happen that
     * lets them either delete old data or expand the size"): the kept transactions' state for the page —
     * {"count","cap","near","bytes","oldest_height","steps"}; `near` = 90 % of the ceiling.
     */
    tx_keep_status(): string;
    /**
     * Chunk 1 (receive watcher): query a single watched address for incoming
     * outputs — INCLUDING 0-conf mempool ones — via the independent Esplora
     * quorum. The confirmed-block BIP158 scanner is mempool-blind by design, so
     * this is the ONLY mempool-aware path, deliberately narrow: it is called
     * only for an address the user is actively awaiting payment on (an open
     * expectation row), never across the whole wallet. Returns a JSON array of
     * { txid, vout, value_sats, confirmed } — the frontend turns unconfirmed
     * entries into a pending-inbound alert-bar amount and flips the awaiting
     * row; confirmed entries are left for the scanner to fold in normally.
     *
     * Privacy note: this reveals the queried address to the quorum endpoints.
     * That address was just shown to a payer, the query only fires for actively
     * awaited addresses, and the endpoint is user-configurable (own node →
     * zero leak). The wallet-wide BIP158 model is untouched.
     *
     * v302 (S54): `own_base` = the Address watcher row's own Esplora server (None = the public explorers in
     * turn, as v301); `own_only` = the row's "Only my server" switch (no fallback). The report of each check is
     * kept for watch_report(). A page from before v302 passes the address alone — no own server, as before.
     */
    watch_address_inbound(address: string, own_base?: string | null, own_only?: boolean | null): Promise<any>;
    /**
     * v302 (S54): how the last receive-watch check went — {"answered_by":"own"|"public"|"","own_set",
     * "own_error"|null,"own_resting","at_ms"}; "{}" before the first check. Read without the wallet lock.
     */
    watch_report(): string;
}

/**
 * v312 (S57, DP ruling (a)): the last inbound open refused because its channel type was anchors —
 * {"at_ms": n, "funding_sats": n}; at_ms 0 = none since this page loaded.
 */
export function anchors_refused_json(): string;

/**
 * Suggest BIP39 English words matching a prefix. Returns up to `max` matches,
 * lexicographically sorted (the wordlist is pre-sorted). Case-insensitive.
 * Returns empty vec for empty prefix or no matches.
 */
export function bip39_suggest(prefix: string, max: number): any[];

/**
 * v303 (S54, DP): what a BOLT11 invoice says, read and signature-checked — {"payee","amount_msat"|null,"payment_hash",
 * "network","expires_at"}; an error names why it does not decode. The page checks an invoice with it before paying.
 */
export function bolt11_facts(bolt11: string): string;

/**
 * v389: ONE REQUEST INSIDE THE CHECK CONNECTION. Resolves to the same JSON text as lijox_call —
 * {"ok","status","body"}, or {"ok":false,"status":0,"path_error":{…}} — and rejects with "not_connected" (no check
 * connection is open and ready), "timeout" (no answer within `timeout_ms`, 1 to 120 s) or the refusal of the params.
 */
export function check_call(method: string, params_json: string, timeout_ms: number): Promise<any>;

/**
 * v389: close the check connection (the checks are done, or the start was stopped). Nothing happens when none is open.
 */
export function check_close(): void;

/**
 * v389 (S72, F2b — docs/design/routes/f2b-r1.md): OPEN THE CHECK CONNECTION — a short Lightning connection to the
 * provider `provider_pubkey_hex` at `wss_url`, under a key made for this one start. `wallet_pubkey_hex` is the
 * wallet's own node key: the one-time key is refused if it were ever the same. Resolves to the one-time key (hex)
 * once the handshake is done and requests can be sent; rejects when the socket closes first or `timeout_ms` (1 to
 * 30 s) passes. THE WALLET'S LOCK IS NOT TAKEN — this connection is beside the wallet, not through it.
 */
export function check_open(provider_pubkey_hex: string, wss_url: string, wallet_pubkey_hex: string, timeout_ms: number): Promise<any>;

/**
 * v389: true while a check connection is open and its handshake is done.
 */
export function check_ready(): boolean;

/**
 * Given 11 valid BIP39 words and 7 binary bits ("0"s and "1"s), compute the
 * 12th (checksum) word that completes a valid mnemonic.
 *
 * BIP39 encodes a 12-word mnemonic as 128 bits entropy + 4-bit checksum,
 * packed as 12 × 11-bit word indices. The 12th word's 11 bits are
 * [7 user bits] || [4 checksum bits], where the checksum is the first 4
 * bits of SHA256(entropy).
 *
 * This exposes the "secret binary path" for seed reset: a user who types
 * 7 bits into the 12th field gets the deterministic checksum word back.
 */
export function checksum_word_for_bits(first_eleven: any[], seven_bits: string): string;

export function derive_account_zpub(mnemonic: string): string;

export function derive_receive_address(mnemonic: string, index: number): string;

export function fetch_lsp_registry(worker_url: string): Promise<string>;

export function health_check_lsp(endpoint: string): Promise<boolean>;

/**
 * v363 (wallet trusts LSP — THE WATCH): sats this wallet owns in inbound zero-conf channels whose funding nobody has
 * seen for 30 minutes (the provider took the payment and has not published), the channel count, since when (unix ms;
 * 0 = nothing to say), and the channels dropped as never funded since this page loaded.
 */
export function jit_funding_watch_json(): string;

export function lij_init(): void;

/**
 * Buy an LSPS2 JIT channel promise for inbound `payment_size_msat`.
 *
 * JS receives the parsed [Lsps2BuyResponse] as a JSON string. The
 * returned `jit_channel_scid` must be embedded as a route_hint in the
 * BOLT11 invoice the wallet generates for the upcoming receive (Phase C).
 * Promise expires after `promise_expires_at` ms — wallet must call again
 * if expired.
 *
 * # Example (JS)
 * ```javascript
 * const json = await window.lij_wasm.lsps2_buy_promise(
 *   endpoint, route_macaroon, BigInt(50_000_000)
 * );
 * const promise = JSON.parse(json);
 * embedRouteHint(promise.jit_channel_scid, promise.lsp_pubkey);
 * ```
 * v0.16 Phase B + Phase A.1: free-function wrapper for LSPS2 /buy.
 * client_pubkey is REQUIRED — adapter v0.18+ uses it to determine where
 * to open the JIT channel when a matching HTLC arrives. Must be the
 * wallet's 66-hex-char node pubkey.
 */
export function lsps2_buy_promise(endpoint: string, route_macaroon: string, payment_size_msat: bigint, client_pubkey: string): Promise<any>;

/**
 * Fetch LSPS2 service terms from an LSP endpoint.
 *
 * JS receives the parsed [Lsps2GetInfoResponse] as a JSON string.
 * Errors (HTTP failure, parse failure) are thrown as JS exceptions.
 *
 * # Example (JS)
 * ```javascript
 * const json = await window.lij_wasm.lsps2_get_info(
 *   "https://lijox-lsp.lightning-mod.com",
 *   route_macaroon_from_registry,
 * );
 * const info = JSON.parse(json);
 * console.log(info.human_summary);
 * ```
 */
export function lsps2_get_info(endpoint: string, route_macaroon: string): Promise<any>;

export function psbt_probe(mnemonic: string, psbt_hex: string): string;

/**
 * Derive the authoritative Lightning node pubkey from a BIP39 mnemonic.
 * Mirrors what LijNode does in ~3ms instead of ~3s — skips LDK setup,
 * LSP registry fetch, chain monitor init. Used for seed-verification in
 * the forgot-passphrase reset flow.
 */
export function pubkey_from_mnemonic(mnemonic: string, network: string): string;

export function push_backup(worker_url: string, auth_token: string, blob_json: string): Promise<void>;

export function register_lsp(worker_url: string, registration_json: string): Promise<void>;

/**
 * v392 (S72, F — docs/design/routes/sigcheck-r1.md): a registry's answer, checked against each provider's own
 * signature — the page's reader passes every list through here before it stores or uses it (the engine's own reads
 * go through the same rule). `list_json`: the answer's `lsps` array. Returns `{"list":[…],"report":{…}}`: the list
 * to use, each record marked `sig_check` (`ok` | `none` | `held`; a held record carries `sig_why`: `bad` | `older` |
 * `unsigned`, and `sig_held_checked`), and the report (`registry`, `at_ms`, `signing`, `ok`, `none`, `held`,
 * `left_out`). Something that is not a list comes back as an empty list with `report.error`.
 */
export function registry_list_check(registry_url: string, list_json: string): string;

/**
 * v393: the page names the registries of its own table that sign (a JSON list of https addresses), BEFORE the wallet
 * starts — so the engine's own first read is held to it too. From then on an unsigned record from one of them is
 * refused at the first contact (registry_check::must_sign). Returns how many were newly marked; a list that does
 * not read marks none.
 */
export function registry_must_sign(urls_json: string): number;

/**
 * v392: the report of the engine's OWN last read of a registry (the start ladder, switch_lsp, list_lsps) — the same
 * shape as `registry_list_check`'s report; "" before the first read.
 */
export function registry_own_report(): string;

/**
 * v392: the text a provider signed for this record, as this engine rebuilds it (the registry's canonicalRegisterMsg)
 * — for the gates, which compare it with the registry's own function. Err: the text cannot be rebuilt.
 */
export function registry_record_text(record_json: string): string;

export function set_backup_off(v: boolean): void;

/**
 * v208: broadcast routing — true routes each tx to one endpoint at a time
 * (rotating, stop at first acceptance); false fans to all healthy endpoints.
 */
export function set_broadcast_one(v: boolean): void;

/**
 * v216 (S36, O6 fee headroom → exact-fee): the user's fee-race margin in
 * sats — subtracted once at the aggregate inside max_sendable_sats. Page
 * persists (WALLET → Controls dial) and boot-applies before any wallet
 * exists (free fn, LSP-reserve pattern). Clamped 0..=5,000. Returns applied.
 * S45 (DP): Dials → Speed up slow closes — Off / Automatic (default Off).
 */
export function set_coop_cpfp_auto(on: boolean): boolean;

export function set_fee_margin_sats(sats: number): number;

/**
 * v213 (evil-LSP reserve dial): the reserve the user demands the LSP keep
 * on its side, ppm, NEW channels only. Clamped 0..=50_000 (5% cap); 0 =
 * LDK's 1,000-sat floor. Free fn — callable before any wallet exists so
 * the boot re-apply lands ahead of create/restore (JIT accepts read the
 * ChannelManager config captured at construction). Returns the APPLIED
 * (clamped) value.
 */
export function set_lsp_reserve_ppm(ppm: number): number;

export function set_offline_start(v: boolean): void;

export function sign_psbt_hex(mnemonic: string, psbt_hex: string): string;

/**
 * Unwrap a hex-encoded blob produced by [`wrap_mnemonic`]. Returns the
 * mnemonic string. Throws on bad hex, short blob, wrong passphrase,
 * tampered data, or version mismatch — error messages disambiguate.
 */
export function unwrap_mnemonic(blob_hex: string, passphrase: string): string;

/**
 * Validate a full BIP39 mnemonic string (word validity + checksum).
 * Accepts 12, 15, 18, 21, or 24-word phrases. Returns Ok on valid, Err with
 * descriptive message on invalid word, wrong count, or checksum mismatch.
 */
export function validate_mnemonic(phrase: string): void;

/**
 * Build version of THIS compiled WASM binary. The frontend compares it to its
 * own LIJ_FRONTEND_VERSION; a mismatch means the deployed binary is stale
 * (an incremental build that skipped WASM regen). Bump on every WASM rebuild.
 */
export function wasm_build_version(): string;

/**
 * localStorage. Throws on empty mnemonic or Argon2 failure.
 */
export function wrap_mnemonic(mnemonic: string, passphrase: string): string;

/**
 * v382 (incident 2026-11-20 r2 §4.1): the provider's PASS for the next Lightning connection to that provider (its
 * node key in hex, the pass as 64 hex). The next socket opened toward that key presents it as a text frame
 * ("lijox-pass:" + the pass) before the handshake's first bytes; the provider's tunnel takes it before anything is
 * opened to its node (lijox-adapter 0.136.0). Given only to a provider that made the pass — an older adapter would
 * take the frame for Lightning bytes. Good once; not presented when older than 75 s. false = not 64 hex, nothing kept.
 */
export function ws_pass(pubkey_hex: string, pass_hex: string): boolean;

/**
 * v322 (S58, DP 2026-10-12 20:18 — the CHAIN dot): open the WebSocket to the provider at `wss_url` now, while the
 * start-up checks run; nothing is sent on it until connect_to_peer adopts it. Best-effort: an error is only logged by
 * the page, which then connects as before.
 */
export function ws_preopen(wss_url: string): void;

/**
 * v322: close the pre-opened socket (the start-up checks stopped the start).
 */
export function ws_preopen_drop(): void;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_lijwallethandle_free: (a: number, b: number) => void;
    readonly anchors_refused_json: () => [number, number];
    readonly bip39_suggest: (a: number, b: number, c: number) => [number, number];
    readonly bolt11_facts: (a: number, b: number) => [number, number, number, number];
    readonly check_call: (a: number, b: number, c: number, d: number, e: number) => any;
    readonly check_close: () => void;
    readonly check_open: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => any;
    readonly check_ready: () => number;
    readonly checksum_word_for_bits: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly derive_account_zpub: (a: number, b: number) => [number, number, number, number];
    readonly derive_receive_address: (a: number, b: number, c: number) => [number, number, number, number];
    readonly fetch_lsp_registry: (a: number, b: number) => any;
    readonly health_check_lsp: (a: number, b: number) => any;
    readonly jit_funding_watch_json: () => [number, number];
    readonly lij_init: () => void;
    readonly lijwallethandle_abandon_payment_by_id: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_active_lsp_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_adopt_cloud_backup: (a: number, b: number, c: number, d: number) => any;
    readonly lijwallethandle_apply_channel_state_file: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly lijwallethandle_background_tick: (a: number, b: bigint) => [number, number];
    readonly lijwallethandle_backup: (a: number) => any;
    readonly lijwallethandle_backup_adopt_own: (a: number) => bigint;
    readonly lijwallethandle_backup_conflict: (a: number) => bigint;
    readonly lijwallethandle_backup_now: (a: number) => any;
    readonly lijwallethandle_backup_pending: (a: number) => [number, number, number];
    readonly lijwallethandle_backup_probe: (a: number, b: number, c: number, d: number) => any;
    readonly lijwallethandle_backup_replace_cloud: (a: number) => any;
    readonly lijwallethandle_backup_take: (a: number) => [number, number, number];
    readonly lijwallethandle_black_start_bundle_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_black_start_bundle_merged_json: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_black_start_fingerprint_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_black_start_identity_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_black_start_merge_plan_json: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_black_start_write_word: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_bolt12_stage0_channels_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_bolt12_stage0_log_json: (a: number) => [number, number];
    readonly lijwallethandle_bump_onchain_send: (a: number, b: number, c: number, d: number) => any;
    readonly lijwallethandle_chain_events_json: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_channel_state_file_build_json: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_channel_state_file_compare_json: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_channel_state_fp: (a: number) => [number, number, number, number];
    readonly lijwallethandle_check_watch_server: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_claimed_payments_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_close_channel: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_close_channel_at_rate: (a: number, b: number, c: number, d: number) => [number, number];
    readonly lijwallethandle_close_event_log: (a: number) => [number, number];
    readonly lijwallethandle_close_values_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_close_waits_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_cloud_backup_info: (a: number) => any;
    readonly lijwallethandle_cloud_backup_meta: (a: number) => any;
    readonly lijwallethandle_coin_mark: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_connect_to_peer: (a: number, b: number, c: number, d: number, e: number) => any;
    readonly lijwallethandle_continue_payment: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: any, j: number, k: bigint, l: number, m: bigint) => any;
    readonly lijwallethandle_coop_cpfp: (a: number, b: number, c: number, d: number) => any;
    readonly lijwallethandle_coop_cpfp_when_due: (a: number, b: number, c: number, d: number) => any;
    readonly lijwallethandle_create: (a: number, b: number) => any;
    readonly lijwallethandle_create_invoice: (a: number, b: number, c: bigint, d: number, e: number, f: bigint, g: number, h: number, i: number, j: number) => any;
    readonly lijwallethandle_create_invoice_with_jit: (a: number, b: bigint, c: number, d: number, e: bigint, f: number, g: number, h: number, i: number) => any;
    readonly lijwallethandle_create_open_invoice_with_jit: (a: number, b: number, c: number, d: bigint, e: number, f: number, g: number, h: number) => any;
    readonly lijwallethandle_diagnostics_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_drop_pending_tx: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_dump_channel_details_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_end_lsp_relationship: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_escape_export: (a: number) => [number, number, number, number];
    readonly lijwallethandle_export_backup_blob: (a: number) => [number, number, number, number];
    readonly lijwallethandle_force_close: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_force_close_all_without_broadcasting: (a: number) => [number, number, number];
    readonly lijwallethandle_force_close_without_broadcasting: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_forget_cloud_backup: (a: number) => any;
    readonly lijwallethandle_get_balance: (a: number) => any;
    readonly lijwallethandle_get_chain_status: (a: number) => [number, number, number, number];
    readonly lijwallethandle_get_channels: (a: number) => [number, number, number, number];
    readonly lijwallethandle_get_fee_rates: (a: number) => [number, number, number, number];
    readonly lijwallethandle_identify_own_output: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_import_backup_blob: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_import_backup_file: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly lijwallethandle_last_backup_version: (a: number) => [number, number, number];
    readonly lijwallethandle_lijox_call: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => any;
    readonly lijwallethandle_lijox_counts: (a: number) => [number, number, number, number];
    readonly lijwallethandle_lijox_served_set: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly lijwallethandle_list_closed_channels: (a: number) => [number, number, number, number];
    readonly lijwallethandle_list_lsps: (a: number) => any;
    readonly lijwallethandle_list_peers: (a: number) => any;
    readonly lijwallethandle_list_pending_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_list_recent_payments_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_lnurl_auth_answer: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_lnurlp_auth: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => any;
    readonly lijwallethandle_lnurlp_prepare_hashes: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_lsp_channel_open_estimate: (a: number, b: number) => any;
    readonly lijwallethandle_lsp_channel_open_estimate_with: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_lsp_channel_open_pick: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_lsp_proof: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => any;
    readonly lijwallethandle_mark_funding_confirmed: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_maturing_balances_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_maturing_outputs: (a: number) => [number, number, number, number];
    readonly lijwallethandle_max_sendable_sats: (a: number) => bigint;
    readonly lijwallethandle_maybe_backup: (a: number) => any;
    readonly lijwallethandle_mix_attempt_channel: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_channel_open: (a: number, b: number, c: number, d: bigint) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_channel_saved: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_coin: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_coin_quorum: (a: number, b: number, c: number, d: number, e: number) => any;
    readonly lijwallethandle_mix_attempt_create: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_end: (a: number, b: number, c: number) => number;
    readonly lijwallethandle_mix_attempt_event: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_join: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_leave: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_payout: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_mix_attempt_tick: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_bump: (a: number, b: number, c: number, d: bigint) => any;
    readonly lijwallethandle_mix_bump_quote: (a: number, b: number, c: number, d: bigint) => any;
    readonly lijwallethandle_mix_close_join_add: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_mix_close_join_drop: (a: number, b: number, c: number) => [number, number, number];
    readonly lijwallethandle_mix_close_joins: (a: number) => [number, number, number, number];
    readonly lijwallethandle_mix_hand_out: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_hold: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_keep_out: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_mix_keep_out_quote: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_notice: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_mix_public_create: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_mix_public_event: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_mix_public_fits: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_mix_public_join: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_mix_public_join_again: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_public_peek: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_public_timed_out: (a: number, b: number, c: number) => [number, number, number];
    readonly lijwallethandle_mix_quote: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_reconcile: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_record_wipe: (a: number, b: number, c: number) => [number, number, number];
    readonly lijwallethandle_mix_records: (a: number) => [number, number, number, number];
    readonly lijwallethandle_mix_records_count: (a: number) => [number, number, number];
    readonly lijwallethandle_mix_seat_body: (a: number, b: number, c: number, d: number, e: number, f: bigint) => [number, number, number, number];
    readonly lijwallethandle_mix_seat_confirm: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly lijwallethandle_mix_seat_drop: (a: number, b: number, c: number) => [number, number, number];
    readonly lijwallethandle_mix_seat_new: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_mix_seats: (a: number) => [number, number, number, number];
    readonly lijwallethandle_mix_send: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_mix_settle: (a: number) => any;
    readonly lijwallethandle_mix_tatara_pub: (a: number, b: bigint) => [number, number, number, number];
    readonly lijwallethandle_mix_tx_status: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_move_close_abandon: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_move_close_begin: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_move_close_begin_own: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly lijwallethandle_move_close_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_move_close_own_fee: (a: number, b: number) => number;
    readonly lijwallethandle_move_close_release: (a: number) => [number, number, number, number];
    readonly lijwallethandle_move_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_move_stop_asked: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_move_stops_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_move_target_clear: (a: number) => [number, number];
    readonly lijwallethandle_move_target_set: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly lijwallethandle_next_receive_address: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_node_pubkey: (a: number) => [number, number, number, number];
    readonly lijwallethandle_note_background: (a: number) => void;
    readonly lijwallethandle_note_foreground: (a: number) => void;
    readonly lijwallethandle_nwc_add: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_auth_event: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_end: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_fee_cap: (a: number) => [number, number];
    readonly lijwallethandle_nwc_forget: (a: number, b: number) => [number, number];
    readonly lijwallethandle_nwc_info_event: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_instant_dismiss: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_nwc_instant_next: (a: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_instant_reported: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_nwc_instant_result: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_instant_retry: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_nwc_instant_rows: (a: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_instant_set_choice: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_instant_set_conn: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_instant_sync: (a: number, b: number) => any;
    readonly lijwallethandle_nwc_instant_take: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_list: (a: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_open: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_record_paid: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_reply: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_nwc_set_limits: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_offer_ask: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_offer_ask_inside: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => any;
    readonly lijwallethandle_offer_facts: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_offer_hold_cancel: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_offer_hold_state: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_offer_is_mine: (a: number, b: number, c: number) => number;
    readonly lijwallethandle_offer_reach: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_offer_recv_code: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_offer_recv_paid: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_offer_recv_set_jit: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_offer_recv_settle: (a: number) => any;
    readonly lijwallethandle_offer_recv_state: (a: number) => [number, number, number, number];
    readonly lijwallethandle_offer_recv_sync: (a: number, b: number) => any;
    readonly lijwallethandle_offer_recv_waits: (a: number) => number;
    readonly lijwallethandle_offer_state: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_onchain_history: (a: number) => any;
    readonly lijwallethandle_onchain_max: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_onchain_multi_quote: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_onchain_pay_lock_report: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_onchain_pay_mark: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number) => [number, number];
    readonly lijwallethandle_onchain_pay_pay: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => any;
    readonly lijwallethandle_onchain_pay_prepare: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_onchain_pay_record_quote: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint, h: bigint, i: bigint, j: number, k: number, l: number, m: number) => [number, number, number, number];
    readonly lijwallethandle_onchain_pay_release: (a: number, b: number, c: number, d: bigint) => any;
    readonly lijwallethandle_onchain_pay_release_kvb: (a: number, b: number, c: number, d: bigint) => any;
    readonly lijwallethandle_onchain_pay_status_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_onchain_quote: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_onchain_summary: (a: number) => any;
    readonly lijwallethandle_open_channel: (a: number, b: bigint) => any;
    readonly lijwallethandle_open_failures_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_open_lsp_channel: (a: number, b: bigint, c: number) => any;
    readonly lijwallethandle_open_lsp_channel_with: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_outstanding_close_attempts: (a: number) => [number, number, number, number];
    readonly lijwallethandle_parts_waiting_json: (a: number) => [number, number];
    readonly lijwallethandle_peek_channel_index: (a: number) => [number, number, number];
    readonly lijwallethandle_pending_onchain_audit_json: (a: number) => any;
    readonly lijwallethandle_perf_clear: (a: number) => void;
    readonly lijwallethandle_perf_report: (a: number) => [number, number];
    readonly lijwallethandle_persist_skew_at_load: (a: number) => number;
    readonly lijwallethandle_provider_choice_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_pump_peer: (a: number, b: number) => [number, number];
    readonly lijwallethandle_purge_force_closed_monitor: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly lijwallethandle_push_accept: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_push_in_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_push_link_parse: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_push_lock: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => any;
    readonly lijwallethandle_push_mark: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly lijwallethandle_push_out_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_push_out_preimage: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_push_prepare: (a: number, b: bigint, c: bigint, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_quote_route_fee: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: bigint) => any;
    readonly lijwallethandle_quote_route_fee_to_pubkey: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: bigint) => any;
    readonly lijwallethandle_register_push_subscription: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_relink_active_lsp: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_reserve_onchain_index: (a: number, b: number) => [number, number];
    readonly lijwallethandle_restore: (a: number, b: number, c: number, d: number) => any;
    readonly lijwallethandle_route_report: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => any;
    readonly lijwallethandle_route_state_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_send_cancel: (a: number, b: number, c: number) => [number, number, number];
    readonly lijwallethandle_send_memory_clear: (a: number, b: number, c: number) => [number, number, number];
    readonly lijwallethandle_send_memory_json: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_send_onchain: (a: number, b: number, c: number, d: number, e: number) => any;
    readonly lijwallethandle_send_onchain_all: (a: number, b: number, c: number, d: number) => any;
    readonly lijwallethandle_send_onchain_multi: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_send_onchain_with: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_send_payment: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_send_payment_via_lsp_route: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => any;
    readonly lijwallethandle_send_payment_with_retries: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: any, j: number, k: bigint, l: number, m: bigint) => any;
    readonly lijwallethandle_sent_outcomes_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_sent_parts_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_set_quorum_endpoints: (a: number, b: number, c: number) => [number, number];
    readonly lijwallethandle_sign_message: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_sp_address: (a: number) => [number, number, number, number];
    readonly lijwallethandle_sp_label_create: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_sp_label_update: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_sp_labels: (a: number) => [number, number, number, number];
    readonly lijwallethandle_sp_set_enabled: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_spendable_outputs_log: (a: number) => [number, number];
    readonly lijwallethandle_state_statement_json: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_subs_accept_body: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_accept_done: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_adopt_terms: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_agree_body: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly lijwallethandle_subs_agree_done: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly lijwallethandle_subs_behind_use: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_closed_take: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_code: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_end_again: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_end_body: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_subs_end_done: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_end_take_back: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_find_body: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly lijwallethandle_subs_find_done: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly lijwallethandle_subs_forget: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_invoice_check: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_invoice_url: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_list: (a: number) => [number, number, number, number];
    readonly lijwallethandle_subs_moved_begin: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_moved_done: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_subs_notice_filter: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_notice_read: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_pay_begin: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_pay_failed: (a: number, b: number, c: number) => [number, number, number];
    readonly lijwallethandle_subs_plan_review: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_refund_address_body: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_carried: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_check_end: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_close_plan: (a: number, b: number, c: number, d: number) => [number, number];
    readonly lijwallethandle_subs_seller_closed_record: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_info: (a: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_move_in: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_move_keep: (a: number, b: number, c: number) => [number, number, number];
    readonly lijwallethandle_subs_seller_moved_record: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_notice_event: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_prepare_hashes: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_set_on: (a: number, b: number) => [number, number];
    readonly lijwallethandle_subs_seller_sign_plan: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_take: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly lijwallethandle_subs_seller_work: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_signin: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_status_done: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_status_url: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_sync_body: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lijwallethandle_subs_sync_done: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_subs_wake_times: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_sweeper_broadcast_diag: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_sweeper_spend_attempt_diag: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_switch_lsp: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_switch_lsp_with: (a: number, b: number, c: number) => any;
    readonly lijwallethandle_tier2_onchain_sync: (a: number, b: number, c: number, d: number, e: number, f: number) => any;
    readonly lijwallethandle_tier2_rescan_from: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_tower_drop_ack: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly lijwallethandle_tower_drop_request_json: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_tower_put_ack: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly lijwallethandle_tower_put_request_json: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_tower_set_on: (a: number, b: number) => [number, number];
    readonly lijwallethandle_tower_set_picks: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly lijwallethandle_tower_status_request_json: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lijwallethandle_tower_summary_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_tower_voucher_json: (a: number) => [number, number, number, number];
    readonly lijwallethandle_tower_voucher_key: (a: number) => [number, number, number, number];
    readonly lijwallethandle_tower_voucher_set: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly lijwallethandle_tx_details: (a: number, b: number, c: number, d: number, e: number) => any;
    readonly lijwallethandle_tx_keep_drop_before: (a: number, b: number) => [number, number, number];
    readonly lijwallethandle_tx_keep_set_cap: (a: number, b: number) => [number, number, number, number];
    readonly lijwallethandle_tx_keep_status: (a: number) => [number, number, number, number];
    readonly lijwallethandle_watch_address_inbound: (a: number, b: number, c: number, d: number, e: number, f: number) => any;
    readonly lijwallethandle_watch_report: (a: number) => [number, number];
    readonly lsps2_buy_promise: (a: number, b: number, c: number, d: number, e: bigint, f: number, g: number) => any;
    readonly lsps2_get_info: (a: number, b: number, c: number, d: number) => any;
    readonly psbt_probe: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly pubkey_from_mnemonic: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly push_backup: (a: number, b: number, c: number, d: number, e: number, f: number) => any;
    readonly register_lsp: (a: number, b: number, c: number, d: number) => any;
    readonly registry_list_check: (a: number, b: number, c: number, d: number) => [number, number];
    readonly registry_must_sign: (a: number, b: number) => number;
    readonly registry_own_report: () => [number, number];
    readonly registry_record_text: (a: number, b: number) => [number, number, number, number];
    readonly set_backup_off: (a: number) => void;
    readonly set_broadcast_one: (a: number) => void;
    readonly set_coop_cpfp_auto: (a: number) => number;
    readonly set_fee_margin_sats: (a: number) => number;
    readonly set_lsp_reserve_ppm: (a: number) => number;
    readonly set_offline_start: (a: number) => void;
    readonly sign_psbt_hex: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly unwrap_mnemonic: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly validate_mnemonic: (a: number, b: number) => [number, number];
    readonly wasm_build_version: () => [number, number];
    readonly wrap_mnemonic: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly ws_pass: (a: number, b: number, c: number, d: number) => number;
    readonly ws_preopen: (a: number, b: number) => [number, number];
    readonly ws_preopen_drop: () => void;
    readonly rustsecp256k1_v0_11_context_create: (a: number) => number;
    readonly rustsecp256k1_v0_11_context_destroy: (a: number) => void;
    readonly rustsecp256k1_v0_11_default_illegal_callback_fn: (a: number, b: number) => void;
    readonly rustsecp256k1_v0_11_default_error_callback_fn: (a: number, b: number) => void;
    readonly rustsecp256k1_v0_10_0_context_create: (a: number) => number;
    readonly rustsecp256k1_v0_10_0_context_destroy: (a: number) => void;
    readonly rustsecp256k1_v0_10_0_default_illegal_callback_fn: (a: number, b: number) => void;
    readonly rustsecp256k1_v0_10_0_default_error_callback_fn: (a: number, b: number) => void;
    readonly wasm_bindgen__convert__closures_____invoke__h4e6bce1ec0492195: (a: number, b: number, c: any, d: any) => void;
    readonly wasm_bindgen__convert__closures_____invoke__hd7c589fa23e48fed: (a: number, b: number, c: any) => [number, number];
    readonly wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4_350: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4_351: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen__convert__closures_____invoke__h3ad6878d23cf0c0f: (a: number, b: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_destroy_closure: (a: number, b: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
