/* @ts-self-types="./lij_wasm.d.ts" */

export class LijWalletHandle {
    static __wrap(ptr) {
        const obj = Object.create(LijWalletHandle.prototype);
        obj.__wbg_ptr = ptr;
        LijWalletHandleFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        LijWalletHandleFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_lijwallethandle_free(ptr, 0);
    }
    /**
     * S21 build #1 (ledger reconciler): expose LDK's recent outbound
     * payments for the startup RECENT backfill. JSON array of
     * {state, payment_id, payment_hash?, total_msat?}. try_lock — the
     * frontend retries on a stagger, never blocks the UI thread.
     * v189 (S29): abandon a stuck outbound payment by PaymentId hex, as
     * reported by list_recent_payments_json. Makes ledger retirement
     * terminal in LDK, so Pass-2 backfill can never resurrect a ghost
     * after a history clear.
     * @param {string} payment_id_hex
     */
    abandon_payment_by_id(payment_id_hex) {
        const ptr0 = passStringToWasm0(payment_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_abandon_payment_by_id(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * @returns {string | undefined}
     */
    active_lsp_json() {
        const ret = wasm.lijwallethandle_active_lsp_json(this.__wbg_ptr);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        let v1;
        if (ret[0] !== 0) {
            v1 = getStringFromWasm0(ret[0], ret[1]);
            wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        }
        return v1;
    }
    /**
     * v309 (S56, DP 2026-10-06 "Go"): the cloud copy for these words, pulled and written with the words alone — no
     * node built, nothing running that could write over it. The restore screen's Continue and "Use the cloud copy"
     * run it at the passphrase, the way a device file is loaded (v952). Resolves to
     * {"channels":n,"version":v,"saved_at_ms":t}; REJECTS with "NO_COPY", "FETCH: …" (no answer — nothing was changed)
     * or "CORRUPT: …" (the copy does not open — nothing was written).
     * @param {string} mnemonic
     * @param {string} config_json
     * @returns {Promise<any>}
     */
    static adopt_cloud_backup(mnemonic, config_json) {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(config_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_adopt_cloud_backup(ptr0, len0, ptr1, len1);
        return ret;
    }
    /**
     * v365 (S68, the channel state file): write a held file's manager and records into storage with the words alone,
     * no wallet built — see LijWallet::apply_channel_state_file. Returns {"records":n}.
     * @param {string} mnemonic
     * @param {string} config_json
     * @param {string} file_hex
     * @returns {string}
     */
    static apply_channel_state_file(mnemonic, config_json, file_hex) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(config_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(file_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_apply_channel_state_file(ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * @param {bigint} tick_count
     */
    background_tick(tick_count) {
        const ret = wasm.lijwallethandle_background_tick(this.__wbg_ptr, tick_count);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * @returns {Promise<any>}
     */
    backup() {
        const ret = wasm.lijwallethandle_backup(this.__wbg_ptr);
        return ret;
    }
    /**
     * v319: take the number of this phone's own outstanding upload as the phone's (the cloud holds that copy; its OK
     * was lost) — the note is read, its number committed (upward only), the note cleared. Returns the number taken,
     * 0 when no note stands. Never takes a number from the page: only the one this phone itself sent.
     * @returns {bigint}
     */
    backup_adopt_own() {
        const ret = wasm.lijwallethandle_backup_adopt_own(this.__wbg_ptr);
        return BigInt.asUintN(64, ret);
    }
    /**
     * v309 (S56): the cloud's number when it refused this phone's copy as older; 0 = no refusal. The page shows it
     * once and offers "Use the cloud copy" (adopt_cloud_backup at the next unlock) or "Replace the cloud copy with this
     * phone" (backup_replace_cloud).
     * @returns {bigint}
     */
    backup_conflict() {
        const ret = wasm.lijwallethandle_backup_conflict(this.__wbg_ptr);
        return BigInt.asUintN(64, ret);
    }
    /**
     * Manually push the current encrypted wallet state to all enabled backup
     * sinks (scenario-A backup). Returns `{"ok":true}`. This is the "Back up
     * now" action and our round-trip test entrypoint; automatic triggers will
     * reuse the same `LijWallet::backup()` path.
     * @returns {Promise<any>}
     */
    backup_now() {
        const ret = wasm.lijwallethandle_backup_now(this.__wbg_ptr);
        return ret;
    }
    /**
     * v359 (S65, DP's item 8 — the erase screen with the cloud copy Off): has the wallet's state changed since the
     * last backup took the flag? Reads the mirrored flag (storage::DirtyFlag; survives a reload). With the cloud copy
     * On the push takes it within a tick, so this answers "false" almost always; with the cloud copy Off only
     * backup_take (the device save) takes it — "true" then means the last backup file may be behind this phone.
     * @returns {boolean}
     */
    backup_pending() {
        const ret = wasm.lijwallethandle_backup_pending(this.__wbg_ptr);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * v268 (S48, DP): the words screen's question, asked BEFORE anything is written — see
     * LijWallet::backup_probe. Resolves to {"found":true,"channels":n,"version":v} or
     * {"found":false}; REJECTS with the reason when the service gave no answer (no
     * connection, service down) — the page treats that as a third outcome, never as "none".
     * @param {string} mnemonic
     * @param {string} config_json
     * @returns {Promise<any>}
     */
    static backup_probe(mnemonic, config_json) {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(config_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_backup_probe(ptr0, len0, ptr1, len1);
        return ret;
    }
    /**
     * v309 (S56): the person's decision to replace a newer cloud copy with this phone's state — the cloud's number
     * is taken as the phone's (the next copy is one above it) and one upload runs now.
     * @returns {Promise<any>}
     */
    backup_replace_cloud() {
        const ret = wasm.lijwallethandle_backup_replace_cloud(this.__wbg_ptr);
        return ret;
    }
    /**
     * v359: "Save backup to device" took the state — the page calls this right after export_backup_blob succeeded and
     * ONLY with the cloud copy Off (with it On the cloud push owns the flag). Answers what the flag was.
     * @returns {boolean}
     */
    backup_take() {
        const ret = wasm.lijwallethandle_backup_take(this.__wbg_ptr);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * v275 (Black Start): the sealed, signed push — see node::black_start_bundle_json. Read-only.
     * @returns {string}
     */
    black_start_bundle_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_black_start_bundle_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v313: the merged, sealed, signed push — see node::black_start_bundle_merged_json. Read-only.
     * @param {string} held_json
     * @param {string} chain_json
     * @returns {string}
     */
    black_start_bundle_merged_json(held_json, chain_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(held_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(chain_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_black_start_bundle_merged_json(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * v276 (Black Start): the kit's fingerprint — {"fp","channels"}; cheap, no signing. try_lock.
     * @returns {string}
     */
    black_start_fingerprint_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_black_start_fingerprint_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v211 (ESCAPE KIT): per-channel signed latest holder commitment
     * ("THE CLOSE") + pre-signed to_local sweep ("THE COLLECT",
     * nSequence = to_self_delay, two feerates — no RBF after the fact),
     * destination = PEEKED m/84 allocator index. Read-only by
     * constitution: nothing broadcast, nothing queued, counter not
     * advanced, state unchanged. Runs on the offline read-only instance.
     * Returns the kit as a JSON string.
     * v275 (Black Start): the NIP-06 identity — {"npub","pubkey"}. try_lock — WALLET_BUSY.
     * @returns {string}
     */
    black_start_identity_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_black_start_identity_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v313 (the kit across copies): which outpoints the chain must be asked about before a merge — see
     * node::black_start_merge_plan_json. Read-only.
     * @param {string} held_json
     * @returns {string}
     */
    black_start_merge_plan_json(held_json) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(held_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_black_start_merge_plan_json(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v404 (the public key review, finding 8): the write word this wallet's Black start kit carries to ONE holder —
     * node::black_start_write_word. `holder_pubkey_hex`: that holder's node public key. Read-only; nothing is stored.
     * @param {string} holder_pubkey_hex
     * @returns {string}
     */
    black_start_write_word(holder_pubkey_hex) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(holder_pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_black_start_write_word(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Stage 0: each channel's facts for a hidden route through the provider.
     * @returns {string}
     */
    bolt12_stage0_channels_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_bolt12_stage0_channels_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * Stage 0: the record of onion messages out and in, and whether the test switch was on at this start. With the
     * wallet busy the record alone is given (it is its own; it needs no lock).
     * @returns {string}
     */
    bolt12_stage0_log_json() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.lijwallethandle_bolt12_stage0_log_json(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * v166 (#29-4b): RBF-replace one of OUR pending on-chain sends at a
     * higher fee. Same inputs, same destination; the delta comes out of the
     * change. The engine enforces BIP-125 economics and answers with
     * actionable minimum/maximum sat/vB messages on violation.
     * @param {string} old_txid
     * @param {number} new_fee_rate_sat_per_kw
     * @returns {Promise<any>}
     */
    bump_onchain_send(old_txid, new_fee_rate_sat_per_kw) {
        const ptr0 = passStringToWasm0(old_txid, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_bump_onchain_send(this.__wbg_ptr, ptr0, len0, new_fee_rate_sat_per_kw);
        return ret;
    }
    /**
     * Background tick — JS calls every second to keep LDK alive.
     * Handles peer keepalives, channel maintenance, and event processing.
     * S30 (v199): read the chain flight recorder — the ChainCoordinator's
     * event ledger (tip advances, stale drops, confirmations, independent
     * observations, with heights). Read-only diagnosis surface.
     * @param {number} limit
     * @returns {string}
     */
    chain_events_json(limit) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_chain_events_json(this.__wbg_ptr, limit);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v365: build the channel state file now — see node::channel_state_file_build_json. Saves the manager first.
     * @param {number} min_version
     * @returns {string}
     */
    channel_state_file_build_json(min_version) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_channel_state_file_build_json(this.__wbg_ptr, min_version);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v365: a held file against this copy — see channel_state_file::compare. Read-only.
     * @param {string} file_hex
     * @returns {string}
     */
    channel_state_file_compare_json(file_hex) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(file_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_channel_state_file_compare_json(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v365: this copy's channel state fingerprint ("" = no channel state yet). Read-only.
     * @returns {string}
     */
    channel_state_fp() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_channel_state_fp(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v302 (S54): the Address watcher row's Save check — resolves to the server's tip height when `base` is a
     * clean https address answering as an Esplora server (/blocks/tip/height, then /address/<a never-funded probe
     * address>/utxo); rejects with the reason otherwise. Nothing of the user's is sent.
     * @param {string} base
     * @returns {Promise<any>}
     */
    check_watch_server(base) {
        const ptr0 = passStringToWasm0(base, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_check_watch_server(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * @returns {string}
     */
    claimed_payments_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_claimed_payments_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * Initiate a cooperative close. Synchronous from JS perspective —
     * returns once shutdown is sent. Actual close confirmation arrives
     * later via the closed-channels list.
     * @param {string} channel_id_hex
     */
    close_channel(channel_id_hex) {
        const ptr0 = passStringToWasm0(channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_close_channel(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * v397 (DP 2026-11-28 "Agreed, do this." — a speed choice at the close for a channel the wallet opened): the
     * cooperative close asking for a closing fee of at least `sat_per_vb`. It counts only where this wallet pays the
     * closing fee (a channel it opened); on a channel the provider opened the provider pays and names the fee.
     * 0 = `close_channel`.
     * @param {string} channel_id_hex
     * @param {number} sat_per_vb
     */
    close_channel_at_rate(channel_id_hex, sat_per_vb) {
        const ptr0 = passStringToWasm0(channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_close_channel_at_rate(this.__wbg_ptr, ptr0, len0, sat_per_vb);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * TEMP diagnostic: dump the close-event log — every ChannelClosed reason and
     * every coop/force close invocation, with timestamps, so the close SEQUENCE
     * for a channel is visible. Remove with the rest of the temp diagnostics.
     * @returns {string}
     */
    close_event_log() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.lijwallethandle_close_event_log(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * S24 Build 13: per-channel close values (see lij-core close_values_json).
     * @returns {string}
     */
    close_values_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_close_values_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v393: the wait a channel's money has after a close by force — `[{"channel_id","own_close_delay","anchors"}]`
     * (node::close_waits_json). WALLET_BUSY when the engine cannot be asked this instant.
     * @returns {string}
     */
    close_waits_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_close_waits_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v309 (S56): what the cloud holds for this wallet — {"found":true,"channels":n,"version":v,"saved_at_ms":t} or
     * {"found":false}; REJECTS when the service gave no answer. Nothing is written. The warning before a device file
     * is loaded compares the file's date and number with these.
     * @returns {Promise<any>}
     */
    cloud_backup_info() {
        const ret = wasm.lijwallethandle_cloud_backup_info(this.__wbg_ptr);
        return ret;
    }
    /**
     * v310 (S57, DP 2026-10-07 "Go with … 1"): the cloud copy's number and date only — {"found":true,"version":v,
     * "saved_at_ms":t} or {"found":false}; REJECTS when the service gave no answer (or has no /backup/meta). The page
     * compares the number with this phone's before the first connection to the provider; nothing is pulled or written.
     * v319 (S57, DP 2026-10-08 14:40 "Go"): the answer adds "fingerprint" (the stored copy's, or null) and "own" —
     * true when the cloud's copy is THIS PHONE'S OWN UPLOAD: its number and fingerprint are the ones this phone noted
     * before an upload whose OK never arrived (the app put away mid-upload). The page then takes the number
     * (backup_adopt_own) and connects with no warning; a copy this phone never sent reads own:false as before.
     * @returns {Promise<any>}
     */
    cloud_backup_meta() {
        const ret = wasm.lijwallethandle_cloud_backup_meta(this.__wbg_ptr);
        return ret;
    }
    /**
     * v281 (S50, coin control): mark one coin. `req` is JSON {"txid","vout", "frozen"?:
     * bool, "note"?: string} — a field left out is left alone; a note is cleaned and
     * capped at 120 code points in the engine. Answers the coin's mark as stored (JSON
     * {"txid","vout","frozen","note","ts_ms"}) plus "frozen_count". Written to the
     * marks store (its own encrypted key — a sync in flight cannot clobber it).
     * @param {string} req
     * @returns {string}
     */
    coin_mark(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_coin_mark(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Connect to a Lightning peer over WebSocket.
     * @param {string} pubkey_hex
     * @param {string} wss_url
     * @returns {Promise<any>}
     */
    connect_to_peer(pubkey_hex, wss_url) {
        const ptr0 = passStringToWasm0(pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(wss_url, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_connect_to_peer(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        return ret;
    }
    /**
     * v353 (S63, pathfinding r9 §3d — DP 2026-10-25 "after the 5th failed try, the wallet asks the user whether to keep
     * trying (5 or 10 more), and the failed paths are not forgotten"): more tries of a send whose memory this engine
     * holds. Every pair and node that refused stays avoided; new refusals join them; the attempt numbers continue
     * ("6 of 10"). Refused when nothing is remembered for the invoice (a reload, a Stop, a success).
     * @param {string} bolt11
     * @param {string} route_endpoint
     * @param {string} route_macaroon_hex
     * @param {number} more_tries
     * @param {Function} progress_callback
     * @param {bigint | null} [amount_sats_override]
     * @param {bigint | null} [amount_msat_override]
     * @returns {Promise<any>}
     */
    continue_payment(bolt11, route_endpoint, route_macaroon_hex, more_tries, progress_callback, amount_sats_override, amount_msat_override) {
        const ptr0 = passStringToWasm0(bolt11, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(route_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(route_macaroon_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_continue_payment(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, more_tries, progress_callback, !isLikeNone(amount_sats_override), isLikeNone(amount_sats_override) ? BigInt(0) : amount_sats_override, !isLikeNone(amount_msat_override), isLikeNone(amount_msat_override) ? BigInt(0) : amount_msat_override);
        return ret;
    }
    /**
     * On-chain send (option D, increment 2): P2WPKH spend from the m/84
     * spendable chain, change to m/84'/{coin}'/0'/1/0. `amount_sats` is a JS
     * number (f64 is exact up to 2^53, far above the 2.1e15-sat supply cap);
     * `fee_rate_sat_per_kw` is LDK sat/kilo-weight (use FeeQuote::on_chain_sweep).
     * S45 (DP): plan (send=false) or send (send=true) a CPFP child for a
     * pending cooperative close — the user's Speed up on the on-chain face.
     * Always forced (the user's tap skips the automatic mode's gates).
     * Returns JSON {ok, can, reason, child_fee_sats, parent_rate_vb, target_vb, txid}.
     * @param {string} channel_id_hex
     * @param {boolean} send
     * @returns {Promise<any>}
     */
    coop_cpfp(channel_id_hex, send) {
        const ptr0 = passStringToWasm0(channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_coop_cpfp(this.__wbg_ptr, ptr0, len0, send);
        return ret;
    }
    /**
     * v415 (S77, DP's item 3): "Faster" at a mutual close. The plan (`send == false`) or the speed-up itself, ONLY
     * WHEN IT IS DUE — the chain is asked first whether the close has confirmed; nothing is due while no block has
     * passed since the close and its own fee rate is at or above the fast rate (lij_core::node::coop_fast_due).
     * The answer has coop_cpfp's shape; `can` is false with the reason while nothing is due.
     * @param {string} channel_id_hex
     * @param {boolean} send
     * @returns {Promise<any>}
     */
    coop_cpfp_when_due(channel_id_hex, send) {
        const ptr0 = passStringToWasm0(channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_coop_cpfp_when_due(this.__wbg_ptr, ptr0, len0, send);
        return ret;
    }
    /**
     * @param {string} config_json
     * @returns {Promise<any>}
     */
    static create(config_json) {
        const ptr0 = passStringToWasm0(config_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_create(ptr0, len0);
        return ret;
    }
    /**
     * @param {bigint | null | undefined} amount_sats
     * @param {string} memo
     * @param {bigint} expiry_seconds
     * @param {string | null} [lsp_endpoint]
     * @param {string | null} [lsp_route_macaroon]
     * @returns {Promise<any>}
     */
    create_invoice(amount_sats, memo, expiry_seconds, lsp_endpoint, lsp_route_macaroon) {
        const ptr0 = passStringToWasm0(memo, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        var ptr1 = isLikeNone(lsp_endpoint) ? 0 : passStringToWasm0(lsp_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len1 = WASM_VECTOR_LEN;
        var ptr2 = isLikeNone(lsp_route_macaroon) ? 0 : passStringToWasm0(lsp_route_macaroon, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_create_invoice(this.__wbg_ptr, !isLikeNone(amount_sats), isLikeNone(amount_sats) ? BigInt(0) : amount_sats, ptr0, len0, expiry_seconds, ptr1, len1, ptr2, len2);
        return ret;
    }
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
     * @param {bigint} amount_sats
     * @param {string} memo
     * @param {bigint} expiry_seconds
     * @param {string} lsp_endpoint
     * @param {string} lsp_route_macaroon
     * @returns {Promise<any>}
     */
    create_invoice_with_jit(amount_sats, memo, expiry_seconds, lsp_endpoint, lsp_route_macaroon) {
        const ptr0 = passStringToWasm0(memo, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(lsp_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(lsp_route_macaroon, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_create_invoice_with_jit(this.__wbg_ptr, amount_sats, ptr0, len0, expiry_seconds, ptr1, len1, ptr2, len2);
        return ret;
    }
    /**
     * @param {string} memo
     * @param {bigint} expiry_seconds
     * @param {string} lsp_endpoint
     * @param {string} lsp_route_macaroon
     * @returns {Promise<any>}
     */
    create_open_invoice_with_jit(memo, expiry_seconds, lsp_endpoint, lsp_route_macaroon) {
        const ptr0 = passStringToWasm0(memo, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(lsp_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(lsp_route_macaroon, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_create_open_invoice_with_jit(this.__wbg_ptr, ptr0, len0, expiry_seconds, ptr1, len1, ptr2, len2);
        return ret;
    }
    /**
     * DIAGNOSTICS: monitor census + spend-walker liveness for the on-device
     * status pane (iOS has no console). See node::diagnostics_json.
     * @returns {string}
     */
    diagnostics_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_diagnostics_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * Step 3 (S30): drop a tier-2 pending tx by txid — the dead-funding
     * janitor's executioner. The UI judges (Esplora outspend verdicts on the
     * record's spent_outpoints); this removes the record so
     * rebroadcast-until-seen stops and its input reservation releases.
     * Returns {"removed":bool}.
     * @param {string} txid_hex
     * @returns {string}
     */
    drop_pending_tx(txid_hex) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(txid_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_drop_pending_tx(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Step 3.6 diagnostic: returns full LDK ChannelDetails as a JSON
     * string. Use from F12 console for inspection when the slim
     * get_channels() output isn't enough.
     * @returns {string}
     */
    dump_channel_details_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_dump_channel_details_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * End relationship with an LSP. Returns JSON array of per-channel
     * outcomes: [{ "channel_id_hex": "...", "ok": true/false, "error": "..." }, ...]
     * @param {string} lsp_pubkey_hex
     * @returns {string}
     */
    end_lsp_relationship(lsp_pubkey_hex) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(lsp_pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_end_lsp_relationship(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * @returns {string}
     */
    escape_export() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_escape_export(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v209: the SAME ciphertext the cloud sink receives, returned to the page
     * for a manual device download. Forces a fresh snapshot via the dirty
     * handle; state is unchanged, so the next auto-backup is a cheap no-op.
     * @returns {string}
     */
    export_backup_blob() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_export_backup_blob(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * Force close a channel. Destructive — UI must confirm first.
     * @param {string} channel_id_hex
     */
    force_close(channel_id_hex) {
        const ptr0 = passStringToWasm0(channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_force_close(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Abandon all channels WITHOUT broadcasting (safe recovery from a stale
     * restore). Call this BEFORE reconnecting to peers to avoid the
     * data-loss-protect panic on channel_reestablish. Returns channels closed.
     * @returns {number}
     */
    force_close_all_without_broadcasting() {
        const ret = wasm.lijwallethandle_force_close_all_without_broadcasting(this.__wbg_ptr);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] >>> 0;
    }
    /**
     * Force-close ONE channel without broadcasting any tx. For a stranded
     * open whose funding never confirmed (LDK's no-progress watchdog keeps
     * dropping the peer over it). Broadcasts nothing — safe for an
     * unconfirmed funding. Destructive — UI must confirm first.
     * @param {string} channel_id_hex
     */
    force_close_without_broadcasting(channel_id_hex) {
        const ptr0 = passStringToWasm0(channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_force_close_without_broadcasting(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Auto-backup tick: if channel state changed since the last push, snapshot
     * it under the lock, release, then push to enabled sinks UNLOCKED. Cheap
     * no-op when nothing changed; the frontend calls this on a slow debounce
     * interval. Never holds the wallet mutex across the push's `.await`.
     * v250 (S46, DP GO): delete this wallet's cloud copy at every enabled sink.
     * Local state is untouched; the caller decides what follows (the Privacy
     * switch turning Off, or the Erase gate's "delete the cloud copy too").
     * Answers {"ok":true,"forgotten":N,"existed":bool}; an error if every sink refused.
     * @returns {Promise<any>}
     */
    forget_cloud_backup() {
        const ret = wasm.lijwallethandle_forget_cloud_backup(this.__wbg_ptr);
        return ret;
    }
    /**
     * @returns {Promise<any>}
     */
    get_balance() {
        const ret = wasm.lijwallethandle_get_balance(this.__wbg_ptr);
        return ret;
    }
    /**
     * @returns {string}
     */
    get_chain_status() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_get_chain_status(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * @returns {string}
     */
    get_channels() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_get_channels(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v165 (#29-4a): current fee-rate tiers for the speed picker (JSON).
     * @returns {string}
     */
    get_fee_rates() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_get_fee_rates(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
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
     * @param {string} txid
     * @returns {Promise<any>}
     */
    identify_own_output(txid) {
        const ptr0 = passStringToWasm0(txid, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_identify_own_output(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v221 (DP fire-and-forget): device-file backup import — parses the v209
     * export's StateBlob JSON and injects through the same generic path the
     * cloud restore uses (wrong-seed files fail decryption). Returns
     * {"keys":N}; the page gates live channels and reloads — state applies
     * on the reboot.
     * @param {string} blob_json
     * @returns {string}
     */
    import_backup_blob(blob_json) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(blob_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_import_backup_blob(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v268 (S48, DP): a device backup file opened with the words only — no node built, no
     * network — so the restore flow can take a file before any state exists on the device,
     * and a phone with no connection can still reach its offline room. Writes the file's
     * channel state; the page reloads after. Returns {"channels":n}.
     * @param {string} mnemonic
     * @param {string} config_json
     * @param {string} blob_json
     * @returns {string}
     */
    static import_backup_file(mnemonic, config_json, blob_json) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(config_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(blob_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_import_backup_file(ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * Session 23 (1b engine half): version of the last vault push, read
     * from KEY_BACKUP_VERSION (u64 BE). Returns 0 when no push has ever
     * happened. Feeds the standing Backup drilldown row
     * ("vault · vNNN · synced").
     * @returns {number}
     */
    last_backup_version() {
        const ret = wasm.lijwallethandle_last_backup_version(this.__wbg_ptr);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0];
    }
    /**
     * v383 (S72, DP 2026-11-24 on "Section F"; docs/design/routes/f2-r1.md): ONE REQUEST TO THE PROVIDER INSIDE THE
     * LIGHTNING CONNECTION (LSPS0, message 37913). Resolves to the JSON text {"ok","status","body"} — the same shape
     * for an answer and for a refusal, the body being what the request's web route answers — or, when the path itself
     * failed, {"ok":false,"status":0,"path_error":{"code","message"}}. Rejects with "not_connected" (the provider is
     * not connected: nothing was sent), "timeout" (no answer within `timeout_ms`, 1 to 120 s), "WALLET_BUSY" (try
     * again in a moment) or the engine's refusal of the request. THE WALLET'S LOCK IS HELD ONLY WHILE THE MESSAGE IS
     * QUEUED, never while this waits: the answer arrives as a frame from the provider, and a frame waits for the lock.
     * @param {string} provider_pubkey
     * @param {string} method
     * @param {string} params_json
     * @param {number} timeout_ms
     * @returns {Promise<any>}
     */
    lijox_call(provider_pubkey, method, params_json, timeout_ms) {
        const ptr0 = passStringToWasm0(provider_pubkey, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(method, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(params_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_lijox_call(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, timeout_ms);
        return ret;
    }
    /**
     * v383: the path's counts — JSON {sent, answered, refused, path_errors, ended_by_disconnect, cancelled, parts_out,
     * parts_in, ignored, waiting}. Read by Diagnostics → Performance.
     * @returns {string}
     */
    lijox_counts() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_lijox_counts(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v384 (F3a-1): THE PAGE HANDS OVER WHAT A PROVIDER SERVES INSIDE THE CONNECTION — `methods_json` is a JSON array
     * of method names, that provider's own `lijox.hello` answer as the page keeps it. The engine's own requests to
     * the provider in use (the route request, the route report, the outcome check) then go inside the connection
     * for the methods on the list and are not sent as web requests. The whole list for that provider is replaced;
     * "[]" means it serves none. → how many names are kept. Rejects with "WALLET_BUSY" (try again in a moment).
     * @param {string} provider_pubkey
     * @param {string} methods_json
     * @returns {number}
     */
    lijox_served_set(provider_pubkey, methods_json) {
        const ptr0 = passStringToWasm0(provider_pubkey, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(methods_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_lijox_served_set(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] >>> 0;
    }
    /**
     * Return the closed-channel log as JSON.
     * @returns {string}
     */
    list_closed_channels() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_list_closed_channels(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * @returns {Promise<any>}
     */
    list_lsps() {
        const ret = wasm.lijwallethandle_list_lsps(this.__wbg_ptr);
        return ret;
    }
    /**
     * List currently connected Lightning peers.
     * @returns {Promise<any>}
     */
    list_peers() {
        const ret = wasm.lijwallethandle_list_peers(this.__wbg_ptr);
        return ret;
    }
    /**
     * v166 (#29-4b): raw pending list for the bump UI (storage-only).
     * @returns {string}
     */
    list_pending_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_list_pending_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * @returns {string}
     */
    list_recent_payments_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_list_recent_payments_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v350 (S61, DP 2026-10-19: the wallet as a login — LNURL-auth): the answer for a site's login challenge. `login_url`
     * is the URL the LNURL decoded to (https, carrying tag=login and k1); the key is made for that site's host alone
     * (LUD-05, m/138'/…), the challenge signed with it (LUD-04). Returns JSON {"domain", "key", "sig"} — the page
     * fetches `login_url&sig=…&key=…` itself. Nothing is paid, nothing else leaves the wallet.
     * @param {string} login_url
     * @param {string} k1_hex
     * @returns {string}
     */
    lnurl_auth_answer(login_url, k1_hex) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(login_url, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(k1_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_lnurl_auth_answer(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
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
     * @param {string} endpoint
     * @param {string} action
     * @param {string} name
     * @param {string} hashes_json
     * @returns {Promise<any>}
     */
    lnurlp_auth(endpoint, action, name, hashes_json) {
        const ptr0 = passStringToWasm0(endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(action, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passStringToWasm0(hashes_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len3 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_lnurlp_auth(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3);
        return ret;
    }
    /**
     * @param {number} count
     * @param {number | null} [start_hint]
     * @returns {Promise<any>}
     */
    lnurlp_prepare_hashes(count, start_hint) {
        const ret = wasm.lijwallethandle_lnurlp_prepare_hashes(this.__wbg_ptr, count, isLikeNone(start_hint) ? Number.MAX_SAFE_INTEGER : (start_hint) >>> 0);
        return ret;
    }
    /**
     * Estimate for the + Add channel UI: spendable on-chain, the MAX channel
     * value openable at this fee rate (spendable − funding fee − anchor
     * reserve), and the floor/reserve constants. Reads the Tier-2 view from
     * local storage; needs no wallet lock.
     * @param {number} fee_rate_sat_per_vb
     * @returns {Promise<any>}
     */
    lsp_channel_open_estimate(fee_rate_sat_per_vb) {
        const ret = wasm.lijwallethandle_lsp_channel_open_estimate(this.__wbg_ptr, fee_rate_sat_per_vb);
        return ret;
    }
    /**
     * v282: the + Add channel estimate for the CHOSEN coins — `req` JSON {"fee_rate_sat_per_vb",
     * "inputs"?: [{"txid","vout"}]}; max_channel_sats is what exactly those coins can open.
     * A frozen or unknown choice answers {"problem": "…"} with max_channel_sats 0.
     * @param {string} req
     * @returns {Promise<any>}
     */
    lsp_channel_open_estimate_with(req) {
        const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_lsp_channel_open_estimate_with(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v323 (§13): what an open WOULD spend — `req` JSON {"channel_sats","fee_rate_sat_per_vb","inputs"?:[{"txid","vout"}]}
     * — answers {"inputs","fee_sats","mixed_inputs","links_mixed"} (the sheet's mixed-coin warning: links_mixed) or
     * {"problem"} in plain words. The open's own pick.
     * @param {string} req
     * @returns {string}
     */
    lsp_channel_open_pick(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_lsp_channel_open_pick(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v355 (S63, Kimi round 2 — DP's F10 and F4/F6 rulings): THE PROOF, generalised. Signs the LSP's single-use challenge
     * over an action from lij_core's fixed list (heartbeat, lsps2-pending, client-prefs, push-claim, push-deliver,
     * push-claim-status, lnurl-note) and a record_id the page assembles from the body it is about to send; the adapter
     * rebuilds the record and refuses anything else. Resolves to `{node_pubkey, nonce, signature}`. An action off the
     * list is refused in the engine — the key is never a general signing oracle.
     * @param {string} endpoint
     * @param {string} action
     * @param {string} record_id
     * @returns {Promise<any>}
     */
    lsp_proof(endpoint, action, record_id) {
        const ptr0 = passStringToWasm0(endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(action, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(record_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_lsp_proof(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
        return ret;
    }
    /**
     * Dev tool: manually mark a funding transaction as confirmed at a
     * given height. Synthesizes block headers and notifies LDK's chain
     * listeners — pre-Neutrino workaround for the stuck-channel case.
     * Returns the channels list as JSON after the confirmation is processed.
     * @param {string} funding_tx_hex
     * @param {number} confirmed_at_height
     * @returns {string}
     */
    mark_funding_confirmed(funding_tx_hex, confirmed_at_height) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(funding_tx_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mark_funding_confirmed(this.__wbg_ptr, ptr0, len0, confirmed_at_height);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Pre-maturity closing funds (ChannelMonitor claimable, CSV-locked).
     * See node::maturing_balances_json.
     * @returns {string}
     */
    maturing_balances_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_maturing_balances_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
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
     * @returns {string}
     */
    maturing_outputs() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_maturing_outputs(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v173: the planner's own sendable ceiling — the ONE number every send
     * surface quotes (identical math to mpp_plan's total_usable_sats).
     * @returns {bigint}
     */
    max_sendable_sats() {
        const ret = wasm.lijwallethandle_max_sendable_sats(this.__wbg_ptr);
        return BigInt.asUintN(64, ret);
    }
    /**
     * @returns {Promise<any>}
     */
    maybe_backup() {
        const ret = wasm.lijwallethandle_maybe_backup(this.__wbg_ptr);
        return ret;
    }
    /**
     * Phase 1b: the attempt's pool channel as the node sees it (PoolChannel JSON), or null — for the Mix screen.
     * @param {string} attempt_id
     * @returns {string}
     */
    mix_attempt_channel(attempt_id) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_channel(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Phase 1b (§6.2.1; step 11b): the answer to an Out's `open_channel` — open a channel of that size with the
     * provider for this attempt (the node's pool channel; its funding script reaches the attempt on the next tick).
     * A refusal (no provider connection, LDK's) stops the attempt; answers the Out JSON either way.
     * @param {string} attempt_id
     * @param {bigint} sats
     * @returns {string}
     */
    mix_attempt_channel_open(attempt_id, sats) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_channel_open(this.__wbg_ptr, ptr0, len0, sats);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Phase 1b (§6.2.3; step 11a): the answer to an Out's `fund_channel` — the channel is saved with the provider's
     * first-commitment signature; the coin signature may follow.
     * @param {string} attempt_id
     * @returns {string}
     */
    mix_attempt_channel_saved(attempt_id) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_channel_saved(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * A coin check's answer (the filter server's /coin JSON through a provider) for one coin the Out asked about. v328:
     * an empty answer (or "{}") = no provider answered — the attempt stops without naming anyone (a phone that cannot
     * reach an answerer is the one with the problem); only an answer that came back can fail a coin.
     * @param {string} attempt_id
     * @param {string} ask
     * @param {string} answer
     * @returns {string}
     */
    mix_attempt_coin(attempt_id, ask, answer) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(ask, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(answer, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_coin(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * v336 (Phase 2a): a coin check with no provider — this wallet's own explorers (the independent quorum) answer
     * for one coin the Out asked about: known and confirmed, the output as registered (value and script), unspent.
     * No answer from the explorers = no answer (the attempt stops naming no one, as with a provider's silence).
     * Answers the Out JSON after the result reaches the attempt.
     * @param {string} attempt_id
     * @param {string} ask
     * @returns {Promise<any>}
     */
    mix_attempt_coin_quorum(attempt_id, ask) {
        const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(ask, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_attempt_coin_quorum(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        return ret;
    }
    /**
     * The creating phone ("create" notice): `start` JSON {"seat_pk","attempt_id","size","peers","relay","sizes",
     * "max_fee_sat_vb","refused"?}, the pool's fee rate, and the other opened seats' keys (JSON array). Answers {"out",
     * "announcement","relay_filter","pool_pk"} — the page hands the announcement to the provider (announce), then joins
     * the relay with the token.
     * @param {string} start
     * @param {number} fee_rate_sat_vb
     * @param {string} seat_pks
     * @returns {string}
     */
    mix_attempt_create(start, fee_rate_sat_vb, seat_pks) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(start, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(seat_pks, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_create(this.__wbg_ptr, ptr0, len0, fee_rate_sat_vb, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The attempt is over for this page (done, stopped, or the app moved on): its keys leave memory.
     * @param {string} attempt_id
     * @returns {boolean}
     */
    mix_attempt_end(attempt_id) {
        const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_attempt_end(this.__wbg_ptr, ptr0, len0);
        return ret !== 0;
    }
    /**
     * An event the page read from the pool's relay. Answers the Out JSON ({"relay","payout","checks","save"(null),
     * "funding_signed","complete","stopped","phase"}).
     * @param {string} attempt_id
     * @param {string} event
     * @returns {string}
     */
    mix_attempt_event(attempt_id, event) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(event, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_event(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * A joining phone ("announcement" notice): `start` as for create, and the announcement. Answers {"out",
     * "relay_filter","pool_pk"} — or the refusal in plain words (a pool not the provider's, fees above the limit…).
     * @param {string} start
     * @param {string} announcement
     * @returns {string}
     */
    mix_attempt_join(start, announcement) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(start, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(announcement, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_join(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * v339 (DP 2026-10-14 22:29): this phone leaves a running attempt on purpose — before its coin signature. The
     * members are told at once (an abort), the attempt stops with nothing moved and nobody named; the record, if
     * written, is wiped. Answers the Out JSON (its `stopped`). After the coin signature nothing happens.
     * @param {string} attempt_id
     * @returns {string}
     */
    mix_attempt_leave(attempt_id) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_leave(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Phase 1b (v0.10 §6.2.1; step 11a): the answer to an Out's `open_channel` — the opened channel's funding script
     * (P2WSH, hex) is this phone's payout; the registration goes out.
     * @param {string} attempt_id
     * @param {string} funding_spk_hex
     * @returns {string}
     */
    mix_attempt_payout(attempt_id, funding_spk_hex) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(funding_spk_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_payout(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The clock, every second or so while the attempt runs. Phase 1b: and the pool channel's news from the node —
     * its funding script (→ the payout registered), the provider's signature with the manager written (→ the coin
     * signature may follow), a close (→ the attempt stops).
     * @param {string} attempt_id
     * @returns {string}
     */
    mix_attempt_tick(attempt_id) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_attempt_tick(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v333: the speed-up itself — the quote taken afresh, this phone's payout spent alone to a fresh m/86 address of
     * this wallet's (marked mixed, as the payout was), signed with the payout's own key, broadcast, and recorded among
     * the sends still confirming (TxKind::MixSpeedUp — the row reads "Mix speed-up"). The record's settle check is
     * untouched: the payout's exit still settles the pool. Answers {"txid","child_fee_sats","arrives_sats","address"}.
     * @param {string} record_id
     * @param {bigint} target_sat_vb
     * @returns {Promise<any>}
     */
    mix_bump(record_id, target_sat_vb) {
        const ptr0 = passStringToWasm0(record_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_bump(this.__wbg_ptr, ptr0, len0, target_sat_vb);
        return ret;
    }
    /**
     * v333 (S59, DP 2026-10-14 "Bump stuck Mix exits is now-work"; spec v0.10 §6.4): what a speed-up of a record's pool
     * costs at `target_sat_vb` — the unconfirmed part of the chain (the funding and the exits up to this phone's, each
     * asked of the chain servers), the fee it carries, the child's fee that lifts it to the target, and what the new
     * coin carries. Nothing written. Answers the quote JSON (tatara::bump::BumpQuote; "problem" set when no child can
     * be offered — a channel pool, another wallet's payout, an exit already in a block, a rate below today's, a coin too
     * small, a speed-up already on its way).
     * @param {string} record_id
     * @param {bigint} target_sat_vb
     * @returns {Promise<any>}
     */
    mix_bump_quote(record_id, target_sat_vb) {
        const ptr0 = passStringToWasm0(record_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_bump_quote(this.__wbg_ptr, ptr0, len0, target_sat_vb);
        return ret;
    }
    /**
     * v327 (From Channel — "Close channel and join"): a channel this phone is closing so that its coin joins a pool —
     * `req` JSON {"channel_id","provider_pk","endpoint","size","payout":{"to":"this_wallet"},"rate_at_join","balance_sats"}.
     * Sealed, this phone only; one per channel and, like a seat, one per pool size. The page starts the cooperative close
     * itself and, once the close is in a block, takes the seat with its coin (mix_seat_new) and drops this.
     * @param {string} req
     */
    mix_close_join_add(req) {
        const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_close_join_add(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * v327: drop a close-join (its seat taken, the person left, or the coin cannot cover the pool) — true if it existed.
     * @param {string} channel_id
     * @returns {boolean}
     */
    mix_close_join_drop(channel_id) {
        const ptr0 = passStringToWasm0(channel_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_close_join_drop(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * v327: the close-joins on this phone, JSON [{"channel_id","provider_pk","endpoint","size","payout","rate_at_join",
     * "balance_sats","since_ms"}…].
     * @returns {string}
     */
    mix_close_joins() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_mix_close_joins(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * A new attempt's payout and change, handed out and marked together. `choice` is JSON {"to":"this_wallet"} or
     * {"to":"outside","address":"bc1p…"} (another wallet's taproot address — the room DP asked for; the screen comes
     * later). Answers {"payout_address","payout_spk_hex","payout_index","change_index","change_spk_hex"} or a refusal
     * in plain words.
     * @param {string} choice
     * @returns {string}
     */
    mix_hand_out(choice) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(choice, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_hand_out(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Hold coins for a Mix, or free them. `req` JSON {"coins":[["txid",vout],…],"hold":true|false}. Freeing leaves a coin
     * an unsettled attempt record names held (only its settlement frees it). Answers {"held","freed"}.
     * @param {string} req
     * @returns {string}
     */
    mix_hold(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_hold(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v326 (v0.10 §8 rule 10): "Keep my coin out of this pool" — `req` JSON {"coins":[["txid",vout]…],"fee_rate_sat_per_kw"}:
     * a coin a signed pool's record holds (the funding never came) is sent, alone, to a new address of this wallet's own
     * (the next change address), which ends that attempt for good; the record is wiped once that send is 6 deep. Only
     * when no setup is running (the page offers it then). Answers the send's result (SendResult JSON).
     * @param {string} req
     * @returns {Promise<any>}
     */
    mix_keep_out(req) {
        const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_keep_out(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v327: what "Keep my coin out of this pool" costs — `req` JSON {"coins":[["txid",vout]…],"fee_rate_sat_per_kw"} →
     * {"coin_sats","fee_sats","arrives_sats","sat_per_vb"} or {"problem"} in plain words; nothing written (the send itself,
     * mix_keep_out, hands out the address).
     * @param {string} req
     * @returns {string}
     */
    mix_keep_out_quote(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_keep_out_quote(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * A provider's notice {body, sig} for a seat, checked against the seat's provider's node key before anything in it
     * is read. Answers the notice (JSON, "type" first) or an error.
     * @param {string} seat_pk
     * @param {string} body
     * @param {string} sig
     * @returns {string}
     */
    mix_notice(seat_pk, body, sig) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(seat_pk, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(body, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(sig, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_notice(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * v336: a public seat creates a pool on its relay — `peers` people, `fee_rate_sat_vb` (within the seat's own fee
     * limit). Answers {"out", "announcement" (post it on the relay as ["EVENT", e]), "relay_filter", "attempt_id",
     * "pool_id", "pool_pk", "note"}; the phone answers the join requests itself through mix_attempt_event.
     * @param {string} seat_pk
     * @param {string} relay
     * @param {number} fee_rate_sat_vb
     * @param {number} peers
     * @returns {string}
     */
    mix_public_create(seat_pk, relay, fee_rate_sat_vb, peers) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(seat_pk, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(relay, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_public_create(this.__wbg_ptr, ptr0, len0, ptr1, len1, fee_rate_sat_vb, peers);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * v336: an event read under a public join's filter. Answers {"joined": bool, "rejected": bool, "out", and when
     * joined "relay_filter" (the pool's — switch the subscription) and "pool_pk"}; once joined the attempt runs through
     * mix_attempt_event / mix_attempt_tick as any other. A join that is neither is still waiting.
     * @param {string} attempt_id
     * @param {string} event
     * @returns {string}
     */
    mix_public_event(attempt_id, event) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(event, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_public_event(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * v344 (review 2b #1): would this seat take this room? The full check a join runs (the announcement's signature and
     * options, the size, the fee against the seat's limit, the route, the network) with no side effect — the page lists
     * and auto-joins only rooms that pass, so a stranger's odd-shaped announcement never costs a seat anything.
     * @param {string} seat_pk
     * @param {string} relay
     * @param {string} pool_event
     * @returns {string}
     */
    mix_public_fits(seat_pk, relay, pool_event) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(seat_pk, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(relay, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(pool_event, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_public_fits(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * v336 (Phase 2a): a public seat joins a pool the page found on its relay (a signed kind-2022 event: the public
     * Joinstr code's, or another LiJ's public pool). The engine checks the pool against the seat before anything is
     * sent (its size, the fee limit, the network, its timeout; a provider's pool is refused — that goes through the
     * provider), then answers {"out" (the join request to post), "relay_filter" (the join's own key: subscribe to it),
     * "attempt_id", "pool_id", "pool_pk", "note"}. The credentials then come through mix_public_event.
     * @param {string} seat_pk
     * @param {string} relay
     * @param {string} pool_event
     * @returns {string}
     */
    mix_public_join(seat_pk, relay, pool_event) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(seat_pk, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(relay, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(pool_event, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_public_join(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * v345: the join sent again (a fresh event from the same key) while it waits — every 20 s or so within the 90 s.
     * Answers {"out"} to post, or an error when the join is gone or was sent enough.
     * @param {string} attempt_id
     * @returns {string}
     */
    mix_public_join_again(attempt_id) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_public_join_again(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v336: what a pool announcement the page found on a public relay says (the engine's strict parse: a pool it would
     * refuse is an error here, so the page lists only pools it can join) — {"id","pool_pk","peers","denomination",
     * "fee_rate","timeout","network","lij"}.
     * @param {string} pool_event
     * @returns {string}
     */
    mix_public_peek(pool_event) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(pool_event, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_public_peek(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v336: a public join's clock — answers the reason (and forgets the join) when it has waited too long or the pool's
     * own time ran out; null while it may still be answered.
     * @param {string} attempt_id
     * @returns {any}
     */
    mix_public_timed_out(attempt_id) {
        const ptr0 = passStringToWasm0(attempt_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_public_timed_out(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return takeFromExternrefTable0(ret[0]);
    }
    /**
     * v325: what Join shows — `req` JSON {"size","coins":[["txid",vout]…],"fee_rate_sat_vb","peers"}: {"size","coin_sats",
     * "fee_sats","change_sats","covers","need_at_limit_sats","peers","fee_rate_sat_vb"} (covers = the coins cover the
     * pool at the fee limit, 1.5 × today's rate) — or {"problem"} in plain words. v327: and "to_miners_sats" (with no
     * change, what is left of the coin goes to the miners — named); and From Channel: {"size","close_sats",…} in place
     * of "coins" quotes the coin a cooperative close of a channel with that balance will pay, with "no_change_band"
     * ([low, top] — the balance that covers the pool at the limit and leaves no change at today's rate) when one exists.
     * @param {string} req
     * @returns {string}
     */
    mix_quote(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_quote(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * At start and after a restore (§9 rule 7): the holds become exactly the coins a seat on this phone
     * (`seat_coins` JSON [["txid",vout],…]) or an unsettled record names. Answers {"freed","added"}.
     * @param {string} seat_coins
     * @returns {string}
     */
    mix_reconcile(seat_coins) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(seat_coins, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_reconcile(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Wipe an attempt record and free its coins — at once for an attempt that ended before this phone's coin
     * signature (§9 rule 3). Marks the backup dirty (a record wiped is an upload trigger); the page pushes a clean kit
     * twice when this answers true.
     * @param {string} id
     * @returns {boolean}
     */
    mix_record_wipe(id) {
        const ptr0 = passStringToWasm0(id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_record_wipe(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * v325: the attempt records as the Mix screen shows them: [{"id","size","payout_index","saved_ms"}…]. v327: and
     * "inputs" (this phone's coins in the pool), "coin_sats", "state" ("waiting" | "funded" | "kept_out").
     * @returns {string}
     */
    mix_records() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_mix_records(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * How many attempt records this phone keeps (0 = the settle pass has nothing to do).
     * @returns {number}
     */
    mix_records_count() {
        const ret = wasm.lijwallethandle_mix_records_count(this.__wbg_ptr);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] >>> 0;
    }
    /**
     * A seat's request to its provider, signed by the seat key: `ask` JSON {"action": checkin|leave|pause|resume|open|
     * report|announce|backup, "attempt_id"?, "outcome"?, "announcement"?, "funding_hex"?, "exits"?}. Answers the POST body.
     * @param {string} seat_pk
     * @param {string} ask
     * @param {bigint} ts
     * @returns {string}
     */
    mix_seat_body(seat_pk, ask, ts) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(seat_pk, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(ask, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_seat_body(this.__wbg_ptr, ptr0, len0, ptr1, len1, ts);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The provider answered the seat request: its id.
     * @param {string} seat_pk
     * @param {string} seat_id
     */
    mix_seat_confirm(seat_pk, seat_id) {
        const ptr0 = passStringToWasm0(seat_pk, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(seat_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_seat_confirm(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Leave (or a refused or removed seat): the seat goes, its coins are freed (unless an unsettled record names one).
     * @param {string} seat_pk
     * @returns {boolean}
     */
    mix_seat_drop(seat_pk) {
        const ptr0 = passStringToWasm0(seat_pk, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_seat_drop(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * Join: a seat on the provider's waiting list. `req` JSON {"provider_pk","endpoint","size","coins":[["txid",vout]…],
     * "payout":{"to":"this_wallet"}|{"to":"outside","address"},"rate_at_join","ts"}. The seat's key is fresh; the coins
     * are held from now. Answers {"seat_pk","body"} — POST body to the provider's /tatara/seat, signed by the node key.
     * @param {string} req
     * @returns {string}
     */
    mix_seat_new(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_mix_seat_new(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * This phone's seats, without their secrets: [{"seat_pk","seat_id","provider_pk","endpoint","size","route","coins",
     * "payout","rate_at_join","since_ms"}…].
     * @returns {string}
     */
    mix_seats() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_mix_seats(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v325: send a complete pool — the funding, then each exit, in order (`txs` JSON ["hex"…]); "already known" counts as
     * sent; stops at the first refusal (the next spends it). Answers [{"ok","error"}…].
     * @param {string} txs
     * @returns {Promise<any>}
     */
    mix_send(txs) {
        const ptr0 = passStringToWasm0(txs, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_send(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * The chain decides (§8 rule 6; §9 rule 4 — a restored record is watched, never resumed): every record is checked
     * against the wallet's ledger — its exits SENT, in order, once its funding spent this phone's coin (again at most
     * every 10 minutes until the payout is settled; "already known" is fine), WIPED once settled (its coins freed, the
     * backup marked dirty), or watched. A payout to another wallet's address is not in this wallet's ledger: the depth
     * of EVERY exit of that pool is asked of the chain servers, so the question does not single out the payout. Answers
     * the report JSON {"send":[[id,[hex…]]…],"wiped":[[id,why]…],"watching","unreadable","sent":[[id,accepted,refused]…]};
     * the page pushes a clean kit twice when "wiped" is not empty.
     * @returns {Promise<any>}
     */
    mix_settle() {
        const ret = wasm.lijwallethandle_mix_settle(this.__wbg_ptr);
        return ret;
    }
    /**
     * The Tatara key's public half (33 bytes, hex) — what Mix on registers with the provider (door 1). From the 12 words
     * on a path of its own (DP 23:21), never stored. Answers JSON {"tatara_pk", "join_message"} for `ts` (seconds): the
     * page has the node key sign join_message (sign_message) and sends both.
     * @param {bigint} ts
     * @returns {string}
     */
    mix_tatara_pub(ts) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_mix_tatara_pub(this.__wbg_ptr, ts);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v329: is this transaction known to the network? Asks the independent quorum (tx_known): {"known": true}
     * with "confirmed" and "height" (null in the mempool) — {"known": false} when a reachable server said definitively
     * that it has no such transaction — {"known": null} when the quorum could not answer (proves nothing). The Mix
     * screen offers "Pull my coin back" only on a definite false.
     * @param {string} txid
     * @returns {Promise<any>}
     */
    mix_tx_status(txid) {
        const ptr0 = passStringToWasm0(txid, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_mix_tx_status(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * GIVE THE MOVE UP (before the release). The new channel, never funded, is dropped. If the old channel's close
     * was already asked for, it is not signed for the new channel and ends by the wallet's own close by force.
     * @param {string} why
     * @returns {string}
     */
    move_close_abandon(why) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(why, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_move_close_abandon(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * BEGIN. `lsp_json` is the registry record of the provider the wallet moves to (the wallet must be connected to
     * it: `connect_to_peer`); `old_channel_id_hex` the channel to move — one its provider opened, from engine v395
     * on, with no payment in flight. Answers the record (`move_close_json`). The steps then go by themselves up to
     * "saved"; the page pushes the Black start kit when that is on and calls `move_close_release`.
     * @param {string} lsp_json
     * @param {string} old_channel_id_hex
     * @returns {string}
     */
    move_close_begin(lsp_json, old_channel_id_hex) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(lsp_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(old_channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_move_close_begin(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * v399 — BEGIN, for a channel THIS WALLET opened. The wallet pays that channel's closing fee, so the fee is fixed
     * here, in whole sats, before anything is opened or closed (`move_close_own_fee` gives the figure for a rate).
     * The new channel's size is the wallet's balance in the old channel less this fee, to the sat; the library signs
     * the closing transaction at this fee and no other. Everything after the begin is as in `move_close_begin`.
     * @param {string} lsp_json
     * @param {string} old_channel_id_hex
     * @param {number} closing_fee_sats
     * @returns {string}
     */
    move_close_begin_own(lsp_json, old_channel_id_hex, closing_fee_sats) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(lsp_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(old_channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_move_close_begin_own(this.__wbg_ptr, ptr0, len0, ptr1, len1, closing_fee_sats);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The move's record — `null` when none, else `{"new_provider","new_provider_name","old_provider",
     * "old_channel_id","amount_sats","new_channel_id","funding_script","promised_txid","promised_vout","state",
     * "failed_why","began_unix","held_unix","live","hold_deadline_secs"}`; `state` is one of opening, named, held,
     * signed, saved, released, done, failed.
     * @returns {string}
     */
    move_close_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_move_close_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v399: the fixed closing fee, in whole sats, for a rate in sats per virtual byte (the closing transaction is
     * reckoned at `lij_core::move_close::OWN_CLOSE_VBYTES` virtual bytes).
     * @param {number} sat_per_vb
     * @returns {number}
     */
    move_close_own_fee(sat_per_vb) {
        const ret = wasm.lijwallethandle_move_close_own_fee(this.__wbg_ptr, sat_per_vb);
        return ret >>> 0;
    }
    /**
     * RELEASE (only from "saved"): the wallet signs the closing transaction it noted — the one transaction of the
     * move. After this the move cannot be given up.
     * @returns {string}
     */
    move_close_release() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_move_close_release(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v394: the move's record for the page — `null` when none, else `{"pubkey","name","payment_hash","min_msat",
     * "set_at_ms","live","ends_at_ms","arrived_msat","refused_msat"}`. `arrived_msat` is what the engine took on the
     * move's hash; `refused_msat` is what it sent back as too little.
     * @returns {string}
     */
    move_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_move_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v416 (F2): the page's word after it asked the old provider to close one channel (`funding_txo`): `ok` — the
     * provider took the request, the wallet waits `wait_secs` from now; not `ok` — the wallet publishes its own
     * transaction at its next look. Answers the stops.
     * @param {string} channel_id_hex
     * @param {boolean} ok
     * @returns {string}
     */
    move_stop_asked(channel_id_hex, ok) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(channel_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_move_stop_asked(this.__wbg_ptr, ptr0, len0, ok);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v416 (F2): the old channels of moves that stopped after their close was asked for, closed on this phone
     * without publishing — `[]` when none, else `[{"channel_id","provider","funding_txo","sats","why",
     * "stopped_unix","asked_unix","ask_failed","published_unix","spent_by","confirmed","publish_from_unix",
     * "wait_secs","now_unix"}]`. `publish_from_unix`: when this wallet publishes its own transaction if nobody has
     * closed the channel before (null once a transaction that closes it is seen).
     * @returns {string}
     */
    move_stops_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_move_stops_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v394: end the move's record — the move is done, or it was given up. Safe when none is stored. (The engine
     * clears it by itself when that provider becomes the provider in use, and stops honouring it after a day.)
     */
    move_target_clear() {
        const ret = wasm.lijwallethandle_move_target_clear(this.__wbg_ptr);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * v394 (the balance transfer — docs/design/balance-transfer/balance-transfer-r2.md): name the provider this wallet
     * is moving to. `lsp_json` is that provider's registry record as the page holds it and has checked it;
     * `payment_hash` is the move's payment hash (64 hex); `min_msat` is the least this wallet takes on that hash, as
     * decimal text (a millisat amount can pass what a JS number holds exactly). For the length of the move the engine
     * takes a channel that provider opens — under the rules of a channel from the provider in use — and takes the
     * move's payment only when at least `min_msat` arrives. Nothing else changes: no payment is sent, no channel is
     * touched, the provider in use stays. One move at a time: a second call replaces the record. Synchronous;
     * WALLET_BUSY when the engine cannot be asked this instant.
     * @param {string} lsp_json
     * @param {string} payment_hash
     * @param {string} min_msat
     */
    move_target_set(lsp_json, payment_hash, min_msat) {
        const ptr0 = passStringToWasm0(lsp_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(payment_hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(min_msat, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_move_target_set(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Network-free receive address at `index` (BIP84 m/84'/{coin}'/0'/0/index).
     * Synchronous + offline: derives from the seed only, so receiving never
     * depends on a chain scan. The frontend persists the index and reconciles
     * it upward whenever a scan succeeds, advancing per receive to avoid reuse.
     * @param {number} index
     * @returns {string}
     */
    next_receive_address(index) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_next_receive_address(this.__wbg_ptr, index);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * @returns {string}
     */
    node_pubkey() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_node_pubkey(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * BACKGROUND HINT (D-1 JIT safety): clears the channel-acceptance gate so a
     * backgrounded/offline wallet refuses inbound JIT opens it couldn't claim
     * into. The wallet lock is never held across an await, so try_lock is free
     * at the visibilitychange callback boundary; the event also fires before any
     * grace-period background tick can process an OpenChannelRequest.
     */
    note_background() {
        wasm.lijwallethandle_note_background(this.__wbg_ptr);
    }
    /**
     * FOREGROUND HINT: force the next background tick to re-scan for closes,
     * regardless of cadence phase. Best-effort — silently skips if the wallet
     * is busy (a walk is likely already in flight). See node::note_foreground.
     */
    note_foreground() {
        wasm.lijwallethandle_note_foreground(this.__wbg_ptr);
    }
    /**
     * A new connection for one app: `req` = JSON {"name","relay"}. Answers {id,name,
     * service_pk,client_pk,uri,info_event} — the uri carries the client secret and is shown
     * once; the info event (13194) is what the page publishes to the relay.
     * @param {string} req
     * @returns {string}
     */
    nwc_add(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_add(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The NIP-42 AUTH event (22242) answering the relay's challenge as connection `id`.
     * @param {number} id
     * @param {string} relay
     * @param {string} challenge
     * @returns {string}
     */
    nwc_auth_event(id, relay, challenge) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(relay, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(challenge, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_auth_event(this.__wbg_ptr, id, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * End a connection: `reason` = "revoked" (the user), "switched" (an LSP switch — pass id 0
     * to end every live one). The secret is dropped at once.
     * @param {number} id
     * @param {string} reason
     * @returns {string}
     */
    nwc_end(id, reason) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(reason, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_end(this.__wbg_ptr, id, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The NWC fee cap, for the wallet user's information: {"floor_sats","percent"} (nwc::fee_cap_msat's two numbers).
     * @returns {string}
     */
    nwc_fee_cap() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.lijwallethandle_nwc_fee_cap(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * Drop an ended connection's row from the list.
     * @param {number} id
     */
    nwc_forget(id) {
        const ret = wasm.lijwallethandle_nwc_forget(this.__wbg_ptr, id);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * The info event (13194) for a connection, re-signed now (the page republishes it when
     * the relay lost it).
     * @param {number} id
     * @returns {string}
     */
    nwc_info_event(id) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_nwc_info_event(this.__wbg_ptr, id);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * Dismiss — the wallet user's tap on the row of a zap that was not paid or expired.
     * @param {string} request_id
     */
    nwc_instant_dismiss(request_id) {
        const ptr0 = passStringToWasm0(request_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_nwc_instant_dismiss(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * The held zaps that may be paid now, oldest first — each with its invoice, for the wallet's one send. A zap past
     * its time or over a limit changes state here and is not handed out. The fee cap of each one is noted.
     * @returns {string}
     */
    nwc_instant_next() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_nwc_instant_next(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * The provider has been told how this zap ended (lijox.nwc_instant_done answered).
     * @param {string} request_id
     */
    nwc_instant_reported(request_id) {
        const ptr0 = passStringToWasm0(request_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_nwc_instant_reported(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * How a held zap's payment ended. `req`: {"request_id","paid": bool,"why"?: "fee:<fee>:<cap>" | "failed" | …}.
     * @param {string} req
     * @returns {string}
     */
    nwc_instant_result(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_instant_result(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Retry — the wallet user's tap on a zap that was not paid.
     * @param {string} request_id
     */
    nwc_instant_retry(request_id) {
        const ptr0 = passStringToWasm0(request_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_nwc_instant_retry(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * What the page draws and still has to tell: {"instant_on","off_pending","rows":[{request_id, conn_id, app,
     * amount_msat, payment_hash, state, why, taken_ms, until_s, can_retry}], "unreported":[[request_id, outcome]…]}.
     * Rows are the zaps that are not paid: waiting, not paid, expired. No invoice is in it.
     * @returns {string}
     */
    nwc_instant_rows() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_nwc_instant_rows(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * The wallet user's choice "Let my provider answer zaps for me". `provider_pubkey`: the provider in use — noted
     * when the choice is turned Off, until that provider has been told (nwc_instant_sync).
     * @param {boolean} on
     * @param {string} provider_pubkey
     * @returns {string}
     */
    nwc_instant_set_choice(on, provider_pubkey) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(provider_pubkey, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_instant_set_choice(this.__wbg_ptr, on, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * "Answer at once" for one connection.
     * @param {number} id
     * @param {boolean} on
     * @returns {string}
     */
    nwc_instant_set_conn(id, on) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_nwc_instant_set_conn(this.__wbg_ptr, id, on);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * THE KEYS' MESSAGE, built, encrypted and sent by the engine itself, to the provider IN USE, inside the Lightning
     * connection (lijox_inside: never a web request; `None` = that provider does not serve the method). It asks the
     * provider's memory key, encrypts { on, conns, limits, ts } to it (NIP-44 v2, a one-time key), and sends
     * lijox.nwc_instant_set — once more with a fresh key when the provider answers stale_key (it restarted).
     * → {"ok","offered","held","push","sent"} — `offered` false: the provider does not offer it (its switch is off,
     * its box did not pass its own check, or its release has no such method); null: not known (not reached).
     * NO KEY IS IN THE ANSWER, IN A LOG LINE OR ANYWHERE THE PAGE CAN READ.
     * @param {number} timeout_ms
     * @returns {Promise<any>}
     */
    nwc_instant_sync(timeout_ms) {
        const ret = wasm.lijwallethandle_nwc_instant_sync(this.__wbg_ptr, timeout_ms);
        return ret;
    }
    /**
     * A zap the provider answered is taken over. `req`: {"event": <the request event>, "until_s": <the provider's
     * hold ends>}. Opened whatever its age, kept before this returns. → the held zap WITHOUT its invoice.
     * @param {string} req
     * @returns {string}
     */
    nwc_instant_take(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_instant_take(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The connections and limits, for Dials → NWC. JSON {"conns":[{id,name,service_pk,
     * client_pk,relay,created_ms,expires_ms,last_used_ms,ended}], "limits":{…},
     * "paid_today_sats", "live"}. Secrets never appear.
     * @returns {string}
     */
    nwc_list() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_nwc_list(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * Open a request event (kind 23194) fetched from the relay. The connection is found by
     * the event's `p` tag. Answers the `Opened` record (the request's method, invoice, amount,
     * payee, and either `refusal` {code,message} or nothing — then the page fills Send), or
     * an error when the event is not ours / malformed / too old (the page drops it).
     * @param {string} event_json
     * @returns {string}
     */
    nwc_open(event_json) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(event_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_open(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Record an NWC payment once its preimage is in hand: `req` = JSON {"conn_id","msat",
     * "payee","payment_hash"}. Feeds the daily total and the duplicate check.
     * @param {string} req
     * @returns {string}
     */
    nwc_record_paid(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_record_paid(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * A reply (kind 23195) for the page to publish: `req` = JSON {"conn_id","request_id",
     * "result_type", "result": {…} | null, "error": {"code","message"} | null, "encryption"?}.
     * v290: `encryption` is the opened request's ("nip44_v2" | "nip04") — the reply goes back in kind.
     * @param {string} req
     * @returns {string}
     */
    nwc_reply(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_reply(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The Dials: JSON {"per_payment_sats","per_day_sats","connection_days","request_ttl_secs"}.
     * @param {string} req
     * @returns {string}
     */
    nwc_set_limits(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_nwc_set_limits(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Ask an offer for its invoice; the request's id. A refusal reads "offer:<code>"; nothing was sent.
     * @param {string} text
     * @param {number} amount_msat
     * @param {number} quantity
     * @param {string} note
     * @returns {string}
     */
    offer_ask(text, amount_msat, quantity, note) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(note, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_offer_ask(this.__wbg_ptr, ptr0, len0, amount_msat, quantity, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * D8 — ASK AN OFFER OF A WALLET AT THIS WALLET'S OWN PROVIDER, inside the Lightning connection. Resolves with the
     * request's id when the provider answered there (an invoice, checked and kept for Review — or a refusal in the
     * payee's words; `offer_state` says which), and with "" when this offer is not such a case or the provider gave no
     * answer there: the page then asks by onion message (`offer_ask`). Rejects with "offer:<code>" as `offer_ask` does.
     * @param {string} text
     * @param {number} amount_msat
     * @param {number} quantity
     * @param {string} note
     * @returns {Promise<any>}
     */
    offer_ask_inside(text, amount_msat, quantity, note) {
        const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(note, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_offer_ask_inside(this.__wbg_ptr, ptr0, len0, amount_msat, quantity, ptr1, len1);
        return ret;
    }
    /**
     * What an offer says (JSON): payable or why not, description, issuer, amount, expiry, the first node(s).
     * @param {string} text
     * @returns {string}
     */
    offer_facts(text) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_offer_facts(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v413 (BOLT 12 Step 3, the paying side): CANCEL A PAYMENT THAT IS HELD AT THIS WALLET'S PROVIDER. The provider
     * takes the payment hash off its list and, when the payment is there, sends it back to this wallet. Resolves with
     * the provider's answer (`{"ok":true,"state":"cancelled" | "not_held" | "let_go"}` — "let_go": it has already gone
     * on to the payee and cannot be called back). Rejects when the provider does not answer.
     * @param {string} payment_hash
     * @returns {Promise<any>}
     */
    offer_hold_cancel(payment_hash) {
        const ptr0 = passStringToWasm0(payment_hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_offer_hold_cancel(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v413: what this wallet's provider says of a payment it holds for this wallet (`{"state":"listed" | "held" |
     * "let_go" | "cancelled" | "ran_out" | "refused" | "unknown", "blocks_left":n, …}`), for the row's own page.
     * @param {string} payment_hash
     * @returns {Promise<any>}
     */
    offer_hold_state(payment_hash) {
        const ptr0 = passStringToWasm0(payment_hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_offer_hold_state(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v410 (F2): is this code one this wallet made? False while the wallet is busy.
     * @param {string} text
     * @returns {boolean}
     */
    offer_is_mine(text) {
        const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_offer_is_mine(this.__wbg_ptr, ptr0, len0);
        return ret !== 0;
    }
    /**
     * BOLT 12 Step 1, 1b: BEFORE AN OFFER IS ASKED — is the provider connected to the offer's first node? Asks the
     * provider for its peers that take onion messages (`lijox.onion_peers`, inside the Lightning connection) and,
     * when the first node is not among them, asks it ONCE to connect to that node (`lijox.onion_connect`), then
     * looks again. Resolves to JSON: `{"served":false}` when the provider in use has no such method (an adapter
     * before 0.149.0 — the ask then goes ahead as in Stage 0), else lij-core's `offer_reach_json` answer with
     * `"served":true`, `"connect_tried"` and, when a call failed, `"error"`. The wallet's lock is held only while
     * the answers are read.
     * @param {string} text
     * @returns {Promise<any>}
     */
    offer_reach(text) {
        const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_offer_reach(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v410 (step2a-r6.md): this wallet's code for an amount (msat; 0: the payer chooses) and a memo. Nothing is asked
     * of anyone; the same inputs give the same code. Errors: `offer_recv: no_offer` (no first code yet), and the
     * reasons the wallet cannot have a code at all.
     * @param {number} amount_msat
     * @param {string} memo
     * @returns {string}
     */
    offer_recv_code(amount_msat, memo) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(memo, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_offer_recv_code(this.__wbg_ptr, amount_msat, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * What was issued for a payment taken on this wallet's offer — `{"amount_msat","note"}` — or "" (also when the
     * wallet is busy this instant).
     * @param {string} hash_hex
     * @returns {string}
     */
    offer_recv_paid(hash_hex) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ptr0 = passStringToWasm0(hash_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_offer_recv_paid(this.__wbg_ptr, ptr0, len0);
            deferred2_0 = ret[0];
            deferred2_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v411 (Step 2b, D12): THE WALLET USER'S SWITCH "A payment to my multiple use invoice may open a new channel" and
     * their limit for the opening fee in sats (0 keeps the limit). Kept in the wallet; the next `offer_recv_sync`
     * hands them to the provider's helper. Resolves to the state (as `offer_recv_state`).
     * @param {boolean} on
     * @param {number} fee_limit_sats
     * @returns {string}
     */
    offer_recv_set_jit(on, fee_limit_sats) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_offer_recv_set_jit(this.__wbg_ptr, on, fee_limit_sats);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * THE AMOUNT CHECK of each payment that waits on this wallet's offer: the helper's record for its hash is asked
     * (lijox.offer_issued) and the engine takes the payment or sends it back (offer_recv_take). Resolves with
     * `[{"hash", "taken"|"ask_again"|"sent_back": true, …}]` — empty when nothing waits.
     * @returns {Promise<any>}
     */
    offer_recv_settle() {
        const ret = wasm.lijwallethandle_offer_recv_settle(this.__wbg_ptr);
        return ret;
    }
    /**
     * Where this wallet's own offer stands (JSON): can / why / offer / stock_is_current / waiting. Asks nobody.
     * @returns {string}
     */
    offer_recv_state() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_offer_recv_state(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * KEEP THE PROVIDER'S HELPER SUPPLIED. In order: can this wallet have such a code (a usable channel, a provider
     * that passes onion messages and serves the calls) — else nothing is asked; what the helper holds for this wallet;
     * this wallet's offer (its own kept one; else the helper's when it is this wallet's — a restored wallet; else a
     * new one, registered with a full stock); the stock made again when what it was made from changed, or topped up
     * when fewer than 20 entries are free. Resolves with the state (as `offer_recv_state`) plus `synced` and, when
     * something stood in the way, `error`.
     * `make` false: when neither this wallet nor the helper holds an offer of this wallet's, NOTHING is made or handed
     * over (the wallet's user has not asked for such a code yet); true: the offer is made then.
     * @param {boolean} make
     * @returns {Promise<any>}
     */
    offer_recv_sync(make) {
        const ret = wasm.lijwallethandle_offer_recv_sync(this.__wbg_ptr, make);
        return ret;
    }
    /**
     * Is a payment waiting for its amount check? One atomic read — the page's tick asks this and nothing else while
     * nothing waits.
     * @returns {boolean}
     */
    offer_recv_waits() {
        const ret = wasm.lijwallethandle_offer_recv_waits(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * Where a request stands (JSON): asked / invoice (with its facts) / refused (with the payee's words) / no_answer.
     * @param {string} id_hex
     * @returns {string}
     */
    offer_state(id_hex) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_offer_state(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * @returns {Promise<any>}
     */
    onchain_history() {
        const ret = wasm.lijwallethandle_onchain_history(this.__wbg_ptr);
        return ret;
    }
    /**
     * v281 (S50, coin control): the exact Max at this fee rate — what a one-output send
     * of every sendable coin delivers, from the builder's own candidate set and fee
     * arithmetic (MaxQuote JSON: max_sats, fee_sats, inputs, total_sats, frozen_sats,
     * frozen_count, sat_per_vb). `dest` may be empty while the user is still typing.
     * Storage only, no network.
     * @param {string} dest
     * @param {number} fee_rate_sat_per_kw
     * @returns {string}
     */
    onchain_max(dest, fee_rate_sat_per_kw) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(dest, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_onchain_max(this.__wbg_ptr, ptr0, len0, fee_rate_sat_per_kw);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v305: the quote for send_onchain_multi — the SAME plan the builder makes (no keys, no network): {"amounts" (the
     * last = its Max when its amount is missing), "total_sats", "fee_sats", "change_sats", "inputs", "spend",
     * "sat_per_vb", "problem" (the builder's refusal in plain words, else null)}. `req` as send_onchain_multi's.
     * @param {string} req
     * @returns {string}
     */
    onchain_multi_quote(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_onchain_multi_quote(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The provider's status row for this payment ({T, handover_address, lock_txids, lock_vout, lock_block, …}), checked
     * against the address H, W, L and T make before it is believed. Returns the record.
     * @param {string} hash_hex
     * @param {string} report_json
     * @returns {string}
     */
    onchain_pay_lock_report(hash_hex, report_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(hash_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(report_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_onchain_pay_lock_report(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The page's marks: `paying` (with the two payment ids), `failed`, `returned` (with a reason).
     * @param {string} hash_hex
     * @param {string} state
     * @param {string | null} [a_payment_id]
     * @param {string | null} [b_payment_id]
     * @param {string | null} [reason]
     */
    onchain_pay_mark(hash_hex, state, a_payment_id, b_payment_id, reason) {
        const ptr0 = passStringToWasm0(hash_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(state, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        var ptr2 = isLikeNone(a_payment_id) ? 0 : passStringToWasm0(a_payment_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len2 = WASM_VECTOR_LEN;
        var ptr3 = isLikeNone(b_payment_id) ? 0 : passStringToWasm0(b_payment_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len3 = WASM_VECTOR_LEN;
        var ptr4 = isLikeNone(reason) ? 0 : passStringToWasm0(reason, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len4 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_onchain_pay_mark(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Payment A or B of an on-chain pay (`which` = "a" | "b"): the record's own invoice (checked at record_quote; the
     * page cannot substitute one), paid to the provider on the internal self-hop like a Push Key's lock, returning as
     * soon as the HTLC is out — both are hold invoices (A settles when the lock goes, B when the release is in a block).
     * The amount is capped at the record's; the timelock at B's quoted expiry + 6. The record turns `paying` with the
     * payment id. JSON {ok, payment_id, hash} or {ok:false, error}.
     * @param {string} hash_hex
     * @param {string} which
     * @param {string} route_endpoint
     * @param {string} route_macaroon_hex
     * @returns {Promise<any>}
     */
    onchain_pay_pay(hash_hex, which, route_endpoint, route_macaroon_hex) {
        const ptr0 = passStringToWasm0(hash_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(which, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(route_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passStringToWasm0(route_macaroon_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len3 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_onchain_pay_pay(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3);
        return ret;
    }
    /**
     * Step 1: the next index → {index, hash, release_pubkey}; the page asks the provider for a quote with them.
     * @param {string} recipient_address
     * @returns {string}
     */
    onchain_pay_prepare(recipient_address) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(recipient_address, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_onchain_pay_prepare(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Step 2: the provider's quote (its JSON as it came), checked, becomes the record (`quoted`). The reserve's return
     * address is the change chain's next unused index (past every reserve index already handed out). Returns the record.
     * @param {number} index
     * @param {string} quote_json
     * @param {string} recipient_address
     * @param {bigint} amount_sats
     * @param {bigint} release_fee_sats
     * @param {bigint} reserve_sats
     * @param {string} provider_pubkey_hex
     * @param {string} endpoint
     * @returns {string}
     */
    onchain_pay_record_quote(index, quote_json, recipient_address, amount_sats, release_fee_sats, reserve_sats, provider_pubkey_hex, endpoint) {
        let deferred6_0;
        let deferred6_1;
        try {
            const ptr0 = passStringToWasm0(quote_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(recipient_address, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(provider_pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ptr3 = passStringToWasm0(endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len3 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_onchain_pay_record_quote(this.__wbg_ptr, index, ptr0, len0, ptr1, len1, amount_sats, release_fee_sats, reserve_sats, ptr2, len2, ptr3, len3);
            var ptr5 = ret[0];
            var len5 = ret[1];
            if (ret[3]) {
                ptr5 = 0; len5 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred6_0 = ptr5;
            deferred6_1 = len5;
            return getStringFromWasm0(ptr5, len5);
        } finally {
            wasm.__wbindgen_free(deferred6_0, deferred6_1, 1);
        }
    }
    /**
     * THE RELEASE: built and signed by the engine from the lock its own walk saw (`lock_seen`), sent through the
     * independent quorum, marked `released`. `rate_sat_vb` 0 = the quoted release fee over the size. The tip is the
     * walk's own top (never the provider's word). Returns {hash, txid, hex, rate_sat_vb, fee_sats, reserve_returned_sats,
     * stop_release_block, broadcast: "ok" | "<why>"}; the page hands `hex` to the provider's /release too.
     * @param {string} hash_hex
     * @param {bigint} rate_sat_vb
     * @returns {Promise<any>}
     */
    onchain_pay_release(hash_hex, rate_sat_vb) {
        const ptr0 = passStringToWasm0(hash_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_onchain_pay_release(this.__wbg_ptr, ptr0, len0, rate_sat_vb);
        return ret;
    }
    /**
     * v362 (Phase 2 — fractional rates; Phase 3 — the speed-up): the same as `onchain_pay_release`, the rate in sat per
     * KILO-vbyte (1.2 sat/vB = 1200). The engine builds the release and its fast copy at twice the rate; the main one is
     * broadcast through the quorum and both are kept on the record (mark_released_v2, with the walk's tip — the block the
     * first release went out at, and the replacement count). On a `released` record this IS the replacement. Returns the
     * engine's JSON plus `broadcast`.
     * @param {string} hash_hex
     * @param {bigint} rate_sat_kvb
     * @returns {Promise<any>}
     */
    onchain_pay_release_kvb(hash_hex, rate_sat_kvb) {
        const ptr0 = passStringToWasm0(hash_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_onchain_pay_release_kvb(this.__wbg_ptr, ptr0, len0, rate_sat_kvb);
        return ret;
    }
    /**
     * Every on-chain pay, newest first (LDK's word on A and B folded in).
     * @returns {string}
     */
    onchain_pay_status_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_onchain_pay_status_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v282 (S50, coin control cut 3): the picker's quote. `req` is JSON {"dest", "fee_rate_sat_per_kw",
     * "inputs"?: [{"txid","vout"}], "amount_sats"?, "fill"?: bool} → CoinQuote JSON (chosen, chosen_sats,
     * max_sats, need_sats, covered, short_sats, fill [...], fill_covers, sendable_sats, frozen_sats,
     * problem). Storage only, no network.
     * @param {string} req
     * @returns {string}
     */
    onchain_quote(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_onchain_quote(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Read-only on-chain wallet summary (D, increment 1): scans the BIP84
     * spendable chain + legacy m/525 residue and returns balance, UTXOs, and a
     * fresh receive address as JSON. Snapshots handles under the lock, then
     * runs the scan UNLOCKED (network I/O), like the backup path.
     * @returns {Promise<any>}
     */
    onchain_summary() {
        const ret = wasm.lijwallethandle_onchain_summary(this.__wbg_ptr);
        return ret;
    }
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
     * @param {bigint} inbound_sats
     * @returns {Promise<any>}
     */
    open_channel(inbound_sats) {
        const ret = wasm.lijwallethandle_open_channel(this.__wbg_ptr, inbound_sats);
        return ret;
    }
    /**
     * v206: payments CLAIMED this session, as `[{"hash":"<hex>","sats":N}]`.
     * The frontend ledger completes a pending receive only when its
     * payment_hash appears here — an authoritative claim signal that replaces
     * the balance-delta heuristic. See node::claimed_payments_json.
     * v267: self-funded opens whose funding tx could not be built this session (see
     * node::open_failures_json). try_lock — the page asks again on WALLET_BUSY.
     * @returns {string}
     */
    open_failures_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_open_failures_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * Open an OUTBOUND channel to the active LSP, funded from on-chain balance.
     * `amount_sats` is the channel capacity; `fee_rate_sat_per_vb` is the
     * on-chain fee rate for the funding transaction. Returns a status JSON
     * immediately; the channel opens asynchronously (watch background_tick /
     * channel list for ChannelReady). The funding tx is built + signed by the
     * wallet from its Tier-2 UTXOs and broadcast by LDK — not the adapter.
     * @param {bigint} amount_sats
     * @param {number} fee_rate_sat_per_vb
     * @returns {Promise<any>}
     */
    open_lsp_channel(amount_sats, fee_rate_sat_per_vb) {
        const ret = wasm.lijwallethandle_open_lsp_channel(this.__wbg_ptr, amount_sats, fee_rate_sat_per_vb);
        return ret;
    }
    /**
     * v282 (S50, coin control cut 3): the same open, funded from EXACTLY the chosen coins.
     * `req` is JSON {"amount_sats", "fee_rate_sat_per_vb", "inputs": [{"txid","vout"}, …]}.
     * The coins wait under the open's nonce for LDK's funding event (seconds); a frozen,
     * unknown or short set fails the open there, in plain words, and nothing is spent.
     * @param {string} req
     * @returns {Promise<any>}
     */
    open_lsp_channel_with(req) {
        const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_open_lsp_channel_with(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * @returns {string}
     */
    outstanding_close_attempts() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_outstanding_close_attempts(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v403 (C, D): the incoming payments in parts of which a part has arrived and the rest has not, as the engine
     * has them written down — `[{"hash","got_msat","total_msat","parts","first_seen"}]`, the oldest first. The
     * engine sends such a payment back to its sender once it has waited 180 seconds by the clock and the wallet
     * has been connected for 15 seconds with no further part (lij-core parts_wait.rs). "" while the wallet is busy.
     * @returns {string}
     */
    parts_waiting_json() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.lijwallethandle_parts_waiting_json(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * @returns {number}
     */
    peek_channel_index() {
        const ret = wasm.lijwallethandle_peek_channel_index(this.__wbg_ptr);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0];
    }
    /**
     * Build #4 confirmation instrument: pending-record audit vs the
     * independent quorum. Async — the wallet lock is dropped before any
     * network I/O.
     * @returns {Promise<string>}
     */
    pending_onchain_audit_json() {
        const ret = wasm.lijwallethandle_pending_onchain_audit_json(this.__wbg_ptr);
        return ret;
    }
    /**
     * v379: both records emptied.
     */
    perf_clear() {
        wasm.lijwallethandle_perf_clear(this.__wbg_ptr);
    }
    /**
     * v379 (S71): the engine's own record of time — JSON {long_ms, stretches:[{at, ms, call, step}],
     * sends:[{hash8, marks:[[what, at]]}], counts:{what: n}} (lij_core::perf). Read by Diagnostics → Performance.
     * @returns {string}
     */
    perf_report() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.lijwallethandle_perf_report(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * S21 item 2 (persistence audit): true when load-time stamps showed the
     * manager stale vs monitors (interrupted save). Frontend surfaces honest
     * copy; LDK's protective FC is expected behavior in this state.
     * @returns {boolean}
     */
    persist_skew_at_load() {
        const ret = wasm.lijwallethandle_persist_skew_at_load(this.__wbg_ptr);
        return ret !== 0;
    }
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
     * @returns {string}
     */
    provider_choice_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_provider_choice_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * S30 (v197) fix-probe: explicit outbound pump. The codebase pumps
     * process_events after inbound bytes, after disconnects, and on the
     * background tick — but never immediately after locally INITIATING an
     * action. A channel open is the one purely self-initiated message in
     * the system; it must not wait for borrowed timing to reach the wire.
     * `do_timer` also fires the peer keepalive tick, extending short iOS
     * sessions through the multi-message funding handshake.
     * @param {boolean} do_timer
     */
    pump_peer(do_timer) {
        const ret = wasm.lijwallethandle_pump_peer(this.__wbg_ptr, do_timer);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Archive a force-closed ChannelMonitor by funding outpoint.
     * Returns true if a monitor was archived, false if none existed at the
     * given outpoint. Throws on invalid txid hex or storage failure.
     * @param {string} funding_txid_hex
     * @param {number} output_index
     * @returns {boolean}
     */
    purge_force_closed_monitor(funding_txid_hex, output_index) {
        const ptr0 = passStringToWasm0(funding_txid_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_purge_force_closed_monitor(this.__wbg_ptr, ptr0, len0, output_index);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * The recipient: a pasted or opened link. JSON {hash, secret, expires, amount_sats, lsp_prefix};
     * the page registers (hash, secret) with this wallet's provider and asks the holder to deliver.
     * @param {string} fragment
     * @returns {string}
     */
    push_accept(fragment) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(fragment, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_push_accept(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * @returns {string}
     */
    push_in_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_push_in_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * A link's facts without accepting it (the claim sheet before the tap). JSON or an error string.
     * @param {string} fragment
     * @returns {string}
     */
    static push_link_parse(fragment) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(fragment, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_push_link_parse(ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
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
     * @param {string} bolt11
     * @param {string} route_endpoint
     * @param {string} route_macaroon_hex
     * @param {number | null} [max_total_msat]
     * @param {number | null} [max_cltv]
     * @returns {Promise<any>}
     */
    push_lock(bolt11, route_endpoint, route_macaroon_hex, max_total_msat, max_cltv) {
        const ptr0 = passStringToWasm0(bolt11, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(route_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(route_macaroon_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_push_lock(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, !isLikeNone(max_total_msat), isLikeNone(max_total_msat) ? 0 : max_total_msat, isLikeNone(max_cltv) ? Number.MAX_SAFE_INTEGER : (max_cltv) >>> 0);
        return ret;
    }
    /**
     * The page reports a void (the provider failed the unclaimed HTLC back on the sender's signed ask).
     * @param {string} hash_hex
     * @param {string} status
     * @param {string | null} [payment_id_hex]
     */
    push_mark(hash_hex, status, payment_id_hex) {
        const ptr0 = passStringToWasm0(hash_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(status, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        var ptr2 = isLikeNone(payment_id_hex) ? 0 : passStringToWasm0(payment_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_push_mark(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * @returns {string}
     */
    push_out_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_push_out_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * "Copy link" later: the key re-derived from the record's index.
     * @param {string} hash_hex
     * @returns {string}
     */
    push_out_preimage(hash_hex) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(hash_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_push_out_preimage(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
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
     * @param {bigint} amount_sats
     * @param {bigint} window_secs
     * @param {string} lsp_pubkey_hex
     * @returns {string}
     */
    push_prepare(amount_sats, window_secs, lsp_pubkey_hex) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(lsp_pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_push_prepare(this.__wbg_ptr, amount_sats, window_secs, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v216 (S36, O6 fee headroom → exact-fee): the scan-time quote. Runs the
     * SAME route-build the send path uses (pure QueryRoutes proxy — verified
     * side-effect-free in adapter code), records any lsp_first_hop_policy
     * sighting into the exact-fee cache, and returns the total sender fee
     * for this invoice/amount. The throwaway PaymentId from prepare is never
     * applied. Resolves to JSON:
     *   {"fee_msat":N,"fee_sats":N,"amount_msat":N,"policy_seen":bool,"synth":bool}
     * @param {string} bolt11
     * @param {string} route_endpoint
     * @param {string} route_macaroon_hex
     * @param {bigint | null} [amount_sats_override]
     * @returns {Promise<any>}
     */
    quote_route_fee(bolt11, route_endpoint, route_macaroon_hex, amount_sats_override) {
        const ptr0 = passStringToWasm0(bolt11, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(route_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(route_macaroon_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_quote_route_fee(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, !isLikeNone(amount_sats_override), isLikeNone(amount_sats_override) ? BigInt(0) : amount_sats_override);
        return ret;
    }
    /**
     * S45 (DP): the same quote for a PUBKEY destination with no invoice —
     * Max pricing a route to another LSP's node (an LNURL address that LSP
     * serves) before any invoice is minted. Records any lsp_first_hop_policy
     * sighting like quote_route_fee. Resolves to the same JSON shape.
     * @param {string} dest_pubkey_hex
     * @param {string} route_endpoint
     * @param {string} route_macaroon_hex
     * @param {bigint} amount_sats
     * @returns {Promise<any>}
     */
    quote_route_fee_to_pubkey(dest_pubkey_hex, route_endpoint, route_macaroon_hex, amount_sats) {
        const ptr0 = passStringToWasm0(dest_pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(route_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(route_macaroon_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_quote_route_fee_to_pubkey(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, amount_sats);
        return ret;
    }
    /**
     * @param {string} subscription_json
     * @returns {Promise<any>}
     */
    register_push_subscription(subscription_json) {
        const ptr0 = passStringToWasm0(subscription_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_register_push_subscription(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v349: move the active provider to another of its own doors — the one with this `endpoint` (from the stored
     * record's `routes`, allowed by the preference). Swaps the addresses in the active record, persists, drops the
     * peer link so the page's monitor reconnects at the new `wss_url`. Answers the applied record (JSON). Synchronous
     * (no network); WALLET_BUSY when the engine cannot be asked this instant.
     * @param {string} endpoint
     * @returns {string}
     */
    relink_active_lsp(endpoint) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_relink_active_lsp(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Session 23 Option B (allocator unification, the other direction):
     * the frontend reserves receive-index territory. Raises the shared
     * allocator floor to index+1 on the LIVE counter instance, so the
     * signer can never issue an index at or below a shown/used receive
     * address. No-op when the allocator is already past it.
     * @param {number} index
     */
    reserve_onchain_index(index) {
        const ret = wasm.lijwallethandle_reserve_onchain_index(this.__wbg_ptr, index);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * @param {string} mnemonic
     * @param {string} config_json
     * @returns {Promise<any>}
     */
    static restore(mnemonic, config_json) {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(config_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_restore(ptr0, len0, ptr1, len1);
        return ret;
    }
    /**
     * v353 (S63, pathfinding r9 §3a/§3e — DP 2026-10-25): ONE signed routing report to the provider after a send ends,
     * from the memory: every refusal (from, to, scid, msat, temporary|permanent) of every try, signed by the node key
     * over a single-use challenge (the 0.112.0 shape: sha256("lij-registry-v1" ‖ "route-report" ‖ nonce ‖ pubkey ‖
     * record_id), record_id = "<hash>:<count>:<sha256 of the sorted refusal lines>"). The adapter (0.113.0) writes the
     * temporary refusals into its own LND's routing memory. The page calls this only with Privacy → LSP → Routing
     * reports ON — Off means nothing is sent (§3e). Answers {ok, sent, refusals, status, body} as JSON; the memory is
     * kept (the page clears it) so a "Try more" after a report still knows the failed paths.
     * @param {string} bolt11_or_hash
     * @param {string} route_endpoint
     * @param {string} route_macaroon_hex
     * @returns {Promise<any>}
     */
    route_report(bolt11_or_hash, route_endpoint, route_macaroon_hex) {
        const ptr0 = passStringToWasm0(bolt11_or_hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(route_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(route_macaroon_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_route_report(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
        return ret;
    }
    /**
     * v349: the Reach preference the engine is applying (`direct-first` / `never-cloudflare` / `cloudflare-first`)
     * and what the last connect decided about doors — `{"pref": "...", "note": "..."|null}`. The page's card reads
     * the note when the engine named no provider.
     * @returns {string}
     */
    route_state_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_route_state_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v354 (S63, r9 §3d): Stop DURING an extended run — the running loop ends before its next try (the try that is
     * out finishes on its own: an HTLC in flight is LDK's to settle or fail back). The result then says "stopped by
     * you", can_continue false. Answers whether a memory (a run) exists for the invoice.
     * @param {string} bolt11_or_hash
     * @returns {boolean}
     */
    send_cancel(bolt11_or_hash) {
        const ptr0 = passStringToWasm0(bolt11_or_hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_cancel(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * v353 (§3d): the memory is dropped — Stop, the Send screen closing, the invoice expiring. Answers whether one was held.
     * @param {string} bolt11_or_hash
     * @returns {boolean}
     */
    send_memory_clear(bolt11_or_hash) {
        const ptr0 = passStringToWasm0(bolt11_or_hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_memory_clear(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * v353 (§3d): what this engine remembers of a send — JSON {tries_used, tries:[{attempt, hops, failed}], succeeded,
     * permanent, held, started_ms, ended_ms} or null.
     * @param {string} bolt11_or_hash
     * @returns {string}
     */
    send_memory_json(bolt11_or_hash) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(bolt11_or_hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_send_memory_json(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Lock-prepare-unlock: snapshot handles under the lock, then build/sign/
     * broadcast with the lock released (network I/O). Returns SendResult JSON.
     * @param {string} dest
     * @param {number} amount_sats
     * @param {number} fee_rate_sat_per_kw
     * @returns {Promise<any>}
     */
    send_onchain(dest, amount_sats, fee_rate_sat_per_kw) {
        const ptr0 = passStringToWasm0(dest, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_onchain(this.__wbg_ptr, ptr0, len0, amount_sats, fee_rate_sat_per_kw);
        return ret;
    }
    /**
     * v281 (S50, coin control — Max): send everything sendable to `dest` in one output
     * (every unfrozen, unreserved coin; amount = total − the one-output fee; no change).
     * The page's Max calls this instead of guessing an amount for send_onchain.
     * @param {string} dest
     * @param {number} fee_rate_sat_per_kw
     * @returns {Promise<any>}
     */
    send_onchain_all(dest, fee_rate_sat_per_kw) {
        const ptr0 = passStringToWasm0(dest, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_onchain_all(this.__wbg_ptr, ptr0, len0, fee_rate_sat_per_kw);
        return ret;
    }
    /**
     * v305 (S54, DP 2026-10-02 13:50 "Go ahead" — SEVERAL RECIPIENTS IN ONE SEND): `req` is JSON {"recipients":
     * [{"dest","amount_sats"?}], "fee_rate_sat_per_kw", "inputs"?: [{"txid","vout"}]} — a missing amount on the LAST
     * recipient = everything left after the others and the fee (Max); chosen coins = exactly those. One transaction:
     * the recipients in order (vout 0 …), then the change. Returns SendResult JSON with "recipients" [{dest,
     * amount_sats}]. The pending record carries every recipient so a fee bump rebuilds them all.
     * @param {string} req
     * @returns {Promise<any>}
     */
    send_onchain_multi(req) {
        const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_onchain_multi(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v282 (S50, coin control cut 3 — chosen coins): a send from EXACTLY the coins the user
     * chose. `req` is JSON {"dest", "fee_rate_sat_per_kw", "inputs": [{"txid","vout"}, …],
     * and either "amount_sats" (change to m/84) or "all": true (everything in those coins,
     * one output)}. A frozen or unknown coin, or coins that do not cover amount + fee, is an
     * error in plain words — nothing is spent. Returns SendResult JSON like send_onchain.
     * @param {string} req
     * @returns {Promise<any>}
     */
    send_onchain_with(req) {
        const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_onchain_with(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * @param {string} bolt11
     * @returns {Promise<any>}
     */
    send_payment(bolt11) {
        const ptr0 = passStringToWasm0(bolt11, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_payment(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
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
     * @param {string} bolt11
     * @param {string} route_endpoint
     * @param {string} route_macaroon_hex
     * @returns {Promise<any>}
     */
    send_payment_via_lsp_route(bolt11, route_endpoint, route_macaroon_hex) {
        const ptr0 = passStringToWasm0(bolt11, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(route_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(route_macaroon_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_payment_via_lsp_route(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
        return ret;
    }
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
     * @param {string} bolt11
     * @param {string} route_endpoint
     * @param {string} route_macaroon_hex
     * @param {number} max_retries
     * @param {Function} progress_callback
     * @param {bigint | null} [amount_sats_override]
     * @param {bigint | null} [amount_msat_override]
     * @returns {Promise<any>}
     */
    send_payment_with_retries(bolt11, route_endpoint, route_macaroon_hex, max_retries, progress_callback, amount_sats_override, amount_msat_override) {
        const ptr0 = passStringToWasm0(bolt11, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(route_endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(route_macaroon_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_send_payment_with_retries(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, max_retries, progress_callback, !isLikeNone(amount_sats_override), isLikeNone(amount_sats_override) ? BigInt(0) : amount_sats_override, !isLikeNone(amount_msat_override), isLikeNone(amount_msat_override) ? BigInt(0) : amount_msat_override);
        return ret;
    }
    /**
     * v386: the ends of this wallet's sent Lightning payments as the engine wrote them down when it learned them
     * (lij-core sent_log.rs) — `[{hash, state: "sent" | "failed", at, preimage?, fee_msat?, reason?}]`, newest
     * first. Unlike list_recent_payments_json (LDK's own tracking, which drops a payment the moment it fails back),
     * this is there after a restart and whenever the page comes to look. try_lock, as its neighbour.
     * @returns {string}
     */
    sent_outcomes_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_sent_outcomes_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v274: the channel(s) each settled outbound payment left by (see node::sent_parts_json).
     * try_lock — the page asks again on WALLET_BUSY.
     * @returns {string}
     */
    sent_parts_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_sent_parts_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v210 (quorum wiring): set the independent quorum endpoint list at
     * runtime. urls_json = JSON array of https base URLs (LSP defaults ∪
     * wallet additions, page-merged, additive-only). Empty = rejected.
     * @param {string} urls_json
     */
    set_quorum_endpoints(urls_json) {
        const ptr0 = passStringToWasm0(urls_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_set_quorum_endpoints(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * v184: node-key message signing (LND signmessage-compatible zbase32).
     * Serves the LIJOX delegate slip/void digests. Sync, no I/O.
     * @param {string} msg
     * @returns {string}
     */
    sign_message(msg) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(msg, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_sign_message(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v284 (S50, silent payments — receive, the engine groundwork): the wallet's own
     * silent-payment address (BIP-352, keys m/352'/{coin}'/0'/1'/0 scan and /0'/0 spend —
     * Cake's and Sparrow's paths, so the 12 words restore the coins anywhere). Derived on
     * the spot from the words, never stored. Answers JSON {"address","scan_pub","spend_pub"}.
     * Not surfaced on the page until the receive walk ships (DP: nothing pushed before the
     * remaining decisions are talked through).
     * @returns {string}
     */
    sp_address() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_sp_address(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v304: make a label — the next number (never reused), a cleaned name (40 code points at most), ten at most.
     * Answers {"m","name","address"}. Saved in the marks (they ride the backup); the scan checks it from the next sync.
     * @param {string} name
     * @returns {string}
     */
    sp_label_create(name) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_sp_label_create(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v304: rename and/or hide a label — `req` JSON {"m", "name"?, "hidden"?}. No delete (a label handed out can still be
     * paid; a hidden one is still checked and its payments still tagged). Answers {"m","name","hidden"}.
     * @param {string} req
     * @returns {string}
     */
    sp_label_update(req) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(req, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_sp_label_update(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * v304 (S54, DP 2026-10-02 13:50 "Go ahead"): the silent-payment labels — number, name, hidden, the label's own
     * sp1 address, and what it has received (coins paid to it, spent or not). JSON {"labels":[{m,name,hidden,
     * created_ms,address,payments,received_sats}],"max":10,"used":n,"unknown":bool} — `unknown` = a words-only
     * restore checking all ten; a nameless label (found after that restore) shows as "Label m".
     * @returns {string}
     */
    sp_labels() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_sp_labels(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v288 (S50, DP 21:10 "the wallet has a say"): the wallet-side silent-payment switch. Lives in
     * the marks store (its own encrypted key — a sync in flight cannot clobber it; a rescan keeps
     * it). Off = the engine runs no silent-payment scan and the page shows no sp1 address; on = the
     * scan resumes where it stopped at the next sync. Answers JSON {"enabled"}.
     * @param {boolean} enabled
     * @returns {string}
     */
    sp_set_enabled(enabled) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_sp_set_enabled(this.__wbg_ptr, enabled);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * TEMP diagnostic: dump the SpendableOutputs event log — every descriptor
     * (incl. v128-excluded StaticOutputs) seen at the event handler, with
     * variant + value + destination script. Confirms what an anchors coop
     * close emits. Returns a JSON array of objects. No wallet lock needed
     * (thread_local). Remove with the rest of the temp diagnostics.
     * @returns {string}
     */
    spendable_outputs_log() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.lijwallethandle_spendable_outputs_log(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * v382 (incident 2026-11-20 r2 §4.1): this wallet's signed statement of its channel records' update numbers at
     * `at_ms` — the body of POST /v1/state ({"node_pubkey","at","channels","signature"}), or "null". The page adds
     * "want_pass" and sends it to the provider before a Lightning connection and after a change of state. Read-only.
     * @param {number} at_ms
     * @returns {string}
     */
    state_statement_json(at_ms) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_state_statement_json(this.__wbg_ptr, at_ms);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * Accept the change of terms the merchant offers, signed: {url, body}.
     * @param {string} sub_key
     * @returns {string}
     */
    subs_accept_body(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_accept_body(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The merchant's answer to the accept: its receipt over the new terms must be the plan key's. The new terms
     * then apply from their start, and never to a payment due before it. Answers the card.
     * @param {string} sub_key
     * @param {string} answer_json
     * @returns {string}
     */
    subs_accept_done(sub_key, answer_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_accept_done(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The plan fetched again (from the card's `plan_url`) holds the terms the merchant says this subscription is
     * under: they become the record's. For a merchant whose sync answer does not carry the terms itself.
     * @param {string} sub_key
     * @param {string} plan_json
     * @returns {string}
     */
    subs_adopt_terms(sub_key, plan_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(plan_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_adopt_terms(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The agreement, signed with this wallet's key for the plan: {url, body, c, sub_key}. Made when the wallet user
     * taps Agree. No payment is made by agreeing.
     * @param {string} code
     * @param {string} plan_json
     * @param {number} c
     * @returns {string}
     */
    subs_agree_body(code, plan_json, c) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(plan_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_agree_body(this.__wbg_ptr, ptr0, len0, ptr1, len1, c);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The merchant's answer to the agreement: its first due date must follow the terms and its receipt must be the
     * plan key's; then the subscription is on record. Answers the card.
     * @param {string} code
     * @param {string} plan_json
     * @param {number} c
     * @param {string} answer_json
     * @returns {string}
     */
    subs_agree_done(code, plan_json, c, answer_json) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(plan_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_agree_done(this.__wbg_ptr, ptr0, len0, ptr1, len1, c, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * v418: THE WALLET USER'S TAP on terms the merchant holds this subscription under and this wallet could not show
     * it had signed for (the card's `behind`): they become the record's terms. Answers the card.
     * @param {string} sub_key
     * @returns {string}
     */
    subs_behind_use(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_behind_use(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * A "closed" record of the plan key, found when the plan server does not answer: the subscription has ended.
     * @param {string} sub_key
     * @param {string} record_json
     * @returns {string}
     */
    subs_closed_take(sub_key, record_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(record_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_closed_take(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * A scanned or pasted code. {"kind":"plan","url","host","signup"} for `lijoxsubs://…`;
     * {"kind":"signin","host","path","k1","plan_id"} for `lijoxsubs-auth://…`.
     * @param {string} code
     * @returns {string}
     */
    subs_code(code) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_code(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The same end, signed again with the time now — for the repeat at an open. {url, body}, or "null" when no end
     * is waiting for the merchant's answer.
     * @param {string} sub_key
     * @returns {string}
     */
    subs_end_again(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_end_again(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The end the wallet user asked for, signed: {url, body}. `when` is "now" or "paid_period_end"; `refund_to` is
     * JSON {"lnaddr":…} | {"pr":…} | {"addr":…} or "" (only a plan whose terms refund unused time takes one). The
     * request is kept on the record and made again by subs_end_again at each open until the merchant answers OK.
     * @param {string} sub_key
     * @param {string} when
     * @param {string} refund_to
     * @returns {string}
     */
    subs_end_body(sub_key, when, refund_to) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(when, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(refund_to, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_end_body(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * The merchant's answer to the end. Answers the card.
     * @param {string} sub_key
     * @param {string} answer_json
     * @returns {string}
     */
    subs_end_done(sub_key, answer_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_end_done(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The wallet user took back an end the merchant has not answered. Answers the card.
     * @param {string} sub_key
     * @returns {string}
     */
    subs_end_take_back(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_end_take_back(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Lost records, words kept (format §10): the sync request for this wallet's key number `c` of the plan —
     * {url, body}. The merchant answers UNKNOWN_SUBSCRIBER for a key it has never seen.
     * @param {string} code
     * @param {string} plan_json
     * @param {number} c
     * @returns {string}
     */
    subs_find_body(code, plan_json, c) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(plan_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_find_body(this.__wbg_ptr, ptr0, len0, ptr1, len1, c);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The merchant's answer to subs_find_body. UNKNOWN_SUBSCRIBER → {"found":false}. A subscription the merchant
     * holds under this key → its record is written again from the answer (the payments it lists as paid, the first
     * due date, the terms it is under) and {"found":true,"card":…} is answered. Any other refusal is thrown.
     * @param {string} code
     * @param {string} plan_json
     * @param {number} c
     * @param {string} answer_json
     * @returns {string}
     */
    subs_find_done(code, plan_json, c, answer_json) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(plan_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_find_done(this.__wbg_ptr, ptr0, len0, ptr1, len1, c, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * An ended subscription is taken off the list. Answers the list.
     * @param {string} sub_key
     * @returns {string}
     */
    subs_forget(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_forget(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The merchant's invoice answer put through THE SIX CHECKS (format §6), for Review. Nothing is recorded.
     * Answers the checked invoice {pr, n, payment_hash, payee, amount_msat, price_unit, price_amount, sat_per_unit,
     * period_from, period_to, hold_s, expires_at}; a failed check is thrown with the code INVOICE.
     * @param {string} sub_key
     * @param {string} answer_json
     * @returns {string}
     */
    subs_invoice_check(sub_key, answer_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_invoice_check(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The invoice request for the next unpaid payment — tagged: {url, n}. Refused here when Pay cannot be offered
     * (the reason is the card's `why_not_pay`).
     * @param {string} sub_key
     * @returns {string}
     */
    subs_invoice_url(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_invoice_url(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Every subscription's card, with LDK's word folded in for a payment on its way: {"subs":[…],"now"}.
     * @returns {string}
     */
    subs_list() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_subs_list(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * A SUBSCRIBER'S WALLET FOLLOWS A "MOVED" RECORD, step 1: the record is checked against the plan key, and the
     * sync request for the NEW server is signed. → {url, body, server, node}. Nothing is changed.
     * @param {string} sub_key
     * @param {string} record_json
     * @returns {string}
     */
    subs_moved_begin(sub_key, record_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(record_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_moved_begin(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * Step 2: the new server's sync answer. The plan's server and terms are replaced only when every check of
     * `take_moved` holds; anything else leaves the record as it was. Answers the card.
     * @param {string} sub_key
     * @param {string} record_json
     * @param {string} answer_json
     * @returns {string}
     */
    subs_moved_done(sub_key, record_json, answer_json) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(record_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_moved_done(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * What this subscription's wallet asks a Nostr relay for when its plan server does not answer.
     * @param {string} sub_key
     * @returns {string}
     */
    subs_notice_filter(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_notice_filter(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * An event a relay answered with, checked: it must be the plan key's own event for this plan. → the record it
     * carries, as text (a moved record goes to subs_moved_begin, a closed one to subs_closed_take).
     * @param {string} sub_key
     * @param {string} event_json
     * @returns {string}
     */
    subs_notice_read(sub_key, event_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(event_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_notice_read(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The wallet user tapped Pay on Review. The answer is checked AGAIN (never a page's copy of a check), and the
     * payment number is recorded as on its way — refused when that number is paid or on its way already, and while
     * the subscription waits for its sync after a restore. Answers {pr, payment_hash, amount_msat, n}: the page
     * sends `pr` through the ordinary send. The outcome is then LDK's word (the record follows it by itself).
     * @param {string} sub_key
     * @param {string} answer_json
     * @returns {string}
     */
    subs_pay_begin(sub_key, answer_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_pay_begin(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The page's report that a send ended without paying. true when the record was turned back at once (LDK holds
     * nothing on that hash and no try is running); false when it stays on its way.
     * @param {string} payment_hash
     * @returns {boolean}
     */
    subs_pay_failed(payment_hash) {
        const ptr0 = passStringToWasm0(payment_hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_subs_pay_failed(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * The plan the page fetched from a plan code, checked, with what Review shows: {plan, host, signup, c, sub_key,
     * terms_digest, existing:[{sub_key,c,state}], first_due_preview, schedule:[{n,due,price}], find:[c…]}.
     * `c` is the count this wallet would use for a NEW subscription; `find` lists the counts (0–2) the wallet holds
     * no record for — the page asks the merchant about each (subs_find_body) before Agree is offered, so a
     * subscription whose records were lost is found again instead of made twice (format §10).
     * @param {string} code
     * @param {string} plan_json
     * @returns {string}
     */
    subs_plan_review(code, plan_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(plan_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_plan_review(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The seller ended this subscription and owes a refund: the address it is to be paid to, signed like any end.
     * `refund_to` is JSON {"lnaddr":…} | {"pr":…} | {"addr":…}. → {url, body}; kept and repeated by subs_end_again
     * until the merchant answers (subs_end_done).
     * @param {string} sub_key
     * @param {string} refund_to
     * @returns {string}
     */
    subs_refund_address_body(sub_key, refund_to) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(refund_to, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_refund_address_body(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The subscribers of one plan as carried entries, each signed with the selling key ({entries, refused}).
     * `state_json` is the OLD sidecar's `state` answer, or "" to use this phone's own records.
     * @param {string} plan_id
     * @param {string} state_json
     * @returns {string}
     */
    subs_seller_carried(plan_id, state_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(plan_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(state_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_carried(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * A subscriber's end, checked before the seller is shown a refund to pay: {when, refund_to}. The end must carry
     * the subscription key's own signature — the sidecar's word alone moves no money.
     * @param {string} plan_id
     * @param {string} end_json
     * @returns {string}
     */
    subs_seller_check_end(plan_id, end_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(plan_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(end_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_check_end(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * A plan stops (or again starts) taking new subscribers. The subscribers it has are not touched.
     * @param {string} plan_id
     * @param {boolean} closed
     */
    subs_seller_close_plan(plan_id, closed) {
        const ptr0 = passStringToWasm0(plan_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_subs_seller_close_plan(this.__wbg_ptr, ptr0, len0, closed);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * The "closed" record of one plan, signed with the selling key: the seller ended it.
     * @param {string} plan_id
     * @returns {string}
     */
    subs_seller_closed_record(plan_id) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(plan_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_closed_record(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The seller's side as the page shows it: {on, plan_key, next_index, plans:[{plan_id, closed, versions:[{terms,
     * terms_sig, terms_digest, made_at}]}], subscribers, waiting, received}.
     * @returns {string}
     */
    subs_seller_info() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_subs_seller_info(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * The `move-in` request for the NEW provider's sidecar: every version of every plan signed again for
     * `new_node`, with its dates. Nothing is kept on this phone by this call.
     * @param {string} new_node
     * @returns {string}
     */
    subs_seller_move_in(new_node) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(new_node, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_move_in(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The new provider's sidecar holds the moved plans: from here they are this phone's plans. True when anything
     * changed.
     * @param {string} new_node
     * @returns {boolean}
     */
    subs_seller_move_keep(new_node) {
        const ptr0 = passStringToWasm0(new_node, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_subs_seller_move_keep(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    /**
     * The "moved" record of one plan, signed with the selling key: where it is served now and the node paid now.
     * @param {string} plan_id
     * @param {string} server
     * @param {string} node
     * @returns {string}
     */
    subs_seller_moved_record(plan_id, server, node) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(plan_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(server, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(node, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_moved_record(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * The Nostr event that carries a record of this seller's plan, written and signed by the selling key.
     * @param {string} plan_id
     * @param {string} record_json
     * @returns {string}
     */
    subs_seller_notice_event(plan_id, record_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(plan_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(record_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_notice_event(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * `count` new selling hashes for the provider, each signed with the selling key: JSON [{hash, secret, expires,
     * index, sig}]. The page registers them under the wallet's selling name (lnurlp_auth, action lnurl-register).
     * @param {number} count
     * @param {number | null} [start_hint]
     * @returns {string}
     */
    subs_seller_prepare_hashes(count, start_hint) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_subs_seller_prepare_hashes(this.__wbg_ptr, count, isLikeNone(start_hint) ? Number.MAX_SAFE_INTEGER : (start_hint) >>> 0);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * @param {boolean} on
     */
    subs_seller_set_on(on) {
        const ret = wasm.lijwallethandle_subs_seller_set_on(this.__wbg_ptr, on);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * A new plan, or a new version of one, signed with the selling key. `terms_json` is the draft (its version, its
     * pay_by and its nodes are set here: a LiJ seller's plan is paid by Lightning to `provider_node`). Answers what
     * the sidecar publishes: {plan_id, plan_key, terms, terms_sig, terms_digest}.
     * @param {string} plan_id
     * @param {string} terms_json
     * @param {string} provider_node
     * @returns {string}
     */
    subs_seller_sign_plan(plan_id, terms_json, provider_node) {
        let deferred5_0;
        let deferred5_1;
        try {
            const ptr0 = passStringToWasm0(plan_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(terms_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ptr2 = passStringToWasm0(provider_node, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len2 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_sign_plan(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2);
            var ptr4 = ret[0];
            var len4 = ret[1];
            if (ret[3]) {
                ptr4 = 0; len4 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred5_0 = ptr4;
            deferred5_1 = len4;
            return getStringFromWasm0(ptr4, len4);
        } finally {
            wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
        }
    }
    /**
     * THE SELLER'S DECISION on a payment held on a selling hash: taken only when `description` (what the provider
     * says the invoice on that hash was) carries a known subscriber's tag for a payment number that subscriber has
     * not paid; else sent back to the payer. `description` empty = the provider named none. JSON as
     * lij_core::node::subs_seller_take.
     * @param {string} hash
     * @param {string} description
     * @param {number} invoice_msat
     * @param {boolean} last
     * @returns {string}
     */
    subs_seller_take(hash, description, invoice_msat, last) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(hash, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(description, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_take(this.__wbg_ptr, ptr0, len0, ptr1, len1, invoice_msat, last);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The sidecar's list of this seller's subscribers, checked one by one (each agreement's own signature, under
     * terms this phone signed), and the work that follows: {plan_key, receipts:[…], tags:[…], refused:[…],
     * subscribers}. The page hands `receipts` and `tags` back to the sidecar.
     * @param {string} state_json
     * @returns {string}
     */
    subs_seller_work(state_json) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(state_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_seller_work(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Sign-in on the merchant's website (format §11): the code the page showed, answered with this wallet's key for
     * that plan — {url, merchant_name, plan_name}; the page calls the url. Only for a plan this wallet subscribes
     * to, and only on that plan's own host.
     * @param {string} code
     * @returns {string}
     */
    subs_signin(code) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(code, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_signin(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The merchant's status answer, taken in (a change of terms is kept only as an OFFER). Answers the card.
     * UNKNOWN_TAG — the merchant's payment number is not this wallet's — marks the subscription for its sync and
     * is thrown, so the page asks the sync next.
     * @param {string} sub_key
     * @param {string} answer_json
     * @returns {string}
     */
    subs_status_done(sub_key, answer_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_status_done(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The status request for one subscription — tagged, so it names no key: {url, n}. Asked at each notice and
     * when Pay is tapped; nothing else is asked on a schedule (format §5).
     * @param {string} sub_key
     * @returns {string}
     */
    subs_status_url(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_status_url(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The sync request, signed: {url, body}. Asked once per subscription after any restore, and when the merchant's
     * payment number is not this wallet's.
     * @param {string} sub_key
     * @returns {string}
     */
    subs_sync_body(sub_key) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_sync_body(this.__wbg_ptr, ptr0, len0);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * The merchant's sync answer, taken in: what it holds as paid is paid here too, and Pay may be offered again.
     * Answers the card.
     * @param {string} sub_key
     * @param {string} answer_json
     * @returns {string}
     */
    subs_sync_done(sub_key, answer_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(sub_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(answer_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_subs_sync_done(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * The reminder times for the wallet's own provider (format §12): {times:[…], record_id}. `utc_offset_min` is the
     * phone's offset east of UTC in minutes. The page signs `record_id` (lsp_proof, action wake-schedule) and posts
     * the list; an empty list deletes what the provider holds. The provider is told times only.
     * @param {number} utc_offset_min
     * @returns {string}
     */
    subs_wake_times(utc_offset_min) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_subs_wake_times(this.__wbg_ptr, utc_offset_min);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * TEMP diagnostic: why matured sweeps aren't broadcasting — broadcaster queue
     * depth + failures, and the sweeper's internal height vs the real tip.
     * @param {number} real_tip
     * @returns {string}
     */
    sweeper_broadcast_diag(real_tip) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_sweeper_broadcast_diag(this.__wbg_ptr, real_tip);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * TEMP diagnostic: replicate the sweeper's spend_outputs to find which step
     * fails (fee / change-script / signing) and the fee-vs-value numbers.
     * @param {number} real_tip
     * @returns {string}
     */
    sweeper_spend_attempt_diag(real_tip) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_sweeper_spend_attempt_diag(this.__wbg_ptr, real_tip);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * @param {string} lsp_pubkey
     * @returns {Promise<any>}
     */
    switch_lsp(lsp_pubkey) {
        const ptr0 = passStringToWasm0(lsp_pubkey, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_switch_lsp(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * v349 (S61, Step A — routes-r1 §3/§6.3): switch to a provider from a record the page holds (one registry
     * record as GET /lsps serves it, JSON) — no registry read by the engine; the door is chosen in connect_lsp by the
     * Reach preference. Rejects with the plain reason when no door is allowed.
     * @param {string} lsp_json
     * @returns {Promise<any>}
     */
    switch_lsp_with(lsp_json) {
        const ptr0 = passStringToWasm0(lsp_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_switch_lsp_with(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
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
     * @param {number} birthday
     * @param {string | null} [filter_base]
     * @param {string | null} [sp_base]
     * @returns {Promise<any>}
     */
    tier2_onchain_sync(birthday, filter_base, sp_base) {
        var ptr0 = isLikeNone(filter_base) ? 0 : passStringToWasm0(filter_base, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len0 = WASM_VECTOR_LEN;
        var ptr1 = isLikeNone(sp_base) ? 0 : passStringToWasm0(sp_base, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_tier2_onchain_sync(this.__wbg_ptr, birthday, ptr0, len0, ptr1, len1);
        return ret;
    }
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
     * @param {number} from_height
     * @returns {string}
     */
    tier2_rescan_from(from_height) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_tier2_rescan_from(this.__wbg_ptr, from_height);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * @param {string} chan
     * @param {string} tower_id_hex
     */
    tower_drop_ack(chan, tower_id_hex) {
        const ptr0 = passStringToWasm0(chan, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(tower_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_tower_drop_ack(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * The next drop for that tower (a closed channel whose items it holds): {"body","chan"} or "null".
     * @param {string} tower_id_hex
     * @param {number} now_s
     * @returns {string}
     */
    tower_drop_request_json(tower_id_hex, now_s) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(tower_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_tower_drop_request_json(this.__wbg_ptr, ptr0, len0, now_s);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * @param {string} ids_json
     * @param {string} chan
     * @param {string} tower_id_hex
     * @param {number} now_s
     */
    tower_put_ack(ids_json, chan, tower_id_hex, now_s) {
        const ptr0 = passStringToWasm0(ids_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(chan, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(tower_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_tower_put_ack(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, now_s);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * The next put for the tower of that provider (its node key, hex): {"body","ids","chan"} or "null".
     * @param {string} tower_id_hex
     * @param {number} now_s
     * @returns {string}
     */
    tower_put_request_json(tower_id_hex, now_s) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(tower_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_tower_put_request_json(this.__wbg_ptr, ptr0, len0, now_s);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * Turn the tower uploads on or off. Off empties what waits.
     * @param {boolean} on
     */
    tower_set_on(on) {
        const ret = wasm.lijwallethandle_tower_set_on(this.__wbg_ptr, on);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * v373: set the towers a channel's items go to — a JSON list of provider node keys, two at most, never the
     * channel's own provider. Returns the picks as kept.
     * @param {string} chan
     * @param {string} picks_json
     * @returns {string}
     */
    tower_set_picks(chan, picks_json) {
        let deferred4_0;
        let deferred4_1;
        try {
            const ptr0 = passStringToWasm0(chan, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ptr1 = passStringToWasm0(picks_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_tower_set_picks(this.__wbg_ptr, ptr0, len0, ptr1, len1);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    /**
     * A signed status request for that tower.
     * @param {string} tower_id_hex
     * @param {number} now_s
     * @returns {string}
     */
    tower_status_request_json(tower_id_hex, now_s) {
        let deferred3_0;
        let deferred3_1;
        try {
            const ptr0 = passStringToWasm0(tower_id_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.lijwallethandle_tower_status_request_json(this.__wbg_ptr, ptr0, len0, now_s);
            var ptr2 = ret[0];
            var len2 = ret[1];
            if (ret[3]) {
                ptr2 = 0; len2 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred3_0 = ptr2;
            deferred3_1 = len2;
            return getStringFromWasm0(ptr2, len2);
        } finally {
            wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
        }
    }
    /**
     * {"on","queued","lost","out_max","channels":[{"chan","lsp","towers","uploaded","last_s","closed","waiting"}]}
     * @returns {string}
     */
    tower_summary_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_tower_summary_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v374: {"key": the voucher key, "issuer": the provider that vouched, or null}.
     * @returns {string}
     */
    tower_voucher_json() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_tower_voucher_json(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v374: this wallet's voucher key (x-only hex) — what its own provider is asked to sign, once (the ask is proven
     * with lsp_proof, action "tower-voucher", record "voucher:<this key>").
     * @returns {string}
     */
    tower_voucher_key() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_tower_voucher_key(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v374: keep the provider's answer (its node key and its signature on the voucher key).
     * @param {string} issuer_hex
     * @param {string} issuer_sig
     */
    tower_voucher_set(issuer_hex, issuer_sig) {
        const ptr0 = passStringToWasm0(issuer_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(issuer_sig, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_tower_voucher_set(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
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
     * @param {string} txid
     * @param {string | null} [filter_base]
     * @returns {Promise<any>}
     */
    tx_details(txid, filter_base) {
        const ptr0 = passStringToWasm0(txid, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        var ptr1 = isLikeNone(filter_base) ? 0 : passStringToWasm0(filter_base, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_tx_details(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        return ret;
    }
    /**
     * v300: "delete old data" — the kept transactions from blocks below `height` go (their rows read their block again
     * when tapped); coins, balance and history are not touched. Answers how many went.
     * @param {number} height
     * @returns {number}
     */
    tx_keep_drop_before(height) {
        const ret = wasm.lijwallethandle_tx_keep_drop_before(this.__wbg_ptr, height);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] >>> 0;
    }
    /**
     * v300: "expand the size" — the ceiling, one of the offered steps (1,000 / 2,000 / 4,000); a lower one trims the
     * oldest at once. Answers the new status.
     * @param {number} cap
     * @returns {string}
     */
    tx_keep_set_cap(cap) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_tx_keep_set_cap(this.__wbg_ptr, cap);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    /**
     * v300 (S52, DP 00:25 "if a wallet approaches 1000 transactions, some notification to the user should happen that
     * lets them either delete old data or expand the size"): the kept transactions' state for the page —
     * {"count","cap","near","bytes","oldest_height","steps"}; `near` = 90 % of the ceiling.
     * @returns {string}
     */
    tx_keep_status() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.lijwallethandle_tx_keep_status(this.__wbg_ptr);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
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
     * @param {string} address
     * @param {string | null} [own_base]
     * @param {boolean | null} [own_only]
     * @returns {Promise<any>}
     */
    watch_address_inbound(address, own_base, own_only) {
        const ptr0 = passStringToWasm0(address, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        var ptr1 = isLikeNone(own_base) ? 0 : passStringToWasm0(own_base, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        var len1 = WASM_VECTOR_LEN;
        const ret = wasm.lijwallethandle_watch_address_inbound(this.__wbg_ptr, ptr0, len0, ptr1, len1, isLikeNone(own_only) ? 0xFFFFFF : own_only ? 1 : 0);
        return ret;
    }
    /**
     * v302 (S54): how the last receive-watch check went — {"answered_by":"own"|"public"|"","own_set",
     * "own_error"|null,"own_resting","at_ms"}; "{}" before the first check. Read without the wallet lock.
     * @returns {string}
     */
    watch_report() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.lijwallethandle_watch_report(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
}
if (Symbol.dispose) LijWalletHandle.prototype[Symbol.dispose] = LijWalletHandle.prototype.free;

/**
 * v312 (S57, DP ruling (a)): the last inbound open refused because its channel type was anchors —
 * {"at_ms": n, "funding_sats": n}; at_ms 0 = none since this page loaded.
 * @returns {string}
 */
export function anchors_refused_json() {
    let deferred1_0;
    let deferred1_1;
    try {
        const ret = wasm.anchors_refused_json();
        deferred1_0 = ret[0];
        deferred1_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
    }
}

/**
 * Suggest BIP39 English words matching a prefix. Returns up to `max` matches,
 * lexicographically sorted (the wordlist is pre-sorted). Case-insensitive.
 * Returns empty vec for empty prefix or no matches.
 * @param {string} prefix
 * @param {number} max
 * @returns {any[]}
 */
export function bip39_suggest(prefix, max) {
    const ptr0 = passStringToWasm0(prefix, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.bip39_suggest(ptr0, len0, max);
    var v2 = getArrayJsValueFromWasm0(ret[0], ret[1]);
    wasm.__wbindgen_free(ret[0], ret[1] * 4, 4);
    return v2;
}

/**
 * v303 (S54, DP): what a BOLT11 invoice says, read and signature-checked — {"payee","amount_msat"|null,"payment_hash",
 * "network","expires_at"}; an error names why it does not decode. The page checks an invoice with it before paying.
 * @param {string} bolt11
 * @returns {string}
 */
export function bolt11_facts(bolt11) {
    let deferred3_0;
    let deferred3_1;
    try {
        const ptr0 = passStringToWasm0(bolt11, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.bolt11_facts(ptr0, len0);
        var ptr2 = ret[0];
        var len2 = ret[1];
        if (ret[3]) {
            ptr2 = 0; len2 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred3_0 = ptr2;
        deferred3_1 = len2;
        return getStringFromWasm0(ptr2, len2);
    } finally {
        wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
    }
}

/**
 * v389: ONE REQUEST INSIDE THE CHECK CONNECTION. Resolves to the same JSON text as lijox_call —
 * {"ok","status","body"}, or {"ok":false,"status":0,"path_error":{…}} — and rejects with "not_connected" (no check
 * connection is open and ready), "timeout" (no answer within `timeout_ms`, 1 to 120 s) or the refusal of the params.
 * @param {string} method
 * @param {string} params_json
 * @param {number} timeout_ms
 * @returns {Promise<any>}
 */
export function check_call(method, params_json, timeout_ms) {
    const ptr0 = passStringToWasm0(method, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(params_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len1 = WASM_VECTOR_LEN;
    const ret = wasm.check_call(ptr0, len0, ptr1, len1, timeout_ms);
    return ret;
}

/**
 * v389: close the check connection (the checks are done, or the start was stopped). Nothing happens when none is open.
 */
export function check_close() {
    wasm.check_close();
}

/**
 * v389 (S72, F2b — docs/design/routes/f2b-r1.md): OPEN THE CHECK CONNECTION — a short Lightning connection to the
 * provider `provider_pubkey_hex` at `wss_url`, under a key made for this one start. `wallet_pubkey_hex` is the
 * wallet's own node key: the one-time key is refused if it were ever the same. Resolves to the one-time key (hex)
 * once the handshake is done and requests can be sent; rejects when the socket closes first or `timeout_ms` (1 to
 * 30 s) passes. THE WALLET'S LOCK IS NOT TAKEN — this connection is beside the wallet, not through it.
 * @param {string} provider_pubkey_hex
 * @param {string} wss_url
 * @param {string} wallet_pubkey_hex
 * @param {number} timeout_ms
 * @returns {Promise<any>}
 */
export function check_open(provider_pubkey_hex, wss_url, wallet_pubkey_hex, timeout_ms) {
    const ptr0 = passStringToWasm0(provider_pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(wss_url, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len1 = WASM_VECTOR_LEN;
    const ptr2 = passStringToWasm0(wallet_pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len2 = WASM_VECTOR_LEN;
    const ret = wasm.check_open(ptr0, len0, ptr1, len1, ptr2, len2, timeout_ms);
    return ret;
}

/**
 * v389: true while a check connection is open and its handshake is done.
 * @returns {boolean}
 */
export function check_ready() {
    const ret = wasm.check_ready();
    return ret !== 0;
}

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
 * @param {any[]} first_eleven
 * @param {string} seven_bits
 * @returns {string}
 */
export function checksum_word_for_bits(first_eleven, seven_bits) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passArrayJsValueToWasm0(first_eleven, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(seven_bits, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.checksum_word_for_bits(ptr0, len0, ptr1, len1);
        var ptr3 = ret[0];
        var len3 = ret[1];
        if (ret[3]) {
            ptr3 = 0; len3 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred4_0 = ptr3;
        deferred4_1 = len3;
        return getStringFromWasm0(ptr3, len3);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * @param {string} mnemonic
 * @returns {string}
 */
export function derive_account_zpub(mnemonic) {
    let deferred3_0;
    let deferred3_1;
    try {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.derive_account_zpub(ptr0, len0);
        var ptr2 = ret[0];
        var len2 = ret[1];
        if (ret[3]) {
            ptr2 = 0; len2 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred3_0 = ptr2;
        deferred3_1 = len2;
        return getStringFromWasm0(ptr2, len2);
    } finally {
        wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
    }
}

/**
 * @param {string} mnemonic
 * @param {number} index
 * @returns {string}
 */
export function derive_receive_address(mnemonic, index) {
    let deferred3_0;
    let deferred3_1;
    try {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.derive_receive_address(ptr0, len0, index);
        var ptr2 = ret[0];
        var len2 = ret[1];
        if (ret[3]) {
            ptr2 = 0; len2 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred3_0 = ptr2;
        deferred3_1 = len2;
        return getStringFromWasm0(ptr2, len2);
    } finally {
        wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
    }
}

/**
 * @param {string} worker_url
 * @returns {Promise<string>}
 */
export function fetch_lsp_registry(worker_url) {
    const ptr0 = passStringToWasm0(worker_url, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.fetch_lsp_registry(ptr0, len0);
    return ret;
}

/**
 * @param {string} endpoint
 * @returns {Promise<boolean>}
 */
export function health_check_lsp(endpoint) {
    const ptr0 = passStringToWasm0(endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.health_check_lsp(ptr0, len0);
    return ret;
}

/**
 * v363 (wallet trusts LSP — THE WATCH): sats this wallet owns in inbound zero-conf channels whose funding nobody has
 * seen for 30 minutes (the provider took the payment and has not published), the channel count, since when (unix ms;
 * 0 = nothing to say), and the channels dropped as never funded since this page loaded.
 * @returns {string}
 */
export function jit_funding_watch_json() {
    let deferred1_0;
    let deferred1_1;
    try {
        const ret = wasm.jit_funding_watch_json();
        deferred1_0 = ret[0];
        deferred1_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
    }
}

export function lij_init() {
    wasm.lij_init();
}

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
 * @param {string} endpoint
 * @param {string} route_macaroon
 * @param {bigint} payment_size_msat
 * @param {string} client_pubkey
 * @returns {Promise<any>}
 */
export function lsps2_buy_promise(endpoint, route_macaroon, payment_size_msat, client_pubkey) {
    const ptr0 = passStringToWasm0(endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(route_macaroon, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len1 = WASM_VECTOR_LEN;
    const ptr2 = passStringToWasm0(client_pubkey, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len2 = WASM_VECTOR_LEN;
    const ret = wasm.lsps2_buy_promise(ptr0, len0, ptr1, len1, payment_size_msat, ptr2, len2);
    return ret;
}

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
 * @param {string} endpoint
 * @param {string} route_macaroon
 * @returns {Promise<any>}
 */
export function lsps2_get_info(endpoint, route_macaroon) {
    const ptr0 = passStringToWasm0(endpoint, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(route_macaroon, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len1 = WASM_VECTOR_LEN;
    const ret = wasm.lsps2_get_info(ptr0, len0, ptr1, len1);
    return ret;
}

/**
 * @param {string} mnemonic
 * @param {string} psbt_hex
 * @returns {string}
 */
export function psbt_probe(mnemonic, psbt_hex) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(psbt_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.psbt_probe(ptr0, len0, ptr1, len1);
        var ptr3 = ret[0];
        var len3 = ret[1];
        if (ret[3]) {
            ptr3 = 0; len3 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred4_0 = ptr3;
        deferred4_1 = len3;
        return getStringFromWasm0(ptr3, len3);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * Derive the authoritative Lightning node pubkey from a BIP39 mnemonic.
 * Mirrors what LijNode does in ~3ms instead of ~3s — skips LDK setup,
 * LSP registry fetch, chain monitor init. Used for seed-verification in
 * the forgot-passphrase reset flow.
 * @param {string} mnemonic
 * @param {string} network
 * @returns {string}
 */
export function pubkey_from_mnemonic(mnemonic, network) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(network, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.pubkey_from_mnemonic(ptr0, len0, ptr1, len1);
        var ptr3 = ret[0];
        var len3 = ret[1];
        if (ret[3]) {
            ptr3 = 0; len3 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred4_0 = ptr3;
        deferred4_1 = len3;
        return getStringFromWasm0(ptr3, len3);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * @param {string} worker_url
 * @param {string} auth_token
 * @param {string} blob_json
 * @returns {Promise<void>}
 */
export function push_backup(worker_url, auth_token, blob_json) {
    const ptr0 = passStringToWasm0(worker_url, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(auth_token, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len1 = WASM_VECTOR_LEN;
    const ptr2 = passStringToWasm0(blob_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len2 = WASM_VECTOR_LEN;
    const ret = wasm.push_backup(ptr0, len0, ptr1, len1, ptr2, len2);
    return ret;
}

/**
 * @param {string} worker_url
 * @param {string} registration_json
 * @returns {Promise<void>}
 */
export function register_lsp(worker_url, registration_json) {
    const ptr0 = passStringToWasm0(worker_url, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(registration_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len1 = WASM_VECTOR_LEN;
    const ret = wasm.register_lsp(ptr0, len0, ptr1, len1);
    return ret;
}

/**
 * v392 (S72, F — docs/design/routes/sigcheck-r1.md): a registry's answer, checked against each provider's own
 * signature — the page's reader passes every list through here before it stores or uses it (the engine's own reads
 * go through the same rule). `list_json`: the answer's `lsps` array. Returns `{"list":[…],"report":{…}}`: the list
 * to use, each record marked `sig_check` (`ok` | `none` | `held`; a held record carries `sig_why`: `bad` | `older` |
 * `unsigned`, and `sig_held_checked`), and the report (`registry`, `at_ms`, `signing`, `ok`, `none`, `held`,
 * `left_out`). Something that is not a list comes back as an empty list with `report.error`.
 * @param {string} registry_url
 * @param {string} list_json
 * @returns {string}
 */
export function registry_list_check(registry_url, list_json) {
    let deferred3_0;
    let deferred3_1;
    try {
        const ptr0 = passStringToWasm0(registry_url, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(list_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.registry_list_check(ptr0, len0, ptr1, len1);
        deferred3_0 = ret[0];
        deferred3_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
    }
}

/**
 * v393: the page names the registries of its own table that sign (a JSON list of https addresses), BEFORE the wallet
 * starts — so the engine's own first read is held to it too. From then on an unsigned record from one of them is
 * refused at the first contact (registry_check::must_sign). Returns how many were newly marked; a list that does
 * not read marks none.
 * @param {string} urls_json
 * @returns {number}
 */
export function registry_must_sign(urls_json) {
    const ptr0 = passStringToWasm0(urls_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.registry_must_sign(ptr0, len0);
    return ret >>> 0;
}

/**
 * v392: the report of the engine's OWN last read of a registry (the start ladder, switch_lsp, list_lsps) — the same
 * shape as `registry_list_check`'s report; "" before the first read.
 * @returns {string}
 */
export function registry_own_report() {
    let deferred1_0;
    let deferred1_1;
    try {
        const ret = wasm.registry_own_report();
        deferred1_0 = ret[0];
        deferred1_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
    }
}

/**
 * v392: the text a provider signed for this record, as this engine rebuilds it (the registry's canonicalRegisterMsg)
 * — for the gates, which compare it with the registry's own function. Err: the text cannot be rebuilt.
 * @param {string} record_json
 * @returns {string}
 */
export function registry_record_text(record_json) {
    let deferred3_0;
    let deferred3_1;
    try {
        const ptr0 = passStringToWasm0(record_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.registry_record_text(ptr0, len0);
        var ptr2 = ret[0];
        var len2 = ret[1];
        if (ret[3]) {
            ptr2 = 0; len2 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred3_0 = ptr2;
        deferred3_1 = len2;
        return getStringFromWasm0(ptr2, len2);
    } finally {
        wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
    }
}

/**
 * @param {boolean} v
 */
export function set_backup_off(v) {
    wasm.set_backup_off(v);
}

/**
 * v208: broadcast routing — true routes each tx to one endpoint at a time
 * (rotating, stop at first acceptance); false fans to all healthy endpoints.
 * @param {boolean} v
 */
export function set_broadcast_one(v) {
    wasm.set_broadcast_one(v);
}

/**
 * v216 (S36, O6 fee headroom → exact-fee): the user's fee-race margin in
 * sats — subtracted once at the aggregate inside max_sendable_sats. Page
 * persists (WALLET → Controls dial) and boot-applies before any wallet
 * exists (free fn, LSP-reserve pattern). Clamped 0..=5,000. Returns applied.
 * S45 (DP): Dials → Speed up slow closes — Off / Automatic (default Off).
 * @param {boolean} on
 * @returns {boolean}
 */
export function set_coop_cpfp_auto(on) {
    const ret = wasm.set_coop_cpfp_auto(on);
    return ret !== 0;
}

/**
 * @param {number} sats
 * @returns {number}
 */
export function set_fee_margin_sats(sats) {
    const ret = wasm.set_fee_margin_sats(sats);
    return ret >>> 0;
}

/**
 * v213 (evil-LSP reserve dial): the reserve the user demands the LSP keep
 * on its side, ppm, NEW channels only. Clamped 0..=50_000 (5% cap); 0 =
 * LDK's 1,000-sat floor. Free fn — callable before any wallet exists so
 * the boot re-apply lands ahead of create/restore (JIT accepts read the
 * ChannelManager config captured at construction). Returns the APPLIED
 * (clamped) value.
 * @param {number} ppm
 * @returns {number}
 */
export function set_lsp_reserve_ppm(ppm) {
    const ret = wasm.set_lsp_reserve_ppm(ppm);
    return ret >>> 0;
}

/**
 * @param {boolean} v
 */
export function set_offline_start(v) {
    wasm.set_offline_start(v);
}

/**
 * @param {string} mnemonic
 * @param {string} psbt_hex
 * @returns {string}
 */
export function sign_psbt_hex(mnemonic, psbt_hex) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(psbt_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.sign_psbt_hex(ptr0, len0, ptr1, len1);
        var ptr3 = ret[0];
        var len3 = ret[1];
        if (ret[3]) {
            ptr3 = 0; len3 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred4_0 = ptr3;
        deferred4_1 = len3;
        return getStringFromWasm0(ptr3, len3);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * Unwrap a hex-encoded blob produced by [`wrap_mnemonic`]. Returns the
 * mnemonic string. Throws on bad hex, short blob, wrong passphrase,
 * tampered data, or version mismatch — error messages disambiguate.
 * @param {string} blob_hex
 * @param {string} passphrase
 * @returns {string}
 */
export function unwrap_mnemonic(blob_hex, passphrase) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(blob_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.unwrap_mnemonic(ptr0, len0, ptr1, len1);
        var ptr3 = ret[0];
        var len3 = ret[1];
        if (ret[3]) {
            ptr3 = 0; len3 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred4_0 = ptr3;
        deferred4_1 = len3;
        return getStringFromWasm0(ptr3, len3);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * Validate a full BIP39 mnemonic string (word validity + checksum).
 * Accepts 12, 15, 18, 21, or 24-word phrases. Returns Ok on valid, Err with
 * descriptive message on invalid word, wrong count, or checksum mismatch.
 * @param {string} phrase
 */
export function validate_mnemonic(phrase) {
    const ptr0 = passStringToWasm0(phrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.validate_mnemonic(ptr0, len0);
    if (ret[1]) {
        throw takeFromExternrefTable0(ret[0]);
    }
}

/**
 * Build version of THIS compiled WASM binary. The frontend compares it to its
 * own LIJ_FRONTEND_VERSION; a mismatch means the deployed binary is stale
 * (an incremental build that skipped WASM regen). Bump on every WASM rebuild.
 * @returns {string}
 */
export function wasm_build_version() {
    let deferred1_0;
    let deferred1_1;
    try {
        const ret = wasm.wasm_build_version();
        deferred1_0 = ret[0];
        deferred1_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
    }
}

/**
 * localStorage. Throws on empty mnemonic or Argon2 failure.
 * @param {string} mnemonic
 * @param {string} passphrase
 * @returns {string}
 */
export function wrap_mnemonic(mnemonic, passphrase) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.wrap_mnemonic(ptr0, len0, ptr1, len1);
        var ptr3 = ret[0];
        var len3 = ret[1];
        if (ret[3]) {
            ptr3 = 0; len3 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred4_0 = ptr3;
        deferred4_1 = len3;
        return getStringFromWasm0(ptr3, len3);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * v382 (incident 2026-11-20 r2 §4.1): the provider's PASS for the next Lightning connection to that provider (its
 * node key in hex, the pass as 64 hex). The next socket opened toward that key presents it as a text frame
 * ("lijox-pass:" + the pass) before the handshake's first bytes; the provider's tunnel takes it before anything is
 * opened to its node (lijox-adapter 0.136.0). Given only to a provider that made the pass — an older adapter would
 * take the frame for Lightning bytes. Good once; not presented when older than 75 s. false = not 64 hex, nothing kept.
 * @param {string} pubkey_hex
 * @param {string} pass_hex
 * @returns {boolean}
 */
export function ws_pass(pubkey_hex, pass_hex) {
    const ptr0 = passStringToWasm0(pubkey_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(pass_hex, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len1 = WASM_VECTOR_LEN;
    const ret = wasm.ws_pass(ptr0, len0, ptr1, len1);
    return ret !== 0;
}

/**
 * v322 (S58, DP 2026-10-12 20:18 — the CHAIN dot): open the WebSocket to the provider at `wss_url` now, while the
 * start-up checks run; nothing is sent on it until connect_to_peer adopts it. Best-effort: an error is only logged by
 * the page, which then connects as before.
 * @param {string} wss_url
 */
export function ws_preopen(wss_url) {
    const ptr0 = passStringToWasm0(wss_url, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.ws_preopen(ptr0, len0);
    if (ret[1]) {
        throw takeFromExternrefTable0(ret[0]);
    }
}

/**
 * v322: close the pre-opened socket (the start-up checks stopped the start).
 */
export function ws_preopen_drop() {
    wasm.ws_preopen_drop();
}
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_debug_string_0e68cf47c9cbd9b0: function(arg0, arg1) {
            const ret = debugString(arg1);
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_is_function_fcda5e3902d732fe: function(arg0) {
            const ret = typeof(arg0) === 'function';
            return ret;
        },
        __wbg___wbindgen_is_object_edb6b15aa3afe12e: function(arg0) {
            const val = arg0;
            const ret = typeof(val) === 'object' && val !== null;
            return ret;
        },
        __wbg___wbindgen_is_string_c4f7cb494a2a21f1: function(arg0) {
            const ret = typeof(arg0) === 'string';
            return ret;
        },
        __wbg___wbindgen_is_undefined_8c687d0b90d5b524: function(arg0) {
            const ret = arg0 === undefined;
            return ret;
        },
        __wbg___wbindgen_string_get_92ab86bb19cbc12f: function(arg0, arg1) {
            const obj = arg1;
            const ret = typeof(obj) === 'string' ? obj : undefined;
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_throw_5d9e815e6fdf150f: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg__wbg_cb_unref_997e73d32238e655: function(arg0) {
            arg0._wbg_cb_unref();
        },
        __wbg_call_269c5566fbede3eb: function() { return handleError(function (arg0, arg1) {
            const ret = arg0.call(arg1);
            return ret;
        }, arguments); },
        __wbg_call_6bcf8d3e20937e46: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = arg0.call(arg1, arg2);
            return ret;
        }, arguments); },
        __wbg_call_7bbd9cceba9949ad: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = arg0.call(arg1, arg2, arg3);
            return ret;
        }, arguments); },
        __wbg_call_c1ad1cb1b78e8130: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4) {
            const ret = arg0.call(arg1, arg2, arg3, arg4);
            return ret;
        }, arguments); },
        __wbg_close_a009f540ff811039: function() { return handleError(function (arg0) {
            arg0.close();
        }, arguments); },
        __wbg_code_6bc89190cbffee9e: function(arg0) {
            const ret = arg0.code;
            return ret;
        },
        __wbg_crypto_38df2bab126b63dc: function(arg0) {
            const ret = arg0.crypto;
            return ret;
        },
        __wbg_data_aa7ba49b34c0d883: function(arg0) {
            const ret = arg0.data;
            return ret;
        },
        __wbg_debug_d6d1b899018fb5ec: function(arg0, arg1, arg2, arg3) {
            console.debug(arg0, arg1, arg2, arg3);
        },
        __wbg_error_757e9472f8410341: function(arg0, arg1) {
            let deferred0_0;
            let deferred0_1;
            try {
                deferred0_0 = arg0;
                deferred0_1 = arg1;
                console.error(getStringFromWasm0(arg0, arg1));
            } finally {
                wasm.__wbindgen_free(deferred0_0, deferred0_1, 1);
            }
        },
        __wbg_error_83ae2b0e77197298: function(arg0, arg1, arg2, arg3) {
            console.error(arg0, arg1, arg2, arg3);
        },
        __wbg_fetch_82e0a5258707356f: function(arg0, arg1) {
            const ret = arg0.fetch(arg1);
            return ret;
        },
        __wbg_getItem_5d579ac5f70ace34: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = arg1.getItem(getStringFromWasm0(arg2, arg3));
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_getRandomValues_c44a50d8cfdaebeb: function() { return handleError(function (arg0, arg1) {
            arg0.getRandomValues(arg1);
        }, arguments); },
        __wbg_get_989d0a1309644f2b: function() { return handleError(function (arg0, arg1) {
            const ret = Reflect.get(arg0, arg1);
            return ret;
        }, arguments); },
        __wbg_headers_a1e9854406915ee7: function(arg0) {
            const ret = arg0.headers;
            return ret;
        },
        __wbg_info_01cb0b0ae0fde22f: function(arg0, arg1, arg2, arg3) {
            console.info(arg0, arg1, arg2, arg3);
        },
        __wbg_instanceof_ArrayBuffer_d4ff01f8247925ae: function(arg0) {
            let result;
            try {
                result = arg0 instanceof ArrayBuffer;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Response_6366a785e400039b: function(arg0) {
            let result;
            try {
                result = arg0 instanceof Response;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Window_a3b8566f0a9c5d1a: function(arg0) {
            let result;
            try {
                result = arg0 instanceof Window;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_key_2347adb9c138011e: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = arg1.key(arg2 >>> 0);
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_length_31bdaf014f5fbde2: function(arg0) {
            const ret = arg0.length;
            return ret;
        },
        __wbg_length_f2f7a96833301848: function() { return handleError(function (arg0) {
            const ret = arg0.length;
            return ret;
        }, arguments); },
        __wbg_lijwallethandle_new: function(arg0) {
            const ret = LijWalletHandle.__wrap(arg0);
            return ret;
        },
        __wbg_localStorage_72d815b9c2adaaad: function() { return handleError(function (arg0) {
            const ret = arg0.localStorage;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        }, arguments); },
        __wbg_log_d4082f66a52944c3: function(arg0, arg1, arg2, arg3) {
            console.log(arg0, arg1, arg2, arg3);
        },
        __wbg_msCrypto_bd5a034af96bcba6: function(arg0) {
            const ret = arg0.msCrypto;
            return ret;
        },
        __wbg_new_1da3429bc3c4541c: function(arg0) {
            const ret = new Uint8Array(arg0);
            return ret;
        },
        __wbg_new_227d7c05414eb861: function() {
            const ret = new Error();
            return ret;
        },
        __wbg_new_82926b2a4d30e175: function() { return handleError(function (arg0, arg1) {
            const ret = new WebSocket(getStringFromWasm0(arg0, arg1));
            return ret;
        }, arguments); },
        __wbg_new_8f72ed7c652bf5a2: function(arg0, arg1) {
            try {
                var state0 = {a: arg0, b: arg1};
                var cb0 = (arg0, arg1) => {
                    const a = state0.a;
                    state0.a = 0;
                    try {
                        return wasm_bindgen__convert__closures_____invoke__h4e6bce1ec0492195(a, state0.b, arg0, arg1);
                    } finally {
                        state0.a = a;
                    }
                };
                const ret = new Promise(cb0);
                return ret;
            } finally {
                state0.a = 0;
            }
        },
        __wbg_new_bebc3f4757acf305: function() {
            const ret = new Object();
            return ret;
        },
        __wbg_new_typed_6f8b0d724fe26c07: function(arg0, arg1) {
            try {
                var state0 = {a: arg0, b: arg1};
                var cb0 = (arg0, arg1) => {
                    const a = state0.a;
                    state0.a = 0;
                    try {
                        return wasm_bindgen__convert__closures_____invoke__h4e6bce1ec0492195(a, state0.b, arg0, arg1);
                    } finally {
                        state0.a = a;
                    }
                };
                const ret = new Promise(cb0);
                return ret;
            } finally {
                state0.a = 0;
            }
        },
        __wbg_new_with_length_5ffeddb9d9fbb96f: function(arg0) {
            const ret = new Uint8Array(arg0 >>> 0);
            return ret;
        },
        __wbg_new_with_str_and_init_2f31a77deda127fd: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = new Request(getStringFromWasm0(arg0, arg1), arg2);
            return ret;
        }, arguments); },
        __wbg_node_84ea875411254db1: function(arg0) {
            const ret = arg0.node;
            return ret;
        },
        __wbg_now_0b7736bc17fd7719: function(arg0) {
            const ret = arg0.now();
            return ret;
        },
        __wbg_now_d1fb6650485d7f3e: function() {
            const ret = Date.now();
            return ret;
        },
        __wbg_ok_0d8e8fee3573b7ce: function(arg0) {
            const ret = arg0.ok;
            return ret;
        },
        __wbg_performance_d96ad0b441f4510a: function(arg0) {
            const ret = arg0.performance;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_process_44c7a14e11e9f69e: function(arg0) {
            const ret = arg0.process;
            return ret;
        },
        __wbg_prototypesetcall_ae9f5e7459250748: function(arg0, arg1, arg2) {
            Uint8Array.prototype.set.call(getArrayU8FromWasm0(arg0, arg1), arg2);
        },
        __wbg_queueMicrotask_85c90f6987555d65: function(arg0) {
            const ret = arg0.queueMicrotask;
            return ret;
        },
        __wbg_queueMicrotask_f6a1fa10b81d1fc0: function(arg0) {
            queueMicrotask(arg0);
        },
        __wbg_randomFillSync_6c25eac9869eb53c: function() { return handleError(function (arg0, arg1) {
            arg0.randomFillSync(arg1);
        }, arguments); },
        __wbg_readyState_83df235b27cf257f: function(arg0) {
            const ret = arg0.readyState;
            return ret;
        },
        __wbg_reason_9b593bf440970929: function(arg0, arg1) {
            const ret = arg1.reason;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_reject_bea6d825081bd4d7: function(arg0) {
            const ret = Promise.reject(arg0);
            return ret;
        },
        __wbg_removeItem_350dd4387dc52350: function() { return handleError(function (arg0, arg1, arg2) {
            arg0.removeItem(getStringFromWasm0(arg1, arg2));
        }, arguments); },
        __wbg_require_b4edbdcf3e2a1ef0: function() { return handleError(function () {
            const ret = module.require;
            return ret;
        }, arguments); },
        __wbg_resolve_35ec7e0c6af4c82c: function(arg0) {
            const ret = Promise.resolve(arg0);
            return ret;
        },
        __wbg_send_2bc0d66d884817ad: function() { return handleError(function (arg0, arg1, arg2) {
            arg0.send(getStringFromWasm0(arg1, arg2));
        }, arguments); },
        __wbg_send_af811d92e7aea5c4: function() { return handleError(function (arg0, arg1, arg2) {
            arg0.send(getArrayU8FromWasm0(arg1, arg2));
        }, arguments); },
        __wbg_setItem_51f02f76b24c5d18: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4) {
            arg0.setItem(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
        }, arguments); },
        __wbg_setTimeout_7b1dfbeaccbf9bb6: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = arg0.setTimeout(arg1, arg2);
            return ret;
        }, arguments); },
        __wbg_set_7923e5ea63b41e6b: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4) {
            arg0.set(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
        }, arguments); },
        __wbg_set_a377297433dfea63: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = Reflect.set(arg0, arg1, arg2);
            return ret;
        }, arguments); },
        __wbg_set_binaryType_f88804219cea0f9e: function(arg0, arg1) {
            arg0.binaryType = __wbindgen_enum_BinaryType[arg1];
        },
        __wbg_set_body_f39cee72c74a5b02: function(arg0, arg1) {
            arg0.body = arg1;
        },
        __wbg_set_method_82e6c3c083da0734: function(arg0, arg1, arg2) {
            arg0.method = getStringFromWasm0(arg1, arg2);
        },
        __wbg_set_mode_f7e56ed768d0ade0: function(arg0, arg1) {
            arg0.mode = __wbindgen_enum_RequestMode[arg1];
        },
        __wbg_set_onclose_97aab74a1c2662f7: function(arg0, arg1) {
            arg0.onclose = arg1;
        },
        __wbg_set_onerror_88cb2134dca3aba2: function(arg0, arg1) {
            arg0.onerror = arg1;
        },
        __wbg_set_onmessage_0f0d391465909a45: function(arg0, arg1) {
            arg0.onmessage = arg1;
        },
        __wbg_set_onopen_e91e64af99b7966d: function(arg0, arg1) {
            arg0.onopen = arg1;
        },
        __wbg_stack_3b0d974bbf31e44f: function(arg0, arg1) {
            const ret = arg1.stack;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_static_accessor_GLOBAL_8eb4cd83130a11a0: function() {
            const ret = typeof global === 'undefined' ? null : global;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_GLOBAL_THIS_1e7044f654e934db: function() {
            const ret = typeof globalThis === 'undefined' ? null : globalThis;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_SELF_d8b50611246a6d92: function() {
            const ret = typeof self === 'undefined' ? null : self;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_WINDOW_fd0bc376bf0f8b42: function() {
            const ret = typeof window === 'undefined' ? null : window;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_statusText_d25b9b3ccc0d4617: function(arg0, arg1) {
            const ret = arg1.statusText;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_status_88ccc72fe7bea621: function(arg0) {
            const ret = arg0.status;
            return ret;
        },
        __wbg_subarray_1daff70dde20c145: function(arg0, arg1, arg2) {
            const ret = arg0.subarray(arg1 >>> 0, arg2 >>> 0);
            return ret;
        },
        __wbg_text_b00323a194b10fa8: function() { return handleError(function (arg0) {
            const ret = arg0.text();
            return ret;
        }, arguments); },
        __wbg_then_7a850dae4493f353: function(arg0, arg1, arg2) {
            const ret = arg0.then(arg1, arg2);
            return ret;
        },
        __wbg_then_b830475380919203: function(arg0, arg1) {
            const ret = arg0.then(arg1);
            return ret;
        },
        __wbg_versions_276b2795b1c6a219: function(arg0) {
            const ret = arg0.versions;
            return ret;
        },
        __wbg_warn_0dba8b87d6637549: function(arg0, arg1, arg2, arg3) {
            console.warn(arg0, arg1, arg2, arg3);
        },
        __wbindgen_generic_0000000000000001: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [Externref], shim_idx: 2908, ret: Result(Unit), inner_ret: Some(Result(Unit)) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen__convert__closures_____invoke__hd7c589fa23e48fed);
            return ret;
        },
        __wbindgen_generic_0000000000000002: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("CloseEvent")], shim_idx: 16, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4);
            return ret;
        },
        __wbindgen_generic_0000000000000003: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("ErrorEvent")], shim_idx: 16, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4_350);
            return ret;
        },
        __wbindgen_generic_0000000000000004: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("MessageEvent")], shim_idx: 16, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4_351);
            return ret;
        },
        __wbindgen_generic_0000000000000005: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [], shim_idx: 2554, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen__convert__closures_____invoke__h3ad6878d23cf0c0f);
            return ret;
        },
        __wbindgen_generic_0000000000000006: function(arg0) {
            // Cast intrinsic for `F64 -> Externref`.
            const ret = arg0;
            return ret;
        },
        __wbindgen_generic_0000000000000007: function(arg0, arg1) {
            // Cast intrinsic for `Ref(Slice(U8)) -> NamedExternref("Uint8Array")`.
            const ret = getArrayU8FromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_generic_0000000000000008: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            const offset = table.grow(4);
            table.set(0, undefined);
            table.set(offset + 0, undefined);
            table.set(offset + 1, null);
            table.set(offset + 2, true);
            table.set(offset + 3, false);
        },
    };
    return {
        __proto__: null,
        "./lij_wasm_bg.js": import0,
    };
}

function wasm_bindgen__convert__closures_____invoke__h3ad6878d23cf0c0f(arg0, arg1) {
    wasm.wasm_bindgen__convert__closures_____invoke__h3ad6878d23cf0c0f(arg0, arg1);
}

function wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4(arg0, arg1, arg2) {
    wasm.wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4(arg0, arg1, arg2);
}

function wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4_350(arg0, arg1, arg2) {
    wasm.wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4_350(arg0, arg1, arg2);
}

function wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4_351(arg0, arg1, arg2) {
    wasm.wasm_bindgen__convert__closures_____invoke__h262c0f6ca36cf3f4_351(arg0, arg1, arg2);
}

function wasm_bindgen__convert__closures_____invoke__hd7c589fa23e48fed(arg0, arg1, arg2) {
    const ret = wasm.wasm_bindgen__convert__closures_____invoke__hd7c589fa23e48fed(arg0, arg1, arg2);
    if (ret[1]) {
        throw takeFromExternrefTable0(ret[0]);
    }
}

function wasm_bindgen__convert__closures_____invoke__h4e6bce1ec0492195(arg0, arg1, arg2, arg3) {
    wasm.wasm_bindgen__convert__closures_____invoke__h4e6bce1ec0492195(arg0, arg1, arg2, arg3);
}


const __wbindgen_enum_BinaryType = ["blob", "arraybuffer"];


const __wbindgen_enum_RequestMode = ["same-origin", "no-cors", "cors", "navigate"];
const LijWalletHandleFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_lijwallethandle_free(ptr, 1));

function addToExternrefTable0(obj) {
    const idx = wasm.__externref_table_alloc();
    wasm.__wbindgen_externrefs.set(idx, obj);
    return idx;
}

const CLOSURE_DTORS = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(state => wasm.__wbindgen_destroy_closure(state.a, state.b));

function debugString(val) {
    // primitive types
    const type = typeof val;
    if (type == 'number' || type == 'boolean' || val == null) {
        return  `${val}`;
    }
    if (type == 'string') {
        return `"${val}"`;
    }
    if (type == 'symbol') {
        const description = val.description;
        if (description == null) {
            return 'Symbol';
        } else {
            return `Symbol(${description})`;
        }
    }
    if (type == 'function') {
        const name = val.name;
        if (typeof name == 'string' && name.length > 0) {
            return `Function(${name})`;
        } else {
            return 'Function';
        }
    }
    // objects
    if (Array.isArray(val)) {
        const length = val.length;
        let debug = '[';
        if (length > 0) {
            debug += debugString(val[0]);
        }
        for(let i = 1; i < length; i++) {
            debug += ', ' + debugString(val[i]);
        }
        debug += ']';
        return debug;
    }
    // Test for built-in
    const builtInMatches = /\[object ([^\]]+)\]/.exec(toString.call(val));
    let className;
    if (builtInMatches && builtInMatches.length > 1) {
        className = builtInMatches[1];
    } else {
        // Failed to match the standard '[object ClassName]'
        return toString.call(val);
    }
    if (className == 'Object') {
        // we're a user defined class or Object
        // JSON.stringify avoids problems with cycles, and is generally much
        // easier than looping through ownProperties of `val`.
        try {
            return 'Object(' + JSON.stringify(val) + ')';
        } catch (_) {
            return 'Object';
        }
    }
    // errors
    if (val instanceof Error) {
        return `${val.name}: ${val.message}\n${val.stack}`;
    }
    // TODO we could test for more things here, like `Set`s and `Map`s.
    return className;
}

function getArrayJsValueFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    const mem = getDataViewMemory0();
    const result = [];
    for (let i = ptr; i < ptr + 4 * len; i += 4) {
        result.push(wasm.__wbindgen_externrefs.get(mem.getUint32(i, true)));
    }
    wasm.__externref_drop_slice(ptr, len);
    return result;
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

function getStringFromWasm0(ptr, len) {
    return decodeText(ptr >>> 0, len);
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        const idx = addToExternrefTable0(e);
        wasm.__wbindgen_exn_store(idx);
    }
}

function isLikeNone(x) {
    return x === undefined || x === null;
}

function makeMutClosure(arg0, arg1, f) {
    const state = { a: arg0, b: arg1, cnt: 1 };
    const real = (...args) => {

        // First up with a closure we increment the internal reference
        // count. This ensures that the Rust closure environment won't
        // be deallocated while we're invoking it.
        state.cnt++;
        const a = state.a;
        state.a = 0;
        try {
            return f(a, state.b, ...args);
        } finally {
            state.a = a;
            real._wbg_cb_unref();
        }
    };
    real._wbg_cb_unref = () => {
        if (--state.cnt === 0) {
            wasm.__wbindgen_destroy_closure(state.a, state.b);
            state.a = 0;
            CLOSURE_DTORS.unregister(state);
        }
    };
    CLOSURE_DTORS.register(real, state, state);
    return real;
}

function passArrayJsValueToWasm0(array, malloc) {
    const ptr = malloc(array.length * 4, 4) >>> 0;
    for (let i = 0; i < array.length; i++) {
        const add = addToExternrefTable0(array[i]);
        getDataViewMemory0().setUint32(ptr + 4 * i, add, true);
    }
    WASM_VECTOR_LEN = array.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeFromExternrefTable0(idx) {
    const value = wasm.__wbindgen_externrefs.get(idx);
    wasm.__externref_table_dealloc(idx);
    return value;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(ptr, len) {
    numBytesDecoded += len;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
        cachedTextDecoder.decode();
        numBytesDecoded = len;
    }
    return cachedTextDecoder.decode(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedDataViewMemory0 = null;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;


    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('lij_wasm_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };
