# LDK patches — the full diff against upstream `lightning` 0.2.7 (refreshed 2026-12-10, engine v413: BOLT 12 ASYNC PAYMENTS — ONE ARM OF THE LIBRARY'S RECEIVING CODE IS CHANGED in `src/ln/channelmanager.rs` (an async payment for an offer signed with one of this wallet's own keys is taken where the library's own check refuses it; with no key set nothing changes) and thirteen functions are ADDED in six files, with two new TEST files; the summary table below is brought to the library copy as it stands — 32 files, +4299/−42 — and the last section says what each new line is for. Before that — refreshed 2026-12-09, engines v407 and v409: tests and three added functions, in their two sections near the end; before that, 2026-12-07, engine v405: TWO MORE WALL-CLOCK SUBSTITUTIONS, in `src/offers/offer.rs` and `src/offers/refund.rs` — `is_expired()` read `SystemTime::UNIX_EPOCH.elapsed()`, the std clock that wasm32 does not have; the first time a wallet asked a BOLT 12 offer for an invoice (the engine's own gate, in a browser) it trapped with "time not implemented on this platform". The earlier substitutions had missed these two because no wallet had used offers. Before that — refreshed 2026-12-03, engine v403: two functions ADDED to `src/ln/channelmanager.rs` — `lij_incomplete_mpp`, which reads the payments held as parts that do not yet add up to their total, and `lij_fail_incomplete_mpp`, which returns one such payment to its sender by the steps of the library's own third-tick rule — and one new TEST file, `src/ln/lij_parts_return_tests.rs`, registered in `src/ln/mod.rs` (six tests); no existing line of the library is changed; see the last section below; before that, 2026-12-02, engine v402: TESTS ONLY — one new TEST file, `src/ln/lij_claim_same_pass_tests.rs`, and the lines that register it in `src/ln/mod.rs` (the wallet's event pass played in the order before v402 and in v402's: a payment claimed, a payment failed back, a payment over a channel just opened without confirmations — eight tests); no line of the library is changed; see that section below; before that, 2026-12-01, engine v401: TESTS ONLY — four tests appended to `src/ln/lij_close_into_tests.rs` (what the wallet lists after a move is given up; the library's rule for a channel that asks 1 confirmation and is on record above the library's newest block — three tests); no line of the library is changed; see that section below; before that, 2026-11-29, engine v399: the closing fee fixed before the close begins, `src/ln/channelmanager.rs` and `src/ln/channel.rs`, with the TEST file `src/ln/lij_fixed_close_fee_tests.rs` — see that section below; before that, 2026-11-28, engine v397: one more READ-ONLY mark on a channel as listed, `ChannelDetails::lij_shutdown_script_set` — `src/ln/channel.rs`, `src/ln/channel_state.rs`, and one line in each of the two test/bench constructors of `src/routing/router.rs` — and one new TEST file, `src/ln/lij_close_into_tests.rs`, registered in `src/ln/mod.rs`; no line that signs, sends, routes or closes is changed; see that section below; before that, 2026-11-27, engine v395: one new TEST file, `src/ln/lij_close_script_tests.rs`, and the lines that register it in `src/ln/mod.rs` — no line of the library is changed; see that section below; before that, 2026-11-26, engine v394: one new TEST file, `src/ln/lij_move_tests.rs`, and the lines that register it in `src/ln/mod.rs` — no line of the library is changed; see that section below; before that, the same day, engine v393: one read-only accessor, `lij_holder_csv()`, in `chain/channelmonitor.rs` — see (9) there, 8 lines; before that refreshed 2026-11-18, engine v376: the hunk LIJ PATCH v376 in `chain/channelmonitor.rs`, its test file and the one line that registers it — see `src/chain/channelmonitor.rs` (8) and `src/ln/lij_own_send_tests.rs` below; before that refreshed 2026-11-17, engine v375, the move from 0.2.6 to 0.2.7; the previous refresh 2026-10-15 at v347 lacked v360's `LijHtlcLeg` / `lij_htlc_legs` hunks — 88 lines)

The engine (`lij/lij-core`, `lij/lij-wasm`) builds against `lij/patches/lightning`, a copy of the `lightning` crate at 0.2.7 with local changes (`lij/Cargo.toml`: `lightning = { path = "patches/lightning" }`). This document is the complete diff, hunk by hunk, with the purpose of each. It supersedes the 0.0.123 edition of this file (engine ≤ v240); the engine moved to 0.2.6 at v241 (2026-09-12) and to 0.2.7 at v375 (2026-11-17: the same hunks, applied to the 0.2.7 source unchanged — no hunk rejected, the sorted change lines identical), and every hunk below is the re-port of a 0.0.123 hunk except one, the re-exposed `force_close_without_broadcasting_txn` (removed upstream in 0.1). To reproduce the diff yourself:

```
curl -sLO https://static.crates.io/crates/lightning/lightning-0.2.7.crate
sha256sum lightning-0.2.7.crate     # 982ffb82e8362ea95e03a5de8a6004bceb7a577fc1f07d5b02cfc3fc7c930a90
tar xzf lightning-0.2.7.crate
diff -ru lightning-0.2.7/src lij/patches/lightning/src
diff -u  lightning-0.2.7/Cargo.toml lij/patches/lightning/Cargo.toml
```

## Summary

| file | added | removed |
|---|---:|---:|
| `src/blinded_path/message.rs` (v409: a route for an onion message that ends at another node, in the standard form; v412: the path key such a route's message arrives with) | 88 | 0 |
| `src/chain/chaininterface.rs` | 12 | 0 |
| `src/chain/channelmonitor.rs` | 232 | 0 |
| `src/ln/channel.rs` | 44 | 4 |
| `src/ln/channel_state.rs` | 17 | 0 |
| `src/ln/channelmanager.rs` (v403 adds two functions: 59 lines; v409 one: 20; v412 four functions and ONE CHANGED ARM of the receiving code: 78) | 212 | 6 |
| `src/ln/lij_async_tests.rs` (new file, tests only — v412) | 331 | 0 |
| `src/ln/lij_claim_same_pass_tests.rs` (new file, tests only — v402) | 321 | 0 |
| `src/ln/lij_parts_return_tests.rs` (new file, tests only — v403) | 316 | 0 |
| `src/ln/lij_close_into_tests.rs` (new file, tests only — v397; v401 appends four tests) | 465 | 0 |
| `src/ln/lij_fixed_close_fee_tests.rs` (new file, tests only — v399) | 254 | 0 |
| `src/ln/lij_close_script_tests.rs` (new file, tests only — v395; v397 adds the mark's check) | 189 | 0 |
| `src/ln/lij_move_tests.rs` (new file, tests only — v394) | 227 | 0 |
| `src/ln/lij_offer_jit_tests.rs` (new file, tests only — v411) | 265 | 0 |
| `src/ln/lij_offer_pay_tests.rs` (new file, tests only — v407) | 489 | 0 |
| `src/ln/lij_offer_stock_tests.rs` (new file, tests only — v409) | 285 | 0 |
| `src/ln/lij_own_send_tests.rs` (new file, tests only — v376) | 207 | 0 |
| `src/ln/mod.rs` (v376, v394, v395, v397, v399, v402, v403, v407, v409, v411 and v412: registers the eleven test files under `cfg(test)`) | 46 | 0 |
| `src/ln/outbound_payment.rs` (v412 adds two functions: 63 lines) | 65 | 2 |
| `src/ln/peer_handler.rs` | 1 | 1 |
| `src/offers/flow.rs` (v409 adds one function: 31 lines; v412 three functions and one field: 55) | 88 | 2 |
| `src/offers/invoice.rs` | 1 | 1 |
| `src/offers/invoice_request.rs` (v412 adds one function: 17 lines) | 21 | 4 |
| `src/offers/offer.rs` (v405) | 3 | 2 |
| `src/offers/refund.rs` (v405 adds one hunk: 3 and 2) | 8 | 7 |
| `src/offers/static_invoice.rs` (v412 adds one function: 25 lines; v413 one: 8) | 33 | 0 |
| `src/onion_message/dns_resolution.rs` | 1 | 1 |
| `src/routing/gossip.rs` | 10 | 10 |
| `src/routing/router.rs` | 3 | 1 |
| `src/util/sweep.rs` | 11 | 0 |
| `src/util/time.rs` | 50 | 1 |
| `Cargo.toml` | 4 | 0 |
| **total, 32 files** | **4299** | **42** |

Two kinds of change. (a) **Behavioural** — five files: `chain/chaininterface.rs`, `chain/channelmonitor.rs`, `ln/channel.rs`, `ln/channelmanager.rs`, `util/sweep.rs`; plus one **read-only field** (engine v269, 2026-09-21): `ln/channel_state.rs` adds `ChannelDetails::lij_value_to_self_msat`, LDK's own `value_to_self_msat` carried out unchanged (TLV 49, odd, default 0), and `routing/router.rs` sets it to 0 in two test/bench constructors. Each is read-only or narrows LDK's behaviour toward not broadcasting; none touches signing, key derivation, routing or gossip. One of them, since engine v376, is about HTLC handling: `chain/channelmonitor.rs` (8) changes WHEN the wallet goes on-chain over an HTLC it sent itself (3 blocks past its expiry → 4,032) — it delays a broadcast and adds none; the two v376 files under `ln/` are tests and compile into no build of the engine. Since engine v403 a second is: `ln/channelmanager.rs` gains two functions about a payment in parts of which only a part has arrived — one reads the list of them, the other returns one such payment to its sender by the steps of the library's own third-tick rule. It returns HTLCs the library would itself return at its third timer tick; it adds no way to claim or to keep anything, and the library's own rule is untouched. Since engines v409 and v412 the same file and five files under `blinded_path/` and `offers/` gain functions for BOLT 12 (the wallet's own offer, its static invoice, a payment sent on a static invoice): each is ADDED beside the library's own code and called by the engine alone. And since engine v412 ONE EXISTING ARM OF THE RECEIVING CODE in `ln/channelmanager.rs` is changed — the only place where a line of the library's payment handling behaves differently: an async payment whose invoice request the library's own check refuses is still taken when the offer it names carries one of the signing keys the wallet has told the library are its own. With no key told, the arm is the library's own. The last section has the whole of it. Eleven files under `ln/` are tests and compile into no build of the engine. (b) **Wall-clock substitutions** — `SystemTime` / `Instant` do not exist on `wasm32-unknown-unknown`, so every wall-clock call in the crate goes through `util/time.rs` (`lij_now`, `lij_since_epoch`, a browser-clock `Instant`), which reads `js_sys::Date` on wasm32 and the standard clock on every other target. Ten files carry only these substitutions; native builds are unchanged in behaviour. (The 0.0.123 edition had the same two kinds; 0.2.6 calls the clock in more places, which is why the file list grew.)

Files NOT touched, for the avoidance of doubt (identical to upstream byte for byte): `ln/onion_utils.rs`, `chain/chainmonitor.rs`, `chain/onchaintx.rs`, `chain/package.rs`, `sign/mod.rs`, `ln/msgs.rs`, `ln/features.rs`, and every file not listed in the table above.

Kept deliberately from the 0.0.123 engine (these are in `lij-core`, not in this crate, but a reviewer will look for them): the ChannelMonitor persistence keys are byte-identical to the 0.0.123 ones so restored state finds its monitors; the KeysManager's remote-key derivation stays the pre-0.1 form (LiJ pins `to_remote` to the wallet's own m/84 key itself); inbound splices are rejected at both `UserConfig` sites (`docs/ldk-0.2-splice-readiness.md` lists what must change before that is switched on).

## `src/chain/chaininterface.rs`

Adds `unbounded_sat_per_1000_weight`, an accessor that returns the fee estimator's own number for a target WITHOUT LDK's 253 sat/kW relay floor. Called from exactly one place (channel.rs below): the cooperative-close MINIMUM feerate, so the wallet accepts a sub-1-sat/vB close fee from its LSP instead of force-closing. Behavioural; identical in purpose to the 0.0.123 hunk.

```diff
@@ -209,6 +209,18 @@
 	pub fn bounded_sat_per_1000_weight(&self, confirmation_target: ConfirmationTarget) -> u32 {
 		cmp::max(self.0.get_est_sat_per_1000_weight(confirmation_target), FEERATE_FLOOR_SATS_PER_KW)
 	}
+
+	/// LiJ Option B (re-ported to 0.2.6): the underlying estimate WITHOUT the 253 sat/kW relay
+	/// floor. Used only for the cooperative-close MINIMUM feerate (ChannelCloseMinimum) in
+	/// `Channel::calculate_closing_fee_limits`. LiJ's FeeEstimator returns a deliberately
+	/// sub-relay value for that target so the wallet will ACCEPT a low coop-close fee from its
+	/// LSP (LND nodes routinely propose sub-1-sat/vB close fees). The normal `bounded_*` path
+	/// re-floored it and force-closed instead ("Unable to come to consensus about closing
+	/// feerate"). The close MAXIMUM keeps the floor via `bounded_*`; every other fee path is
+	/// untouched. The final fee paid is the negotiated value, not this floor.
+	pub fn unbounded_sat_per_1000_weight(&self, confirmation_target: ConfirmationTarget) -> u32 {
+		self.0.get_est_sat_per_1000_weight(confirmation_target)
+	}
 }
 
 #[cfg(test)]
```

## `src/chain/channelmonitor.rs`

Eight read-only additions and one hold, all behavioural, re-ported from 0.0.123 (the fifth added at v276, the sixth at v313, the seventh at v360, the eighth at v393 — see (6), (7) and (9) below), and since v376 one change to a rule (8): (1) `channel_keys_id()` — the 32-byte key id the registry channel record and the escape kit need to re-derive channel keys from the seed; (2) `lij_export_escape` + the private `lij_to_local_descriptor` — a signed copy of the latest holder commitment and its `to_local` descriptor for the offline escape kit (never broadcast by this code); (3) `lij_is_resolved_awaiting_archive()` — true when every balance is claimed and the funding spend has confirmed, so the wallet's archiver can retire the monitor; (5) `lij_latest_holder_commitment_txid()` — the txid of the latest holder commitment, read without building or signing anything, so the wallet can fingerprint its Black start kit every tick and re-push it only when a channel's state moved (engine v276); (4) the `lij_coop_hold` module and its one check at monitor load — LDK's rule is "a monitor without a manager channel broadcasts the holder commitment"; a cooperative close this wallet signed and that is still unconfirmed at the next boot must not be turned into a force close, so the wallet marks those funding txids before the manager is read and the broadcast is held; (6) `lij_commitment_obscure_factor()` — the channel's BOLT 3 commitment-number obscure factor, read only; the Black start kit's merge across copies of the wallet (engine v313) uses it to order another copy's kit entry against this copy's state, so a revoked CLOSE never replaces a newer one in the kit; (7) `LijHtlcLeg` and `lij_htlc_legs()` (engine v360, Black start — the in-flight payment collect), with its private twin on `ChannelMonitorImpl` — for each signed HTLC transaction `lij_export_escape` returns, which HTLC it belongs to and a `DelayedPaymentOutput` descriptor for its one output, so the wallet pre-signs a collect of it for the kit as it does for `to_local`; matched by the HTLC transaction's input, never by position; nothing is queued, signed or changed; (8) **LIJ PATCH v376** (engine v376, 2026-11-18, DP "Go" — `docs/design/htlc/offline-sender-r1.md` §4 B and `-r2.md`), the one change here to a rule LDK acts on: in `should_broadcast_holder_commitment_txn`, an outbound HTLC whose source is `HTLCSource::OutboundRoute` — a payment this node sent itself — is given the grace upstream already gives an async payment (`ASYNC_PAYMENT_GRACE_PERIOD_BLOCKS`, 4,032 blocks) before the node closes the channel on-chain over it, where upstream closes 3 blocks past the HTLC's expiry (`LATENCY_GRACE_PERIOD_BLOCKS`). Upstream's own comment gives the reason for that close as claiming the corresponding inbound HTLC on another channel; a LiJ wallet never forwards, so no HTLC it sends has one. A forwarded HTLC (`HTLCSource::PreviousHopData`) keeps the 3-block rule; the third line of the test (an inbound HTLC this node holds the preimage for) is untouched; no stored field changes. Its tests are `src/ln/lij_own_send_tests.rs` (below). **Fourteen of upstream's own tests assert the 3-block close for a sender's own payment and fail by design with (8) in place** (each read at its failing line: the node expected to close is the node that sent the payment): `async_signer_tests::test_async_holder_signatures_keyed_anchors`, `…_no_anchors`, `…_p2a_anchor`; `chanmon_update_fail_tests::test_monitor_and_persister_update_fail`; `functional_tests::channel_monitor_network_test`, `htlc_claim_single_commitment_only_a`, `htlc_claim_single_commitment_only_b`, `test_concurrent_monitor_claim`, `test_manual_broadcast_skips_commitment_until_funding`, `test_update_err_monitor_lockdown`; `monitor_tests::test_revoked_counterparty_commitment_balances`, `test_yield_anchors_events`; `reorg_tests::test_retries_own_commitment_broadcast_after_reorg`, `test_set_outpoints_partial_claiming`. All fourteen pass on the same tree without the hunk (run 2026-11-18). They are left as upstream wrote them. (9) `lij_holder_csv()` (engine v393, 2026-11-26) — read only: it returns the stored number `on_holder_tx_csv`, the delay in blocks the counterparty set on this wallet's own `to_local` output (`to_self_delay`). The wallet shows it on a channel closed by force ("available N blocks after the close transaction is in a block"). Nothing is built, signed, queued or changed.

```diff
@@ -1058,6 +1058,29 @@
 	}
 }
 
+/// LiJ v360 (S66 2026-11-02, Black start — the in-flight payment collect): one payment in flight
+/// on the latest holder commitment, as the kit records it — which of the exported transactions
+/// is its HTLC transaction, what it is, and the descriptor the collect is pre-signed from.
+/// See [`ChannelMonitor::lij_htlc_legs`].
+#[cfg(any(test, feature = "_test_utils", feature = "unsafe_revoked_tx_signing"))]
+#[derive(Clone, Debug)]
+pub struct LijHtlcLeg {
+	/// Index into the transactions `lij_export_escape` returned (0 is the commitment itself).
+	pub tx_index: usize,
+	/// `true`: a payment going OUT — its transaction is the HTLC-timeout ("the return"), valid
+	/// from `cltv_expiry`. `false`: a payment coming IN whose preimage this wallet knows — its
+	/// transaction is the HTLC-success ("the claim"), valid at once.
+	pub offered: bool,
+	/// The HTLC's amount, in satoshis (its transaction's output carries this less the fee).
+	pub amount_sat: u64,
+	/// The block number from which a return is valid; carried for a claim too, unused there.
+	pub cltv_expiry: u32,
+	/// The payment's hash, so the kit can name the row.
+	pub payment_hash: PaymentHash,
+	/// A `DelayedPaymentOutput` at (the HTLC transaction's txid, 0).
+	pub descriptor: SpendableOutputDescriptor,
+}
+
 /// A ChannelMonitor handles chain events (blocks connected and disconnected) and generates
 /// on-chain transactions to ensure no loss of funds occurs.
 ///
@@ -2370,6 +2393,83 @@
 		);
 	}
 
+	/// LIJ PATCH (re-ported to 0.2.6): exposes the 32-byte `channel_keys_id` used to derive
+	/// this channel's signer, so the wallet can build registry records for seed-only recovery.
+	/// Additive, no behaviour change.
+	pub fn channel_keys_id(&self) -> [u8; 32] {
+		self.inner.lock().unwrap().channel_keys_id
+	}
+
+	/// LiJ v393 (read-only): the delay on THIS wallet's own `to_local` output when its own commitment
+	/// transaction closes the channel — the number of blocks the counterparty set (`to_self_delay`).
+	/// For the wallet's words "available N blocks after the close transaction is in a block".
+	/// Additive, no behaviour change.
+	pub fn lij_holder_csv(&self) -> u16 {
+		self.inner.lock().unwrap().on_holder_tx_csv
+	}
+
+	/// LiJ (escape kit, re-ported to 0.2.6; read-only): a signed copy of the latest holder
+	/// commitment transaction(s) plus a manually assembled
+	/// [`SpendableOutputDescriptor::DelayedPaymentOutput`] for our `to_local` output when it
+	/// exists on the commitment. Nothing is queued for broadcast and no lockdown flag is set —
+	/// export only. The descriptor is assembled here because
+	/// `broadcasted_holder_revokable_script` is `None` until a holder commitment is SEEN
+	/// on-chain, which is exactly the pre-broadcast situation the escape kit exists for.
+	/// Returns (transactions, to_local descriptor, to_self_delay).
+	#[cfg(any(test, feature = "_test_utils", feature = "unsafe_revoked_tx_signing"))]
+	pub fn lij_export_escape<L: Deref>(&self, logger: &L)
+	 -> (Vec<Transaction>, Option<SpendableOutputDescriptor>, u16)
+	where L::Target: Logger {
+		let mut inner = self.inner.lock().unwrap();
+		let logger = WithChannelMonitor::from_impl(logger, &*inner, None);
+		let txs = inner.unsafe_get_latest_holder_commitment_txn(&logger);
+		let to_local = inner.lij_to_local_descriptor(&txs);
+		(txs, to_local, inner.on_holder_tx_csv)
+	}
+
+	/// LiJ v360 (S66 2026-11-02, Black start — the in-flight payment collect; read-only): for each
+	/// fully signed HTLC transaction `lij_export_escape` returned (its `txs[1..]`), which HTLC it
+	/// belongs to and a hand-assembled [`SpendableOutputDescriptor::DelayedPaymentOutput`] for its
+	/// single output — the same shape `lij_to_local_descriptor` builds for `to_local`, because
+	/// BOLT 3 gives the HTLC-timeout and HTLC-success outputs that very script
+	/// (`chan_utils::build_htlc_output` → `get_revokeable_redeemscript(..).to_p2wsh()`), and the
+	/// signed transaction's txid is fixed before broadcast. The wallet pre-signs a collect of it
+	/// for the kit exactly as it pre-signs the `to_local` collect. Matched by the HTLC
+	/// transaction's input (the commitment txid and the HTLC's output index), never by position;
+	/// a transaction whose output script is not the expected one is skipped with a warning — never
+	/// a wrong collect. Nothing is queued, signed or changed here.
+	#[cfg(any(test, feature = "_test_utils", feature = "unsafe_revoked_tx_signing"))]
+	pub fn lij_htlc_legs<L: Deref>(&self, txs: &[Transaction], logger: &L) -> Vec<LijHtlcLeg>
+	where L::Target: Logger {
+		let inner = self.inner.lock().unwrap();
+		let logger = WithChannelMonitor::from_impl(logger, &*inner, None);
+		inner.lij_htlc_legs(txs, &logger)
+	}
+
+	/// LiJ v276 (Black Start, read-only): the txid of the latest holder commitment — what the
+	/// escape kit would export — without building or signing anything. The wallet fingerprints
+	/// its kit with this every tick and re-pushes only when a channel's state moved.
+	pub fn lij_latest_holder_commitment_txid(&self) -> Txid {
+		let inner = self.inner.lock().unwrap();
+		inner.funding.current_holder_commitment_tx.trust().txid()
+	}
+
+	/// LiJ v313 (Black start kit across copies, read-only): the factor that obscures this channel's commitment numbers
+	/// in its commitment transactions (BOLT 3). With it the wallet orders a kit entry made by another copy of itself
+	/// against its own state — a revoked CLOSE never replaces a newer one in the kit.
+	pub fn lij_commitment_obscure_factor(&self) -> u64 {
+		self.inner.lock().unwrap().commitment_transaction_number_obscure_factor
+	}
+
+	/// LiJ v223 (re-ported to 0.2.6): true when every balance is claimed AND the funding spend
+	/// was seen — the monitor is only waiting out the archive threshold. Read-only twin of
+	/// `is_fully_resolved` with no height latch and no threshold test; the spend walker uses it
+	/// to drop settled monitors from its all-must-answer chain pass.
+	pub fn lij_is_resolved_awaiting_archive(&self) -> bool {
+		if !self.get_claimable_balances().is_empty() { return false; }
+		self.inner.lock().unwrap().funding_spend_seen
+	}
+
 	/// Unsafe test-only version of `broadcast_latest_holder_commitment_txn` used by our test framework
 	/// to bypass HolderCommitmentTransaction state update lockdown after signature and generate
 	/// revoked commitment transaction.
@@ -4345,6 +4445,18 @@
 							log_trace!(logger, "Avoiding commitment broadcast, already detected confirmed spend onchain");
 							continue;
 						}
+						// LiJ (S45, re-ported to 0.2.6): a cooperative close this wallet signed may still be
+						// waiting in the mempool when the ChannelManager is re-read at boot. The startup rule
+						// queues this update for every monitor whose channel is gone from the manager, and
+						// the check above stands down only on a CONFIRMED spend — so a plain app restart
+						// broadcast the holder commitment over a pending cooperative close (2026-09-03,
+						// REMOTE_FORCE_CLOSE at 965353). The wallet registers such channels in
+						// `lij_coop_hold` before the manager read; hold the commitment for them. The wallet
+						// owns the ceiling and the fallback.
+						if lij_coop_hold::contains(&self.funding.funding_txid()) {
+							log_info!(logger, "LiJ: holding the holder-commitment broadcast for channel {} - a cooperative close this wallet signed is still pending", &self.channel_id());
+							continue;
+						}
 						self.queue_latest_holder_commitment_txn_for_broadcast(broadcaster, &bounded_fee_estimator, logger, true);
 					} else if !self.holder_tx_signed {
 						log_error!(logger, "WARNING: You have a potentially-unsafe holder commitment transaction available to broadcast");
@@ -5326,6 +5438,82 @@
 	#[cfg(any(test, feature = "_test_utils", feature = "unsafe_revoked_tx_signing"))]
 	/// Note that this includes possibly-locktimed-in-the-future transactions!
 	#[rustfmt::skip]
+	/// LiJ escape-kit helper (re-ported to 0.2.6): the `to_local` descriptor for the holder
+	/// commitment in `txs[0]`, assembled from exactly the fields `get_broadcasted_holder_claims`
+	/// uses to build `broadcasted_holder_revokable_script`. Read-only.
+	fn lij_to_local_descriptor(&self, txs: &[Transaction]) -> Option<SpendableOutputDescriptor> {
+		let commitment = txs.first()?;
+		let holder_tx = &self.funding.current_holder_commitment_tx;
+		let trusted = holder_tx.trust();
+		let keys = trusted.keys();
+		let redeem_script = chan_utils::get_revokeable_redeemscript(
+			&keys.revocation_key, self.on_holder_tx_csv, &keys.broadcaster_delayed_payment_key,
+		);
+		let to_local_spk = redeem_script.to_p2wsh();
+		let txid = commitment.compute_txid();
+		for (i, outp) in commitment.output.iter().enumerate() {
+			if outp.script_pubkey == to_local_spk {
+				return Some(SpendableOutputDescriptor::DelayedPaymentOutput(DelayedPaymentOutputDescriptor {
+					outpoint: OutPoint { txid, index: i as u16 },
+					per_commitment_point: holder_tx.per_commitment_point(),
+					to_self_delay: self.on_holder_tx_csv,
+					output: outp.clone(),
+					revocation_pubkey: keys.revocation_key.clone(),
+					channel_keys_id: self.channel_keys_id,
+					channel_value_satoshis: self.funding.channel_parameters.channel_value_satoshis,
+					channel_transaction_parameters: Some(self.funding.channel_parameters.clone()),
+				}));
+			}
+		}
+		None
+	}
+
+	/// LiJ v360 (the in-flight payment collect): see `ChannelMonitor::lij_htlc_legs`.
+	fn lij_htlc_legs<L: Deref>(&self, txs: &[Transaction], logger: &WithContext<L>) -> Vec<LijHtlcLeg>
+	where L::Target: Logger {
+		let holder_tx = &self.funding.current_holder_commitment_tx;
+		let trusted = holder_tx.trust();
+		let keys = trusted.keys();
+		let commitment_txid = trusted.txid();
+		let redeem_script = chan_utils::get_revokeable_redeemscript(
+			&keys.revocation_key, self.on_holder_tx_csv, &keys.broadcaster_delayed_payment_key,
+		);
+		let expected_spk = redeem_script.to_p2wsh();
+		let mut legs = Vec::new();
+		for (tx_index, tx) in txs.iter().enumerate().skip(1) {
+			let input = match tx.input.first() { Some(i) => i, None => continue };
+			if input.previous_output.txid != commitment_txid { continue; }
+			let htlc = match holder_tx.nondust_htlcs().iter()
+				.find(|h| h.transaction_output_index == Some(input.previous_output.vout)) {
+				Some(h) => h,
+				None => continue,
+			};
+			let output = match tx.output.first() { Some(o) => o, None => continue };
+			if tx.output.len() != 1 || output.script_pubkey != expected_spk {
+				log_warn!(logger, "LiJ in-flight collect: HTLC transaction {} has an unexpected output — leg skipped", tx.compute_txid());
+				continue;
+			}
+			legs.push(LijHtlcLeg {
+				tx_index,
+				offered: htlc.offered,
+				amount_sat: htlc.amount_msat / 1000,
+				cltv_expiry: htlc.cltv_expiry,
+				payment_hash: htlc.payment_hash,
+				descriptor: SpendableOutputDescriptor::DelayedPaymentOutput(DelayedPaymentOutputDescriptor {
+					outpoint: OutPoint { txid: tx.compute_txid(), index: 0 },
+					per_commitment_point: holder_tx.per_commitment_point(),
+					to_self_delay: self.on_holder_tx_csv,
+					output: output.clone(),
+					revocation_pubkey: keys.revocation_key.clone(),
+					channel_keys_id: self.channel_keys_id,
+					channel_value_satoshis: self.funding.channel_parameters.channel_value_satoshis,
+					channel_transaction_parameters: Some(self.funding.channel_parameters.clone()),
+				}),
+			});
+		}
+		legs
+	}
+
 	fn unsafe_get_latest_holder_commitment_txn<L: Deref>(
 		&mut self, logger: &WithContext<L>
 	) -> Vec<Transaction> where L::Target: Logger {
@@ -6157,6 +6345,21 @@
 							..
 						}
 					);
+					// ── LIJ PATCH v376 (S70, DP 2026-11-18 "Go"; docs/design/htlc/offline-sender-r1.md §4 B) ──
+					// A payment this node sent itself (`HTLCSource::OutboundRoute`) has no inbound HTLC
+					// on another channel to protect by going on-chain — the reason given above for
+					// closing over an expired outbound HTLC. A LiJ wallet never forwards, so that is
+					// every HTLC it sends. Each such HTLC gets the grace upstream gives an async
+					// payment: a wallet that was offline while its provider failed (or settled) the
+					// HTLC lets the reconnect deliver that answer instead of closing the channel.
+					// A forwarded HTLC (`HTLCSource::PreviousHopData`) keeps the
+					// `LATENCY_GRACE_PERIOD_BLOCKS` rule, and so does the inbound-with-preimage rule
+					// in the third line of the test below.
+					let async_payment = async_payment || (htlc_outbound && matches!(
+						source.as_deref().expect("Every outbound HTLC should have a corresponding source"),
+						HTLCSource::OutboundRoute { .. }
+					));
+					// ── END LIJ PATCH v376 ──
 					if ( htlc_outbound && htlc.cltv_expiry + LATENCY_GRACE_PERIOD_BLOCKS <= height && !async_payment) ||
 					   ( htlc_outbound && htlc.cltv_expiry + ASYNC_PAYMENT_GRACE_PERIOD_BLOCKS <= height && async_payment) ||
 					   (!htlc_outbound && htlc.cltv_expiry <= height + CLTV_CLAIM_BUFFER && self.payment_preimages.contains_key(&htlc.payment_hash)) {
@@ -7471,3 +7674,32 @@
 	}
 	// Further testing is done in the ChannelManager integration tests.
 }
+
+/// LiJ (S45, re-ported to 0.2.6): the cooperative-close hold. See the note at the
+/// `ChannelForceClosed { should_broadcast: true }` handler in `ChannelMonitorImpl::update_monitor`.
+/// The wallet inserts the funding txid of every cooperative close it signed and broadcast that
+/// has not yet confirmed, BEFORE the ChannelManager is re-read at boot; the handler then holds
+/// the holder-commitment broadcast for those channels instead of double-spending the pending
+/// cooperative transaction. Additive; the wallet removes entries as closes confirm or when it
+/// falls back to the commitment itself.
+pub mod lij_coop_hold {
+	use bitcoin::Txid;
+	use std::collections::HashSet;
+	use std::sync::Mutex;
+
+	static HOLD: Mutex<Option<HashSet<Txid>>> = Mutex::new(None);
+
+	/// Register a funding txid whose cooperative close is pending.
+	pub fn insert(funding_txid: &Txid) {
+		let mut g = HOLD.lock().unwrap();
+		g.get_or_insert_with(HashSet::new).insert(*funding_txid);
+	}
+	/// Release a hold (the cooperative close confirmed, or the wallet fell back).
+	pub fn remove(funding_txid: &Txid) {
+		if let Some(set) = HOLD.lock().unwrap().as_mut() { set.remove(funding_txid); }
+	}
+	/// Is a hold registered for this funding txid?
+	pub fn contains(funding_txid: &Txid) -> bool {
+		HOLD.lock().unwrap().as_ref().map(|s| s.contains(funding_txid)).unwrap_or(false)
+	}
+}
```

## `src/ln/lij_own_send_tests.rs` and `src/ln/mod.rs` (engine v376 — tests only)

A new file, compiled only under `cfg(test)`: the five tests of `chain/channelmonitor.rs` (8), written with upstream's own test tools (`functional_test_utils`), node 0 as the wallet and node 1 as its provider. `lij_own_send_past_expiry_takes_the_late_fail` and its dust twin: the provider fails the payment back while the wallet is away; the wallet's chain goes 3 and then 1,003 blocks past the expiry and it closes nothing; the reconnect delivers the fail, the payment reads as failed, the channel stays open and carries the next payment. `lij_own_send_past_expiry_takes_the_late_settle`: the same with a settle — the payment reads as sent. `lij_own_send_closes_when_the_grace_has_run`: the provider never answers — nothing one block short of expiry + 4,032, the on-chain close (`HTLCsTimedOut`) at it. `lij_forwarded_htlc_keeps_the_three_block_rule`: a node that forwards still closes 3 blocks past the expiry. RUN 2026-11-18 on a copy of this tree outside the repo: with (8) 5 of 5 pass; with the hunk taken out 4 fail (the wallet has already broadcast at expiry + 3) and the forward test passes. `src/ln/mod.rs` gains the registration:

```diff
@@ -89,6 +89,10 @@
 #[cfg(test)]
 #[allow(unused_mut)]
 mod monitor_tests;
+// LiJ (engine v376): the tests of LIJ PATCH v376 in chain/channelmonitor.rs — own sends wait 4,032 blocks
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_own_send_tests;
 #[cfg(test)]
 #[allow(unused_mut)]
 mod offers_tests;
```

The test file in full (all of it is new):

```rust
// LiJ (engine v376, S70 — DP 2026-11-18 "Go"; docs/design/htlc/offline-sender-r1.md §4 B and r2).
//
// Tests for the LIJ PATCH v376 in `chain/channelmonitor.rs`
// (`ChannelMonitorImpl::should_broadcast_holder_commitment_txn`): a payment this node sent itself
// (`HTLCSource::OutboundRoute`) gets the grace upstream gives an async payment — 4,032 blocks —
// before the node closes the channel on-chain over it. Upstream closes 3 blocks past the HTLC's
// expiry (`LATENCY_GRACE_PERIOD_BLOCKS`).
//
// In these tests node 0 is the wallet and node 1 is its provider.
//
// Without the patch `lij_own_send_past_expiry_takes_the_late_fail`,
// `lij_own_dust_send_past_expiry_takes_the_late_fail` and
// `lij_own_send_past_expiry_takes_the_late_settle` fail (the wallet has closed the channel before
// the reconnect), and `lij_own_send_closes_when_the_grace_has_run` fails (the close comes 4,029
// blocks sooner). `lij_forwarded_htlc_keeps_the_three_block_rule` passes with and without it.

use crate::chain::channelmonitor::LATENCY_GRACE_PERIOD_BLOCKS;
use crate::events::{ClosureReason, HTLCHandlingFailureType};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ErrorAction, MessageSendEvent};
use crate::types::payment::PaymentHash;

/// The grace the patch gives a payment this node sent: upstream's
/// `ASYNC_PAYMENT_GRACE_PERIOD_BLOCKS`, which is private to the function it is used in.
const LIJ_OWN_SEND_GRACE_BLOCKS: u32 = 4032;

/// The expiry block of the HTLC `node` sent for `payment_hash`, read from its own channel.
fn sent_htlc_expiry(node: &Node, payment_hash: PaymentHash) -> u32 {
	node.node
		.list_channels()
		.iter()
		.flat_map(|c| c.pending_outbound_htlcs.clone())
		.find(|htlc| htlc.payment_hash == payment_hash)
		.expect("the HTLC is on a channel")
		.cltv_expiry
}

/// Nothing was broadcast, nothing was closed, nothing is waiting to be sent or stored.
fn assert_quiet(node: &Node) {
	assert!(node.tx_broadcaster.txn_broadcast().is_empty());
	assert!(node.node.get_and_clear_pending_events().is_empty());
	assert!(node.node.get_and_clear_pending_msg_events().is_empty());
	check_added_monitors(node, 0);
}

fn do_own_send_past_expiry_takes_the_late_fail(dust: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();
	create_announced_chan_between_nodes(&nodes, 0, 1);

	// The wallet sends; the provider holds the payment.
	let amt_msat = if dust { 50_000 } else { 3_000_000 };
	let (_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], amt_msat);
	let expiry = sent_htlc_expiry(&nodes[0], payment_hash);

	// The wallet goes offline. The provider fails the payment back while it is away: the fail
	// cannot leave the provider until the wallet is there to sign.
	nodes[0].node.peer_disconnected(node_b_id);
	nodes[1].node.peer_disconnected(node_a_id);
	nodes[1].node.fail_htlc_backwards(&payment_hash);
	expect_and_process_pending_htlcs_and_htlc_handling_failed(
		&nodes[1],
		&[HTLCHandlingFailureType::Receive { payment_hash }],
	);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	check_added_monitors(&nodes[1], 0);

	// The wallet's chain reaches 3 blocks past the expiry — where upstream closes — and then goes
	// 1,000 blocks further. It closes nothing.
	connect_blocks(&nodes[0], expiry + LATENCY_GRACE_PERIOD_BLOCKS - nodes[0].best_block_info().1);
	assert_eq!(nodes[0].best_block_info().1, expiry + LATENCY_GRACE_PERIOD_BLOCKS);
	assert_quiet(&nodes[0]);
	connect_blocks(&nodes[0], 1000);
	assert_quiet(&nodes[0]);

	// The provider sees the same chain and closes nothing either: it has nothing to claim.
	connect_blocks(&nodes[1], nodes[0].best_block_info().1 - nodes[1].best_block_info().1);
	assert_quiet(&nodes[1]);

	// The wallet reconnects. The provider's fail is delivered, the payment reads as failed, the
	// HTLC is gone and the channel is open.
	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.pending_cell_htlc_fails.0 = 1;
	reconnect_nodes(reconnect_args);
	expect_payment_failed!(nodes[0], payment_hash, true);
	assert_eq!(nodes[0].node.list_channels().len(), 1);
	assert!(nodes[0].node.list_channels()[0].pending_outbound_htlcs.is_empty());
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
	assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty());

	// ... and the same channel carries the next payment.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

#[test]
fn lij_own_send_past_expiry_takes_the_late_fail() {
	do_own_send_past_expiry_takes_the_late_fail(false);
}

#[test]
fn lij_own_dust_send_past_expiry_takes_the_late_fail() {
	// Upstream counts an HTLC below the dust limit in the same rule (its own comment in
	// `should_broadcast_holder_commitment_txn`), so the patch must cover it too.
	do_own_send_past_expiry_takes_the_late_fail(true);
}

#[test]
fn lij_own_send_past_expiry_takes_the_late_settle() {
	// The provider has the preimage while the wallet is away. (A real provider collects on-chain
	// before the expiry if the wallet stays away — that rule is the provider's and is not changed;
	// here the provider's own chain is held back so that only the wallet's rule is in play.) The
	// wallet returns 3 blocks and more past the expiry: it does not close, and the reconnect
	// delivers the settle — the payment reads as sent.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();
	create_announced_chan_between_nodes(&nodes, 0, 1);

	let (preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 3_000_000);
	let expiry = sent_htlc_expiry(&nodes[0], payment_hash);

	nodes[0].node.peer_disconnected(node_b_id);
	nodes[1].node.peer_disconnected(node_a_id);
	nodes[1].node.claim_funds(preimage);
	check_added_monitors(&nodes[1], 1);
	expect_payment_claimed!(nodes[1], payment_hash, 3_000_000);
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	connect_blocks(&nodes[0], expiry + LATENCY_GRACE_PERIOD_BLOCKS + 500 - nodes[0].best_block_info().1);
	assert_quiet(&nodes[0]);

	let mut reconnect_args = ReconnectArgs::new(&nodes[0], &nodes[1]);
	reconnect_args.pending_cell_htlc_claims.0 = 1;
	reconnect_nodes(reconnect_args);
	expect_payment_sent(&nodes[0], preimage, None, true, true);
	assert_eq!(nodes[0].node.list_channels().len(), 1);
	assert!(nodes[0].node.list_channels()[0].pending_outbound_htlcs.is_empty());
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
}

#[test]
fn lij_own_send_closes_when_the_grace_has_run() {
	// The provider never answers. One block short of the grace the wallet has closed nothing; at
	// the grace it closes the channel on-chain over the payment, as upstream does at 3 blocks.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	create_announced_chan_between_nodes(&nodes, 0, 1);

	let (_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1]], 3_000_000);
	let expiry = sent_htlc_expiry(&nodes[0], payment_hash);

	connect_blocks(&nodes[0], expiry + LIJ_OWN_SEND_GRACE_BLOCKS - 1 - nodes[0].best_block_info().1);
	assert_eq!(nodes[0].best_block_info().1, expiry + LIJ_OWN_SEND_GRACE_BLOCKS - 1);
	assert_quiet(&nodes[0]);

	connect_blocks(&nodes[0], 1);
	assert!(!nodes[0].tx_broadcaster.txn_broadcast().is_empty());
	let msg_events = nodes[0].node.get_and_clear_pending_msg_events();
	assert!(msg_events.iter().any(|ev| matches!(
		ev,
		MessageSendEvent::HandleError { action: ErrorAction::SendErrorMessage { .. }, .. }
			| MessageSendEvent::HandleError { action: ErrorAction::DisconnectPeer { .. }, .. }
	)));
	check_added_monitors(&nodes[0], 1);
	let reason = ClosureReason::HTLCsTimedOut { payment_hash: Some(payment_hash) };
	check_closed_event!(nodes[0], 1, reason, [node_b_id], 100000);
	assert!(nodes[0].node.list_channels().is_empty());
}

#[test]
fn lij_forwarded_htlc_keeps_the_three_block_rule() {
	// Node 1 forwards a payment from node 0 to node 2, and node 2 never answers. A forwarded HTLC
	// has an inbound HTLC behind it, so node 1 still closes its channel with node 2 on-chain 3
	// blocks past the HTLC's expiry — the patch does not reach it.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let node_c_id = nodes[2].node.get_our_node_id();
	create_announced_chan_between_nodes(&nodes, 0, 1);
	create_announced_chan_between_nodes(&nodes, 1, 2);

	let (_preimage, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1], &nodes[2]], 3_000_000);
	let expiry = sent_htlc_expiry(&nodes[1], payment_hash);

	connect_blocks(&nodes[1], expiry + LATENCY_GRACE_PERIOD_BLOCKS - 1 - nodes[1].best_block_info().1);
	assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty());
	assert_eq!(nodes[1].node.list_channels().len(), 2);

	connect_blocks(&nodes[1], 1);
	assert!(!nodes[1].tx_broadcaster.txn_broadcast().is_empty());
	check_closed_broadcast!(nodes[1], true);
	check_added_monitors(&nodes[1], 1);
	let reason = ClosureReason::HTLCsTimedOut { payment_hash: Some(payment_hash) };
	check_closed_event!(nodes[1], 1, reason, [node_c_id], 100000);
	assert_eq!(nodes[1].node.list_channels().len(), 1);
}
```

## `src/ln/lij_close_script_tests.rs` and `src/ln/mod.rs` (engine v395 — tests only)

A new file, compiled only under `cfg(test)`; NO line of the library is changed for it. From engine v395 the wallet opens and accepts channels with `commit_upfront_shutdown_pubkey = false` (lij-core `node.rs`, four places): no closing address is fixed in a channel at its opening, and LDK asks the signer for one when a cooperative close begins. The file shows, with the library's own test tools, what the engine now relies on. The test signer hands out the addresses a test lists, in order, and panics when asked for one no test listed, so "asked at the opening" and "asked at the close" cannot be mistaken:

- `lij_close_address_is_asked_for_at_the_close_wallet_starts` / `…_provider_starts` — a channel the provider opened: nothing is asked of the wallet's signer at the opening; the cooperative close pays the address handed out when the close begins, and that address is written into the wallet's record of the channel in exactly one write.
- `lij_close_address_of_a_channel_the_wallet_opened_is_asked_for_at_the_close` — the same for a channel the wallet opens (the open a pool pays for, and the open its own coins pay for).
- `lij_close_address_fixed_at_the_opening_stays` — a channel opened the old way (every channel open before v395): asked once, at the opening; the close pays that address and the signer is not asked again.
- `lij_close_by_force_does_not_ask_for_a_close_address` — the wallet's own commitment transaction published: its balance is the delayed output, and the signer is never asked for a close address.

Run on a copy of this crate outside the engine's workspace: `cargo test --features unsafe_revoked_tx_signing --lib lij_close` (5 passed, 2026-11-27). Shown able to fail the same day: with the test wallet made to fix its address at the opening again, the three tests that say "not at the opening" stop at the opening with "Unexpected get_shutdown_scriptpubkey". The engine's CI does not run this crate's tests; they are run by hand before a release that leans on them.

```diff
+// LIJ PATCH v395 (2026-11-27): the closing address of a cooperative close, asked of the signer when the close begins
+// (the wallet no longer fixes it at the opening). Tests only; no line of the library is changed for them.
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_close_script_tests;
```

## `src/ln/lij_move_tests.rs` and `src/ln/mod.rs` (engine v394 — tests only)

A new file, compiled only under `cfg(test)`; NO line of the library is changed for it. It answers one question of the balance transfer between providers (docs/design/balance-transfer/balance-transfer-r2.md, way 1 "pay across"): can ONE payment hash leave a wallet through its old provider and arrive at the same wallet through a new provider, over a channel the new provider has just opened? Written with upstream's own test tools (`functional_test_utils`): node 0 the wallet, node 1 the old provider, node 2 the new provider. `lij_move_whole_balance_out_through_the_old_provider_in_through_the_new`: the wallet sends everything its old channel can send (to the millisat of its limit), the payment arrives over the new zero-confirmation channel less the new provider's fee, the wallet takes it, and both the receive and the wallet's own send complete on the one release. `lij_move_not_taken_returns_in_full`: the wallet does not take it, and the whole amount is back in the old channel. The route is handed to LDK ready-made, as the engine's own sends are (the provider builds the route); LDK's router refuses a route to oneself and is not asked.

```diff
@@ -93,6 +93,11 @@ mod monitor_tests;
 #[cfg(test)]
 #[allow(unused_mut)]
 mod lij_own_send_tests;
+// LiJ (S73): the tests of the balance transfer between providers — one payment hash out through the old
+// provider and in through the new one. Tests only; no line of the library is changed for them.
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_move_tests;
 #[cfg(test)]
 #[allow(unused_mut)]
 mod offers_tests;
```

The test file in full (all of it is new):

```rust
// LiJ (S73, 2026-11-26 — DP: "Write Round 2 and the test file"; docs/design/balance-transfer/balance-transfer-r2.md).
//
// TESTS ONLY. No line of the library is changed by this file; it is compiled only under `cfg(test)`.
//
// The balance transfer between providers, the way called "pay across": a wallet moves everything it can send
// over Lightning from its old provider to a new provider.
//
//   1. the wallet holds a preimage and hands its hash to the new provider;
//   2. the new provider makes an invoice on that hash — it can pass the payment on or fail it, never take it;
//   3. the wallet pays that invoice from its channel with the old provider (wallet → old provider → new provider);
//   4. the new provider holds the payment, opens a channel to the wallet at zero confirmations and passes the
//      payment on over it, less its opening fee, ON THE SAME HASH;
//   5. the wallet releases the preimage on the new channel; with it the new provider collects from the old
//      provider, and the old provider from the wallet's old channel.
//
// So for a moment ONE payment hash is both a payment this wallet SENT (pending, through the old provider) and a
// payment this wallet is RECEIVING (through the new provider). Nothing in the library was known to forbid that;
// nothing had shown it works. These tests show it, written with upstream's own test tools.
//
// Node 0 is the wallet, node 1 the old provider, node 2 the new provider. Both of the wallet's channels are
// opened by the provider at zero confirmations, as a JIT channel is.
//
//   `lij_move_whole_balance_out_through_the_old_provider_in_through_the_new`
//       the move completes: the wallet's channel with the old provider can send nothing more, and the amount,
//       less the new provider's fee, is on the wallet's side of the new channel.
//   `lij_move_not_taken_returns_in_full`
//       the wallet does not release the preimage: the new provider's payment fails back, then the wallet's own
//       payment fails back, and the wallet's channel with the old provider holds exactly what it held before.

use crate::ln::channel_state::ChannelDetails;
use crate::ln::channelmanager::{PaymentId, RecentPaymentDetails, RecipientOnionFields};
use crate::ln::functional_test_utils::*;
use crate::routing::router::{PaymentParameters, Route, RouteParameters};
use crate::types::payment::{PaymentHash, PaymentPreimage};
use crate::util::config::UserConfig;

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;

/// The new provider's opening fee in these tests (100 sats, the fee LiJ-Node lists).
const OPENING_FEE_MSAT: u64 = 100_000;

/// The tests' settings for every node: one payment may fill a channel (LDK's own default stops a single
/// incoming payment at a tenth of the channel; the wallet and the providers do not run with that).
fn move_config() -> UserConfig {
	let mut cfg = test_default_channel_config();
	cfg.channel_handshake_config.max_inbound_htlc_value_in_flight_percent_of_channel = 100;
	cfg
}

/// The one channel `node` has with `peer`.
fn chan_with(node: &Node, peer: &PublicKey) -> ChannelDetails {
	let mut chans: Vec<ChannelDetails> =
		node.node.list_channels().into_iter().filter(|c| c.counterparty.node_id == *peer).collect();
	assert_eq!(chans.len(), 1, "exactly one channel with that peer");
	chans.pop().unwrap()
}

/// A route for `amt_msat` from `from` to `to`.
fn route_to(from: &Node, to: &Node, amt_msat: u64) -> Route {
	let payment_params = PaymentParameters::from_node_id(to.node.get_our_node_id(), TEST_FINAL_CLTV)
		.with_bolt11_features(to.node.bolt11_invoice_features())
		.unwrap();
	let route_params = RouteParameters::from_payment_params_and_value(payment_params, amt_msat);
	get_route(from, &route_params).unwrap()
}

fn do_move(wallet_takes_the_payment: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	// The wallet decides on every channel a peer opens to it, as the LiJ engine does.
	let mut wallet_cfg = move_config();
	wallet_cfg.manually_accept_inbound_channels = true;
	let node_chanmgrs = create_node_chanmgrs(
		3,
		&node_cfgs,
		&[Some(wallet_cfg), Some(move_config()), Some(move_config())],
	);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let old_id = nodes[1].node.get_our_node_id();
	let new_id = nodes[2].node.get_our_node_id();

	// The two providers share a public channel; the old provider can send over it.
	create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 15_000_000, 0);
	// The wallet's chain is brought level with theirs.
	let behind = nodes[1].best_block_info().1 - nodes[0].best_block_info().1;
	if behind > 0 {
		connect_blocks(&nodes[0], behind);
	}

	// The wallet's channel with its old provider: 1,000,000 sats, 900,000 of them the wallet's.
	open_zero_conf_channel_with_value(&nodes[1], &nodes[0], None, 1_000_000, 900_000_000);
	let old_before = chan_with(&nodes[0], &old_id);
	let limit = old_before.next_outbound_htlc_limit_msat;
	assert!(limit > 0);

	// THE AMOUNT: everything the wallet can send. The old provider's routing fee comes out of the same
	// channel, so the amount is the limit less that fee.
	let mut amt = limit - 10_000;
	for _ in 0..3 {
		amt = limit - route_to(&nodes[0], &nodes[2], amt).get_total_fees();
	}
	let route_out = route_to(&nodes[0], &nodes[2], amt);
	assert_eq!(route_out.paths.len(), 1);
	assert_eq!(route_out.paths[0].hops.len(), 2, "wallet -> old provider -> new provider");
	assert_eq!(route_out.paths[0].hops[0].pubkey, old_id);
	assert_eq!(route_out.paths[0].hops[1].pubkey, new_id);
	assert_eq!(route_out.get_total_amount() + route_out.get_total_fees(), limit);

	// The wallet holds the preimage and will take a payment on its hash...
	let preimage = PaymentPreimage([0x73; 32]);
	let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let wallet_secret =
		nodes[0].node.create_inbound_payment_for_hash(payment_hash, None, 7200, None).unwrap();
	// ...and the new provider holds an invoice on the same hash. It does not know the preimage.
	let new_secret =
		nodes[2].node.create_inbound_payment_for_hash(payment_hash, Some(amt), 7200, None).unwrap();

	// The wallet pays the new provider's invoice from its channel with the old provider.
	nodes[0]
		.node
		.send_payment_with_route(
			route_out,
			payment_hash,
			RecipientOnionFields::secret_only(new_secret),
			PaymentId(payment_hash.0),
		)
		.unwrap();
	check_added_monitors(&nodes[0], 1);
	pass_along_route(&nodes[0], &[&[&nodes[1], &nodes[2]]], amt, payment_hash, new_secret);
	// The new provider holds the payment now. The wallet's old channel can send nothing more.
	assert_eq!(chan_with(&nodes[0], &old_id).next_outbound_htlc_limit_msat, 0);

	// The new provider opens a channel to the wallet at zero confirmations, nothing on the wallet's side...
	open_zero_conf_channel_with_value(&nodes[2], &nodes[0], None, 1_200_000, 0);
	// ...and passes the payment on over it, less its opening fee, on the SAME hash.
	let delivered = amt - OPENING_FEE_MSAT;
	let route_in = route_to(&nodes[2], &nodes[0], delivered);
	assert_eq!(route_in.paths.len(), 1);
	assert_eq!(route_in.paths[0].hops.len(), 1, "new provider -> wallet, over the new channel");
	nodes[2]
		.node
		.send_payment_with_route(
			route_in,
			payment_hash,
			RecipientOnionFields::secret_only(wallet_secret),
			PaymentId([0x42; 32]),
		)
		.unwrap();
	check_added_monitors(&nodes[2], 1);
	// This helper fails the test unless the wallet reports the payment as one it can take.
	pass_along_route(&nodes[2], &[&[&nodes[0]]], delivered, payment_hash, wallet_secret);

	// THE STATE UNDER TEST: one hash, sent and being received, at the same wallet.
	let old_mid = chan_with(&nodes[0], &old_id);
	assert_eq!(old_mid.pending_outbound_htlcs.len(), 1);
	assert_eq!(old_mid.pending_outbound_htlcs[0].payment_hash, payment_hash);
	let new_mid = chan_with(&nodes[0], &new_id);
	assert_eq!(new_mid.pending_inbound_htlcs.len(), 1);
	assert_eq!(new_mid.pending_inbound_htlcs[0].payment_hash, payment_hash);
	assert_eq!(new_mid.pending_inbound_htlcs[0].amount_msat, delivered);
	assert!(nodes[0]
		.node
		.list_recent_payments()
		.iter()
		.any(|p| matches!(p, RecentPaymentDetails::Pending { payment_hash: h, .. } if *h == payment_hash)));

	if wallet_takes_the_payment {
		// The wallet releases the preimage on the new channel: the amount is the wallet's there.
		claim_payment_along_route(ClaimAlongRouteArgs::new(&nodes[2], &[&[&nodes[0]]], preimage));
		// With that preimage the new provider collects from the old provider, and the old provider from the
		// wallet's old channel. This helper fails the test unless the wallet reports its own payment as sent.
		claim_payment_along_route(ClaimAlongRouteArgs::new(
			&nodes[0],
			&[&[&nodes[1], &nodes[2]]],
			preimage,
		));

		// Everything the wallet could send has left the old channel: what is left is the reserve.
		let old_after = chan_with(&nodes[0], &old_id);
		assert!(old_after.pending_outbound_htlcs.is_empty());
		assert_eq!(old_after.next_outbound_htlc_limit_msat, 0);
		assert_eq!(old_after.outbound_capacity_msat, 0);
		// It is on the wallet's side of the new channel, less the new provider's fee.
		let new_after = chan_with(&nodes[0], &new_id);
		assert!(new_after.pending_inbound_htlcs.is_empty());
		let new_reserve_msat = new_after.unspendable_punishment_reserve.unwrap() * 1000;
		assert_eq!(new_after.outbound_capacity_msat, delivered - new_reserve_msat);
		// No payment of the wallet's is left waiting.
		assert!(nodes[0]
			.node
			.list_recent_payments()
			.iter()
			.all(|p| !matches!(p, RecentPaymentDetails::Pending { .. })));
	} else {
		// The wallet does not take the payment: the new provider's payment to it fails back...
		fail_payment_along_route(&nodes[2], &[&[&nodes[0]]], false, payment_hash);
		// ...the new provider lets go of the payment it held, and the wallet's own payment fails back.
		fail_payment_along_route(&nodes[0], &[&[&nodes[1], &nodes[2]]], false, payment_hash);

		// The wallet's old channel holds exactly what it held before.
		let old_after = chan_with(&nodes[0], &old_id);
		assert!(old_after.pending_outbound_htlcs.is_empty());
		assert_eq!(old_after.next_outbound_htlc_limit_msat, limit);
		assert_eq!(old_after.outbound_capacity_msat, old_before.outbound_capacity_msat);
		// Nothing is on the wallet's side of the new channel.
		let new_after = chan_with(&nodes[0], &new_id);
		assert!(new_after.pending_inbound_htlcs.is_empty());
		assert_eq!(new_after.outbound_capacity_msat, 0);
		assert!(nodes[0]
			.node
			.list_recent_payments()
			.iter()
			.all(|p| !matches!(p, RecentPaymentDetails::Pending { .. })));
	}
}

#[test]
fn lij_move_whole_balance_out_through_the_old_provider_in_through_the_new() {
	do_move(true);
}

#[test]
fn lij_move_not_taken_returns_in_full() {
	do_move(false);
}
```

## `src/ln/channel.rs`

Three hunks: `force_shutdown` consults `lij_no_broadcast` so a channel marked for the stale-state abandon is closed locally without queueing the holder commitment (a revoked commitment must never hit the chain; the counterparty's close pays the wallet's pinned m/84 address directly); the cooperative-close MINIMUM reads the un-floored estimate (the chaininterface.rs accessor); one wall-clock call goes through `lij_now()`.

```diff
@@ -5998,7 +5998,11 @@
 		// be delayed in being processed! See the docs for `ChannelManagerReadArgs` for more.
 		assert!(!matches!(self.channel_state, ChannelState::ShutdownComplete));
 
-		let broadcast = self.is_funding_broadcastable();
+		// LiJ (re-port of the 0.0.123 `force_close_without_broadcasting_txn`, removed upstream in
+		// 0.1): a channel registered in `lij_no_broadcast` is closed locally WITHOUT queueing the
+		// holder commitment — the stale-state recovery move (a revoked commitment must never be
+		// broadcast; the counterparty's close pays the wallet's pinned m/84 directly).
+		let broadcast = self.is_funding_broadcastable() && !crate::ln::channelmanager::lij_no_broadcast::contains(&self.channel_id());
 
 		// We go ahead and "free" any holding cell HTLCs or HTLCs we haven't yet committed to and
 		// return them to fail the payment.
@@ -10195,8 +10199,11 @@
 		// Propose a range from our current Background feerate to our Normal feerate plus our
 		// force_close_avoidance_max_fee_satoshis.
 		// If we fail to come to consensus, we'll have to force-close.
+		// LiJ Option B (re-ported to 0.2.6): read the close MINIMUM un-floored — see
+		// LowerBoundedFeeEstimator::unbounded_sat_per_1000_weight. The MAXIMUM below keeps
+		// the relay floor via `bounded_*`.
 		let mut proposed_feerate =
-			fee_estimator.bounded_sat_per_1000_weight(ConfirmationTarget::ChannelCloseMinimum);
+			fee_estimator.unbounded_sat_per_1000_weight(ConfirmationTarget::ChannelCloseMinimum);
 		// Use NonAnchorChannelFee because this should be an estimate for a channel close
 		// that we don't expect to need fee bumping
 		let normal_feerate =
@@ -15727,9 +15734,9 @@
 
 	#[cfg(feature = "std")]
 	let now = Some(
-		std::time::SystemTime::now()
+		crate::util::time::lij_now()
 			.duration_since(std::time::SystemTime::UNIX_EPOCH)
-			.expect("SystemTime::now() should come after SystemTime::UNIX_EPOCH"),
+			.expect("crate::util::time::lij_now() should come after SystemTime::UNIX_EPOCH"),
 	);
 
 	now
```

## `src/ln/channelmanager.rs`

Re-exposes `force_close_without_broadcasting_txn`, which upstream removed in 0.1. LiJ's stale-state recovery move needs it (a wallet restored from an older state must never broadcast). Implemented as a process-local registry `lij_no_broadcast` (never persisted) that `Channel::force_shutdown` consults, set and cleared around one `force_close_sending_error` call. The other hunks are wall-clock calls redirected to `lij_now()`.

```diff
@@ -4684,6 +4684,16 @@
 		self.force_close_channel_with_peer(channel_id, &counterparty_node_id, reason)
 	}
 
+	/// LiJ (re-port; upstream removed it in 0.1): force-close a channel WITHOUT broadcasting our
+	/// commitment. Only for provably-stale state, where our commitment may be revoked and the
+	/// counterparty's close pays our pinned m/84 directly. The wallet owns the decision.
+	pub fn force_close_without_broadcasting_txn(&self, channel_id: &ChannelId, counterparty_node_id: &PublicKey, error_message: String) -> Result<(), APIError> {
+		lij_no_broadcast::insert(channel_id);
+		let r = self.force_close_sending_error(channel_id, counterparty_node_id, error_message);
+		lij_no_broadcast::remove(channel_id);
+		r
+	}
+
 	/// Force closes a channel, immediately broadcasting the latest local transaction(s),
 	/// rejecting new HTLCs.
 	///
@@ -8418,9 +8428,9 @@
 			}
 
 			#[cfg(feature = "std")]
-			let duration_since_epoch = std::time::SystemTime::now()
+			let duration_since_epoch = crate::util::time::lij_now()
 				.duration_since(std::time::SystemTime::UNIX_EPOCH)
-				.expect("SystemTime::now() should come after SystemTime::UNIX_EPOCH");
+				.expect("crate::util::time::lij_now() should come after SystemTime::UNIX_EPOCH");
 			#[cfg(not(feature = "std"))]
 			let duration_since_epoch = Duration::from_secs(
 				self.highest_seen_timestamp.load(Ordering::Acquire).saturating_sub(7200) as u64,
@@ -12585,8 +12595,8 @@
 		#[cfg(feature = "std")]
 		let duration_since_epoch = {
 			use std::time::SystemTime;
-			SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)
-				.expect("SystemTime::now() should be after SystemTime::UNIX_EPOCH")
+			crate::util::time::lij_now().duration_since(SystemTime::UNIX_EPOCH)
+				.expect("crate::util::time::lij_now() should be after SystemTime::UNIX_EPOCH")
 		};
 
 		// This may be up to 2 hours in the future because of bitcoin's block time rule or about
@@ -13403,9 +13413,9 @@
 		#[cfg(not(feature = "std"))]
 		let now = Duration::from_secs(self.highest_seen_timestamp.load(Ordering::Acquire) as u64);
 		#[cfg(feature = "std")]
-		let now = std::time::SystemTime::now()
+		let now = crate::util::time::lij_now()
 			.duration_since(std::time::SystemTime::UNIX_EPOCH)
-			.expect("SystemTime::now() should come after SystemTime::UNIX_EPOCH");
+			.expect("crate::util::time::lij_now() should come after SystemTime::UNIX_EPOCH");
 
 		now
 	}
@@ -19879,3 +19889,19 @@
 		}));
 	}
 }
+
+/// LiJ: channel ids whose force-close must NOT broadcast the holder commitment — consulted by
+/// `Channel::force_shutdown`. Set and cleared around one call of
+/// `ChannelManager::force_close_without_broadcasting_txn`; never persisted.
+pub mod lij_no_broadcast {
+	use crate::ln::types::ChannelId;
+	use std::collections::HashSet;
+	use std::sync::Mutex;
+	static SET: Mutex<Option<HashSet<ChannelId>>> = Mutex::new(None);
+	/// Mark a channel: its next force-close must not broadcast.
+	pub fn insert(id: &ChannelId) { SET.lock().unwrap().get_or_insert_with(HashSet::new).insert(*id); }
+	/// Clear the mark.
+	pub fn remove(id: &ChannelId) { if let Some(s) = SET.lock().unwrap().as_mut() { s.remove(id); } }
+	/// Is the channel marked?
+	pub fn contains(id: &ChannelId) -> bool { SET.lock().unwrap().as_ref().map(|s| s.contains(id)).unwrap_or(false) }
+}
```

## `src/ln/outbound_payment.rs`

Wall-clock substitution only (`lij_since_epoch()` at the two `UNIX_EPOCH.elapsed()` sites). No behavioural change.

```diff
@@ -455,7 +455,7 @@
 #[rustfmt::skip]
 pub(super) fn has_expired(route_params: &RouteParameters) -> bool {
 	if let Some(expiry_time) = route_params.payment_params.expiry_time {
-		if let Ok(elapsed) = std::time::SystemTime::UNIX_EPOCH.elapsed() {
+		if let Ok(elapsed) = crate::util::time::lij_since_epoch() {
 			return elapsed > core::time::Duration::from_secs(expiry_time)
 		}
 	}
@@ -2914,7 +2914,7 @@
 		let secp_ctx = Secp256k1::new();
 		let keys_manager = test_utils::TestKeysInterface::new(&[0; 32], Network::Testnet);
 
-		let past_expiry_time = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs() - 2;
+		let past_expiry_time = crate::util::time::lij_since_epoch().unwrap().as_secs() - 2;
 		let payment_params = PaymentParameters::from_node_id(
 				PublicKey::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32]).unwrap()),
 				0
```

## `src/ln/peer_handler.rs`

Wall-clock substitution only (the gossip full-sync threshold). No behavioural change.

```diff
@@ -2370,7 +2370,7 @@
 					// Forward ad-hoc gossip if the timestamp range is less than six hours ago.
 					// Otherwise, do a full sync.
 					use std::time::{SystemTime, UNIX_EPOCH};
-					let full_sync_threshold = SystemTime::now()
+					let full_sync_threshold = crate::util::time::lij_now()
 						.duration_since(UNIX_EPOCH)
 						.expect("Time must be > 1970")
 						.as_secs() - 6 * 3600;
```

## `src/offers/flow.rs`

Wall-clock substitution only. No behavioural change.

```diff
@@ -197,9 +197,9 @@
 		#[cfg(not(feature = "std"))]
 		let now = Duration::from_secs(self.highest_seen_timestamp.load(Ordering::Acquire) as u64);
 		#[cfg(feature = "std")]
-		let now = std::time::SystemTime::now()
+		let now = crate::util::time::lij_now()
 			.duration_since(std::time::SystemTime::UNIX_EPOCH)
-			.expect("SystemTime::now() should come after SystemTime::UNIX_EPOCH");
+			.expect("crate::util::time::lij_now() should come after SystemTime::UNIX_EPOCH");
 		now
 	}
 
```

## `src/offers/invoice.rs`

Wall-clock substitution only. No behavioural change.

```diff
@@ -1341,7 +1341,7 @@
 pub(super) fn is_expired(created_at: Duration, relative_expiry: Duration) -> bool {
 	let absolute_expiry = created_at.checked_add(relative_expiry);
 	match absolute_expiry {
-		Some(seconds_from_epoch) => match SystemTime::UNIX_EPOCH.elapsed() {
+		Some(seconds_from_epoch) => match crate::util::time::lij_since_epoch() {
 			Ok(elapsed) => elapsed > seconds_from_epoch,
 			Err(_) => false,
 		},
```

## `src/offers/invoice_request.rs`

Wall-clock substitution only. No behavioural change.

```diff
@@ -727,9 +727,9 @@
 	pub fn respond_with(
 		&$self, payment_paths: Vec<BlindedPaymentPath>, payment_hash: PaymentHash
 	) -> Result<$builder, Bolt12SemanticError> {
-		let created_at = std::time::SystemTime::now()
+		let created_at = crate::util::time::lij_now()
 			.duration_since(std::time::SystemTime::UNIX_EPOCH)
-			.expect("SystemTime::now() should come after SystemTime::UNIX_EPOCH");
+			.expect("crate::util::time::lij_now() should come after SystemTime::UNIX_EPOCH");
 
 		$contents.respond_with_no_std(payment_paths, payment_hash, created_at)
 	}
@@ -932,9 +932,9 @@
 	pub fn respond_using_derived_keys(
 		&$self, payment_paths: Vec<BlindedPaymentPath>, payment_hash: PaymentHash
 	) -> Result<$builder, Bolt12SemanticError> {
-		let created_at = std::time::SystemTime::now()
+		let created_at = crate::util::time::lij_now()
 			.duration_since(std::time::SystemTime::UNIX_EPOCH)
-			.expect("SystemTime::now() should come after SystemTime::UNIX_EPOCH");
+			.expect("crate::util::time::lij_now() should come after SystemTime::UNIX_EPOCH");
 
 		$self.respond_using_derived_keys_no_std(payment_paths, payment_hash, created_at)
 	}
```

## `src/offers/offer.rs`

Wall-clock substitution only (engine v405). `Offer::is_expired()` is asked when an invoice request is built for an offer (`invoice_request.rs`, "if the offer is expired"); upstream reads `SystemTime::UNIX_EPOCH.elapsed()`, which is `SystemTime::now()` underneath and traps on wasm32. It now reads the crate's own helper (the browser's clock on wasm32, std elsewhere). No behavioural change.

```diff
@@ -913,8 +913,9 @@
 
 	#[cfg(feature = "std")]
 	pub(super) fn is_expired(&self) -> bool {
-		SystemTime::UNIX_EPOCH
-			.elapsed()
+		// LiJ (engine v405): `SystemTime::UNIX_EPOCH.elapsed()` reads the std clock, which wasm32 does not have
+		// ("time not implemented on this platform" — it trapped the first time a wallet asked an offer for an invoice).
+		crate::util::time::lij_since_epoch()
 			.map(|duration_since_epoch| self.is_expired_no_std(duration_since_epoch))
 			.unwrap_or(false)
 	}
```

## `src/offers/refund.rs`

Wall-clock substitution only (one of the lines is inside a doc comment). No behavioural change. The last hunk is engine v405's: `Refund::is_expired()`, the same substitution as in `offer.rs`.

```diff
@@ -47,7 +47,7 @@
 //! let keys = Keypair::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[42; 32]).unwrap());
 //! let pubkey = PublicKey::from(keys);
 //!
-//! let expiration = SystemTime::now() + Duration::from_secs(24 * 60 * 60);
+//! let expiration = crate::util::time::lij_now() + Duration::from_secs(24 * 60 * 60);
 //! let refund = RefundBuilder::new(vec![1; 32], pubkey, 20_000)?
 //!     .description("coffee, large".to_string())
 //!     .absolute_expiry(expiration.duration_since(SystemTime::UNIX_EPOCH).unwrap())
@@ -573,9 +573,9 @@
 		&$self, payment_paths: Vec<BlindedPaymentPath>, payment_hash: PaymentHash,
 		signing_pubkey: PublicKey,
 	) -> Result<$builder, Bolt12SemanticError> {
-		let created_at = std::time::SystemTime::now()
+		let created_at = crate::util::time::lij_now()
 			.duration_since(std::time::SystemTime::UNIX_EPOCH)
-			.expect("SystemTime::now() should come after SystemTime::UNIX_EPOCH");
+			.expect("crate::util::time::lij_now() should come after SystemTime::UNIX_EPOCH");
 
 		$self.respond_with_no_std(payment_paths, payment_hash, signing_pubkey, created_at)
 	}
@@ -631,9 +631,9 @@
 	where
 		ES::Target: EntropySource,
 	{
-		let created_at = std::time::SystemTime::now()
+		let created_at = crate::util::time::lij_now()
 			.duration_since(std::time::SystemTime::UNIX_EPOCH)
-			.expect("SystemTime::now() should come after SystemTime::UNIX_EPOCH");
+			.expect("crate::util::time::lij_now() should come after SystemTime::UNIX_EPOCH");
 
 		$self.respond_using_derived_keys_no_std(
 			payment_paths, payment_hash, created_at, expanded_key, entropy_source
@@ -715,8 +715,9 @@
 
 	#[cfg(feature = "std")]
 	pub(super) fn is_expired(&self) -> bool {
-		SystemTime::UNIX_EPOCH
-			.elapsed()
+		// LiJ (engine v405): `SystemTime::UNIX_EPOCH.elapsed()` reads the std clock, which wasm32 does not have
+		// ("time not implemented on this platform" — it trapped the first time a wallet asked an offer for an invoice).
+		crate::util::time::lij_since_epoch()
 			.map(|duration_since_epoch| self.is_expired_no_std(duration_since_epoch))
 			.unwrap_or(false)
 	}
```

## `src/onion_message/dns_resolution.rs`

Wall-clock substitution only. No behavioural change.

```diff
@@ -488,7 +488,7 @@
 				#[cfg(feature = "std")]
 				{
 					use std::time::{SystemTime, UNIX_EPOCH};
-					let now = SystemTime::now().duration_since(UNIX_EPOCH);
+					let now = crate::util::time::lij_now().duration_since(UNIX_EPOCH);
 					time = now.expect("Time must be > 1970").as_secs();
 				}
 				if time != 0 {
```

## `src/routing/gossip.rs`

Wall-clock substitution only (ten sites). No behavioural change.

```diff
@@ -843,7 +843,7 @@
 		let should_sync = self.should_request_full_sync();
 		#[cfg(feature = "std")]
 		{
-			gossip_start_time = SystemTime::now()
+			gossip_start_time = crate::util::time::lij_now()
 				.duration_since(UNIX_EPOCH)
 				.expect("Time must be > 1970")
 				.as_secs();
@@ -2202,7 +2202,7 @@
 		let mut announcement_received_time = 0;
 		#[cfg(feature = "std")]
 		{
-			announcement_received_time = SystemTime::now()
+			announcement_received_time = crate::util::time::lij_now()
 				.duration_since(UNIX_EPOCH)
 				.expect("Time must be > 1970")
 				.as_secs();
@@ -2242,7 +2242,7 @@
 	pub fn channel_failed_permanent(&self, short_channel_id: u64) {
 		#[cfg(feature = "std")]
 		let current_time_unix = Some(
-			SystemTime::now().duration_since(UNIX_EPOCH).expect("Time must be > 1970").as_secs(),
+			crate::util::time::lij_now().duration_since(UNIX_EPOCH).expect("Time must be > 1970").as_secs(),
 		);
 		#[cfg(not(feature = "std"))]
 		let current_time_unix = None;
@@ -2269,7 +2269,7 @@
 	pub fn node_failed_permanent(&self, node_id: &PublicKey) {
 		#[cfg(feature = "std")]
 		let current_time_unix = Some(
-			SystemTime::now().duration_since(UNIX_EPOCH).expect("Time must be > 1970").as_secs(),
+			crate::util::time::lij_now().duration_since(UNIX_EPOCH).expect("Time must be > 1970").as_secs(),
 		);
 		#[cfg(not(feature = "std"))]
 		let current_time_unix = None;
@@ -2327,7 +2327,7 @@
 	/// [`NetworkGraph::remove_stale_channels_and_tracking_with_time`] for non-`std` use.
 	pub fn remove_stale_channels_and_tracking(&self) {
 		let time =
-			SystemTime::now().duration_since(UNIX_EPOCH).expect("Time must be > 1970").as_secs();
+			crate::util::time::lij_now().duration_since(UNIX_EPOCH).expect("Time must be > 1970").as_secs();
 		self.remove_stale_channels_and_tracking_with_time(time);
 	}
 
@@ -2478,7 +2478,7 @@
 		{
 			// Note that many tests rely on being able to set arbitrarily old timestamps, thus we
 			// disable this check during tests!
-			let time = SystemTime::now()
+			let time = crate::util::time::lij_now()
 				.duration_since(UNIX_EPOCH)
 				.expect("Time must be > 1970")
 				.as_secs();
@@ -3055,7 +3055,7 @@
 		{
 			use std::time::{SystemTime, UNIX_EPOCH};
 
-			let tracking_time = SystemTime::now()
+			let tracking_time = crate::util::time::lij_now()
 				.duration_since(UNIX_EPOCH)
 				.expect("Time must be > 1970")
 				.as_secs();
@@ -3470,7 +3470,7 @@
 			// so we should add it with a recent timestamp.
 			assert!(network_graph.read_only().channels().get(&scid).unwrap().one_to_two.is_none());
 			use std::time::{SystemTime, UNIX_EPOCH};
-			let announcement_time = SystemTime::now()
+			let announcement_time = crate::util::time::lij_now()
 				.duration_since(UNIX_EPOCH)
 				.expect("Time must be > 1970")
 				.as_secs();
@@ -3507,7 +3507,7 @@
 		{
 			use std::time::{SystemTime, UNIX_EPOCH};
 
-			let tracking_time = SystemTime::now()
+			let tracking_time = crate::util::time::lij_now()
 				.duration_since(UNIX_EPOCH)
 				.expect("Time must be > 1970")
 				.as_secs();
@@ -3844,7 +3844,7 @@
 				MessageSendEvent::SendGossipTimestampFilter { node_id, msg } => {
 					assert_eq!(node_id, &node_id_1);
 					assert_eq!(msg.chain_hash, chain_hash);
-					let expected_timestamp = SystemTime::now()
+					let expected_timestamp = crate::util::time::lij_now()
 						.duration_since(UNIX_EPOCH)
 						.expect("Time must be > 1970")
 						.as_secs();
```

## `src/util/sweep.rs`

Behavioural, unchanged in purpose since the 0.0.123 patch (v150): a `StaticOutput` is never put in a sweep batch. In LiJ those are cooperative-close outputs at an m/84 address the wallet already controls — spendable as ordinary UTXOs with no sweep — and the KeysManager cannot sign them, so one in a batch fails `spend_spendable_outputs()` for the whole batch.

```diff
@@ -490,6 +490,17 @@
 	/// Regenerates and broadcasts the spending transaction for any outputs that are pending
 	async fn regenerate_and_broadcast_spend_if_necessary_internal(&self) -> Result<(), ()> {
 		let filter_fn = |o: &TrackedSpendableOutput, cur_height: u32| {
+			// ── LIJ PATCH v150 (re-ported to 0.2.6) ──
+			// Never include a StaticOutput in a sweep batch: in LiJ they are coop-close
+			// shutdown/destination outputs at an m/84 address the wallet already controls,
+			// spendable as a normal UTXO with no sweep; the KeysManager cannot sign them
+			// (no channel key), so one in a batch fails spend_spendable_outputs() for the
+			// ENTIRE batch. New ones are excluded at track time; an old one persisted in
+			// state would poison every batch. TO REVERT: delete this block only.
+			if matches!(o.descriptor, SpendableOutputDescriptor::StaticOutput { .. }) {
+				return false;
+			}
+			// ── END LIJ PATCH v150 ──
 			if o.status.is_confirmed() {
 				// Don't rebroadcast confirmed txs.
 				return false;
```

## `src/util/time.rs`

The clock shims. `wasm32-unknown-unknown` has no wall clock: `std::time::SystemTime::now()` and `Instant::now()` panic with "time not implemented on this platform". `lij_now()` and `lij_since_epoch()` read `js_sys::Date::now()` on wasm32 and the standard clock everywhere else; a browser-clock `Instant` type covers the two calls the crate makes on it. Every wall-clock call site in the crate goes through these (the substitutions listed above). Native builds are byte-for-byte upstream behaviour.

```diff
@@ -7,8 +7,37 @@
 //! A simple module which either re-exports [`std::time::Instant`] or a mocked version of it for
 //! tests.
 
-#[cfg(not(test))]
+#[cfg(all(not(test), not(target_arch = "wasm32")))]
 pub use std::time::Instant;
+
+// LiJ (re-port): on wasm32 `std::time::Instant::now()` panics ("time not implemented");
+// `outbound_payment` keeps a `first_attempted_at` for `Retry::Timeout`, which LiJ never uses
+// (Retry::Attempts(0)). A browser-clock Instant satisfies the two calls the crate makes.
+#[cfg(all(not(test), target_arch = "wasm32"))]
+pub use wasm_instant::Instant;
+#[cfg(all(not(test), target_arch = "wasm32"))]
+mod wasm_instant {
+	use core::time::Duration;
+	/// Monotonic-enough time on wasm32: milliseconds from the browser clock.
+	#[derive(Clone, Copy, Debug, PartialEq, Eq)]
+	pub struct Instant(Duration);
+	impl Instant {
+		/// Now, per the browser.
+		pub fn now() -> Self { Self(Duration::from_millis(js_sys::Date::now() as u64)) }
+		/// Time since `earlier` (saturating).
+		pub fn duration_since(&self, earlier: Self) -> Duration { self.0.saturating_sub(earlier.0) }
+		/// Time since this instant.
+		pub fn elapsed(&self) -> Duration { Self::now().duration_since(*self) }
+	}
+	impl core::ops::Sub<Duration> for Instant {
+		type Output = Self;
+		fn sub(self, other: Duration) -> Self { Self(self.0.saturating_sub(other)) }
+	}
+	impl core::ops::Add<Duration> for Instant {
+		type Output = Self;
+		fn add(self, other: Duration) -> Self { Self(self.0 + other) }
+	}
+}
 #[cfg(test)]
 pub use test::Instant;
 
@@ -60,3 +89,23 @@
 		assert_eq!(now.0 + Duration::from_secs(2), later.0);
 	}
 }
+
+// ── LiJ wasm32 clock shims (re-ported to 0.2.6) ─────────────────────────────────────
+// wasm32-unknown-unknown has no wall clock: `std::time::SystemTime::now()` panics with
+// "time not implemented on this platform" (2026-09-12: the first v241 tick did exactly
+// that and left the engine's lock held). Every wall-clock read in this crate goes through
+// these two helpers; on wasm32 they read the browser clock, elsewhere they are std.
+/// Wall-clock now.
+pub fn lij_now() -> std::time::SystemTime {
+	#[cfg(target_arch = "wasm32")]
+	{ std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(js_sys::Date::now() as u64) }
+	#[cfg(not(target_arch = "wasm32"))]
+	{ std::time::SystemTime::now() }
+}
+/// Time since the Unix epoch (what `SystemTime::UNIX_EPOCH.elapsed()` returns).
+pub fn lij_since_epoch() -> Result<std::time::Duration, std::time::SystemTimeError> {
+	#[cfg(target_arch = "wasm32")]
+	{ Ok(std::time::Duration::from_millis(js_sys::Date::now() as u64)) }
+	#[cfg(not(target_arch = "wasm32"))]
+	{ std::time::SystemTime::UNIX_EPOCH.elapsed() }
+}
```

## `src/ln/channel_state.rs`

Engine v269 (2026-09-21, running totals): `ChannelDetails` carries the channel's exact local balance, `lij_value_to_self_msat` — LDK's own `FundingScope::value_to_self_msat`, the figure it reports as `last_local_balance_msat` when a channel closes — so the wallet's Lightning book has one exact number to foot against (the previous approximation, outbound capacity + reserve, undercounts a channel the wallet funded by the funder's commitment-fee buffer). Read-only: an odd TLV (49, default 0) on a struct that nothing in the state machine, persistence or signing reads back.

```diff
@@ -440,6 +440,13 @@
 	pub force_close_spend_delay: Option<u16>,
 	/// True if the channel was initiated (and thus funded) by us.
 	pub is_outbound: bool,
+	/// LiJ (engine v269, running totals): our side of the channel in millisatoshis, exact —
+	/// LDK's own `value_to_self_msat`: what this node owns on the channel, before the
+	/// commitment fee, the anchors and the reserve are carved out of it, and excluding HTLCs in
+	/// flight in either direction (an outbound HTLC has already left it; an inbound one has not
+	/// yet arrived). `value_to_self + value_to_remote + pending HTLCs = channel_value`. This is the
+	/// figure LDK reports as `last_local_balance_msat` when the channel closes. Read-only.
+	pub lij_value_to_self_msat: u64,
 	/// True if the channel is confirmed, channel_ready messages have been exchanged, and the
 	/// channel is not currently being shut down. `channel_ready` message exchange implies the
 	/// required confirmation count has been reached (and we were connected to the peer at some
@@ -587,6 +594,7 @@
 			confirmations: Some(funding.get_funding_tx_confirmations(best_block_height)),
 			force_close_spend_delay: funding.get_counterparty_selected_contest_delay(),
 			is_outbound: funding.is_outbound(),
+			lij_value_to_self_msat: funding.get_value_to_self_msat(),
 			is_channel_ready: context.is_usable(),
 			is_usable: context.is_live(),
 			is_announced: context.should_announce(),
@@ -636,6 +644,7 @@
 	(43, pending_inbound_htlcs, optional_vec),
 	(45, pending_outbound_htlcs, optional_vec),
 	(47, funding_redeem_script, option),
+	(49, lij_value_to_self_msat, (default_value, 0)),
 	(_unused, user_channel_id, (static_value,
 		_user_channel_id_low.unwrap_or(0) as u128 | ((_user_channel_id_high.unwrap_or(0) as u128) << 64)
 	)),
@@ -731,6 +740,7 @@
 			confirmations: Some(73),
 			force_close_spend_delay: Some(10),
 			is_outbound: true,
+			lij_value_to_self_msat: 0,
 			is_channel_ready: false,
 			is_usable: true,
 			is_announced: false,
```

## `src/routing/router.rs`

The two test/bench constructors of `ChannelDetails` set the new field to 0; nothing else.

```diff
@@ -4045,7 +4045,7 @@
 			confirmations_required: None,
 			confirmations: None,
 			force_close_spend_delay: None,
-			is_outbound: true, is_channel_ready: true,
+			is_outbound: true, lij_value_to_self_msat: 0, is_channel_ready: true,
 			is_usable: true, is_announced: true,
 			inbound_htlc_minimum_msat: None,
 			inbound_htlc_maximum_msat: None,
@@ -9507,6 +9507,7 @@
 			confirmations: None,
 			force_close_spend_delay: None,
 			is_outbound: true,
+			lij_value_to_self_msat: 0,
 			is_channel_ready: true,
 			is_usable: true,
 			is_announced: true,
```

## `Cargo.toml`

The wasm32-only `js-sys` dependency the shims read the browser clock through.

```diff
@@ -125,3 +125,7 @@
 version = "0.4"
 optional = true
 default-features = false
+
+# LiJ (re-port): the wasm32 clock shims read the browser clock through js-sys.
+[target."cfg(target_arch = \"wasm32\")".dependencies.js-sys]
+version = "0.3"
```

## `src/ln/channel.rs`, `src/ln/channel_state.rs`, `src/routing/router.rs` (engine v397 — one read-only mark) and `src/ln/lij_close_into_tests.rs`, `src/ln/mod.rs` (tests only)

**The mark.** From engine v395 a channel's closing address is chosen at the close, not fixed at the opening. A channel opened before v395 keeps the address fixed at its opening for life, and the engine has to tell the two apart: such a channel cannot be moved by way 2 of a change of provider (its close cannot pay a new channel), and the wallet shows which kind a channel is. LDK holds the fact (`ChannelContext::shutdown_scriptpubkey`: set at the opening only when the address was fixed there, otherwise when a close begins) and does not list it. One getter on the channel's context and one field on `ChannelDetails` carry it out, read-only, as `lij_value_to_self_msat` was carried out at engine v269: TLV 51 (odd), default `false`. Read together with `channel_shutdown_state`: while no close has begun, `true` means "fixed at the opening". Nothing reads it inside the library. `lij_close_script_tests.rs` (v395) checks it in its five cases: true only where the address was fixed at the opening (+4 lines there).

```diff
--- lightning-0.2.7/src/ln/channel.rs
+++ lij/patches/lightning/src/ln/channel.rs
@@ impl<SP: Deref> ChannelContext<SP>
+	/// LiJ (engine v397): whether this side's closing script is set. Before a close begins that is so only for a
+	/// channel whose closing script was fixed at its opening (`commit_upfront_shutdown_pubkey`); read with
+	/// `channel_shutdown_state`. Read-only.
+	pub(crate) fn lij_holder_shutdown_script_set(&self) -> bool {
+		self.shutdown_scriptpubkey.is_some()
+	}
+
 	pub fn get_user_id(&self) -> u128 {
--- lightning-0.2.7/src/ln/channel_state.rs
+++ lij/patches/lightning/src/ln/channel_state.rs
@@ pub struct ChannelDetails
 	pub lij_value_to_self_msat: u64,
+	/// LiJ (engine v397): this side's closing script is set. While `channel_shutdown_state` says no close has
+	/// begun, true means the script was fixed at the channel's opening and cannot be chosen at the close.
+	/// Read-only; false when read from bytes written before this field.
+	pub lij_shutdown_script_set: bool,
@@ ChannelDetails::from_channel
 			lij_value_to_self_msat: funding.get_value_to_self_msat(),
+			lij_shutdown_script_set: context.lij_holder_shutdown_script_set(),
@@ impl_writeable_tlv_based!(ChannelDetails
 	(49, lij_value_to_self_msat, (default_value, 0)),
+	(51, lij_shutdown_script_set, (default_value, false)),
@@ (the file's own test constructor)
 			lij_value_to_self_msat: 0,
+			lij_shutdown_script_set: false,
--- lightning-0.2.7/src/routing/router.rs
+++ lij/patches/lightning/src/routing/router.rs
@@ (two test/bench constructors: one gets the field on a line of its own, the other inline on the line that already carries lij_value_to_self_msat)
+			lij_shutdown_script_set: false,
```

**The tests** (`lij_close_into_tests.rs`, 276 lines, compiled only under `cfg(test)`; NO line of the library is changed for them). Way 2 of a change of provider (docs/design/balance-transfer/balance-transfer-r4.md, -r5.md): the old channel's cooperative close pays the new channel's funding script, so the closing transaction is the new channel's funding transaction. Three nodes — the wallet, the provider it leaves, the provider it goes to.

- `lij_close_into_the_new_channel` — the six steps with no library line changed: the wallet's signer withholds its closing signature at first sight of the transaction (the hold); the output that pays the new channel's script is handed to the new channel as its funding (`unsafe_manual_funding_transaction_generated`); the new provider signs; the signature is released (`signer_unblocked`); both sides publish the promised transaction; after one confirmation a payment crosses the new channel.
- `lij_close_into_held_too_long_ends_by_the_wallets_own_close_by_force` — a signature held past the library's own patience (two timer ticks, `timer_check_closing_negotiation_progress`) ends in the wallet's own close by force; nothing is paid to the new channel's script.

```diff
--- lightning-0.2.7/src/ln/mod.rs
+++ lij/patches/lightning/src/ln/mod.rs
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_close_into_tests;
```

These tests run by hand against the copy (`cargo test --features unsafe_revoked_tx_signing --lib lij_`); the engine's CI builds the copy and does not run its tests.

## `src/ln/channelmanager.rs`, `src/ln/channel.rs` (engine v399 — the closing fee fixed before the close begins) and `src/ln/lij_fixed_close_fee_tests.rs`, `src/ln/mod.rs` (tests only)

**Why.** Where the wallet opened a channel it pays that channel's closing fee out of its own closing output. In a change of provider by way 2 that output funds the wallet's new channel, and a channel is opened for an exact amount before the close is asked for. So the fee has to be known first, and the wallet must sign the close at that fee and at no other. Upstream bargains: it takes a counter-offer inside its range (another transaction, another amount) and closes by force on one outside it.

**What the other side does** (read in the public LND code at the tag v0.21.8-beta, `lnwallet/chancloser/chancloser.go` 891–1010 and 1289–1395; the boxes' patched branch was not read). Where LND did not open the channel it answers the opener's first offer with its own ideal fee unless the two are equal, sends no fee range, and from then on takes any offer within 30 per cent of its last one or moves its own offer 10 per cent toward the peer's. A wallet that answers each counter-offer with the same proposal is met after some rounds.

**The rule.** A registry in memory, channel id → fee in whole sats, filled by the engine. `Channel` asks it in two places, and only where this side opened the channel. The engine keeps the fee in its own record and gives it back to the registry before any message is handled after a restart. Upstream's limit stays: a closing negotiation that has not finished within two timer ticks ends by this side's close by force (`closing_signed_in_flight` is never reset by a message).

```diff
--- lightning-0.2.7/src/ln/channelmanager.rs
+++ lij/patches/lightning/src/ln/channelmanager.rs
@@ (after `pub mod lij_no_broadcast`)
+pub mod lij_fixed_close_fee {
+	use crate::ln::types::ChannelId;
+	use std::collections::HashMap;
+	use std::sync::Mutex;
+	static MAP: Mutex<Option<HashMap<ChannelId, u64>>> = Mutex::new(None);
+	pub fn insert(id: &ChannelId, fee_sats: u64) { MAP.lock().unwrap().get_or_insert_with(HashMap::new).insert(*id, fee_sats); }
+	pub fn remove(id: &ChannelId) { if let Some(m) = MAP.lock().unwrap().as_mut() { m.remove(id); } }
+	pub fn get(id: &ChannelId) -> Option<u64> { MAP.lock().unwrap().as_ref().and_then(|m| m.get(id).copied()) }
+	pub fn reply(fixed: Option<u64>, is_outbound: bool, _their_fee_sats: u64) -> Option<u64> { if is_outbound { fixed } else { None } }
+}
--- lightning-0.2.7/src/ln/channel.rs
+++ lij/patches/lightning/src/ln/channel.rs
@@ fn calculate_closing_fee_limits
+		if let Some(fee) = crate::ln::channelmanager::lij_fixed_close_fee::reply(
+			crate::ln::channelmanager::lij_fixed_close_fee::get(&self.context.channel_id()),
+			self.funding.is_outbound(),
+			0,
+		) {
+			self.context.closing_fee_limits = Some((fee, fee));
+			return (fee, fee);
+		}
+
 		if let Some((min, max)) = self.context.closing_fee_limits {
@@ pub fn closing_signed (after `macro_rules! propose_fee`, before the fee-range and the old-style branches)
+		if let Some(fee) = crate::ln::channelmanager::lij_fixed_close_fee::reply(
+			crate::ln::channelmanager::lij_fixed_close_fee::get(&self.context.channel_id()),
+			self.funding.is_outbound(),
+			msg.fee_satoshis,
+		) {
+			if fee != msg.fee_satoshis {
+				log_trace!(logger, "LiJ fixed closing fee: the counterparty offered {} sat, this side stays at {} sat", msg.fee_satoshis, fee);
+			}
+			propose_fee!(fee);
+		}
```

**Tests** (`lij_fixed_close_fee_tests.rs`, run by hand on the outside copy with `--lib lij_`; CI does not run the library copy's tests): the fixed fee is the fee of the close and the wallet's output is its balance less that fee to the sat; the fee stays when the other side offers another (the same fee, the same signature, nothing published, the channel kept — and two timer ticks still end it); a fee registered for a channel the other side opened changes nothing; the rule itself. The registry is one for a whole test run and both nodes of a test read it, so each test has a channel size of its own and the third registers the fee only while the wallet handles the provider's offer. **Not run against LND.**

## `src/ln/lij_close_into_tests.rs` (engine v401 — tests only, four appended)

No line of the library is changed. The file grows from 276 to 465 lines; it is compiled only under `cfg(test)`.

**`lij_close_into_given_up_what_the_wallet_lists`.** A move by way 2 that is given up before the old channel's close is signed: what the wallet's channel list holds afterwards — the old channel as it was, and no channel for the opening that was dropped.

**The 1-confirmation rule, three tests.** The library closes an open channel by force — "Funding transaction was un-confirmed. Locked at 1 confs, now have 0 confs." — when it re-checks the channel at a block below the block its funding is on record in. It re-checks at every new tip (`best_block_updated`), and for every channel at its newest block whenever a confirmation in a lower block is given (`transactions_confirmed` below the newest block). A channel that asks 1 confirmation is open the moment its funding is on record. So a funding given to the library in a block ABOVE its newest block is open at once and is closed by the next re-check at a lower block:

- `lij_one_conf_channel_recorded_above_the_newest_block_is_closed_by_an_older_confirmation_replayed` — a confirmation of a transaction that has nothing to do with the channel, in a block below the newest one, closes it; the wallet's commitment transaction is published;
- `lij_one_conf_channel_recorded_above_the_newest_block_is_closed_by_a_tip_that_is_behind` — a tip one block below the funding's block closes it;
- `lij_one_conf_channel_given_its_block_first_stays_open` — given the block first and then the transaction, the same channel stays open through both.

This is why the engine never hands the library a funding above the library's newest block: the provider's lane gives the block first and holds a confirmation above its tip (engine v231), and from engine v401 the independent lane does not hand over a funding above the library's newest block at all — it waits (`lij-core/src/chain_coordinator.rs`, `ingest_independent_confirmation`; the event `FundingHeldAboveBest`). The independent lane gives the library no block number.

The tests are run by hand on a copy of the library outside the build (`cargo test --features unsafe_revoked_tx_signing --lib lij_`); CI does not run the library copy's tests.

## `src/ln/lij_claim_same_pass_tests.rs` and `src/ln/mod.rs` (engine v402 — tests only)

No line of the library is changed. A new file of 321 lines, compiled only under `cfg(test)`, and the five lines that register it in `src/ln/mod.rs`:

```diff
--- lightning-0.2.7/src/ln/mod.rs
+++ lij/patches/lightning/src/ln/mod.rs
+// LiJ (engine v402, 2026-12-02): the wallet's event pass processes the waiting HTLCs before it reads the events, so
+// an arrived payment is claimed by the same pass. Tests only; no line of the library is changed for them.
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_claim_same_pass_tests;
```

**What the tests are for.** The library makes a received payment's `PaymentClaimable` while it processes the waiting HTLCs (`process_pending_htlc_forwards`). The wallet's event pass (`lij-core/src/node.rs`, `process_channel_events`) read the events first and processed the waiting HTLCs last, so a payment that had just arrived got its `PaymentClaimable` at the end of the pass that followed its bytes and was claimed by the next pass — in the wallet, the next inbound bytes or the 1-second tick. From engine v402 the pass also processes the waiting HTLCs before it reads the events; the call at the end stays. That is a change in `lij-core`, not in this crate. The tests play the pass on two library nodes — node 0 the provider, node 1 the wallet — call for call as the engine makes them (`event_pass` in the file), each in the order before v402 and in v402's:

- `lij_claim_same_pass_before_v402_an_arrived_payment_is_claimed_one_pass_late` and `lij_claim_same_pass_an_arrived_payment_is_claimed_by_the_pass_that_follows_its_bytes` — a payment the wallet claims. Before: the pass that follows the payment's last bytes handles no event, writes nothing and has nothing for the provider; the next pass claims. With v402: the pass that follows the bytes claims, and the answer for the provider is ready when it ends;
- `lij_claim_same_pass_before_v402_a_payment_failed_back_goes_back_one_pass_late` and `lij_claim_same_pass_a_payment_failed_back_goes_back_by_the_pass_that_follows_its_bytes` — a payment the wallet fails back (the engine does this for a payment it holds no secret for, v228): the same, one pass sooner. The fail-back is sent by the call at the end of the pass, which is why that call stays;
- `lij_claim_same_pass_before_v402_a_payment_over_a_channel_just_opened_without_confirmations` and `lij_claim_same_pass_a_payment_over_a_channel_just_opened_without_confirmations` — the provider opens a channel to the wallet that needs no confirmation and pays over it at once (a JIT channel). The wallet accepts with the engine's own call (`accept_inbound_channel_from_trusted_peer_0conf`) and runs its pass after every message of the opening; the payment is claimed as in the first pair, and a second payment follows over the same channel;
- `lij_claim_same_pass_before_v402_channel_ready_then_the_payment_in_two_passes` and `lij_claim_same_pass_channel_ready_is_handled_before_the_payment_that_follows_it_in_one_pass` — the same with no pass between the channel's last opening message and the payment's arrival. With v402 one pass handles `ChannelReady` and then `PaymentClaimable`, in that order: the library puts a new event behind the events already waiting, so the order in which the wallet handles events is the order it was.

**Also seen in the play, and not changed by v402.** While the wallet's record of a receipt (`PaymentClaimed`) waits for a pass, the library writes nothing for the provider's next two messages (its `revoke_and_ack` and `commitment_signed`) and sends no answer to them; the pass that handles `PaymentClaimed` writes both records and the wallet's `revoke_and_ack` goes out. The tests assert this in both orders.

RUN 2026-12-02 on a copy of this tree outside the repo: 30 of the wallet's own library tests pass (`--lib lij_`; 22 before). CI does not run the library copy's tests.

## `src/ln/channelmanager.rs` (engine v403 — two functions added, no existing line changed) and `src/ln/lij_parts_return_tests.rs`, `src/ln/mod.rs` (tests only)

**Why.** A payment in parts of which only a part reached the wallet is returned to its sender by the library at the third timer tick after the part arrived (`MPP_TIMEOUT_TICKS`, `timer_tick_occurred`). The tick count of a held part (`timer_ticks`) lives in memory only and is zero whenever the channel manager is read from storage. The engine gives the library a timer tick every 60 ticks of the page, and the page's count starts again whenever the wallet is started again. A wallet on a phone that keeps stopping it never reaches the third tick: on 2026-12-02 a part of 20,120 sats of a 120,000-sat payment stayed at the receiving wallet for 54 minutes, until the wallet was kept on the screen for over four. The wallet now keeps the time itself, by the clock and in its own storage (`lij-core/src/parts_wait.rs`), and asks the library to return one named payment.

```diff
--- lightning-0.2.7/src/ln/channelmanager.rs
+++ lij/patches/lightning/src/ln/channelmanager.rs
@@ -8481,6 +8491,65 @@
 		}
 	}
 
+	/// LiJ (engine v403, S74 — DP 2026-12-02 17:08 "Do all A, B, C and D all together now … Go"; the wallet repo's
+	/// docs/design/payments-in-parts/payments-in-parts-r1.md, C): the payments this node holds as parts that do not
+	/// yet add up to the total their sender named — (payment hash, msat received so far, the total in msat, the number
+	/// of parts). The test for "incomplete" is the one `timer_tick_occurred` and `process_pending_htlc_forwards` use.
+	/// Read-only: nothing is changed, no timer is touched.
+	pub fn lij_incomplete_mpp(&self) -> Vec<(PaymentHash, u64, u64, usize)> {
+		let claimable = self.claimable_payments.lock().unwrap();
+		let mut out = Vec::new();
+		for (payment_hash, payment) in claimable.claimable_payments.iter() {
+			if payment.htlcs.is_empty() {
+				continue;
+			}
+			let got: u64 = payment.htlcs.iter().map(|h| h.sender_intended_value).sum();
+			let total = payment.htlcs[0].total_msat;
+			if total > got {
+				out.push((*payment_hash, got, total, payment.htlcs.len()));
+			}
+		}
+		out
+	}
+
+	/// LiJ (engine v403, the same round, C): return the parts of the INCOMPLETE payment `payment_hash` to their sender
+	/// now, with the reason the third timer tick gives (`MPPTimeout`) — the steps of `timer_tick_occurred` for one
+	/// payment. `timer_ticks` lives in memory only and starts at zero whenever this manager is read from storage, so a
+	/// wallet that is restarted or frozen between ticks never reaches the third; the wallet keeps the time itself and
+	/// calls this. Returns false, and does nothing, when no payment is held under the hash or when its parts add up:
+	/// a complete payment is the wallet's to claim or to fail, never timed out here.
+	pub fn lij_fail_incomplete_mpp(&self, payment_hash: &PaymentHash) -> bool {
+		let _persistence_guard = PersistenceNotifierGuard::notify_on_drop(self);
+
+		let removed = {
+			let mut claimable = self.claimable_payments.lock().unwrap();
+			let incomplete = match claimable.claimable_payments.get(payment_hash) {
+				Some(payment) if !payment.htlcs.is_empty() => {
+					let got: u64 = payment.htlcs.iter().map(|h| h.sender_intended_value).sum();
+					payment.htlcs[0].total_msat > got
+				},
+				_ => false,
+			};
+			if incomplete {
+				claimable.claimable_payments.remove(payment_hash)
+			} else {
+				None
+			}
+		};
+		match removed {
+			Some(payment) => {
+				for htlc in payment.htlcs {
+					let source = HTLCSource::PreviousHopData(htlc.prev_hop);
+					let reason = HTLCFailReason::from_failure_code(LocalHTLCFailureReason::MPPTimeout);
+					let receiver = HTLCHandlingFailureType::Receive { payment_hash: *payment_hash };
+					self.fail_htlc_backwards_internal(&source, payment_hash, &reason, receiver, None);
+				}
+				true
+			},
+			None => false,
+		}
+	}
+
 	/// Gets error data to form an [`HTLCFailReason`] given a [`FailureCode`] and [`ClaimableHTLC`].
 	fn get_htlc_fail_reason_from_failure_code(
 		&self, failure_code: FailureCode, htlc: &ClaimableHTLC,
```

```diff
--- lightning-0.2.7/src/ln/mod.rs
+++ lij/patches/lightning/src/ln/mod.rs
+// LiJ (engine v403, S74): an incomplete payment in parts — listed, and returned for one hash by the wallet's own clock
+// (`lij_incomplete_mpp`, `lij_fail_incomplete_mpp` in channelmanager.rs). The tests of those two additions.
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_parts_return_tests;
```

The first hunk is the whole of v403's change to the library: 59 added lines, directly before `get_htlc_fail_reason_from_failure_code`. No existing line of the library is changed: `timer_tick_occurred` and its third-tick rule are as they were.

- `lij_incomplete_mpp` only reads: for each held payment whose parts add up to less than the total its sender named, the payment hash, the msat received, the total and the number of parts. The test for "incomplete" is the one `timer_tick_occurred` and `process_pending_htlc_forwards` use (`total_msat` against the sum of `sender_intended_value`).
- `lij_fail_incomplete_mpp` does, for one payment hash, what `timer_tick_occurred` does for a payment whose third tick has come: takes it out of the held payments and returns every part with the reason `MPPTimeout` through `fail_htlc_backwards_internal`. It does nothing, and answers false, when nothing is held under the hash or when the parts add up — a complete payment is the wallet's to claim or to fail and is never timed out by this call.

**When the engine calls it** (`lij-core/src/node.rs`, `parts_look`, every 5 ticks; the rule in `lij-core/src/parts_wait.rs`): the payment was first seen at least 180 seconds ago by the clock, and the wallet has had a usable channel for 15 seconds without a break with no further part of that payment arriving. In a wallet that runs without a break the library's own rule returns the part between 120 and 180 seconds after it arrived, so the engine's call is never the earlier of the two there.

The tests (`src/ln/lij_parts_return_tests.rs`, 316 lines, compiled only under `cfg(test)`, registered by five lines in `src/ln/mod.rs`):

- `lij_parts_return_1_one_part_of_two_is_listed_and_returned_as_the_third_tick_returns_it` — one part of two reaches the wallet: it is listed with its figures; the call returns it and the sender's side sees the failure the third tick gives.
- `lij_parts_return_2_a_complete_payment_is_not_listed_and_not_returned_and_is_claimed` — both parts arrived: not listed, the call answers false, the payment is claimed as usual.
- `lij_parts_return_3_the_second_part_arrives_after_the_first_was_listed_and_the_payment_is_claimed` — listed while one part is there; the second arrives; no longer listed; claimed.
- `lij_parts_return_4_nothing_held_under_a_hash_is_not_listed_and_not_returned`.
- `lij_parts_return_5_after_a_restart_the_part_is_still_listed_the_ticks_start_again_and_it_can_be_returned` — the field case: the manager is read from storage with the part held; four ticks in all do not return it (the count started again); the call does.
- `lij_parts_return_6_the_ticks_own_rule_is_untouched` — without the call, the third tick returns the part as before.

RUN 2026-12-02 on a copy of this tree outside the repo: 36 of the wallet's own library tests pass (`--lib lij_`; 30 before) and the library's own 31 tests of payments in parts pass (`--lib mpp`). CI does not run the library copy's tests.

## `src/ln/lij_offer_pay_tests.rs` and `src/ln/mod.rs` (engine v407 — tests only)

No line of the library is changed. A new file of 489 lines, compiled only under `cfg(test)`, and the three lines that register it in `src/ln/mod.rs` (after `mod lij_claim_same_pass_tests;`):

```diff
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_offer_pay_tests;
```

**Why it is here** (BOLT 12 Step 1, `docs/design/bolt12/step1-r2.md`): the wallet pays an offer's invoice through its one send path as a plain payment to the first node of the chosen hidden route, and puts the hidden end on the route directly before the route is handed to the library (`lij-core/src/offers.rs`, `hide_ends`). These tests hold that route shape against the library's own real nodes: a payee that makes a real offer and a real invoice with a hidden route, forwarding nodes that check the fee and the block count, and a claim. The file carries its own copy of `hide_ends` (the library cannot see `lij-core`); the engine's function is held to the same figures by `lij-core`'s own tests.

The tests:

- `lij_offer_pay_the_hidden_route_starts_at_the_provider`
- `lij_offer_pay_the_hidden_route_starts_one_node_beyond_the_provider`
- `lij_offer_pay_an_answer_that_hands_more_than_needed_does_not_send_the_surplus` — a hidden forwarding node works out what it passes on from what it receives, so the surplus is taken off before sending.
- `lij_offer_pay_two_shards_over_two_channels_to_the_provider` and `lij_offer_pay_two_shards_and_the_hidden_route_one_node_beyond` — both shapes settled; the fee checked to the millisat.
- `lij_offer_pay_two_shards_and_a_block_arrives_at_the_payee_between_them`
- `lij_offer_pay_a_route_that_hands_too_little_is_refused_before_anything_is_sent`
- `lij_offer_pay_with_no_added_blocks_a_held_payment_is_given_back_at_the_payees_next_block` and `lij_offer_pay_with_the_wallets_added_blocks_a_held_payment_is_kept_and_claimed` — the reason for the 42 added blocks: a payee on this library keeps the SENDER's onion block number as the expiry (`onion_payment.rs`) and gives a held payment back within 39 blocks of it (`channelmanager.rs`, `HTLC_FAIL_BACK_BUFFER`).
- `lij_offer_pay_a_shard_that_can_carry_nothing_is_left_out_and_the_payment_is_paid`

RUN 2026-12-08 on a copy of this tree outside the repo (`--features unsafe_revoked_tx_signing --lib lij_offer_pay`): 10 of 10 pass. CI does not run the library copy's tests.

## `src/blinded_path/message.rs`, `src/offers/flow.rs`, `src/ln/channelmanager.rs` (engine v409 — three functions added, no existing line changed) and `src/ln/lij_offer_stock_tests.rs`, `src/ln/mod.rs` (tests)

No existing line of the library is changed. Three functions are ADDED, each `pub`, each beside the private code it uses:

1. **`BlindedMessagePath::lij_ending_at(via, last_node_id, path_id, blinding_secret, secp_ctx)`** (`src/blinded_path/message.rs`, appended with its small writer `LijStandardHop`) — a route for an onion message that ENDS AT A NODE THAT IS NOT THIS ONE, with every hop encrypted in the standard form of the specification (each hop before the last: field 4, the next node; the last hop: field 6, a path id).
2. **`OffersMessageFlow::lij_create_blinded_payment_paths(...)`** (`src/offers/flow.rs`, after the test twin) — calls the private `create_blinded_payment_paths` and hands back the routes with the block number after which they take no payment (the private function's own arithmetic for `max_cltv_expiry`, read a moment before it).
3. **`ChannelManager::lij_payment_paths_for_hash(amount_msats, payment_secret, payment_context, relative_expiry_seconds)`** (`src/ln/channelmanager.rs`, after the test twin `test_create_blinded_payment_paths`) — calls (2) with this manager's router, entropy and usable channels.

**Why they are here** (BOLT 12 Step 2a, `docs/design/bolt12/step2a-r2.md` finding A and `step2a-r3.md` section 5):

- (1) A wallet's offer is answered by its provider's offers helper while the wallet is closed, so the offer's routes for the ask end AT THE PROVIDER'S NODE. The library's own `BlindedMessagePath::new` encrypts the last hop with the reader's receive key mixed in (`blinded_path/utils.rs` `encrypt_payload`) — a form only the library reads. The provider's node is LND, which decrypts every hop in the standard form and drops what it cannot decrypt (`onionmessage/hop.go` `DecryptBlindedHopData`). Shown live on both boxes 2026-12-08.
- (2), (3) The wallet makes, AHEAD OF TIME, a hidden payment route `[provider → wallet]` for a payment hash of its own (its record from `create_inbound_payment_for_hash`), so that the helper can put it into an invoice later. The library makes such routes only inside its own invoice builders; the maker is private and its public twin exists only under `cfg(test)`.

**What does not change:** how the library builds, reads or pays any route, offer or invoice of its own. Nothing calls the three functions but the engine (`lij-core/src/offers_recv.rs` `build_offer`, `node.rs` `offer_recv_prepare`) and, for (1), the helper's core (`offers-core`).

**The tests** — `src/ln/lij_offer_stock_tests.rs` (compiled only under `cfg(test)`, registered in `src/ln/mod.rs` after `mod lij_offer_pay_tests;`), three, with the library's real nodes payer → provider → wallet, run by hand on the outside copy of the library (`cargo test --features unsafe_revoked_tx_signing --lib lij_offer_stock`: 3 passed):

- one entry is asked, paid and claimed, and the wallet takes no part in the ask — the route comes from (3), carries the entry's number in the payment context's note field (`lij1:<n>`), and that context is checked equal on arrival; the last block is about the entry's life ahead;
- two entries, two asks, two amounts, each paid on its own hash;
- the route for the ask from (1) ends at another node in the standard form: each hop is read the way LND reads it, and the library's own last hop is shown NOT to read that way.

**When the library is updated:** (1) needs `utils::construct_blinded_hops` and the fields 4 and 6 of the onion-message hop data; (2) needs the private `create_blinded_payment_paths` with its seven arguments and the constants `CLTV_FAR_FAR_AWAY`, `LATENCY_GRACE_PERIOD_BLOCKS`; (3) needs `self.flow`, `self.router`, `self.entropy_source`. If the library makes its own maker public, (2) and (3) go.

## `src/ln/channelmanager.rs`, `src/ln/outbound_payment.rs`, `src/offers/flow.rs`, `src/offers/invoice_request.rs`, `src/offers/static_invoice.rs`, `src/blinded_path/message.rs` (engines v412 and v413 — BOLT 12 async payments: one arm of the receiving code changed, thirteen functions added) and `src/ln/lij_offer_jit_tests.rs` (v411), `src/ln/lij_async_tests.rs` (v412), `src/ln/mod.rs` (tests)

Async payments (the wallet repository's `docs/lijox-async-payments-standard-r1.md`): a wallet signs a STATIC invoice for its offer ahead of time; a payer sends a payment on it with a secret the payer picks and its own invoice request inside; the payment waits at the payer's provider until the payee's wallet opens. The library has this built for a node that makes its offers with keys the library derives itself. A LiJ wallet's offer is signed by a key the wallet makes from its 12 words (so that the same offer comes back with the words alone), and a LiJ wallet pays over a route it builds itself. That is what these lines are for.

**THE ONE CHANGED ARM** (`src/ln/channelmanager.rs`, the receiving code, the arm for a payment whose hidden route's own data say `AsyncBolt12Offer` — a route of a static invoice this node made). The library takes the payer's invoice request out of the payment and checks it with `verify_using_recipient_data`, which recomputes the offer's signing key from the library's own key material. For a LiJ wallet's offer that check refuses. The arm now goes on: when the check refuses, the request is still taken if the offer it names carries one of the signing public keys the wallet told the library at its start (`lij_set_own_offer_keys`). With no key told, the arm behaves as the library's own. The amount check that follows is the library's, unchanged. What it lets through: a payment on a static invoice THIS WALLET signed, for an offer of this wallet. It lets through no payment for another node's offer, and no payment that is not on a route of this node's own static invoice.

**The thirteen functions ADDED** (eight things; five of them in two layers), each beside the code it uses; no other existing line is changed:

1. `ChannelManager::lij_set_own_offer_keys(keys)` and `OffersMessageFlow::lij_set_own_offer_keys(keys)` with the field that holds them (`flow.rs`) — the wallet's own offer signing keys, told at each start. Empty: the library's own check alone decides.
2. `OffersMessageFlow::lij_verify_own_offer_request(...)` (`flow.rs`) and `InvoiceRequest::lij_verify_as_own(own_keys)` (`invoice_request.rs`) — the request as a verified one when the offer it names carries one of those keys. Nothing is signed with the result.
3. `OffersMessageFlow::lij_async_payment_paths(...)` (`flow.rs`) and `ChannelManager::lij_async_payment_paths(...)` — the hidden payment routes of a static invoice of this node, made by the library's private makers.
4. `StaticInvoiceBuilder::lij_for_offer_with_keys(offer, payment_paths, message_paths, created_at, keys)` (`static_invoice.rs`) — a static invoice for an offer whose signing key pair the caller holds, with the checks of the library's own `for_offer_using_derived_keys` beside it.
5. `BlindedMessagePath::lij_path_key_at_last(via, blinding_secret, secp_ctx)` (`blinded_path/message.rs`) — the path key a message arrives with at the last node of a route made by `lij_ending_at` (v409). The wallet hands it to its provider, which knows the wallet by it when "a payment is waiting" arrives.
6. `ChannelManager::lij_invoice_request_of(payment_id)` and `OutboundPayments::lij_invoice_request_of(payment_id)` (`outbound_payment.rs`) — the invoice request the library made for an ask, while the ask still waits. Read only.
7. `ChannelManager::lij_send_async_with_route(...)` and `OutboundPayments::lij_send_async_payment(...)` — the twin of `send_payment_with_route` for a payment on a static invoice: over the route the caller built, with the secret the caller picked (the payment hash is its SHA-256) and the payer's invoice request inside the payment. One try. `send_payment_with_route` is not changed, and every other payment of the wallet goes through it as before.
8. (engine v413) `StaticInvoice::lij_is_from_same_offer(invreq)` (`static_invoice.rs`) — the library's own private test, opened to a caller outside the library: is this static invoice for the same offer as the payer's request, byte for byte? The wallet asks it before it keeps a static invoice.

**The tests** (compiled only under `cfg(test)`; registered in `src/ln/mod.rs`): `src/ln/lij_async_tests.rs` (v412; five tests with the library's real nodes and channels: a static invoice signed with the wallet's own key reads back as a payer reads it; a payment on it is refused until the library is told the wallet's own key, then taken with the payer's secret; a request for an offer with another key, and a payment of too little, are refused; a payment held 400 blocks at the provider with 432 blocks added by the payer is taken; the path key at the last node is the one that node is handed); `src/ln/lij_offer_jit_tests.rs` (v411; the provider's own plain payment on an entry's hash, and how many blocks a payment may be held before it reaches the wallet — no line of the library is changed for it).

**When the library is updated:** the changed arm needs the `AsyncBolt12Offer` arm of the receiving code and `verify_using_recipient_data`'s result; (3) needs the private makers of a static invoice's payment routes; (7) needs `find_initial_route`, `pay_route_internal` and `set_max_path_length`. If the library lets a caller name an offer's signing key, the changed arm and (1), (2), (4) go.

### `src/ln/channelmanager.rs`

```diff
@@ -7999,7 +7999,17 @@ where
 									},
 								};
 
+								// LiJ (BOLT 12 Step 3, WAY 2 — DP 2026-12-09 17:49; docs/design/bolt12/step3-r3.md, 2).
+								// THE ONE PLACE OF THE LIBRARY'S RECEIVING CODE THAT IS CHANGED. This block is entered
+								// only by a payment that came over a hidden route whose own data say "async" — a
+								// route of a static invoice this node made. The library's check recomputes the
+								// offer's signing key from its own key material; a LiJ wallet's multiple use invoice
+								// is signed by a key the wallet makes from its 12 words, so that check refuses it.
+								// When it does, the request is still taken if the offer it names carries one of this
+								// wallet's own signing keys (`lij_set_own_offer_keys`; none set: nothing changes).
+								// The amount check below is the library's, unchanged.
 								let verify_opt = invoice_request_opt.and_then(|invreq| {
+									let lij_invreq = invreq.clone();
 									invreq
 										.verify_using_recipient_data(
 											offer_nonce,
@@ -8007,6 +8017,7 @@ where
 											&self.secp_ctx,
 										)
 										.ok()
+										.or_else(|| self.flow.lij_verify_own_offer_request(lij_invreq))
 								});
 								let verified_invreq = match verify_opt {
 									Some(verified_invreq) => {
@@ -13544,6 +13555,73 @@ where
 		)
 	}
 
+	/// LiJ (BOLT 12 Step 3, way 2 — docs/design/bolt12/step3-r3.md, 2): tells the library the signing public keys
+	/// of this wallet's own multiple use invoices. See the `AsyncBolt12Offer` arm of the receiving code. ADDED.
+	pub fn lij_set_own_offer_keys(&self, keys: Vec<PublicKey>) {
+		self.flow.lij_set_own_offer_keys(keys)
+	}
+
+	/// LiJ (BOLT 12 Step 3 — step3-r3.md, 2): the hidden payment routes of a static invoice of this node — see
+	/// `OffersMessageFlow::lij_async_payment_paths`. ADDED beside `lij_payment_paths_for_hash`.
+	pub fn lij_async_payment_paths(
+		&self, offer_nonce: Nonce, relative_expiry_seconds: u32,
+	) -> Result<Vec<crate::blinded_path::payment::BlindedPaymentPath>, ()> {
+		let entropy = &*self.entropy_source;
+
+		self.flow.lij_async_payment_paths(
+			&self.router,
+			entropy,
+			self.list_usable_channels(),
+			offer_nonce,
+			relative_expiry_seconds,
+		)
+	}
+
+	/// LiJ (BOLT 12 Step 3 — step3-r3.md, 3): the invoice request the library made for the ask `payment_id`, while
+	/// that ask still waits for its invoice. Read only. ADDED.
+	pub fn lij_invoice_request_of(&self, payment_id: PaymentId) -> Option<InvoiceRequest> {
+		self.pending_outbound_payments.lij_invoice_request_of(payment_id)
+	}
+
+	/// LiJ (BOLT 12 Step 3 — step3-r3.md, 3): the twin of [`Self::send_payment_with_route`] for a payment on a
+	/// STATIC invoice: over the route the caller built, with the secret the caller picked (the payment hash is its
+	/// SHA-256) and the payer's invoice request inside the payment. One try. ADDED; `send_payment_with_route` is
+	/// not changed.
+	#[rustfmt::skip]
+	pub fn lij_send_async_with_route(
+		&self, mut route: Route, keysend_preimage: PaymentPreimage, invoice_request: &InvoiceRequest,
+		payment_id: PaymentId,
+	) -> Result<PaymentHash, RetryableSendFailure> {
+		let payment_hash = PaymentHash(Sha256::hash(&keysend_preimage.0).to_byte_array());
+		let best_block_height = self.best_block.read().unwrap().height;
+		let _persistence_guard = PersistenceNotifierGuard::notify_on_drop(self);
+		let mut route_params = route.route_params.clone().unwrap_or_else(|| {
+			let (payee_node_id, cltv_delta) = route.paths.first()
+				.and_then(|path| path.hops.last().map(|hop| (hop.pubkey, hop.cltv_expiry_delta as u32)))
+				.unwrap_or_else(|| (PublicKey::from_slice(&[2; 33]).unwrap(), MIN_FINAL_CLTV_EXPIRY_DELTA as u32));
+			let dummy_payment_params = PaymentParameters::from_node_id(payee_node_id, cltv_delta);
+			RouteParameters::from_payment_params_and_value(dummy_payment_params, route.get_total_amount())
+		});
+		// Before it asks its router, the library lowers the longest route it allows by what this payment carries
+		// (the secret and the request) — `find_initial_route`, `set_max_path_length`. The fixed route has to state
+		// the same figure, so it is worked out here first, the same way. A payment too large for the onion is
+		// refused here, before anything is kept.
+		let recipient_onion = RecipientOnionFields::spontaneous_empty();
+		onion_utils::set_max_path_length(
+			&mut route_params, &recipient_onion, Some(keysend_preimage), Some(invoice_request), best_block_height
+		).map_err(|()| RetryableSendFailure::OnionPacketSizeExceeded)?;
+		route.route_params = Some(route_params.clone());
+		let router = FixedRouter::new(route);
+		let logger = WithContext::from(&self.logger, None, None, Some(payment_hash));
+		self.pending_outbound_payments
+			.lij_send_async_payment(payment_id, payment_hash, recipient_onion,
+				keysend_preimage, invoice_request, Retry::Attempts(0),
+				route_params, &&router, self.list_usable_channels(), || self.compute_inflight_htlcs(),
+				&self.entropy_source, &self.node_signer, best_block_height,
+				&self.pending_events, |args| self.send_payment_along_path(args), &logger)
+			.map(|()| payment_hash)
+	}
+
 	/// Gets a fake short channel id for use in receiving [phantom node payments]. These fake scids
 	/// are used when constructing the phantom invoice's route hints.
 	///
```

### `src/ln/outbound_payment.rs`

```diff
@@ -1536,6 +1536,69 @@ impl OutboundPayments {
 		Ok(())
 	}
 
+	/// LiJ (BOLT 12 Step 3 — docs/design/bolt12/step3-r3.md, 3): the twin of
+	/// `send_payment_for_non_bolt12_invoice` for a payment on a STATIC invoice sent over a route the caller built.
+	/// The payment carries the secret its payer picked and the payer's invoice request, which the receiving library
+	/// needs (channelmanager.rs, the `AsyncBolt12Offer` arm). ADDED beside the function it copies; the only
+	/// differences are the two `Some(..)` handed to `find_initial_route` and `pay_route_internal`. No existing line
+	/// is changed.
+	#[rustfmt::skip]
+	pub(super) fn lij_send_async_payment<R: Deref, NS: Deref, ES: Deref, IH, SP, L: Deref>(
+		&self, payment_id: PaymentId, payment_hash: PaymentHash, recipient_onion: RecipientOnionFields,
+		keysend_preimage: PaymentPreimage, invoice_request: &InvoiceRequest, retry_strategy: Retry,
+		mut route_params: RouteParameters, router: &R, first_hops: Vec<ChannelDetails>, inflight_htlcs: IH,
+		entropy_source: &ES, node_signer: &NS, best_block_height: u32,
+		pending_events: &Mutex<VecDeque<(events::Event, Option<EventCompletionAction>)>>, send_payment_along_path: SP,
+		logger: &WithContext<L>,
+	) -> Result<(), RetryableSendFailure>
+	where
+		R::Target: Router,
+		ES::Target: EntropySource,
+		NS::Target: NodeSigner,
+		L::Target: Logger,
+		IH: Fn() -> InFlightHtlcs,
+		SP: Fn(SendAlongPathArgs) -> Result<(), APIError>,
+	{
+		let route = self.find_initial_route(
+			payment_id, payment_hash, &recipient_onion, Some(keysend_preimage), Some(invoice_request),
+			&mut route_params, router, &first_hops, &inflight_htlcs, node_signer, best_block_height, logger,
+		)?;
+
+		let onion_session_privs = self.add_new_pending_payment(payment_hash,
+			recipient_onion.clone(), payment_id, Some(keysend_preimage), &route, Some(retry_strategy),
+			Some(route_params.payment_params.clone()), entropy_source, best_block_height, None)
+			.map_err(|_| {
+				log_error!(logger, "Payment with id {} is already pending. New payment had payment hash {}",
+					payment_id, payment_hash);
+				RetryableSendFailure::DuplicatePayment
+			})?;
+
+		let res = self.pay_route_internal(&route, payment_hash, &recipient_onion,
+			Some(keysend_preimage), Some(invoice_request), None, payment_id, None, &onion_session_privs, false,
+			node_signer, best_block_height, &send_payment_along_path);
+		log_info!(logger, "Sending the payment on a static invoice with id {} and hash {} returned {:?}",
+			payment_id, payment_hash, res);
+		if let Err(e) = res {
+			self.handle_pay_route_err(
+				e, payment_id, payment_hash, route, route_params, onion_session_privs, router, first_hops,
+				&inflight_htlcs, entropy_source, node_signer, best_block_height, pending_events,
+				&send_payment_along_path, logger,
+			);
+		}
+		Ok(())
+	}
+
+	/// LiJ (BOLT 12 Step 3 — step3-r3.md, 3): the invoice request the library made for the ask `payment_id`, while
+	/// that ask still waits for its invoice. Read only. ADDED.
+	pub(super) fn lij_invoice_request_of(&self, payment_id: PaymentId) -> Option<InvoiceRequest> {
+		match self.pending_outbound_payments.lock().unwrap().get(&payment_id) {
+			Some(PendingOutboundPayment::AwaitingInvoice {
+				retryable_invoice_request: Some(request), ..
+			}) => Some(request.invoice_request.clone()),
+			_ => None,
+		}
+	}
+
 	#[rustfmt::skip]
 	fn find_route_and_send_payment<R: Deref, NS: Deref, ES: Deref, IH, SP, L: Deref>(
 		&self, payment_hash: PaymentHash, payment_id: PaymentId, route_params: RouteParameters,
```

### `src/offers/flow.rs`

```diff
@@ -101,6 +101,10 @@ where
 	pending_async_payments_messages: Mutex<Vec<(AsyncPaymentsMessage, MessageSendInstructions)>>,
 	async_receive_offer_cache: Mutex<AsyncReceiveOfferCache>,
 
+	/// LiJ (BOLT 12 Step 3, way 2): the signing public keys of this wallet's own multiple use invoices, told by
+	/// the wallet at each start ([`Self::lij_set_own_offer_keys`]). Empty: the library's own check alone decides.
+	lij_own_offer_keys: Mutex<Vec<PublicKey>>,
+
 	#[cfg(feature = "dnssec")]
 	pub(crate) hrn_resolver: OMNameResolver,
 	#[cfg(feature = "dnssec")]
@@ -143,6 +147,7 @@ where
 			pending_dns_onion_messages: Mutex::new(Vec::new()),
 
 			async_receive_offer_cache: Mutex::new(AsyncReceiveOfferCache::new()),
+			lij_own_offer_keys: Mutex::new(Vec::new()),
 
 			logger,
 		}
@@ -413,6 +418,56 @@ where
 		)?;
 		Ok((paths, last_block))
 	}
+
+	/// LiJ (BOLT 12 Step 3, way 2 — docs/design/bolt12/step3-r3.md, 2): the signing public keys of this wallet's
+	/// own multiple use invoices. ADDED.
+	pub fn lij_set_own_offer_keys(&self, keys: Vec<PublicKey>) {
+		*self.lij_own_offer_keys.lock().unwrap() = keys;
+	}
+
+	/// LiJ (way 2): a payer's request, taken out of an async payment, as a verified one when it names an offer
+	/// with one of this wallet's own signing keys. `None` when no key is set or none matches. ADDED.
+	pub(crate) fn lij_verify_own_offer_request(
+		&self, invoice_request: InvoiceRequest,
+	) -> Option<VerifiedInvoiceRequest> {
+		let keys = self.lij_own_offer_keys.lock().unwrap().clone();
+		if keys.is_empty() {
+			return None;
+		}
+		invoice_request.lij_verify_as_own(&keys).ok()
+	}
+
+	/// LiJ (BOLT 12 Step 3 — step3-r3.md, 2): the hidden payment routes of a STATIC invoice of this node — the
+	/// payment address value that fits any payment hash (`create_for_spontaneous_payment`, as
+	/// [`Self::create_static_invoice_builder`] makes it) and the routes whose own data say "async". ADDED beside
+	/// the private makers, which it calls; no existing line is changed.
+	pub fn lij_async_payment_paths<ES: Deref, R: Deref>(
+		&self, router: &R, entropy_source: ES, usable_channels: Vec<ChannelDetails>,
+		offer_nonce: Nonce, relative_expiry_seconds: u32,
+	) -> Result<Vec<BlindedPaymentPath>, ()>
+	where
+		ES::Target: EntropySource,
+		R::Target: Router,
+	{
+		let payment_secret = inbound_payment::create_for_spontaneous_payment(
+			&self.inbound_payment_key,
+			None,
+			relative_expiry_seconds,
+			self.duration_since_epoch().as_secs(),
+			None,
+		)?;
+		let payment_context =
+			PaymentContext::AsyncBolt12Offer(AsyncBolt12OfferContext { offer_nonce });
+		self.create_blinded_payment_paths(
+			router,
+			entropy_source,
+			usable_channels,
+			None,
+			payment_secret,
+			payment_context,
+			relative_expiry_seconds,
+		)
+	}
 }
 
 fn enqueue_onion_message_with_reply_paths<T: OnionMessageContents + Clone>(
```

### `src/offers/invoice_request.rs`

```diff
@@ -624,6 +624,23 @@ pub struct VerifiedInvoiceRequest {
 	pub keys: Option<Keypair>,
 }
 
+impl InvoiceRequest {
+	/// LiJ (BOLT 12 Step 3, way 2 — DP 2026-12-09 17:49 "Way 2 sounds good"; docs/design/bolt12/step3-r3.md, 2):
+	/// this request as a VERIFIED one when the offer it names carries one of `own_keys` as its signing public key.
+	/// A LiJ wallet's multiple use invoice is signed by a key the wallet makes from its 12 words, not by one the
+	/// library can recompute, so `verify_using_recipient_data` refuses a request for it. ADDED; no existing line is
+	/// changed. `keys` is `None`: nothing is signed with the result — it names the offer and the request's fields.
+	pub(crate) fn lij_verify_as_own(self, own_keys: &[PublicKey]) -> Result<VerifiedInvoiceRequest, ()> {
+		match self.contents.inner.offer.issuer_signing_pubkey() {
+			Some(key) if own_keys.contains(&key) => {
+				let offer_id = OfferId::from_valid_bolt12_tlv_stream(&self.bytes);
+				Ok(VerifiedInvoiceRequest { offer_id, inner: self, keys: None })
+			},
+			_ => Err(()),
+		}
+	}
+}
+
 /// The contents of an [`InvoiceRequest`], which may be shared with an [`Bolt12Invoice`].
 ///
 /// [`Bolt12Invoice`]: crate::offers::invoice::Bolt12Invoice
```

### `src/offers/static_invoice.rs`

```diff
@@ -153,6 +153,31 @@ impl<'a> StaticInvoiceBuilder<'a> {
 		Ok(Self { offer_bytes: &offer.bytes, invoice, keys })
 	}
 
+	/// LiJ (BOLT 12 Step 3, way 2 — docs/design/bolt12/step3-r3.md, 2): a static invoice for an offer whose signing
+	/// key pair the caller holds itself. [`Self::for_offer_using_derived_keys`] recomputes the key pair from the
+	/// library's own key material and refuses an offer made with any other key; a LiJ wallet's multiple use invoice
+	/// is such an offer. ADDED beside it, with its checks; no existing line is changed.
+	pub fn lij_for_offer_with_keys(
+		offer: &'a Offer, payment_paths: Vec<BlindedPaymentPath>,
+		message_paths: Vec<BlindedMessagePath>, created_at: Duration, keys: Keypair,
+	) -> Result<Self, Bolt12SemanticError> {
+		if offer.chains().len() > 1 {
+			return Err(Bolt12SemanticError::UnexpectedChain);
+		}
+		if payment_paths.is_empty() || message_paths.is_empty() || offer.paths().is_empty() {
+			return Err(Bolt12SemanticError::MissingPaths);
+		}
+		let issuer_signing_pubkey =
+			offer.issuer_signing_pubkey().ok_or(Bolt12SemanticError::MissingIssuerSigningPubkey)?;
+		let signing_pubkey = keys.public_key();
+		if signing_pubkey != issuer_signing_pubkey {
+			return Err(Bolt12SemanticError::InvalidSigningPubkey);
+		}
+		let invoice =
+			InvoiceContents::new(offer, payment_paths, message_paths, created_at, signing_pubkey);
+		Ok(Self { offer_bytes: &offer.bytes, invoice, keys })
+	}
+
 	/// Builds an [`UnsignedStaticInvoice`] after checking for valid semantics, returning it along with
 	/// the [`Keypair`] needed to sign it.
 	pub fn build(self) -> Result<(UnsignedStaticInvoice, Keypair), Bolt12SemanticError> {
@@ -424,6 +449,14 @@ impl StaticInvoice {
 			Offer::tlv_stream_iter(invreq.bytes()).map(|tlv_record| tlv_record.record_bytes);
 		invoice_offer_tlv_stream.eq(invreq_offer_tlv_stream)
 	}
+
+	/// LiJ (BOLT 12 Step 3, the paying side — step3-r3.md, 3): the library's own test above, for a caller outside
+	/// the library: is this static invoice for the same offer as the payer's request — the offer's own records, byte
+	/// for byte? The wallet makes it before it keeps a static invoice for Review. ADDED; the test itself is the
+	/// library's, unchanged.
+	pub fn lij_is_from_same_offer(&self, invreq: &InvoiceRequest) -> bool {
+		self.is_from_same_offer(invreq)
+	}
 }
 
 impl InvoiceContents {
```

### `src/blinded_path/message.rs`

```diff
@@ -956,4 +956,30 @@ impl BlindedMessagePath {
 			blinded_hops,
 		})
 	}
+
+	/// LiJ (BOLT 12 Step 3 — step3-r3.md, 2): THE PATH KEY A MESSAGE ARRIVES WITH AT THE LAST NODE of a route made
+	/// by `lij_ending_at(via, last_node_id, .., blinding_secret, ..)`. It is what the last node's software is handed
+	/// with the message, and so what a wallet hands its provider's helper to know the wallet by. With no `via` it
+	/// is the route's first path key. Each node in `via` moves the key on by the rule of the onion message
+	/// format: the next secret is the secret times SHA-256(the path key, the secret shared with that node).
+	pub fn lij_path_key_at_last<T: secp256k1::Signing + secp256k1::Verification>(
+		via: &[PublicKey], blinding_secret: &SecretKey, secp_ctx: &Secp256k1<T>,
+	) -> Result<PublicKey, ()> {
+		use bitcoin::hashes::sha256::Hash as Sha256;
+		use bitcoin::hashes::{Hash, HashEngine};
+		use bitcoin::secp256k1::ecdh::SharedSecret;
+		use bitcoin::secp256k1::Scalar;
+
+		let mut secret = *blinding_secret;
+		for node_id in via {
+			let path_key = PublicKey::from_secret_key(secp_ctx, &secret);
+			let shared = SharedSecret::new(node_id, &secret);
+			let mut sha = Sha256::engine();
+			sha.input(&path_key.serialize()[..]);
+			sha.input(shared.as_ref());
+			let factor = Sha256::from_engine(sha).to_byte_array();
+			secret = secret.mul_tweak(&Scalar::from_be_bytes(factor).map_err(|_| ())?).map_err(|_| ())?;
+		}
+		Ok(PublicKey::from_secret_key(secp_ctx, &secret))
+	}
 }
```

### `src/ln/mod.rs`

```diff
@@ -122,6 +122,14 @@ mod lij_offer_pay_tests;
 #[cfg(test)]
 #[allow(unused_mut)]
 mod lij_offer_stock_tests;
+// LiJ (BOLT 12 Step 2b, S76): the provider's own plain payment on an entry's hash, and how many blocks a payment may
+// be held before it reaches the wallet. Tests only.
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_offer_jit_tests;
+#[cfg(test)]
+#[allow(unused_mut)]
+mod lij_async_tests;
 // LiJ (engine v403, S74): an incomplete payment in parts — listed, and returned for one hash by the wallet's own clock
 // (`lij_incomplete_mpp`, `lij_fail_incomplete_mpp` in channelmanager.rs). The tests of those two additions.
 #[cfg(test)]
```
