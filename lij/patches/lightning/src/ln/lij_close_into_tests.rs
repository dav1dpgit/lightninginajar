// LiJ (S73, 2026-11-28 — DP 2026-11-27 22:51 "Regarding the six Way 2 questions, agreed on all six."; 2026-11-28 00:51
// "build and finish the Way 2 as we designed"; docs/design/balance-transfer/balance-transfer-r4.md).
//
// TESTS ONLY. No line of the library is changed by this file; it is compiled only under `cfg(test)`.
//
// The balance transfer between providers, the way called "close into the new channel" (way 2): the closing
// transaction of the wallet's channel with its OLD provider is the funding transaction of a channel the wallet opens
// with its NEW provider. One on-chain transaction; the wallet's whole share, the reserve included, becomes the new
// channel.
//
//   1. the wallet opens a channel with the new provider, sized to its whole balance in the old channel, and learns
//      the new channel's funding address;
//   2. the wallet begins the cooperative close of the old channel and names that funding address as its closing
//      address (possible only where no address was fixed at the opening — engine v395);
//   3. the old provider, which opened the old channel, names the fee and sends its signature. The wallet's signer
//      HOLDS its own: nothing can be published;
//   4. the closing transaction is now known. The wallet tells the new provider "the funding is this transaction, this
//      output"; the new provider signs the wallet's first state of the new channel;
//   5. the wallet releases its signature: the closing transaction is published by both sides — the very transaction
//      the new channel was promised;
//   6. one confirmation: the new channel is open, and a payment passes over it.
//
// What had not been shown before this file: that the library's own hold of a closing signature (`signer_pending_closing`,
// `signer_unblocked`), a close to a named address, and a channel funded by a transaction made elsewhere
// (`unsafe_manual_funding_transaction_generated`) fit together into those six steps, with upstream's own test tools.
//
// Node 0 is the wallet, node 1 the old provider, node 2 the new provider.
//
//   `lij_close_into_the_new_channel`
//       the six steps; the transaction published is the one computed at step 4; the wallet's 40,000 sats are the new
//       channel; a payment of 3,000 sats passes over it.
//   `lij_close_into_held_too_long_ends_by_the_wallets_own_close_by_force`
//       steps 1 to 4 and no release: neither side has published anything and the old provider cannot. THE HOLD HAS A
//       LIMIT OF THE LIBRARY'S OWN: after two of the wallet's timer ticks the wallet's own close by force ends the old
//       channel (its commitment transaction; nothing reaches the new channel's funding address). So the wallet must
//       have the new provider's signature, its record and its kit inside one tick — or the move ends this way.

use crate::chain::transaction::OutPoint;
use crate::events::{ClosureReason, Event};
use crate::ln::chan_utils::ClosingTransaction;
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::ln::script::ShutdownScript;
use crate::ln::types::ChannelId;
use crate::util::config::UserConfig;
use crate::util::test_channel_signer::SignerOp;

use bitcoin::{ScriptBuf, Transaction};

/// The wallet's settings: as upstream's tests, and — as every LiJ wallet since engine v395 — no closing address fixed
/// at a channel's opening.
fn wallet_config() -> UserConfig {
	let mut c = test_default_channel_config();
	c.channel_handshake_config.commit_upfront_shutdown_pubkey = false;
	c
}

/// What steps 1 to 4 leave behind.
struct Held {
	old_chan: ChannelId,
	/// The closing transaction as computed from what both sides have said — not yet signed by the wallet.
	promised: Transaction,
	funding_script: ScriptBuf,
}

/// Steps 1 to 4. The old channel: 100,000 sats opened by the old provider, 40,000 of them the wallet's.
fn until_the_hold<'a, 'b, 'c: 'd, 'd>(nodes: &'a Vec<Node<'b, 'c, 'd>>) -> Held {
	let wallet = nodes[0].node.get_our_node_id();
	let old_provider = nodes[1].node.get_our_node_id();
	let new_provider = nodes[2].node.get_our_node_id();

	let old = create_announced_chan_between_nodes_with_value(nodes, 1, 0, 100_000, 40_000_000);
	let old_chan = old.2;
	for n in nodes.iter() {
		let _ = n.tx_broadcaster.txn_broadcast();
	}

	// 1 — the wallet opens a channel of exactly its balance with the new provider; nothing is funded yet
	let temp = nodes[0].node.create_channel(new_provider, 40_000, 0, 42, None, None).unwrap();
	let open = get_event_msg!(nodes[0], MessageSendEvent::SendOpenChannel, new_provider);
	nodes[2].node.handle_open_channel(wallet, &open);
	let accept = get_event_msg!(nodes[2], MessageSendEvent::SendAcceptChannel, wallet);
	nodes[0].node.handle_accept_channel(new_provider, &accept);
	let funding_script = {
		let events = nodes[0].node.get_and_clear_pending_events();
		assert_eq!(events.len(), 1);
		match &events[0] {
			Event::FundingGenerationReady { temporary_channel_id, channel_value_satoshis, output_script, .. } => {
				assert_eq!(*temporary_channel_id, temp);
				assert_eq!(*channel_value_satoshis, 40_000);
				output_script.clone()
			},
			e => panic!("expected the new channel's funding address, got {:?}", e),
		}
	};

	// 2 — the cooperative close of the old channel begins, with that funding address as the wallet's closing address;
	//     3 — and from here the wallet's signer holds its closing signature
	nodes[0].disable_channel_signer_op(&old_provider, &old_chan, SignerOp::SignClosingTransaction);
	let named = ShutdownScript::try_from(funding_script.clone()).expect("a channel's funding address is a closing address the rules allow");
	nodes[0].node.close_channel_with_feerate_and_script(&old_chan, &old_provider, None, Some(named)).unwrap();
	check_added_monitors(&nodes[0], 1); // the named address is written into the wallet's record of the old channel
	let shutdown_w = get_event_msg!(nodes[0], MessageSendEvent::SendShutdown, old_provider);
	assert_eq!(shutdown_w.scriptpubkey, funding_script);
	nodes[1].node.handle_shutdown(wallet, &shutdown_w);
	// the old provider opened the channel: it answers with its own shutdown AND names the fee, with its signature
	let (shutdown_p, closing_signed_p) = {
		let ev = nodes[1].node.get_and_clear_pending_msg_events();
		assert_eq!(ev.len(), 2, "the old provider's shutdown and its closing_signed: {:?}", ev);
		let s = match &ev[0] {
			MessageSendEvent::SendShutdown { msg, .. } => msg.clone(),
			e => panic!("expected the old provider's shutdown, got {:?}", e),
		};
		let c = match &ev[1] {
			MessageSendEvent::SendClosingSigned { msg, .. } => msg.clone(),
			e => panic!("expected the old provider's closing_signed, got {:?}", e),
		};
		(s, c)
	};
	nodes[0].node.handle_shutdown(old_provider, &shutdown_p);
	nodes[0].node.handle_closing_signed(old_provider, &closing_signed_p);
	// the wallet's signer holds: no message goes out and nothing is published
	let out = nodes[0].node.get_and_clear_pending_msg_events();
	assert!(out.is_empty(), "the wallet says nothing while its signer holds: {:?}", out);
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
	assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty());

	// 4 — the closing transaction is known now: the old channel's funding spent to (a) the wallet's 40,000 sats at the
	//     new channel's funding address — the old provider pays the fee, so the wallet's amount does not depend on it —
	//     and (b) the old provider's 60,000 less the fee it named
	//     WHICH FEE: where the old provider names a range, the library — for a channel the other side opened — asks for
	//     the TOP of that range (channel.rs, `closing_signed`: "propose_fee!(cmp::min(max_fee_satoshis, our_max_fee))");
	//     with no range it takes the fee offered. So the transaction the wallet's signer is asked to sign is not always
	//     the one the old provider sent first. In the engine the signer itself sees the transaction; here it is computed.
	let fee = closing_signed_p.fee_range.as_ref().map(|r| r.max_fee_satoshis).unwrap_or(closing_signed_p.fee_satoshis);
	let promised = ClosingTransaction::new(
		40_000,
		60_000 - fee,
		funding_script.clone(),
		shutdown_p.scriptpubkey.clone(),
		bitcoin::OutPoint { txid: old.3.compute_txid(), vout: 0 },
	)
	.trust()
	.built_transaction()
	.clone();
	let vout = promised.output.iter().position(|o| o.script_pubkey == funding_script).expect("the wallet's output");
	assert_eq!(promised.output[vout].value.to_sat(), 40_000, "the new channel's size to the sat");
	//     "the funding is this transaction, this output" — the new provider signs the wallet's first state
	nodes[0]
		.node
		.unsafe_manual_funding_transaction_generated(temp, new_provider, OutPoint { txid: promised.compute_txid(), index: vout as u16 })
		.unwrap();
	let funding_created = get_event_msg!(nodes[0], MessageSendEvent::SendFundingCreated, new_provider);
	nodes[2].node.handle_funding_created(wallet, &funding_created);
	check_added_monitors(&nodes[2], 1);
	let funding_signed = get_event_msg!(nodes[2], MessageSendEvent::SendFundingSigned, wallet);
	expect_channel_pending_event(&nodes[2], &wallet);
	nodes[0].node.handle_funding_signed(new_provider, &funding_signed);
	check_added_monitors(&nodes[0], 1); // the wallet's record of the new channel, with the new provider's signature
	{
		// the library says the funding may be published now (the wallet does that by releasing its closing signature)
		let events = nodes[0].node.get_and_clear_pending_events();
		assert!(events.iter().any(|e| matches!(e, Event::FundingTxBroadcastSafe { .. })), "{:?}", events);
		assert!(events.iter().any(|e| matches!(e, Event::ChannelPending { .. })), "{:?}", events);
	}
	// still nothing published by anyone
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
	assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty());
	assert!(nodes[2].tx_broadcaster.txn_broadcast().is_empty());

	Held { old_chan, promised, funding_script }
}

#[test]
fn lij_close_into_the_new_channel() {
	let user_cfgs = [Some(wallet_config()), None, None];
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &user_cfgs);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let wallet = nodes[0].node.get_our_node_id();
	let old_provider = nodes[1].node.get_our_node_id();
	let new_provider = nodes[2].node.get_our_node_id();

	let held = until_the_hold(&nodes);

	// 5 — the wallet releases its signature. Its closing_signed goes to the old provider — for the promised transaction
	//     and no other. Where the wallet asked for the top of the old provider's range, the old provider answers with
	//     its own signature for that same transaction and publishes; the wallet then publishes it too.
	nodes[0].enable_channel_signer_op(&old_provider, &held.old_chan, SignerOp::SignClosingTransaction);
	nodes[0].node.signer_unblocked(Some((old_provider, held.old_chan)));
	let closing_signed_w = nodes[0]
		.node
		.get_and_clear_pending_msg_events()
		.iter()
		.find_map(|e| match e {
			MessageSendEvent::SendClosingSigned { msg, .. } => Some(msg.clone()),
			_ => None,
		})
		.expect("the wallet's closing signature goes out when its signer lets go");
	let mut published_w = nodes[0].tx_broadcaster.txn_broadcast();
	nodes[1].node.handle_closing_signed(wallet, &closing_signed_w);
	let published_p = nodes[1].tx_broadcaster.txn_broadcast();
	assert_eq!(published_p.len(), 1, "the old provider publishes once it has the wallet's signature");
	assert_eq!(published_p[0].compute_txid(), held.promised.compute_txid(), "the old provider publishes the transaction the new channel was promised");
	for e in nodes[1].node.get_and_clear_pending_msg_events() {
		if let MessageSendEvent::SendClosingSigned { msg, .. } = e {
			nodes[0].node.handle_closing_signed(old_provider, &msg);
		}
	}
	published_w.extend(nodes[0].tx_broadcaster.txn_broadcast());
	assert_eq!(published_w.len(), 1, "the wallet publishes one transaction");
	assert_eq!(published_w[0].compute_txid(), held.promised.compute_txid(), "the transaction published is the one the new channel was promised");
	let _ = nodes[0].node.get_and_clear_pending_msg_events();
	check_closed_event!(nodes[0], 1, ClosureReason::LocallyInitiatedCooperativeClosure, [old_provider], 100000);
	check_closed_event!(nodes[1], 1, ClosureReason::CounterpartyInitiatedCooperativeClosure, [wallet], 100000);
	let closing_tx = published_w[0].clone();
	assert!(closing_tx.output.iter().any(|o| o.script_pubkey == held.funding_script && o.value.to_sat() == 40_000));

	// 6 — one transaction on the chain: the old channel is closed by it and the new channel is funded by it
	let (channel_ready, new_chan) = create_chan_between_nodes_with_value_confirm(&nodes[0], &nodes[2], &closing_tx);
	let _ = create_chan_between_nodes_with_value_b(&nodes[0], &nodes[2], &channel_ready);
	let chans = nodes[0].node.list_channels();
	assert_eq!(chans.len(), 1, "the wallet has one channel: the new one");
	assert_eq!(chans[0].channel_id, new_chan);
	assert_eq!(chans[0].counterparty.node_id, new_provider);
	assert_eq!(chans[0].channel_value_satoshis, 40_000, "the wallet's whole share of the old channel, its reserve there included, is the new channel");
	assert!(chans[0].is_usable);

	// a payment passes over the new channel
	// (3,000 sats: upstream's test settings let a channel carry at most a tenth of its size in flight — 4,000 sats here)
	send_payment(&nodes[0], &[&nodes[2]], 3_000_000);
	let theirs = nodes[2].node.list_channels();
	assert_eq!(theirs.len(), 1);
	assert_eq!(theirs[0].channel_id, new_chan);
	assert_eq!(theirs[0].lij_value_to_self_msat, 3_000_000, "the new provider holds the 3,000 sats the wallet paid it");
}

#[test]
fn lij_close_into_held_too_long_ends_by_the_wallets_own_close_by_force() {
	let user_cfgs = [Some(wallet_config()), None, None];
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &user_cfgs);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let old_provider = nodes[1].node.get_our_node_id();

	let held = until_the_hold(&nodes);

	// asked again while the signer still holds, the wallet gives nothing; nobody has published
	nodes[0].node.signer_unblocked(Some((old_provider, held.old_chan)));
	assert!(nodes[0].node.get_and_clear_pending_msg_events().iter().all(|e| !matches!(e, MessageSendEvent::SendClosingSigned { .. })));
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
	assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty(), "the old provider cannot publish: it has no signature of the wallet's");

	// THE HOLD HAS A LIMIT, AND IT IS THE LIBRARY'S OWN: a closing negotiation that has not finished within two of the
	// wallet's timer ticks is ended by the wallet's own close by force (channel.rs `timer_check_closing_negotiation_progress`).
	// After the first tick: still nothing.
	nodes[0].node.timer_tick_occurred();
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty(), "one tick: the hold stands");
	assert_eq!(nodes[0].node.list_channels().iter().filter(|c| c.channel_id == held.old_chan).count(), 1);
	// After the second: the wallet publishes its own last state of the old channel — NOT the closing transaction.
	nodes[0].node.timer_tick_occurred();
	check_added_monitors(&nodes[0], 1);
	let published = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(published.len(), 1, "two ticks: the wallet's own close by force");
	assert_ne!(published[0].compute_txid(), held.promised.compute_txid(), "it is the wallet's commitment transaction, not the closing transaction");
	assert_eq!(published[0].input[0].previous_output, held.promised.input[0].previous_output, "it spends the old channel's funding");
	assert!(published[0].output.iter().all(|o| o.script_pubkey != held.funding_script), "nothing is paid to the new channel's funding address: the new channel never comes to exist");
	assert_eq!(nodes[0].node.list_channels().iter().filter(|c| c.channel_id == held.old_chan).count(), 0);
	let reason = ClosureReason::ProcessingError { err: "closing_signed negotiation failed to finish within two timer ticks".to_string() };
	check_closed_event!(nodes[0], 1, reason, [old_provider], 100000);
	let _ = nodes[0].node.get_and_clear_pending_msg_events();
	let _ = nodes[1].node.get_and_clear_pending_msg_events();
	let _ = nodes[1].node.get_and_clear_pending_events();
}
/// A move given up after the hold: what the wallet lists, step by step.
#[test]
fn lij_close_into_given_up_what_the_wallet_lists() {
	use crate::ln::channel_state::ChannelShutdownState;

	let user_cfgs = [Some(wallet_config()), None, None];
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &user_cfgs);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let old_provider = nodes[1].node.get_our_node_id();
	let new_provider = nodes[2].node.get_our_node_id();

	let held = until_the_hold(&nodes);
	// what the page would count as "arriving to lightning": not ready, not shutting down, with a balance
	let reads_as_opening = || {
		nodes[0]
			.node
			.list_channels()
			.into_iter()
			.filter(|c| {
				!c.is_channel_ready
					&& matches!(c.channel_shutdown_state, None | Some(ChannelShutdownState::NotShuttingDown))
					&& c.outbound_capacity_msat > 0
			})
			.count()
	};

	// at the hold: the new channel is the one channel that reads as being opened; the old one is shutting down
	let listed = nodes[0].node.list_channels();
	assert_eq!(listed.len(), 2);
	let new = listed.iter().find(|c| c.counterparty.node_id == new_provider).expect("the new channel");
	let old = listed.iter().find(|c| c.counterparty.node_id == old_provider).expect("the old channel");
	assert!(!new.is_channel_ready && new.confirmations == Some(0) && new.funding_txo.is_some());
	assert_eq!(new.channel_shutdown_state, Some(ChannelShutdownState::NotShuttingDown));
	assert!(!old.is_channel_ready, "a channel whose close has begun is not ready");
	assert_eq!(old.channel_shutdown_state, Some(ChannelShutdownState::NegotiatingClosingFee));
	assert_eq!(reads_as_opening(), 1);
	let new_chan = new.channel_id;

	// the engine's give-up: the new channel is dropped without a broadcast
	nodes[0]
		.node
		.force_close_without_broadcasting_txn(&new_chan, &new_provider, "LiJ: pool channel dropped (test)".to_string())
		.unwrap();
	check_added_monitors(&nodes[0], 1);
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty(), "nothing is published for a channel that was never funded");
	let listed = nodes[0].node.list_channels();
	assert_eq!(listed.len(), 1, "the new channel has left the list at once");
	assert_eq!(listed[0].channel_id, held.old_chan);
	assert_eq!(listed[0].channel_shutdown_state, Some(ChannelShutdownState::NegotiatingClosingFee));
	assert_eq!(reads_as_opening(), 0, "nothing on the list reads as a channel being opened");
	let events = nodes[0].node.get_and_clear_pending_events();
	assert!(events.iter().any(|e| matches!(e, Event::ChannelClosed { reason: ClosureReason::HolderForceClosed { .. }, .. })), "{:?}", events);
	let _ = nodes[0].node.get_and_clear_pending_msg_events();

	// the old channel's close is never signed for the new channel: one tick, nothing; two, the library closes it by force
	nodes[0].node.timer_tick_occurred();
	assert_eq!(nodes[0].node.list_channels().len(), 1);
	assert_eq!(reads_as_opening(), 0);
	nodes[0].node.timer_tick_occurred();
	check_added_monitors(&nodes[0], 1);
	assert_eq!(nodes[0].node.list_channels().len(), 0, "two ticks: the old channel has left the list");
	let published = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(published.len(), 1, "the wallet's own commitment transaction");
	assert_ne!(published[0].compute_txid(), held.promised.compute_txid());
	let reason = ClosureReason::ProcessingError { err: "closing_signed negotiation failed to finish within two timer ticks".to_string() };
	check_closed_event!(nodes[0], 1, reason, [old_provider], 100000);
	let _ = nodes[0].node.get_and_clear_pending_msg_events();

	// its first confirmation changes nothing on the list: there was nothing left to leave
	mine_transaction(&nodes[0], &published[0]);
	assert_eq!(nodes[0].node.list_channels().len(), 0);

	let _ = nodes[0].node.get_and_clear_pending_events();
	let _ = nodes[0].node.get_and_clear_pending_msg_events();
	let _ = nodes[0].tx_broadcaster.txn_broadcast();
	for n in [1usize, 2] {
		let _ = nodes[n].node.get_and_clear_pending_events();
		let _ = nodes[n].node.get_and_clear_pending_msg_events();
		let _ = nodes[n].tx_broadcaster.txn_broadcast();
	}
}
// LiJ (S73, 2026-12-01 — DP 07:53: a channel of his was closed by force by the wallet's own library, "Funding
// transaction was un-confirmed. Locked at 1 confs, now have 0 confs.")
//
// TESTS ONLY. Appended to `lij/patches/lightning/src/ln/lij_close_into_tests.rs` with engine v401 (it uses that
// file's imports). Run by hand on the outside copy of the library:
// `cargo test --features unsafe_revoked_tx_signing --lib lij_one_conf`.
//
// WHAT IT SHOWS, with the library's own test tools and no line of the library changed:
//
//   A channel that needs 1 confirmation, whose funding transaction is given to the library in a block ABOVE the newest
//   block the library knows, is open at once — and is closed by force by the next re-check at a lower height:
//     (a) an OLDER confirmation replayed (`transactions_confirmed` at a height below the newest block makes the
//         library re-check EVERY channel at its newest block), or
//     (b) a tip from a provider that is behind (`best_block_updated` at a height below the funding's block).
//   The reason is word for word the one on his phone.
//
//   Given the block first (`best_block_updated` at the funding's height, then `transactions_confirmed`), the same
//   channel is open and stays open through the same replay. That is the order the engine's chain coordinator keeps
//   on the provider's lane since v231. The independent lane gives the library no block number (one chain server's
//   answer must not move the library's newest block): from v401 a FUNDING above the library's newest block is not
//   handed over on that lane, it waits (`chain_coordinator.rs`, event `FundingHeldAboveBest`).

/// The wallet (node 0) opens a channel to a provider (node 1) that asks for 1 confirmation; the funding is signed,
/// not yet confirmed. `block_first`: the library is told of the funding's block before the transaction in it.
/// `by_tip`: the re-check is a tip below the funding's block; otherwise an older confirmation replayed.
fn do_one_conf_channel_recorded_above_the_newest_block(block_first: bool, by_tip: bool) {
	use crate::chain::Confirm;
	let mut cfg = test_default_channel_config();
	cfg.channel_handshake_config.minimum_depth = 1;
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(cfg.clone()), Some(cfg)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let provider = nodes[1].node.get_our_node_id();

	// some blocks first, so there is a block below the newest one
	connect_blocks(&nodes[0], 10);
	connect_blocks(&nodes[1], 10);
	let funding = create_chan_between_nodes_with_value_init(&nodes[0], &nodes[1], 100_000, 0);
	let newest = nodes[0].node.current_best_block().height;
	assert_eq!(nodes[0].node.list_channels().len(), 1);
	assert!(!nodes[0].node.list_channels()[0].is_channel_ready);

	// the independent chain servers know two blocks more than the provider's tip has brought to this wallet
	let funding_height = newest + 2;
	let header = create_dummy_header(nodes[0].best_block_hash(), 42);
	if block_first {
		nodes[0].node.best_block_updated(&header, funding_height);
	}
	nodes[0].node.transactions_confirmed(&header, &[(0, &funding)], funding_height);
	// 1 confirmation was asked: the wallet says "channel ready" at once
	let _ready = get_event_msg!(nodes[0], MessageSendEvent::SendChannelReady, provider);
	assert_eq!(nodes[0].node.list_channels().len(), 1);
	assert_eq!(nodes[0].node.current_best_block().height, if block_first { funding_height } else { newest });

	// THE RE-CHECK
	if by_tip {
		// a provider one block behind the funding's block sends its tip
		let tip = create_dummy_header(nodes[0].best_block_hash(), 43);
		if block_first {
			// (the engine's ratchet drops a tip below the floor; given all the same, the library would step back —
			// so here the tip that the ratchet lets through is given: the funding's own height)
			nodes[0].node.best_block_updated(&tip, funding_height);
		} else {
			nodes[0].node.best_block_updated(&tip, funding_height - 1);
		}
	} else {
		// an older confirmation is replayed: any transaction, in a block below the newest block the library knew
		// (a transaction that has nothing to do with this channel: no input of it spends anything of the channel's)
		let other = bitcoin::Transaction { version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO, input: vec![], output: vec![] };
		let old = create_dummy_header(nodes[0].best_block_hash(), 7);
		nodes[0].node.transactions_confirmed(&old, &[(0, &other)], newest - 1);
	}

	if block_first {
		assert_eq!(nodes[0].node.list_channels().len(), 1, "given the block first, the channel stays open");
		assert!(nodes[0].node.get_and_clear_pending_events().iter().all(|e| !matches!(e, Event::ChannelClosed { .. })));
	} else {
		assert_eq!(nodes[0].node.list_channels().len(), 0, "recorded above the newest block, the channel is closed by force");
		let reason = ClosureReason::ProcessingError { err: "Funding transaction was un-confirmed. Locked at 1 confs, now have 0 confs.".to_string() };
		check_closed_event!(nodes[0], 1, reason, [provider], 100000);
		check_added_monitors(&nodes[0], 1);
		assert_eq!(nodes[0].tx_broadcaster.txn_broadcast().len(), 1, "the wallet's own commitment transaction is published");
	}
	for n in 0..2 {
		let _ = nodes[n].node.get_and_clear_pending_events();
		let _ = nodes[n].node.get_and_clear_pending_msg_events();
		let _ = nodes[n].tx_broadcaster.txn_broadcast();
	}
}

#[test]
fn lij_one_conf_channel_recorded_above_the_newest_block_is_closed_by_an_older_confirmation_replayed() {
	do_one_conf_channel_recorded_above_the_newest_block(false, false);
}

#[test]
fn lij_one_conf_channel_recorded_above_the_newest_block_is_closed_by_a_tip_that_is_behind() {
	do_one_conf_channel_recorded_above_the_newest_block(false, true);
}

#[test]
fn lij_one_conf_channel_given_its_block_first_stays_open() {
	do_one_conf_channel_recorded_above_the_newest_block(true, false);
	do_one_conf_channel_recorded_above_the_newest_block(true, true);
}
