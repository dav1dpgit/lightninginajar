// LiJ (engine v402, S74 — DP 2026-12-02 08:49 "What is your proposal for engine v402", 09:39 "Go.").
//
// TESTS ONLY. No line of the library is changed for them. Run by hand on the outside copy of the library:
// `cargo test --features unsafe_revoked_tx_signing --lib lij_claim_same_pass`.
//
// WHAT THEY SHOW, with the library's own test tools:
//
//   The library makes a received payment's `PaymentClaimable` while it processes the waiting HTLCs
//   (`process_pending_htlc_forwards`). The wallet's event pass (`lij-core/src/node.rs` `process_channel_events`) read
//   the events FIRST and processed the waiting HTLCs LAST. A payment that had just arrived therefore got its
//   `PaymentClaimable` at the end of the pass that followed its bytes, and it was claimed by the NEXT pass — in the
//   wallet: the next inbound bytes, or the 1-second tick. Seen on four payments between two phones (the receiving
//   wallet's console tape against its provider's journal, 2026-12-02): the payment lay 0.42, 0.15, 0.89 and 0.21 s
//   in the wallet before it was claimed.
//
//   From engine v402 the pass ALSO processes the waiting HTLCs BEFORE it reads the events. The same pass then sees
//   the `PaymentClaimable` and claims the payment (or fails it back): the answer for the provider is ready when that
//   one pass ends. The call at the end of the pass stays — it is the call that sends a fail-back.
//
//   Each test is played in both orders — the order before v402 (`htlcs_first == false`) and v402's — call for call
//   as the engine makes them. In every test node 0 is the provider and node 1 is the wallet.
//
//     1. a payment the wallet claims;
//     2. a payment the wallet fails back (the engine does this for a payment it holds no secret for, v228);
//     3. a payment over a channel the provider has just opened to the wallet without confirmations (a JIT channel),
//        the wallet accepting it as the engine does (`accept_inbound_channel_from_trusted_peer_0conf`) and running
//        its pass after every message of the opening;
//     4. the same, when no pass could run between the channel's last opening message and the payment's arrival (the
//        early pass gives way when the wallet is busy): `ChannelReady` is still handled BEFORE the payment's
//        `PaymentClaimable`, in one pass. The library puts a new event behind the events already waiting, so the
//        order in which the wallet handles events is the order it was before v402.

use crate::events::{Event, EventsProvider, ReplayEvent};
use crate::ln::channelmanager::{PaymentId, RecipientOnionFields};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::types::payment::{PaymentHash, PaymentPreimage};

use std::sync::Mutex;

/// One event pass of the wallet, call for call as the engine makes it (`process_channel_events`): the events are
/// read; a channel a provider asks to open is accepted inside the reading; a payment that can be claimed is claimed
/// — or, with `claim_with == None`, failed back — after the reading; the waiting HTLCs are processed last.
/// `htlcs_first` is engine v402's one added call: the waiting HTLCs are also processed before the events are read.
/// Returns the names of the events the pass handled, in the order it handled them.
fn event_pass<'a, 'b, 'c>(
	wallet: &Node<'a, 'b, 'c>, htlcs_first: bool, claim_with: Option<PaymentPreimage>,
) -> Vec<&'static str> {
	if htlcs_first {
		wallet.node.process_pending_htlc_forwards();
	}
	let seen: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
	let to_claim: Mutex<Vec<PaymentPreimage>> = Mutex::new(Vec::new());
	let to_fail: Mutex<Vec<PaymentHash>> = Mutex::new(Vec::new());
	wallet.node.process_pending_events(&|event: Event| -> Result<(), ReplayEvent> {
		match event {
			Event::PaymentClaimable { payment_hash, .. } => {
				seen.lock().unwrap().push("PaymentClaimable");
				match claim_with {
					Some(preimage) => to_claim.lock().unwrap().push(preimage),
					None => to_fail.lock().unwrap().push(payment_hash),
				}
			},
			Event::PaymentClaimed { .. } => seen.lock().unwrap().push("PaymentClaimed"),
			Event::HTLCHandlingFailed { .. } => seen.lock().unwrap().push("HTLCHandlingFailed"),
			Event::OpenChannelRequest { temporary_channel_id, counterparty_node_id, .. } => {
				seen.lock().unwrap().push("OpenChannelRequest");
				wallet
					.node
					.accept_inbound_channel_from_trusted_peer_0conf(
						&temporary_channel_id,
						&counterparty_node_id,
						0,
						None,
					)
					.unwrap();
			},
			Event::ChannelPending { .. } => seen.lock().unwrap().push("ChannelPending"),
			Event::ChannelReady { .. } => seen.lock().unwrap().push("ChannelReady"),
			other => panic!("an event these tests do not expect: {:?}", other),
		}
		Ok(())
	});
	for preimage in to_claim.into_inner().unwrap() {
		wallet.node.claim_funds(preimage);
	}
	for hash in to_fail.into_inner().unwrap() {
		wallet.node.fail_htlc_backwards(&hash);
	}
	wallet.node.process_pending_htlc_forwards();
	seen.into_inner().unwrap()
}

/// The provider (node 0) sends the wallet (node 1) a payment over the channel they have; the wallet answers it.
///
/// `the_wallet_claims`: the wallet claims the payment; otherwise it fails it back.
/// `waiting`: events that already wait at the wallet when the payment's first bytes come. With any, the wallet runs
/// NO pass until the payment has arrived (the wallet was busy), and they must be handled before the payment.
fn a_payment_arrives_and_is_answered<'a, 'b, 'c>(
	nodes: &Vec<Node<'a, 'b, 'c>>, htlcs_first: bool, the_wallet_claims: bool,
	waiting: Vec<&'static str>,
) {
	let provider_id = nodes[0].node.get_our_node_id();
	let wallet_id = nodes[1].node.get_our_node_id();
	let amt_msat = 3_000_000;

	let (route, payment_hash, payment_preimage, payment_secret) =
		get_route_and_payment_hash!(nodes[0], nodes[1], amt_msat);
	let claim_with = if the_wallet_claims { Some(payment_preimage) } else { None };
	let onion = RecipientOnionFields::secret_only(payment_secret);
	nodes[0]
		.node
		.send_payment_with_route(route, payment_hash, onion, PaymentId(payment_hash.0))
		.unwrap();
	check_added_monitors(&nodes[0], 1);
	let send = SendEvent::from_node(&nodes[0]);

	// The payment and the provider's signature reach the wallet. A pass that follows these bytes finds nothing to
	// claim: the payment is not the wallet's until the provider has given up its old state (two messages on).
	nodes[1].node.handle_update_add_htlc(provider_id, &send.msgs[0]);
	nodes[1].node.handle_commitment_signed_batch_test(provider_id, &send.commitment_msg);
	check_added_monitors(&nodes[1], 1);
	if waiting.is_empty() {
		assert!(event_pass(&nodes[1], htlcs_first, claim_with).is_empty());
	}
	let (wallet_raa, wallet_cs) = get_revoke_commit_msgs(&nodes[1], &provider_id);
	nodes[0].node.handle_revoke_and_ack(wallet_id, &wallet_raa);
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.handle_commitment_signed_batch_test(wallet_id, &wallet_cs);
	check_added_monitors(&nodes[0], 1);
	let provider_raa = get_event_msg!(nodes[0], MessageSendEvent::SendRevokeAndACK, wallet_id);

	// The provider's last message of the exchange. With it THE PAYMENT HAS ARRIVED at the wallet.
	nodes[1].node.handle_revoke_and_ack(provider_id, &provider_raa);
	check_added_monitors(&nodes[1], 1);

	// THE PASS THAT FOLLOWS THESE BYTES.
	let first_pass = event_pass(&nodes[1], htlcs_first, claim_with);
	if htlcs_first {
		// Engine v402: what waited is handled first, then the payment — in this one pass.
		let mut expected = waiting.clone();
		expected.push("PaymentClaimable");
		assert_eq!(first_pass, expected);
	} else {
		// Before v402: the pass handles what waited and no more. Nothing is claimed, nothing is stored, nothing goes
		// to the provider. The payment lies in the wallet.
		assert_eq!(first_pass, waiting);
		check_added_monitors(&nodes[1], 0);
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		// The NEXT pass — in the wallet: the next inbound bytes, or the 1-second tick.
		assert_eq!(event_pass(&nodes[1], htlcs_first, claim_with), vec!["PaymentClaimable"]);
	}

	// The wallet's answer is ready for the provider.
	check_added_monitors(&nodes[1], 1);
	let mut answer = get_htlc_update_msgs(&nodes[1], &provider_id);
	if the_wallet_claims {
		assert_eq!(answer.update_fulfill_htlcs.len(), 1);
		assert!(answer.update_fail_htlcs.is_empty());
		nodes[0].node.handle_update_fulfill_htlc(wallet_id, answer.update_fulfill_htlcs.remove(0));
		check_added_monitors(&nodes[0], 0);
		assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
		nodes[0].node.handle_commitment_signed_batch_test(wallet_id, &answer.commitment_signed);
		check_added_monitors(&nodes[0], 1);
		let (provider_raa, provider_cs) = get_revoke_commit_msgs(&nodes[0], &wallet_id);

		// The provider's two messages reach the wallet. The wallet's record of the receipt (`PaymentClaimed`) still
		// waits for a pass, and while it waits the library writes nothing for these two messages and sends no answer
		// to them. That is the library's rule, the same before v402 and with it.
		nodes[1].node.handle_revoke_and_ack(provider_id, &provider_raa);
		nodes[1].node.handle_commitment_signed_batch_test(provider_id, &provider_cs);
		check_added_monitors(&nodes[1], 0);
		assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
		// The pass that follows these bytes records the receipt. The two records are then written and the wallet's
		// last message of the exchange goes out.
		assert_eq!(event_pass(&nodes[1], htlcs_first, claim_with), vec!["PaymentClaimed"]);
		check_added_monitors(&nodes[1], 2);
		let wallet_last = get_event_msg!(nodes[1], MessageSendEvent::SendRevokeAndACK, provider_id);
		nodes[0].node.handle_revoke_and_ack(wallet_id, &wallet_last);
		expect_payment_sent!(nodes[0], payment_preimage);
	} else {
		assert!(answer.update_fulfill_htlcs.is_empty());
		assert_eq!(answer.update_fail_htlcs.len(), 1);
		nodes[0].node.handle_update_fail_htlc(wallet_id, &answer.update_fail_htlcs[0]);
		do_commitment_signed_dance(&nodes[0], &nodes[1], &answer.commitment_signed, false, false);
		expect_payment_failed!(nodes[0], payment_hash, true);
		assert_eq!(event_pass(&nodes[1], htlcs_first, claim_with), vec!["HTLCHandlingFailed"]);
	}

	// Nothing is left over: a further pass handles nothing and sends nothing.
	assert!(event_pass(&nodes[1], htlcs_first, claim_with).is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());
	check_added_monitors(&nodes[1], 0);
}

fn do_arrived_payment(htlcs_first: bool, the_wallet_claims: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes(&nodes, 0, 1);

	a_payment_arrives_and_is_answered(&nodes, htlcs_first, the_wallet_claims, Vec::new());
	// A second payment goes the same way.
	a_payment_arrives_and_is_answered(&nodes, htlcs_first, the_wallet_claims, Vec::new());
}

#[test]
fn lij_claim_same_pass_before_v402_an_arrived_payment_is_claimed_one_pass_late() {
	do_arrived_payment(false, true);
}

#[test]
fn lij_claim_same_pass_an_arrived_payment_is_claimed_by_the_pass_that_follows_its_bytes() {
	do_arrived_payment(true, true);
}

#[test]
fn lij_claim_same_pass_before_v402_a_payment_failed_back_goes_back_one_pass_late() {
	do_arrived_payment(false, false);
}

#[test]
fn lij_claim_same_pass_a_payment_failed_back_goes_back_by_the_pass_that_follows_its_bytes() {
	do_arrived_payment(true, false);
}

/// The provider opens a channel to the wallet that needs no confirmation, and pays over it at once.
/// `busy`: no pass of the wallet runs between the channel's last opening message and the payment's arrival.
fn do_payment_over_a_channel_just_opened_without_confirmations(htlcs_first: bool, busy: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut wallet_config = test_default_channel_config();
	wallet_config.manually_accept_inbound_channels = true;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(wallet_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let provider_id = nodes[0].node.get_our_node_id();
	let wallet_id = nodes[1].node.get_our_node_id();

	// The opening, message for message as the library's own `open_zero_conf_channel` plays it; the wallet's part of
	// the events is the engine's pass.
	nodes[0].node.create_channel(wallet_id, 100_000, 10_001, 42, None, None).unwrap();
	let open_channel = get_event_msg!(nodes[0], MessageSendEvent::SendOpenChannel, wallet_id);
	nodes[1].node.handle_open_channel(provider_id, &open_channel);
	assert_eq!(event_pass(&nodes[1], htlcs_first, None), vec!["OpenChannelRequest"]);
	let accept_channel = get_event_msg!(nodes[1], MessageSendEvent::SendAcceptChannel, provider_id);
	assert_eq!(accept_channel.common_fields.minimum_depth, 0);
	nodes[0].node.handle_accept_channel(wallet_id, &accept_channel);

	let (temporary_channel_id, tx, _) =
		create_funding_transaction(&nodes[0], &wallet_id, 100_000, 42);
	nodes[0].node.funding_transaction_generated(temporary_channel_id, wallet_id, tx.clone()).unwrap();
	let funding_created =
		get_event_msg!(nodes[0], MessageSendEvent::SendFundingCreated, wallet_id);
	nodes[1].node.handle_funding_created(provider_id, &funding_created);
	check_added_monitors(&nodes[1], 1);
	assert_eq!(event_pass(&nodes[1], htlcs_first, None), vec!["ChannelPending"]);

	let wallet_signed_and_ready = nodes[1].node.get_and_clear_pending_msg_events();
	assert_eq!(wallet_signed_and_ready.len(), 2);
	let provider_channel_ready = match &wallet_signed_and_ready[0] {
		MessageSendEvent::SendFundingSigned { node_id, msg } => {
			assert_eq!(*node_id, provider_id);
			nodes[0].node.handle_funding_signed(wallet_id, &msg);
			expect_channel_pending_event(&nodes[0], &wallet_id);
			check_added_monitors(&nodes[0], 1);
			assert_eq!(nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0), vec![tx.clone()]);
			get_event_msg!(nodes[0], MessageSendEvent::SendChannelReady, wallet_id)
		},
		_ => panic!("Unexpected event"),
	};
	match &wallet_signed_and_ready[1] {
		MessageSendEvent::SendChannelReady { node_id, msg } => {
			assert_eq!(*node_id, provider_id);
			nodes[0].node.handle_channel_ready(wallet_id, &msg);
			expect_channel_ready_event(&nodes[0], &wallet_id);
		},
		_ => panic!("Unexpected event"),
	}

	// The channel's last opening message reaches the wallet.
	nodes[1].node.handle_channel_ready(provider_id, &provider_channel_ready);
	let waiting = if busy {
		vec!["ChannelReady"]
	} else {
		assert_eq!(event_pass(&nodes[1], htlcs_first, None), vec!["ChannelReady"]);
		Vec::new()
	};
	let provider_update = get_event_msg!(nodes[0], MessageSendEvent::SendChannelUpdate, wallet_id);
	let wallet_update = get_event_msg!(nodes[1], MessageSendEvent::SendChannelUpdate, provider_id);
	nodes[0].node.handle_channel_update(wallet_id, &wallet_update);
	nodes[1].node.handle_channel_update(provider_id, &provider_update);
	assert_eq!(nodes[0].node.list_usable_channels().len(), 1);
	assert_eq!(nodes[1].node.list_usable_channels().len(), 1);
	assert_eq!(nodes[1].node.list_usable_channels()[0].confirmations, Some(0));

	// The payment the channel was opened for.
	a_payment_arrives_and_is_answered(&nodes, htlcs_first, true, waiting);
	// And the next one over the same channel.
	a_payment_arrives_and_is_answered(&nodes, htlcs_first, true, Vec::new());
}

#[test]
fn lij_claim_same_pass_before_v402_a_payment_over_a_channel_just_opened_without_confirmations() {
	do_payment_over_a_channel_just_opened_without_confirmations(false, false);
}

#[test]
fn lij_claim_same_pass_a_payment_over_a_channel_just_opened_without_confirmations() {
	do_payment_over_a_channel_just_opened_without_confirmations(true, false);
}

#[test]
fn lij_claim_same_pass_before_v402_channel_ready_then_the_payment_in_two_passes() {
	do_payment_over_a_channel_just_opened_without_confirmations(false, true);
}

#[test]
fn lij_claim_same_pass_channel_ready_is_handled_before_the_payment_that_follows_it_in_one_pass() {
	do_payment_over_a_channel_just_opened_without_confirmations(true, true);
}
