// LiJ (S73, 2026-11-29 — DP 2026-11-27 22:51 "agreed on all six": ruling 2, "a channel the wallet opened is step two
// (one new rule in the LDK copy: the closing fee fixed before the close begins)"; 2026-11-28 21:40 "Way 2 for a channel
// the wallet opened … Go on all of these now").
//
// TESTS of `channelmanager::lij_fixed_close_fee` and of the two places in `channel.rs` that ask it
// (`calculate_closing_fee_limits`, `closing_signed`).
//
// WHY THE RULE: where the wallet opened a channel it pays that channel's closing fee, out of its own closing output.
// A closing output that is to fund another channel must carry an amount known to the sat BEFORE the close is asked for
// (the other channel is opened for that amount first). So the fee is fixed first, and the wallet signs the close at
// that fee and no other.
//
// WHAT THE OTHER SIDE DOES (read in the public LND code at the tag v0.21.8-beta, lnwallet/chancloser/chancloser.go
// 891–1010 and 1289–1395; the boxes' own patched branch was not read): LND, where it did not open the channel, answers
// the opener's first offer with ITS OWN ideal fee unless the two are equal (`calcCompromiseFee`: "if we haven't sent
// an offer yet, we'll default to our ideal fee"), sends no fee range, and from then on takes any offer within 30 per
// cent of its last one, or else moves its own offer 10 per cent toward the peer's (`feeInAcceptableRange`,
// `ratchetFee`). A wallet that answers each counter-offer with the same proposal is therefore met after some rounds.
// Upstream's rule here would instead take LND's fee when it lies inside the wallet's range (another transaction, another
// amount) or close by force when it lies outside ("Unable to come to consensus about closing feerate").
//
// Node 0 is the wallet, node 1 the provider. The channel is OPENED BY THE WALLET; all but 40,000 sats of it are pushed
// to the provider — 40,000 are the wallet's. (Each test has a channel size of its own: the registry is one for the
// whole test run, and a channel's id follows from its funding.)
//
//   `lij_fixed_closing_fee_is_the_fee_of_the_close`
//       the wallet's first offer is the fixed fee with a range of that one figure; a provider that takes it closes the
//       channel; the wallet's output is its 40,000 less the fee, to the sat.
//   `lij_fixed_closing_fee_stays_when_the_other_side_offers_another`
//       the provider answers with another fee and no range (as LND does). The wallet answers with THE SAME offer — the
//       same fee, the same signature — publishes nothing and keeps the channel. Again on a second counter-offer.
//       The library's two-tick timer still ends a bargaining that does not come to the fee.
//   `lij_fixed_closing_fee_is_not_asked_where_the_other_side_opened`
//       a fee registered for a channel the provider opened changes nothing: the provider pays and names the fee.
//   `lij_fixed_closing_fee_reply`
//       the rule itself.

use crate::events::ClosureReason;
use crate::ln::channelmanager::lij_fixed_close_fee;
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, ClosingSigned, MessageSendEvent, Shutdown};
use crate::ln::types::ChannelId;

use bitcoin::Transaction;

const FEE: u64 = 1_000;

struct Begun {
	chan: ChannelId,
	funding: Transaction,
	shutdown_w: Shutdown,
	shutdown_p: Shutdown,
	/// the wallet's first offer
	first: ClosingSigned,
}

/// The wallet opens the channel, fixes the closing fee, asks for the close; both sides say `shutdown`; the wallet —
/// which opened the channel — makes the first offer.
fn until_the_first_offer<'a, 'b, 'c: 'd, 'd>(nodes: &'a Vec<Node<'b, 'c, 'd>>, size: u64) -> Begun {
	let wallet = nodes[0].node.get_our_node_id();
	let provider = nodes[1].node.get_our_node_id();
	let c = create_announced_chan_between_nodes_with_value(nodes, 0, 1, size, (size - 40_000) * 1000);
	let chan = c.2;
	for n in nodes.iter() {
		let _ = n.tx_broadcaster.txn_broadcast();
	}
	lij_fixed_close_fee::insert(&chan, FEE);
	nodes[0].node.close_channel(&chan, &provider).unwrap();
	let shutdown_w = get_event_msg!(nodes[0], MessageSendEvent::SendShutdown, provider);
	nodes[1].node.handle_shutdown(wallet, &shutdown_w);
	let shutdown_p = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, wallet);
	nodes[0].node.handle_shutdown(provider, &shutdown_p);
	let first = get_event_msg!(nodes[0], MessageSendEvent::SendClosingSigned, provider);
	Begun { chan, funding: c.3, shutdown_w, shutdown_p, first }
}

#[test]
fn lij_fixed_closing_fee_is_the_fee_of_the_close() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let wallet = nodes[0].node.get_our_node_id();
	let provider = nodes[1].node.get_our_node_id();

	let b = until_the_first_offer(&nodes, 123_456);
	assert_eq!(b.first.fee_satoshis, FEE, "the wallet's first offer is the fixed fee");
	let range = b.first.fee_range.clone().expect("the wallet names its range");
	assert_eq!((range.min_fee_satoshis, range.max_fee_satoshis), (FEE, FEE), "and its range is that one figure");

	// a provider that takes the offer: it signs the same transaction and publishes; then the wallet does
	nodes[1].node.handle_closing_signed(wallet, &b.first);
	let (_, echo) = get_closing_signed_broadcast!(nodes[1].node, wallet);
	let echo = echo.expect("the provider answers with its signature for the same fee");
	assert_eq!(echo.fee_satoshis, FEE);
	nodes[0].node.handle_closing_signed(provider, &echo);
	let (_, none) = get_closing_signed_broadcast!(nodes[0].node, provider);
	assert!(none.is_none());

	let published = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(published.len(), 1, "the wallet publishes one transaction");
	let tx = &published[0];
	assert_eq!(tx.input[0].previous_output.txid, b.funding.compute_txid());
	let to_wallet = tx.output.iter().find(|o| o.script_pubkey == b.shutdown_w.scriptpubkey).expect("the wallet's output");
	let to_provider = tx.output.iter().find(|o| o.script_pubkey == b.shutdown_p.scriptpubkey).expect("the provider's output");
	assert_eq!(to_wallet.value.to_sat(), 40_000 - FEE, "the wallet's output is its balance less the fixed fee, to the sat");
	assert_eq!(to_provider.value.to_sat(), 123_456 - 40_000, "the provider's output is whole: the wallet opened the channel and pays");
	assert_eq!(nodes[1].tx_broadcaster.txn_broadcast()[0].compute_txid(), tx.compute_txid());

	check_closed_event!(nodes[0], 1, ClosureReason::LocallyInitiatedCooperativeClosure, [provider], 123456);
	check_closed_event!(nodes[1], 1, ClosureReason::CounterpartyInitiatedCooperativeClosure, [wallet], 123456);
	lij_fixed_close_fee::remove(&b.chan);
	assert_eq!(lij_fixed_close_fee::get(&b.chan), None);
}

#[test]
fn lij_fixed_closing_fee_stays_when_the_other_side_offers_another() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let wallet = nodes[0].node.get_our_node_id();
	let provider = nodes[1].node.get_our_node_id();

	let b = until_the_first_offer(&nodes, 134_567);
	assert_eq!(b.first.fee_satoshis, FEE);

	// THE PROVIDER'S COUNTER-OFFER, as LND makes it: its own fee, no range. Here the provider's own lowest closing fee
	// is set above the wallet's fixed fee (its fee rate times ten) and the wallet's offer is handed over without its
	// range, so the library on the provider's side answers "old style" with its own lowest fee, signed.
	{
		let mut feerate = chanmon_cfgs[1].fee_estimator.sat_per_kw.lock().unwrap();
		*feerate *= 10;
	}
	let mut first_no_range = b.first.clone();
	first_no_range.fee_range = None;
	nodes[1].node.handle_closing_signed(wallet, &first_no_range);
	let mut counter = get_event_msg!(nodes[1], MessageSendEvent::SendClosingSigned, wallet);
	assert!(counter.fee_satoshis > FEE, "the provider offers its own, higher fee ({} sat)", counter.fee_satoshis);
	counter.fee_range = None;
	assert!(nodes[1].tx_broadcaster.txn_broadcast().is_empty());

	// the wallet answers with THE SAME OFFER: the same fee, the same signature. It publishes nothing; the channel stays.
	nodes[0].node.handle_closing_signed(provider, &counter);
	let again = get_event_msg!(nodes[0], MessageSendEvent::SendClosingSigned, provider);
	assert_eq!(again.fee_satoshis, FEE, "the wallet stays at the fixed fee");
	assert_eq!(again.signature, b.first.signature, "it is the same transaction: the same signature");
	let range = again.fee_range.clone().expect("the wallet names its range");
	assert_eq!((range.min_fee_satoshis, range.max_fee_satoshis), (FEE, FEE));
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty(), "nothing is published at the provider's fee");
	assert_eq!(nodes[0].node.list_channels().iter().filter(|c| c.channel_id == b.chan).count(), 1, "the channel is not closed by force");
	assert!(nodes[0].node.get_and_clear_pending_events().is_empty());

	// a second counter-offer (the same message again stands in for it): the same answer
	nodes[0].node.handle_closing_signed(provider, &counter);
	let third = get_event_msg!(nodes[0], MessageSendEvent::SendClosingSigned, provider);
	assert_eq!((third.fee_satoshis, third.signature), (FEE, b.first.signature));
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());

	// THE LIBRARY'S OWN LIMIT STILL HOLDS: a bargaining that has not come to the fee within two of the wallet's timer
	// ticks ends by the wallet's own close by force.
	nodes[0].node.timer_tick_occurred();
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty(), "one tick: the bargaining stands");
	nodes[0].node.timer_tick_occurred();
	check_added_monitors(&nodes[0], 1);
	let published = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(published.len(), 1, "two ticks: the wallet's own close by force");
	assert_eq!(published[0].input[0].previous_output.txid, b.funding.compute_txid());
	let reason = ClosureReason::ProcessingError { err: "closing_signed negotiation failed to finish within two timer ticks".to_string() };
	check_closed_event!(nodes[0], 1, reason, [provider], 134567);
	let _ = nodes[0].node.get_and_clear_pending_msg_events();
	let _ = nodes[1].node.get_and_clear_pending_msg_events();
	let _ = nodes[1].node.get_and_clear_pending_events();
	lij_fixed_close_fee::remove(&b.chan);
}

#[test]
fn lij_fixed_closing_fee_is_not_asked_where_the_other_side_opened() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let wallet = nodes[0].node.get_our_node_id();
	let provider = nodes[1].node.get_our_node_id();

	// the provider opens: 100,000 sats, 40,000 of them the wallet's
	let c = create_announced_chan_between_nodes_with_value(&nodes, 1, 0, 145_678, 40_000_000);
	let chan = c.2;
	for n in nodes.iter() {
		let _ = n.tx_broadcaster.txn_broadcast();
	}
	nodes[0].node.close_channel(&chan, &provider).unwrap();
	let shutdown_w = get_event_msg!(nodes[0], MessageSendEvent::SendShutdown, provider);
	nodes[1].node.handle_shutdown(wallet, &shutdown_w);
	let (shutdown_p, offer_p) = {
		let ev = nodes[1].node.get_and_clear_pending_msg_events();
		assert_eq!(ev.len(), 2, "the provider's shutdown and its first offer: {:?}", ev);
		match (&ev[0], &ev[1]) {
			(MessageSendEvent::SendShutdown { msg: s, .. }, MessageSendEvent::SendClosingSigned { msg: c, .. }) => (s.clone(), c.clone()),
			e => panic!("unexpected: {:?}", e),
		}
	};
	assert_ne!(offer_p.fee_satoshis, FEE, "the provider names its own fee");
	// THE REGISTRY IS ONE FOR THE WHOLE TEST RUN, and both nodes of a test read it (a wallet is alone in its process).
	// So the fee is registered only while the WALLET handles the provider's offer: the provider, which opened this
	// channel, must not find it.
	lij_fixed_close_fee::insert(&chan, FEE);
	nodes[0].node.handle_shutdown(provider, &shutdown_p);
	nodes[0].node.handle_closing_signed(provider, &offer_p);
	lij_fixed_close_fee::remove(&chan);
	let answer = nodes[0]
		.node
		.get_and_clear_pending_msg_events()
		.iter()
		.find_map(|e| match e {
			MessageSendEvent::SendClosingSigned { msg, .. } => Some(msg.clone()),
			_ => None,
		})
		.expect("the wallet answers the provider's offer");
	assert_ne!(answer.fee_satoshis, FEE, "the wallet does not put its fixed fee to a provider that pays the fee itself");
	nodes[1].node.handle_closing_signed(wallet, &answer);
	for e in nodes[1].node.get_and_clear_pending_msg_events() {
		if let MessageSendEvent::SendClosingSigned { msg, .. } = e {
			nodes[0].node.handle_closing_signed(provider, &msg);
		}
	}
	let mut published = nodes[0].tx_broadcaster.txn_broadcast();
	published.extend(nodes[1].tx_broadcaster.txn_broadcast());
	assert!(!published.is_empty(), "the channel closes cooperatively");
	let to_wallet = published[0].output.iter().find(|o| o.script_pubkey == shutdown_w.scriptpubkey).expect("the wallet's output");
	assert_eq!(to_wallet.value.to_sat(), 40_000, "the wallet's output is whole: the provider opened the channel and pays the fee");
	let _ = nodes[0].node.get_and_clear_pending_msg_events();
	let _ = nodes[1].node.get_and_clear_pending_msg_events();
	check_closed_event!(nodes[0], 1, ClosureReason::LocallyInitiatedCooperativeClosure, [provider], 145678);
	check_closed_event!(nodes[1], 1, ClosureReason::CounterpartyInitiatedCooperativeClosure, [wallet], 145678);
}

#[test]
fn lij_fixed_closing_fee_reply() {
	// this side pays the closing fee and a fee is fixed: that fee, whatever the other side offered
	assert_eq!(lij_fixed_close_fee::reply(Some(1_000), true, 400), Some(1_000));
	assert_eq!(lij_fixed_close_fee::reply(Some(1_000), true, 1_000), Some(1_000));
	assert_eq!(lij_fixed_close_fee::reply(Some(1_000), true, 9_999), Some(1_000));
	// no fee fixed, or the other side pays: the ordinary bargaining
	assert_eq!(lij_fixed_close_fee::reply(None, true, 400), None);
	assert_eq!(lij_fixed_close_fee::reply(Some(1_000), false, 400), None);
	// the registry
	let id = ChannelId::from_bytes([7u8; 32]);
	assert_eq!(lij_fixed_close_fee::get(&id), None);
	lij_fixed_close_fee::insert(&id, 777);
	assert_eq!(lij_fixed_close_fee::get(&id), Some(777));
	lij_fixed_close_fee::remove(&id);
	assert_eq!(lij_fixed_close_fee::get(&id), None);
}
