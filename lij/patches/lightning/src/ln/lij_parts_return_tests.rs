// LiJ (engine v403, S74 — DP 2026-12-02 17:08 "Do all A, B, C and D all together now … Go"; the wallet repo's
// docs/design/payments-in-parts/payments-in-parts-r1.md, C).
//
// The tests of the two additions to channelmanager.rs — `lij_incomplete_mpp` and `lij_fail_incomplete_mpp`. Run by
// hand on the outside copy of the library: `cargo test --features unsafe_revoked_tx_signing --lib lij_parts_return`.
//
// WHAT WAS SEEN (2026-12-02): a payment of 120,000 sats left its sender in two parts; one part could not leave, the
// other (20,120 sats) reached the receiving wallet, which cannot claim a part and waited for the rest. The library
// returns such a part at its third timer tick, but the count is kept in memory only and starts at zero whenever the
// manager is read from storage; the wallet was frozen and restarted between ticks and held the part for 54 minutes.
//
// WHAT THE ADDITIONS DO: the wallet can list the payments it holds as parts that do not add up, and return one of
// them now, with the reason the third tick gives. The wallet keeps the time (its own written record, lij-core's
// parts_wait.rs). The tick's own rule is not touched.
//
// The network of every test is the library's own for its `mpp_receive_timeout` test: node 0 pays node 3 in two
// parts, one by node 1 and one by node 2. Node 3 is the wallet.
//
//   1. one part of two arrives: it is listed (what arrived, the total, one part); returned by
//      `lij_fail_incomplete_mpp`, it goes back along its path and the sender is told what the third tick would have
//      told it (MPPTimeout, other parts may remain) — the library's own assertions for its tick, step for step;
//   2. both parts arrive: nothing is listed, `lij_fail_incomplete_mpp` does nothing and says so, and the payment is
//      claimed as ever;
//   3. the second part arrives AFTER the first was listed: the payment is complete, no longer listed, cannot be
//      returned by this call, and is claimed;
//   4. nothing is held under a hash: not listed, not returned;
//   5. the wallet's state is written and read back (a restart) while one part waits: the part is still listed; two
//      ticks after the restart do NOT return it although one tick had passed before (the count started again — the
//      defect seen); `lij_fail_incomplete_mpp` returns it;
//   6. the tick's own rule still works with the additions in place: three ticks return the part, after which nothing
//      is listed and the call does nothing.

use crate::events::HTLCHandlingFailureType;
use crate::ln::channelmanager::{PaymentId, RecipientOnionFields, MPP_TIMEOUT_TICKS};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler};
use crate::ln::onion_utils::LocalHTLCFailureReason;
use crate::ln::types::ChannelId;
use crate::routing::router::Route;
use crate::types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};
use crate::util::ser::Writeable;

/// What every test starts from: the four nodes' channels, and a payment of 200,000 msat from node 0 to node 3 laid
/// out as two parts of 100,000 msat — the first by node 1, the second by node 2.
struct Laid {
	route: Route,
	hash: PaymentHash,
	preimage: PaymentPreimage,
	secret: PaymentSecret,
	chan_13: ChannelId,
	chan_23: ChannelId,
}

fn lay_two_parts<'a, 'b, 'c: 'd, 'd>(nodes: &'a Vec<Node<'b, 'c, 'd>>) -> Laid {
	let node_b_id = nodes[1].node.get_our_node_id();
	let node_c_id = nodes[2].node.get_our_node_id();
	let (chan_1_update, _, _, _) = create_announced_chan_between_nodes(nodes, 0, 1);
	let (chan_2_update, _, _, _) = create_announced_chan_between_nodes(nodes, 0, 2);
	let (chan_3_update, _, chan_13, _) = create_announced_chan_between_nodes(nodes, 1, 3);
	let (chan_4_update, _, chan_23, _) = create_announced_chan_between_nodes(nodes, 2, 3);
	let (mut route, hash, preimage, secret) = get_route_and_payment_hash!(nodes[0], nodes[3], 100_000);
	let path = route.paths[0].clone();
	route.paths.push(path);
	route.paths[0].hops[0].pubkey = node_b_id;
	route.paths[0].hops[0].short_channel_id = chan_1_update.contents.short_channel_id;
	route.paths[0].hops[1].short_channel_id = chan_3_update.contents.short_channel_id;
	route.paths[1].hops[0].pubkey = node_c_id;
	route.paths[1].hops[0].short_channel_id = chan_2_update.contents.short_channel_id;
	route.paths[1].hops[1].short_channel_id = chan_4_update.contents.short_channel_id;
	Laid { route, hash, preimage, secret, chan_13, chan_23 }
}

/// The part node 3 returned goes back by node 1 to node 0, and node 0 is told what the library's own
/// `mpp_receive_timeout` test expects of the third tick: MPPTimeout, other parts may remain.
fn the_part_goes_back_by_node_1<'a, 'b, 'c: 'd, 'd>(
	nodes: &'a Vec<Node<'b, 'c, 'd>>, hash: PaymentHash, chan_13: ChannelId,
) {
	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();
	let node_d_id = nodes[3].node.get_our_node_id();

	let fail = HTLCHandlingFailureType::Receive { payment_hash: hash };
	expect_and_process_pending_htlcs_and_htlc_handling_failed(&nodes[3], &[fail]);

	let htlc_fail_updates = get_htlc_update_msgs!(nodes[3], node_b_id);
	assert_eq!(htlc_fail_updates.update_fail_htlcs.len(), 1);
	nodes[1].node.handle_update_fail_htlc(node_d_id, &htlc_fail_updates.update_fail_htlcs[0]);
	check_added_monitors!(nodes[3], 1);
	commitment_signed_dance!(nodes[1], nodes[3], htlc_fail_updates.commitment_signed, false);

	let fail_type = HTLCHandlingFailureType::Forward { node_id: Some(node_d_id), channel_id: chan_13 };
	expect_and_process_pending_htlcs_and_htlc_handling_failed(&nodes[1], &[fail_type]);

	let htlc_fail_updates = get_htlc_update_msgs!(nodes[1], node_a_id);
	assert_eq!(htlc_fail_updates.update_fail_htlcs.len(), 1);
	nodes[0].node.handle_update_fail_htlc(node_b_id, &htlc_fail_updates.update_fail_htlcs[0]);
	check_added_monitors!(nodes[1], 1);
	commitment_signed_dance!(nodes[0], nodes[1], htlc_fail_updates.commitment_signed, false);

	let conditions = PaymentFailedConditions::new()
		.mpp_parts_remain()
		.expected_htlc_error_data(LocalHTLCFailureReason::MPPTimeout, &[][..]);
	expect_payment_failed_conditions(&nodes[0], hash, false, conditions);
}

#[test]
fn lij_parts_return_1_one_part_of_two_is_listed_and_returned_as_the_third_tick_returns_it() {
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &[None, None, None, None]);
	let nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	let l = lay_two_parts(&nodes);

	assert!(nodes[3].node.lij_incomplete_mpp().is_empty(), "nothing is held before anything is sent");

	let onion = RecipientOnionFields::secret_only(l.secret);
	nodes[0].node.send_payment_with_route(l.route.clone(), l.hash, onion, PaymentId(l.hash.0)).unwrap();
	check_added_monitors(&nodes[0], 2);
	let mut events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 2);

	// the first part only
	let node_1_msgs = remove_first_msg_event_to_node(&node_b_id, &mut events);
	pass_along_path(&nodes[0], &[&nodes[1], &nodes[3]], 200_000, l.hash, Some(l.secret), node_1_msgs, false, None);

	// listed: what arrived, the total the sender named, one part
	assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);
	// the list is read-only: asked twice, the same, and no event or message was made by asking
	assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);
	assert!(nodes[3].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[3].node.get_and_clear_pending_msg_events().is_empty());

	// returned for this one hash — no tick has passed
	assert!(nodes[3].node.lij_fail_incomplete_mpp(&l.hash), "an incomplete payment is returned");
	assert!(nodes[3].node.lij_incomplete_mpp().is_empty(), "and is no longer held");
	the_part_goes_back_by_node_1(&nodes, l.hash, l.chan_13);

	// asked again: nothing is held, nothing is done
	assert!(!nodes[3].node.lij_fail_incomplete_mpp(&l.hash));
	assert!(nodes[3].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[3].node.get_and_clear_pending_msg_events().is_empty());
}

#[test]
fn lij_parts_return_2_a_complete_payment_is_not_listed_and_not_returned_and_is_claimed() {
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &[None, None, None, None]);
	let nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	let node_c_id = nodes[2].node.get_our_node_id();
	let l = lay_two_parts(&nodes);

	let onion = RecipientOnionFields::secret_only(l.secret);
	nodes[0].node.send_payment_with_route(l.route.clone(), l.hash, onion, PaymentId(l.hash.0)).unwrap();
	check_added_monitors(&nodes[0], 2);
	let mut events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 2);
	let node_1_msgs = remove_first_msg_event_to_node(&node_b_id, &mut events);
	pass_along_path(&nodes[0], &[&nodes[1], &nodes[3]], 200_000, l.hash, Some(l.secret), node_1_msgs, false, None);
	let node_2_msgs = remove_first_msg_event_to_node(&node_c_id, &mut events);
	pass_along_path(&nodes[0], &[&nodes[2], &nodes[3]], 200_000, l.hash, Some(l.secret), node_2_msgs, true, None);

	assert!(nodes[3].node.lij_incomplete_mpp().is_empty(), "a complete payment is not listed");
	assert!(!nodes[3].node.lij_fail_incomplete_mpp(&l.hash), "a complete payment is never returned by this call");
	assert!(nodes[3].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[3].node.get_and_clear_pending_msg_events().is_empty());

	let full_path: &[&[_]] = &[&[&nodes[1], &nodes[3]], &[&nodes[2], &nodes[3]]];
	claim_payment_along_route(ClaimAlongRouteArgs::new(&nodes[0], full_path, l.preimage));
}

#[test]
fn lij_parts_return_3_the_second_part_arrives_after_the_first_was_listed_and_the_payment_is_claimed() {
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &[None, None, None, None]);
	let nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	let node_c_id = nodes[2].node.get_our_node_id();
	let l = lay_two_parts(&nodes);

	let onion = RecipientOnionFields::secret_only(l.secret);
	nodes[0].node.send_payment_with_route(l.route.clone(), l.hash, onion, PaymentId(l.hash.0)).unwrap();
	check_added_monitors(&nodes[0], 2);
	let mut events = nodes[0].node.get_and_clear_pending_msg_events();
	let node_1_msgs = remove_first_msg_event_to_node(&node_b_id, &mut events);
	pass_along_path(&nodes[0], &[&nodes[1], &nodes[3]], 200_000, l.hash, Some(l.secret), node_1_msgs, false, None);
	assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);

	// two ticks pass while it waits (the wallet looks at the list at every one of its looks, and does nothing yet)
	nodes[3].node.timer_tick_occurred();
	assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);
	nodes[3].node.timer_tick_occurred();
	assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);

	// the rest arrives
	let node_2_msgs = remove_first_msg_event_to_node(&node_c_id, &mut events);
	pass_along_path(&nodes[0], &[&nodes[2], &nodes[3]], 200_000, l.hash, Some(l.secret), node_2_msgs, true, None);
	assert!(nodes[3].node.lij_incomplete_mpp().is_empty(), "complete: no longer listed");
	assert!(!nodes[3].node.lij_fail_incomplete_mpp(&l.hash), "complete: not returned");

	let full_path: &[&[_]] = &[&[&nodes[1], &nodes[3]], &[&nodes[2], &nodes[3]]];
	claim_payment_along_route(ClaimAlongRouteArgs::new(&nodes[0], full_path, l.preimage));
}

#[test]
fn lij_parts_return_4_nothing_held_under_a_hash_is_not_listed_and_not_returned() {
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &[None, None, None, None]);
	let nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	let _l = lay_two_parts(&nodes);

	assert!(nodes[3].node.lij_incomplete_mpp().is_empty());
	assert!(!nodes[3].node.lij_fail_incomplete_mpp(&PaymentHash([7; 32])));
	assert!(nodes[3].node.get_and_clear_pending_events().is_empty());
	assert!(nodes[3].node.get_and_clear_pending_msg_events().is_empty());
	check_added_monitors(&nodes[3], 0);
}

#[test]
fn lij_parts_return_5_after_a_restart_the_part_is_still_listed_the_ticks_start_again_and_it_can_be_returned() {
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let persister;
	let new_chain_monitor;
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &[None, None, None, None]);
	let node_d_reload;
	let mut nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	let node_c_id = nodes[2].node.get_our_node_id();
	let node_d_id = nodes[3].node.get_our_node_id();
	let l = lay_two_parts(&nodes);

	let onion = RecipientOnionFields::secret_only(l.secret);
	nodes[0].node.send_payment_with_route(l.route.clone(), l.hash, onion, PaymentId(l.hash.0)).unwrap();
	check_added_monitors(&nodes[0], 2);
	let mut events = nodes[0].node.get_and_clear_pending_msg_events();
	let node_1_msgs = remove_first_msg_event_to_node(&node_b_id, &mut events);
	pass_along_path(&nodes[0], &[&nodes[1], &nodes[3]], 200_000, l.hash, Some(l.secret), node_1_msgs, false, None);
	assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);

	// two ticks before the restart: one more would return the part
	for _ in 0..(MPP_TIMEOUT_TICKS - 1) {
		nodes[3].node.timer_tick_occurred();
	}
	assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);
	let _ = nodes[3].node.get_and_clear_pending_msg_events();

	// THE RESTART: the wallet's state is written, the wallet is gone, the state is read back
	nodes[1].node.peer_disconnected(node_d_id);
	nodes[2].node.peer_disconnected(node_d_id);
	nodes[3].node.peer_disconnected(node_b_id);
	nodes[3].node.peer_disconnected(node_c_id);
	let node_d_ser = nodes[3].node.encode();
	let mon_13 = get_monitor!(nodes[3], l.chan_13).encode();
	let mon_23 = get_monitor!(nodes[3], l.chan_23).encode();
	reload_node!(nodes[3], node_d_ser, &[&mon_13, &mon_23], persister, new_chain_monitor, node_d_reload);

	// still held, still listed
	assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);

	reconnect_nodes(ReconnectArgs::new(&nodes[1], &nodes[3]));
	// nothing has gone over the channel with node 2 since it was made: its opening words are sent again on a reconnect
	let mut args_23 = ReconnectArgs::new(&nodes[2], &nodes[3]);
	args_23.send_channel_ready = (true, true);
	args_23.send_announcement_sigs = (true, true);
	reconnect_nodes(args_23);

	// THE DEFECT SEEN: the count started again. Two ticks had passed before the restart; two more pass now — four in
	// all, one more than the rule's three — and the part is STILL held.
	for _ in 0..(MPP_TIMEOUT_TICKS - 1) {
		nodes[3].node.timer_tick_occurred();
	}
	assert_eq!(
		nodes[3].node.lij_incomplete_mpp(),
		vec![(l.hash, 100_000, 200_000, 1)],
		"the ticks before the restart are forgotten: the part is still held after four ticks in all"
	);
	let _ = nodes[3].node.get_and_clear_pending_msg_events();
	assert!(nodes[3].node.get_and_clear_pending_events().is_empty());

	// the wallet's own clock says it is time: returned for this one hash
	assert!(nodes[3].node.lij_fail_incomplete_mpp(&l.hash));
	assert!(nodes[3].node.lij_incomplete_mpp().is_empty());
	the_part_goes_back_by_node_1(&nodes, l.hash, l.chan_13);
}

#[test]
fn lij_parts_return_6_the_ticks_own_rule_is_untouched() {
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &[None, None, None, None]);
	let nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	let l = lay_two_parts(&nodes);

	let onion = RecipientOnionFields::secret_only(l.secret);
	nodes[0].node.send_payment_with_route(l.route.clone(), l.hash, onion, PaymentId(l.hash.0)).unwrap();
	check_added_monitors(&nodes[0], 2);
	let mut events = nodes[0].node.get_and_clear_pending_msg_events();
	let node_1_msgs = remove_first_msg_event_to_node(&node_b_id, &mut events);
	pass_along_path(&nodes[0], &[&nodes[1], &nodes[3]], 200_000, l.hash, Some(l.secret), node_1_msgs, false, None);

	// the wallet looks at the list between the ticks, as it will: looking changes nothing
	for _ in 0..MPP_TIMEOUT_TICKS {
		assert_eq!(nodes[3].node.lij_incomplete_mpp(), vec![(l.hash, 100_000, 200_000, 1)]);
		nodes[3].node.timer_tick_occurred();
	}
	// the third tick returned it
	assert!(nodes[3].node.lij_incomplete_mpp().is_empty());
	assert!(!nodes[3].node.lij_fail_incomplete_mpp(&l.hash), "the tick has already returned it: nothing left to return");
	the_part_goes_back_by_node_1(&nodes, l.hash, l.chan_13);
}
