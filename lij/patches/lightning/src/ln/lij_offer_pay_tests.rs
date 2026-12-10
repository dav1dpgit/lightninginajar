#![cfg_attr(rustfmt, rustfmt_skip)]
// LiJ (BOLT 12 Step 1, S76 — DP 2026-12-08 06:51 "Fold it in now and test it well."; 06:56 "Be thoughtful on your
// work; you are touching a lot of payment rails.").
//
// TESTS ONLY. No line of the library is changed for them. Run by hand on the outside copy of the library:
// `cargo test --features unsafe_revoked_tx_signing --lib lij_offer_pay`.
//
// WHAT THEY SHOW, with the library's own test tools (real nodes, real channels, real hidden routes made by the
// payee): A PAYMENT TO A HIDDEN ROUTE, SENT WITH A ROUTE THE WALLET BUILT ITSELF, IS PAID.
//
// The wallet's engine does not let the library find routes. It asks its provider for a route and sends with
// `send_payment_with_route`. For an offer's invoice the engine treats the payment, through all of its existing send
// code, as a plain payment to the FIRST NODE of the invoice's hidden route — the amount being what must arrive
// there (the payee's amount and the hidden route's fee). That is the "open form": the last hop is the hidden
// route's first node and carries, as the engine's routes always do on their last hop, the amount it is handed.
// Only at the last moment before the payment is handed to the library the hidden end is put on (`hide_ends`,
// lij-core/src/offers.rs — mirrored below, same arithmetic): the last hop's amount becomes the hidden route's fee,
// its block delta the hidden route's, and the route gets its tail.
//
// In every test node 0 is the wallet and node 1 is its provider.
//
//   1. the hidden route starts at the provider (the wallet's route is its one hop) — paid and settled, the fees
//      checked to the millisat by the library's own claim helper;
//   2. the hidden route starts one node beyond the provider (the provider's route answer has one hop) — the same;
//   3. the route answer hands the first node MORE than is needed (an answer for a larger whole-sat amount): the
//      surplus is NOT sent — the payee gets the exact amount, the hidden route its exact fee;
//   4. a payment in two shards over the wallet's two channels to its provider, the hidden route starting at the
//      provider — ONE payment of the exact amount at the payee, settled back to the wallet, fee to the millisat;
//   5. the same in two shards, the hidden route starting one node beyond the provider;
//   6. an open-form route that hands the first node too little is refused before anything is sent;
//   7. WHY THE WALLET ADDS BLOCKS (`OFFER_EXCESS_BLOCKS`): a payee built on this library keeps, as the HTLC's
//      expiry, the height the SENDER wrote into the onion (onion_payment.rs `incoming_cltv_expiry:
//      onion_cltv_expiry`), and at each new block gives back every held HTLC within 39 blocks of it
//      (channelmanager.rs, `height >= htlc.cltv_expiry - HTLC_FAIL_BACK_BUFFER`). For a hidden route the sender
//      writes its own block height and no more (BOLT 4), so with no added blocks a payment the payee has not yet
//      claimed is given back at the payee's NEXT block. Shown here both ways: no added blocks — given back;
//      the wallet's added blocks — kept and claimed;
//   8. two shards with the added blocks, and a block arrives at the payee between them — still one payment.
//   9. two shards of which one is a single sat against a base fee of a sat: it can carry nothing, is left out, and
//      the payment is paid by the other alone.

use crate::blinded_path::payment::BlindedPaymentPath;
use crate::blinded_path::IntroductionNode;
use crate::events::Event;
use crate::ln::blinded_payment_tests::blinded_payment_path;
use crate::ln::channelmanager::{PaymentId, RecipientOnionFields, MIN_FINAL_CLTV_EXPIRY_DELTA};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::routing::router::{BlindedTail, Path, PaymentParameters, Route, RouteHop, RouteParameters};
use crate::types::features::{ChannelFeatures, NodeFeatures};
use crate::types::payment::PaymentHash;
use crate::util::config::UserConfig;

// ── the mirror of lij-core/src/offers.rs (the hidden route's fee, the share a handed amount pays for, the hidden end) ──

/// The blocks the wallet adds to a payment over a hidden route (see 7 above): the library's own smallest final
/// delta — the number its payee's give-back rule was written around.
const OFFER_EXCESS_BLOCKS: u32 = MIN_FINAL_CLTV_EXPIRY_DELTA as u32;

fn hidden_fee_msat(base: u32, ppm: u32, amount_msat: u64) -> u64 {
	base as u64 + amount_msat * ppm as u64 / 1_000_000
}

/// The most that can arrive at the payee when `handed_msat` reaches the hidden route's first node.
fn share_for_handed(base: u32, ppm: u32, handed_msat: u64) -> Option<u64> {
	if handed_msat <= base as u64 { return None; }
	let mut s = ((handed_msat - base as u64) as u128 * 1_000_000 / (1_000_000 + ppm as u128)) as u64;
	while s > 0 && s + hidden_fee_msat(base, ppm, s) > handed_msat { s -= 1; }
	while (s + 1) + hidden_fee_msat(base, ppm, s + 1) <= handed_msat { s += 1; }
	if s == 0 { None } else { Some(s) }
}

/// Put the hidden end on the paths — the engine's `hide_ends`, the same steps. Each path comes in the open form: its
/// last hop is the hidden route's first node, with the amount it is handed as its `fee_msat`. After it the payee gets
/// exactly `amount_msat` over all the paths, the hidden route exactly its fee for each share, and nothing a path was
/// handed beyond that is sent. A path that cannot carry the hidden route's least amount, and a path that is not
/// needed, are left out.
fn hide_ends(paths: &mut Vec<Path>, hidden: &BlindedPaymentPath, amount_msat: u64, excess_blocks: u32) -> Result<(), String> {
	let first = match hidden.introduction_node() { IntroductionNode::NodeId(pk) => *pk, _ => return Err("first node by channel number".into()) };
	let (base, ppm) = (hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths);
	let (least, most) = (hidden.payinfo.htlc_minimum_msat.max(1), hidden.payinfo.htlc_maximum_msat);
	if paths.is_empty() || amount_msat == 0 { return Err("no path or no amount".into()); }
	let mut shares = Vec::with_capacity(paths.len());
	for p in paths.iter() {
		if p.blinded_tail.is_some() { return Err("a path already has a hidden end".into()); }
		let last = p.hops.last().ok_or_else(|| "a path with no hop".to_string())?;
		if last.pubkey != first { return Err("a path does not end at the hidden route's first node".into()); }
		let can = share_for_handed(base, ppm, last.fee_msat).unwrap_or(0);
		shares.push(if can < least { 0 } else { can.min(most) });
	}
	let total: u64 = shares.iter().sum();
	if total < amount_msat { return Err(format!("the paths pay for {} msat at the payee; {} msat is owed", total, amount_msat)); }
	// down to the amount: a whole path that is not needed goes first (the smallest), then off the largest share
	let mut over = total - amount_msat;
	while over > 0 {
		let whole = (0..shares.len()).filter(|i| shares[*i] > 0 && shares[*i] <= over).min_by_key(|i| (shares[*i], *i));
		if let Some(i) = whole { over -= shares[i]; shares[i] = 0; continue; }
		let i = (0..shares.len()).max_by_key(|i| (shares[*i], core::cmp::Reverse(*i))).unwrap();
		let cut = over.min(shares[i].saturating_sub(least));
		if cut == 0 { return Err("the shares cannot be brought down to the amount".into()); }
		shares[i] -= cut; over -= cut;
	}
	let mut i = 0usize;
	paths.retain(|_| { let keep = shares[i] > 0; i += 1; keep });
	for (p, share) in paths.iter_mut().zip(shares.iter().filter(|s| **s > 0)) {
		let last = p.hops.last_mut().unwrap();
		let fee = hidden_fee_msat(base, ppm, *share);
		assert!(*share + fee <= last.fee_msat);
		last.fee_msat = fee;
		last.cltv_expiry_delta = hidden.payinfo.cltv_expiry_delta as u32 + excess_blocks;
		p.blinded_tail = Some(BlindedTail {
			trampoline_hops: vec![], hops: hidden.blinded_hops().to_vec(), blinding_point: hidden.blinding_point(),
			excess_final_cltv_expiry_delta: excess_blocks, final_value_msat: *share,
		});
	}
	Ok(())
}

// ── the engine's open form, as its existing code builds it ──

fn hop(node: &Node, scid: u64, fee_msat: u64, cltv_expiry_delta: u32) -> RouteHop {
	RouteHop { pubkey: node.node.get_our_node_id(), node_features: NodeFeatures::empty(), short_channel_id: scid,
		channel_features: ChannelFeatures::empty(), fee_msat, cltv_expiry_delta, maybe_announced_channel: true }
}
/// The wallet's own hop in front of the provider's route answer (apply_lsp_route_and_send's block): the provider's
/// fee on everything it passes on, the provider's block delta for the channel it passes it into.
fn with_own_hop(provider: &Node, own_scid: u64, mut answer: Vec<RouteHop>, upd_out_of_provider: &msgs::UnsignedChannelUpdate) -> Path {
	let forwarded: u64 = answer.iter().map(|h| h.fee_msat).sum();
	let own_fee = upd_out_of_provider.fee_base_msat as u64 + forwarded * upd_out_of_provider.fee_proportional_millionths as u64 / 1_000_000;
	answer.insert(0, hop(provider, own_scid, own_fee, upd_out_of_provider.cltv_expiry_delta as u32));
	Path { hops: answer, blinded_tail: None }
}
fn leaves(paths: &[Path]) -> u64 {
	paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).sum::<u64>() + p.blinded_tail.as_ref().map(|t| t.final_value_msat).unwrap_or(0)).sum()
}
fn scid_between(a: &Node, b: &Node, nth: usize) -> u64 {
	a.node.list_usable_channels().iter().filter(|c| c.counterparty.node_id == b.node.get_our_node_id())
		.nth(nth).expect("a channel").short_channel_id.unwrap()
}
/// Every node forwards for 1,000 msat and 2,500 millionths, and lets a whole channel be in flight.
fn cfg() -> UserConfig {
	let mut c = test_default_channel_config();
	c.channel_config.forwarding_fee_proportional_millionths = 2_500;
	c.channel_handshake_config.max_inbound_htlc_value_in_flight_percent_of_channel = 100;
	c
}
/// All nodes at one block height, well above the library's 39-block give-back distance (a real chain always is).
fn level_and_raise(nodes: &Vec<Node>) {
	let top = nodes.iter().map(|n| n.best_block_info().1).max().unwrap() + 200;
	for n in nodes.iter() { let h = n.best_block_info().1; connect_blocks(n, top - h); }
}
/// The route is handed to the library WITH its parameters: the payee is the hidden route, so the library's own
/// books (a hidden end that failed, the onion's room) are kept about the true payee. With no parameters the library
/// makes up a payee from the last open hop and, when such a payment fails inside the hidden route, finds no hidden
/// route in its books (router.rs `insert_previously_failed_blinded_path`). The onion's room is set by the library's
/// own public call first (`RouteParameters::set_max_path_length`) — the library sets it again when it sends and
/// expects to find the same parameters on the route (outbound_payment.rs `find_initial_route`).
fn send(payer: &Node, paths: Vec<Path>, hash: PaymentHash, hidden: &BlindedPaymentPath) -> Result<(), String> {
	let amount: u64 = paths.iter().map(|p| p.final_value_msat()).sum();
	let onion = RecipientOnionFields::spontaneous_empty();
	let mut params = RouteParameters::from_payment_params_and_value(PaymentParameters::blinded(vec![hidden.clone()]), amount);
	params.set_max_path_length(&onion, false, payer.best_block_info().1).map_err(|()| "the onion has no room for this hidden route".to_string())?;
	payer.node.send_payment_with_route(Route { paths, route_params: Some(params) }, hash, onion, PaymentId(hash.0))
		.map_err(|e| format!("{:?}", e))
}
/// Carry every waiting message to its node until no node has anything left to say; the events each node raised.
fn settle(nodes: &Vec<Node>) -> Vec<Vec<Event>> {
	let mut seen: Vec<Vec<Event>> = nodes.iter().map(|_| Vec::new()).collect();
	for _ in 0..400 {
		let mut moved = false;
		for i in 0..nodes.len() {
			nodes[i].node.process_pending_htlc_forwards();
			let evs = nodes[i].node.get_and_clear_pending_events();
			if !evs.is_empty() { moved = true; seen[i].extend(evs); }
			let from = nodes[i].node.get_our_node_id();
			for m in nodes[i].node.get_and_clear_pending_msg_events() {
				moved = true;
				match m {
					MessageSendEvent::UpdateHTLCs { node_id, updates, .. } => {
						let to = nodes.iter().find(|n| n.node.get_our_node_id() == node_id).unwrap();
						for a in updates.update_add_htlcs.iter() { to.node.handle_update_add_htlc(from, a); }
						for f in updates.update_fulfill_htlcs.into_iter() { to.node.handle_update_fulfill_htlc(from, f); }
						for f in updates.update_fail_htlcs.iter() { to.node.handle_update_fail_htlc(from, f); }
						for f in updates.update_fail_malformed_htlcs.iter() { to.node.handle_update_fail_malformed_htlc(from, f); }
						to.node.handle_commitment_signed_batch_test(from, &updates.commitment_signed);
					},
					MessageSendEvent::SendRevokeAndACK { node_id, msg } => {
						let to = nodes.iter().find(|n| n.node.get_our_node_id() == node_id).unwrap();
						to.node.handle_revoke_and_ack(from, &msg);
					},
					other => panic!("a message this test does not carry: {:?}", other),
				}
			}
		}
		for n in nodes.iter() { n.chain_monitor.added_monitors.lock().unwrap().clear(); }
		if !moved { return seen; }
	}
	panic!("the nodes never went quiet");
}
fn sent_fee(events: &[Event], hash: PaymentHash) -> Option<u64> {
	events.iter().find_map(|e| match e { Event::PaymentSent { payment_hash, fee_paid_msat, .. } if *payment_hash == hash => *fee_paid_msat, _ => None })
}
fn forwarded_fees(events: &[Event]) -> Vec<u64> {
	events.iter().filter_map(|e| match e { Event::PaymentForwarded { total_fee_earned_msat, .. } => *total_fee_earned_msat, _ => None }).collect()
}

// ── 1 ──
#[test]
fn lij_offer_pay_the_hidden_route_starts_at_the_provider() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[Some(cfg()), Some(cfg()), Some(cfg())]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	let upd_1_2 = create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 1_000_000, 0).0.contents;
	level_and_raise(&nodes);

	let amt_msat = 5_000_123;
	let (preimage, hash, secret) = get_payment_preimage_hash(&nodes[2], Some(amt_msat), None);
	// the payee's hidden route: provider (node 1) → payee (node 2)
	let hidden = blinded_payment_path(secret, 1, 1_0000_0000, vec![nodes[1].node.get_our_node_id(), nodes[2].node.get_our_node_id()], &[&upd_1_2], &chanmon_cfgs[2].keys_manager);
	assert_eq!((hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths), (1_000, 2_500));
	let must_arrive = amt_msat + hidden_fee_msat(1_000, 2_500, amt_msat);
	assert_eq!(must_arrive, 5_000_123 + 1_000 + 12_500);

	// the engine's open form for a destination that IS the provider (v222): one hop, the amount handed, the final delta
	let delta = hidden.payinfo.cltv_expiry_delta as u32 + OFFER_EXCESS_BLOCKS;
	let mut paths = vec![Path { hops: vec![hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 0), must_arrive, delta)], blinded_tail: None }];
	hide_ends(&mut paths, &hidden, amt_msat, OFFER_EXCESS_BLOCKS).unwrap();
	assert_eq!(paths[0].final_value_msat(), amt_msat);
	assert_eq!(paths[0].hops[0].fee_msat, must_arrive - amt_msat);
	assert_eq!(leaves(&paths), must_arrive, "what leaves the wallet is what the open form said");

	send(&nodes[0], paths, hash, &hidden).unwrap();
	check_added_monitors(&nodes[0], 1);
	pass_along_route(&nodes[0], &[&[&nodes[1], &nodes[2]]], amt_msat, hash, secret);   // the payee sees exactly amt_msat
	claim_payment(&nodes[0], &[&nodes[1], &nodes[2]], preimage);                       // every fee checked to the msat
}

// ── 2 and 3 ──
fn do_one_node_beyond(handed_extra_msat: u64) {
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &[Some(cfg()), Some(cfg()), Some(cfg()), Some(cfg())]);
	let nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	let upd_1_2 = create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 1_000_000, 0).0.contents;
	let upd_2_3 = create_announced_chan_between_nodes_with_value(&nodes, 2, 3, 1_000_000, 0).0.contents;
	level_and_raise(&nodes);

	let amt_msat = 7_000_456;
	let (preimage, hash, secret) = get_payment_preimage_hash(&nodes[3], Some(amt_msat), None);
	// the payee's hidden route: node 2 (its first node) → payee (node 3)
	let hidden = blinded_payment_path(secret, 1, 1_0000_0000, vec![nodes[2].node.get_our_node_id(), nodes[3].node.get_our_node_id()], &[&upd_2_3], &chanmon_cfgs[3].keys_manager);
	let must_arrive = amt_msat + hidden_fee_msat(hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths, amt_msat);

	// the provider's route answer for "node 2, must_arrive": one hop, the amount handed; then the wallet's own hop
	let delta = hidden.payinfo.cltv_expiry_delta as u32 + OFFER_EXCESS_BLOCKS;
	let answer = vec![hop(&nodes[2], scid_between(&nodes[1], &nodes[2], 0), must_arrive + handed_extra_msat, delta)];
	let mut paths = vec![with_own_hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 0), answer, &upd_1_2)];
	let open_form_leaves: u64 = paths[0].hops.iter().map(|h| h.fee_msat).sum();
	hide_ends(&mut paths, &hidden, amt_msat, OFFER_EXCESS_BLOCKS).unwrap();
	assert_eq!(paths[0].final_value_msat(), amt_msat, "the payee's exact amount, whatever the answer handed");
	assert_eq!(paths[0].hops[1].fee_msat, must_arrive - amt_msat, "the hidden route's exact fee");
	assert_eq!(leaves(&paths), open_form_leaves - handed_extra_msat, "the surplus is not sent");

	send(&nodes[0], paths, hash, &hidden).unwrap();
	check_added_monitors(&nodes[0], 1);
	pass_along_route(&nodes[0], &[&[&nodes[1], &nodes[2], &nodes[3]]], amt_msat, hash, secret);
	let one_path: &[&Node] = &[&nodes[1], &nodes[2], &nodes[3]];
	let the_route: &[&[&Node]] = &[one_path];
	let mut args = ClaimAlongRouteArgs::new(&nodes[0], the_route, preimage);
	// the wallet's own hop was priced on the larger handed amount: the provider may earn a millisat more than its price
	if handed_extra_msat > 0 { args = args.allow_1_msat_fee_overpay(); }
	claim_payment_along_route(args);
}
#[test]
fn lij_offer_pay_the_hidden_route_starts_one_node_beyond_the_provider() { do_one_node_beyond(0); }
#[test]
fn lij_offer_pay_an_answer_that_hands_more_than_needed_does_not_send_the_surplus() { do_one_node_beyond(544); }

// ── 4, 5 and 8 ──
fn do_two_shards(one_node_beyond: bool, a_block_between: bool) {
	let n = if one_node_beyond { 4 } else { 3 };
	let chanmon_cfgs = create_chanmon_cfgs(n);
	let node_cfgs = create_node_cfgs(n, &chanmon_cfgs);
	let cfgs: Vec<Option<UserConfig>> = (0..n).map(|_| Some(cfg())).collect();
	let node_chanmgrs = create_node_chanmgrs(n, &node_cfgs, &cfgs);
	let nodes = create_network(n, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 200_000, 0);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 200_000, 0);
	let upd_1_2 = create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 1_000_000, 0).0.contents;
	let upd_2_3 = if one_node_beyond { Some(create_announced_chan_between_nodes_with_value(&nodes, 2, 3, 1_000_000, 0).0.contents) } else { None };
	level_and_raise(&nodes);
	let payee = n - 1;

	// more than either of the wallet's channels can send alone
	let amt_msat = 250_000_777;
	let (preimage, hash, secret) = get_payment_preimage_hash(&nodes[payee], Some(amt_msat), None);
	let hidden = if one_node_beyond {
		blinded_payment_path(secret, 1, 1_0000_0000_0000, vec![nodes[2].node.get_our_node_id(), nodes[3].node.get_our_node_id()], &[upd_2_3.as_ref().unwrap()], &chanmon_cfgs[3].keys_manager)
	} else {
		blinded_payment_path(secret, 1, 1_0000_0000_0000, vec![nodes[1].node.get_our_node_id(), nodes[2].node.get_our_node_id()], &[&upd_1_2], &chanmon_cfgs[2].keys_manager)
	};
	let (base, ppm) = (hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths);
	// the plan's total, as the engine sizes it for two shards: the amount, its fee, one more base fee, a sat of room; whole sats
	let total_msat = (amt_msat + hidden_fee_msat(base, ppm, amt_msat) + base as u64 + 1_000 + 999) / 1_000 * 1_000;
	let part_a = total_msat * 3 / 5 / 1_000 * 1_000;   // uneven on purpose
	let part_b = total_msat - part_a;
	let delta = hidden.payinfo.cltv_expiry_delta as u32 + OFFER_EXCESS_BLOCKS;
	let mut paths = if one_node_beyond {
		let scid_1_2 = scid_between(&nodes[1], &nodes[2], 0);
		vec![
			with_own_hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 0), vec![hop(&nodes[2], scid_1_2, part_a, delta)], &upd_1_2),
			with_own_hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 1), vec![hop(&nodes[2], scid_1_2, part_b, delta)], &upd_1_2),
		]
	} else {
		vec![
			Path { hops: vec![hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 0), part_a, delta)], blinded_tail: None },
			Path { hops: vec![hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 1), part_b, delta)], blinded_tail: None },
		]
	};
	let open_form_leaves: u64 = paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).sum::<u64>()).sum();
	hide_ends(&mut paths, &hidden, amt_msat, OFFER_EXCESS_BLOCKS).unwrap();
	assert_eq!(paths.iter().map(|p| p.final_value_msat()).sum::<u64>(), amt_msat, "the shares add up to the exact amount");
	for p in paths.iter() {
		assert_eq!(p.hops.last().unwrap().fee_msat, hidden_fee_msat(base, ppm, p.final_value_msat()), "each shard pays the hidden route its exact fee");
	}
	let leaving = leaves(&paths);
	assert!(leaving <= open_form_leaves && open_form_leaves - leaving < 3_000, "the room in the plan is not spent ({} of {})", leaving, open_form_leaves);

	send(&nodes[0], paths, hash, &hidden).unwrap();
	check_added_monitors(&nodes[0], 2);
	let on_the_way: Vec<&Node> = (1..n).map(|i| &nodes[i]).collect();
	let mut events = nodes[0].node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 2, "two HTLCs, one over each of the wallet's channels");
	let ev = remove_first_msg_event_to_node(&nodes[1].node.get_our_node_id(), &mut events);
	pass_along_path(&nodes[0], &on_the_way[..], amt_msat, hash, Some(secret), ev, false, None);
	if a_block_between {
		connect_blocks(&nodes[payee], 1);
		assert!(nodes[payee].node.get_and_clear_pending_events().is_empty(), "the payee keeps the first shard when a block arrives");
	}
	let ev = remove_first_msg_event_to_node(&nodes[1].node.get_our_node_id(), &mut events);
	let claimable = pass_along_path(&nodes[0], &on_the_way[..], amt_msat, hash, Some(secret), ev, true, None);
	match claimable.unwrap() {
		Event::PaymentClaimable { amount_msat, .. } => assert_eq!(amount_msat, amt_msat, "ONE payment of the exact amount at the payee"),
		_ => panic!("Unexpected event"),
	}

	// the payee claims; every message is carried until the nodes are quiet
	nodes[payee].node.claim_funds(preimage);
	let seen = settle(&nodes);
	assert!(seen[payee].iter().any(|e| matches!(e, Event::PaymentClaimed { amount_msat, .. } if *amount_msat == amt_msat)), "the payee claimed the exact amount");
	assert_eq!(sent_fee(&seen[0], hash), Some(leaving - amt_msat), "the wallet's payment is sent, and its fee is what left less the amount");
	let hidden_fees: u64 = 2 * base as u64 + {
		// each shard's own rounded-down proportional fee
		let shares: Vec<u64> = seen[0].iter().filter_map(|e| match e { Event::PaymentPathSuccessful { path, .. } => Some(path.final_value_msat()), _ => None }).collect();
		assert_eq!(shares.len(), 2, "both shards settled");
		shares.iter().map(|s| s * ppm as u64 / 1_000_000).sum::<u64>()
	};
	let first_node = if one_node_beyond { 2 } else { 1 };
	assert_eq!(forwarded_fees(&seen[first_node]).iter().sum::<u64>(), hidden_fees, "the hidden route's first node earned exactly its fee on the two shards");
}
#[test]
fn lij_offer_pay_two_shards_over_two_channels_to_the_provider() { do_two_shards(false, false); }
#[test]
fn lij_offer_pay_two_shards_and_the_hidden_route_one_node_beyond() { do_two_shards(true, false); }
#[test]
fn lij_offer_pay_two_shards_and_a_block_arrives_at_the_payee_between_them() { do_two_shards(false, true); }

// ── 6 ──
#[test]
fn lij_offer_pay_a_route_that_hands_too_little_is_refused_before_anything_is_sent() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[Some(cfg()), Some(cfg()), Some(cfg())]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	let upd_1_2 = create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 1_000_000, 0).0.contents;
	level_and_raise(&nodes);
	let amt_msat = 5_000_000;
	let (_preimage, _hash, secret) = get_payment_preimage_hash(&nodes[2], Some(amt_msat), None);
	let hidden = blinded_payment_path(secret, 1, 1_0000_0000, vec![nodes[1].node.get_our_node_id(), nodes[2].node.get_our_node_id()], &[&upd_1_2], &chanmon_cfgs[2].keys_manager);
	let must_arrive = amt_msat + hidden_fee_msat(hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths, amt_msat);
	let scid = scid_between(&nodes[0], &nodes[1], 0);
	let delta = hidden.payinfo.cltv_expiry_delta as u32 + OFFER_EXCESS_BLOCKS;
	// one millisat short
	let mut short = vec![Path { hops: vec![hop(&nodes[1], scid, must_arrive - 1, delta)], blinded_tail: None }];
	assert!(hide_ends(&mut short, &hidden, amt_msat, OFFER_EXCESS_BLOCKS).unwrap_err().contains("is owed"));
	assert!(short.len() == 1 && short[0].blinded_tail.is_none() && short[0].hops[0].fee_msat == must_arrive - 1, "nothing was changed");
	// a path that ends somewhere else
	let mut elsewhere = vec![Path { hops: vec![hop(&nodes[2], scid, must_arrive, delta)], blinded_tail: None }];
	assert!(hide_ends(&mut elsewhere, &hidden, amt_msat, OFFER_EXCESS_BLOCKS).unwrap_err().contains("does not end at"));
	// more than the hidden route lets through in one HTLC
	let big = hidden.payinfo.htlc_maximum_msat + 1;
	let mut too_big = vec![Path { hops: vec![hop(&nodes[1], scid, big + hidden_fee_msat(1_000, 2_500, big), delta)], blinded_tail: None }];
	assert!(hide_ends(&mut too_big, &hidden, big, OFFER_EXCESS_BLOCKS).unwrap_err().contains("is owed"));
	// exact: accepted
	let mut exact = vec![Path { hops: vec![hop(&nodes[1], scid, must_arrive, delta)], blinded_tail: None }];
	hide_ends(&mut exact, &hidden, amt_msat, OFFER_EXCESS_BLOCKS).unwrap();
	assert_eq!((exact[0].final_value_msat(), exact[0].hops[0].fee_msat), (amt_msat, must_arrive - amt_msat));
	assert!(nodes[0].node.list_recent_payments().is_empty(), "and nothing was handed to the library");
}

// ── 7 ──
/// A payment over a hidden route arrives at the payee, the payee has not claimed it yet, and the payee sees one new
/// block. Was the payment given back?
fn do_held_at_the_payee_when_a_block_arrives(excess_blocks: u32) -> bool {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[Some(cfg()), Some(cfg()), Some(cfg())]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	let upd_1_2 = create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 1_000_000, 0).0.contents;
	level_and_raise(&nodes);
	let amt_msat = 5_000_123;
	let (preimage, hash, secret) = get_payment_preimage_hash(&nodes[2], Some(amt_msat), None);
	let hidden = blinded_payment_path(secret, 1, 1_0000_0000, vec![nodes[1].node.get_our_node_id(), nodes[2].node.get_our_node_id()], &[&upd_1_2], &chanmon_cfgs[2].keys_manager);
	let must_arrive = amt_msat + hidden_fee_msat(hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths, amt_msat);
	let delta = hidden.payinfo.cltv_expiry_delta as u32 + excess_blocks;
	let mut paths = vec![Path { hops: vec![hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 0), must_arrive, delta)], blinded_tail: None }];
	hide_ends(&mut paths, &hidden, amt_msat, excess_blocks).unwrap();
	send(&nodes[0], paths, hash, &hidden).unwrap();
	// carried to the payee; it arrives and is not claimed yet
	let seen = settle(&nodes);
	let deadline = seen[2].iter().find_map(|e| match e {
		Event::PaymentClaimable { amount_msat, claim_deadline, .. } => { assert_eq!(*amount_msat, amt_msat); *claim_deadline },
		_ => None,
	}).expect("the payment arrived at the payee");
	let payee_height = nodes[2].best_block_info().1;
	// the payee's own "claim by" height: already behind it when the sender added no blocks
	assert_eq!(deadline > payee_height, excess_blocks > 0, "claim by {} at height {}", deadline, payee_height);

	connect_blocks(&nodes[2], 1);
	let at_the_payee = nodes[2].node.get_and_clear_pending_events();
	let given_back = at_the_payee.iter().any(|e| matches!(e, Event::HTLCHandlingFailed { .. }));
	if given_back {
		let seen = settle(&nodes);
		assert!(seen[0].iter().any(|e| matches!(e, Event::PaymentFailed { .. })), "the wallet's payment failed");
		assert!(sent_fee(&seen[0], hash).is_none());
	} else {
		assert!(at_the_payee.is_empty());
		nodes[2].node.claim_funds(preimage);
		let seen = settle(&nodes);
		assert_eq!(sent_fee(&seen[0], hash), Some(must_arrive - amt_msat), "kept, claimed, and the wallet's payment is sent");
	}
	given_back
}
#[test]
fn lij_offer_pay_with_no_added_blocks_a_held_payment_is_given_back_at_the_payees_next_block() {
	assert!(do_held_at_the_payee_when_a_block_arrives(0));
}
#[test]
fn lij_offer_pay_with_the_wallets_added_blocks_a_held_payment_is_kept_and_claimed() {
	assert!(!do_held_at_the_payee_when_a_block_arrives(OFFER_EXCESS_BLOCKS));
}

// ── 9 ──
#[test]
fn lij_offer_pay_a_shard_that_can_carry_nothing_is_left_out_and_the_payment_is_paid() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[Some(cfg()), Some(cfg()), Some(cfg())]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0);
	let upd_1_2 = create_announced_chan_between_nodes_with_value(&nodes, 1, 2, 1_000_000, 0).0.contents;
	level_and_raise(&nodes);
	let amt_msat = 5_000_123;
	let (preimage, hash, secret) = get_payment_preimage_hash(&nodes[2], Some(amt_msat), None);
	let hidden = blinded_payment_path(secret, 1, 1_0000_0000, vec![nodes[1].node.get_our_node_id(), nodes[2].node.get_our_node_id()], &[&upd_1_2], &chanmon_cfgs[2].keys_manager);
	let (base, ppm) = (hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths);
	let total_msat = (amt_msat + hidden_fee_msat(base, ppm, amt_msat) + base as u64 + 1_000 + 999) / 1_000 * 1_000;
	let delta = hidden.payinfo.cltv_expiry_delta as u32 + OFFER_EXCESS_BLOCKS;
	// the second shard is one sat: the hidden route's base fee alone
	let mut paths = vec![
		Path { hops: vec![hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 0), total_msat - 1_000, delta)], blinded_tail: None },
		Path { hops: vec![hop(&nodes[1], scid_between(&nodes[0], &nodes[1], 1), 1_000, delta)], blinded_tail: None },
	];
	hide_ends(&mut paths, &hidden, amt_msat, OFFER_EXCESS_BLOCKS).unwrap();
	assert_eq!(paths.len(), 1, "the shard of one sat is left out");
	assert_eq!(leaves(&paths), amt_msat + hidden_fee_msat(base, ppm, amt_msat), "the amount and the hidden route's fee, to the millisat");

	send(&nodes[0], paths, hash, &hidden).unwrap();
	check_added_monitors(&nodes[0], 1);
	pass_along_route(&nodes[0], &[&[&nodes[1], &nodes[2]]], amt_msat, hash, secret);
	claim_payment(&nodes[0], &[&nodes[1], &nodes[2]], preimage);
}
