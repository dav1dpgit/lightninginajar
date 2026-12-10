#![cfg_attr(rustfmt, rustfmt_skip)]
// LiJ (BOLT 12 Step 3, async payments — DP 2026-12-09 17:52 "Go with Step 3. Get it all done."; way 2, 17:49
// "Way 2 sounds good"; docs/design/bolt12/step3-r3.md, sections 2, 3 and 5).
//
// Run by hand on the outside copy of the library:
// `cargo test --features unsafe_revoked_tx_signing --lib lij_async`.
//
// WHAT THEY SHOW, with the library's own test tools (real nodes, real channels). Node 0 is the payer, node 1 the
// provider, node 2 the wallet (its channel is the provider's and is not announced).
//
// THE WALLET'S MULTIPLE USE INVOICE IS SIGNED BY A KEY OF THE WALLET'S OWN MAKING (from its 12 words), not by one the
// library can recompute.
//   1. A static invoice signed with that key (`StaticInvoiceBuilder::lij_for_offer_with_keys`), with the routes for
//      "a payment is waiting" ENDING AT THE PROVIDER, reads back as a payer reads it: signed by the offer's key and
//      for the same offer as the payer's request. The library's own builder refuses the same offer.
//   2. WAY 2. A payment on that static invoice, sent by `lij_send_async_with_route` over a route the payer built,
//      with the secret the payer picked and the payer's request inside:
//        - while the wallet's library has not been told the wallet's own key, it is REFUSED (the library's check);
//        - once told (`lij_set_own_offer_keys`), it is TAKEN, handed over as a payment for the wallet's offer WITH
//          the payer's secret, and claimed with it.
//   3. Still refused with the key told: a request that names an offer with ANOTHER key; and a payment of LESS than
//      the request's amount (the library's amount check, unchanged).
//   4. THE HOLD AT THE PAYER'S PROVIDER. The static invoice's route states 144 blocks for its last hop. A payment
//      whose payer added 432 blocks to the route's hidden end, held at the provider for 400 blocks before it is
//      passed on, is taken and claimed. (Without the added blocks its last block would be 224 ahead of the block it
//      was sent at: fewer than the 400 it was held.)

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::network::Network;
use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
use core::time::Duration;
use crate::blinded_path::message::{BlindedMessagePath, MessageContext, OffersContext};
use crate::events::{Event, HTLCHandlingFailureType, PaymentPurpose};
use crate::ln::channelmanager::{OptionalOfferPaymentParams, PaymentId, MIN_FINAL_CLTV_EXPIRY_DELTA};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::offers::invoice_request::InvoiceRequest;
use crate::offers::nonce::Nonce;
use crate::offers::offer::{Offer, OfferBuilder};
use crate::offers::static_invoice::{StaticInvoice, StaticInvoiceBuilder};
use crate::routing::router::{PaymentParameters, Route, RouteParameters};
use crate::sign::NodeSigner;
use crate::types::payment::{PaymentHash, PaymentPreimage};
use crate::util::ser::Writeable;

const THIRTY_DAYS: u32 = 30 * 24 * 3600;
const LAST_HOP_BLOCKS: u16 = 144;
const HOLD_BLOCKS: u32 = 432;

fn key_of(byte: u8) -> Keypair {
	Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
}

/// A route for onion messages that ENDS AT THE PROVIDER — as the routes of a LiJ wallet's offer do, and as the
/// routes for "a payment is waiting" in its static invoice do.
fn route_ending_at<'a, 'b, 'c>(provider: &Node<'a, 'b, 'c>) -> BlindedMessagePath {
	let secp = Secp256k1::new();
	let nonce = Nonce::from_entropy_source(provider.keys_manager);
	BlindedMessagePath::one_hop(
		provider.node.get_our_node_id(), provider.keys_manager.get_receive_auth_key(),
		MessageContext::Offers(OffersContext::InvoiceRequest { nonce }), provider.keys_manager, &secp,
	)
}

/// THE WALLET'S MULTIPLE USE INVOICE: signed by `key`, its route for the ask ends at the provider.
fn offer_of<'a, 'b, 'c>(provider: &Node<'a, 'b, 'c>, key: &Keypair) -> Offer {
	OfferBuilder::new(key.public_key()).chain(Network::Testnet).path(route_ending_at(provider)).build().unwrap()
}

/// THE WALLET, AHEAD OF TIME: its static invoice for `offer`, signed with `key`. The hidden payment routes are the
/// library's (`lij_async_payment_paths`), with 144 blocks stated for the last hop in place of the library's 42.
fn static_invoice_of<'a, 'b, 'c>(wallet: &Node<'a, 'b, 'c>, provider: &Node<'a, 'b, 'c>, offer: &Offer, key: &Keypair) -> StaticInvoice {
	let secp = Secp256k1::new();
	let nonce = Nonce::try_from(&[7u8; 16][..]).unwrap();
	let mut routes = wallet.node.lij_async_payment_paths(nonce, THIRTY_DAYS).unwrap();
	assert_eq!(routes.len(), 1);
	routes[0].payinfo.cltv_expiry_delta += LAST_HOP_BLOCKS - MIN_FINAL_CLTV_EXPIRY_DELTA;
	let made_at = Duration::from_secs(bitcoin::blockdata::constants::genesis_block(Network::Testnet).header.time as u64);
	StaticInvoiceBuilder::lij_for_offer_with_keys(offer, routes, vec![route_ending_at(provider)], made_at, key.clone()).unwrap()
		.relative_expiry(THIRTY_DAYS)
		.build_and_sign(&secp).unwrap()
}

/// THE PAYER: its request for `offer` — the one its library makes for an ask.
fn request_of<'a, 'b, 'c>(payer: &Node<'a, 'b, 'c>, offer: &Offer, amount_msat: u64, id: u8) -> InvoiceRequest {
	payer.node.pay_for_offer(offer, Some(amount_msat), PaymentId([id; 32]), OptionalOfferPaymentParams::default()).unwrap();
	payer.node.lij_invoice_request_of(PaymentId([id; 32])).expect("the ask's request")
}

/// THE PAYER: a route it builds to the static invoice's hidden payment route, for `amount_msat`.
fn route_to<'a, 'b, 'c>(payer: &Node<'a, 'b, 'c>, invoice: &StaticInvoice, amount_msat: u64) -> Route {
	let params = PaymentParameters::blinded(invoice.payment_paths().to_vec());
	let route = get_route(payer, &RouteParameters::from_payment_params_and_value(params, amount_msat)).unwrap();
	assert_eq!(route.paths.len(), 1);
	assert!(route.paths[0].blinded_tail.is_some(), "the route ends in the static invoice's hidden route");
	route
}

/// THE PAYER SENDS; the payment is taken as far as the provider, which makes it ready to pass on. `held` blocks
/// pass AT THE PROVIDER before it does (the hold at the payer's provider). The message for the wallet comes back.
fn sent_as_far_as_the_provider<'a, 'b, 'c>(
	payer: &Node<'a, 'b, 'c>, provider: &Node<'a, 'b, 'c>, wallet: &Node<'a, 'b, 'c>, route: Route,
	secret: PaymentPreimage, request: &InvoiceRequest, id: u8, held: u32,
) -> (PaymentHash, MessageSendEvent) {
	let hash = payer.node.lij_send_async_with_route(route, secret, request, PaymentId([id; 32])).unwrap();
	assert_eq!(hash, PaymentHash(Sha256::hash(&secret.0).to_byte_array()));
	check_added_monitors(payer, 1);
	let mut events = payer.node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 1);
	let to_provider = SendEvent::from_event(events.remove(0));
	provider.node.handle_update_add_htlc(payer.node.get_our_node_id(), &to_provider.msgs[0]);
	check_added_monitors(provider, 0);
	do_commitment_signed_dance(provider, payer, &to_provider.commitment_msg, false, false);
	if held > 0 {
		connect_blocks(payer, held);
		connect_blocks(provider, held);
		connect_blocks(wallet, held);
	}
	provider.node.process_pending_htlc_forwards();
	check_added_monitors(provider, 1);
	let mut events = provider.node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 1);
	(hash, events.remove(0))
}

/// The wallet REFUSES the payment the provider passes on: it answers with a failure for the provider.
fn the_wallet_refuses<'a, 'b, 'c>(provider: &Node<'a, 'b, 'c>, wallet: &Node<'a, 'b, 'c>, amount_msat: u64, hash: PaymentHash, ev: MessageSendEvent) {
	let to_wallet = [wallet];
	let args = PassAlongPathArgs::new(provider, &to_wallet, amount_msat, hash, ev)
		.without_claimable_event()
		.expect_failure(HTLCHandlingFailureType::Receive { payment_hash: hash });
	do_pass_along_path(args);
	let updates = get_htlc_update_msgs!(wallet, provider.node.get_our_node_id());
	assert_eq!(updates.update_fail_htlcs.len() + updates.update_fail_malformed_htlcs.len(), 1, "one failure goes back to the provider");
	assert!(updates.update_fulfill_htlcs.is_empty());
}

/// The wallet TAKES the payment: handed over as a payment for its offer WITH the payer's secret; claimed with it.
fn the_wallet_takes<'a, 'b, 'c>(payer: &Node<'a, 'b, 'c>, provider: &Node<'a, 'b, 'c>, wallet: &Node<'a, 'b, 'c>, amount_msat: u64, hash: PaymentHash, secret: PaymentPreimage, ev: MessageSendEvent) {
	let to_wallet = [wallet];
	let args = PassAlongPathArgs::new(provider, &to_wallet, amount_msat, hash, ev)
		.with_payment_preimage(secret)
		.without_clearing_recipient_events();
	do_pass_along_path(args);
	match get_event!(wallet, Event::PaymentClaimable) {
		Event::PaymentClaimable { payment_hash, amount_msat: got, purpose, .. } => {
			assert_eq!(payment_hash, hash);
			assert_eq!(got, amount_msat);
			match purpose {
				PaymentPurpose::Bolt12OfferPayment { payment_preimage, .. } => assert_eq!(payment_preimage, Some(secret), "the payer's secret comes with the payment"),
				_ => panic!("not a payment for the wallet's offer"),
			}
		},
		_ => panic!("no payment at the wallet"),
	}
	claim_payment(payer, &[provider, wallet], secret);
}

fn three_nodes_and<F: Fn(&Vec<Node>)>(run: F) {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let mut provider_cfg = test_default_channel_config();
	provider_cfg.accept_forwards_to_priv_channels = true;
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, Some(provider_cfg), None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 10_000_000, 1_000_000_000);
	create_unannounced_chan_between_nodes_with_value(&nodes, 1, 2, 10_000_000, 1_000_000_000);
	// The test chain is a few dozen blocks long. The library works out a taken payment's "claim by" block as the
	// block number the payer wrote for the wallet less 39 (channelmanager.rs, `claim_deadline`), which goes below
	// zero on so short a chain. 100 more blocks; nothing else depends on it.
	for node in nodes.iter() { connect_blocks(node, 100); }
	run(&nodes);
}

#[test]
fn lij_async_1_a_static_invoice_signed_with_the_wallets_own_key_reads_back_as_a_payer_reads_it() {
	three_nodes_and(|nodes| {
		let (payer, provider, wallet) = (&nodes[0], &nodes[1], &nodes[2]);
		let key = key_of(0x5B);
		let offer = offer_of(provider, &key);

		// the library's own builder refuses an offer whose key it cannot recompute
		let secp = Secp256k1::new();
		let nonce = Nonce::try_from(&[7u8; 16][..]).unwrap();
		let routes = wallet.node.lij_async_payment_paths(nonce, THIRTY_DAYS).unwrap();
		assert!(StaticInvoiceBuilder::for_offer_using_derived_keys(
			&offer, routes, vec![route_ending_at(provider)], Duration::from_secs(1), &wallet.keys_manager.get_expanded_key(), nonce, &secp,
		).is_err(), "the library's own builder refuses an offer signed with a key of the wallet's own making");

		// a key pair that is not the offer's is refused by the added builder too
		let routes = wallet.node.lij_async_payment_paths(nonce, THIRTY_DAYS).unwrap();
		assert!(StaticInvoiceBuilder::lij_for_offer_with_keys(&offer, routes, vec![route_ending_at(provider)], Duration::from_secs(1), key_of(0x5C)).is_err());

		let invoice = static_invoice_of(wallet, provider, &offer, &key);
		let mut bytes = Vec::new();
		invoice.write(&mut bytes).unwrap();
		let read = StaticInvoice::try_from(bytes).expect("a payer reads it: the signature is the offer key's");
		assert_eq!(read.signing_pubkey(), key.public_key());
		assert_eq!(read.relative_expiry(), Duration::from_secs(THIRTY_DAYS as u64));
		assert_eq!(read.payment_paths().len(), 1);
		assert_eq!(read.payment_paths()[0].payinfo.cltv_expiry_delta, 80 + LAST_HOP_BLOCKS, "the provider's 80 blocks and 144 for the last hop");
		assert_eq!(read.message_paths().len(), 1);
		let ends_at: PublicKey = provider.node.get_our_node_id();
		assert_eq!(read.message_paths()[0].introduction_node(), &crate::blinded_path::IntroductionNode::NodeId(ends_at), "the route for \"a payment is waiting\" starts and ends at the provider");

		let request = request_of(payer, &offer, 250_000, 1);
		assert!(read.is_from_same_offer(&request), "the payer's own check: the static invoice is for the offer it asked");
	});
}

#[test]
fn lij_async_2_refused_until_the_library_is_told_the_wallets_own_key_then_taken_with_the_payers_secret() {
	let amount_msat = 250_000;
	// NOT TOLD: the library's own check refuses it
	three_nodes_and(|nodes| {
		let (payer, provider, wallet) = (&nodes[0], &nodes[1], &nodes[2]);
		let key = key_of(0x5B);
		let offer = offer_of(provider, &key);
		let invoice = static_invoice_of(wallet, provider, &offer, &key);
		let request = request_of(payer, &offer, amount_msat, 1);
		let secret = PaymentPreimage([0xA1; 32]);
		let (hash, ev) = sent_as_far_as_the_provider(payer, provider, wallet, route_to(payer, &invoice, amount_msat), secret, &request, 11, 0);
		the_wallet_refuses(provider, wallet, amount_msat, hash, ev);
	});
	// TOLD: taken, with the payer's secret, and claimed
	three_nodes_and(|nodes| {
		let (payer, provider, wallet) = (&nodes[0], &nodes[1], &nodes[2]);
		let key = key_of(0x5B);
		let offer = offer_of(provider, &key);
		let invoice = static_invoice_of(wallet, provider, &offer, &key);
		wallet.node.lij_set_own_offer_keys(vec![key.public_key()]);
		let request = request_of(payer, &offer, amount_msat, 2);
		let secret = PaymentPreimage([0xA2; 32]);
		let (hash, ev) = sent_as_far_as_the_provider(payer, provider, wallet, route_to(payer, &invoice, amount_msat), secret, &request, 12, 0);
		the_wallet_takes(payer, provider, wallet, amount_msat, hash, secret, ev);
	});
}

#[test]
fn lij_async_3_a_request_for_an_offer_with_another_key_and_a_payment_of_too_little_are_refused() {
	// a request that names an offer with another key, sent over the wallet's static invoice's route
	three_nodes_and(|nodes| {
		let (payer, provider, wallet) = (&nodes[0], &nodes[1], &nodes[2]);
		let key = key_of(0x5B);
		let offer = offer_of(provider, &key);
		let invoice = static_invoice_of(wallet, provider, &offer, &key);
		wallet.node.lij_set_own_offer_keys(vec![key.public_key()]);
		let other = offer_of(provider, &key_of(0x5C));
		let request = request_of(payer, &other, 250_000, 1);
		let secret = PaymentPreimage([0xB1; 32]);
		let (hash, ev) = sent_as_far_as_the_provider(payer, provider, wallet, route_to(payer, &invoice, 250_000), secret, &request, 11, 0);
		the_wallet_refuses(provider, wallet, 250_000, hash, ev);
	});
	// the request says 250,000 msat; 200,000 msat is sent
	three_nodes_and(|nodes| {
		let (payer, provider, wallet) = (&nodes[0], &nodes[1], &nodes[2]);
		let key = key_of(0x5B);
		let offer = offer_of(provider, &key);
		let invoice = static_invoice_of(wallet, provider, &offer, &key);
		wallet.node.lij_set_own_offer_keys(vec![key.public_key()]);
		let request = request_of(payer, &offer, 250_000, 2);
		let secret = PaymentPreimage([0xB2; 32]);
		let (hash, ev) = sent_as_far_as_the_provider(payer, provider, wallet, route_to(payer, &invoice, 200_000), secret, &request, 12, 0);
		the_wallet_refuses(provider, wallet, 200_000, hash, ev);
	});
}

#[test]
fn lij_async_4_held_400_blocks_at_the_provider_with_432_blocks_added_by_the_payer_it_is_taken() {
	three_nodes_and(|nodes| {
		let (payer, provider, wallet) = (&nodes[0], &nodes[1], &nodes[2]);
		let key = key_of(0x5B);
		let offer = offer_of(provider, &key);
		let invoice = static_invoice_of(wallet, provider, &offer, &key);
		wallet.node.lij_set_own_offer_keys(vec![key.public_key()]);
		let amount_msat = 250_000;

		let request = request_of(payer, &offer, amount_msat, 1);
		let mut route = route_to(payer, &invoice, amount_msat);
		// without added blocks the payment's last block is the route's stated 80 + 144 ahead: fewer than a 400-block hold
		let stated = route.paths[0].hops.last().unwrap().cltv_expiry_delta;
		assert_eq!(stated, 80 + LAST_HOP_BLOCKS as u32);
		assert!(stated + route.paths[0].blinded_tail.as_ref().unwrap().excess_final_cltv_expiry_delta < 400);
		// THE PAYER ADDS THE HOLD'S BLOCKS: to the payment's own time limit (the last open hop's figure) and to the
		// figure the wallet is told (the hidden end's) — the two places the library's own extra blocks go
		// (routing/router.rs, "Add 'shadow' CLTV offset to the final hop")
		route.paths[0].hops.last_mut().unwrap().cltv_expiry_delta += HOLD_BLOCKS;
		route.paths[0].blinded_tail.as_mut().unwrap().excess_final_cltv_expiry_delta += HOLD_BLOCKS;

		let secret = PaymentPreimage([0xC1; 32]);
		let (hash, ev) = sent_as_far_as_the_provider(payer, provider, wallet, route, secret, &request, 11, 400);
		the_wallet_takes(payer, provider, wallet, amount_msat, hash, secret, ev);
	});
}

/// 5. THE PATH KEY AT THE LAST NODE. A wallet hands its provider's helper the path key each of its routes for "a
/// payment is waiting" arrives with at the provider, so that the helper knows the wallet by it. The check here is
/// the library's own step: each node on the way moves the route on by one (`advance_path_by_one`), and what is
/// left when the last node is reached carries the key that node is handed.
#[test]
fn lij_path_key_at_the_last_node_is_the_one_it_is_handed() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let secp = Secp256k1::new();
	let secret = SecretKey::from_slice(&[0x21; 32]).unwrap();
	let (first, second, last) = (nodes[0].node.get_our_node_id(), nodes[2].node.get_our_node_id(), nodes[1].node.get_our_node_id());
	let lookup = crate::blinded_path::EmptyNodeIdLookUp {};

	// no node on the way: the route's first path key
	let direct = BlindedMessagePath::lij_ending_at(&[], last, &[7u8; 32], &secret, &secp);
	assert_eq!(BlindedMessagePath::lij_path_key_at_last(&[], &secret, &secp).unwrap(), direct.blinding_point());

	// one node on the way
	let mut one = BlindedMessagePath::lij_ending_at(&[first], last, &[7u8; 32], &secret, &secp);
	let key_one = BlindedMessagePath::lij_path_key_at_last(&[first], &secret, &secp).unwrap();
	assert_ne!(key_one, one.blinding_point(), "the key moves on at the node on the way");
	one.advance_path_by_one(&nodes[0].keys_manager, &&lookup, &secp).unwrap();
	assert_eq!(one.blinding_point(), key_one, "what the last node is handed after one node");

	// two nodes on the way
	let mut two = BlindedMessagePath::lij_ending_at(&[first, second], last, &[7u8; 32], &secret, &secp);
	let key_two = BlindedMessagePath::lij_path_key_at_last(&[first, second], &secret, &secp).unwrap();
	two.advance_path_by_one(&nodes[0].keys_manager, &&lookup, &secp).unwrap();
	assert_ne!(two.blinding_point(), key_two);
	two.advance_path_by_one(&nodes[2].keys_manager, &&lookup, &secp).unwrap();
	assert_eq!(two.blinding_point(), key_two, "what the last node is handed after two nodes");
	assert_ne!(key_two, key_one);
}
