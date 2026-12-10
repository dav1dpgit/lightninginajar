#![cfg_attr(rustfmt, rustfmt_skip)]
// LiJ (BOLT 12 Step 2b, S76 — DP 2026-12-09 11:40 "Go on 2b. All the way to the end."; docs/design/bolt12/
// step2b-r2.md, section 4 item 3, and step2b-r3.md).
//
// TESTS ONLY. No line of the library is changed for them. Run by hand on the outside copy of the library:
// `cargo test --features unsafe_revoked_tx_signing --lib lij_offer_jit`.
//
// WHAT THEY SHOW, with the library's own test tools (real nodes, real channels).
//
// A. A PAYMENT ON A WALLET'S CODE THAT OPENS A NEW CHANNEL ends at the wallet as the PROVIDER'S OWN PLAIN PAYMENT on
//    the entry's hash (the adapter holds the payer's payment, opens the channel and sends its own). The wallet's
//    library takes such a payment only with the payment address value it gave for that hash when the entry was made.
//      1. 29 days after the entry was made the value is still taken: the payment is handed to the wallet with NO
//         secret supplied by the library, for an amount under the invoice's (the opening fee came out of it), and
//         the wallet claims it with its own secret;
//      2. 31 days after, the library refuses it (an entry's life is 30 days).
//
// B. HOW MANY BLOCKS A PAYMENT MAY BE HELD BEFORE IT REACHES THE WALLET. The wallet's library refuses a payment
//    whose last block is 40 blocks or fewer ahead (onion_payment.rs, "The final CLTV expiry is too soon to handle":
//    cltv_expiry <= height + HTLC_FAIL_BACK_BUFFER + 1, and that buffer is 39).
//      3. a plain payment sent with 42 blocks for its last hop and held for 5 blocks is refused; sent with 144 and
//         held for 72 blocks (12 hours) it is taken and claimed;
//      4. THE ROUTE AN ENTRY CARRIES STATES 42 BLOCKS FOR ITS LAST HOP (the library's least: router.rs
//         create_blinded_payment_paths, MIN_FINAL_CLTV_EXPIRY_DELTA) — so a payment on a multiple use code that the
//         provider holds for a closed wallet for more than a block or two arrives too late, unless its payer added
//         blocks of its own. With the route's stated figure raised by 102 (to 144 for the last hop, the figure the
//         wallet's single use invoices state), a payment held for 72 blocks is taken and claimed. Nothing in the
//         route's hidden part is changed for that: the figure is the one the invoice states beside the route.

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::network::Network;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use crate::blinded_path::payment::{BlindedPaymentPath, Bolt12OfferContext, PaymentContext};
use crate::events::{Event, HTLCHandlingFailureType, PaymentPurpose};
use crate::ln::channelmanager::{PaymentId, RecipientOnionFields, Retry, MIN_FINAL_CLTV_EXPIRY_DELTA};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::offers::invoice_request::InvoiceRequestFields;
use crate::offers::offer::{Offer, OfferBuilder};
use crate::routing::router::{PaymentParameters, RouteParameters};
use crate::types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};

/// The life of an entry: 30 days.
const ENTRY_LIFE_SECS: u32 = 30 * 24 * 3600;
const DAY: u32 = 24 * 3600;

/// THE WALLET, ahead of time: an entry's secret (it stays on the wallet), its hash, and the payment address value
/// the wallet's library gives for that hash — any amount, good for the entry's life.
fn entry_of<'a, 'b, 'c>(wallet: &Node<'a, 'b, 'c>, n: u8) -> (PaymentPreimage, PaymentHash, PaymentSecret) {
	let secret = PaymentPreimage([0xB0 ^ n; 32]);
	let hash = PaymentHash(Sha256::hash(&secret.0).to_byte_array());
	let value = wallet.node.create_inbound_payment_for_hash(hash, None, ENTRY_LIFE_SECS, None).unwrap();
	(secret, hash, value)
}

/// The clock of a node's library is the time of the newest block it was shown. One block with this time.
fn a_block_at<'a, 'b, 'c>(node: &Node<'a, 'b, 'c>, time: u32) {
	let block = create_dummy_block(node.best_block_hash(), time, Vec::new());
	connect_block(node, &block);
}

/// THE PROVIDER'S OWN PLAIN PAYMENT: `amount_msat` on `hash` with the payment address value, `final_blocks` for its
/// last hop. Sent, not yet handed to the wallet.
fn provider_sends<'a, 'b, 'c>(provider: &Node<'a, 'b, 'c>, wallet: &Node<'a, 'b, 'c>, hash: PaymentHash, value: PaymentSecret, amount_msat: u64, final_blocks: u32, id: u8) -> MessageSendEvent {
	let params = PaymentParameters::from_node_id(wallet.node.get_our_node_id(), final_blocks)
		.with_bolt11_features(wallet.node.bolt11_invoice_features()).unwrap();
	let route = get_route(provider, &RouteParameters::from_payment_params_and_value(params, amount_msat)).unwrap();
	assert_eq!(route.paths.len(), 1);
	assert_eq!(route.paths[0].hops.len(), 1);
	provider.node.send_payment_with_route(route, hash, RecipientOnionFields::secret_only(value), PaymentId([id; 32])).unwrap();
	check_added_monitors(provider, 1);
	let mut events = provider.node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 1);
	events.remove(0)
}

/// The wallet refused the provider's payment: it goes back and the provider's send has failed.
fn refused_goes_back<'a, 'b, 'c>(provider: &Node<'a, 'b, 'c>, wallet: &Node<'a, 'b, 'c>, hash: PaymentHash) {
	let (provider_id, wallet_id) = (provider.node.get_our_node_id(), wallet.node.get_our_node_id());
	let updates = get_htlc_update_msgs!(wallet, provider_id);
	assert_eq!(updates.update_fail_htlcs.len(), 1);
	provider.node.handle_update_fail_htlc(wallet_id, &updates.update_fail_htlcs[0]);
	do_commitment_signed_dance(provider, wallet, &updates.commitment_signed, false, false);
	expect_payment_failed_conditions(provider, hash, true, PaymentFailedConditions::new());
}

fn two_nodes_and<F: Fn(&Vec<Node>)>(run: F) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	// node 0 is the provider, node 1 is the wallet; the channel is the provider's, not announced
	create_unannounced_chan_between_nodes_with_value(&nodes, 0, 1, 10_000_000, 1_000_000_000);
	run(&nodes);
}

#[test]
fn lij_offer_jit_1_the_providers_plain_payment_is_taken_29_days_after_the_entry_was_made_and_claimed_with_the_wallets_own_secret() {
	two_nodes_and(|nodes| {
		let (provider, wallet) = (&nodes[0], &nodes[1]);
		let made_at = bitcoin::blockdata::constants::genesis_block(Network::Testnet).header.time;   // the test nodes' clock at their start
		let (secret, hash, value) = entry_of(wallet, 1);

		a_block_at(wallet, made_at + 29 * DAY);
		a_block_at(provider, made_at + 29 * DAY);

		// the invoice was for 10,000 sats; the opening fee of 1,000 sats came out of what the payer sent
		let arrives_msat = 9_000_000;
		let ev = provider_sends(provider, wallet, hash, value, arrives_msat, 144, 1);
		// the library's own check of what the wallet is handed: a payment with this payment address value and NO
		// secret supplied by the library (`expected_preimage` is None)
		let to_wallet = [wallet];
		let args = PassAlongPathArgs::new(provider, &to_wallet, arrives_msat, hash, ev).with_payment_secret(value).without_clearing_recipient_events();
		do_pass_along_path(args);
		match get_event!(wallet, Event::PaymentClaimable) {
			Event::PaymentClaimable { payment_hash, amount_msat, purpose, .. } => {
				assert_eq!(payment_hash, hash);
				assert_eq!(amount_msat, arrives_msat);
				match purpose {
					PaymentPurpose::Bolt11InvoicePayment { payment_preimage, payment_secret, .. } => {
						assert!(payment_preimage.is_none(), "the library has no secret for this hash; the wallet does");
						assert_eq!(payment_secret, value);
					},
					other => panic!("not a plain payment with a payment address value: {:?}", other),
				}
			},
			_ => panic!("no payment at the wallet"),
		}
		claim_payment(provider, &[wallet], secret);
	});
}

#[test]
fn lij_offer_jit_2_the_payment_address_value_is_refused_31_days_after_the_entry_was_made() {
	two_nodes_and(|nodes| {
		let (provider, wallet) = (&nodes[0], &nodes[1]);
		let made_at = bitcoin::blockdata::constants::genesis_block(Network::Testnet).header.time;
		let (_secret, hash, value) = entry_of(wallet, 2);

		a_block_at(wallet, made_at + 31 * DAY);
		a_block_at(provider, made_at + 31 * DAY);

		let ev = provider_sends(provider, wallet, hash, value, 9_000_000, 144, 2);
		let to_wallet = [wallet];
		let args = PassAlongPathArgs::new(provider, &to_wallet, 9_000_000, hash, ev).with_payment_secret(value)
			.expect_failure(HTLCHandlingFailureType::Receive { payment_hash: hash });
		do_pass_along_path(args);
		refused_goes_back(provider, wallet, hash);
	});
}

#[test]
fn lij_offer_jit_3_a_payment_held_for_blocks_is_taken_only_when_its_last_block_is_more_than_40_ahead() {
	two_nodes_and(|nodes| {
		let (provider, wallet) = (&nodes[0], &nodes[1]);

		// 42 blocks for the last hop, held for 5 blocks: refused
		let (_secret, hash, value) = entry_of(wallet, 3);
		let ev = provider_sends(provider, wallet, hash, value, 5_000_000, MIN_FINAL_CLTV_EXPIRY_DELTA as u32, 3);
		connect_blocks(provider, 5);
		connect_blocks(wallet, 5);
		let to_wallet = [wallet];
		let args = PassAlongPathArgs::new(provider, &to_wallet, 5_000_000, hash, ev).with_payment_secret(value)
			.expect_failure(HTLCHandlingFailureType::Receive { payment_hash: hash });
		do_pass_along_path(args);
		refused_goes_back(provider, wallet, hash);

		// 144 blocks for the last hop, held for 72 blocks (12 hours): taken and claimed
		let (secret, hash, value) = entry_of(wallet, 4);
		let ev = provider_sends(provider, wallet, hash, value, 5_000_000, 144, 4);
		connect_blocks(provider, 72);
		connect_blocks(wallet, 72);
		let to_wallet = [wallet];
		let args = PassAlongPathArgs::new(provider, &to_wallet, 5_000_000, hash, ev).with_payment_secret(value);
		do_pass_along_path(args);
		claim_payment(provider, &[wallet], secret);
	});
}

/// THE WALLET, ahead of time: an entry with its hidden payment route through the provider, as the engine makes it
/// (lij_offer_stock_tests.rs `wallet_makes_entry`).
fn entry_with_route<'a, 'b, 'c>(wallet: &Node<'a, 'b, 'c>, offer: &Offer, n: u8) -> (PaymentPreimage, PaymentHash, Vec<BlindedPaymentPath>) {
	let (secret, hash, value) = entry_of(wallet, n);
	let context = PaymentContext::Bolt12Offer(Bolt12OfferContext {
		offer_id: offer.id(),
		invoice_request: InvoiceRequestFields {
			payer_signing_pubkey: offer.issuer_signing_pubkey().unwrap(),
			quantity: None, human_readable_name: None,
			payer_note_truncated: Some(crate::types::string::UntrustedString(format!("lij1:{}", n))),
		},
	});
	let (routes, _last_block) = wallet.node.lij_payment_paths_for_hash(None, value, context, ENTRY_LIFE_SECS).unwrap();
	(secret, hash, routes)
}

#[test]
fn lij_offer_jit_4_an_entrys_route_states_42_blocks_for_its_last_hop_and_with_144_stated_a_payment_held_72_blocks_is_taken() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let mut provider_cfg = test_default_channel_config();
	provider_cfg.accept_forwards_to_priv_channels = true;
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, Some(provider_cfg), None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	// node 0 is the payer, node 1 the provider, node 2 the wallet
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 10_000_000, 1_000_000_000);
	create_unannounced_chan_between_nodes_with_value(&nodes, 1, 2, 10_000_000, 1_000_000_000);
	let (payer, provider, wallet) = (&nodes[0], &nodes[1], &nodes[2]);
	let (payer_id, provider_id) = (payer.node.get_our_node_id(), provider.node.get_our_node_id());

	let secp = Secp256k1::new();
	let offer_key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x5B; 32]).unwrap());
	let offer = OfferBuilder::new(offer_key.public_key()).chain(Network::Testnet).build().unwrap();
	let (secret, hash, mut routes) = entry_with_route(wallet, &offer, 5);
	assert_eq!(routes.len(), 1);

	// what the provider asks for forwarding into the wallet's channel, as the wallet knows it — the library states it
	// in the route as one of 40, 80, 144 or 216 (blinded_path/payment.rs, PaymentRelay from CounterpartyForwardingInfo)
	let providers_blocks = wallet.node.list_usable_channels()[0].counterparty.forwarding_info.as_ref().unwrap().cltv_expiry_delta;
	assert!(providers_blocks > 40 && providers_blocks <= 80);
	assert_eq!(MIN_FINAL_CLTV_EXPIRY_DELTA, 42);
	assert_eq!(routes[0].payinfo.cltv_expiry_delta, 80 + MIN_FINAL_CLTV_EXPIRY_DELTA,
		"the route states the provider's blocks and the library's least for the last hop");

	// THE FIGURE RAISED: 144 for the last hop in place of 42
	routes[0].payinfo.cltv_expiry_delta += 144 - MIN_FINAL_CLTV_EXPIRY_DELTA;

	let amount_msat = 250_000;
	let params = RouteParameters::from_payment_params_and_value(PaymentParameters::blinded(routes), amount_msat);
	payer.node.send_payment(hash, RecipientOnionFields::spontaneous_empty(), PaymentId([5; 32]), params, Retry::Attempts(0)).unwrap();
	check_added_monitors(payer, 1);
	let mut events = payer.node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 1);

	// payer → provider
	let to_provider = SendEvent::from_event(events.remove(0));
	provider.node.handle_update_add_htlc(payer_id, &to_provider.msgs[0]);
	check_added_monitors(provider, 0);
	do_commitment_signed_dance(provider, payer, &to_provider.commitment_msg, false, false);
	provider.node.process_pending_htlc_forwards();
	check_added_monitors(provider, 1);
	let mut events = provider.node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 1);
	let ev = events.remove(0);

	// THE HOLD: 72 blocks pass before the payment is handed to the wallet
	connect_blocks(payer, 72);
	connect_blocks(provider, 72);
	connect_blocks(wallet, 72);

	// provider → wallet: taken (a payment for the wallet's offer, no secret from the library), and claimed
	let to_wallet = [wallet];
	let args = PassAlongPathArgs::new(provider, &to_wallet, amount_msat, hash, ev).without_clearing_recipient_events();
	do_pass_along_path(args);
	match get_event!(wallet, Event::PaymentClaimable) {
		Event::PaymentClaimable { payment_hash, amount_msat: got, purpose, .. } => {
			assert_eq!(payment_hash, hash);
			assert_eq!(got, amount_msat);
			assert!(matches!(purpose, PaymentPurpose::Bolt12OfferPayment { payment_preimage: None, .. }));
		},
		_ => panic!("no payment at the wallet"),
	}
	let _ = provider_id;
	claim_payment(payer, &[provider, wallet], secret);
}
