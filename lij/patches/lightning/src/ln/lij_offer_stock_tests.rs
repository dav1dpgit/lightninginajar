#![cfg_attr(rustfmt, rustfmt_skip)]
// LiJ (BOLT 12 Step 2a, S76 — DP 2026-12-08 21:03 "Yes, go on 2a. Get it done."; docs/design/bolt12/step2a-r1.md).
//
// TESTS ONLY. No line of the library is changed for them. Run by hand on the outside copy of the library:
// `cargo test --features unsafe_revoked_tx_signing --lib lij_offer_stock`.
//
// WHAT THEY SHOW, with the library's own test tools (real nodes, real channels): RECEIVING BY OFFER WHILE THE
// WALLET TAKES NO PART IN THE ASK.
//
// Node 0 is the payer (it stands for Phoenix). Node 1 is the provider. Node 2 is the wallet; its one channel is
// with its provider and is not announced.
//
//   AHEAD OF TIME the wallet makes a stock entry: a payment secret of its own, the hash of it, and ONE hidden
//   payment route for that hash through its provider. It makes an offer whose signing key is NOT a node's key.
//   The hash, the route and the offer's private key are all that leaves the wallet.
//
//   AT PAYMENT TIME the payer asks the offer for an invoice. The wallet is not asked. A party that holds only
//   what the wallet handed over (in the field: the helper on the provider's box) answers the request with a
//   normal BOLT 12 invoice on the entry's hash and route, signed with the offer's key. The payer checks the
//   invoice and pays it. The payment reaches the wallet over the route made ahead of time; the wallet sees a
//   payment for its offer with NO secret supplied by the library, and claims it with its own secret.
//
//   1. one entry, one ask, paid and claimed — the invoice is signed by the offer's key and by no node's key;
//   2. two entries, two asks for two different amounts (the payer names the amount) — each paid on its own hash.
//
// NOT SHOWN HERE: the hold while the wallet is closed (the adapter's; shown live, Stage 0 test 2). And the last
// hop of the offer's route for the ASK: here it is made by the provider node itself so that this library can read
// it. On the box the provider is LND, which cannot read the form this library gives a last hop (the library mixes
// the reader's own key into the encryption — blinded_path/utils.rs `encrypt_payload`; LND's reader,
// onionmessage/hop.go, decrypts every hop's data in the standard form and drops what it cannot decrypt). The
// wallet must make that route in the standard form; that is a function to add, and a live check.

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::network::Network;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use crate::blinded_path::message::{BlindedMessagePath, MessageContext, OffersContext};
use crate::blinded_path::payment::{BlindedPaymentPath, Bolt12OfferContext, PaymentContext};
use crate::blinded_path::IntroductionNode;
use crate::events::{Event, PaidBolt12Invoice, PaymentPurpose};
use crate::ln::channelmanager::PaymentId;
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, OnionMessageHandler};
use crate::ln::offers_tests::extract_invoice_request;
use crate::offers::invoice::{Bolt12Invoice, UnsignedBolt12Invoice};
use crate::offers::invoice_request::{InvoiceRequest, InvoiceRequestFields};
use crate::offers::nonce::Nonce;
use crate::offers::offer::{Offer, OfferBuilder};
use crate::onion_message::messenger::{Destination, MessageSendInstructions};
use crate::onion_message::offers::OffersMessage;
use crate::sign::NodeSigner;
use crate::types::payment::{PaymentHash, PaymentPreimage};

/// A stock entry as it leaves the wallet: the hash and the route. `secret` never leaves the wallet; it is kept
/// here only so the test's wallet can claim.
struct Entry { secret: PaymentPreimage, hash: PaymentHash, routes: Vec<BlindedPaymentPath>, context: PaymentContext }

/// The life of an entry: 30 days.
const ENTRY_LIFE_SECS: u32 = 30 * 24 * 3600;

/// THE WALLET, ahead of time: one entry for `offer`.
fn wallet_makes_entry<'a, 'b, 'c>(wallet: &Node<'a, 'b, 'c>, offer: &Offer, n: u8) -> Entry {
	let secret = PaymentPreimage([0xA0 ^ n; 32]);
	let hash = PaymentHash(Sha256::hash(&secret.0).to_byte_array());
	// the wallet's own record for this hash: any amount, good for the entry's life
	let payment_secret = wallet.node.create_inbound_payment_for_hash(hash, None, ENTRY_LIFE_SECS, None).unwrap();
	// what the wallet will read back when a payment arrives on this route. The request is not known yet, so the
	// payer's key in it is a stand-in (the offer's own key).
	let context = PaymentContext::Bolt12Offer(Bolt12OfferContext {
		offer_id: offer.id(),
		invoice_request: InvoiceRequestFields {
			payer_signing_pubkey: offer.issuer_signing_pubkey().unwrap(),
			quantity: None, human_readable_name: None,
			// v409: the entry's own number, written by the wallet for itself — it comes back with the payment, so the
			// wallet knows which of its secrets the payment is for (lij-core offers_recv.rs, `entry_tag`)
			payer_note_truncated: Some(crate::types::string::UntrustedString(format!("lij1:{}", n))),
		},
	});
	// v409: through the PUBLIC twin the engine calls (channelmanager.rs `lij_payment_paths_for_hash`), which also
	// hands back the routes' last block
	let (routes, last_block) = wallet.node.lij_payment_paths_for_hash(None, payment_secret, context.clone(), ENTRY_LIFE_SECS).unwrap();
	let height = wallet.node.current_best_block().height;
	assert!(last_block > height + ENTRY_LIFE_SECS / 600 && last_block < height + ENTRY_LIFE_SECS / 540 + 200, "the last block is about the entry's life ahead: {} at {}", last_block, height);
	Entry { secret, hash, routes, context }
}

/// THE HELPER, at payment time: it holds the offer's private key and an entry's hash and route — nothing of the
/// wallet's. It answers a request it was handed.
fn helper_answers(request: &InvoiceRequest, offer: &Offer, offer_key: &Keypair, entry: &Entry, now: core::time::Duration) -> Bolt12Invoice {
	// the request names this offer exactly
	assert_eq!(request.issuer_signing_pubkey(), offer.issuer_signing_pubkey());
	let secp = Secp256k1::new();
	let unsigned = request.respond_with_no_std(entry.routes.clone(), entry.hash, now).unwrap().build().unwrap();
	unsigned.sign(|m: &UnsignedBolt12Invoice| Ok(secp.sign_schnorr_no_aux_rand(m.as_ref().as_digest(), offer_key))).unwrap()
}

/// One ask and one payment of `amount_msat` on `entry`.
fn ask_and_pay<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, offer: &Offer, offer_key: &Keypair, entry: &Entry, amount_msat: u64, id: u8) {
	let (payer, provider, wallet) = (&nodes[0], &nodes[1], &nodes[2]);
	let (payer_id, provider_id, wallet_id) = (payer.node.get_our_node_id(), provider.node.get_our_node_id(), wallet.node.get_our_node_id());

	// the payer asks
	let payment_id = PaymentId([id; 32]);
	payer.node.pay_for_offer(offer, Some(amount_msat), payment_id, Default::default()).unwrap();
	let ask = payer.onion_messenger.next_onion_message_for_peer(provider_id).unwrap();

	// the provider's node hands the request to the helper (on the box: LND's subscription). The wallet is not asked:
	// nothing is waiting for it.
	let (request, route_back) = extract_invoice_request(provider, &ask);
	assert_eq!(request.amount_msats(), Some(amount_msat));
	assert!(wallet.onion_messenger.next_onion_message_for_peer(provider_id).is_none());

	// the helper answers; the provider's node sends the answer (on the box: LND's send call)
	let invoice = helper_answers(&request, offer, offer_key, entry, payer.node.duration_since_epoch());
	assert_eq!(invoice.signing_pubkey(), offer_key.public_key());
	assert!(invoice.signing_pubkey() != provider_id && invoice.signing_pubkey() != wallet_id);
	assert_eq!(invoice.payment_hash(), entry.hash);
	assert_eq!(invoice.amount_msats(), amount_msat);
	for p in invoice.payment_paths() { assert_eq!(p.introduction_node(), &IntroductionNode::NodeId(provider_id)); }
	provider.onion_messenger.send_onion_message(
		OffersMessage::Invoice(invoice.clone()),
		MessageSendInstructions::WithoutReplyPath { destination: Destination::BlindedPath(route_back) },
	).unwrap();
	let answer = provider.onion_messenger.next_onion_message_for_peer(payer_id).unwrap();

	// the payer checks the invoice against its own request and pays it
	payer.onion_messenger.handle_onion_message(provider_id, &answer);
	check_added_monitors(payer, 1);
	let mut events = payer.node.get_and_clear_pending_msg_events();
	assert_eq!(events.len(), 1);
	let ev = remove_first_msg_event_to_node(&provider_id, &mut events);
	let along = [provider, wallet];
	let args = PassAlongPathArgs::new(payer, &along, amount_msat, entry.hash, ev).without_clearing_recipient_events();
	do_pass_along_path(args);

	// the wallet: a payment for its offer, on the route it made, with no secret from the library — it has its own
	match get_event!(wallet, Event::PaymentClaimable) {
		Event::PaymentClaimable { payment_hash, amount_msat: got, purpose, .. } => {
			assert_eq!(payment_hash, entry.hash);
			assert_eq!(got, amount_msat);
			match purpose {
				PaymentPurpose::Bolt12OfferPayment { payment_preimage, payment_context, .. } => {
					assert!(payment_preimage.is_none(), "the library has no secret for this hash; the wallet does");
					assert_eq!(PaymentContext::Bolt12Offer(payment_context), entry.context);
				},
				other => panic!("not a payment of an offer: {:?}", other),
			}
		},
		_ => panic!("no payment at the wallet"),
	}
	match claim_payment(payer, &along, entry.secret) {
		Some(PaidBolt12Invoice::Bolt12Invoice(paid)) => assert_eq!(paid, invoice),
		other => panic!("the payer does not hold the invoice it paid: {:?}", other),
	}
}

/// The test's provider is a node of this library, which forwards into a channel that is not announced only when
/// told to (LND does so by default — shown live, Stage 0 test 2).
fn provider_cfg() -> crate::util::config::UserConfig {
	let mut cfg = test_default_channel_config();
	cfg.accept_forwards_to_priv_channels = true;
	cfg
}

/// The network, and the offer the wallet made: its signing key is no node's key; the route for the ask ends at
/// the provider (see the note at the top on this route's last hop).
fn offer_of_the_wallet<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>) -> (Offer, Keypair) {
	let secp = Secp256k1::new();
	let provider = &nodes[1];
	let offer_key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x5A; 32]).unwrap());
	let nonce = Nonce::from_entropy_source(provider.keys_manager);
	let route_for_the_ask = BlindedMessagePath::one_hop(
		provider.node.get_our_node_id(), provider.keys_manager.get_receive_auth_key(),
		MessageContext::Offers(OffersContext::InvoiceRequest { nonce }), provider.keys_manager, &secp,
	);
	let offer = OfferBuilder::new(offer_key.public_key())
		.chain(Network::Testnet)
		.path(route_for_the_ask)
		.build().unwrap();
	assert!(offer.amount().is_none());
	(offer, offer_key)
}

#[test]
fn lij_offer_stock_one_entry_is_asked_paid_and_claimed_and_the_wallet_takes_no_part_in_the_ask() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, Some(provider_cfg()), None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 10_000_000, 1_000_000_000);
	create_unannounced_chan_between_nodes_with_value(&nodes, 1, 2, 10_000_000, 1_000_000_000);

	let (offer, offer_key) = offer_of_the_wallet(&nodes);
	let entry = wallet_makes_entry(&nodes[2], &offer, 1);
	assert_eq!(entry.routes.len(), 1);
	assert_eq!(entry.routes[0].introduction_node(), &IntroductionNode::NodeId(nodes[1].node.get_our_node_id()));

	ask_and_pay(&nodes, &offer, &offer_key, &entry, 250_000, 1);
}

#[test]
fn lij_offer_stock_two_entries_two_asks_two_amounts_each_paid_on_its_own_hash() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, Some(provider_cfg()), None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 10_000_000, 1_000_000_000);
	create_unannounced_chan_between_nodes_with_value(&nodes, 1, 2, 10_000_000, 1_000_000_000);

	let (offer, offer_key) = offer_of_the_wallet(&nodes);
	let first = wallet_makes_entry(&nodes[2], &offer, 1);
	let second = wallet_makes_entry(&nodes[2], &offer, 2);
	assert!(first.hash != second.hash);

	ask_and_pay(&nodes, &offer, &offer_key, &first, 201_000, 1);
	ask_and_pay(&nodes, &offer, &offer_key, &second, 61_000_000, 2);
}

// ── the route for the ASK, in the standard form (blinded_path/message.rs `lij_ending_at`, added for Step 2a) ──

/// What LND does with a hop's data (onionmessage/hop.go, `DecryptBlindedHopData`): the shared secret of the node's
/// own key and the path key, the key "rho" from it, ChaCha20-Poly1305 with a zero nonce and NO additional data.
/// Returns the hop's fields, or None when the data does not decrypt that way. Also returns the next path key.
fn read_hop_the_standard_way(node_secret: &SecretKey, path_key: &bitcoin::secp256k1::PublicKey, data: &[u8]) -> (Option<Vec<u8>>, bitcoin::secp256k1::PublicKey) {
	use bitcoin::secp256k1::ecdh::SharedSecret;
	use bitcoin::secp256k1::Scalar;
	let secp = Secp256k1::new();
	let ss = SharedSecret::new(path_key, node_secret);
	let rho = crate::ln::onion_utils::gen_rho_from_shared_secret(ss.as_ref());
	let fields = if data.len() < 16 { None } else {
		let (cipher, tag) = data.split_at(data.len() - 16);
		let mut plain = cipher.to_vec();
		let mut chacha = crate::crypto::chacha20poly1305rfc::ChaCha20Poly1305RFC::new(&rho, &[0u8; 12], &[]);
		if chacha.check_decrypt_in_place(&mut plain, tag).is_ok() { Some(plain) } else { None }
	};
	// the next path key: this one times sha256(this one ‖ shared secret)
	let mut sha = Sha256::engine();
	bitcoin::hashes::HashEngine::input(&mut sha, &path_key.serialize());
	bitcoin::hashes::HashEngine::input(&mut sha, ss.as_ref());
	let factor = Scalar::from_be_bytes(Sha256::from_engine(sha).to_byte_array()).unwrap();
	(fields, path_key.mul_tweak(&secp, &factor).unwrap())
}

#[test]
fn lij_offer_stock_the_route_for_the_ask_ends_at_another_node_in_the_standard_form() {
	let secp = Secp256k1::new();
	let key = |b: u8| SecretKey::from_slice(&[b; 32]).unwrap();
	let (channel_node, provider) = (key(0x11), key(0x22));
	let id = |s: &SecretKey| bitcoin::secp256k1::PublicKey::from_secret_key(&secp, s);
	let path_id = [0x77u8; 32];

	// two hops: the provider's channel node, then the provider (LND). The wallet makes it; it is neither node.
	let route = BlindedMessagePath::lij_ending_at(&[id(&channel_node)], id(&provider), &path_id, &key(0x33), &secp);
	assert_eq!(route.introduction_node(), &IntroductionNode::NodeId(id(&channel_node)));
	assert_eq!(route.blinded_hops().len(), 2);

	// the channel node reads its hop the standard way: field 4, the provider's id — and nothing else
	let (fields, next_key) = read_hop_the_standard_way(&channel_node, &route.blinding_point(), &route.blinded_hops()[0].encrypted_payload);
	let mut want = vec![4u8, 33]; want.extend_from_slice(&id(&provider).serialize());
	assert_eq!(fields, Some(want));

	// the provider reads the LAST hop the standard way, with the path key it is handed: field 6, the path id
	let (fields, _) = read_hop_the_standard_way(&provider, &next_key, &route.blinded_hops()[1].encrypted_payload);
	let mut want = vec![6u8, 32]; want.extend_from_slice(&path_id);
	assert_eq!(fields, Some(want));

	// one hop: the route starts and ends at the provider
	let route = BlindedMessagePath::lij_ending_at(&[], id(&provider), &path_id, &key(0x44), &secp);
	assert_eq!(route.introduction_node(), &IntroductionNode::NodeId(id(&provider)));
	let (fields, _) = read_hop_the_standard_way(&provider, &route.blinding_point(), &route.blinded_hops()[0].encrypted_payload);
	assert!(fields.is_some());

	// WHY THE FUNCTION WAS ADDED: the library's own maker gives the last hop a form that does NOT read the standard
	// way — a node that is not of this library (LND) cannot decrypt it and drops the message.
	let own = BlindedMessagePath::one_hop(
		id(&provider), crate::sign::ReceiveAuthKey([9; 32]),
		MessageContext::Offers(OffersContext::InvoiceRequest { nonce: Nonce::from_entropy_source(&crate::util::test_utils::TestKeysInterface::new(&[1; 32], Network::Testnet)) }),
		&crate::util::test_utils::TestKeysInterface::new(&[2; 32], Network::Testnet), &secp,
	);
	let last = own.blinded_hops().len() - 1;
	let mut path_key = own.blinding_point();
	for hop in &own.blinded_hops()[..last] { path_key = read_hop_the_standard_way(&provider, &path_key, &hop.encrypted_payload).1; }
	let (fields, _) = read_hop_the_standard_way(&provider, &path_key, &own.blinded_hops()[last].encrypted_payload);
	assert_eq!(fields, None, "the library's own last hop is not in the standard form");
}
