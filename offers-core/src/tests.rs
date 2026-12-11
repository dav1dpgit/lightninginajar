//! Native tests of the core. The payer here is the library's own payer code (the code Phoenix's side stands for):
//! it makes a real, signed invoice request for the offer and CHECKS the invoice it gets back.

use super::*;
use bitcoin::network::Network;
use lightning::blinded_path::message::NextMessageHop;
use lightning::ln::channelmanager::PaymentId;
use lightning::ln::inbound_payment::ExpandedKey;
use lightning::ln::msgs::OnionMessage;
use lightning::ln::peer_handler::IgnoringMessageHandler;
use lightning::offers::invoice::Bolt12Invoice;
use lightning::offers::nonce::Nonce;
use lightning::offers::offer::OfferBuilder;
use lightning::onion_message::messenger::{peel_onion_message, PeeledOnion};
use lightning::sign::{NodeSigner, Recipient};
use lightning::util::logger::{Logger, Record};
use lightning::util::ser::LengthReadable;

fn sk(b: u8) -> SecretKey { SecretKey::from_slice(&[b; 32]).unwrap() }
fn pkey(b: u8) -> PublicKey { PublicKey::from_secret_key(&Secp256k1::new(), &sk(b)) }
fn field<'a>(v: &'a Value, name: &str) -> &'a Value { &v[name] }

struct Quiet;
impl Logger for Quiet { fn log(&self, _record: Record) {} }

/// The wallet's offer: its signing key is no node's key; the route for the ask ends at the provider (0x22),
/// through the provider's channel node (0x11), in the standard form.
fn an_offer(key_byte: u8) -> (Offer, String) {
	let secp = Secp256k1::new();
	let key = Keypair::from_secret_key(&secp, &sk(key_byte));
	let route = BlindedMessagePath::lij_ending_at(&[pkey(0x11)], pkey(0x22), &[0x77; 32], &sk(0x33), &secp);
	let offer = OfferBuilder::new(key.public_key()).chain(Network::Bitcoin).path(route).build().unwrap();
	(offer, hex::encode([key_byte; 32]))
}

struct Payer { expanded: ExpandedKey, nonce: Nonce, id: PaymentId }

/// A payer's real request for `offer`: an amount it names and a note.
fn a_request(offer: &Offer, amount_msat: u64, note: &str) -> (Payer, String) { a_request_by(offer, amount_msat, note, 9) }

/// The same, by the payer numbered `who` (another payer's request for the same offer and amount is other bytes).
fn a_request_by(offer: &Offer, amount_msat: u64, note: &str, who: u8) -> (Payer, String) {
	let secp = Secp256k1::new();
	let expanded = ExpandedKey::new([who.wrapping_sub(2); 32]);
	let nonce = Nonce::from_entropy_source(&KeysManager::new(&[who.wrapping_sub(1); 32], 1, 1, true));
	let id = PaymentId([who; 32]);
	let request = offer.request_invoice(&expanded, nonce, &secp, id).unwrap()
		.amount_msats(amount_msat).unwrap()
		.payer_note(note.to_string())
		.build_and_sign().unwrap();
	(Payer { expanded, nonce, id }, hex::encode(request.encode()))
}

/// One of the wallet's ready-made hidden payment routes, as it is handed over. (Its hops are stand-ins here: the
/// payment itself is shown with real nodes in the library copy's `lij_offer_stock_tests`.)
fn payment_routes_json() -> String {
	let route = BlindedMessagePath::from_blinded_path(pkey(0x22), pkey(0x44), vec![
		BlindedHop { blinded_node_id: pkey(0x45), encrypted_payload: vec![1; 40] },
		BlindedHop { blinded_node_id: pkey(0x46), encrypted_payload: vec![2; 60] },
	]);
	json!([{ "route": hex::encode(route.encode()), "fee_base_msat": 1000, "fee_ppm": 2500, "cltv_expiry_delta": 80,
		"htlc_minimum_msat": 1, "htlc_maximum_msat": 5_000_000_000u64 }]).to_string()
}

#[test]
fn a_request_for_the_offer_is_answered_and_the_payer_accepts_the_invoice() {
	let (offer, secret) = an_offer(0x5A);
	let (payer, request) = a_request(&offer, 250_000, "thanks");
	let hash = hex::encode([0xAB; 32]);

	// what the helper reads from the request, and how it finds the offer
	let facts: Value = serde_json::from_str(&request_facts(&request).unwrap()).unwrap();
	let kept: Value = serde_json::from_str(&offer_facts(&offer.to_string()).unwrap()).unwrap();
	assert_eq!(field(&facts, "amount_msat"), 250_000);
	assert_eq!(field(&facts, "payer_note"), "thanks");
	assert_eq!(field(&facts, "offer_part_sha256"), field(&kept, "offer_part_sha256"));
	assert_eq!(field(&facts, "issuer"), field(&kept, "issuer"));
	// the same request seen again has the same id
	assert_eq!(request_facts(&request).unwrap(), request_facts(&request).unwrap());

	let out: Value = serde_json::from_str(&answer(&request, &offer.to_string(), &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap()).unwrap();
	assert_eq!(field(&out, "amount_msat"), 250_000);
	assert_eq!(field(&out, "payment_hash"), hash.as_str());

	// THE PAYER'S OWN CHECK of what came back: it is the invoice for its request, signed by the offer's key
	let invoice = Bolt12Invoice::try_from(hex::decode(out["invoice"].as_str().unwrap()).unwrap()).unwrap();
	assert_eq!(invoice.verify_using_payer_data(payer.id, payer.nonce, &payer.expanded, &Secp256k1::new()), Ok(payer.id));
	assert_eq!(Some(invoice.signing_pubkey()), offer.issuer_signing_pubkey());
	assert_eq!(invoice.amount_msats(), 250_000);
	assert_eq!(invoice.payment_hash().0, [0xAB; 32]);
	assert_eq!(invoice.relative_expiry(), Duration::from_secs(3600));
	assert_eq!(invoice.created_at(), Duration::from_secs(1_800_000_000));
	assert_eq!(invoice.payment_paths().len(), 1);
	assert_eq!(invoice.payment_paths()[0].introduction_node(), &IntroductionNode::NodeId(pkey(0x22)));
	assert_eq!(invoice.payment_paths()[0].payinfo.fee_proportional_millionths, 2500);

	// the same request answered again gives the same invoice, byte for byte (nothing in it is random)
	let again: Value = serde_json::from_str(&answer(&request, &offer.to_string(), &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap()).unwrap();
	assert_eq!(out["invoice"], again["invoice"]);
}

#[test]
fn a_request_for_another_offer_and_a_wrong_key_are_refused() {
	let (offer_a, secret_a) = an_offer(0x5A);
	let (offer_b, secret_b) = an_offer(0x5B);
	let (_, request_for_a) = a_request(&offer_a, 250_000, "");
	let hash = hex::encode([0xAB; 32]);
	let refused = |offer: &Offer, secret: &str| answer(&request_for_a, &offer.to_string(), secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap_err();
	assert!(refused(&offer_b, &secret_b).starts_with("not_this_offer:"));
	assert!(refused(&offer_a, &secret_b).starts_with("wrong_key:"));
	assert!(answer(&request_for_a, &offer_a.to_string(), &secret_a, "[]", &hash, 1_800_000_000, 3600).unwrap_err().starts_with("no_route:"));
	// one byte of the request changed: its signature no longer holds
	let mut bytes = hex::decode(&request_for_a).unwrap(); let last = bytes.len() - 1; bytes[last] ^= 1;
	assert!(answer(&hex::encode(bytes), &offer_a.to_string(), &secret_a, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap_err().starts_with("bad_request:"));
	assert!(!refusal("This wallet cannot receive this amount right now").is_empty());
}

#[test]
fn a_route_as_lnd_hands_it_over_reads_back_the_same() {
	let route = route_ending_at(&json!([hex::encode(pkey(0x11).serialize())]).to_string(), &hex::encode(pkey(0x22).serialize()), &hex::encode([0x77; 32]), &hex::encode([0x33; 32])).unwrap();
	let parts: Value = serde_json::from_str(&route_parts(&route).unwrap()).unwrap();
	assert_eq!(parts["first_node"], hex::encode(pkey(0x11).serialize()));
	assert_eq!(parts["hops"].as_array().unwrap().len(), 2);
	let back = route_from_parts(parts["first_node"].as_str().unwrap(), parts["path_key"].as_str().unwrap(), &parts["hops"].to_string()).unwrap();
	assert_eq!(back, route);
}

#[test]
fn the_packet_is_read_by_the_routes_first_node_and_passed_on_to_the_last_node() {
	let secp = Secp256k1::new();
	// the provider's channel node is a real node of the library here, so its own reader takes the packet
	let channel_node = KeysManager::new(&[0xC1; 32], 1, 1, true);
	let channel_node_id = channel_node.get_node_id(Recipient::Node).unwrap();
	let provider_id = pkey(0x22);
	let route = route_ending_at(&json!([hex::encode(channel_node_id.serialize())]).to_string(), &hex::encode(provider_id.serialize()), &hex::encode([0x77; 32]), &hex::encode([0x33; 32])).unwrap();

	let (offer, _) = an_offer(0x5A);
	let (_, request) = a_request(&offer, 250_000, "");
	let packet: Value = serde_json::from_str(&packet_for(&route, 64, &request, &hex::encode([0xEE; 32]), "").unwrap()).unwrap();
	assert_eq!(packet["peer"], hex::encode(channel_node_id.serialize()));

	// as it travels: the path key, then the packet with its length
	let onion = hex::decode(packet["onion"].as_str().unwrap()).unwrap();
	let mut wire = hex::decode(packet["path_key"].as_str().unwrap()).unwrap();
	wire.extend_from_slice(&(onion.len() as u16).to_be_bytes());
	wire.extend_from_slice(&onion);
	let message = <OnionMessage as LengthReadable>::read_from_fixed_length_buffer(&mut &wire[..]).unwrap();

	match peel_onion_message(&message, &secp, &channel_node, &Quiet, &IgnoringMessageHandler {}) {
		Ok(PeeledOnion::Forward(NextMessageHop::NodeId(next), _passed_on)) => assert_eq!(next, provider_id),
		Ok(_) => panic!("the channel node did not pass the message on"),
		Err(()) => panic!("the channel node could not read the packet"),
	}
	assert!(packet_for(&route, 63, &request, &hex::encode([0xEE; 32]), "").unwrap_err().starts_with("bad_field:"));
}

/// NOT A CHECK: writes the fixtures the helper's own tests use (lijox-offers/test/fixtures.json) when
/// OFFERS_FIXTURES_OUT names a file. Real offers and real signed requests, made by the library's own payer code.
#[test]
fn fixtures_for_the_helpers_tests() {
	let out = match std::env::var("OFFERS_FIXTURES_OUT") { Ok(o) => o, Err(_) => return };
	let (offer, secret) = an_offer(0x5A);
	let (other, other_secret) = an_offer(0x5B);
	let key = |b: u8| hex::encode(pkey(b).serialize());
	// a route to answer by, as LND hands it over: through one node (0x61) to the payer (0x62)
	let answer_route = route_ending_at(&json!([key(0x61)]).to_string(), &key(0x62), &hex::encode([0x66; 32]), &hex::encode([0x67; 32])).unwrap();
	let answer_parts: Value = serde_json::from_str(&route_parts(&answer_route).unwrap()).unwrap();
	// the same, but its first node is the provider itself (0x22)
	let answer_here = route_ending_at(&json!([key(0x22)]).to_string(), &key(0x62), &hex::encode([0x66; 32]), &hex::encode([0x68; 32])).unwrap();
	let answer_here_parts: Value = serde_json::from_str(&route_parts(&answer_here).unwrap()).unwrap();
	// 0.2.0: codes of the first wallet's own making (an amount and a memo; a memo alone), and one somebody else wrote
	// with that wallet's signing key, its routes and the real code's check value, for another amount
	let code = offer_of(&code_make(&secret, &offer.to_string(), 300_000, "two flat whites").unwrap()).unwrap();
	let code_open = offer_of(&code_make(&secret, &offer.to_string(), 0, "donations").unwrap()).unwrap();
	let mut forged = OfferBuilder::new(offer.issuer_signing_pubkey().unwrap()).metadata(code.metadata().unwrap().clone()).unwrap()
		.chain(Network::Bitcoin).amount_msats(1_000).description("two flat whites".to_string());
	for p in offer.paths() { forged = forged.path(p.clone()); }
	let forged = forged.build().unwrap();
	let fixtures = json!({
		"made_by": "offers-core src/tests.rs fixtures_for_the_helpers_tests (the library's own payer code)",
		"provider": key(0x22), "channel_node": key(0x11),
		"offer": offer.to_string(), "offer_secret": secret,
		"other_offer": other.to_string(), "other_offer_secret": other_secret,
		"code": code.to_string(), "code_open": code_open.to_string(),
		"payment_routes": serde_json::from_str::<Value>(&payment_routes_json()).unwrap(),
		"requests": {
			"small": a_request(&offer, 250_000, "thanks").1,
			"small_by_another_payer": a_request_by(&offer, 250_000, "", 0x30).1,
			"big": a_request(&offer, 61_000_000, "").1,
			"for_the_other_offer": a_request(&other, 250_000, "").1,
			"for_the_code": a_request(&code, 300_000, "thanks").1,
			"for_the_code_by_another_payer": a_request_by(&code, 300_000, "", 0x30).1,
			"for_the_open_code": a_request(&code_open, 7_000, "").1,
			"for_a_forged_code": a_request(&forged, 1_000, "").1,
			"for_the_code_naming_no_amount": hex::encode(code.request_invoice(&ExpandedKey::new([4; 32]), Nonce::from_entropy_source(&KeysManager::new(&[5; 32], 1, 1, true)), &Secp256k1::new(), PaymentId([6; 32])).unwrap().build_and_sign().unwrap().encode()),
		},
		"answer_route": answer_parts, "answer_route_first_node": key(0x61),
		"answer_route_starting_here": answer_here_parts,
		// 0.4.0 (BOLT 12 Step 3): the first wallet's static invoice (good for ten years from 2026-09-21, so the
		// helper's tests do not run out), the path key its route for "a payment is waiting" arrives with at the
		// provider, one that has run out, the other wallet's, and a route to answer "send it now" by that ends at
		// another provider's node (0x71)
		"static_invoice": hex::encode(a_static_invoice_for(&offer, 0x5A, 1_790_000_000, 10 * 365 * 24 * 3600, 0x34)),
		"static_path_key": key(0x34),
		"static_invoice_again": hex::encode(a_static_invoice_for(&offer, 0x5A, 1_790_100_000, 10 * 365 * 24 * 3600, 0x35)),
		"static_path_key_again": key(0x35),
		"static_invoice_run_out": hex::encode(a_static_invoice_for(&offer, 0x5A, 1_700_000_000, 30 * 24 * 3600, 0x36)),
		"static_invoice_of_the_other_offer": hex::encode(a_static_invoice_for(&other, 0x5B, 1_790_000_000, 10 * 365 * 24 * 3600, 0x37)),
		"static_path_key_of_the_other": key(0x37),
		"waiting_answer_route": serde_json::from_str::<Value>(&route_parts(&route_ending_at("[]", &key(0x71), &hex::encode([0x72; 32]), &hex::encode([0x73; 32])).unwrap()).unwrap()).unwrap(),
		"other_provider": key(0x71),
	});
	std::fs::write(&out, serde_json::to_string_pretty(&fixtures).unwrap()).unwrap();
}

#[test]
fn an_offer_made_for_the_test_tool_is_asked_and_answered_like_a_wallets() {
	let key = |b: u8| hex::encode(pkey(b).serialize());
	let direct = route_ending_at("[]", &key(0x22), &hex::encode([0x71; 32]), &hex::encode([0x72; 32])).unwrap();
	let through = route_ending_at(&json!([key(0x11)]).to_string(), &key(0x22), &hex::encode([0x71; 32]), &hex::encode([0x73; 32])).unwrap();
	let secret = hex::encode([0x5C; 32]);
	let text = offer_make(&secret, &json!([direct, through]).to_string(), "a test").unwrap();
	let offer = text.parse::<Offer>().unwrap();
	assert_eq!(offer.paths().len(), 2);
	assert_eq!(offer.issuer_signing_pubkey(), Some(pkey(0x5C)));
	assert!(offer.amount().is_none());
	let (payer, request) = a_request(&offer, 123_000, "");
	let out: Value = serde_json::from_str(&answer(&request, &text, &secret, &payment_routes_json(), &hex::encode([0xAB; 32]), 1_800_000_000, 3600).unwrap()).unwrap();
	let invoice = Bolt12Invoice::try_from(hex::decode(out["invoice"].as_str().unwrap()).unwrap()).unwrap();
	assert_eq!(invoice.verify_using_payer_data(payer.id, payer.nonce, &payer.expanded, &Secp256k1::new()), Ok(payer.id));
	assert!(offer_make(&secret, "[]", "").unwrap_err().starts_with("no_route:"));
}

/// 0.1.2 — the test route for Step 2b's live check: two hops, the first node is the provider, the figures are the
/// provider's plus the last hop's blocks; the same inputs give the same bytes, another channel number gives others;
/// the record is one `answer` takes, and the payer's own code accepts the invoice made with it.
#[test]
fn a_test_route_naming_a_channel_number_is_a_route_an_invoice_can_carry() {
	let figures = json!({ "fee_base_msat": 1000, "fee_ppm": 250, "cltv_expiry_delta": 144, "htlc_minimum_msat": 1, "htlc_maximum_msat": 5_000_000_000u64, "last_block": 900_000 }).to_string();
	let seed = hex::encode([7u8; 32]);
	let provider = hex::encode(pkey(0x22).serialize()); let payee = hex::encode(pkey(0x33).serialize());
	let number = "17592186044416000777";
	let rec = json_of("record", &payment_route_naming(&provider, number, &payee, &figures, &seed).unwrap()).unwrap();
	let parts = json_of("parts", &route_parts(rec["route"].as_str().unwrap()).unwrap()).unwrap();
	assert_eq!(parts["first_node"].as_str().unwrap(), provider, "the route's first node is the provider, by its key");
	assert_eq!(parts["hops"].as_array().unwrap().len(), 2, "two hops: the provider, then the payee");
	assert_eq!(rec["fee_base_msat"].as_u64(), Some(1000));
	assert_eq!(rec["fee_ppm"].as_u64(), Some(250));
	assert_eq!(rec["cltv_expiry_delta"].as_u64(), Some(144 + TEST_ROUTE_FINAL_BLOCKS as u64), "the provider's blocks plus the last hop's");
	assert_eq!(rec["htlc_maximum_msat"].as_u64(), Some(4_998_749_313), "the most the route carries: the provider's 5,000,000,000 less its own fee on it (the library's figure)");
	// the same inputs, the same bytes; another number, other bytes
	assert_eq!(payment_route_naming(&provider, number, &payee, &figures, &seed).unwrap(), rec.to_string());
	let other = json_of("record", &payment_route_naming(&provider, "17592186044416000778", &payee, &figures, &seed).unwrap()).unwrap();
	assert_ne!(other["route"], rec["route"]);
	// refused in words
	assert!(payment_route_naming(&provider, "not a number", &payee, &figures, &seed).unwrap_err().starts_with("bad_number: "));
	assert!(payment_route_naming(&provider, number, &payee, "{}", &seed).unwrap_err().starts_with("bad_json: "));
	// an invoice carries it, and the payer's own code takes that invoice
	let (offer, secret) = an_offer(0x55);
	let (payer, request) = a_request(&offer, 25_000, "");
	let routes = format!("[{}]", rec);
	let out = json_of("answer", &answer(&request, &offer.to_string(), &secret, &routes, &hex::encode([9u8; 32]), 1_800_000_000, 600).unwrap()).unwrap();
	let invoice = Bolt12Invoice::try_from(hex::decode(out["invoice"].as_str().unwrap()).unwrap()).unwrap();
	assert_eq!(invoice.payment_paths().len(), 1);
	assert_eq!(invoice.payment_paths()[0].payinfo.cltv_expiry_delta, 144 + TEST_ROUTE_FINAL_BLOCKS);
	assert_eq!(invoice.verify_using_payer_data(payer.id, payer.nonce, &payer.expanded, &Secp256k1::new()), Ok(payer.id));
	assert_eq!(invoice.payment_paths()[0].introduction_node(), &IntroductionNode::NodeId(pkey(0x22)));
}

/// 0.3.0 (step2b-r2.md, -r3.md) — the route of an invoice whose payment opens a new channel: the provider's promise's
/// channel number in the provider's hop, 144 blocks stated for each of the two hops, no fee; no wallet is named to
/// make it; an invoice for a wallet's code carries it and the payer's own code takes that invoice.
#[test]
fn the_route_of_an_invoice_whose_payment_opens_a_new_channel() {
	let figures = |final_blocks: u64| json!({ "fee_base_msat": 0, "fee_ppm": 0, "cltv_expiry_delta": 144, "final_blocks": final_blocks, "htlc_minimum_msat": 1000, "htlc_maximum_msat": 50_000_000u64, "last_block": 932_304 }).to_string();
	let seed = hex::encode([7u8; 32]);
	let provider = hex::encode(pkey(0x22).serialize());
	let number = "12710668120720843177";
	let rec = json_of("record", &payment_route_for_promise(&provider, number, &figures(144), &seed).unwrap()).unwrap();
	let parts = json_of("parts", &route_parts(rec["route"].as_str().unwrap()).unwrap()).unwrap();
	assert_eq!(parts["first_node"].as_str().unwrap(), provider, "the route's first node is the provider, by its key");
	assert_eq!(parts["hops"].as_array().unwrap().len(), 2, "two hops: the provider, then a payee nobody is");
	assert_eq!((rec["fee_base_msat"].as_u64(), rec["fee_ppm"].as_u64()), (Some(0), Some(0)), "no fee on the route: the opening fee comes out of the payment at the provider");
	assert_eq!(rec["cltv_expiry_delta"].as_u64(), Some(288), "144 for the provider's hop and 144 for the last");
	assert_eq!(rec["htlc_minimum_msat"].as_u64(), Some(1000));
	assert_eq!(rec["htlc_maximum_msat"].as_u64(), Some(50_000_000));
	// the same inputs, the same bytes; another number, another seed: other bytes
	assert_eq!(payment_route_for_promise(&provider, number, &figures(144), &seed).unwrap(), rec.to_string());
	assert_ne!(json_of("r", &payment_route_for_promise(&provider, "12710668120720843178", &figures(144), &seed).unwrap()).unwrap()["route"], rec["route"]);
	assert_ne!(json_of("r", &payment_route_for_promise(&provider, number, &figures(144), &hex::encode([8u8; 32])).unwrap()).unwrap()["route"], rec["route"]);
	// the last hop's blocks are the figure handed in
	assert_eq!(json_of("r", &payment_route_for_promise(&provider, number, &figures(42), &seed).unwrap()).unwrap()["cltv_expiry_delta"].as_u64(), Some(144 + 42));
	// refused in words
	assert!(payment_route_for_promise(&provider, "not a number", &figures(144), &seed).unwrap_err().starts_with("bad_number: "));
	assert!(payment_route_for_promise(&provider, number, &figures(17), &seed).unwrap_err().starts_with("bad_json: "), "under the library's least for a payee");
	let no_final = json!({ "fee_base_msat": 0, "fee_ppm": 0, "cltv_expiry_delta": 144, "htlc_minimum_msat": 1000, "htlc_maximum_msat": 50_000_000u64, "last_block": 932_304 }).to_string();
	assert!(payment_route_for_promise(&provider, number, &no_final, &seed).unwrap_err().starts_with("bad_json: "));
	assert!(payment_route_for_promise("02zz", number, &figures(144), &seed).is_err());
	// an invoice for a wallet's code for an amount carries it, and the payer's own code takes that invoice
	let (first, secret) = an_offer(0x5D);
	let code = offer_of(&code_make(&secret, &first.to_string(), 50_000_000, "a new channel").unwrap()).unwrap();
	let (payer, request) = a_request(&code, 50_000_000, "");
	let out = json_of("answer", &answer_code(&request, &secret, &format!("[{}]", rec), &hex::encode([0xCE; 32]), 1_800_000_000, 600).unwrap()).unwrap();
	let invoice = Bolt12Invoice::try_from(hex::decode(out["invoice"].as_str().unwrap()).unwrap()).unwrap();
	assert_eq!(invoice.verify_using_payer_data(payer.id, payer.nonce, &payer.expanded, &Secp256k1::new()), Ok(payer.id));
	assert_eq!(invoice.amount_msats(), 50_000_000);
	assert_eq!(invoice.payment_paths().len(), 1);
	let info = &invoice.payment_paths()[0].payinfo;
	assert_eq!((info.fee_base_msat, info.fee_proportional_millionths, info.cltv_expiry_delta, info.htlc_maximum_msat), (0, 0, 288, 50_000_000));
	assert_eq!(invoice.payment_paths()[0].introduction_node(), &IntroductionNode::NodeId(pkey(0x22)));
	assert_eq!(invoice.relative_expiry(), std::time::Duration::from_secs(600));
}

/// 0.2.0 (step2a-r6.md) — a wallet's code for an amount and a memo, which the helper has never seen: answered by its
/// check value, and nothing else is.
#[test]
fn a_code_for_an_amount_is_answered_by_its_check_value_and_nothing_else_is() {
	use lightning::offers::offer::Amount;
	let (first, secret) = an_offer(0x5B);
	let hash = hex::encode([0xCD; 32]);
	let code_text = code_make(&secret, &first.to_string(), 300_000, "two flat whites").unwrap();
	let code = offer_of(&code_text).unwrap();
	assert_eq!(code.amount(), Some(Amount::Bitcoin { amount_msats: 300_000 }));
	assert_eq!(code.description().map(|d| d.to_string()), Some("two flat whites".to_string()));
	assert_eq!(code.issuer_signing_pubkey(), first.issuer_signing_pubkey(), "signed for by the key of the wallet's first code");
	assert_eq!(code.paths(), first.paths(), "asked over the first code's routes");
	assert_eq!(code.metadata().map(|m| (m.len(), m[0])), Some((33, CODE_CHECK_SCHEME)));
	// the same inputs, the same code; another amount or memo, another code
	assert_eq!(code_make(&secret, &first.to_string(), 300_000, "two flat whites").unwrap(), code_text);
	assert_ne!(code_make(&secret, &first.to_string(), 300_001, "two flat whites").unwrap(), code_text);
	assert_ne!(code_make(&secret, &first.to_string(), 300_000, "two flat white").unwrap(), code_text);

	// a real request for it is answered, and the payer's own code accepts the invoice
	let (payer, request) = a_request(&code, 300_000, "thanks");
	let out: Value = serde_json::from_str(&answer_code(&request, &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap()).unwrap();
	let invoice = Bolt12Invoice::try_from(hex::decode(out["invoice"].as_str().unwrap()).unwrap()).unwrap();
	assert_eq!(invoice.verify_using_payer_data(payer.id, payer.nonce, &payer.expanded, &Secp256k1::new()), Ok(payer.id));
	assert_eq!(Some(invoice.signing_pubkey()), first.issuer_signing_pubkey());
	assert_eq!(invoice.amount_msats(), 300_000);
	assert_eq!(invoice.payment_hash().0, [0xCD; 32]);
	// the facts the helper finds the wallet by: the code's signing key is the first code's
	let facts: Value = serde_json::from_str(&request_facts(&request).unwrap()).unwrap();
	let kept: Value = serde_json::from_str(&offer_facts(&first.to_string()).unwrap()).unwrap();
	assert_eq!(field(&facts, "issuer"), field(&kept, "issuer"));
	assert_ne!(field(&facts, "offer_part_sha256"), field(&kept, "offer_part_sha256"));

	assert_eq!(code_check(&request, &secret), Ok(true));
	assert_eq!(code_check(&request, &hex::encode([0x5C; 32])), Ok(false));
	// the way for a code the helper holds does not answer it with the first code
	assert!(answer(&request, &first.to_string(), &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap_err().starts_with("not_this_offer: "));
	// another wallet's private key
	assert!(answer_code(&request, &hex::encode([0x5C; 32]), &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap_err().starts_with("not_this_wallets_code: "));
	// a code SOMEBODY ELSE wrote: this wallet's signing key and routes and the check value of the real code, another amount
	let mut b = OfferBuilder::new(first.issuer_signing_pubkey().unwrap()).metadata(code.metadata().unwrap().clone()).unwrap()
		.chain(Network::Bitcoin).amount_msats(1_000).description("two flat whites".to_string());
	for p in first.paths() { b = b.path(p.clone()); }
	let forged = b.build().unwrap();
	let (_, forged_request) = a_request(&forged, 1_000, "");
	assert!(answer_code(&forged_request, &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap_err().starts_with("not_this_wallets_code: "));
	assert_eq!(code_check(&forged_request, &secret), Ok(false));
	// the wallet's first code carries no check value: it is answered the old way only
	let (_, first_request) = a_request(&first, 5_000, "");
	assert!(answer_code(&first_request, &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap_err().starts_with("not_this_wallets_code: "));
	assert!(answer(&first_request, &first.to_string(), &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).is_ok());
	// a payer's own code cannot ask for less than the code's amount
	assert!(code.request_invoice(&ExpandedKey::new([1; 32]), Nonce::from_entropy_source(&KeysManager::new(&[2; 32], 1, 1, true)), &Secp256k1::new(), PaymentId([3; 32])).unwrap().amount_msats(299_999).is_err());

	// a request for the code that names NO amount (the payer's code may leave it out for a code with an amount): the
	// facts say the code's amount, and the invoice is for it
	let bare = hex::encode(code.request_invoice(&ExpandedKey::new([4; 32]), Nonce::from_entropy_source(&KeysManager::new(&[5; 32], 1, 1, true)), &Secp256k1::new(), PaymentId([6; 32])).unwrap().build_and_sign().unwrap().encode());
	let bare_facts: Value = serde_json::from_str(&request_facts(&bare).unwrap()).unwrap();
	assert_eq!(field(&bare_facts, "amount_msat"), 300_000);
	let bare_out: Value = serde_json::from_str(&answer_code(&bare, &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap()).unwrap();
	assert_eq!(field(&bare_out, "amount_msat"), 300_000);

	// a memo and no amount: the payer chooses the amount
	let open = offer_of(&code_make(&secret, &first.to_string(), 0, "donations").unwrap()).unwrap();
	assert_eq!(open.amount(), None);
	let (payer2, request2) = a_request(&open, 7_000, "");
	let out2: Value = serde_json::from_str(&answer_code(&request2, &secret, &payment_routes_json(), &hash, 1_800_000_000, 3600).unwrap()).unwrap();
	let invoice2 = Bolt12Invoice::try_from(hex::decode(out2["invoice"].as_str().unwrap()).unwrap()).unwrap();
	assert_eq!(invoice2.verify_using_payer_data(payer2.id, payer2.nonce, &payer2.expanded, &Secp256k1::new()), Ok(payer2.id));
	assert_eq!(invoice2.amount_msats(), 7_000);
	// refused in words
	assert!(code_make(&secret, &first.to_string(), 5_000, "").unwrap_err().starts_with("no_description: "));
	assert!(code_make(&hex::encode([0x5C; 32]), &first.to_string(), 5_000, "x").unwrap_err().starts_with("wrong_key: "));
}

/// 0.4.0 (BOLT 12 Step 3): a wallet's static invoice, made with the library's own builder and signed with the
/// code's key (`lij_for_offer_with_keys`, the way the wallet's engine makes it).
fn a_static_invoice(offer: &Offer, key_byte: u8, created_at_secs: u64) -> Vec<u8> { a_static_invoice_for(offer, key_byte, created_at_secs, 30 * 24 * 3600, 0x34) }

/// The same, good for `good_for_secs`, its route for "a payment is waiting" ending at the provider (0x22) with the
/// route secret `route_secret` — so the path key that route arrives with at the provider is that secret's public key.
fn a_static_invoice_for(offer: &Offer, key_byte: u8, created_at_secs: u64, good_for_secs: u32, route_secret: u8) -> Vec<u8> {
	use lightning::offers::static_invoice::StaticInvoiceBuilder;
	let secp = Secp256k1::new();
	let key = Keypair::from_secret_key(&secp, &sk(key_byte));
	let waiting = BlindedMessagePath::lij_ending_at(&[], pkey(0x22), &[0x55; 32], &sk(route_secret), &secp);
	let invoice = StaticInvoiceBuilder::lij_for_offer_with_keys(offer, payment_routes(&payment_routes_json()).unwrap(), vec![waiting], Duration::from_secs(created_at_secs), key).unwrap()
		.relative_expiry(good_for_secs)
		.build_and_sign(&secp).unwrap();
	invoice.encode()
}

#[test]
fn a_static_invoice_is_taken_only_for_its_own_code_and_key() {
	let (offer, _) = an_offer(0x61);
	let bytes = a_static_invoice(&offer, 0x61, 1_800_000_000);
	// the wallet's own: taken, and what it says
	let facts: Value = serde_json::from_str(&static_invoice_facts(&hex::encode(&bytes), &offer.to_string()).unwrap()).unwrap();
	assert_eq!(field(&facts, "signing_key"), &json!(hex::encode(pkey(0x61).serialize())));
	assert_eq!((field(&facts, "created_at").as_u64(), field(&facts, "until").as_u64()), (Some(1_800_000_000), Some(1_800_000_000 + 30 * 24 * 3600)));
	assert_eq!((field(&facts, "payment_routes").as_u64(), field(&facts, "message_routes").as_u64(), field(&facts, "bytes").as_u64()), (Some(1), Some(1), Some(bytes.len() as u64)));
	assert!(bytes.len() < STATIC_INVOICE_MAX_BYTES, "a wallet's static invoice is well under the limit: {} bytes", bytes.len());
	// the library's builder refuses a key that is not the code's, so no static invoice for this code can carry one
	{
		use lightning::offers::static_invoice::StaticInvoiceBuilder;
		let secp = Secp256k1::new();
		let waiting = BlindedMessagePath::lij_ending_at(&[], pkey(0x22), &[0x55; 32], &sk(0x34), &secp);
		assert!(StaticInvoiceBuilder::lij_for_offer_with_keys(&offer, payment_routes(&payment_routes_json()).unwrap(), vec![waiting], Duration::from_secs(1), Keypair::from_secret_key(&secp, &sk(0x62))).is_err());
	}
	// another wallet's static invoice (its own code, its own key) is not taken for this code
	let (other, _) = an_offer(0x62);
	let theirs = a_static_invoice(&other, 0x62, 1_800_000_000);
	assert!(static_invoice_facts(&hex::encode(&theirs), &offer.to_string()).unwrap_err().starts_with("not_this_offer"));
	// one byte changed: the signature no longer holds
	let mut bent = bytes.clone();
	let at = bent.len() - 70;
	bent[at] ^= 1;
	assert!(static_invoice_facts(&hex::encode(&bent), &offer.to_string()).unwrap_err().starts_with("bad_static_invoice"));
	// too large, not hex, not a static invoice
	assert!(static_invoice_facts(&"00".repeat(STATIC_INVOICE_MAX_BYTES + 1), &offer.to_string()).unwrap_err().starts_with("too_large"));
	assert!(static_invoice_facts("zz", &offer.to_string()).unwrap_err().starts_with("bad_hex"));
	let (_, request) = a_request(&offer, 1000, "");
	assert!(static_invoice_facts(&request, &offer.to_string()).unwrap_err().starts_with("bad_static_invoice"));
}
