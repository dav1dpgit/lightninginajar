//! lijox-offers-core — the core of the LIJOX offers helper (BOLT 12 Step 2a, docs/design/bolt12/step2a-r1.md).
//!
//! The helper on a provider's box answers a payer's invoice request for a LiJ wallet's offer while the wallet is
//! closed. Everything that needs the Lightning library is here, built to ONE wasm file from the wallet's own
//! library copy; the helper's Node program does the rest (LND's calls, its files).
//!
//! Every function takes and gives plain text: hex for bytes, JSON for records. An error is `<code>: <words>`.
//! Nothing here reads a clock, a file or the network; nothing here holds a node's key.
//!
//!   request_facts     what an invoice request says (who, how much, the note), and its id
//!   answer            a request for a registered offer → a signed invoice on a given hash and given routes
//!   refusal           the bytes of a refusal message
//!   offer_make        an offer for the helper's test tool (a wallet makes its own in its engine)
//!   route_ending_at   a route for onion messages that ends at another node, in the standard form
//!   route_from_parts  a route as LND hands it (first node, path key, hops) → the route's bytes
//!   route_parts       the reverse
//!   packet_for        the onion packet that carries ONE final field along a route — what LND's send call takes
//!   answer_code       0.2.0: a request for a code the helper has never seen — one the wallet made for an amount and a
//!                     memo — is answered when the code carries the wallet's CHECK VALUE (step2a-r6.md)
//!   code_check        does the code a request names carry a wallet's check value
//!   code_make         such a code, for the helper's tests (a wallet makes its own in its engine, the same way)
//!   static_invoice_facts   0.4.0 (BOLT 12 Step 3, step3-r3.md and -r5.md): what a wallet's STATIC INVOICE says, checked
//!                     before the helper keeps it — signed by the code's own key, for the same code, at most 5 KiB
//!   payment_route_naming   FOR A TEST ON A BOX: a hidden payment route whose first node is told to forward into the
//!                     channel with a given number (0.1.2 — Step 2b's live check, step2b-r1.md D14)

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine};
use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
use core::time::Duration;
use lightning::blinded_path::message::BlindedMessagePath;
use lightning::blinded_path::payment::{
	BlindedPayInfo, BlindedPaymentPath, Bolt12RefundContext, ForwardTlvs, PaymentConstraints, PaymentContext, PaymentForwardNode, PaymentRelay,
	UnauthenticatedReceiveTlvs,
};
use lightning::blinded_path::{BlindedHop, EmptyNodeIdLookUp, IntroductionNode};
use lightning::offers::invoice::UnsignedBolt12Invoice;
use lightning::offers::invoice_error::InvoiceError;
use lightning::ln::inbound_payment::ExpandedKey;
use lightning::offers::invoice_request::InvoiceRequest;
use lightning::offers::nonce::Nonce;
use lightning::offers::offer::Offer;
use lightning::offers::static_invoice::StaticInvoice;
use lightning::onion_message::messenger::{create_onion_message, Destination, OnionMessagePath};
use lightning::onion_message::packet::OnionMessageContents;
use lightning::sign::KeysManager;
use lightning::types::features::BlindedHopFeatures;
use lightning::types::payment::{PaymentHash, PaymentSecret};
use lightning::util::ser::{Readable, Writeable, Writer};
use serde_json::{json, Value};

pub const VERSION: &str = "0.4.0";

type R<T> = Result<T, String>;

fn bytes_of(name: &str, hex_text: &str) -> R<Vec<u8>> {
	hex::decode(hex_text.trim()).map_err(|_| format!("bad_hex: {} is not hex", name))
}
fn key_of(name: &str, hex_text: &str) -> R<PublicKey> {
	PublicKey::from_slice(&bytes_of(name, hex_text)?).map_err(|_| format!("bad_key: {} is not a public key", name))
}
fn secret_of(name: &str, hex_text: &str) -> R<SecretKey> {
	SecretKey::from_slice(&bytes_of(name, hex_text)?).map_err(|_| format!("bad_key: {} is not a private key", name))
}
fn array32(name: &str, hex_text: &str) -> R<[u8; 32]> {
	let b = bytes_of(name, hex_text)?;
	if b.len() != 32 { return Err(format!("bad_length: {} is not 32 bytes", name)); }
	let mut a = [0u8; 32]; a.copy_from_slice(&b); Ok(a)
}
fn json_of(name: &str, text: &str) -> R<Value> {
	serde_json::from_str(text).map_err(|_| format!("bad_json: {}", name))
}

// ── the offer's own fields inside a request ───────────────────────────────────────────────────────────────────

/// One BigSize number at `at`; moves `at` past it.
fn bigsize(b: &[u8], at: &mut usize) -> Option<u64> {
	let first = *b.get(*at)?;
	let (len, value) = match first {
		0xfd => (3, u16::from_be_bytes(b.get(*at + 1..*at + 3)?.try_into().ok()?) as u64),
		0xfe => (5, u32::from_be_bytes(b.get(*at + 1..*at + 5)?.try_into().ok()?) as u64),
		0xff => (9, u64::from_be_bytes(b.get(*at + 1..*at + 9)?.try_into().ok()?)),
		n => (1, n as u64),
	};
	*at += len;
	Some(value)
}

/// The records of a BOLT 12 text that are the OFFER's own (types 1–79 and 1,000,000,000–1,999,999,999), byte for
/// byte, in their order. For an offer that is all of it; for an invoice request it is the offer the payer names.
/// BOLT 12: a request is answered only when these "exactly match a valid, unexpired offer".
pub fn offer_part(bytes: &[u8]) -> Option<Vec<u8>> {
	let (mut at, mut out) = (0usize, Vec::new());
	while at < bytes.len() {
		let start = at;
		let kind = bigsize(bytes, &mut at)?;
		let len = bigsize(bytes, &mut at)? as usize;
		let end = at.checked_add(len)?;
		if end > bytes.len() { return None; }
		if (1..=79).contains(&kind) || (1_000_000_000..=1_999_999_999).contains(&kind) { out.extend_from_slice(&bytes[start..end]); }
		at = end;
	}
	Some(out)
}

fn offer_of(text: &str) -> R<Offer> {
	text.trim().parse::<Offer>().map_err(|e| format!("bad_offer: {:?}", e))
}
fn request_of(bytes: Vec<u8>) -> R<InvoiceRequest> {
	InvoiceRequest::try_from(bytes).map_err(|e| format!("bad_request: {:?}", e))
}

/// What a request says. `id` is the same for the same request seen again (a payer sends one ask several times):
/// the helper answers the same id with the same invoice.
pub fn request_facts(request_hex: &str) -> R<String> {
	let bytes = bytes_of("request", request_hex)?;
	let part = offer_part(&bytes).ok_or("bad_request: its records cannot be read")?;
	let request = request_of(bytes.clone())?;
	// 0.2.0: the amount the invoice will be for. A request for a code WITH an amount need not name one: it is then the
	// code's amount for each item asked. (For a code with no amount the request must name it — the library's rule.)
	let amount_msat = match request.amount_msats() {
		Some(a) => Some(a),
		None => match request.amount() {
			Some(lightning::offers::offer::Amount::Bitcoin { amount_msats }) => amount_msats.checked_mul(request.quantity().unwrap_or(1)),
			_ => None,
		},
	};
	Ok(json!({
		"id": hex::encode(Sha256::hash(&bytes).to_byte_array()),
		"offer_part_sha256": hex::encode(Sha256::hash(&part).to_byte_array()),
		"issuer": request.issuer_signing_pubkey().map(|k| hex::encode(k.serialize())),
		"payer": hex::encode(request.payer_signing_pubkey().serialize()),
		"amount_msat": amount_msat,
		"quantity": request.quantity(),
		"payer_note": request.payer_note().map(|n| n.to_string()),
	}).to_string())
}

/// 0.4.0 (BOLT 12 Step 3): THE LARGEST STATIC INVOICE the helper keeps for a wallet.
pub const STATIC_INVOICE_MAX_BYTES: usize = 5 * 1024;

/// 0.4.0 (BOLT 12 Step 3): WHAT A WALLET'S STATIC INVOICE SAYS, checked before the helper keeps it and hands it to
/// payers. The wallet made and signed it ahead of time; the helper signs nothing. It is taken only when:
///   - it is at most 5 KiB and the library reads it (the library checks its signature against the key it names);
///   - the key it names is the signing key of `offer_text`, the wallet's registered code;
///   - the offer's own records inside it are that code's, byte for byte (the test a payer's library makes).
/// `created_at` and `until` are seconds; whether it is in date is the caller's question (nothing here reads a clock).
pub fn static_invoice_facts(static_invoice_hex: &str, offer_text: &str) -> R<String> {
	let bytes = bytes_of("static_invoice", static_invoice_hex)?;
	if bytes.len() > STATIC_INVOICE_MAX_BYTES { return Err(format!("too_large: a static invoice is at most {} bytes", STATIC_INVOICE_MAX_BYTES)); }
	let offer = offer_of(offer_text)?;
	let invoice = StaticInvoice::try_from(bytes.clone()).map_err(|e| format!("bad_static_invoice: {:?}", e))?;
	if Some(invoice.signing_pubkey()) != offer.issuer_signing_pubkey() { return Err("not_this_offer: the static invoice is signed with another key".to_string()); }
	let mut offer_bytes = Vec::new();
	offer.write(&mut offer_bytes).map_err(|_| "bad_offer: it cannot be written".to_string())?;
	let (theirs, ours) = (offer_part(&bytes).ok_or("bad_static_invoice: its records cannot be read")?, offer_part(&offer_bytes).ok_or("bad_offer: its records cannot be read")?);
	if theirs != ours { return Err("not_this_offer: the static invoice is for another code".to_string()); }
	let created_at = invoice.created_at().as_secs();
	Ok(json!({
		"id": hex::encode(Sha256::hash(&bytes).to_byte_array()),
		"bytes": bytes.len(),
		"signing_key": hex::encode(invoice.signing_pubkey().serialize()),
		"created_at": created_at,
		"until": created_at.saturating_add(invoice.relative_expiry().as_secs()),
		"payment_routes": invoice.payment_paths().len(),
		"message_routes": invoice.message_paths().len(),
	}).to_string())
}

/// What the helper keeps an offer under: the hash a request for it shows as `offer_part_sha256`.
pub fn offer_facts(offer_text: &str) -> R<String> {
	let offer = offer_of(offer_text)?;
	let part = offer_part(offer.as_ref()).ok_or("bad_offer: its records cannot be read")?;
	Ok(json!({
		"offer_part_sha256": hex::encode(Sha256::hash(&part).to_byte_array()),
		"issuer": offer.issuer_signing_pubkey().map(|k| hex::encode(k.serialize())),
		"amount_msat": match offer.amount() { Some(lightning::offers::offer::Amount::Bitcoin { amount_msats }) => Some(amount_msats), _ => None },
		"routes": offer.paths().len(),
	}).to_string())
}

// ── routes ────────────────────────────────────────────────────────────────────────────────────────────────────

fn route_of(name: &str, route_hex: &str) -> R<BlindedMessagePath> {
	let bytes = bytes_of(name, route_hex)?;
	<BlindedMessagePath as Readable>::read(&mut &bytes[..]).map_err(|_| format!("bad_route: {} cannot be read", name))
}
fn first_node_of(route: &BlindedMessagePath) -> R<PublicKey> {
	match route.introduction_node() {
		IntroductionNode::NodeId(id) => Ok(*id),
		_ => Err("first_node_by_channel_number: the route names its first node by a channel number".to_string()),
	}
}

/// A route for onion messages through `via` (a JSON list of node keys, may be empty) that ends at `last_node` —
/// which is not the caller — with every hop in the standard form.
pub fn route_ending_at(via_json: &str, last_node_hex: &str, path_id_hex: &str, secret_hex: &str) -> R<String> {
	let via: Vec<PublicKey> = json_of("via", via_json)?.as_array().ok_or("bad_json: via is not a list")?
		.iter().map(|v| key_of("via", v.as_str().unwrap_or(""))).collect::<R<_>>()?;
	let route = BlindedMessagePath::lij_ending_at(
		&via, key_of("last_node", last_node_hex)?, &bytes_of("path_id", path_id_hex)?, &secret_of("secret", secret_hex)?, &Secp256k1::new(),
	);
	Ok(hex::encode(route.encode()))
}

/// A route as LND hands it over (the route to answer by): its first node, its path key, and `hops`, a JSON list of
/// `{"node": hex, "data": hex}`.
pub fn route_from_parts(first_node_hex: &str, path_key_hex: &str, hops_json: &str) -> R<String> {
	let hops: Vec<BlindedHop> = json_of("hops", hops_json)?.as_array().ok_or("bad_json: hops is not a list")?.iter().map(|h| Ok(BlindedHop {
		blinded_node_id: key_of("hop node", h["node"].as_str().unwrap_or(""))?,
		encrypted_payload: bytes_of("hop data", h["data"].as_str().unwrap_or(""))?,
	})).collect::<R<_>>()?;
	if hops.is_empty() { return Err("bad_route: no hops".to_string()); }
	let route = BlindedMessagePath::from_blinded_path(key_of("first_node", first_node_hex)?, key_of("path_key", path_key_hex)?, hops);
	Ok(hex::encode(route.encode()))
}

pub fn route_parts(route_hex: &str) -> R<String> {
	let route = route_of("route", route_hex)?;
	Ok(json!({
		"first_node": hex::encode(first_node_of(&route)?.serialize()),
		"path_key": hex::encode(route.blinding_point().serialize()),
		"hops": route.blinded_hops().iter().map(|h| json!({ "node": hex::encode(h.blinded_node_id.serialize()), "data": hex::encode(&h.encrypted_payload) })).collect::<Vec<_>>(),
	}).to_string())
}

/// An offer with no amount, signed for by `secret`'s key, asked over the given routes (hex, as `route_ending_at`
/// makes them). The WALLET makes its own offers in its engine; this is for the helper's test tool, which registers
/// a hand-made offer on a box to show an ask and its answer.
pub fn offer_make(secret_hex: &str, routes_json: &str, description: &str) -> R<String> {
	let secp = Secp256k1::new();
	let key = Keypair::from_secret_key(&secp, &secret_of("secret", secret_hex)?);
	let routes = json_of("routes", routes_json)?;
	let routes = routes.as_array().ok_or("bad_json: routes is not a list")?;
	if routes.is_empty() { return Err("no_route: an offer needs a route for the ask".to_string()); }
	let mut builder = lightning::offers::offer::OfferBuilder::new(key.public_key());
	if !description.is_empty() { builder = builder.description(description.to_string()); }
	for r in routes { builder = builder.path(route_of("a route for the ask", r.as_str().unwrap_or(""))?); }
	Ok(builder.build().map_err(|e| format!("cannot_make_offer: {:?}", e))?.to_string())
}

// ── a wallet's codes for an amount and a memo (0.2.0, docs/design/bolt12/step2a-r6.md) ──────────────────────────
//
// A wallet makes any number of codes: for each amount and memo, one. The helper keeps NO list of them. Each carries,
// in its metadata record (type 4), one byte 01 and a CHECK VALUE over all its other records, made with a key that
// comes from the code's private signing key — which the helper holds since the wallet's first code was registered.
// A request names its code by carrying the code's records; the helper computes the value again and compares.

/// The scheme's byte in front of the value.
pub const CODE_CHECK_SCHEME: u8 = 1;

/// The key for the check values of every code signed for by `secret`.
fn check_key(secret: &SecretKey) -> [u8; 32] {
	let mut e = HmacEngine::<Sha256>::new(&secret.secret_bytes());
	e.input(b"LiJ-Offer-check-v1");
	Hmac::<Sha256>::from_engine(e).to_byte_array()
}

/// The check value of a code whose records, WITHOUT its metadata record, are `records`.
fn check_value(secret: &SecretKey, records: &[u8]) -> [u8; 32] {
	let mut e = HmacEngine::<Sha256>::new(&check_key(secret));
	e.input(records);
	Hmac::<Sha256>::from_engine(e).to_byte_array()
}

/// The offer's own records of a BOLT 12 text, split: all of them but the metadata record (type 4), byte for byte in
/// their order; and the metadata record's value, when there is one.
fn offer_part_and_metadata(bytes: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
	let (mut at, mut out, mut metadata) = (0usize, Vec::new(), None);
	while at < bytes.len() {
		let start = at;
		let kind = bigsize(bytes, &mut at)?;
		let len = bigsize(bytes, &mut at)? as usize;
		let end = at.checked_add(len)?;
		if end > bytes.len() { return None; }
		if kind == 4 { metadata = Some(bytes[at..end].to_vec()); }
		else if (1..=79).contains(&kind) || (1_000_000_000..=1_999_999_999).contains(&kind) { out.extend_from_slice(&bytes[start..end]); }
		at = end;
	}
	Some((out, metadata))
}

/// Is the code these records are of one that `secret`'s wallet made? (Its metadata is the scheme's byte and the
/// right check value.) The comparison takes the same time for a right and a wrong value.
fn code_is_checked(secret: &SecretKey, bytes: &[u8]) -> bool {
	let Some((records, Some(metadata))) = offer_part_and_metadata(bytes) else { return false };
	if metadata.len() != 33 || metadata[0] != CODE_CHECK_SCHEME { return false; }
	let want = check_value(secret, &records);
	metadata[1..].iter().zip(want.iter()).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0
}

/// Does the code this request names carry the check value of `offer_secret`'s wallet? The helper asks this BEFORE
/// anything else is done for a request that names a code it does not hold: a code somebody else wrote gets no
/// answer, takes no entry and counts for nothing.
pub fn code_check(request_hex: &str, offer_secret_hex: &str) -> R<bool> {
	Ok(code_is_checked(&secret_of("offer_secret", offer_secret_hex)?, &bytes_of("request", request_hex)?))
}

/// A code of the wallet that `secret` signs for: the routes for the ask of its first code (`first_code_text`), an
/// amount (`amount_msat`, 0 for none: the payer chooses), a description (may be empty when there is no amount).
/// The same inputs give the same code: nothing in it is random. The WALLET makes its codes in its engine, the same
/// way; this is for the helper's tests.
pub fn code_make(secret_hex: &str, first_code_text: &str, amount_msat: u64, description: &str) -> R<String> {
	let secp = Secp256k1::new();
	let secret = secret_of("secret", secret_hex)?;
	let key = Keypair::from_secret_key(&secp, &secret);
	let first = offer_of(first_code_text)?;
	if first.issuer_signing_pubkey() != Some(key.public_key()) { return Err("wrong_key: the private key is not the first code's".to_string()); }
	if amount_msat > 0 && description.is_empty() { return Err("no_description: a code with an amount needs a description".to_string()); }
	let make = |metadata: Option<Vec<u8>>| -> R<Offer> {
		let mut b = lightning::offers::offer::OfferBuilder::new(key.public_key());
		if let Some(m) = metadata { b = b.metadata(m).map_err(|e| format!("cannot_make_code: {:?}", e))?; }
		for chain in first.chains() {   // Bitcoin's own chain is the one a code is for when it names none
			for net in [bitcoin::Network::Testnet, bitcoin::Network::Signet, bitcoin::Network::Regtest] {
				if chain == bitcoin::constants::ChainHash::using_genesis_block(net) { b = b.chain(net); }
			}
		}
		if amount_msat > 0 { b = b.amount_msats(amount_msat); }
		if !description.is_empty() { b = b.description(description.to_string()); }
		for p in first.paths() { b = b.path(p.clone()); }
		b.build().map_err(|e| format!("cannot_make_code: {:?}", e))
	};
	let plain = make(None)?;
	let mut metadata = vec![CODE_CHECK_SCHEME];
	metadata.extend_from_slice(&check_value(&secret, plain.as_ref()));
	Ok(make(Some(metadata))?.to_string())
}

/// THE ANSWER FOR A CODE THE HELPER DOES NOT HOLD. A request whose code carries the check value of `offer_secret`'s
/// wallet gets a normal BOLT 12 invoice on `payment_hash` and the given routes, signed with the code's key — the key
/// of the wallet's first code. Refused with `not_this_wallets_code` when the value is not right, and with
/// `wrong_key` when the code names another signing key. A request under the code's amount cannot be read at all
/// (the library refuses it): `bad_request`.
pub fn answer_code(request_hex: &str, offer_secret_hex: &str, routes_json: &str, payment_hash_hex: &str, created_at_secs: u64, good_for_secs: u32) -> R<String> {
	let bytes = bytes_of("request", request_hex)?;
	let secret = secret_of("offer_secret", offer_secret_hex)?;
	if !code_is_checked(&secret, &bytes) { return Err("not_this_wallets_code: the code the request names does not carry this wallet's check value".to_string()); }
	let request = request_of(bytes)?;
	let secp = Secp256k1::new();
	let key = Keypair::from_secret_key(&secp, &secret);
	if request.issuer_signing_pubkey() != Some(key.public_key()) { return Err("wrong_key: the private key is not this code's".to_string()); }
	invoice_for(request, &key, routes_json, payment_hash_hex, created_at_secs, good_for_secs)
}

/// FOR A TEST ON A BOX (0.1.2 — Step 2b's live check, the wallet repository's docs/design/bolt12/step2b-r1.md, D14).
/// A hidden PAYMENT route of two hops: `provider`, told to forward into the channel with the number
/// `channel_number`, then `payee`. It is given as ONE record of an entry's `routes` list, the form `answer` takes.
/// The number may be one that no channel has: the check is whether the provider's node hands a payment that arrives
/// on such a route to its interceptor. `figures` is JSON: fee_base_msat, fee_ppm, cltv_expiry_delta (the provider's
/// forwarding figures the route states), htlc_minimum_msat, htlc_maximum_msat, last_block (the highest block number a
/// payment on the route may run to). `seed` is 32 fresh random bytes.
/// THE PAYEE'S PART IS MADE WITH KEYS OF THE SEED, not with any node's: no node can take a payment on this route. It
/// is for a payment that is meant to fail.
pub fn payment_route_naming(provider_hex: &str, channel_number: &str, payee_hex: &str, figures_json: &str, seed_hex: &str) -> R<String> {
	route_naming(provider_hex, channel_number, key_of("payee", payee_hex)?, figures_json, seed_hex, TEST_ROUTE_FINAL_BLOCKS)
}

/// 0.3.0 (BOLT 12 Step 2b — the wallet repository's docs/design/bolt12/step2b-r2.md and -r3.md): THE HIDDEN PAYMENT
/// ROUTE OF AN INVOICE WHOSE PAYMENT OPENS A NEW CHANNEL. Two hops: `provider`, told to forward into the channel with
/// the number `channel_number` — the number of the provider's promise of a new channel, which no channel has — then
/// a payee. It is given as ONE record of an invoice's `routes` list, the form `answer` and `answer_code` take.
/// THE PROVIDER NEVER FORWARDS A PAYMENT THAT ARRIVES ON THIS ROUTE: its adapter holds the payment, opens the channel
/// and sends its OWN payment to the wallet. So the payee's part of the route is read by nobody. It is made with a key
/// and a secret that come from the seed alone; it names no wallet and no node.
/// `figures` is JSON: fee_base_msat, fee_ppm, cltv_expiry_delta (what the route states for the provider's hop),
/// final_blocks (what it states for the last hop — the blocks the provider's own payment to the wallet has left;
/// the wallet's library refuses a payment whose last block is 40 or fewer ahead, so this figure is also how long
/// the provider may hold the payment for a closed wallet), htlc_minimum_msat, htlc_maximum_msat, last_block (the
/// highest block number a payment on the route may run to). `seed` is 32 fresh random bytes.
pub fn payment_route_for_promise(provider_hex: &str, channel_number: &str, figures_json: &str, seed_hex: &str) -> R<String> {
	let f = json_of("figures", figures_json)?;
	let final_blocks = u16::try_from(f["final_blocks"].as_u64().ok_or("bad_json: the figures have no final_blocks")?).map_err(|_| "bad_json: final_blocks")?;
	if final_blocks < TEST_ROUTE_FINAL_BLOCKS { return Err("bad_json: final_blocks is under the library's least for a payee".to_string()); }
	let seed = array32("seed", seed_hex)?;
	let secp = Secp256k1::new();
	let payee = SecretKey::from_slice(&Sha256::hash(&[&seed[..], b"lijox-offers-core promise payee key"].concat()).to_byte_array())
		.map_err(|_| "bad_seed: the seed gives no key".to_string())?;
	route_naming(provider_hex, channel_number, PublicKey::from_secret_key(&secp, &payee), figures_json, seed_hex, final_blocks)
}

fn route_naming(provider_hex: &str, channel_number: &str, payee: PublicKey, figures_json: &str, seed_hex: &str, final_blocks: u16) -> R<String> {
	let number: u64 = channel_number.trim().parse().map_err(|_| "bad_number: the channel number is not a whole number".to_string())?;
	let f = json_of("figures", figures_json)?;
	let n = |name: &str| f[name].as_u64().ok_or(format!("bad_json: the figures have no {}", name));
	let fee_base_msat = u32::try_from(n("fee_base_msat")?).map_err(|_| "bad_json: fee_base_msat")?;
	let fee_ppm = u32::try_from(n("fee_ppm")?).map_err(|_| "bad_json: fee_ppm")?;
	let cltv_expiry_delta = u16::try_from(n("cltv_expiry_delta")?).map_err(|_| "bad_json: cltv_expiry_delta")?;
	let (htlc_minimum_msat, htlc_maximum_msat) = (n("htlc_minimum_msat")?, n("htlc_maximum_msat")?);
	let last_block = u32::try_from(n("last_block")?).map_err(|_| "bad_json: last_block")?;
	let seed = array32("seed", seed_hex)?;
	let keys = KeysManager::new(&seed, 1, 1, true);
	let secp = Secp256k1::new();
	let forward = PaymentForwardNode {
		tlvs: ForwardTlvs {
			short_channel_id: number,
			payment_relay: PaymentRelay { cltv_expiry_delta, fee_proportional_millionths: fee_ppm, fee_base_msat },
			payment_constraints: PaymentConstraints { max_cltv_expiry: last_block, htlc_minimum_msat },
			features: BlindedHopFeatures::empty(),
			next_blinding_override: None,
		},
		node_id: key_of("provider", provider_hex)?,
		htlc_maximum_msat,
	};
	// the payee's part: a key and a secret that come from the seed alone
	let own = ExpandedKey::new(Sha256::hash(&[&seed[..], b"lijox-offers-core test payee"].concat()).to_byte_array());
	let payee_tlvs = UnauthenticatedReceiveTlvs {
		payment_secret: PaymentSecret(Sha256::hash(&[&seed[..], b"lijox-offers-core test secret"].concat()).to_byte_array()),
		payment_constraints: PaymentConstraints { max_cltv_expiry: last_block, htlc_minimum_msat: 1 },
		payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {}),
	}.authenticate(Nonce::from_entropy_source(&keys), &own);
	let path = BlindedPaymentPath::new(&[forward], payee, payee_tlvs, htlc_maximum_msat, final_blocks, &keys, &secp)
		.map_err(|_| "cannot_make_route: the library refused these figures".to_string())?;
	let first = match path.introduction_node() {
		IntroductionNode::NodeId(id) => *id,
		_ => return Err("first_node_by_channel_number: the route names its first node by a channel number".to_string()),
	};
	let route = BlindedMessagePath::from_blinded_path(first, path.blinding_point(), path.blinded_hops().to_vec());
	Ok(json!({
		"route": hex::encode(route.encode()),
		"fee_base_msat": path.payinfo.fee_base_msat,
		"fee_ppm": path.payinfo.fee_proportional_millionths,
		"cltv_expiry_delta": path.payinfo.cltv_expiry_delta,
		"htlc_minimum_msat": path.payinfo.htlc_minimum_msat,
		"htlc_maximum_msat": path.payinfo.htlc_maximum_msat.min((1u64 << 53) - 1),
	}).to_string())
}
/// The blocks a test route leaves for its last hop (the library's own least for a payee is 18).
pub const TEST_ROUTE_FINAL_BLOCKS: u16 = 18;

// ── the answer ────────────────────────────────────────────────────────────────────────────────────────────────

/// The wallet's ready-made hidden payment routes, as it handed them over: a JSON list of
/// `{"route": hex, "fee_base_msat", "fee_ppm", "cltv_expiry_delta", "htlc_minimum_msat", "htlc_maximum_msat"}`.
fn payment_routes(routes_json: &str) -> R<Vec<BlindedPaymentPath>> {
	let list = json_of("routes", routes_json)?;
	let list = list.as_array().ok_or("bad_json: routes is not a list")?;
	let n = |v: &Value, name: &str| v[name].as_u64().ok_or(format!("bad_json: a route has no {}", name));
	list.iter().map(|v| {
		let route = route_of("a payment route", v["route"].as_str().unwrap_or(""))?;
		let payinfo = BlindedPayInfo {
			fee_base_msat: u32::try_from(n(v, "fee_base_msat")?).map_err(|_| "bad_json: fee_base_msat")?,
			fee_proportional_millionths: u32::try_from(n(v, "fee_ppm")?).map_err(|_| "bad_json: fee_ppm")?,
			cltv_expiry_delta: u16::try_from(n(v, "cltv_expiry_delta")?).map_err(|_| "bad_json: cltv_expiry_delta")?,
			htlc_minimum_msat: n(v, "htlc_minimum_msat")?,
			htlc_maximum_msat: n(v, "htlc_maximum_msat")?,
			features: BlindedHopFeatures::empty(),
		};
		Ok(BlindedPaymentPath::from_blinded_path_and_payinfo(first_node_of(&route)?, route.blinding_point(), route.blinded_hops().to_vec(), payinfo))
	}).collect()
}

/// THE ANSWER. A request that names `offer_text` exactly gets a normal BOLT 12 invoice on `payment_hash` and the
/// given routes, good for `good_for_secs` from `created_at_secs`, signed with the offer's own key. Refused with
/// `not_this_offer` when the request's offer fields are not this offer's, byte for byte.
pub fn answer(request_hex: &str, offer_text: &str, offer_secret_hex: &str, routes_json: &str, payment_hash_hex: &str, created_at_secs: u64, good_for_secs: u32) -> R<String> {
	let bytes = bytes_of("request", request_hex)?;
	let offer = offer_of(offer_text)?;
	let named = offer_part(&bytes).ok_or("bad_request: its records cannot be read")?;
	let own = offer_part(offer.as_ref()).ok_or("bad_offer: its records cannot be read")?;
	if named != own { return Err("not_this_offer: the request does not name this offer exactly".to_string()); }
	let request = request_of(bytes)?;

	let secp = Secp256k1::new();
	let key = Keypair::from_secret_key(&secp, &secret_of("offer_secret", offer_secret_hex)?);
	if offer.issuer_signing_pubkey() != Some(key.public_key()) { return Err("wrong_key: the private key is not this offer's".to_string()); }

	invoice_for(request, &key, routes_json, payment_hash_hex, created_at_secs, good_for_secs)
}

/// The invoice for a request that has been found to be for a code of `key`'s: on `payment_hash` and the given routes,
/// good for `good_for_secs` from `created_at_secs`, signed with `key`. (The one tail of `answer` and `answer_code`.)
fn invoice_for(request: InvoiceRequest, key: &Keypair, routes_json: &str, payment_hash_hex: &str, created_at_secs: u64, good_for_secs: u32) -> R<String> {
	let secp = Secp256k1::new();
	let routes = payment_routes(routes_json)?;
	if routes.is_empty() { return Err("no_route: no payment route was given".to_string()); }
	let hash = PaymentHash(array32("payment_hash", payment_hash_hex)?);

	let unsigned = request.respond_with_no_std(routes, hash, Duration::from_secs(created_at_secs))
		.map_err(|e| format!("cannot_answer: {:?}", e))?
		.relative_expiry(good_for_secs)
		.build().map_err(|e| format!("cannot_answer: {:?}", e))?;
	let invoice = unsigned.sign(|m: &UnsignedBolt12Invoice| Ok(secp.sign_schnorr_no_aux_rand(m.as_ref().as_digest(), key)))
		.map_err(|e| format!("cannot_sign: {:?}", e))?;
	Ok(json!({ "invoice": hex::encode(invoice.encode()), "amount_msat": invoice.amount_msats(), "payment_hash": hex::encode(invoice.payment_hash().0) }).to_string())
}

/// The bytes of a refusal message with these words (the final field 68 of an onion message).
pub fn refusal(words: &str) -> String {
	hex::encode(InvoiceError::from_string(words.to_string()).encode())
}

// ── the packet ────────────────────────────────────────────────────────────────────────────────────────────────

/// One final field of an onion message: 64 an invoice request, 66 an invoice, 68 a refusal.
#[derive(Debug)]
struct OneField { field: u64, bytes: Vec<u8> }
impl Writeable for OneField {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> { w.write_all(&self.bytes) }
}
impl OnionMessageContents for OneField {
	fn tlv_type(&self) -> u64 { self.field }
	fn msg_type(&self) -> &'static str { "one field" }
}

/// The onion packet that carries `value` as final field `field` along `route`, and optionally a route to answer
/// by. `seed` is 32 fresh random bytes from the caller (the packet's one-time keys come from it). Gives what LND's
/// send call takes: the peer to hand it to (the route's first node), the path key and the packet.
pub fn packet_for(route_hex: &str, field: u64, value_hex: &str, seed_hex: &str, answer_route_hex: &str) -> R<String> {
	if field < 64 { return Err("bad_field: a final field is 64 or higher".to_string()); }
	let route = route_of("route", route_hex)?;
	let first_node = first_node_of(&route)?;
	let answer_route = if answer_route_hex.trim().is_empty() { None } else { Some(route_of("answer_route", answer_route_hex)?) };
	// one-time keys only: this is not a node's key, and it is never the first node of a route
	let keys = KeysManager::new(&array32("seed", seed_hex)?, 1, 1, true);
	let (keys_ref, lookup) = (&keys, &EmptyNodeIdLookUp {});
	let path = OnionMessagePath { intermediate_nodes: vec![], destination: Destination::BlindedPath(route), first_node_addresses: vec![] };
	let contents = OneField { field, bytes: bytes_of("value", value_hex)? };
	let (to, message, _) = create_onion_message(&keys_ref, &keys_ref, &lookup, &Secp256k1::new(), path, contents, answer_route)
		.map_err(|e| format!("cannot_build_packet: {:?}", e))?;
	if to != first_node { return Err("cannot_build_packet: the packet is not for the route's first node".to_string()); }
	Ok(json!({
		"peer": hex::encode(to.serialize()),
		"path_key": hex::encode(message.blinding_point.serialize()),
		"onion": hex::encode(message.onion_routing_packet.encode()),
	}).to_string())
}

// ── the wasm face (Node) ──────────────────────────────────────────────────────────────────────────────────────

#[cfg(target_arch = "wasm32")]
mod wasm {
	use wasm_bindgen::prelude::*;
	fn js<T>(r: Result<T, String>) -> Result<T, JsValue> { r.map_err(|e| JsValue::from_str(&e)) }
	#[wasm_bindgen] pub fn version() -> String { super::VERSION.to_string() }
	#[wasm_bindgen] pub fn request_facts(request_hex: &str) -> Result<String, JsValue> { js(super::request_facts(request_hex)) }
	#[wasm_bindgen] pub fn offer_facts(offer_text: &str) -> Result<String, JsValue> { js(super::offer_facts(offer_text)) }
	#[wasm_bindgen] pub fn static_invoice_facts(static_invoice_hex: &str, offer_text: &str) -> Result<String, JsValue> { js(super::static_invoice_facts(static_invoice_hex, offer_text)) }
	#[wasm_bindgen] pub fn answer(request_hex: &str, offer_text: &str, offer_secret_hex: &str, routes_json: &str, payment_hash_hex: &str, created_at_secs: f64, good_for_secs: u32) -> Result<String, JsValue> {
		js(super::answer(request_hex, offer_text, offer_secret_hex, routes_json, payment_hash_hex, created_at_secs as u64, good_for_secs))
	}
	#[wasm_bindgen] pub fn refusal(words: &str) -> String { super::refusal(words) }
	#[wasm_bindgen] pub fn answer_code(request_hex: &str, offer_secret_hex: &str, routes_json: &str, payment_hash_hex: &str, created_at_secs: f64, good_for_secs: u32) -> Result<String, JsValue> {
		js(super::answer_code(request_hex, offer_secret_hex, routes_json, payment_hash_hex, created_at_secs as u64, good_for_secs))
	}
	#[wasm_bindgen] pub fn code_check(request_hex: &str, offer_secret_hex: &str) -> Result<bool, JsValue> { js(super::code_check(request_hex, offer_secret_hex)) }
	#[wasm_bindgen] pub fn code_make(secret_hex: &str, first_code_text: &str, amount_msat: f64, description: &str) -> Result<String, JsValue> {
		js(super::code_make(secret_hex, first_code_text, amount_msat as u64, description))
	}
	#[wasm_bindgen] pub fn offer_make(secret_hex: &str, routes_json: &str, description: &str) -> Result<String, JsValue> { js(super::offer_make(secret_hex, routes_json, description)) }
	#[wasm_bindgen] pub fn route_ending_at(via_json: &str, last_node_hex: &str, path_id_hex: &str, secret_hex: &str) -> Result<String, JsValue> { js(super::route_ending_at(via_json, last_node_hex, path_id_hex, secret_hex)) }
	#[wasm_bindgen] pub fn route_from_parts(first_node_hex: &str, path_key_hex: &str, hops_json: &str) -> Result<String, JsValue> { js(super::route_from_parts(first_node_hex, path_key_hex, hops_json)) }
	#[wasm_bindgen] pub fn route_parts(route_hex: &str) -> Result<String, JsValue> { js(super::route_parts(route_hex)) }
	#[wasm_bindgen] pub fn payment_route_for_promise(provider_hex: &str, channel_number: &str, figures_json: &str, seed_hex: &str) -> Result<String, JsValue> { js(super::payment_route_for_promise(provider_hex, channel_number, figures_json, seed_hex)) }
	#[wasm_bindgen] pub fn payment_route_naming(provider_hex: &str, channel_number: &str, payee_hex: &str, figures_json: &str, seed_hex: &str) -> Result<String, JsValue> {
		js(super::payment_route_naming(provider_hex, channel_number, payee_hex, figures_json, seed_hex))
	}
	#[wasm_bindgen] pub fn packet_for(route_hex: &str, field: f64, value_hex: &str, seed_hex: &str, answer_route_hex: &str) -> Result<String, JsValue> { js(super::packet_for(route_hex, field as u64, value_hex, seed_hex, answer_route_hex)) }
}

#[cfg(test)]
mod tests;
