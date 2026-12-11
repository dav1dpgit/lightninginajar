//! BOLT 12, STEP 1 — the wallet pays an offer THROUGH ITS ONE SEND PATH (docs/design/bolt12/step1-r2.md).
//! PREPARED, NOT RELEASED.
//!
//! S76, Tue 2026-12-08 — DP 06:51: "Fold it in now and test it well. You aren't saving much by having it separate,
//! and you still have all the shard-work to deal with." 06:56: "Be thoughtful on your work; you are touching a lot
//! of payment rails."
//!
//! This file holds everything about an offer that needs no wallet, no provider and no network to be tested:
//!
//!   1. READING AN OFFER (`read_offer`) — what the page shows under the Send field before anything is asked.
//!   2. THE HIDDEN ROUTE'S FEE and WHICH HIDDEN ROUTE (`hidden_fee_msat`, `choose_hidden_route`) — an invoice that
//!      comes back for an offer names one or more hidden routes to the payee, each with one fee for the whole of it.
//!   3. THE HIDDEN END (`hide_ends`, `route_parameters`, `plan_total_msat`) — through the whole of the engine's send
//!      code a payment of an offer's invoice is a plain payment TO THE FIRST NODE of the chosen hidden route, of the
//!      amount that must arrive there (the OPEN FORM). Directly before the route is handed to the library, the hidden
//!      end is put on here.
//!   4. THE REQUEST'S STATES (`Asks`) and WHAT A PAYMENT OF ITS INVOICE IS (`pay_view`, the handle the page passes
//!      where it passes an invoice's text).
//!
//! The library's rule for a route with a hidden end (routing/router.rs, `RouteHop` and `BlindedTail`), which (3)
//! follows: the LAST OPEN hop — the hidden route's first node — carries as its `fee_msat` the fee of the whole hidden
//! route and as its `cltv_expiry_delta` the block delta of the whole hidden route; the tail carries the amount that
//! arrives. Every hop before it carries its own fee, as in any route.
//!
//! The arithmetic of (3) is played with the library's own real nodes in
//! patches/lightning/src/ln/lij_offer_pay_tests.rs (nine tests, run by hand on the outside copy of the library).

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Mutex;

use bitcoin::secp256k1::PublicKey;
use bitcoin::Network;
use lightning::blinded_path::payment::BlindedPaymentPath;
use lightning::blinded_path::IntroductionNode;
use lightning::offers::invoice::Bolt12Invoice;
use lightning::offers::invoice_request::InvoiceRequest;
use lightning::offers::static_invoice::StaticInvoice;
use lightning::offers::offer::{Amount, Offer, Quantity};
use lightning::ln::channelmanager::RecipientOnionFields;
use lightning::routing::router::{BlindedTail, Path, PaymentParameters, RouteParameters};
use lightning::types::payment::PaymentHash;

// ── 1. reading an offer ─────────────────────────────────────────────────────────────────────────────────────────

/// What an offer says, for the line under the Send field. `payable` false comes with `why_not`, one of:
/// "not_an_offer", "expired", "other_network", "currency" (its amount is not in bitcoin).
/// `quantity`: "one" (the offer takes one and asks nothing), "bounded" (it asks how many, at most `quantity_max`),
/// "unbounded" (it asks how many, any number).
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct OfferFacts {
    pub payable: bool,
    pub why_not: Option<&'static str>,
    /// the offer's own id (a hash of its bytes) — the same offer always gives the same id
    pub id: Option<String>,
    pub description: Option<String>,
    pub issuer: Option<String>,
    /// the amount when it is in bitcoin; None when the offer leaves the amount to the payer
    pub amount_msat: Option<u64>,
    /// an amount in another currency: its ISO 4217 code and the amount in that currency's smallest unit
    pub currency: Option<String>,
    pub currency_amount: Option<u64>,
    /// seconds since 1970 after which the offer is no longer good
    pub expires_at: Option<u64>,
    /// the first node of each of the offer's own routes (hex), or the offer's signing key when it has no route —
    /// the node an invoice request must reach
    pub first_nodes: Vec<String>,
    pub quantity: &'static str,
    /// the most the offer takes, when it names a most
    pub quantity_max: Option<u64>,
}

fn not_an_offer() -> OfferFacts {
    OfferFacts { payable: false, why_not: Some("not_an_offer"), id: None, description: None, issuer: None, amount_msat: None,
        currency: None, currency_amount: None, expires_at: None, first_nodes: vec![], quantity: "one", quantity_max: None }
}

/// The offer's text as the library reads it: no `lightning:` in front, the `lno=` value of a `bitcoin:` link, no
/// blanks around it, lower case when it came all in capitals (a QR code may carry it so).
pub fn clean_offer_text(text: &str) -> String {
    let mut t = text.trim().to_string();
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("bitcoin:") {
        if let Some(q) = t.find('?') {
            let found = t[q + 1..].split('&').find_map(|kv| {
                let mut it = kv.splitn(2, '=');
                let k = it.next().unwrap_or("");
                if k.eq_ignore_ascii_case("lno") { it.next().map(|v| v.to_string()) } else { None }
            });
            t = found.unwrap_or_default();
        } else { t.clear(); }
    } else if lower.starts_with("lightning:") {
        t = t["lightning:".len()..].trim_start_matches('/').to_string();
    }
    let t = t.trim().to_string();
    if !t.is_empty() && t.chars().all(|c| !c.is_ascii_lowercase()) { t.to_ascii_lowercase() } else { t }
}

/// Parse the text as an offer, or None.
pub fn parse_offer(text: &str) -> Option<Offer> {
    let t = clean_offer_text(text);
    if !t.to_ascii_lowercase().starts_with("lno1") { return None; }
    Offer::from_str(&t).ok()
}

/// Read an offer for the page. `now_secs` is the wallet's clock (seconds since 1970).
pub fn read_offer(text: &str, network: Network, now_secs: u64) -> OfferFacts {
    let offer = match parse_offer(text) { Some(o) => o, None => return not_an_offer() };
    let (amount_msat, currency, currency_amount) = match offer.amount() {
        Some(Amount::Bitcoin { amount_msats }) => (Some(amount_msats), None, None),
        Some(Amount::Currency { iso4217_code, amount }) => (None, Some(iso4217_code.as_str().to_string()), Some(amount)),
        None => (None, None, None),
    };
    let mut first_nodes: Vec<String> = offer.paths().iter().filter_map(|p| match p.introduction_node() {
        IntroductionNode::NodeId(pk) => Some(pk.to_string()),
        IntroductionNode::DirectedShortChannelId(..) => None,
    }).collect();
    if offer.paths().is_empty() {
        if let Some(pk) = offer.issuer_signing_pubkey() { first_nodes.push(pk.to_string()); }
    }
    let (quantity, quantity_max) = match offer.supported_quantity() {
        Quantity::One => ("one", None),
        Quantity::Bounded(n) => ("bounded", Some(n.get())),
        Quantity::Unbounded => ("unbounded", None),
    };
    let why_not = if offer.is_expired_no_std(std::time::Duration::from_secs(now_secs)) { Some("expired") }
        else if !offer.supports_chain(bitcoin::constants::ChainHash::using_genesis_block(network)) { Some("other_network") }
        else if currency.is_some() { Some("currency") }
        else { None };
    OfferFacts {
        payable: why_not.is_none(),
        why_not,
        id: Some(hex::encode(offer.id().0)),
        description: offer.description().map(|d| d.to_string()).filter(|d| !d.is_empty()),
        issuer: offer.issuer().map(|d| d.to_string()).filter(|d| !d.is_empty()),
        amount_msat, currency, currency_amount,
        expires_at: offer.absolute_expiry().map(|d| d.as_secs()),
        first_nodes,
        quantity,
        quantity_max,
    }
}

/// The quantity a request carries: None for an offer that takes one and asks nothing (a typed 0 or 1 is that);
/// else the number typed, which must be at least 1 and not above the offer's most.
pub fn quantity_to_ask(facts: &OfferFacts, typed: u64) -> Result<Option<u64>, &'static str> {
    match facts.quantity {
        "one" => if typed <= 1 { Ok(None) } else { Err("takes_one_only") },
        _ => {
            if typed == 0 { return Err("needs_quantity"); }
            if let Some(most) = facts.quantity_max { if typed > most { return Err("quantity_above_most"); } }
            Ok(Some(typed))
        }
    }
}

/// The note a request carries to the payee: trimmed, nothing in it that is not a printable letter, at most 280
/// letters. None when nothing is left.
pub fn note_to_ask(typed: &str) -> Option<String> {
    let s: String = typed.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() { return None; }
    Some(s.chars().take(280).collect())
}

// ── 2. the hidden route's fee, and which hidden route ───────────────────────────────────────────────────────────

/// The fee of a whole hidden route for an amount that ARRIVES: base + amount × millionths / 1,000,000, the division
/// rounding down — the library's own arithmetic for a payer (routing/router.rs `compute_fees`), so this wallet pays
/// what any wallet built on the same library pays. None when the numbers do not fit.
pub fn hidden_fee_msat(fee_base_msat: u32, fee_proportional_millionths: u32, amount_msat: u64) -> Option<u64> {
    amount_msat.checked_mul(fee_proportional_millionths as u64)
        .and_then(|part| (fee_base_msat as u64).checked_add(part / 1_000_000))
}

/// What a hidden route says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenRouteFacts {
    /// None when the route names its first node by a channel number (this wallet cannot look that up)
    pub first_node: Option<PublicKey>,
    pub fee_base_msat: u32,
    pub fee_proportional_millionths: u32,
    pub cltv_expiry_delta: u16,
    pub htlc_minimum_msat: u64,
    pub htlc_maximum_msat: u64,
    /// the route demands something of the payer that this library does not know
    pub demands_unknown: bool,
    pub hops: usize,
}

pub fn hidden_route_facts(path: &BlindedPaymentPath) -> HiddenRouteFacts {
    HiddenRouteFacts {
        first_node: match path.introduction_node() { IntroductionNode::NodeId(pk) => Some(*pk), IntroductionNode::DirectedShortChannelId(..) => None },
        fee_base_msat: path.payinfo.fee_base_msat,
        fee_proportional_millionths: path.payinfo.fee_proportional_millionths,
        cltv_expiry_delta: path.payinfo.cltv_expiry_delta,
        htlc_minimum_msat: path.payinfo.htlc_minimum_msat,
        htlc_maximum_msat: path.payinfo.htlc_maximum_msat,
        demands_unknown: path.payinfo.features.requires_unknown_bits(),
        hops: path.blinded_hops().len(),
    }
}

/// Which of an invoice's hidden routes this wallet uses for `amount_msat`: one that fits (its first node is named
/// by key, it demands nothing unknown, the amount is inside its limits), and among those one whose first node is
/// the provider itself (no route has to be asked for), else the first. The error says why none fits:
/// "no_hidden_route", "first_node_by_channel_number", "demands_unknown", "amount_below_minimum",
/// "amount_above_maximum".
pub fn choose_hidden_route(routes: &[HiddenRouteFacts], amount_msat: u64, provider: &PublicKey) -> Result<usize, &'static str> {
    if routes.is_empty() { return Err("no_hidden_route"); }
    let mut why = "no_hidden_route";
    let mut first_fit: Option<usize> = None;
    for (i, r) in routes.iter().enumerate() {
        let first = match r.first_node { Some(pk) => pk, None => { why = "first_node_by_channel_number"; continue; } };
        if r.demands_unknown { why = "demands_unknown"; continue; }
        if amount_msat < r.htlc_minimum_msat { why = "amount_below_minimum"; continue; }
        if amount_msat > r.htlc_maximum_msat { why = "amount_above_maximum"; continue; }
        if hidden_fee_msat(r.fee_base_msat, r.fee_proportional_millionths, amount_msat).is_none() { continue; }
        if &first == provider { return Ok(i); }
        if first_fit.is_none() { first_fit = Some(i); }
    }
    first_fit.ok_or(why)
}

// ── 3. the hidden end ───────────────────────────────────────────────────────────────────────────────────────────

/// THE BLOCKS THIS WALLET ADDS to a payment over a hidden route (round 2, D5). A payee built on this library keeps,
/// as the HTLC's expiry, the height the SENDER wrote into the onion (ln/onion_payment.rs, `incoming_cltv_expiry:
/// onion_cltv_expiry`) and at each new block gives back every held HTLC within 39 blocks of it
/// (ln/channelmanager.rs, `height >= htlc.cltv_expiry - HTLC_FAIL_BACK_BUFFER`). For a hidden route the sender writes
/// its own block height and no more (BOLT 4), so with nothing added a payment the payee has not yet claimed — one
/// shard waiting for the other — is given back at the payee's NEXT block. 42 is the library's own smallest final
/// delta, the number that rule was written around: a held payment is then kept through three new blocks. Shown both
/// ways with real nodes (lij_offer_pay_tests.rs, the two tests of 7). Payees leave room for added blocks: 2,016 in
/// this library (offers/flow.rs), 720 in Phoenix (lightning-kmp OfferManager.kt).
pub const OFFER_EXCESS_BLOCKS: u32 = 42;
/// v413 (BOLT 12 Step 3, the paying side — docs/design/bolt12/step3-r3.md sections 3 and 4): THE BLOCKS ADDED TO A
/// PAYMENT THAT IS HELD at this wallet's own provider until the payee's wallet opens: 432, about 3 days (DP
/// 2026-12-09 22:03 "Agree on at most 3 days"). They go into the route in the two places the other added blocks go
/// (`hide_ends`): the last open hop's delta, which is the payment's own time limit, and what the payee is told.
pub const HOLD_BLOCKS: u32 = 432;
/// v414: the most of a static invoice's routes for "a payment is waiting" that the wallet hands its provider with one
/// ask (`lijox.offer_hold` takes 1 to 6 — the LIJOX async payments standard r1, section 2). An invoice that names
/// more is not refused for it: the first six are handed over.
pub const WAITING_ROUTES_MOST: usize = 6;

fn first_node_of(hidden: &BlindedPaymentPath) -> Result<PublicKey, &'static str> {
    match hidden.introduction_node() {
        IntroductionNode::NodeId(pk) => Ok(*pk),
        IntroductionNode::DirectedShortChannelId(..) => Err("first_node_by_channel_number"),
    }
}

/// The amount that must ARRIVE AT the hidden route's first node: the amount for the payee and the hidden route's fee.
/// This is the amount the whole of the send code works with for an offer's invoice (the open form).
pub fn amount_into_hidden_route(hidden: &BlindedPaymentPath, amount_msat: u64) -> Option<u64> {
    hidden_fee_msat(hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths, amount_msat)
        .and_then(|fee| amount_msat.checked_add(fee))
}

/// The most that can arrive at the payee when `handed_msat` reaches the hidden route's first node: the largest
/// share s with s + fee(s) ≤ handed. None when the handed amount pays for nothing.
pub fn share_for_handed(fee_base_msat: u32, fee_proportional_millionths: u32, handed_msat: u64) -> Option<u64> {
    let base = fee_base_msat as u64;
    if handed_msat <= base { return None; }
    let fits = |s: u64| hidden_fee_msat(fee_base_msat, fee_proportional_millionths, s)
        .and_then(|f| s.checked_add(f)).map(|t| t <= handed_msat).unwrap_or(false);
    // the estimate always fits and is at most one under the answer (the fee's division rounds down)
    let mut s = ((handed_msat - base) as u128 * 1_000_000 / (1_000_000 + fee_proportional_millionths as u128)) as u64;
    for _ in 0..4 { if s > 0 && !fits(s) { s -= 1; } }
    for _ in 0..4 { match s.checked_add(1) { Some(n) if fits(n) => s = n, _ => break } }
    if s == 0 || !fits(s) { None } else { Some(s) }
}

/// PUT THE HIDDEN END ON THE PATHS (round 2, section 4). Each path comes in the open form: its last hop is the
/// hidden route's first node, with the amount it is handed as its `fee_msat`. After it the payee gets exactly
/// `amount_msat` over all the paths, the hidden route exactly its fee for each share, and what a path was handed
/// beyond that is not sent. A path that cannot carry the hidden route's least amount (it is handed no more than the
/// fee — a shard of a sat against a base fee of a sat) and a path that is not needed are LEFT OUT: nothing is sent
/// over them. A refusal is `<code>: <words>` — route_ends_elsewhere, route_hands_too_little, bad_route,
/// first_node_by_channel_number — and then NOTHING has been changed.
pub fn hide_ends(paths: &mut Vec<Path>, hidden: &BlindedPaymentPath, amount_msat: u64, excess_blocks: u32) -> Result<(), String> {
    let first = first_node_of(hidden).map_err(|c| format!("{c}: the hidden route names its first node by a channel number"))?;
    let (base, ppm) = (hidden.payinfo.fee_base_msat, hidden.payinfo.fee_proportional_millionths);
    let (least, most) = (hidden.payinfo.htlc_minimum_msat.max(1), hidden.payinfo.htlc_maximum_msat);
    if paths.is_empty() { return Err("bad_route: no path".into()); }
    if amount_msat == 0 { return Err("bad_route: no amount".into()); }
    // 1. what each path can carry to the payee
    let mut shares: Vec<u64> = Vec::with_capacity(paths.len());
    for p in paths.iter() {
        if p.blinded_tail.is_some() { return Err("bad_route: a path already has a hidden end".into()); }
        let last = p.hops.last().ok_or_else(|| "bad_route: a path with no hop".to_string())?;
        if last.pubkey != first { return Err("route_ends_elsewhere: a path does not end at the hidden route's first node".into()); }
        let can = share_for_handed(base, ppm, last.fee_msat).unwrap_or(0);
        shares.push(if can < least { 0 } else { can.min(most) });
    }
    // 2. together at least the amount
    let total = shares.iter().try_fold(0u64, |a, s| a.checked_add(*s)).ok_or_else(|| "bad_route: the shares do not add up".to_string())?;
    if total < amount_msat {
        return Err(format!("route_hands_too_little: the paths pay for {} msat at the payee; {} msat is owed", total, amount_msat));
    }
    // 3. down to the amount: a whole path that is not needed goes first (the smallest), then off the largest share,
    //    never under the hidden route's least
    let mut over = total - amount_msat;
    while over > 0 {
        let whole = (0..shares.len()).filter(|i| shares[*i] > 0 && shares[*i] <= over).min_by_key(|i| (shares[*i], *i));
        if let Some(i) = whole { over -= shares[i]; shares[i] = 0; continue; }
        let i = (0..shares.len()).max_by_key(|i| (shares[*i], std::cmp::Reverse(*i))).unwrap_or(0);
        let cut = over.min(shares[i].saturating_sub(least));
        if cut == 0 { return Err("route_hands_too_little: the shares cannot be brought down to the amount".into()); }
        shares[i] -= cut;
        over -= cut;
    }
    // 4. each share's fee, held once more against what its path was handed
    let mut fees: Vec<u64> = Vec::with_capacity(shares.len());
    for (p, share) in paths.iter().zip(shares.iter()) {
        if *share == 0 { fees.push(0); continue; }
        let fee = hidden_fee_msat(base, ppm, *share).ok_or_else(|| "bad_route: the hidden route's fee does not fit".to_string())?;
        let handed = p.hops.last().map(|h| h.fee_msat).unwrap_or(0);
        if share.checked_add(fee).map(|t| t > handed).unwrap_or(true) { return Err("bad_route: a share and its fee are above what its path was handed".into()); }
        fees.push(fee);
    }
    if shares.iter().sum::<u64>() != amount_msat || shares.iter().all(|s| *s == 0) { return Err("bad_route: the shares are not the amount".into()); }
    let delta = (hidden.payinfo.cltv_expiry_delta as u32).saturating_add(excess_blocks);
    // every check has passed: only now are the paths changed
    let mut i = 0usize;
    paths.retain(|_| { let keep = shares[i] > 0; i += 1; keep });
    let kept = shares.iter().zip(fees.iter()).filter(|(s, _)| **s > 0);
    for (p, (share, fee)) in paths.iter_mut().zip(kept) {
        if let Some(last) = p.hops.last_mut() {
            last.fee_msat = *fee;
            last.cltv_expiry_delta = delta;
        }
        p.blinded_tail = Some(BlindedTail {
            trampoline_hops: vec![],
            hops: hidden.blinded_hops().to_vec(),
            blinding_point: hidden.blinding_point(),
            excess_final_cltv_expiry_delta: excess_blocks,
            final_value_msat: *share,
        });
    }
    Ok(())
}

/// THE PARAMETERS A ROUTE WITH A HIDDEN END IS HANDED TO THE LIBRARY WITH (round 2, D7): the payee is the hidden
/// route, and the onion's room is set by the library's own public call — the library sets it again when it sends
/// and expects to find the same parameters on the route (ln/outbound_payment.rs `find_initial_route`). With no
/// parameters the library makes up a payee from the last open hop, and when such a payment fails inside the hidden
/// route it finds no hidden route in its books (routing/router.rs `insert_previously_failed_blinded_path`).
/// "hidden_route_too_long": the onion has no room for this hidden route — refused before anything is sent.
pub fn route_parameters(hidden: &BlindedPaymentPath, amount_msat: u64, best_block_height: u32) -> Result<RouteParameters, &'static str> {
    let mut params = RouteParameters::from_payment_params_and_value(PaymentParameters::blinded(vec![hidden.clone()]), amount_msat);
    params.set_max_path_length(&RecipientOnionFields::spontaneous_empty(), false, best_block_height)
        .map_err(|()| "hidden_route_too_long")?;
    Ok(params)
}

/// THE SHARD PLAN'S TOTAL FOR AN OFFER (round 2, section 6): the amount, the hidden route's fee on it, one more base
/// fee for every channel beyond the first (each shard pays the base fee once), and 1,000 msat for the rounding of
/// each shard's proportional fee — rounded up to whole sats, as the plan takes it. `hide_ends` does not spend the
/// room.
pub fn plan_total_msat(amount_msat: u64, fee_base_msat: u32, fee_proportional_millionths: u32, channels: usize) -> Option<u64> {
    let fee = hidden_fee_msat(fee_base_msat, fee_proportional_millionths, amount_msat)?;
    let more = (channels.max(1) as u64 - 1).checked_mul(fee_base_msat as u64)?;
    let t = amount_msat.checked_add(fee)?.checked_add(more)?.checked_add(1_000)?;
    Some(t.checked_add(999)? / 1_000 * 1_000)
}

/// What leaves the wallet over these paths: every hop's fee, and for a path with a hidden end the share it carries.
pub fn leaving_msat(paths: &[Path]) -> u64 {
    paths.iter().map(|p| p.hops.iter().map(|h| h.fee_msat).sum::<u64>() + p.blinded_tail.as_ref().map(|t| t.final_value_msat).unwrap_or(0)).sum()
}

// ── 4. the request's states, and what a payment of its invoice is ───────────────────────────────────────────────

/// Where one request stands.
#[derive(Debug, Clone)]
pub enum AskState {
    /// the invoice request is out; nothing is back yet
    Asked,
    /// the invoice is back; the library has checked its signature against the offer and that it answers this request.
    /// `chosen`: which of its hidden routes this wallet uses (`choose_hidden_route`, decided once, when it came
    /// back), or why none fits. `paid`: a payment of this invoice was sent — one invoice is one payment.
    Invoice { invoice: Box<Bolt12Invoice>, chosen: Result<usize, String>, paid: bool },
    /// v413: a STATIC invoice came for this request, as it arrived. It is not held against the request yet: the
    /// node does that at its next look (`Asks::static_back`), with the wallet's provider and a secret it picks.
    StaticArrived(Box<StaticInvoice>),
    /// v413: the static invoice is checked — it is for the same code as the request and in date. `secret`: the
    /// payment's secret, picked by THIS wallet (its SHA-256 is the payment hash); `request`: the payer's request,
    /// which rides inside the payment so the payee's library can check it. `chosen` and `paid` as for an invoice.
    Static { invoice: Box<StaticInvoice>, request: Box<InvoiceRequest>, secret: [u8; 32], chosen: Result<usize, String>, paid: bool },
    /// the payee's side answered with a refusal; its own words
    Refused(String),
    /// the library gave the request up: no answer in its waiting time
    NoAnswer,
}

#[derive(Debug, Clone)]
pub struct Ask {
    pub offer_id: String,
    pub description: Option<String>,
    pub issuer: Option<String>,
    /// the amount asked for, the whole of it (an offer's own amount × the quantity, or the one typed)
    pub amount_msat: u64,
    /// the quantity the request carries, when the offer asks how many
    pub quantity: Option<u64>,
    /// the note the request carries to the payee
    pub note: Option<String>,
    pub asked_at_ms: u64,
    pub state: AskState,
    /// v413: the request itself, kept from the moment it is made (a payment on a STATIC invoice carries it).
    pub request: Option<Box<InvoiceRequest>>,
    /// v413: this wallet's provider holds payments for a payee whose wallet is closed (it serves lijox.offer_hold),
    /// as read when the request was made. False: a static invoice that comes for this request is not used, and the
    /// invoice that follows it is — the payment then goes as it went before v413.
    pub takes_static: bool,
}

/// WHAT A PAYMENT OF AN OFFER'S INVOICE IS, for the send code (round 2, section 3).
#[derive(Debug, Clone)]
pub struct OfferPay {
    /// the request's id
    pub id: [u8; 32],
    pub payment_hash: PaymentHash,
    /// what the payee gets
    pub payee_msat: u64,
    /// what must arrive at the hidden route's first node: the payee's amount and the hidden route's fee on it
    pub must_arrive_msat: u64,
    /// the chosen hidden route
    pub hidden: BlindedPaymentPath,
    pub first_node: PublicKey,
    /// the hidden route's block delta and the wallet's added blocks — the open form's final delta
    pub final_cltv_delta: u32,
    pub supports_mpp: bool,
    /// v413: Some for a payment on a STATIC invoice — held at this wallet's own provider until the payee's wallet opens
    pub held: Option<HeldPay>,
}

/// v413: what a payment on a static invoice needs beyond an invoice's payment.
#[derive(Debug, Clone)]
pub struct HeldPay {
    /// the payment's secret, picked by this wallet; the payment hash is its SHA-256
    pub secret: [u8; 32],
    /// the payer's request, inside the payment
    pub request: InvoiceRequest,
    pub hold_blocks: u32,
    /// the static invoice's routes for "a payment is waiting" (each route's bytes) — for the provider that holds
    pub waiting_routes: Vec<Vec<u8>>,
}

/// The payment hash of a payment whose secret this wallet picked.
pub fn hash_of_secret(secret: &[u8; 32]) -> PaymentHash {
    use bitcoin::hashes::Hash as _;
    PaymentHash(bitcoin::hashes::sha256::Hash::hash(secret).to_byte_array())
}

/// The requests of this start of the wallet, by request id. Kept in memory only: an invoice is good for about two
/// hours and a reload asks again. At most `MAX_ASKS`; the oldest goes first.
pub struct Asks { map: Mutex<HashMap<[u8; 32], Ask>> }

pub const MAX_ASKS: usize = 24;

impl Asks {
    pub fn new() -> Self { Self { map: Mutex::new(HashMap::new()) } }

    pub fn asked(&self, id: [u8; 32], facts: &OfferFacts, amount_msat: u64, quantity: Option<u64>, note: Option<String>, now_ms: u64) {
        let mut m = self.map.lock().unwrap();
        while m.len() >= MAX_ASKS {
            let oldest = m.iter().min_by_key(|(_, a)| a.asked_at_ms).map(|(k, _)| *k);
            match oldest { Some(k) => { m.remove(&k); } None => break }
        }
        m.insert(id, Ask { offer_id: facts.id.clone().unwrap_or_default(), description: facts.description.clone(), issuer: facts.issuer.clone(),
            amount_msat, quantity, note, asked_at_ms: now_ms, state: AskState::Asked, request: None, takes_static: false });
    }

    /// The invoice is back; `provider` is the wallet's own provider, for the choice of the hidden route. False when
    /// no such request is known, or it already has its invoice (the library sends a request once more, so a second
    /// invoice for one request can come: the first stands).
    pub fn invoice_back(&self, id: &[u8; 32], invoice: Bolt12Invoice, provider: Option<&PublicKey>) -> bool {
        let mut m = self.map.lock().unwrap();
        match m.get_mut(id) {
            Some(a) if matches!(a.state, AskState::Asked) => {
                let routes: Vec<HiddenRouteFacts> = invoice.payment_paths().iter().map(hidden_route_facts).collect();
                let chosen = match provider {
                    Some(pk) => choose_hidden_route(&routes, invoice.amount_msats(), pk).map_err(|c| c.to_string()),
                    None => Err("no_provider".to_string()),
                };
                a.state = AskState::Invoice { invoice: Box::new(invoice), chosen, paid: false };
                true
            }
            _ => false,
        }
    }

    /// v413: the request itself, kept beside its record (a payment on a static invoice carries it inside), and
    /// whether this wallet's provider holds payments for a closed payee (`takes_static`).
    pub fn set_request(&self, id: &[u8; 32], request: InvoiceRequest, takes_static: bool) -> bool {
        match self.map.lock().unwrap().get_mut(id) { Some(a) => { a.request = Some(Box::new(request)); a.takes_static = takes_static; true } None => false }
    }

    /// v413: a STATIC invoice came for this request. It is taken only by a request that still waits (an invoice that
    /// is back stands; a second static invoice changes nothing), whose own request is at hand, at a wallet whose
    /// provider holds payments (`takes_static`). Not taken: the request stays as it is and the invoice that follows
    /// is used. A taken one is checked at the node's next look (`static_back`).
    pub fn static_arrived(&self, id: &[u8; 32], invoice: StaticInvoice) -> bool {
        let mut m = self.map.lock().unwrap();
        match m.get_mut(id) {
            Some(a) if matches!(a.state, AskState::Asked) && a.takes_static && a.request.is_some() => { a.state = AskState::StaticArrived(Box::new(invoice)); true }
            _ => false,
        }
    }

    /// v413: the requests whose static invoice has arrived and is not checked yet.
    pub fn static_waiting(&self) -> Vec<[u8; 32]> {
        self.map.lock().unwrap().iter().filter(|(_, a)| matches!(a.state, AskState::StaticArrived(_))).map(|(k, _)| *k).collect()
    }

    /// v413: THE STATIC INVOICE IS HELD AGAINST THE REQUEST. It is kept for Review only when the request is still
    /// kept, the static invoice is for the SAME CODE as the request (the library's own test, `is_from_same_offer` —
    /// its signature was checked when it was read) and it is in date. `secret`: 32 fresh random bytes — the payment's
    /// secret. Anything else: the request reads as refused, in words. Ok(true): kept. Ok(false): nothing was waiting.
    pub fn static_back(&self, id: &[u8; 32], secret: [u8; 32], provider: Option<&PublicKey>, now_secs: u64) -> bool {
        let mut m = self.map.lock().unwrap();
        let Some(a) = m.get_mut(id) else { return false };
        let invoice = match &a.state { AskState::StaticArrived(i) => i.clone(), _ => return false };
        let Some(request) = a.request.clone() else {
            a.state = AskState::Refused("The payee's wallet is not open, and this wallet no longer has its request to pay it later".into());
            return false;
        };
        if !invoice.lij_is_from_same_offer(&request) {
            a.state = AskState::Refused("The payee's side answered for another code".into());
            return false;
        }
        if invoice.created_at().as_secs().saturating_add(invoice.relative_expiry().as_secs()) <= now_secs {
            a.state = AskState::Refused("The payee's wallet is not open, and what it left for payers has run out".into());
            return false;
        }
        let routes: Vec<HiddenRouteFacts> = invoice.payment_paths().iter().map(hidden_route_facts).collect();
        let chosen = match provider {
            Some(pk) => choose_hidden_route(&routes, a.amount_msat, pk).map_err(|c| c.to_string()),
            None => Err("no_provider".to_string()),
        };
        a.state = AskState::Static { invoice, request, secret, chosen, paid: false };
        true
    }

    /// The payee's side refused. Only a request still waiting changes: an invoice that is back stands.
    pub fn refused(&self, id: &[u8; 32], words: &str) -> bool {
        let mut m = self.map.lock().unwrap();
        match m.get_mut(id) {
            Some(a) if matches!(a.state, AskState::Asked) => { a.state = AskState::Refused(plain_words(words)); true }
            _ => false,
        }
    }

    /// The library gave the request up. Only a request still waiting changes.
    pub fn no_answer(&self, id: &[u8; 32]) -> bool {
        let mut m = self.map.lock().unwrap();
        match m.get_mut(id) {
            Some(a) if matches!(a.state, AskState::Asked) => { a.state = AskState::NoAnswer; true }
            _ => false,
        }
    }

    /// A payment with this hash was sent: the invoice it belongs to is paid. True when one was marked.
    pub fn mark_paid(&self, payment_hash: &[u8; 32]) -> bool {
        let mut m = self.map.lock().unwrap();
        let mut any = false;
        for a in m.values_mut() {
            if let AskState::Invoice { invoice, paid, .. } = &mut a.state {
                if &invoice.payment_hash().0 == payment_hash && !*paid { *paid = true; any = true; }
            }
            if let AskState::Static { secret, paid, .. } = &mut a.state {   // v413
                if &hash_of_secret(secret).0 == payment_hash && !*paid { *paid = true; any = true; }
            }
        }
        any
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<Ask> { self.map.lock().unwrap().get(id).cloned() }
    pub fn forget(&self, id: &[u8; 32]) -> bool { self.map.lock().unwrap().remove(id).is_some() }
    pub fn len(&self) -> usize { self.map.lock().unwrap().len() }

    /// WHAT A PAYMENT OF THIS REQUEST'S INVOICE IS — or why it is not paid (round 2, section 7): "ask_again" (no
    /// kept invoice under this id), "already_paid", "invoice_expired" (by `now_secs`, the wallet's clock),
    /// "invoice_amount_differs" (not the amount asked for), or why no hidden route fits (`choose_hidden_route`).
    pub fn pay_view(&self, id: &[u8; 32], now_secs: u64) -> Result<OfferPay, String> {
        let a = self.get(id).ok_or_else(|| "ask_again".to_string())?;
        // v413: a payment on a STATIC invoice — the payee gets the amount asked for (a static invoice names none);
        // the payment hash is the hash of this wallet's own secret; one path only; the hold's blocks are added
        if let AskState::Static { invoice, request, secret, chosen, paid } = &a.state {
            if *paid { return Err("already_paid".into()); }
            if invoice.created_at().as_secs().saturating_add(invoice.relative_expiry().as_secs()) <= now_secs { return Err("invoice_expired".into()); }
            let payee_msat = a.amount_msat;
            let i = chosen.clone()?;
            let hidden = invoice.payment_paths().get(i).cloned().ok_or_else(|| "no_hidden_route".to_string())?;
            let first_node = first_node_of(&hidden).map_err(|c| c.to_string())?;
            let must_arrive_msat = amount_into_hidden_route(&hidden, payee_msat).ok_or_else(|| "amount_above_maximum".to_string())?;
            use lightning::util::ser::Writeable as _;
            return Ok(OfferPay {
                id: *id,
                payment_hash: hash_of_secret(secret),
                payee_msat,
                must_arrive_msat,
                final_cltv_delta: (hidden.payinfo.cltv_expiry_delta as u32).saturating_add(OFFER_EXCESS_BLOCKS).saturating_add(HOLD_BLOCKS),
                supports_mpp: false,
                first_node,
                hidden,
                held: Some(HeldPay { secret: *secret, request: (**request).clone(), hold_blocks: HOLD_BLOCKS, waiting_routes: invoice.message_paths().iter().take(WAITING_ROUTES_MOST).map(|p| p.encode()).collect() }),
            });
        }
        let (invoice, chosen, paid) = match &a.state {
            AskState::Invoice { invoice, chosen, paid } => (invoice, chosen, *paid),
            _ => return Err("ask_again".into()),
        };
        if paid { return Err("already_paid".into()); }
        if invoice.is_expired_no_std(std::time::Duration::from_secs(now_secs)) { return Err("invoice_expired".into()); }
        let payee_msat = invoice.amount_msats();
        if payee_msat != a.amount_msat { return Err("invoice_amount_differs".into()); }
        let i = chosen.clone()?;
        let hidden = invoice.payment_paths().get(i).cloned().ok_or_else(|| "no_hidden_route".to_string())?;
        let first_node = first_node_of(&hidden).map_err(|c| c.to_string())?;
        let must_arrive_msat = amount_into_hidden_route(&hidden, payee_msat).ok_or_else(|| "amount_above_maximum".to_string())?;
        Ok(OfferPay {
            id: *id,
            payment_hash: invoice.payment_hash(),
            payee_msat,
            must_arrive_msat,
            final_cltv_delta: (hidden.payinfo.cltv_expiry_delta as u32).saturating_add(OFFER_EXCESS_BLOCKS),
            supports_mpp: invoice.invoice_features().supports_basic_mpp(),
            first_node,
            hidden,
            held: None,
        })
    }

    /// One request for the page.
    pub fn json(&self, id: &[u8; 32], now_ms: u64) -> String {
        let a = match self.get(id) { Some(a) => a, None => return serde_json::json!({ "state": "unknown" }).to_string() };
        let mut v = serde_json::json!({
            "offer_id": a.offer_id, "description": a.description, "issuer": a.issuer,
            "amount_msat": a.amount_msat, "quantity": a.quantity, "note": a.note,
            "waited_ms": now_ms.saturating_sub(a.asked_at_ms),
        });
        match &a.state {
            AskState::Asked | AskState::StaticArrived(_) => { v["state"] = "asked".into(); }
            // v413: a static invoice kept for Review reads as an invoice to the page, and says that its payment is HELD
            AskState::Static { invoice: inv, secret, paid, .. } => {
                v["state"] = "invoice".into();
                v["handle"] = handle_of(id).into();
                v["paid"] = (*paid).into();
                v["held"] = true.into();
                v["hold_blocks"] = HOLD_BLOCKS.into();
                v["invoice_amount_msat"] = a.amount_msat.into();
                v["payment_hash"] = hex::encode(hash_of_secret(secret).0).into();
                v["signed_by"] = inv.signing_pubkey().to_string().into();
                v["good_for_secs"] = inv.relative_expiry().as_secs().into();
                v["created_at"] = inv.created_at().as_secs().into();
                match self.pay_view(id, now_ms / 1000) {
                    Ok(pv) => {
                        v["payable"] = true.into();
                        v["hidden_fee_msat"] = (pv.must_arrive_msat - pv.payee_msat).into();
                        v["must_arrive_msat"] = pv.must_arrive_msat.into();
                        v["first_node"] = pv.first_node.to_string().into();
                        v["shards_allowed"] = false.into();
                    }
                    Err(why) => { v["payable"] = false.into(); v["why_not"] = why.into(); }
                }
            }
            AskState::NoAnswer => { v["state"] = "no_answer".into(); }
            AskState::Refused(w) => { v["state"] = "refused".into(); v["words"] = w.clone().into(); }
            AskState::Invoice { invoice: inv, paid, .. } => {
                v["state"] = "invoice".into();
                v["handle"] = handle_of(id).into();
                v["paid"] = (*paid).into();
                v["invoice_amount_msat"] = inv.amount_msats().into();
                v["payment_hash"] = hex::encode(inv.payment_hash().0).into();
                v["signed_by"] = inv.signing_pubkey().to_string().into();
                v["good_for_secs"] = inv.relative_expiry().as_secs().into();
                v["created_at"] = inv.created_at().as_secs().into();
                v["hidden_routes"] = inv.payment_paths().iter().map(|p| {
                    let f = hidden_route_facts(p);
                    serde_json::json!({
                        "first_node": f.first_node.map(|pk| pk.to_string()),
                        "fee_msat": hidden_fee_msat(f.fee_base_msat, f.fee_proportional_millionths, inv.amount_msats()),
                        "hops": f.hops, "minimum_msat": f.htlc_minimum_msat, "maximum_msat": f.htlc_maximum_msat,
                    })
                }).collect::<Vec<_>>().into();
                // what a payment of it is, or why it is not paid — the same reading the send code makes
                match self.pay_view(id, now_ms / 1000) {
                    Ok(pv) => {
                        v["payable"] = true.into();
                        v["hidden_fee_msat"] = (pv.must_arrive_msat - pv.payee_msat).into();
                        v["must_arrive_msat"] = pv.must_arrive_msat.into();
                        v["first_node"] = pv.first_node.to_string().into();
                        v["shards_allowed"] = pv.supports_mpp.into();
                    }
                    Err(why) => { v["payable"] = false.into(); v["why_not"] = why.into(); }
                }
            }
        }
        v.to_string()
    }
}

impl Default for Asks { fn default() -> Self { Self::new() } }

/// The wallet's one list of requests (one wallet runs in one engine).
pub fn asks() -> &'static Asks {
    static ASKS: std::sync::OnceLock<Asks> = std::sync::OnceLock::new();
    ASKS.get_or_init(Asks::new)
}

/// THE HANDLE: what the page passes, wherever it passes an invoice's text, to pay the invoice that came back for a
/// request — `offerpay:` and the request's id in 64 hex letters.
pub const HANDLE_PREFIX: &str = "offerpay:";
/// v409 (Step 2a, D8): the requests made for the provider's own answer INSIDE the Lightning connection — the request's
/// id and the nonce its payer data was made with, kept until the answer is checked against it (node.rs
/// offer_ask_inside_begin / _answer). The library keeps the same pair for a request it sends by onion message.
pub fn inside_asks() -> &'static Mutex<HashMap<[u8; 32], lightning::offers::nonce::Nonce>> {
    static M: std::sync::OnceLock<Mutex<HashMap<[u8; 32], lightning::offers::nonce::Nonce>>> = std::sync::OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn handle_of(id: &[u8; 32]) -> String { format!("{HANDLE_PREFIX}{}", hex::encode(id)) }
/// The request id a handle names. None for any other text — an invoice's text is never a handle.
pub fn handle_id(text: &str) -> Option<[u8; 32]> {
    let rest = text.trim().strip_prefix(HANDLE_PREFIX)?;
    if rest.len() != 64 || !rest.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    hex::decode(rest).ok()?.try_into().ok()
}
/// For a handle: the payment hash of the invoice kept under it — whether or not that invoice can still be paid —
/// or Some(None) when none is kept. None for any other text.
pub fn handle_payment_hash(text: &str) -> Option<Option<[u8; 32]>> {
    let id = handle_id(text)?;
    Some(match asks().get(&id).map(|a| a.state) {
        Some(AskState::Invoice { invoice, .. }) => Some(invoice.payment_hash().0),
        Some(AskState::Static { secret, .. }) => Some(hash_of_secret(&secret).0),   // v413
        _ => None,
    })
}
/// For a handle: what the payment is, or the refusal ("offer:<code>"). None for any other text.
pub fn pay_view(text: &str, now_secs: u64) -> Option<Result<OfferPay, String>> {
    let id = handle_id(text)?;
    Some(asks().pay_view(&id, now_secs).map_err(|c| refusal(&c)))
}

/// What the engine refuses with for an offer, as the page reads it: "offer:" and one of — not_an_offer, expired,
/// other_network, currency (from `read_offer`); amount_is_fixed, needs_amount, takes_one_only, needs_quantity,
/// quantity_above_most, no_channel, provider_no_onion_messages, request_failed (from the ask); ask_again,
/// already_paid, invoice_expired, invoice_amount_differs, no_provider and the hidden-route codes (before a payment);
/// route_ends_elsewhere, route_hands_too_little, bad_route, hidden_route_too_long (at the hidden end).
pub fn refusal(code: &str) -> String { format!("offer:{code}") }

/// The amount a request is made for: the offer's own when it names one (a typed amount must then be absent or the
/// same), else the one typed.
pub fn amount_to_ask(offer_amount_msat: Option<u64>, typed_msat: u64) -> Result<u64, &'static str> {
    match (offer_amount_msat, typed_msat) {
        (Some(a), 0) => Ok(a),
        (Some(a), t) if t == a => Ok(a),
        (Some(_), _) => Err("amount_is_fixed"),
        (None, 0) => Err("needs_amount"),
        (None, t) => Ok(t),
    }
}

/// A payee's refusal is text from outside: shown as words, cut to a line, with nothing in it that is not a
/// printable letter.
pub fn plain_words(words: &str) -> String {
    let mut s: String = words.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > 160 { s = s.chars().take(160).collect::<String>() + "…"; }
    s
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use lightning::blinded_path::payment::BlindedPayInfo;
    use lightning::blinded_path::BlindedHop;
    use lightning::offers::offer::OfferBuilder;
    use lightning::routing::router::RouteHop;
    use lightning::types::features::{BlindedHopFeatures, ChannelFeatures, NodeFeatures};

    pub(crate) fn pk(b: u8) -> PublicKey { PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap()) }
    pub(crate) const NOW: u64 = 1_796_000_000;

    pub(crate) fn hidden(first: u8, base: u32, ppm: u32, delta: u16, min: u64, max: u64, hops: usize) -> BlindedPaymentPath {
        BlindedPaymentPath::from_blinded_path_and_payinfo(
            pk(first), pk(0x70),
            (0..hops).map(|i| BlindedHop { blinded_node_id: pk(0x80 + i as u8), encrypted_payload: vec![i as u8; 40] }).collect(),
            BlindedPayInfo { fee_base_msat: base, fee_proportional_millionths: ppm, cltv_expiry_delta: delta, htlc_minimum_msat: min, htlc_maximum_msat: max, features: BlindedHopFeatures::empty() },
        )
    }
    pub(crate) fn hop(node: u8, scid: u64, fee_msat: u64, delta: u32) -> RouteHop {
        RouteHop { pubkey: pk(node), node_features: NodeFeatures::empty(), short_channel_id: scid, channel_features: ChannelFeatures::empty(),
            fee_msat, cltv_expiry_delta: delta, maybe_announced_channel: true }
    }
    fn one(hops: Vec<RouteHop>) -> Path { Path { hops, blinded_tail: None } }
    const X: u32 = OFFER_EXCESS_BLOCKS;

    // ── reading an offer ──

    #[test]
    fn an_offer_with_an_amount_is_read() {
        let offer = OfferBuilder::new(pk(9)).amount_msats(21_000).description("coffee".into()).issuer("the corner shop".into()).build().unwrap();
        let f = read_offer(&offer.to_string(), Network::Bitcoin, NOW);
        assert!(f.payable && f.why_not.is_none());
        assert_eq!((f.amount_msat, f.description.as_deref(), f.issuer.as_deref()), (Some(21_000), Some("coffee"), Some("the corner shop")));
        assert_eq!(f.first_nodes, vec![pk(9).to_string()], "no route of its own: the request goes to the signing key's node");
        assert_eq!(f.quantity, "one");
        assert_eq!(f.id.as_ref().map(|i| i.len()), Some(64));
        assert_eq!(read_offer(&offer.to_string(), Network::Bitcoin, NOW).id, f.id, "the same offer, the same id");
    }

    #[test]
    fn the_text_is_read_as_people_and_codes_carry_it() {
        let offer = OfferBuilder::new(pk(9)).description("x".into()).build().unwrap().to_string();
        let want = read_offer(&offer, Network::Bitcoin, NOW);
        assert!(want.payable && want.amount_msat.is_none(), "no amount: the payer names it");
        for text in [
            format!("  {offer}\n"),
            format!("lightning:{offer}"),
            format!("LIGHTNING:{}", offer.to_ascii_uppercase()),
            offer.to_ascii_uppercase(),
            format!("bitcoin:?lno={offer}"),
            format!("bitcoin:bc1qexample?amount=0.001&lno={offer}&label=x"),
        ] {
            assert_eq!(read_offer(&text, Network::Bitcoin, NOW), want, "{}", &text[..text.len().min(40)]);
        }
    }

    #[test]
    fn what_is_not_an_offer_is_said_to_be_none() {
        for text in ["", "hello", "lnbc1pexample", "lnr1qqexample", "lni1qqexample", "lno1", "lno1notbech32!!", "bitcoin:bc1qexample?amount=0.001", "bitcoin:?lno="] {
            let f = read_offer(text, Network::Bitcoin, NOW);
            assert!(!f.payable && f.why_not == Some("not_an_offer"), "{text}");
        }
    }

    #[test]
    fn an_offer_this_wallet_does_not_pay_says_why() {
        let expired = OfferBuilder::new(pk(9)).amount_msats(1_000).absolute_expiry(std::time::Duration::from_secs(NOW - 1)).build().unwrap();
        let f = read_offer(&expired.to_string(), Network::Bitcoin, NOW);
        assert!(!f.payable && f.why_not == Some("expired") && f.expires_at == Some(NOW - 1));
        assert!(read_offer(&expired.to_string(), Network::Bitcoin, NOW - 2).payable, "good until its time");

        let testnet = OfferBuilder::new(pk(9)).amount_msats(1_000).chain(Network::Testnet).build().unwrap();
        assert_eq!(read_offer(&testnet.to_string(), Network::Bitcoin, NOW).why_not, Some("other_network"));
        assert!(read_offer(&testnet.to_string(), Network::Testnet, NOW).payable);

    }

    #[test]
    fn an_offer_that_asks_how_many_is_read_and_the_quantity_and_note_are_checked() {
        let many = OfferBuilder::new(pk(9)).amount_msats(1_000).supported_quantity(Quantity::Unbounded).build().unwrap();
        let f = read_offer(&many.to_string(), Network::Bitcoin, NOW);
        assert!(f.payable && f.why_not.is_none() && f.quantity == "unbounded" && f.quantity_max.is_none(), "no longer refused");
        assert_eq!((quantity_to_ask(&f, 0), quantity_to_ask(&f, 1), quantity_to_ask(&f, 7_000)), (Err("needs_quantity"), Ok(Some(1)), Ok(Some(7_000))));

        let some = OfferBuilder::new(pk(9)).amount_msats(1_000).supported_quantity(Quantity::Bounded(std::num::NonZeroU64::new(12).unwrap())).build().unwrap();
        let f = read_offer(&some.to_string(), Network::Bitcoin, NOW);
        assert!(f.payable && f.quantity == "bounded" && f.quantity_max == Some(12));
        assert_eq!((quantity_to_ask(&f, 0), quantity_to_ask(&f, 12), quantity_to_ask(&f, 13)), (Err("needs_quantity"), Ok(Some(12)), Err("quantity_above_most")));

        let one = OfferBuilder::new(pk(9)).amount_msats(1_000).build().unwrap();
        let f = read_offer(&one.to_string(), Network::Bitcoin, NOW);
        assert!(f.quantity == "one" && f.quantity_max.is_none());
        assert_eq!((quantity_to_ask(&f, 0), quantity_to_ask(&f, 1), quantity_to_ask(&f, 2)), (Ok(None), Ok(None), Err("takes_one_only")));

        assert_eq!(note_to_ask(""), None);
        assert_eq!(note_to_ask("  \n\t "), None);
        assert_eq!(note_to_ask("  two  flat\nwhites\u{7} "), Some("two flat whites".to_string()));
        assert_eq!(note_to_ask(&"é".repeat(400)).unwrap().chars().count(), 280, "cut by letters, not bytes");
    }

    // ── the hidden route's fee, and which hidden route ──

    #[test]
    fn the_hidden_routes_fee_is_the_librarys_arithmetic() {
        assert_eq!(hidden_fee_msat(0, 0, 21_000), Some(0));
        assert_eq!(hidden_fee_msat(1_000, 0, 21_000), Some(1_000));
        assert_eq!(hidden_fee_msat(1_000, 100, 10_000_000), Some(2_000), "100 millionths of 10,000,000 is 1,000");
        assert_eq!(hidden_fee_msat(0, 1, 999_999), Some(0), "the division rounds down");
        assert_eq!(hidden_fee_msat(0, 1, 1_000_000), Some(1));
        assert_eq!(hidden_fee_msat(u32::MAX, u32::MAX, u64::MAX), None, "numbers that do not fit are refused, not wrapped");
        assert_eq!(amount_into_hidden_route(&hidden(5, 1_000, 100, 200, 1, u64::MAX, 2), 10_000_000), Some(10_002_000));
    }

    #[test]
    fn the_hidden_route_is_chosen_by_what_fits_and_the_providers_own_first() {
        let provider = pk(1);
        let f = |h: &BlindedPaymentPath| hidden_route_facts(h);
        let far = f(&hidden(5, 1_000, 100, 200, 1_000, 5_000_000, 2));
        let near = f(&hidden(1, 0, 0, 144, 1_000, 5_000_000, 1));
        assert_eq!((far.first_node, far.hops, far.cltv_expiry_delta, far.demands_unknown), (Some(pk(5)), 2, 200, false));
        assert_eq!(choose_hidden_route(&[far.clone()], 21_000, &provider), Ok(0));
        assert_eq!(choose_hidden_route(&[far.clone(), near.clone()], 21_000, &provider), Ok(1), "the one that starts at the provider");
        assert_eq!(choose_hidden_route(&[near.clone(), far.clone()], 21_000, &provider), Ok(0));
        assert_eq!(choose_hidden_route(&[far.clone(), far.clone()], 21_000, &provider), Ok(0), "else the first that fits");
        // limits: the amount that arrives must be inside them
        assert_eq!(choose_hidden_route(&[far.clone()], 999, &provider), Err("amount_below_minimum"));
        assert_eq!(choose_hidden_route(&[far.clone()], 5_000_001, &provider), Err("amount_above_maximum"));
        let wide = f(&hidden(6, 0, 0, 100, 1, 50_000_000, 2));
        assert_eq!(choose_hidden_route(&[far.clone(), wide], 6_000_000, &provider), Ok(1), "the one whose limits fit");
        assert_eq!(choose_hidden_route(&[], 21_000, &provider), Err("no_hidden_route"));
        let mut by_number = far.clone(); by_number.first_node = None;
        assert_eq!(choose_hidden_route(&[by_number], 21_000, &provider), Err("first_node_by_channel_number"));
        let mut unknown = far; unknown.demands_unknown = true;
        assert_eq!(choose_hidden_route(&[unknown], 21_000, &provider), Err("demands_unknown"));
    }

    // ── the hidden end ──

    #[test]
    fn the_added_blocks_are_the_librarys_own_smallest_final_delta() {
        assert_eq!(OFFER_EXCESS_BLOCKS, lightning::ln::channelmanager::MIN_FINAL_CLTV_EXPIRY_DELTA as u32);
        assert_eq!(OFFER_EXCESS_BLOCKS, 42);
    }

    #[test]
    fn the_share_a_handed_amount_pays_for_is_the_largest_that_fits() {
        // by hand: base 1,000, 2,500 millionths — 5,013,623 handed pays for 5,000,123 (its fee: 1,000 + 12,500)
        assert_eq!(share_for_handed(1_000, 2_500, 5_013_623), Some(5_000_123));
        assert_eq!(share_for_handed(1_000, 2_500, 5_013_622), Some(5_000_122));
        assert_eq!(share_for_handed(1_000, 0, 1_000), None, "the fee alone pays for nothing");
        assert_eq!(share_for_handed(1_000, 0, 1_001), Some(1));
        assert_eq!(share_for_handed(0, 0, 21_000), Some(21_000));
        // against trying every share, over fees and amounts of every shape
        for base in [0u32, 1, 999, 1_000, 2_000] {
            for ppm in [0u32, 1, 100, 2_500, 10_000, 999_999, 1_000_000, 3_000_000] {
                for handed in (0u64..3_000).chain([10_000, 21_021, 123_457, 999_999, 1_000_000, 1_000_001, 5_013_623]) {
                    let fits = |s: u64| s + hidden_fee_msat(base, ppm, s).unwrap() <= handed;
                    let got = share_for_handed(base, ppm, handed);
                    match got {
                        Some(sh) => assert!(sh > 0 && fits(sh) && !fits(sh + 1), "base {base} ppm {ppm} handed {handed}: {sh}"),
                        None => assert!(!fits(1), "base {base} ppm {ppm} handed {handed}: a share of 1 fits"),
                    }
                }
            }
        }
        assert_eq!(share_for_handed(u32::MAX, u32::MAX, u64::MAX), None, "numbers that do not fit are refused, not wrapped");
    }

    #[test]
    fn the_hidden_end_is_put_on_one_path_with_the_real_node_tests_numbers() {
        // lij_offer_pay_tests.rs, test 1: the hidden route starts at the provider — 5,000,123 msat, fee 13,500
        let h = hidden(1, 1_000, 2_500, 118, 1, 100_000_000, 2);
        assert_eq!(amount_into_hidden_route(&h, 5_000_123), Some(5_013_623));
        let mut paths = vec![one(vec![hop(1, 111, 5_013_623, 118 + X)])];
        hide_ends(&mut paths, &h, 5_000_123, X).unwrap();
        let tail = paths[0].blinded_tail.as_ref().unwrap();
        assert_eq!((paths[0].hops[0].fee_msat, paths[0].hops[0].cltv_expiry_delta), (13_500, 118 + 42), "the last open hop: the hidden route's fee and its blocks with the added ones");
        assert_eq!((tail.final_value_msat, tail.excess_final_cltv_expiry_delta, tail.hops.len()), (5_000_123, 42, 2));
        assert_eq!(tail.blinding_point, h.blinding_point());
        assert!(tail.trampoline_hops.is_empty());
        assert_eq!(leaving_msat(&paths), 5_013_623, "what leaves the wallet is what the open form said");
        assert_eq!(paths[0].final_value_msat(), 5_000_123, "the library reads the same amount for the payee");
        assert_eq!(paths[0].fee_msat(), 13_500, "and the same fee");
    }

    #[test]
    fn what_a_route_answer_hands_beyond_the_need_is_not_sent() {
        // test 3: one node beyond the provider, the answer hands 544 msat more than needed
        let h = hidden(5, 1_000, 2_500, 118, 1, 100_000_000, 2);
        let need = amount_into_hidden_route(&h, 7_000_456).unwrap();
        let mut paths = vec![one(vec![hop(1, 111, 1_000 + (need + 544) * 2_500 / 1_000_000, 48), hop(5, 555, need + 544, 118 + X)])];
        let open = leaving_msat(&paths);
        hide_ends(&mut paths, &h, 7_000_456, X).unwrap();
        assert_eq!(paths[0].final_value_msat(), 7_000_456, "the payee's exact amount");
        assert_eq!(paths[0].hops[1].fee_msat, need - 7_000_456, "the hidden route's exact fee");
        assert_eq!(leaving_msat(&paths), open - 544, "the surplus stays in the wallet");
        assert_eq!(paths[0].hops[0], hop(1, 111, 1_000 + (need + 544) * 2_500 / 1_000_000, 48), "the hop before is not touched");
    }

    #[test]
    fn two_shards_get_shares_that_add_up_to_the_exact_amount() {
        // tests 4 and 5: 250,000,777 msat in two uneven shards
        let h = hidden(1, 1_000, 2_500, 118, 1, u64::MAX, 2);
        let total = plan_total_msat(250_000_777, 1_000, 2_500, 2).unwrap();
        assert_eq!(total, (250_000_777u64 + 1_000 + 625_001 + 1_000 + 1_000 + 999) / 1_000 * 1_000);
        let a = total * 3 / 5 / 1_000 * 1_000;
        let mut paths = vec![one(vec![hop(1, 111, a, 118 + X)]), one(vec![hop(1, 112, total - a, 118 + X)])];
        hide_ends(&mut paths, &h, 250_000_777, X).unwrap();
        let shares: Vec<u64> = paths.iter().map(|p| p.final_value_msat()).collect();
        assert_eq!(shares.iter().sum::<u64>(), 250_000_777);
        for p in paths.iter() {
            assert_eq!(p.hops[0].fee_msat, hidden_fee_msat(1_000, 2_500, p.final_value_msat()).unwrap(), "each shard pays the hidden route its exact fee");
            assert_eq!(p.hops[0].cltv_expiry_delta, 160);
        }
        assert!(leaving_msat(&paths) <= total && total - leaving_msat(&paths) < 3_000, "the room in the plan is not spent");
        // the smaller shard keeps all it can carry; what is over came off the larger
        assert_eq!(shares[1], share_for_handed(1_000, 2_500, total - a).unwrap());
        assert!(shares[0] < share_for_handed(1_000, 2_500, a).unwrap());
    }

    #[test]
    fn the_plans_total_is_always_enough_however_the_shards_are_cut() {
        for (base, ppm) in [(0u32, 0u32), (1_000, 0), (1_000, 2_500), (2_000, 100), (1, 10_000), (5_000, 50_000)] {
            for amount in [1_000u64, 21_000, 999_999, 5_000_123, 250_000_777, 2_100_000_000] {
                for k in 1usize..=6 {
                    let total = plan_total_msat(amount, base, ppm, k).unwrap();
                    assert_eq!(total % 1_000, 0, "whole sats");
                    // cut into k whole-sat shards three ways: even, steep, one sat each but the last
                    let sats = total / 1_000;
                    let cuts: Vec<Vec<u64>> = vec![
                        (0..k as u64).map(|i| sats / k as u64 + if i < sats % k as u64 { 1 } else { 0 }).collect(),
                        { let mut left = sats; (0..k).map(|i| { let take = if i + 1 == k { left } else { left * 2 / 3 }; left -= take; take }).collect() },
                        { let mut v = vec![(base as u64 + 999) / 1_000 + 1; k - 1]; let used: u64 = v.iter().sum(); if used < sats { v.push(sats - used); v } else { vec![sats] } },
                    ];
                    for cut in cuts {
                        if cut.iter().any(|c| *c == 0) { continue; }
                        let pays: u64 = cut.iter().filter_map(|c| share_for_handed(base, ppm, c * 1_000)).sum();
                        assert!(pays >= amount, "base {base} ppm {ppm} amount {amount} k {k} cut {cut:?}: pays for {pays}");
                        // and hide_ends takes it: the exact amount, each kept path with its exact fee, nothing above the plan
                        let h = hidden(1, base, ppm, 100, 1, u64::MAX, 2);
                        let mut paths: Vec<Path> = cut.iter().enumerate().map(|(i, c)| one(vec![hop(1, 100 + i as u64, c * 1_000, 100 + X)])).collect();
                        hide_ends(&mut paths, &h, amount, X).unwrap();
                        assert_eq!(paths.iter().map(|p| p.final_value_msat()).sum::<u64>(), amount);
                        assert!(!paths.is_empty() && paths.len() <= cut.len());
                        for p in paths.iter() {
                            assert!(p.final_value_msat() > 0);
                            assert_eq!(p.hops[0].fee_msat, hidden_fee_msat(base, ppm, p.final_value_msat()).unwrap());
                        }
                        assert!(leaving_msat(&paths) <= total, "never more than the plan");
                    }
                }
            }
        }
        assert_eq!(plan_total_msat(u64::MAX, 1, 1, 2), None, "numbers that do not fit are refused, not wrapped");
    }

    #[test]
    fn a_route_that_does_not_fit_the_hidden_route_is_refused_and_no_path_is_changed() {
        let h = hidden(5, 1_000, 2_500, 118, 1_000, 100_000_000, 2);
        let need = amount_into_hidden_route(&h, 5_000_000).unwrap();
        let untouched = |paths: &Vec<Path>, before: &Vec<Path>| assert_eq!(paths, before, "nothing was changed");
        // one millisat short
        let mut p = vec![one(vec![hop(1, 111, 1_500, 48), hop(5, 555, need - 1, 160)])]; let before = p.clone();
        assert!(hide_ends(&mut p, &h, 5_000_000, X).unwrap_err().starts_with("route_hands_too_little:")); untouched(&p, &before);
        // two paths, the second ends somewhere else — the first is not changed either
        let mut p = vec![one(vec![hop(5, 555, need, 160)]), one(vec![hop(4, 444, need, 160)])]; let before = p.clone();
        assert!(hide_ends(&mut p, &h, 5_000_000, X).unwrap_err().starts_with("route_ends_elsewhere:")); untouched(&p, &before);
        // every path is handed no more than the fee
        let mut p = vec![one(vec![hop(5, 555, 1_000, 160)]), one(vec![hop(5, 556, 900, 160)])]; let before = p.clone();
        assert!(hide_ends(&mut p, &h, 5_000_000, X).unwrap_err().starts_with("route_hands_too_little:")); untouched(&p, &before);
        // more than the hidden route lets through in one HTLC
        let big = 100_000_001u64;
        let mut p = vec![one(vec![hop(5, 555, amount_into_hidden_route(&h, big).unwrap(), 160)])]; let before = p.clone();
        assert!(hide_ends(&mut p, &h, big, X).unwrap_err().starts_with("route_hands_too_little:")); untouched(&p, &before);
        // one path, and bringing its share down would put it under the hidden route's least (1,000 msat)
        let mut p = vec![one(vec![hop(5, 555, 2_100, 160)])]; let before = p.clone();
        assert!(hide_ends(&mut p, &h, 500, X).unwrap_err().starts_with("route_hands_too_little:")); untouched(&p, &before);
        assert!(hide_ends(&mut p, &h, 0, X).unwrap_err().starts_with("bad_route:")); untouched(&p, &before);
        // a path that has a hidden end already, no path, a path with no hop, a first node named by a channel number
        let mut p = vec![one(vec![hop(5, 555, need, 160)])];
        hide_ends(&mut p, &h, 5_000_000, X).unwrap();
        assert!(hide_ends(&mut p, &h, 5_000_000, X).unwrap_err().starts_with("bad_route:"), "never twice");
        assert!(hide_ends(&mut vec![], &h, 5_000_000, X).unwrap_err().starts_with("bad_route:"));
        assert!(hide_ends(&mut vec![one(vec![])], &h, 5_000_000, X).unwrap_err().starts_with("bad_route:"));
    }

    #[test]
    fn a_path_that_cannot_carry_anything_or_is_not_needed_is_left_out() {
        let h = hidden(5, 1_000, 2_500, 118, 1, 100_000_000, 2);
        let need = amount_into_hidden_route(&h, 5_000_000).unwrap();
        // a shard of one sat against a base fee of one sat pays for nothing: left out, the other carries the payment
        let mut p = vec![one(vec![hop(1, 111, 2_000, 48), hop(5, 555, need + 300, 160)]), one(vec![hop(1, 112, 1_002, 48), hop(5, 555, 1_000, 160)])];
        hide_ends(&mut p, &h, 5_000_000, X).unwrap();
        assert_eq!(p.len(), 1, "one path is sent");
        assert_eq!((p[0].hops[0].short_channel_id, p[0].final_value_msat(), p[0].hops[1].fee_msat), (111, 5_000_000, need - 5_000_000));
        // a path that is not needed (what is over is at least its whole share): left out, the smallest first
        let mut p = vec![one(vec![hop(5, 555, need, 160)]), one(vec![hop(5, 556, 1_500, 160)]), one(vec![hop(5, 557, 3_000, 160)])];
        hide_ends(&mut p, &h, 5_000_000, X).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].hops[0].short_channel_id, p[0].final_value_msat()), (555, 5_000_000));
        // two paths that each carry exactly the hidden route's least, and the least is owed: one goes
        let h2 = hidden(5, 0, 0, 118, 1_000, u64::MAX, 2);
        let mut p = vec![one(vec![hop(5, 555, 1_000, 160)]), one(vec![hop(5, 556, 1_000, 160)])];
        hide_ends(&mut p, &h2, 1_000, X).unwrap();
        assert_eq!((p.len(), p[0].final_value_msat()), (1, 1_000));
        // a path under the hidden route's least is left out even when it could pay something
        let mut p = vec![one(vec![hop(5, 555, 5_000, 160)]), one(vec![hop(5, 556, 999, 160)])];
        hide_ends(&mut p, &h2, 5_000, X).unwrap();
        assert_eq!((p.len(), p[0].hops[0].short_channel_id, p[0].final_value_msat()), (1, 555, 5_000));
    }

    #[test]
    fn the_librarys_onion_builder_takes_the_routes_and_agrees_on_amount_and_blocks() {
        use lightning::ln::onion_utils::create_payment_onion;
        let secp = Secp256k1::new();
        let session = SecretKey::from_slice(&[0x42; 32]).unwrap();
        const HEIGHT: u32 = 979_300;
        let onion = |path: &Path| create_payment_onion(&secp, path, &session, path.final_value_msat(),
            &RecipientOnionFields::spontaneous_empty(), HEIGHT, &PaymentHash([7; 32]), &None, None, [9; 32]);

        // through the provider and one node between, to the hidden route's first node
        let h = hidden(5, 1_000, 100, 200, 1, u64::MAX, 2);
        let need = amount_into_hidden_route(&h, 10_000_000).unwrap();
        let mut paths = vec![one(vec![hop(1, 111, 2_000, 80), hop(3, 333, 1_500, 40), hop(5, 555, need, 200 + X)])];
        hide_ends(&mut paths, &h, 10_000_000, X).unwrap();
        let (_packet, htlc_msat, htlc_cltv) = onion(&paths[0]).expect("the library builds the onion");
        assert_eq!(htlc_msat, leaving_msat(&paths), "the first HTLC carries what leaves the wallet");
        assert_eq!(htlc_cltv, HEIGHT + 80 + 40 + 200 + 42, "and expires after the provider's, the between hop's, the hidden route's and the added blocks");

        // the hidden route starts at the provider
        let h = hidden(1, 2_000, 500, 224, 1, u64::MAX, 2);
        let mut paths = vec![one(vec![hop(1, 111, 1_002_500, 224 + X)])];
        hide_ends(&mut paths, &h, 1_000_000, X).unwrap();
        let (_p, htlc_msat, htlc_cltv) = onion(&paths[0]).unwrap();
        assert_eq!((htlc_msat, htlc_cltv), (1_002_500, HEIGHT + 224 + 42));

        // a hidden route of ONE hop (its first node is the payee), no fee
        let h = hidden(5, 0, 0, 18, 1, u64::MAX, 1);
        let mut paths = vec![one(vec![hop(1, 111, 1_002, 80), hop(5, 555, 21_000, 18 + X)])];
        hide_ends(&mut paths, &h, 21_000, X).unwrap();
        let (_p, htlc_msat, htlc_cltv) = onion(&paths[0]).unwrap();
        assert_eq!((htlc_msat, htlc_cltv), (22_002, HEIGHT + 80 + 18 + 42));
    }

    #[test]
    fn the_route_is_handed_over_with_the_hidden_route_as_its_payee() {
        let h = hidden(5, 1_000, 100, 200, 1, u64::MAX, 2);
        let params = route_parameters(&h, 10_000_000, 979_300).unwrap();
        assert_eq!(params.final_value_msat, 10_000_000);
        match &params.payment_params.payee {
            lightning::routing::router::Payee::Blinded { route_hints, .. } => assert_eq!(route_hints, &vec![h.clone()], "the payee is the hidden route"),
            other => panic!("the payee is not the hidden route: {other:?}"),
        }
        assert!(params.payment_params.expiry_time.is_none(), "no clock of the library's is asked (the wallet checks the invoice's time itself)");
        // the library sets the onion's room again when it sends: the same call must change nothing
        let mut again = params.clone();
        again.set_max_path_length(&RecipientOnionFields::spontaneous_empty(), false, 979_300).unwrap();
        assert_eq!(again, params, "set once, the same when the library sets it again");
        // a hidden route too long for the onion is refused here
        let long = hidden(5, 1_000, 100, 200, 1, u64::MAX, 60);
        assert_eq!(route_parameters(&long, 10_000_000, 979_300).unwrap_err(), "hidden_route_too_long");
    }

    // ── the request's states ──

    pub(crate) fn facts() -> OfferFacts {
        let offer = OfferBuilder::new(pk(9)).amount_msats(21_000).description("coffee".into()).build().unwrap();
        read_offer(&offer.to_string(), Network::Bitcoin, NOW)
    }

    #[test]
    fn a_request_is_asked_then_refused_or_unanswered_and_only_a_waiting_one_changes() {
        let asks = Asks::new();
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        asks.asked(a, &facts(), 21_000, None, None, 1_000);
        asks.asked(b, &facts(), 21_000, None, None, 2_000);
        let j: serde_json::Value = serde_json::from_str(&asks.json(&a, 4_500)).unwrap();
        assert_eq!((j["state"].as_str(), j["waited_ms"].as_u64(), j["amount_msat"].as_u64(), j["description"].as_str()), (Some("asked"), Some(3_500), Some(21_000), Some("coffee")));

        assert!(asks.refused(&a, "Unknown\u{7}   offer\n  id"));
        assert!(!asks.refused(&a, "again"), "already answered");
        assert!(!asks.no_answer(&a), "a refusal is not turned into silence");
        let j: serde_json::Value = serde_json::from_str(&asks.json(&a, 5_000)).unwrap();
        assert_eq!((j["state"].as_str(), j["words"].as_str()), (Some("refused"), Some("Unknown offer id")));

        assert!(asks.no_answer(&b));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&asks.json(&b, 5_000)).unwrap()["state"], "no_answer");
        assert!(!asks.no_answer(&c) && !asks.refused(&c, "x"), "a request nobody made");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&asks.json(&c, 5_000)).unwrap()["state"], "unknown");
        assert!(asks.forget(&a) && !asks.forget(&a) && asks.len() == 1);
    }

    // ── what a payment of a request's invoice is ──

    struct Fixed;
    impl lightning::sign::EntropySource for Fixed { fn get_secure_random_bytes(&self) -> [u8; 32] { [0x33; 32] } }
    /// An invoice as a payee makes it for a request: for an offer with its own amount (`typed` None), or for an offer
    /// without one and the amount the payer typed.
    pub(crate) fn invoice_for(amount_msat: u64, typed: bool, routes: Vec<BlindedPaymentPath>, created: u64, mpp: bool) -> Bolt12Invoice {
        use bitcoin::secp256k1::Keypair;
        use lightning::ln::channelmanager::PaymentId;
        use lightning::ln::inbound_payment::ExpandedKey;
        use lightning::offers::invoice::UnsignedBolt12Invoice;
        use lightning::offers::nonce::Nonce;
        let secp = Secp256k1::new();
        let payee = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[9; 32]).unwrap());
        let ob = OfferBuilder::new(payee.public_key()).description("coffee".into());
        let offer = if typed { ob } else { ob.amount_msats(amount_msat) }.build().unwrap();
        let rb = offer.request_invoice(&ExpandedKey::new([42; 32]), Nonce::from_entropy_source(&Fixed), &secp, PaymentId([1; 32])).unwrap();
        let request = if typed { rb.amount_msats(amount_msat).unwrap() } else { rb }.build_and_sign().unwrap();
        let ib = request.respond_with_no_std(routes, PaymentHash([7; 32]), std::time::Duration::from_secs(created)).unwrap();
        let ib = if mpp { ib.allow_mpp() } else { ib };
        ib.build().unwrap().sign(|m: &UnsignedBolt12Invoice| Ok(secp.sign_schnorr_no_aux_rand(m.as_ref().as_digest(), &payee))).unwrap()
    }

    // ── v413: a static invoice ──
    fn a_code(key: u8) -> (Offer, bitcoin::secp256k1::Keypair) {
        let secp = Secp256k1::new();
        let keys = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[key; 32]).unwrap());
        let route = lightning::blinded_path::message::BlindedMessagePath::lij_ending_at(&[], pk(1), &[9u8; 16], &SecretKey::from_slice(&[key ^ 0x55; 32]).unwrap(), &secp);
        (OfferBuilder::new(keys.public_key()).path(route).build().unwrap(), keys)
    }
    fn a_request(offer: &Offer, amount_msat: u64, who: u8) -> InvoiceRequest {
        let expanded = lightning::ln::inbound_payment::ExpandedKey::new([who; 32]);
        let nonce = lightning::offers::nonce::Nonce::try_from(&[who; 16][..]).unwrap();
        offer.request_invoice(&expanded, nonce, &Secp256k1::new(), lightning::ln::channelmanager::PaymentId([who; 32])).unwrap()
            .amount_msats(amount_msat).unwrap().build_and_sign().unwrap()
    }
    fn a_static(offer: &Offer, keys: bitcoin::secp256k1::Keypair, routes: Vec<BlindedPaymentPath>, created_at: u64, good_for: u32) -> StaticInvoice {
        let secp = Secp256k1::new();
        let waiting = lightning::blinded_path::message::BlindedMessagePath::lij_ending_at(&[], pk(1), &[9u8; 16], &SecretKey::from_slice(&[0x44; 32]).unwrap(), &secp);
        lightning::offers::static_invoice::StaticInvoiceBuilder::lij_for_offer_with_keys(offer, routes, vec![waiting], std::time::Duration::from_secs(created_at), keys).unwrap()
            .relative_expiry(good_for).build_and_sign(&secp).unwrap()
    }

    /// as `a_static`, with `n` routes for "a payment is waiting" (each its own)
    fn a_static_with_waiting(offer: &Offer, keys: bitcoin::secp256k1::Keypair, routes: Vec<BlindedPaymentPath>, n: u8) -> StaticInvoice {
        let secp = Secp256k1::new();
        let waiting: Vec<_> = (0..n).map(|i| lightning::blinded_path::message::BlindedMessagePath::lij_ending_at(&[], pk(1), &[9u8; 16], &SecretKey::from_slice(&[0x70 + i; 32]).unwrap(), &secp)).collect();
        lightning::offers::static_invoice::StaticInvoiceBuilder::lij_for_offer_with_keys(offer, routes, waiting, std::time::Duration::from_secs(NOW - 3600), keys).unwrap()
            .relative_expiry(30 * 86400).build_and_sign(&secp).unwrap()
    }

    #[test]
    fn v414_a_static_invoice_with_more_than_six_waiting_routes_hands_over_its_first_six() {
        use lightning::util::ser::Writeable as _;
        assert_eq!(WAITING_ROUTES_MOST, 6, "what lijox.offer_hold takes with one ask");
        let routes = vec![hidden(1, 1_000, 2_500, 118, 1, u64::MAX, 2)];
        for (n, want) in [(1u8, 1usize), (2, 2), (6, 6), (7, 6), (9, 6)] {
            let asks = Asks::new();
            let (offer, keys) = a_code(0x61);
            let invoice = a_static_with_waiting(&offer, keys, routes.clone(), n);
            assert_eq!(invoice.message_paths().len(), n as usize);
            let id = [n; 32];
            asks.asked(id, &facts(), 21_000, None, None, NOW * 1000);
            assert!(asks.set_request(&id, a_request(&offer, 21_000, 9), true));
            assert!(asks.static_arrived(&id, invoice.clone()));
            assert!(asks.static_back(&id, [3; 32], Some(&pk(1)), NOW), "an invoice with {n} routes is kept");
            let held = asks.pay_view(&id, NOW + 60).unwrap().held.unwrap();
            assert_eq!(held.waiting_routes.len(), want, "{n} routes named: {want} handed over");
            let first: Vec<Vec<u8>> = invoice.message_paths().iter().take(want).map(|p| p.encode()).collect();
            assert_eq!(held.waiting_routes, first, "they are the invoice's first ones, in its order, each whole");
        }
    }

    #[test]
    fn v413_a_static_invoice_is_kept_only_for_its_own_request_and_its_payment_is_held() {
        let asks = Asks::new();
        let (offer, keys) = a_code(0x61);
        let routes = vec![hidden(5, 0, 0, 90, 1, u64::MAX, 2), hidden(1, 1_000, 2_500, 118, 1, u64::MAX, 2)];
        let invoice = a_static(&offer, keys, routes.clone(), NOW - 3600, 30 * 86400);
        let request = a_request(&offer, 21_000, 9);
        // 1. it arrives only for a request that still waits; it is not kept when the request itself is not at hand
        let id = [0x61u8; 32];
        assert!(!asks.static_arrived(&id, invoice.clone()), "no such request");
        asks.asked(id, &facts(), 21_000, None, None, NOW * 1000);
        assert!(!asks.static_arrived(&id, invoice.clone()), "the request itself is not at hand: not taken");
        assert!(asks.set_request(&id, request.clone(), false));
        assert!(!asks.static_arrived(&id, invoice.clone()), "this wallet's provider does not hold payments: not taken");
        assert!(matches!(asks.get(&id).unwrap().state, AskState::Asked), "the request still waits — for the invoice that follows");
        assert!(asks.invoice_back(&id, invoice_for(21_000, false, routes.clone(), NOW, true), Some(&pk(1))), "and that invoice is taken, as before v413");
        let id = [0x66u8; 32];
        asks.asked(id, &facts(), 21_000, None, None, NOW * 1000);
        assert!(asks.set_request(&id, request.clone(), true));
        assert!(asks.static_arrived(&id, invoice.clone()));
        assert!(!asks.static_arrived(&id, invoice.clone()), "once");
        assert_eq!(asks.static_waiting(), vec![id]);
        let j: serde_json::Value = serde_json::from_str(&asks.json(&id, NOW * 1000)).unwrap();
        assert_eq!(j["state"], "asked", "arrived and not checked yet reads as still asked");
        assert!(asks.static_back(&id, [9; 32], Some(&pk(1)), NOW), "held against its request: kept");
        assert!(!asks.static_back(&id, [9; 32], Some(&pk(1)), NOW), "once");
        // 2. the same code, in date: kept — and what a payment on it is
        let id = [0x62u8; 32];
        asks.asked(id, &facts(), 21_000, None, None, NOW * 1000);
        assert!(asks.set_request(&id, request.clone(), true));
        assert!(asks.static_arrived(&id, invoice.clone()));
        assert!(asks.static_back(&id, [3; 32], Some(&pk(1)), NOW));
        assert!(asks.static_waiting().is_empty());
        let pv = asks.pay_view(&id, NOW + 60).unwrap();
        let hash = hash_of_secret(&[3; 32]);
        assert_eq!(pv.payment_hash, hash, "the payment hash is the hash of the secret this wallet picked");
        assert_ne!(hash, PaymentHash([3; 32]));
        assert_eq!((pv.payee_msat, pv.must_arrive_msat), (21_000, 21_000 + 1_000 + 52), "the amount asked for, and the hidden route's fee on it");
        assert_eq!(pv.first_node, pk(1));
        assert_eq!(pv.hidden, routes[1], "the provider's own hidden route is chosen, as for an invoice");
        assert_eq!(pv.final_cltv_delta, 118 + 42 + 432, "the hidden route's blocks, the added ones, and the hold's");
        assert!(!pv.supports_mpp, "a held payment is one payment over one path");
        let held = pv.held.clone().unwrap();
        assert_eq!((held.secret, held.hold_blocks, held.waiting_routes.len()), ([3; 32], HOLD_BLOCKS, 1));
        assert_eq!(held.request.payer_signing_pubkey(), request.payer_signing_pubkey(), "the payer's own request rides inside");
        let j: serde_json::Value = serde_json::from_str(&asks.json(&id, (NOW + 60) * 1000)).unwrap();
        assert_eq!((j["state"].as_str(), j["held"].as_bool(), j["hold_blocks"].as_u64(), j["payable"].as_bool(), j["shards_allowed"].as_bool(), j["invoice_amount_msat"].as_u64()),
            (Some("invoice"), Some(true), Some(432), Some(true), Some(false), Some(21_000)));
        assert_eq!(j["payment_hash"].as_str().unwrap(), hex::encode(hash.0));
        assert_eq!((j["hidden_fee_msat"].as_u64(), j["must_arrive_msat"].as_u64()), (Some(1_052), Some(22_052)));
        // an invoice that comes after it changes nothing; the payment is marked paid by its hash
        assert!(!asks.invoice_back(&id, invoice_for(21_000, false, routes.clone(), NOW, true), Some(&pk(1))), "the static invoice came first and stands");
        assert!(asks.mark_paid(&hash.0));
        assert_eq!(asks.pay_view(&id, NOW + 60).unwrap_err(), "already_paid");
        // 3. a static invoice for another code; one that has run out — refused in words, nothing to pay
        let (other, other_keys) = a_code(0x63);
        let id = [0x63u8; 32];
        asks.asked(id, &facts(), 21_000, None, None, NOW * 1000);
        asks.set_request(&id, request.clone(), true);
        assert!(asks.static_arrived(&id, a_static(&other, other_keys, routes.clone(), NOW - 3600, 30 * 86400)));
        assert!(!asks.static_back(&id, [4; 32], Some(&pk(1)), NOW));
        assert!(matches!(asks.get(&id).unwrap().state, AskState::Refused(ref w) if w.contains("another code")));
        assert_eq!(asks.pay_view(&id, NOW).unwrap_err(), "ask_again");
        let id = [0x64u8; 32];
        asks.asked(id, &facts(), 21_000, None, None, NOW * 1000);
        asks.set_request(&id, request.clone(), true);
        assert!(asks.static_arrived(&id, a_static(&offer, keys, routes.clone(), NOW - 31 * 86400, 30 * 86400)));
        assert!(!asks.static_back(&id, [5; 32], Some(&pk(1)), NOW));
        assert!(matches!(asks.get(&id).unwrap().state, AskState::Refused(ref w) if w.contains("run out")));
        // 4. an invoice that is back first stands: a static invoice after it is not taken
        let id = [0x65u8; 32];
        asks.asked(id, &facts(), 21_000, None, None, NOW * 1000);
        assert!(asks.invoice_back(&id, invoice_for(21_000, false, routes.clone(), NOW, true), Some(&pk(1))));
        assert!(!asks.static_arrived(&id, invoice.clone()));
        assert!(asks.pay_view(&id, NOW + 60).unwrap().held.is_none(), "an invoice's payment is not a held one");
        // 5. the hold's blocks go where the added blocks go: the last open hop's delta and what the payee is told
        let mut paths = vec![one(vec![hop(9, 70, 500, 40), hop(1, 77, 22_052, 0)])];
        hide_ends(&mut paths, &routes[1], 21_000, X + HOLD_BLOCKS).unwrap();
        assert_eq!(paths[0].hops[1].cltv_expiry_delta, 118 + X + HOLD_BLOCKS);
        assert_eq!(paths[0].hops[0].cltv_expiry_delta, 40, "no other hop is touched");
        assert_eq!(paths[0].blinded_tail.as_ref().unwrap().excess_final_cltv_expiry_delta, X + HOLD_BLOCKS);
        assert_eq!(paths[0].blinded_tail.as_ref().unwrap().final_value_msat, 21_000);
    }

    #[test]
    fn a_kept_invoice_is_a_plain_payment_to_the_first_node_of_its_chosen_hidden_route() {
        let asks = Asks::new();
        let id = [0x51u8; 32];
        asks.asked(id, &facts(), 21_000, None, None, NOW * 1000);
        assert_eq!(asks.pay_view(&id, NOW).unwrap_err(), "ask_again", "asked, no invoice yet");
        // two hidden routes: one starts elsewhere, one at the wallet's provider — the provider's is chosen
        let routes = vec![hidden(5, 0, 0, 90, 1, u64::MAX, 2), hidden(1, 1_000, 2_500, 118, 1, u64::MAX, 2)];
        assert!(asks.invoice_back(&id, invoice_for(21_000, false, routes.clone(), NOW, true), Some(&pk(1))));
        assert!(!asks.invoice_back(&id, invoice_for(21_000, false, routes.clone(), NOW, true), Some(&pk(1))), "the first invoice stands");
        let pv = asks.pay_view(&id, NOW + 60).unwrap();
        assert_eq!(pv.id, id);
        assert_eq!(pv.payment_hash, PaymentHash([7; 32]));
        assert_eq!((pv.payee_msat, pv.must_arrive_msat), (21_000, 21_000 + 1_000 + 52), "the payee's amount, and with the hidden route's fee on it");
        assert_eq!(pv.first_node, pk(1));
        assert_eq!(pv.hidden, routes[1]);
        assert_eq!(pv.final_cltv_delta, 118 + 42, "the hidden route's blocks and the added ones");
        assert!(pv.supports_mpp);
        // what the page reads
        let j: serde_json::Value = serde_json::from_str(&asks.json(&id, (NOW + 60) * 1000)).unwrap();
        assert_eq!(j["state"], "invoice");
        assert_eq!(j["handle"].as_str().unwrap(), format!("offerpay:{}", hex::encode(id)));
        assert_eq!((j["payable"].as_bool(), j["hidden_fee_msat"].as_u64(), j["must_arrive_msat"].as_u64(), j["paid"].as_bool(), j["shards_allowed"].as_bool()),
            (Some(true), Some(1_052), Some(22_052), Some(false), Some(true)));
        assert_eq!(j["first_node"].as_str().unwrap(), pk(1).to_string());
    }

    #[test]
    fn an_invoice_that_is_not_to_be_paid_says_why() {
        let routes = vec![hidden(5, 1_000, 0, 90, 1, u64::MAX, 2)];
        let asks = Asks::new();
        // its time is over (an invoice is good for 7,200 s unless it says otherwise)
        let a = [0x52u8; 32];
        asks.asked(a, &facts(), 21_000, None, None, NOW * 1000);
        asks.invoice_back(&a, invoice_for(21_000, false, routes.clone(), NOW, false), Some(&pk(1)));
        assert!(asks.pay_view(&a, NOW + 7_199).is_ok());
        assert_eq!(asks.pay_view(&a, NOW + 7_201).unwrap_err(), "invoice_expired");
        assert!(!asks.pay_view(&a, NOW).unwrap().supports_mpp, "an invoice that does not allow shards says so");
        // not the amount asked for
        let b = [0x53u8; 32];
        asks.asked(b, &facts(), 22_000, None, None, NOW * 1000);
        asks.invoice_back(&b, invoice_for(21_000, true, routes.clone(), NOW, false), Some(&pk(1)));
        assert_eq!(asks.pay_view(&b, NOW).unwrap_err(), "invoice_amount_differs");
        // paid once
        let c = [0x54u8; 32];
        asks.asked(c, &facts(), 21_000, None, None, NOW * 1000);
        asks.invoice_back(&c, invoice_for(21_000, false, routes.clone(), NOW, false), Some(&pk(1)));
        assert!(asks.pay_view(&c, NOW).is_ok());
        assert!(!asks.mark_paid(&[8; 32]), "another payment's hash marks nothing");
        assert!(asks.mark_paid(&[7; 32]));
        assert_eq!(asks.pay_view(&c, NOW).unwrap_err(), "already_paid", "one invoice is one payment");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&asks.json(&c, NOW * 1000)).unwrap()["why_not"], "already_paid");
        // no hidden route fits; no provider known when it came back
        let d = [0x55u8; 32];
        asks.asked(d, &facts(), 21_000, None, None, NOW * 1000);
        asks.invoice_back(&d, invoice_for(21_000, false, vec![hidden(5, 0, 0, 90, 50_000, u64::MAX, 2)], NOW, false), Some(&pk(1)));
        assert_eq!(asks.pay_view(&d, NOW).unwrap_err(), "amount_below_minimum");
        let e = [0x56u8; 32];
        asks.asked(e, &facts(), 21_000, None, None, NOW * 1000);
        asks.invoice_back(&e, invoice_for(21_000, false, routes.clone(), NOW, false), None);
        assert_eq!(asks.pay_view(&e, NOW).unwrap_err(), "no_provider");
        // a request nobody made, a refused one
        assert_eq!(asks.pay_view(&[0x57; 32], NOW).unwrap_err(), "ask_again");
        let f = [0x58u8; 32];
        asks.asked(f, &facts(), 21_000, None, None, NOW * 1000);
        asks.refused(&f, "no");
        assert_eq!(asks.pay_view(&f, NOW).unwrap_err(), "ask_again");
    }

    #[test]
    fn only_the_handle_is_a_handle() {
        let id = [0xabu8; 32];
        let h = handle_of(&id);
        assert_eq!(h, format!("offerpay:{}", "ab".repeat(32)));
        assert_eq!(handle_id(&h), Some(id));
        assert_eq!(handle_id(&format!("  {h}\n")), Some(id), "blanks around it");
        for not in ["", "offerpay:", "offerpay:abcd", &format!("OFFERPAY:{}", "ab".repeat(32)), &format!("offerpay:{}", "zz".repeat(32)),
            &format!("offerpay:{}00", "ab".repeat(32)), "lnbc210n1pexample", "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrc", &"ab".repeat(32)] {
            assert_eq!(handle_id(not), None, "{not}");
            assert!(pay_view(not, NOW).is_none() && handle_payment_hash(not).is_none(), "{not}: an invoice's text is never read as a handle");
        }
        // a handle nobody kept an invoice under: refused, as the page reads it
        assert_eq!(pay_view(&handle_of(&[0xee; 32]), NOW).unwrap().unwrap_err(), "offer:ask_again");
        assert_eq!(handle_payment_hash(&handle_of(&[0xee; 32])), Some(None));
        // the wallet's own list: a paid invoice still names its payment hash (a payment on its way must be found)
        let id = [0xedu8; 32];
        asks().asked(id, &facts(), 21_000, None, None, NOW * 1000);
        asks().invoice_back(&id, invoice_for(21_000, false, vec![hidden(5, 1_000, 0, 90, 1, u64::MAX, 2)], NOW, false), Some(&pk(1)));
        assert!(pay_view(&handle_of(&id), NOW).unwrap().is_ok());
        assert!(asks().mark_paid(&[7; 32]));
        assert_eq!(pay_view(&handle_of(&id), NOW).unwrap().unwrap_err(), "offer:already_paid");
        assert_eq!(handle_payment_hash(&handle_of(&id)), Some(Some([7; 32])));
        asks().forget(&id);
    }

    #[test]
    fn the_list_keeps_the_newest_requests() {
        let asks = Asks::new();
        for i in 0..(MAX_ASKS as u8 + 5) { asks.asked([i; 32], &facts(), 21_000, None, None, 1_000 + i as u64); }
        assert_eq!(asks.len(), MAX_ASKS);
        assert!(asks.get(&[0u8; 32]).is_none() && asks.get(&[4u8; 32]).is_none(), "the five oldest are gone");
        assert!(asks.get(&[5u8; 32]).is_some() && asks.get(&[MAX_ASKS as u8 + 4; 32]).is_some());
    }

    #[test]
    fn the_amount_asked_is_the_offers_own_or_the_one_typed() {
        assert_eq!(amount_to_ask(Some(21_000), 0), Ok(21_000));
        assert_eq!(amount_to_ask(Some(21_000), 21_000), Ok(21_000));
        assert_eq!(amount_to_ask(Some(21_000), 22_000), Err("amount_is_fixed"), "an offer's amount cannot be changed");
        assert_eq!(amount_to_ask(None, 0), Err("needs_amount"));
        assert_eq!(amount_to_ask(None, 5_000), Ok(5_000));
        assert_eq!(refusal("no_channel"), "offer:no_channel");
    }

    #[test]
    fn a_refusals_words_are_made_plain() {
        assert_eq!(plain_words("  amount   too\tlow\r\n"), "amount too low");
        assert_eq!(plain_words("a\u{0}b\u{1b}[31mc"), "a b [31mc");
        let long = "x".repeat(400);
        let cut = plain_words(&long);
        assert_eq!(cut.chars().count(), 161);
        assert!(cut.ends_with('…'));
    }
}
