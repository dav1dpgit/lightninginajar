//! BOLT 12, STAGE 0 — THE TEST PARTS, IN THE ENGINE BEHIND A SWITCH THAT IS OFF (engine v405;
//! docs/design/bolt12/stage0-r1.md and -r2.md; DP 2026-12-07 19:20 "BOLT 12 is GO. 1. Go for Stage 0" · 19:53 "I
//! prefer it live, not in a test branch … merge the BOLT-12 work to main now, or is that too risky?"). They exist to
//! settle, by two live tests, what LND does with a wallet's onion messages and with a hidden-route payment into a
//! private channel.
//!
//! THE SWITCH, v405 TO v407: off in every wallet unless its user turned on "BOLT 12 test"; off, the engine was as
//! v404 on the wire. v408 (S76 Wed 2026-12-09, DP 00:05 "D9: Yes … Go on the builds") TOOK THE SWITCH OUT: every
//! wallet tells its provider the one optional feature and takes and sends onion messages (`OnionSlot`). Stage 0's
//! test calls and its drop went with it; the Record stays until Step 2a has passed DP's tests.
//!
//! The parts:
//!  1. `ViaProviderRouter` — the library's own router sends an onion message STRAIGHT to the destination's first
//!     node and never through a node in between (messenger.rs `find_path`). A LiJ wallet connects to its provider
//!     only. This router puts the provider first when the destination's first node is not a peer. The reply
//!     routes are the library's (through the wallet's one peer).
//!  2. `Stage0Offers` — stands in front of the channel manager as the offers handler and passes every message on
//!     unchanged; it only records what came in and what the channel manager answered.
//!  3. `Stage0Log` — the record the test page reads: one line per onion message out or in. No key of the wallet,
//!     no payment secret and no message content is written to it.

use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::secp256k1::{self, PublicKey, Secp256k1};
use lightning::blinded_path::message::{BlindedMessagePath, MessageContext, MessageForwardNode, OffersContext};
use lightning::blinded_path::IntroductionNode;
use lightning::onion_message::messenger::{
    DefaultMessageRouter, Destination, MessageRouter, MessageSendInstructions, OnionMessagePath, Responder,
    ResponseInstruction,
};
use lightning::onion_message::offers::{OffersMessage, OffersMessageHandler};
use lightning::routing::gossip::NetworkGraph;
use lightning::sign::{EntropySource, ReceiveAuthKey};
use lightning::util::logger::Logger;

// v408 (S76 Wed 2026-12-09, DP 00:05 "D9: Yes … Go on the builds"; docs/design/bolt12/step2a-r3.md, section 4): THE TEST
// SWITCH IS GONE — every wallet takes and sends onion messages. Gone with it: the switch's value and its two calls, and
// the whole of Stage 0's "drop" (test 2 kept a wallet away for some seconds after it gave an invoice).

/// The peer manager's onion-message slot: the library's messenger, and one note beside it — which connected peers
/// said they take onion messages (so "your provider cannot pass the messages an offer needs" can be said before
/// anything is asked). To v407 this slot had a switch and was "ignore" when it was off; v408 took the switch out.
pub struct OnionSlot<M: Deref>
where
    M::Target: lightning::ln::msgs::OnionMessageHandler,
{
    inner: M,
}
impl<M: Deref> OnionSlot<M>
where
    M::Target: lightning::ln::msgs::OnionMessageHandler,
{
    pub fn new(inner: M) -> Self { Self { inner } }
}
impl<M: Deref> lightning::ln::msgs::BaseMessageHandler for OnionSlot<M>
where
    M::Target: lightning::ln::msgs::OnionMessageHandler,
{
    fn get_and_clear_pending_msg_events(&self) -> Vec<lightning::ln::msgs::MessageSendEvent> {
        self.inner.get_and_clear_pending_msg_events()
    }
    fn peer_disconnected(&self, their_node_id: PublicKey) {
        onion_peers_set().lock().unwrap().remove(&their_node_id);   // Step 1
        self.inner.peer_disconnected(their_node_id)
    }
    fn provided_node_features(&self) -> lightning::types::features::NodeFeatures {
        self.inner.provided_node_features()
    }
    fn provided_init_features(&self, their_node_id: PublicKey) -> lightning::types::features::InitFeatures {
        self.inner.provided_init_features(their_node_id)
    }
    fn peer_connected(&self, their_node_id: PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool) -> Result<(), ()> {
        // Step 1: which connected peers say they take onion messages.
        if msg.features.supports_onion_messages() { onion_peers_set().lock().unwrap().insert(their_node_id); }
        self.inner.peer_connected(their_node_id, msg, inbound)
    }
}
impl<M: Deref> lightning::ln::msgs::OnionMessageHandler for OnionSlot<M>
where
    M::Target: lightning::ln::msgs::OnionMessageHandler,
{
    fn handle_onion_message(&self, peer_node_id: PublicKey, msg: &lightning::ln::msgs::OnionMessage) {
        self.inner.handle_onion_message(peer_node_id, msg)
    }
    fn next_onion_message_for_peer(&self, peer_node_id: PublicKey) -> Option<lightning::ln::msgs::OnionMessage> {
        self.inner.next_onion_message_for_peer(peer_node_id)
    }
    fn timer_tick_occurred(&self) {
        self.inner.timer_tick_occurred()
    }
}

/// The most lines kept; the oldest go first.
fn onion_peers_set() -> &'static std::sync::Mutex<std::collections::HashSet<PublicKey>> {
    static PEERS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<PublicKey>>> = std::sync::OnceLock::new();
    PEERS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}
/// Step 1: the connected peers that said, in their greeting, that they take onion messages.
pub fn onion_peers() -> Vec<PublicKey> { onion_peers_set().lock().unwrap().iter().cloned().collect() }

// ── Step 1, 1b (docs/design/bolt12/step1-r2.md, section 9): what the provider said about ITS OWN peers ──────────────
// LND passes an onion message on only to a node it is connected to, and takes one only from a node it has a channel
// with (read in Stage 0). The provider's `lijox.onion_peers` answer lists its connected nodes that take onion
// messages, each with whether it has a channel with it. Kept here: (1) to know before an offer is asked whether the
// provider is connected to the offer's first node; (2) to make routes back for the answer that START at one of the
// provider's channel nodes, so that an answering side with no channel to the provider can still hand its answer in.

/// One node the provider is connected to and that takes onion messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderPeer { pub node: PublicKey, pub channel: bool }

#[derive(Default)]
struct ProviderOnion { peers: Vec<ProviderPeer>, prefer: Option<PublicKey> }
fn provider_onion() -> &'static std::sync::Mutex<ProviderOnion> {
    static P: std::sync::OnceLock<std::sync::Mutex<ProviderOnion>> = std::sync::OnceLock::new();
    P.get_or_init(|| std::sync::Mutex::new(ProviderOnion::default()))
}
/// The most routes back that start at a channel node of the provider's (besides the one that starts at the provider).
pub const REPLY_VIA_MOST: usize = 2;

/// Read the provider's `lijox.onion_peers` answer — `{"peers":[{"node":"<66 hex>","channel":true}, …]}` — and keep
/// it. What is not a node key is left out; at most 64 are kept. The number kept, or None when the text is not that
/// answer (then what was kept before stays).
pub fn set_provider_peers(answer_json: &str) -> Option<usize> {
    let v: serde_json::Value = serde_json::from_str(answer_json).ok()?;
    let list = v.get("peers")?.as_array()?;
    let mut peers: Vec<ProviderPeer> = Vec::new();
    for e in list.iter().take(64) {
        let node = e.get("node").and_then(|n| n.as_str()).and_then(|h| hex::decode(h).ok()).and_then(|b| PublicKey::from_slice(&b).ok());
        if let Some(node) = node {
            if !peers.iter().any(|p| p.node == node) { peers.push(ProviderPeer { node, channel: e.get("channel").and_then(|c| c.as_bool()).unwrap_or(false) }); }
        }
    }
    let n = peers.len();
    provider_onion().lock().unwrap().peers = peers;
    Some(n)
}
pub fn provider_peers() -> Vec<ProviderPeer> { provider_onion().lock().unwrap().peers.clone() }
pub fn forget_provider_peers() { *provider_onion().lock().unwrap() = ProviderOnion::default(); }
/// Is the provider connected to this node (by its last answer)?
pub fn provider_reaches(node: &PublicKey) -> bool { provider_onion().lock().unwrap().peers.iter().any(|p| &p.node == node) }
/// The node a route back should start at first, when it is a channel node of the provider's: the first node of the
/// offer about to be asked. None clears it.
pub fn prefer_reply_via(node: Option<PublicKey>) { provider_onion().lock().unwrap().prefer = node; }
/// The provider's channel nodes a route back starts at: the preferred one first, then in the provider's order; never
/// the wallet itself or the provider; at most `REPLY_VIA_MOST`.
pub fn reply_via(wallet: &PublicKey, provider: &PublicKey) -> Vec<PublicKey> {
    let g = provider_onion().lock().unwrap();
    let mut out: Vec<PublicKey> = Vec::new();
    let ok = |n: &PublicKey| n != wallet && n != provider;
    if let Some(pref) = g.prefer { if ok(&pref) && g.peers.iter().any(|p| p.channel && p.node == pref) { out.push(pref); } }
    for p in g.peers.iter() {
        if out.len() >= REPLY_VIA_MOST { break; }
        if p.channel && ok(&p.node) && !out.contains(&p.node) { out.push(p.node); }
    }
    out.truncate(REPLY_VIA_MOST);
    out
}

const MAX_LINES: usize = 300;

/// The test's record. Shared by the router, the offers handler and the node.
pub struct Stage0Log {
    lines: Mutex<Vec<(u64, String)>>,
    out: AtomicU64,
    inn: AtomicU64,
}

impl Stage0Log {
    pub fn new() -> Self {
        Self { lines: Mutex::new(Vec::new()), out: AtomicU64::new(0), inn: AtomicU64::new(0) }
    }
    pub fn line(&self, text: String) {
        let at = crate::storage::now_ms();
        log::info!("[bolt12-stage0] {}", text);
        if let Ok(mut l) = self.lines.lock() {
            if l.len() >= MAX_LINES { l.remove(0); }
            l.push((at, text));
        }
    }
    pub fn count_out(&self) -> u64 { self.out.fetch_add(1, Ordering::SeqCst) + 1 }
    pub fn count_in(&self) -> u64 { self.inn.fetch_add(1, Ordering::SeqCst) + 1 }
    pub fn out_count(&self) -> u64 { self.out.load(Ordering::SeqCst) }
    pub fn in_count(&self) -> u64 { self.inn.load(Ordering::SeqCst) }
    /// `{"out": n, "in": n, "lines": [{"at": ms, "t": "..."}]}`
    pub fn json(&self) -> String {
        let lines: Vec<serde_json::Value> = self.lines.lock().map(|l| {
            l.iter().map(|(at, t)| serde_json::json!({ "at": at, "t": t })).collect()
        }).unwrap_or_default();
        serde_json::json!({ "out": self.out_count(), "in": self.in_count(), "lines": lines }).to_string()
    }
}

/// One record for the process (a test wallet runs one node).
pub fn log() -> Arc<Stage0Log> {
    static LOG: std::sync::OnceLock<Arc<Stage0Log>> = std::sync::OnceLock::new();
    LOG.get_or_init(|| Arc::new(Stage0Log::new())).clone()
}

/// The first 16 hex letters of a public key — enough to tell nodes apart in a test line.
pub fn short(pk: &PublicKey) -> String {
    let h = pk.to_string();
    h[..16.min(h.len())].to_string()
}

fn first_node_of(destination: &Destination) -> Result<PublicKey, &'static str> {
    match destination {
        Destination::Node(pk) => Ok(*pk),
        Destination::BlindedPath(path) => match path.introduction_node() {
            IntroductionNode::NodeId(pk) => Ok(*pk),
            IntroductionNode::DirectedShortChannelId(..) => Err("the route's first node is given as a channel number"),
        },
    }
}

/// See the head of this file, (1).
pub struct ViaProviderRouter<G: Deref<Target = NetworkGraph<L>>, L: Deref, ES: Deref>
where
    L::Target: Logger,
    ES::Target: EntropySource,
{
    inner: DefaultMessageRouter<G, L, ES>,
    /// for the routes back this router makes itself (Step 1, 1b)
    entropy: ES,
    log: Arc<Stage0Log>,
}

impl<G: Deref<Target = NetworkGraph<L>>, L: Deref, ES: Deref + Clone> ViaProviderRouter<G, L, ES>
where
    L::Target: Logger,
    ES::Target: EntropySource,
{
    pub fn new(network_graph: G, entropy_source: ES, log: Arc<Stage0Log>) -> Self {
        Self { inner: DefaultMessageRouter::new(network_graph, entropy_source.clone()), entropy: entropy_source, log }
    }
}

/// The path for one message, given who is connected. Apart from the router so a test can call it.
pub fn path_via_provider(
    sender: PublicKey, peers: &[PublicKey], destination: Destination,
) -> Result<(OnionMessagePath, &'static str), &'static str> {
    let first = first_node_of(&destination)?;
    if peers.contains(&first) || sender == first {
        return Ok((OnionMessagePath { intermediate_nodes: vec![], destination, first_node_addresses: vec![] }, "straight to a peer"));
    }
    match peers.first() {
        Some(provider) => Ok((
            OnionMessagePath { intermediate_nodes: vec![*provider], destination, first_node_addresses: vec![] },
            "through the provider",
        )),
        None => Err("no peer that takes onion messages is connected"),
    }
}

impl<G: Deref<Target = NetworkGraph<L>>, L: Deref, ES: Deref> MessageRouter for ViaProviderRouter<G, L, ES>
where
    L::Target: Logger,
    ES::Target: EntropySource,
{
    fn find_path(
        &self, sender: PublicKey, peers: Vec<PublicKey>, destination: Destination,
    ) -> Result<OnionMessagePath, ()> {
        let hops = match &destination { Destination::Node(_) => 1, Destination::BlindedPath(p) => p.blinded_hops().len() };
        let first = first_node_of(&destination).map(|pk| short(&pk)).unwrap_or_else(|_| "?".into());
        match path_via_provider(sender, &peers, destination) {
            Ok((path, how)) => {
                let n = self.log.count_out();
                self.log.line(format!(
                    "OUT #{}: {} — the destination's first node {}… ({} hop(s) in its own route); {} peer(s) connected",
                    n, how, first, hops, peers.len()
                ));
                Ok(path)
            }
            Err(why) => {
                self.log.line(format!("OUT refused: {} (first node {}…, {} peer(s) connected)", why, first, peers.len()));
                Err(())
            }
        }
    }

    fn create_blinded_paths<T: secp256k1::Signing + secp256k1::Verification>(
        &self, recipient: PublicKey, local_node_receive_key: ReceiveAuthKey, context: MessageContext,
        peers: Vec<MessageForwardNode>, secp_ctx: &Secp256k1<T>,
    ) -> Result<Vec<BlindedMessagePath>, ()> {
        let n = peers.len();
        // Step 1, 1b: besides the library's route (it starts at the provider), routes of three hops that start at a
        // channel node of the provider's — `<that node> → the provider → this wallet`. Made only when the wallet has
        // the one peer with a channel (its provider) and the provider has named such nodes.
        let mut more: Vec<BlindedMessagePath> = Vec::new();
        if let [provider] = &peers[..] {
            for via in reply_via(&recipient, &provider.node_id) {
                let hops = [MessageForwardNode { node_id: via, short_channel_id: None }, MessageForwardNode { node_id: provider.node_id, short_channel_id: None }];
                more.push(BlindedMessagePath::new(&hops, recipient, local_node_receive_key, context.clone(), &*self.entropy, secp_ctx));
            }
        }
        let r = self.inner.create_blinded_paths(recipient, local_node_receive_key, context, peers, secp_ctx)
            .map(|mut paths| { paths.extend(more); paths });
        match &r {
            Ok(paths) => {
                let firsts: Vec<String> = paths.iter().map(|p| match p.introduction_node() {
                    IntroductionNode::NodeId(pk) => format!("{}…", short(pk)),
                    IntroductionNode::DirectedShortChannelId(..) => "a channel number".to_string(),
                }).collect();
                self.log.line(format!(
                    "a route back to this wallet was made: {} route(s), first node(s) [{}], {} hop(s), from {} peer(s)",
                    paths.len(), firsts.join(", "), paths.iter().map(|p| p.blinded_hops().len().to_string()).collect::<Vec<_>>().join(" / "), n
                ));
            }
            Err(()) => self.log.line(format!("no route back to this wallet could be made ({} peer(s))", n)),
        }
        r
    }
}

/// See the head of this file, (2). `H` is the channel manager.
pub struct Stage0Offers<H: Deref>
where
    H::Target: OffersMessageHandler,
{
    inner: H,
    log: Arc<Stage0Log>,
}

impl<H: Deref> Stage0Offers<H>
where
    H::Target: OffersMessageHandler,
{
    pub fn new(inner: H, log: Arc<Stage0Log>) -> Self { Self { inner, log } }
}

fn kind_of(m: &OffersMessage) -> String {
    match m {
        OffersMessage::InvoiceRequest(_) => "an invoice request".into(),
        OffersMessage::Invoice(inv) => {
            let firsts: Vec<String> = inv.payment_paths().iter().map(|p| match p.introduction_node() {
                IntroductionNode::NodeId(pk) => format!("{}…", short(pk)),
                IntroductionNode::DirectedShortChannelId(..) => "a channel number".to_string(),
            }).collect();
            format!(
                "an invoice of {} msat, signed by {}…, {} payment route(s) with first node(s) [{}]",
                inv.amount_msats(), short(&inv.signing_pubkey()), firsts.len(), firsts.join(", ")
            )
        }
        OffersMessage::StaticInvoice(_) => "a static invoice".into(),
        OffersMessage::InvoiceError(e) => format!("a refusal: {}", e),
    }
}

impl<H: Deref> OffersMessageHandler for Stage0Offers<H>
where
    H::Target: OffersMessageHandler,
{
    fn handle_message(
        &self, message: OffersMessage, context: Option<OffersContext>, responder: Option<Responder>,
    ) -> Option<(OffersMessage, ResponseInstruction)> {
        let n = self.log.count_in();
        self.log.line(format!(
            "IN #{}: {}; it came over a route this wallet made: {}; a route to answer by: {}",
            n, kind_of(&message), if context.is_some() { "yes" } else { "no" }, if responder.is_some() { "yes" } else { "no" }
        ));
        // Step 1: a refusal for one of this wallet's own requests — its words are kept for the page before the library
        // gives the request up (the library's event names the reason, not the words)
        if let (OffersMessage::InvoiceError(e), Some(OffersContext::OutboundPayment { payment_id, .. })) = (&message, &context) {
            crate::offers::asks().refused(&payment_id.0, &e.to_string());
        }
        // v413 (BOLT 12 Step 3, the paying side — docs/design/bolt12/step3-r3.md section 3): A STATIC INVOICE THAT
        // ANSWERS ONE OF THIS WALLET'S OWN REQUESTS IS NOT HANDED TO THE LIBRARY. The library would start its own
        // async sending (a payment this wallet then could not move). It is put aside for the node, which holds it
        // against the request and keeps it for Review; the payment goes out by the wallet's one sending code.
        if let OffersMessage::StaticInvoice(inv) = &message {
            let kept = match &context {
                Some(OffersContext::OutboundPayment { payment_id, .. }) => crate::offers::asks().static_arrived(&payment_id.0, inv.clone()),
                _ => false,
            };
            self.log.line(format!("IN #{} is a static invoice — {}", n, if kept { "put aside for this wallet's own request (the payee's wallet is not open)" } else { "not used (no request of this wallet still waits for it, or this wallet's provider does not hold payments): the invoice that follows it is" }));
            return None;
        }
        let answer = self.inner.handle_message(message, context, responder);
        match &answer {
            Some((m, _)) => self.log.line(format!("IN #{} is answered with {}", n, kind_of(m))),
            None => self.log.line(format!("IN #{} gets no answer message", n)),
        }
        answer
    }

    fn release_pending_messages(&self) -> Vec<(OffersMessage, MessageSendInstructions)> {
        let v = self.inner.release_pending_messages();
        for (m, _) in &v {
            self.log.line(format!("this wallet sends {}", kind_of(m)));
        }
        v
    }
}

/// What the provider said about its own peers is one list for the whole program: the tests that read or set it
/// take turns at it.
#[cfg(test)]
pub(crate) static PROVIDER_PEERS_TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::SecretKey;

    fn pk(b: u8) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
    }

    /// The whole reason for this router: a destination whose first node is not a peer goes THROUGH the provider;
    /// the library's own router would have named no node in between.
    #[test]
    fn stage0_a_message_for_a_node_that_is_not_a_peer_goes_through_the_provider() {
        let (me, provider, far) = (pk(1), pk(2), pk(3));
        let (path, how) = path_via_provider(me, &[provider], Destination::Node(far)).unwrap();
        assert_eq!(path.intermediate_nodes, vec![provider]);
        assert_eq!(how, "through the provider");
        assert_eq!(path.first_node(), Some(provider));
        assert!(path.first_node_addresses.is_empty(), "the wallet asks for no connection of its own");
    }

    #[test]
    fn stage0_a_message_for_the_provider_itself_goes_straight() {
        let (me, provider) = (pk(1), pk(2));
        let (path, how) = path_via_provider(me, &[provider], Destination::Node(provider)).unwrap();
        assert!(path.intermediate_nodes.is_empty());
        assert_eq!(how, "straight to a peer");
    }

    #[test]
    fn stage0_with_no_peer_nothing_is_sent() {
        let (me, far) = (pk(1), pk(3));
        assert!(path_via_provider(me, &[], Destination::Node(far)).is_err());
    }

    // ── a message through a forwarding node and its answer back, with the library's own messenger at all three
    //    nodes. The provider here is the library's forwarder, NOT LND: what LND does is the live test's question.
    //    This shows that the path this router names is one a standard forwarder passes on, both ways. ──
    use lightning::blinded_path::EmptyNodeIdLookUp;
    use lightning::ln::msgs::{BaseMessageHandler, DecodeError, Init, OnionMessageHandler};
    use lightning::ln::peer_handler::IgnoringMessageHandler;
    use lightning::onion_message::messenger::{CustomOnionMessageHandler, OnionMessenger};
    use lightning::onion_message::packet::OnionMessageContents;
    use lightning::sign::{KeysManager, NodeSigner, Recipient};
    use lightning::types::features::InitFeatures;
    use lightning::util::logger::Record;
    use lightning::util::ser::{Writeable, Writer};

    struct Quiet;
    impl Logger for Quiet { fn log(&self, _r: Record) {} }

    #[derive(Debug, Clone, PartialEq)]
    struct Note(Vec<u8>);
    impl Writeable for Note {
        fn write<W: Writer>(&self, w: &mut W) -> Result<(), lightning::io::Error> { w.write_all(&self.0) }
    }
    impl OnionMessageContents for Note {
        fn tlv_type(&self) -> u64 { 4242 }
        fn msg_type(&self) -> &'static str { "a test note" }
    }
    /// Answers "ask" with "answer" over the route it was given; keeps what it got.
    struct Notes { got: Mutex<Vec<(Vec<u8>, Option<Vec<u8>>, bool)>> }
    impl CustomOnionMessageHandler for Notes {
        type CustomMessage = Note;
        fn handle_custom_message(&self, m: Note, context: Option<Vec<u8>>, responder: Option<Responder>) -> Option<(Note, ResponseInstruction)> {
            self.got.lock().unwrap().push((m.0.clone(), context, responder.is_some()));
            if m.0 == b"ask" { responder.map(|r| (Note(b"answer".to_vec()), r.respond())) } else { None }
        }
        fn read_custom_message<R: lightning::io::Read>(&self, message_type: u64, buffer: &mut R) -> Result<Option<Note>, DecodeError> {
            if message_type != 4242 { return Ok(None); }
            let mut v = Vec::new(); buffer.read_to_limit(&mut v, 1024).map_err(|_| DecodeError::InvalidValue)?;
            Ok(Some(Note(v)))
        }
        fn release_pending_custom_messages(&self) -> Vec<(Note, MessageSendInstructions)> { vec![] }
    }
    type G = Arc<NetworkGraph<Arc<Quiet>>>;
    type TestMessenger<R> = OnionMessenger<Arc<KeysManager>, Arc<KeysManager>, Arc<Quiet>, Arc<EmptyNodeIdLookUp>, Arc<R>, Arc<IgnoringMessageHandler>, Arc<IgnoringMessageHandler>, Arc<IgnoringMessageHandler>, Arc<Notes>>;
    struct N<R: MessageRouter> { id: PublicKey, m: TestMessenger<R>, notes: Arc<Notes> }
    fn graph() -> G { Arc::new(NetworkGraph::new(bitcoin::Network::Bitcoin, Arc::new(Quiet))) }
    fn node<R: MessageRouter>(seed: u8, router: impl FnOnce(Arc<KeysManager>) -> R) -> N<R> {
        let km = Arc::new(KeysManager::new(&[seed; 32], 1_800_000_000, 7, true));
        let notes = Arc::new(Notes { got: Mutex::new(vec![]) });
        let ig = Arc::new(IgnoringMessageHandler {});
        let m = OnionMessenger::new(km.clone(), km.clone(), Arc::new(Quiet), Arc::new(EmptyNodeIdLookUp {}), Arc::new(router(km.clone())), Arc::clone(&ig), Arc::clone(&ig), Arc::clone(&ig), notes.clone());
        N { id: km.get_node_id(Recipient::Node).unwrap(), m, notes }
    }
    fn join<A: MessageRouter, B: MessageRouter>(a: &N<A>, b: &N<B>) {
        let mut f = InitFeatures::empty(); f.set_onion_messages_optional();
        let init = Init { features: f, networks: None, remote_network_address: None };
        a.m.peer_connected(b.id, &init, true).unwrap();
        b.m.peer_connected(a.id, &init, false).unwrap();
    }
    /// Hand over every message `from` has waiting for `to`; how many went.
    fn pass<A: MessageRouter, B: MessageRouter>(from: &N<A>, to: &N<B>) -> usize {
        let mut n = 0;
        while let Some(msg) = from.m.next_onion_message_for_peer(to.id) { to.m.handle_onion_message(from.id, &msg); n += 1; }
        n
    }


    #[test]
    fn step1_the_providers_answer_about_its_own_peers_is_read_and_kept() {
        let _turn = PROVIDER_PEERS_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let (wallet, provider, a, b, c) = (pk(1), pk(2), pk(31), pk(32), pk(33));
        let h = |k: &PublicKey| hex::encode(k.serialize());
        assert_eq!(set_provider_peers("not json"), None);
        assert_eq!(set_provider_peers(r#"{"ok":true}"#), None, "an answer with no list is not that answer");
        let answer = serde_json::json!({ "ok": true, "peers": [
            { "node": h(&a), "channel": false }, { "node": h(&b), "channel": true }, { "node": "zz" }, { "node": h(&b), "channel": true },
            { "node": h(&c), "channel": true }, { "node": h(&provider), "channel": true }, { "node": h(&wallet), "channel": true } ] }).to_string();
        assert_eq!(set_provider_peers(&answer), Some(5), "what is no node key, and a node named twice, are left out");
        assert!(provider_reaches(&a) && provider_reaches(&b) && !provider_reaches(&pk(40)));
        // routes back start only at CHANNEL nodes, never at the wallet or the provider, two at most, in the provider's order
        assert_eq!(reply_via(&wallet, &provider), vec![b, c]);
        prefer_reply_via(Some(c));
        assert_eq!(reply_via(&wallet, &provider), vec![c, b], "the offer's own first node comes first when it is a channel node");
        prefer_reply_via(Some(a));
        assert_eq!(reply_via(&wallet, &provider), vec![b, c], "a node the provider has no channel with is not a start");
        assert_eq!(set_provider_peers("garbage"), None);
        assert_eq!(provider_peers().len(), 5, "an answer that is not one leaves what was kept");
        forget_provider_peers();
        assert!(reply_via(&wallet, &provider).is_empty() && provider_peers().is_empty());
    }

    #[test]
    fn step1_a_route_back_that_starts_at_a_channel_node_of_the_providers_carries_the_answer_home() {
        let _turn = PROVIDER_PEERS_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let log = Arc::new(Stage0Log::new());
        let wallet = node(41, |km| ViaProviderRouter::new(graph(), km, log.clone()));
        let provider = node(42, |km| DefaultMessageRouter::new(graph(), km));
        let mid = node(43, |km| DefaultMessageRouter::new(graph(), km));   // has a channel with the provider
        let far = node(44, |km| DefaultMessageRouter::new(graph(), km));   // the answering side: connected to `mid` only
        join(&wallet, &provider);
        join(&provider, &mid);
        join(&mid, &far);
        set_provider_peers(&serde_json::json!({ "peers": [{ "node": hex::encode(mid.id.serialize()), "channel": true }] }).to_string()).unwrap();

        // the routes back, as the library asks the router for them when an offer is asked
        let km = Arc::new(KeysManager::new(&[41; 32], 1_800_000_000, 7, true));
        let router = ViaProviderRouter::new(graph(), km.clone(), log.clone());
        let secp = Secp256k1::new();
        let paths = router.create_blinded_paths(wallet.id, km.get_receive_auth_key(), MessageContext::Custom(vec![9, 9]),
            vec![MessageForwardNode { node_id: provider.id, short_channel_id: None }], &secp).unwrap();
        assert_eq!(paths.len(), 2, "the library's route and one through the provider's channel node");
        assert_eq!(paths[0].introduction_node(), &IntroductionNode::NodeId(provider.id), "the first starts at the provider, as before");
        assert_eq!(paths[1].introduction_node(), &IntroductionNode::NodeId(mid.id));
        assert_eq!((paths[0].blinded_hops().len(), paths[1].blinded_hops().len()), (2, 3));

        // the far node answers over the second route: far → mid → provider → wallet
        far.m.send_onion_message(Note(b"answer over the long way".to_vec()), MessageSendInstructions::WithoutReplyPath {
            destination: Destination::BlindedPath(paths[1].clone()),
        }).expect("the far node's messenger takes the message");
        assert_eq!(pass(&far, &mid), 1);
        assert_eq!(pass(&mid, &provider), 1, "the provider's channel node passes it to the provider");
        assert_eq!(pass(&provider, &wallet), 1, "and the provider to the wallet");
        assert_eq!(wallet.notes.got.lock().unwrap().as_slice(), &[(b"answer over the long way".to_vec(), Some(vec![9, 9]), false)],
            "the wallet reads it, with the mark it put into that route back");
        assert!(mid.notes.got.lock().unwrap().is_empty() && provider.notes.got.lock().unwrap().is_empty(), "neither node in between reads it");
        let j: serde_json::Value = serde_json::from_str(&log.json()).unwrap();
        assert!(j["lines"].as_array().unwrap().iter().any(|l| l["t"].as_str().unwrap().starts_with("a route back to this wallet was made: 2 route(s)") && l["t"].as_str().unwrap().contains("2 / 3 hop(s)")));

        // with nothing said by the provider: the library's one route, as in Stage 0
        forget_provider_peers();
        let paths = router.create_blinded_paths(wallet.id, km.get_receive_auth_key(), MessageContext::Custom(vec![9, 9]),
            vec![MessageForwardNode { node_id: provider.id, short_channel_id: None }], &secp).unwrap();
        assert_eq!(paths.len(), 1);
    }

    #[test]
    fn stage0_a_question_goes_out_through_the_provider_and_its_answer_comes_back_through_it() {
        let _turn = PROVIDER_PEERS_TURN.lock().unwrap_or_else(|e| e.into_inner());
        forget_provider_peers();
        let log = Arc::new(Stage0Log::new());
        let wallet = node(11, |km| ViaProviderRouter::new(graph(), km, log.clone()));
        let provider = node(12, |km| DefaultMessageRouter::new(graph(), km));
        let far = node(13, |km| DefaultMessageRouter::new(graph(), km));
        join(&wallet, &provider);   // the wallet's one connection
        join(&provider, &far);      // the provider is connected to the far node; the wallet is not

        wallet.m.send_onion_message(Note(b"ask".to_vec()), MessageSendInstructions::WithReplyPath {
            destination: Destination::Node(far.id),
            context: MessageContext::Custom(vec![7, 7, 7]),
        }).expect("the wallet's messenger takes the message");
        assert_eq!(log.out_count(), 1, "the router was asked once");
        assert!(wallet.m.next_onion_message_for_peer(far.id).is_none(), "nothing is waiting for a connection to the far node");

        assert_eq!(pass(&wallet, &provider), 1, "the question goes to the provider");
        assert_eq!(pass(&provider, &far), 1, "the provider passes it on to the far node");
        assert_eq!(far.notes.got.lock().unwrap().as_slice(), &[(b"ask".to_vec(), None, true)], "the far node reads it and has a route to answer by");
        assert!(provider.notes.got.lock().unwrap().is_empty(), "the provider reads nothing of it");

        assert_eq!(pass(&far, &provider), 1, "the answer goes to the provider — the first node of the wallet's route back");
        assert_eq!(pass(&provider, &wallet), 1, "the provider passes the answer to the wallet");
        assert_eq!(wallet.notes.got.lock().unwrap().as_slice(), &[(b"answer".to_vec(), Some(vec![7, 7, 7]), false)],
            "the wallet reads the answer, with the mark it put into its own route back");
        let j: serde_json::Value = serde_json::from_str(&log.json()).unwrap();
        let lines: Vec<String> = j["lines"].as_array().unwrap().iter().map(|l| l["t"].as_str().unwrap().to_string()).collect();
        assert!(lines.iter().any(|l| l.starts_with("a route back to this wallet was made: 1 route(s), first node(s) [") && l.contains(&short(&provider.id))), "{:?}", lines);
        assert!(lines.iter().any(|l| l.starts_with("OUT #1: through the provider")), "{:?}", lines);
    }

    /// The same question with the library's own router at the wallet: it names no node in between, so nothing
    /// leaves for the provider — the finding the Stage 0 round is built on (messenger.rs find_path).
    #[test]
    fn stage0_the_librarys_own_router_sends_nothing_through_the_provider() {
        let wallet = node(21, |km| DefaultMessageRouter::new(graph(), km));
        let provider = node(22, |km| DefaultMessageRouter::new(graph(), km));
        let far = node(23, |km| DefaultMessageRouter::new(graph(), km));
        join(&wallet, &provider);
        join(&provider, &far);
        let _ = wallet.m.send_onion_message(Note(b"ask".to_vec()), MessageSendInstructions::WithoutReplyPath { destination: Destination::Node(far.id) });
        assert_eq!(pass(&wallet, &provider), 0, "with the library's own router the provider is handed nothing");
        assert!(far.notes.got.lock().unwrap().is_empty());
    }

    /// v408 — THE SWITCH IS GONE: the slot is the library's messenger in every wallet. It tells the peer the one
    /// optional feature, hands out what waits and reads what arrives.
    #[test]
    fn v408_the_slot_is_the_messenger_in_every_wallet() {
        let wallet = node(31, |km| DefaultMessageRouter::new(graph(), km));
        let provider = node(32, |km| DefaultMessageRouter::new(graph(), km));
        join(&wallet, &provider);
        wallet.m.send_onion_message(Note(b"ask".to_vec()), MessageSendInstructions::WithoutReplyPath { destination: Destination::Node(provider.id) }).unwrap();
        let slot = OnionSlot::new(&wallet.m);
        assert!(slot.provided_init_features(provider.id).supports_onion_messages(), "the peer is told this wallet takes onion messages");
        let msg = slot.next_onion_message_for_peer(provider.id).expect("the waiting message is handed out");
        OnionSlot::new(&provider.m).handle_onion_message(wallet.id, &msg);
        assert_eq!(provider.notes.got.lock().unwrap().len(), 1, "an onion message that arrives is read");
    }

    /// The two offers the page's gate asks (gate-engine-v405): each names its issuer's key and no route, so the
    /// request is addressed to that node itself. One is the gate's stand-in provider (key 0x21…), one a node the
    /// wallet is not connected to (0x22…). Printed with `--nocapture`; the gate carries the same strings.
    #[test]
    fn v405_the_gates_two_offers() {
        use lightning::offers::offer::OfferBuilder;
        let secp = Secp256k1::new();
        for b in [0x21u8, 0x22u8] {
            let pk = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[b; 32]).unwrap());
            let offer = OfferBuilder::new(pk).description("gate".to_string()).build().unwrap();
            assert!(offer.paths().is_empty());
            assert_eq!(offer.issuer_signing_pubkey(), Some(pk));
            println!("GATE-OFFER {:02x} {} {}", b, pk, offer);
        }
    }

    /// Step 1: the peers that take onion messages are those that said so in their greeting, while they are connected
    /// (v408: in every wallet).
    #[test]
    fn step1_the_onion_peers_are_those_that_said_so_while_connected() {
        use lightning::ln::msgs::{BaseMessageHandler, Init};
        use lightning::types::features::InitFeatures;
        let init = |onion: bool| { let mut f = InitFeatures::empty(); if onion { f.set_onion_messages_optional(); } Init { features: f, networks: None, remote_network_address: None } };
        let on = OnionSlot::new(Arc::new(IgnoringMessageHandler {}));
        let (a, b) = (pk(0xA1), pk(0xA2));
        on.peer_connected(a, &init(true), false).unwrap();
        on.peer_connected(b, &init(false), false).unwrap();
        let peers = onion_peers();
        assert!(peers.contains(&a), "said so");
        assert!(!peers.contains(&b), "did not say so");
        on.peer_disconnected(a);
        assert!(!onion_peers().contains(&a), "gone with the connection");
    }

    #[test]
    fn stage0_the_record_counts_and_keeps_its_newest_lines() {
        let l = Stage0Log::new();
        for i in 0..(MAX_LINES + 5) { l.line(format!("line {}", i)); }
        assert_eq!(l.count_out(), 1);
        assert_eq!(l.count_in(), 1);
        let v: serde_json::Value = serde_json::from_str(&l.json()).unwrap();
        assert_eq!(v["out"], 1);
        assert_eq!(v["in"], 1);
        assert_eq!(v["lines"].as_array().unwrap().len(), MAX_LINES);
        assert_eq!(v["lines"][MAX_LINES - 1]["t"], format!("line {}", MAX_LINES + 4));
    }
}
