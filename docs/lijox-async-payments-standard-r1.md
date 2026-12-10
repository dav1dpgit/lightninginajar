# LIJOX — async payments: a payment for a closed wallet waits at the payer's provider (r1, 2026-12-10, S76)

Status. Round 1. It says what a LIJOX provider and a LIJOX wallet do for BOLT 12 async payments, as built and run
between two providers on 2026-12-10 (§7). Serving it is each provider's own choice (DP's ruling of 2026-12-08: "it
should be a decision to enable for each LIJOX LSP"); a provider that serves it MUST serve it as written here, so that
a wallet at one provider and a wallet at another work together. The rulings are DP's of 2026-12-09 and 2026-12-10.
§8 says what this round leaves out.

Why. A Lightning payment to a wallet that is closed has to wait somewhere until that wallet opens. Without this
standard it waits at the PAYEE's provider: the payment has travelled the whole route, and its amount is locked in
every channel on that route for as long as the payee's wallet stays closed. The goal, in DP's words: "offline holds
where the capital wasn't tied up beyond the payer's node." With this standard the payment waits in the payer's own
channel with the payer's own provider. No node further on has anything locked while the payee is away. When the
payee's wallet opens, its provider says so, the payer's provider lets the payment go, and it is received in seconds.

Words. "Offer": a BOLT 12 code that can be paid again and again. "Static invoice": an invoice the payee's wallet
signs ahead of time for its offer, with no payment hash in it; the payer picks the payment's secret. "A payment is
waiting": the onion message with final field 72 and no content (the async payments rule's `held_htlc_available`).
"Send it now": the onion message with final field 74 and no content (`release_held_htlc`). "Hold": a payment the
payer's provider has been offered by its own node and has not answered yet. "Listing": a wallet's word to its
provider, ahead of the payment, that a payment with this hash is to be held. "Path key": the key an onion message
arrives with at the node where its route ends; each route has its own. "The helper": the provider's program beside
its node that reads and sends BOLT 12 onion messages for its wallets.

## 0. What this rests on

1. Requests inside the Lightning connection (LSPS0, message 37913). A wallet learns which methods its provider serves
   from `lijox.hello` → `methods`.
2. The provider's node passes onion messages: its registry record's `rpc` list carries `bolt12`.
3. The provider answers invoice requests for its wallets' offers while they are closed: the `rpc` list carries
   `offers`. (The text of 2 and 3 as a standard is not written yet, §8.)
4. The provider's node hands its helper an onion message whose route ends at the node and whose final field is 72 or
   74. LND 0.21.8 as released refuses a final field with an even number it does not know; the reference providers
   run an LND in which the two numbers are known and handed on. Nothing else in the node is changed.

## 1. The payee's side (A1 — receiving)

**The wallet hands over its static invoice.** `lijox.offer_static { static_invoice, path_keys }` — `static_invoice`
is the invoice's bytes in lowercase hex (at most 5,120 bytes), signed by the wallet with its offer's own signing
key; `path_keys` are 1 to 6 keys: the path keys that the static invoice's routes for "a payment is waiting" arrive
with at the provider's node. The provider takes it under the CALLER's own node key, only when it is for an offer of
that wallet that the provider holds, and only while it is in date.

**Answering a payer.** When a request for an invoice arrives for the wallet's offer:
- the wallet's channel with the provider is NOT active, and the wallet has room for the amount → the provider
  answers with the static invoice first (field 70) and the day's ordinary invoice after it (field 66);
- in every other case → the ordinary invoice alone, as before this standard.
A payer that cannot wait on its own side uses the ordinary invoice; its payment then waits at the payee's provider
as it always did. Nothing is taken away from such a payer.

**"A payment is waiting" arrives.** When a message with final field 72 ends at the provider's node, the provider
finds the wallet by the path key the message arrived with, keeps the route to answer by that came with it (reference
code: at most 20 for a wallet, for 7 days), and, while the wallet is closed, sends it a wake push: "A payment is
waiting" / "Open LiJ to receive it." A message whose path key is no wallet's, or that brings no route to answer by,
is dropped.

**"Send it now."** When the wallet's channel with the provider is active, the provider sends a message with final
field 74 on each kept route, and forgets the route. The payment then arrives like any payment. The wallet's
library checks that it is a payment on this wallet's own offer before the wallet takes it.

## 2. The payer's side (A2 — the hold)

A provider that holds says so by serving `lijox.offer_hold`. Each of the three methods acts under the CALLER's own
node key: a wallet can list, cancel or ask about its own payments only.

**The listing.** `lijox.offer_hold { payment_hash, amount_msat, blocks, waiting_routes }`:
- `payment_hash` — 32 bytes, lowercase hex;
- `amount_msat` — what the payee is to receive;
- `blocks` — for how many blocks the provider may hold it, at least 1;
- `waiting_routes` — 1 to 6 routes, each the bytes of one of the static invoice's routes for "a payment is waiting",
  in lowercase hex, at most 4,096 bytes each.
Answer: `{ ok: true, state: "listed", held_now, held_most, blocks }`. A refusal is `{ ok: false, error, words }`:

| `error` | When |
|---|---|
| `hold_not_served` | holding is turned off at this provider |
| `too_many_held` | the wallet already has `held_most` payments listed or held |
| `hold_too_long` | `blocks` is more than this provider holds for |
| `already_sent_on` | this payment has already gone on to the payee |
| `bad_request` | a field is missing or malformed, or the hash is another wallet's |

A listing that no payment comes for is dropped (reference code: after 10 minutes). Asking again with the same hash
answers with the same listing.

**What is held.** Exactly one payment for one listing: a payment whose hash is listed AND that comes in from a
channel of the wallet that listed it. A provider MUST NOT hold any other payment by this rule. The payment is sent
back, not held, when it carries less to send on than the listed amount, when it has no more blocks left than the
provider's floor, or when it is a second payment with a hash already held.

**While it is held.** The provider gives its node no answer for the payment. The amount stays locked in the payer's
own channel with the provider and nowhere else. The provider MUST NOT settle it, pay anything for it or open a
channel for it. The provider holds no secret of the payment.

**Telling the payee's side.** On each of `waiting_routes` the provider sends "a payment is waiting" (field 72) with
a route to answer by that ends at the provider's own node, made for this one payment. It keeps the path key that
the answer will arrive with beside the payment's hash. When a route ends at the provider's own node — payer and
payee are both its wallets — no message is sent: the provider notes the payment for the payee, sends the wake push
while that wallet is closed, and lets the payment go when the payee's channel is active. When the payee's side
cannot be told at all, the provider MUST send the payment back at once and not hold it for nothing.

**Letting it go.** When "send it now" (field 74) ends at the provider's node with the path key kept for a held
payment, the provider tells its node to forward that payment as its onion says. The two messages carry no
signature; the async payments rule gives them none. "Send it now" is believed by the path key alone: only the route
the provider made for that one payment arrives with it, and that route was handed to the payee's side alone.

**How a hold ends without the payee.**
- The wallet's user cancels: `lijox.offer_hold_cancel { payment_hash }` → `{ ok: true, state }` with `cancelled`
  (the payment is sent back), `let_go` (it has gone on to the payee and cannot be called back) or `not_held`.
- It runs out: the provider looks at least every 30 seconds and sends back a payment held for `blocks` blocks, or
  with no more blocks left than the floor.
A payment is sent back to the payer as a temporary channel failure.

**Asking.** `lijox.offer_hold_state { payment_hash }` → `{ ok: true, state, blocks, listed_at }` and, when they
apply, `held_at`, `ended_at`, `blocks_left`, `why`. `state` is one of `listed`, `held`, `let_go`, `cancelled`,
`ran_out`, `refused` (sent back by the provider: `why` says why), `unknown`. A provider keeps an ended hold's state
for the wallet to read (reference code: 7 days).

**The limits are the provider's own settings.** Reference code: at most 5 payments listed or held for one SENDING
wallet at once (DP: "make it a LSP variable"); a hold of at most 432 blocks, about 3 days (DP: "Agree on at most 3
days"); a floor of 160 blocks. A provider says its numbers in its answers (`held_most`, the refusals' `words`).

**No fee is taken for holding.**

**The operator's view.** The provider's console shows the settings, what is held now, how the last holds ended and
the helper's numbers. It is information only: no button there moves or ends a payment.

## 3. The wallet's side (A3)

1. A wallet uses a static invoice ONLY when its provider serves `lijox.offer_hold`. Otherwise it uses the ordinary
   invoice that follows, and pays as before.
2. It uses a static invoice only when the invoice is for the same offer as the wallet's own request, and in date.
3. It asks for the listing BEFORE it sends. Without a plain yes it sends nothing.
4. It sends ONE payment over ONE channel. The payment's secret is 32 random bytes the wallet picks; the payment hash
   is their SHA-256; the wallet's own invoice request rides inside the payment, as the async payments rule says. It
   adds `blocks` to the blocks the payment would have had, so that a payment held to the end is still good.
5. An amount that needs more than one of the wallet's channels is refused before anything is sent.
6. It shows the payment as held, by whom and until about when, and offers "Cancel this payment". When the payment
   comes back it asks `lijox.offer_hold_state` and says in plain words which way the hold ended.

## 4. What the wallet's user has to be told

1. **No proof of payment.** The payer picks the secret, so the secret proves nothing about the payee. That is how
   async payments work for every wallet. A payment on an ordinary invoice still gives the payee's own secret.
2. **The payer's wallet has to be opened again after the payee is paid.** The payer's provider then holds the
   settled payment for the payer. The payer has the blocks left on its payment to come online: at the least about the
   provider's floor (reference code: 160 blocks, a little more than one day), more when the payee opened early.
   Past that, the payer's channel is closed on-chain to settle, the rule that holds for every sent payment. The
   provider sends the payer the push for a sent payment that completed while the wallet was closed.
3. **The held amount is locked in the payer's own channel** for up to the hold's blocks. The user sees it and can
   cancel.
4. **One channel only** (§3, 5).

## 5. A payer or payee on other software

The messages and field numbers are the async payments rule's own, not LIJOX's. A payee's provider that serves §1
answers any payer that sends "a payment is waiting" by that rule. A payer's provider that serves §2 holds for its
own wallets only; what the payee's side runs does not matter as long as it answers "send it now" by that rule.
Which other wallets and nodes do this today was not looked up, and none has been tried (§7).

## 6. The checks

Not written in this round. How a provider's serving of §1 and §2 is checked by others, and what follows when it
does not, belongs to the round that does it for every duty.

## 7. What has run

2026-12-10, two providers, wallet to wallet, both directions: a payment held at the payer's provider while the
payee's wallet was closed, then received when it opened; a held payment cancelled by its wallet's user; a payment
to an open payee, received at once. Before that, in the reference code's own tests: a payment held 400 blocks with
432 added is still taken; the listing's refusals; the one branch that holds; the two messages against a stand-in
node.

Not run: payer and payee at ONE provider; a hold that ran its full 432 blocks on a real route; any wallet or node
on other software, as payer or as payee.

Reference code: the provider's adapter 0.152.0 (the hold, the three methods, the console's card); the offers helper
0.4.1 (the static invoice, the two messages); the LiJ wallet, engine v413 and page v1246.

## 8. What this round leaves out

- The standard's text for the two things it rests on (§0, 2 and 3): paying an offer through a provider, and being
  paid by an offer while the wallet is closed, with a new channel opened when there is no room.
- A limit on wake pushes for "a payment is waiting" (DP, 2026-12-09: "We can add it later if it becomes an issue").
- A static invoice that names more than 6 routes: the wallet hands over all of them and the listing is refused.
- The payer's note is not shown on the payee's row for a payment that came this way.
- A fee for holding, and a provider's own price for it.
- The checks (§6).
