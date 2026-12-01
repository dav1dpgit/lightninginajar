// signer.rs
// LiJ's custom LDK signer wrapper.
//
// Replaces direct KeysManager use as the SignerProvider for the channel
// manager. Overrides shutdown / destination script derivation to land at
// BIP84 paths (m/84h/{coin}h/0h/0/n) that any BIP84-default wallet
// (BlueWallet, Sparrow, electrum-personal-server with BIP84 enabled,
// hardware wallet imports) auto-discovers from the seed alone.
//
// Architecture:
//   - LijSignerProvider wraps Arc<KeysManager>.
//   - KeysManager retains its EntropySource and NodeSigner duties
//     (random bytes, node identity, invoice signing) — those are still
//     accessed directly via the Arc<KeysManager> stored on LijNode.
//   - LijSignerProvider implements SignerProvider only. All channel
//     signer factory calls go through LijSignerProvider; the wrapped
//     KeysManager only sees these calls indirectly via LijChannelSigner.
//
// Override surface (settled in v0.2.0 — Plan A cutover):
//   ChannelSigner trait:
//     channel_keys_id() — inner KeysManager's keys_id, with our
//       channel_index encoded in bytes 0..4 (set during
//       generate_channel_keys_id)
//     pubkeys() — delegate to inner. NO override on payment_point.
//     all other methods — delegate to inner InMemorySigner.
//   EcdsaChannelSigner trait:
//     all methods delegate to inner InMemorySigner.
//   SignerProvider trait:
//     generate_channel_keys_id() — allocate channel_index from counter,
//       encode in bytes 0..4 of the inner-generated keys_id.
//     derive_channel_signer() — delegate to inner; wrap result in
//       LijChannelSigner (a thin delegating wrapper plus channel_index
//       metadata).
//     read_chan_signer() — pre-LDK-0.0.113 legacy, panics.
//     get_destination_script() — BIP84 path m/84h/{coin}h/0h/0/{counter}.
//     get_shutdown_scriptpubkey() — BIP84 path m/84h/{coin}h/0h/0/{counter}.
//
// Recovery contracts (v0.2.0+, with OutputSweeper):
//   ALL channel closures (cooperative, force, HTLC-timeout-induced)
//     → swept on-chain to m/84h/{coin}h/0h/0/n
//     → P2WPKH, BlueWallet (and any BIP84-default wallet) auto-discovers
//       the residue from the seed alone, no custom path required.
//
//   Force-close sweep happens via lightning::util::sweep::OutputSweeper
//   (see crate::sweeper). The signer's job is just to mint the correct
//   destination_script (m/84) — OutputSweeper handles tx construction,
//   fee-bumping, and broadcast.
//
// Historical context (pre-v0.2.0, retained for legacy-channel recovery):
//   Before v0.2.0 LiJ overrode pubkeys() to force the payment_point onto
//   a BIP32-derived static_remotekey at m/525h/0/0/0/{channel_index}.
//   That override landed force-close to_remote outputs at predictable
//   BIP32 addresses recoverable via BlueWallet's custom-path import
//   (P2WPKH for STATIC_REMOTE_KEY channels, descriptor-sweep for ANCHORS).
//   That mechanism is replaced by OutputSweeper. Existing pre-v0.2.0
//   channels with on-chain residue at m/525h paths are handled by the
//   deprecated `closed_channel_watcher.rs` fallback, and ultimately by
//   the seed-only recovery flow in Phase 1c.

use std::sync::{Arc, Mutex};

use bitcoin::{
    bip32::{ChildNumber, DerivationPath, Xpriv},
    secp256k1::{PublicKey, Secp256k1, SecretKey},
    Address, Network, ScriptBuf,
};
use lightning::{
    ln::script::ShutdownScript,
    sign::{
        ecdsa::EcdsaChannelSigner,
        ChannelSigner, EntropySource, HTLCDescriptor, InMemorySigner, KeysManager,
        SignerProvider,
    },
};
use lightning::ln::chan_utils::{ChannelPublicKeys, ChannelTransactionParameters, ClosingTransaction, CommitmentTransaction, HolderCommitmentTransaction, HTLCOutputInCommitment};
use lightning::ln::msgs::UnsignedChannelAnnouncement;
use lightning::types::payment::PaymentPreimage;

use crate::{
    error::{LijError, LijResult},
    persisted_counter::PersistedCounter,
};

// ── LijSignerProvider ────────────────────────────────────────────────────────

/// LiJ's wrapping signer provider.
///
/// Holds an Arc<KeysManager> for delegation of operational signer
/// construction, plus the BIP32 xprivs and persistent counter that
/// govern our recovery-aware path scheme.
pub struct LijSignerProvider {
    inner: Arc<KeysManager>,
    /// xpriv at m/84h/{coin}h/0h/0 — children are cooperative-close /
    /// destination scripts.
    shutdown_xpriv: Xpriv,
    /// Persistent counter for shutdown_script and destination_script
    /// allocation. Distinct from per-channel signer indexing
    /// (channel_index is encoded in keys_id and consumed by LDK only).
    counter: Arc<PersistedCounter>,
    /// Bitcoin network for address encoding.
    network: Network,
    /// v397: THE RULE AT THE SIGNATURE of a closing transaction (crate::move_close) — one, shared by every channel
    /// signer this provider makes.
    close_guard: Arc<crate::move_close::CloseGuard>,
    /// v185 SWEEP-DESTINATION MEMO (Session 27). One m/84 destination is
    /// pinned for the lifetime of a pending-sweep epoch and reused across
    /// the OutputSweeper's per-block regenerations, instead of minting a
    /// fresh index every block (the dominant index burner behind the
    /// BlueWallet gap-limit failure). Cleared by the node's background
    /// tick the moment no tracked output can rebroadcast (per-epoch
    /// release rule; docs/session27.md privacy analysis).
    sweep_memo: Mutex<Option<ScriptBuf>>,
}

impl LijSignerProvider {
    /// Next-to-issue allocator index, without advancing (diagnostics +
    /// the frontend's receive-index max-in; Session 23 Option B).
    pub fn peek_index(&self) -> crate::error::LijResult<u32> {
        self.counter.peek()
    }

    /// Raise the shared allocator floor to `n` (Session 23 Option B):
    /// the frontend reserves receive-index territory here so signer
    /// scripts can never collide with shown/used receive addresses.
    /// Routes through the LIVE counter instance by construction.
    pub fn raise_index_floor(&self, n: u32) -> crate::error::LijResult<()> {
        self.counter.raise_floor(n)
    }

    /// v396 (DP 2026-11-27 22:51 "Yes. Do this."): THE ADDRESS COUNTER FOLLOWS THE CHAIN. Raises the counter to one past
    /// the highest receive-branch number at which the wallet's record of the chain (`view`, as a scan just left it)
    /// holds a coin. A wallet restored from an older backup, or from the 12 words alone (the counter starts at 0),
    /// would otherwise hand out — for a close, a new channel, a sweep — an address the chain has already seen; until
    /// now only the on-chain Receive sheet raised the counter, and only when it was opened. Never lowers. Answers the
    /// new value when it raised, `None` when the counter was already there or past it. An address that was shown to
    /// someone and never paid is not on the chain and cannot be known here.
    pub fn raise_index_floor_to_chain(&self, view: &crate::tier2_wallet::Tier2View) -> crate::error::LijResult<Option<u32>> {
        let n = crate::tier2_wallet::next_receive_index(view);
        if n <= self.counter.peek()? {
            return Ok(None);
        }
        self.counter.raise_floor(n)?;
        Ok(Some(n))
    }

    pub fn new(
        inner: Arc<KeysManager>,
        shutdown_xpriv: Xpriv,
        counter: PersistedCounter,
        network: Network,
    ) -> Self {
        let counter = Arc::new(counter);
        let close_guard = Arc::new(crate::move_close::CloseGuard::new(shutdown_xpriv, network, counter.clone()));
        Self {
            inner,
            shutdown_xpriv,
            counter,
            network,
            close_guard,
            sweep_memo: Mutex::new(None),
        }
    }

    /// v397: the rule at the signature of a closing transaction — node.rs puts a move on record there and releases it.
    pub fn close_guard(&self) -> &Arc<crate::move_close::CloseGuard> {
        &self.close_guard
    }

    /// Access the inner KeysManager for EntropySource / NodeSigner duties
    /// that LijNode still routes directly to KeysManager.
    pub fn inner(&self) -> &Arc<KeysManager> {
        &self.inner
    }

    /// Read the current counter value without advancing. Used by health
    /// checks and diagnostics.
    pub fn peek_counter(&self) -> LijResult<u32> {
        self.counter.peek()
    }

    /// v211 (escape kit): PEEK the allocator — no increment, no memo — and
    /// derive the m/84 P2WPKH destination at that index. The offline room is
    /// read-only by constitution, so the escape export must not advance the
    /// persisted counter. If the index is later handed out normally, the
    /// worst case is address reuse, which is safe by design (accounting is
    /// per-outpoint) and stays inside the BIP84 gap window by construction.
    pub fn peek_destination_script(&self) -> LijResult<(u32, ScriptBuf)> {
        let index = self.counter.peek()?;
        let script = self.derive_shutdown_script_at(index)?;
        Ok((index, script))
    }

    /// Read the upward ratchet value without advancing. Should always
    /// equal peek_counter() under normal operation.
    pub fn peek_ratchet(&self) -> LijResult<u32> {
        self.counter.peek_ratchet()
    }

    /// v185: memoized sweep destination. First call in an epoch allocates
    /// ONE index (read_and_increment — same cost as any other handout)
    /// and derives its m/84 P2WPKH script; every later call returns the
    /// same script until clear_sweep_memo(). O(1) at call time.
    pub fn sweep_destination_script(&self) -> LijResult<ScriptBuf> {
        let mut memo = self
            .sweep_memo
            .lock()
            .map_err(|e| LijError::Node(format!("sweep memo mutex poisoned: {e}")))?;
        if let Some(script) = memo.as_ref() {
            return Ok(script.clone());
        }
        let index = self.counter.read_and_increment()?;
        let script = self.derive_shutdown_script_at(index)?;
        log::info!(
            "sweep memo: pinned m/84 index {} for this pending-sweep epoch",
            index
        );
        *memo = Some(script.clone());
        Ok(script)
    }

    /// v185: close the sweep epoch. Called by the node's background tick
    /// when no tracked output is in a rebroadcastable state. The next
    /// epoch allocates fresh — a confirmed destination is never reused.
    pub fn clear_sweep_memo(&self) {
        if let Ok(mut memo) = self.sweep_memo.lock() {
            if memo.take().is_some() {
                log::info!("sweep memo: epoch closed, destination released");
            }
        }
    }

    /// Wallet health check. Verifies counter readability, ratchet
    /// monotonicity, and that BIP32 derivations succeed at the current
    /// counter index. Called before any channel-open operation.
    ///
    /// Returns Ok with diagnostic on success. Returns Err with a
    /// plain-language message on failure — the caller should refuse
    /// the channel-open and surface the message to the user.
    pub fn check_health(&self) -> LijResult<HealthReport> {
        // 1. Counter readable
        let counter = self
            .counter
            .peek()
            .map_err(|e| LijError::Node(format!(
                "Wallet storage check failed (counter unreadable).                  Cannot safely open a channel. Details: {e}"
            )))?;

        // 2. Ratchet readable
        let ratchet = self
            .counter
            .peek_ratchet()
            .map_err(|e| LijError::Node(format!(
                "Wallet storage check failed (ratchet unreadable).                  Cannot safely open a channel. Details: {e}"
            )))?;

        // 3. Counter must be >= ratchet. Guards against regressions.
        if counter < ratchet {
            return Err(LijError::Node(format!(
                "Wallet state regressed (counter={} < ratchet={}).                  Cannot safely open a channel. This usually means storage                  was partially restored or modified. Try restoring from                  backup or contact support.",
                counter, ratchet
            )));
        }

        // 4. Verify shutdown_xpriv derivation at current index succeeds
        let _shutdown_script = self
            .derive_shutdown_script_at(counter)
            .map_err(|e| LijError::Node(format!(
                "Cooperative-close destination derivation failed at index {}.                  Cannot safely open a channel. Details: {e}",
                counter
            )))?;

        Ok(HealthReport {
            counter,
            ratchet,
        })
    }
}

/// Diagnostic snapshot returned by check_health on success.
/// All fields safe to log; none are private key material.
#[derive(Clone, Debug)]
pub struct HealthReport {
    pub counter: u32,
    pub ratchet: u32,
}

impl LijSignerProvider {

    /// Derive the raw public key at m/84h/{coin}h/0h/0/{index} — the
    /// terminus pin's payment_point. Same parent and path as
    /// derive_shutdown_script_at; this returns the key itself where that
    /// returns the P2WPKH script wrapping it.
    fn derive_payment_pubkey_at(&self, index: u32) -> LijResult<PublicKey> {
        let secp = Secp256k1::new();
        let child = self
            .shutdown_xpriv
            .derive_priv(
                &secp,
                &DerivationPath::from(vec![ChildNumber::from_normal_idx(index)
                    .map_err(|e| LijError::Key(format!("Bad child number: {e}")))?]),
            )
            .map_err(|e| LijError::Key(format!("shutdown_xpriv derivation failed: {e}")))?;
        Ok(child.private_key.public_key(&secp))
    }

    /// Derive the on-chain destination script at m/84h/{coin}h/0h/0/{index}.
    /// Returns a P2WPKH ScriptBuf encoded for self.network.
    fn derive_shutdown_script_at(&self, index: u32) -> LijResult<ScriptBuf> {
        let secp = Secp256k1::new();
        let child = self
            .shutdown_xpriv
            .derive_priv(
                &secp,
                &DerivationPath::from(vec![ChildNumber::from_normal_idx(index)
                    .map_err(|e| LijError::Key(format!("Bad child number: {e}")))?]),
            )
            .map_err(|e| LijError::Key(format!("shutdown_xpriv derivation failed: {e}")))?;
        let pubkey = bitcoin::PublicKey::new(child.private_key.public_key(&secp));
        let address = Address::p2wpkh(&bitcoin::CompressedPublicKey(pubkey.inner), self.network);
        Ok(address.script_pubkey())
    }
}

// Encode/decode channel_index in the first 4 bytes of keys_id.
fn encode_channel_index(index: u32, inner_id: [u8; 32]) -> [u8; 32] {
    let mut out = inner_id;
    out[..4].copy_from_slice(&index.to_be_bytes());
    out
}

// ── Terminus v2 marker (Session 23) ─────────────────────────────────────────
//
// The TERMINUS FIX pins a channel's to_remote payment_point to the seed's
// m/84 tree so LSP force-closes pay a plain P2WPKH any BIP84 wallet reads.
// The pin decision is encoded IN the persisted channel_keys_id so that
// signer reconstruction is deterministic across restarts, and so that
// EXISTING (pre-v176) channels are structurally untouchable: no marker,
// no override, byte-identical passthrough behavior. Changing pubkeys
// under a live channel would invalidate its signatures — the marker
// makes that impossible rather than merely avoided.
//
// Layout: bytes 0..4 = channel_index (unchanged since Phase 4);
// bytes 4..8 = magic [0x4C, 0x4A, 0x84, 0x02] ("LJ", m/84, v2). For
// unmarked channels bytes 4..8 come from KeysManager entropy — an
// accidental 4-byte match has probability 2^-32 per channel; with this
// fleet's channel count the risk is negligible, and a false positive
// degrades to a force-close-and-sweep, never fund loss.
const TERMINUS_MARKER: [u8; 4] = [0x4C, 0x4A, 0x84, 0x02];

/// High bit of user_channel_id requests the terminus pin at keys-id
/// generation. Set by our own code only: outbound opens (which propose
/// no-anchors) and inbound accepts (iff the proposed channel_type is
/// non-anchors, read from Event::OpenChannelRequest). Low 32 bits carry
/// the open fee rate; bits 32..96 a nonce — bit 127 is unclaimed.
pub const UCID_TERMINUS_PIN_BIT: u128 = 1u128 << 127;

fn encode_channel_index_v2(index: u32, inner_id: [u8; 32]) -> [u8; 32] {
    let mut out = encode_channel_index(index, inner_id);
    out[4..8].copy_from_slice(&TERMINUS_MARKER);
    out
}

pub fn keys_id_has_terminus_marker(keys_id: [u8; 32]) -> bool {
    keys_id[4..8] == TERMINUS_MARKER
}

fn decode_channel_index(keys_id: [u8; 32]) -> u32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&keys_id[..4]);
    u32::from_be_bytes(buf)
}

impl SignerProvider for LijSignerProvider {
    type EcdsaSigner = LijChannelSigner;
    #[cfg(taproot)]
    type TaprootSigner = LijChannelSigner;

    fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> [u8; 32] {
        // Allocate the next channel index. On counter write failure
        // we cannot return Result here, so we have to choose: panic or
        // burn an index. Panicking surfaces the bug; silent burning
        // would cause address reuse on next attempt. Panic.
        let index = self
            .counter
            .read_and_increment()
            .expect("PersistedCounter write failed during channel keys id generation");
        let inner_id = self.inner.generate_channel_keys_id(inbound, user_channel_id);
        // Terminus v2 (Session 23): callers that guarantee a non-anchors
        // channel request the m/84 payment_point pin via the UCID bit.
        // The marker persists in keys_id, making the pin deterministic
        // across restarts and structurally absent on legacy channels.
        if user_channel_id & UCID_TERMINUS_PIN_BIT != 0 {
            log::info!(
                "[terminus] keys_id generated WITH v2 pin marker (index={index}, inbound={inbound})"
            );
            encode_channel_index_v2(index, inner_id)
        } else {
            encode_channel_index(index, inner_id)
        }
    }

    fn derive_channel_signer(&self, channel_keys_id: [u8; 32]) -> Self::EcdsaSigner {
        // Delegate channel-key derivation entirely to inner KeysManager.
        // The keys_id we received still has our channel_index encoded in
        // bytes 0..4 (placed there by generate_channel_keys_id); inner
        // KeysManager's HKDF doesn't care about the first 4 bytes being
        // any particular value, so we pass through verbatim. Bytes 0..4
        // are now metadata for LiJ's own bookkeeping only.
        let inner_signer = self.inner.derive_channel_signer(channel_keys_id);
        let channel_index = decode_channel_index(channel_keys_id);
        // Terminus v2 (Session 23): marked channels get their
        // payment_point pinned to m/84h/{coin}h/0h/0/{channel_index}.
        // The pin index IS the channel_index — same shared allocator,
        // already persisted in keys_id, so reconstruction here is
        // deterministic on every restart. Unmarked (all pre-v176)
        // channels take the untouched passthrough below.
        if keys_id_has_terminus_marker(channel_keys_id) {
            match self.derive_payment_pubkey_at(channel_index) {
                Ok(pinned_point) => {
                    let secp = Secp256k1::new();
                    let mut pinned = inner_signer.pubkeys(&secp);
                    pinned.payment_point = pinned_point;
                    log::info!(
                        "[terminus] signer derived WITH m/84 pin at index {channel_index}"
                    );
                    return LijChannelSigner::new_pinned(inner_signer, channel_index, pinned).with_close_guard(self.close_guard.clone());
                }
                Err(e) => {
                    // A marked channel whose pin cannot be derived must not
                    // silently fall back to HKDF keys: the channel was
                    // NEGOTIATED with the pinned point, and mismatched
                    // pubkeys would brick it anyway. This derivation is
                    // pure BIP32 from material we hold — failure here is
                    // a bug, not an environment condition. Panic loudly.
                    panic!(
                        "[terminus] pinned payment_point derivation failed at index {channel_index}: {e}"
                    );
                }
            }
        }
        LijChannelSigner::new(inner_signer, channel_index).with_close_guard(self.close_guard.clone())
    }


    fn get_destination_script(&self, _channel_keys_id: [u8; 32]) -> Result<ScriptBuf, ()> {
        let index = self.counter.read_and_increment().map_err(|_| ())?;
        self.derive_shutdown_script_at(index).map_err(|_| ())
    }

    fn get_shutdown_scriptpubkey(&self) -> Result<ShutdownScript, ()> {
        let index = self.counter.read_and_increment().map_err(|_| ())?;
        let script = self.derive_shutdown_script_at(index).map_err(|_| ())?;
        ShutdownScript::try_from(script).map_err(|_| ())
    }
}

// ── LijChannelSigner ─────────────────────────────────────────────────────────

/// Channel signer wrapping LDK's InMemorySigner.
///
/// As of v0.2.0 this is a thin delegating wrapper:
///   - All ChannelSigner / EcdsaChannelSigner methods pass through to inner.
///   - channel_index is retained as observable metadata (bytes 0..4 of the
///     keys_id), useful for diagnostics and the deprecated
///     ClosedChannelWatcher fallback path. It is NOT consumed by any
///     signing logic.
///
/// Historical note (pre-0.2.0): this struct overrode pubkeys() to force the
/// payment_point onto a BIP32-derived static_remotekey at m/525h/0/0/0/{n}.
/// That override was removed when OutputSweeper landed — sweep funds now
/// land at m/84h/0h/0h/0/n via the OutputSweeper's ChangeDestinationSource.
pub struct LijChannelSigner {
    inner: InMemorySigner,
    channel_index: u32,
    /// Terminus v2 (Session 23): Some(...) only for channels whose
    /// keys_id carries the v2 marker — inner pubkeys with payment_point
    /// replaced by the m/84 child at channel_index. pubkeys() returns
    /// this set, so the pinned point flows into open/accept messages,
    /// commitment construction, and the ChannelMonitor's to_remote watch
    /// script (channel.rs clones holder pubkeys from pubkeys(); the
    /// monitor derives counterparty_payment_script from the same set).
    /// None = pre-v176 passthrough, byte-identical to prior behavior.
    pinned_pubkeys: Option<ChannelPublicKeys>,
    /// v397: the rule at the signature of a closing transaction. Every signer the provider makes carries it; a
    /// signer built without one (tests of other things) signs as the inner signer does.
    close_guard: Option<Arc<crate::move_close::CloseGuard>>,
}

impl LijChannelSigner {
    pub fn with_close_guard(mut self, guard: Arc<crate::move_close::CloseGuard>) -> Self {
        self.close_guard = Some(guard);
        self
    }

    pub fn new(inner: InMemorySigner, channel_index: u32) -> Self {
        Self {
            inner,
            channel_index,
            pinned_pubkeys: None,
            close_guard: None,
        }
    }

    /// Terminus v2 constructor: signer for a marked channel, with the
    /// payment_point pinned to the seed's m/84 tree.
    pub fn new_pinned(
        inner: InMemorySigner,
        channel_index: u32,
        pinned: ChannelPublicKeys,
    ) -> Self {
        Self {
            inner,
            channel_index,
            pinned_pubkeys: Some(pinned),
            close_guard: None,
        }
    }

    pub fn channel_index(&self) -> u32 {
        self.channel_index
    }
}

impl ChannelSigner for LijChannelSigner {
    fn get_per_commitment_point(
        &self,
        idx: u64,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<PublicKey, ()> {
        self.inner.get_per_commitment_point(idx, secp_ctx)
    }

    fn release_commitment_secret(&self, idx: u64) -> Result<[u8; 32], ()> {
        self.inner.release_commitment_secret(idx)
    }

    fn validate_holder_commitment(
        &self,
        holder_tx: &HolderCommitmentTransaction,
        outbound_htlc_preimages: Vec<PaymentPreimage>,
    ) -> Result<(), ()> {
        self.inner
            .validate_holder_commitment(holder_tx, outbound_htlc_preimages)
    }

    fn validate_counterparty_revocation(&self, idx: u64, secret: &SecretKey) -> Result<(), ()> {
        self.inner.validate_counterparty_revocation(idx, secret)
    }

    fn pubkeys(&self, secp_ctx: &Secp256k1<bitcoin::secp256k1::All>) -> ChannelPublicKeys {
        // Terminus v2 (Session 23): marked channels return the pinned set
        // (payment_point = m/84 child at channel_index) — LSP force-closes
        // then pay the seed's standard tree directly. Unmarked channels
        // delegate verbatim to inner. The payment KEY is never used in
        // channel-operation signing (commitments/HTLCs/justice) — only in the
        // descriptor-spend path, which the node keeps pinned outputs away from
        // (they are already spendable by any BIP84 wallet).
        // 0.2.6: pubkeys are handed out by value with a secp context.
        match &self.pinned_pubkeys {
            Some(pinned) => pinned.clone(),
            None => self.inner.pubkeys(secp_ctx),
        }
    }

    fn new_funding_pubkey(
        &self,
        splice_parent_funding_txid: bitcoin::Txid,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> PublicKey {
        // 0.2: splicing derives a fresh funding key per splice — delegated.
        self.inner.new_funding_pubkey(splice_parent_funding_txid, secp_ctx)
    }

    fn channel_keys_id(&self) -> [u8; 32] {
        // Inner stores the keys_id we passed during derive_channel_signer.
        // That keys_id has our channel_index encoded in bytes 0..4 already,
        // so a passthrough delegation is correct.
        self.inner.channel_keys_id()
    }
}

// 0.2.6: every signing method receives the channel parameters explicitly
// (provide_channel_parameters is gone). Every method delegates verbatim.
impl EcdsaChannelSigner for LijChannelSigner {
    fn sign_counterparty_commitment(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        commitment_tx: &CommitmentTransaction,
        inbound_htlc_preimages: Vec<PaymentPreimage>,
        outbound_htlc_preimages: Vec<PaymentPreimage>,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<(bitcoin::secp256k1::ecdsa::Signature, Vec<bitcoin::secp256k1::ecdsa::Signature>), ()> {
        self.inner.sign_counterparty_commitment(
            channel_parameters,
            commitment_tx,
            inbound_htlc_preimages,
            outbound_htlc_preimages,
            secp_ctx,
        )
    }

    fn sign_holder_commitment(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        commitment_tx: &HolderCommitmentTransaction,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        self.inner.sign_holder_commitment(channel_parameters, commitment_tx, secp_ctx)
    }

    #[cfg(any(test, feature = "escape_kit"))]
    fn unsafe_sign_holder_commitment(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        commitment_tx: &HolderCommitmentTransaction,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        self.inner.unsafe_sign_holder_commitment(channel_parameters, commitment_tx, secp_ctx)
    }

    fn sign_justice_revoked_output(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        justice_tx: &bitcoin::Transaction,
        input: usize,
        amount: u64,
        per_commitment_key: &SecretKey,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        self.inner.sign_justice_revoked_output(
            channel_parameters, justice_tx, input, amount, per_commitment_key, secp_ctx,
        )
    }

    fn sign_justice_revoked_htlc(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        justice_tx: &bitcoin::Transaction,
        input: usize,
        amount: u64,
        per_commitment_key: &SecretKey,
        htlc: &HTLCOutputInCommitment,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        self.inner.sign_justice_revoked_htlc(
            channel_parameters, justice_tx, input, amount, per_commitment_key, htlc, secp_ctx,
        )
    }

    fn sign_holder_htlc_transaction(
        &self,
        htlc_tx: &bitcoin::Transaction,
        input: usize,
        htlc_descriptor: &HTLCDescriptor,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        self.inner
            .sign_holder_htlc_transaction(htlc_tx, input, htlc_descriptor, secp_ctx)
    }

    fn sign_counterparty_htlc_transaction(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        htlc_tx: &bitcoin::Transaction,
        input: usize,
        amount: u64,
        per_commitment_point: &PublicKey,
        htlc: &HTLCOutputInCommitment,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        self.inner.sign_counterparty_htlc_transaction(
            channel_parameters, htlc_tx, input, amount, per_commitment_point, htlc, secp_ctx,
        )
    }

    fn sign_closing_transaction(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        closing_tx: &ClosingTransaction,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        // v397 — THE RULE AT THE SIGNATURE (crate::move_close): the wallet's output pays an address of the 12 words, or
        // the new channel of a move on record — that one noted at first sight and signed only once released. No
        // signature is an answer the library takes: it waits, and after two of its timer ticks closes by force.
        if let Some(guard) = self.close_guard.as_ref() {
            let built = closing_tx.trust().built_transaction();
            let script = closing_tx.to_holder_script();
            let value = closing_tx.to_holder_value_sat();
            let vout = built.output.iter().position(|o| o.script_pubkey.as_script() == script && o.value.to_sat() == value).map(|i| i as u32);
            let txid = built.compute_txid();
            match guard.judge(script, value, txid, vout) {
                crate::move_close::Verdict::Sign => {}
                crate::move_close::Verdict::Hold(why) => {
                    log::info!("[close-rule] closing transaction {txid} NOT SIGNED NOW — {why} ({value} sats to the wallet's output)");
                    return Err(());
                }
                crate::move_close::Verdict::Refuse(why) => {
                    log::warn!("[close-rule] closing transaction {txid} REFUSED — {why} ({value} sats to a script of {} bytes)", script.len());
                    return Err(());
                }
            }
        }
        self.inner.sign_closing_transaction(channel_parameters, closing_tx, secp_ctx)
    }

    fn sign_holder_keyed_anchor_input(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        anchor_tx: &bitcoin::Transaction,
        input: usize,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        self.inner.sign_holder_keyed_anchor_input(channel_parameters, anchor_tx, input, secp_ctx)
    }

    fn sign_channel_announcement_with_funding_key(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        msg: &UnsignedChannelAnnouncement,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> Result<bitcoin::secp256k1::ecdsa::Signature, ()> {
        self.inner
            .sign_channel_announcement_with_funding_key(channel_parameters, msg, secp_ctx)
    }

    fn sign_splice_shared_input(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        tx: &bitcoin::Transaction,
        input_index: usize,
        secp_ctx: &Secp256k1<bitcoin::secp256k1::All>,
    ) -> bitcoin::secp256k1::ecdsa::Signature {
        self.inner.sign_splice_shared_input(channel_parameters, tx, input_index, secp_ctx)
    }
}

// (0.1+: channel signers are re-derived from channel_keys_id and never serialised — the
// Writeable impl and the WriteableEcdsaChannelSigner marker are gone.)

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    use crate::storage::native_storage::MemoryStorage;

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn channel_index_round_trip() {
        let inner = [0xabu8; 32];
        let encoded = encode_channel_index(42, inner);
        assert_eq!(decode_channel_index(encoded), 42);
        // Bytes 4..32 preserved
        for i in 4..32 {
            assert_eq!(encoded[i], inner[i]);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn channel_index_zero_decodes_correctly() {
        let inner = [0u8; 32];
        let encoded = encode_channel_index(0, inner);
        assert_eq!(decode_channel_index(encoded), 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn channel_index_max_decodes_correctly() {
        let inner = [0xffu8; 32];
        let encoded = encode_channel_index(u32::MAX, inner);
        assert_eq!(decode_channel_index(encoded), u32::MAX);
    }

    // v395 (DP 2026-11-26 13:50 "Agreed on 1, 2 & 3" — the restore test asked for before the release): THE CLOSING ADDRESS
    // CHOSEN AT THE CLOSE IS FOUND BY A RESTORE FROM THE 12 WORDS. From v395 no address is fixed at a channel's
    // opening; LDK asks this signer when a cooperative close begins. What it hands out then is the next address of
    // the words on the same counter as before — so a wallet restored from the words alone derives it at the same
    // number, inside the receive branch its scan covers.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn v395_a_close_takes_the_next_address_of_the_words_and_a_restore_derives_it() {
        use bip39::Mnemonic;
        use crate::key::RootKey;
        use lightning::sign::SignerProvider as _;

        let mnemonic: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
            .parse()
            .unwrap();
        let make = |storage: Arc<MemoryStorage>| {
            let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
            let seed = root.lightning_node_key().unwrap().private_key.secret_bytes();
            let inner = Arc::new(KeysManager::new(&seed, 0, 0, false));
            let counter = PersistedCounter::new(storage).unwrap();
            LijSignerProvider::new(inner, root.shutdown_xpriv().unwrap(), counter, Network::Bitcoin)
        };
        // the phone: addresses were handed out before (earlier channels, sweeps) — the counter stands at 37
        let phone = make(Arc::new(MemoryStorage::new()));
        for _ in 0..37 { let _ = phone.get_destination_script([0u8; 32]).unwrap(); }
        // a cooperative close begins: the signer is asked NOW
        let at_the_close = phone.get_shutdown_scriptpubkey().unwrap().into_inner();
        assert_eq!(at_the_close, phone.derive_shutdown_script_at(37).unwrap(), "the close pays the next address of the same counter");
        let the_one_after = phone.get_shutdown_scriptpubkey().unwrap().into_inner();
        assert_eq!(the_one_after, phone.derive_shutdown_script_at(38).unwrap(), "the counter moved on: no address is handed out twice");
        assert_ne!(at_the_close, the_one_after);
        // a restore from the 12 words alone: a new store, nothing counted yet
        let restored = make(Arc::new(MemoryStorage::new()));
        assert_eq!(restored.derive_shutdown_script_at(37).unwrap(), at_the_close, "the same words derive the same address at the same number");
        // … and that number is inside the receive branch the restored wallet's widest scan covers
        assert!(37 < crate::tier2::branch_width(crate::tier2::CHAIN_RECEIVE, 2500), "inside the 2,500 addresses of the words a deep scan watches");
        assert_eq!(Address::from_script(&at_the_close, Network::Bitcoin).unwrap().to_string().starts_with("bc1q"), true, "an ordinary address of the words (m/84)");
    }

    /// v397 (way 2 of a change of provider, crate::move_close — THE RULE AT THE SIGNATURE, at the wallet's own channel
    /// signer): a closing transaction is signed when the wallet's output pays an address of the 12 words; one that pays
    /// any other script is not; the closing transaction of a move on record — paying the new channel's funding script,
    /// the amount to the sat — is noted at first sight, not signed until released, and no other transaction is signed
    /// for that script.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn v397_the_wallets_channel_signer_keeps_the_rule_at_the_closing_signature() {
        use bip39::Mnemonic;
        use bitcoin::hashes::Hash;
        use crate::key::RootKey;
        use lightning::ln::chan_utils::CounterpartyChannelTransactionParameters;
        use lightning::sign::{ChannelSigner as _, SignerProvider as _};
        use lightning::sign::ecdsa::EcdsaChannelSigner as _;

        let mnemonic: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let seed = root.lightning_node_key().unwrap().private_key.secret_bytes();
        let provider = LijSignerProvider::new(Arc::new(KeysManager::new(&seed, 0, 0, false)), root.shutdown_xpriv().unwrap(), PersistedCounter::new(Arc::new(MemoryStorage::new())).unwrap(), Network::Bitcoin);
        let secp = Secp256k1::new();
        let signer = provider.derive_channel_signer(provider.generate_channel_keys_id(true, 0));
        // the other side of the channel: any keys will do — the wallet's signature does not depend on them being real
        let other = KeysManager::new(&[9u8; 32], 0, 0, false);
        let other_signer = other.derive_channel_signer(other.generate_channel_keys_id(false, 0));
        let funding = lightning::chain::transaction::OutPoint { txid: bitcoin::Txid::from_byte_array([5u8; 32]), index: 0 };
        let params = ChannelTransactionParameters {
            holder_pubkeys: signer.pubkeys(&secp),
            holder_selected_contest_delay: 144,
            is_outbound_from_holder: false,
            counterparty_parameters: Some(CounterpartyChannelTransactionParameters { pubkeys: other_signer.pubkeys(&secp), selected_contest_delay: 144 }),
            funding_outpoint: Some(funding),
            splice_parent_funding_txid: None,
            channel_type_features: lightning::types::features::ChannelTypeFeatures::only_static_remote_key(),
            channel_value_satoshis: 100_000,
        };
        let theirs = bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([3u8; 20]));
        let close_to = |script: ScriptBuf, sats: u64| ClosingTransaction::new(sats, 100_000 - sats - 500, script, theirs.clone(), funding.into_bitcoin_outpoint());
        // an ordinary close: the address the signer hands out when the close begins
        let own = provider.get_shutdown_scriptpubkey().unwrap().into_inner();
        assert!(signer.sign_closing_transaction(&params, &close_to(own.clone(), 40_000), &secp).is_ok(), "an address of the 12 words: signed");
        // a script that is not the wallet's: never
        let new_channel = bitcoin::ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([7u8; 32]));
        assert!(signer.sign_closing_transaction(&params, &close_to(new_channel.clone(), 40_000), &secp).is_err(), "a script of somebody else's: not signed");
        // a move on record: that script is the new channel's funding script, for 40,000 sats
        let guard = provider.close_guard().clone();
        guard.set_move(new_channel.clone(), 40_000, None, false);
        let the_one = close_to(new_channel.clone(), 40_000);
        assert!(signer.sign_closing_transaction(&params, &close_to(new_channel.clone(), 39_999), &secp).is_err(), "one sat short: not signed");
        assert!(signer.sign_closing_transaction(&params, &the_one, &secp).is_err(), "first sight: noted, not signed");
        let noted = guard.snapshot().unwrap().promised.expect("the transaction is noted");
        assert_eq!(noted.0, the_one.trust().built_transaction().compute_txid());
        assert_eq!(the_one.trust().built_transaction().output[noted.1 as usize].script_pubkey, new_channel, "the noted output is the one that pays the new channel");
        assert_eq!(the_one.trust().built_transaction().output[noted.1 as usize].value.to_sat(), 40_000);
        assert!(signer.sign_closing_transaction(&params, &the_one, &secp).is_err(), "asked again before the release: still not signed");
        // the same script and amount in another transaction (the other side's output differs by a fee): never
        let another = ClosingTransaction::new(40_000, 100_000 - 40_000 - 900, new_channel.clone(), theirs.clone(), funding.into_bitcoin_outpoint());
        assert_ne!(another.trust().built_transaction().compute_txid(), noted.0);
        assert!(signer.sign_closing_transaction(&params, &another, &secp).is_err(), "not the transaction first seen: not signed");
        assert!(guard.release());
        assert!(signer.sign_closing_transaction(&params, &the_one, &secp).is_ok(), "released: the noted transaction is signed");
        assert!(signer.sign_closing_transaction(&params, &another, &secp).is_err(), "released, but not for any other transaction");
        // a second signer of the same wallet (another channel) shares the rule
        let signer2 = provider.derive_channel_signer(provider.generate_channel_keys_id(true, 1));
        assert!(signer2.sign_closing_transaction(&params, &another, &secp).is_err());
        assert!(signer2.sign_closing_transaction(&params, &close_to(own, 12_345), &secp).is_ok(), "an ordinary close on another channel meanwhile: signed");
        // the move over
        guard.clear_move();
        assert!(signer.sign_closing_transaction(&params, &the_one, &secp).is_err(), "after the move the script is a foreign script again");
    }

    /// v396 (DP 2026-11-27 22:51 "Yes. Do this." — round 2 §8 item 3: "a restore from an older backup followed by a
    /// cooperative close reuses no address"): after a scan, the counter stands past every receive-branch number the
    /// chain has shown, so the address of the next close is a new one — from an older backup and from the 12 words alone.
    #[test]
    fn v396_after_a_restore_the_counter_follows_the_chain_and_a_close_reuses_no_address() {
        use bip39::Mnemonic;
        use crate::key::RootKey;
        use crate::tier2_wallet::{OnchainUtxo, Tier2View};
        use lightning::sign::SignerProvider as _;

        let mnemonic: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
            .parse()
            .unwrap();
        let make = |storage: Arc<MemoryStorage>| {
            let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
            let seed = root.lightning_node_key().unwrap().private_key.secret_bytes();
            let inner = Arc::new(KeysManager::new(&seed, 0, 0, false));
            let counter = PersistedCounter::new(storage).unwrap();
            LijSignerProvider::new(inner, root.shutdown_xpriv().unwrap(), counter, Network::Bitcoin)
        };
        let coin = |chain: u32, index: u32, spent: Option<u32>| -> OnchainUtxo {
            serde_json::from_value(serde_json::json!({
                "chain": chain, "index": index, "txid": format!("{:064x}", (chain as u64) * 100_000 + index as u64), "vout": 0,
                "value_sats": 10_000, "height": 900_000, "spent_height": spent
            })).unwrap()
        };
        // what a scan found: coins on the receive branch up to number 40 (the highest one already spent), and one on
        // the change branch at 90, which is another branch and must not count
        let mut view = Tier2View::default();
        view.utxos = vec![coin(crate::tier2::CHAIN_RECEIVE, 3, None), coin(crate::tier2::CHAIN_RECEIVE, 40, Some(900_100)), coin(crate::tier2::CHAIN_CHANGE, 90, None)];
        assert_eq!(crate::tier2_wallet::next_receive_index(&view), 41);

        // (1) AN OLDER BACKUP: its counter stands at 5; the chain has since shown coins up to 40
        let restored = make(Arc::new(MemoryStorage::new()));
        for _ in 0..5 { restored.get_destination_script([0u8; 32]).unwrap(); }
        assert_eq!(restored.peek_counter().unwrap(), 5);
        // without the repair the next close would be given number 5 — an address the chain has seen coins beyond
        assert_eq!(restored.raise_index_floor_to_chain(&view).unwrap(), Some(41), "the counter is raised to one past the chain's highest");
        let close = restored.get_shutdown_scriptpubkey().unwrap();
        assert_eq!(close.into_inner(), restored.derive_shutdown_script_at(41).unwrap(), "the close takes number 41");
        for used in 0..=40u32 {
            assert_ne!(restored.derive_shutdown_script_at(41).unwrap(), restored.derive_shutdown_script_at(used).unwrap(), "number {used} is not given again");
        }
        assert_eq!(restored.peek_counter().unwrap(), 42);
        assert_eq!(restored.peek_ratchet().unwrap(), 42, "the ratchet moved with it (a restart does not refuse the counter)");

        // (2) THE 12 WORDS ALONE: the counter starts at 0
        let words_only = make(Arc::new(MemoryStorage::new()));
        assert_eq!(words_only.peek_counter().unwrap(), 0);
        assert_eq!(words_only.raise_index_floor_to_chain(&view).unwrap(), Some(41));
        assert_eq!(words_only.get_shutdown_scriptpubkey().unwrap().into_inner(), words_only.derive_shutdown_script_at(41).unwrap());

        // (3) NEVER LOWERED: a counter already past the chain stays; nothing is burned
        let ahead = make(Arc::new(MemoryStorage::new()));
        for _ in 0..50 { ahead.get_destination_script([0u8; 32]).unwrap(); }
        assert_eq!(ahead.raise_index_floor_to_chain(&view).unwrap(), None);
        assert_eq!(ahead.peek_counter().unwrap(), 50);
        // exactly at the chain's next number: nothing to do either
        let level = make(Arc::new(MemoryStorage::new()));
        for _ in 0..41 { level.get_destination_script([0u8; 32]).unwrap(); }
        assert_eq!(level.raise_index_floor_to_chain(&view).unwrap(), None);

        // (4) A RECORD WITH NO COIN ON THE RECEIVE BRANCH: nothing is raised
        let empty = make(Arc::new(MemoryStorage::new()));
        let mut only_change = Tier2View::default();
        only_change.utxos = vec![coin(crate::tier2::CHAIN_CHANGE, 90, None)];
        assert_eq!(empty.raise_index_floor_to_chain(&Tier2View::default()).unwrap(), None);
        assert_eq!(empty.raise_index_floor_to_chain(&only_change).unwrap(), None);
        assert_eq!(empty.peek_counter().unwrap(), 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn shutdown_script_at_index_0_matches_pinned() {
        use bip39::Mnemonic;
        use crate::key::RootKey;

        let mnemonic: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
            .parse()
            .unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let storage = Arc::new(MemoryStorage::new());

        let seed = root.lightning_node_key().unwrap().private_key.secret_bytes();
        let inner = Arc::new(KeysManager::new(&seed, 0, 0, false));
        let counter = PersistedCounter::new(storage).unwrap();

        let provider = LijSignerProvider::new(
            inner,
            root.shutdown_xpriv().unwrap(),
            counter,
            Network::Bitcoin,
        );

        let script = provider.derive_shutdown_script_at(0).unwrap();
        // Convert script back to an address and compare to pinned
        let address = Address::from_script(&script, Network::Bitcoin).unwrap();
        assert_eq!(
            address.to_string(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            "shutdown script at index 0 must match BlueWallet's m/84'/0'/0'/0/0"
        );
    }
}
