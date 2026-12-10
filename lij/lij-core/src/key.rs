// key.rs
// Handles BIP39 mnemonic generation, seed derivation, and child key paths.
// The mnemonic is the single backup item — it restores both identity and funds.
// Private keys never leave this module in plaintext; only public keys are exported.
//
// Derivation paths in use:
//   m/525h                 — portable identity (KV backup blob keying)
//   m/84h/{coin}h/0h/0/n   — BIP84 shutdown destination + OutputSweeper sweeps, counter n
//
// Recovery story:
//   ALL channel closure residue (cooperative, force, HTLC-timeout) lands at
//   m/84h/{coin}h/0h/0/n — a standard path, but third-party wallets find
//   it from seed alone ONLY with gap limit >=500: real usage spreads
//   indices past default gaps (S25 finding; LiJ itself derives from the
//   persisted counter, no scan). Force-close residue is built and broadcast
//   automatically by lightning::util::sweep::OutputSweeper (see
//   crate::sweeper). Seed-only recovery for offline-wallet scenarios goes
//   through the LSP registry (Phase 1c).
//
// Legacy paths (pre-v0.2.0, retained for reading historical channel state
// off chain via the deprecated closed_channel_watcher):
//   m/525h/0/0/0/n         — static_remotekey for force-close to_remote of
//                            pre-v0.2.0 channels. This derivation function
//                            (`static_remotekey_xpriv`) was removed in
//                            v0.2.0 when Plan A landed — KeysManager's
//                            HKDF-default static_remote_key is now used,
//                            and OutputSweeper handles the sweep to m/84.
//                            Manual recovery of any leftover m/525 residue
//                            uses the procedure documented in RECOVERY.md.

use bip39::Mnemonic;
use bitcoin::{
    bip32::{DerivationPath, ExtendedPrivKey, ExtendedPubKey},
    secp256k1::Secp256k1,
    Network,
};
use rand::RngCore;

use crate::error::{LijError, LijResult};

/// The root key material derived from the user's mnemonic.
/// Holds the master extended private key; all Lightning and on-chain keys derive from it.
#[derive(Clone)]
pub struct RootKey {
    master_xprv: ExtendedPrivKey,
    pub master_xpub: ExtendedPubKey,
    pub network: Network,
    /// v404: has this wallet moved to its backup key (see backup_is_moved). Shared by every clone.
    backup_moved: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl RootKey {
    /// Generate a fresh 12-word BIP39 mnemonic and derive root key.
    /// Called once at wallet creation — user must back up the mnemonic immediately.
    pub fn generate(network: Network) -> LijResult<(Self, Mnemonic)> {
        let mut entropy = [0u8; 16]; // 16 bytes = 128 bits = 12 words
        rand::thread_rng().fill_bytes(&mut entropy);

        let mnemonic = Mnemonic::from_entropy(&entropy)
            .map_err(|e| LijError::Key(format!("Mnemonic generation failed: {e}")))?;

        let root = Self::from_mnemonic(&mnemonic, network)?;
        Ok((root, mnemonic))
    }

    /// Restore root key from an existing BIP39 mnemonic (wallet recovery flow).
    pub fn from_mnemonic(mnemonic: &Mnemonic, network: Network) -> LijResult<Self> {
        let seed = mnemonic.to_seed(""); // no passphrase — keep backup simple
        let secp = Secp256k1::new();

        let master_xprv = ExtendedPrivKey::new_master(network, &seed)
            .map_err(|e| LijError::Key(format!("Master key derivation failed: {e}")))?;

        let master_xpub = ExtendedPubKey::from_priv(&secp, &master_xprv);

        Ok(Self {
            master_xprv,
            master_xpub,
            network,
            backup_moved: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Derive the key at m/525h. ITS PRIVATE HALF IS THE SEED THE LIGHTNING LIBRARY IS GIVEN (node.rs, lij-wasm:
    /// `KeysManager::new(&seed, …)`), so every Lightning key of the wallet comes from it. It is not the node id
    /// (the library makes that from the seed). Until v403 its public half also named and signed for the wallet's
    /// cloud copy; from v404 that is the backup key's work (backup_key) and this key signs for the copy only until
    /// the wallet has moved.
    ///
    /// Was previously m/535h (Mutiny-compatible). Migrated to m/525h —
    /// LiJ's own purpose-level namespace — when Mutiny was deemed
    /// non-existent. No wallets in the wild required migration.
    /// v275 (Black Start): the BIP32 master private key bytes — the HKDF input of the kit key.
    /// Recomputable by the /recover page as the left half of HMAC-SHA512("Bitcoin seed", seed).
    pub fn root_secret_bytes(&self) -> [u8; 32] {
        self.master_xprv.private_key.secret_bytes()
    }

    /// v275 (Black Start): any child of the master key (the NIP-06 identity lives at m/44'/1237'/0'/0/0).
    pub fn derive_priv(&self, path: &DerivationPath) -> LijResult<ExtendedPrivKey> {
        let secp = Secp256k1::new();
        self.master_xprv
            .derive_priv(&secp, path)
            .map_err(|e| LijError::Key(format!("Key derivation failed: {e}")))
    }

    pub fn lightning_node_key(&self) -> LijResult<ExtendedPrivKey> {
        let secp = Secp256k1::new();
        let path: DerivationPath = "m/525h"
            .parse()
            .map_err(|e| LijError::Key(format!("Path parse error: {e}")))?;

        self.master_xprv
            .derive_priv(&secp, &path)
            .map_err(|e| LijError::Key(format!("Key derivation failed: {e}")))
    }

    /// Derive the on-chain wallet account-level xpriv at m/84h/{coin}h/0h.
    ///
    /// Currently unused — kept for potential future BDK integration. The
    /// per-channel cooperative-close and LDK-sweep destinations use
    /// `shutdown_xpriv()` (chain-level path) rather than this account-level
    /// path, because the destinations are derived per-index by the signer.
    ///
    /// Cleanup candidate: revisit when BDK integration is scoped (Phase 12+).
    pub fn onchain_key(&self) -> LijResult<ExtendedPrivKey> {
        let secp = Secp256k1::new();
        let coin = match self.network {
            Network::Bitcoin => "0h",
            _ => "1h", // testnet/signet/regtest all use coin type 1
        };
        let path: DerivationPath = format!("m/84h/{coin}/0h")
            .parse()
            .map_err(|e| LijError::Key(format!("Path parse error: {e}")))?;

        self.master_xprv
            .derive_priv(&secp, &path)
            .map_err(|e| LijError::Key(format!("Key derivation failed: {e}")))
    }

    /// Derive the BIP84 receive-chain xpriv at m/84h/{coin}h/0h/0.
    ///
    /// Children of this xpriv (n=0,1,2,...) are P2WPKH-spendable destinations
    /// for cooperative closes and LDK-managed on-chain sweeps. Used by
    /// `LijSignerProvider::get_shutdown_scriptpubkey()` and
    /// `get_destination_script()` to produce per-channel destinations.
    ///
    /// Recovery: a third-party wallet importing the seed finds UTXOs at
    /// children of this xpriv ONLY within its gap limit — defaults (~20)
    /// miss real usage (S25 finding); raise to >=500. LiJ needs no scan.
    pub fn shutdown_xpriv(&self) -> LijResult<ExtendedPrivKey> {
        let secp = Secp256k1::new();
        let coin = match self.network {
            Network::Bitcoin => "0h",
            _ => "1h",
        };
        let path: DerivationPath = format!("m/84h/{coin}/0h/0")
            .parse()
            .map_err(|e| LijError::Key(format!("Path parse error: {e}")))?;

        self.master_xprv
            .derive_priv(&secp, &path)
            .map_err(|e| LijError::Key(format!("Key derivation failed: {e}")))
    }

    /// Derive the persistence encryption key from the master xpriv.
    /// Used to wrap ChannelMonitor / ChannelManager blobs at rest.
    /// Domain-separated from any other key use via HKDF salt+info.
    pub fn encryption_key(&self) -> [u8; 32] {
        crate::persist::derive_encryption_key(&self.master_xprv.private_key.secret_bytes())
    }

    /// v229 (S43, DP): LNURLp static-address preimages are DERIVED, not
    /// stored — HKDF-SHA256 over the master secret with a dedicated salt and
    /// the index as info. Nothing to back up: a wallet restored from its 12
    /// words recomputes every preimage it ever registered. Domain-separated
    /// from the persistence key (different salt and info) and from every
    /// BIP32 path; one-way, so a revealed preimage says nothing about the
    /// master secret or any other index.
    pub fn lnurlp_preimage(&self, index: u32) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(
            Some(b"LiJ-LNURLp-preimage-v1"),
            &self.master_xprv.private_key.secret_bytes(),
        );
        let mut out = [0u8; 32];
        hk.expand(&index.to_be_bytes(), &mut out)
            .expect("32 bytes is well within HKDF-SHA256's output limit");
        out
    }

    /// S71 (Subscriptions, a LiJ wallet user who sells): the preimage of a SELLING hash — the hashes the seller's phone
    /// registers with its provider for its subscribers' invoices. Derived like the LNURLp pool's, under its OWN salt, so
    /// the address path's claim (which takes any payment on a pool hash) never finds one: a payment on a selling hash
    /// is taken only by the path that first checks its subscription tag (format §13), and a restored wallet that has
    /// not rebuilt its seller records lets such a payment go back to the payer.
    pub fn subs_seller_preimage(&self, index: u32) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Subs-seller-preimage-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut out = [0u8; 32];
        hk.expand(&index.to_be_bytes(), &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
        out
    }

    /// v280 (S49, DP GO — Push Key): the preimage a Push Key carries is DERIVED like the LNURLp
    /// pool's (HKDF-SHA256 over the master secret, the index as info) under its OWN salt, so a push
    /// index and an LNURLp index can never collide and a revealed Push Key says nothing about any
    /// other key. Derived, never stored (the v229 law): "Copy link" later re-derives it from the
    /// record's index; a wallet restored from its words can re-derive every push it ever made.
    pub fn push_preimage(&self, index: u32) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(
            Some(b"LiJ-Push-preimage-v1"),
            &self.master_xprv.private_key.secret_bytes(),
        );
        let mut out = [0u8; 32];
        hk.expand(&index.to_be_bytes(), &mut out)
            .expect("32 bytes is well within HKDF-SHA256's output limit");
        out
    }

    /// v409 (S76 Wed 2026-12-09, BOLT 12 Step 2a — docs/design/bolt12/step2a-r3.md 5.2, 5.4): THE PAYMENT SECRET OF ONE
    /// ENTRY of the stock this wallet hands its provider's offers helper — a payment hash with a ready-made hidden
    /// payment route, on which the helper issues an invoice while the wallet is closed. Derived like the LNURLp pool's
    /// (HKDF-SHA256 over the master secret, the entry's number as info) under its OWN salt. Never stored and never
    /// sent: the helper holds the hash only. The entry's number travels in the route's own data and comes back with
    /// the payment (offers_recv.rs `entry_tag`), so a wallet restored from its words takes the payment with nothing
    /// else kept. A number is never used twice (offers_recv.rs `next_index`).
    pub fn offer_preimage(&self, index: u64) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Offer-preimage-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut out = [0u8; 32];
        hk.expand(&index.to_be_bytes(), &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
        out
    }
    /// v409: a private key derived for this wallet's offer — `what` 0 is THE OFFER'S SIGNING KEY (it signs the
    /// invoices issued for the offer and nothing else; it is no node's key, and it is handed to the provider's offers
    /// helper — step2a-r1.md section 4 on what that trusts the provider with), `what` 1 + r is the secret the r-th
    /// route for the ask is built from (so the same inputs give the same offer text). `number` is the offer's number
    /// (0 for a wallet's first). HKDF-SHA256 under its own salt; the info is number ‖ what ‖ a try counter, the
    /// counter raised only if 32 bytes were ever not a valid key.
    pub fn offer_key(&self, number: u32, what: u32) -> bitcoin::secp256k1::SecretKey {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Offer-key-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut tries = 0u32;
        loop {
            let mut info = Vec::with_capacity(12);
            info.extend_from_slice(&number.to_be_bytes()); info.extend_from_slice(&what.to_be_bytes()); info.extend_from_slice(&tries.to_be_bytes());
            let mut out = [0u8; 32];
            hk.expand(&info, &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
            if let Ok(k) = bitcoin::secp256k1::SecretKey::from_slice(&out) { return k; }
            tries += 1;
        }
    }
    /// v361 (S66 Mon 2026-11-02, DP 23:12 "Go on Phase 1" — Lightning pays on-chain, design v0.6 §10): THE PAYMENT SECRET
    /// of an on-chain pay — the 32 bytes whose SHA-256 is H, the hash payment B is locked to and the hand-over address is
    /// built from. DERIVED like the LNURLp and push preimages (HKDF-SHA256 over the master secret, the index as info)
    /// under its OWN salt, so it can collide with neither and a published secret says nothing about any other. Never
    /// stored: a wallet restored from its words re-derives every secret by the record's index.
    pub fn onchain_pay_secret(&self, index: u32) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(
            Some(b"LiJ-OnchainPay-preimage-v1"),
            &self.master_xprv.private_key.secret_bytes(),
        );
        let mut out = [0u8; 32];
        hk.expand(&index.to_be_bytes(), &mut out)
            .expect("32 bytes is well within HKDF-SHA256's output limit");
        out
    }

    /// v361: THE RELEASE KEY of an on-chain pay — the key W the hand-over script requires beside the secret — at
    /// m/525h/1h/<index>h: under LiJ's own purpose (the identity sits at m/525h, the legacy static-remote-key chain at
    /// m/525h/0/0/0/n); branch 1h was unused. It holds coins for the one release only and never touches the m/84 tree.
    pub fn onchain_pay_release_key(&self, index: u32) -> LijResult<bitcoin::secp256k1::SecretKey> {
        let secp = Secp256k1::new();
        let path: DerivationPath = format!("m/525h/1h/{index}h")
            .parse()
            .map_err(|e| LijError::Key(format!("Path parse error: {e}")))?;
        Ok(self.master_xprv
            .derive_priv(&secp, &path)
            .map_err(|e| LijError::Key(format!("Key derivation failed: {e}")))?
            .private_key)
    }

    /// v372 (S69 Fri 2026-11-13, DP "Go on suggestions — a unique Tower Public Key"): THE KEY THIS WALLET SIGNS IN TO ONE
    /// TOWER WITH (LIJOX watch duty W2, tower.rs). DERIVED like the Tatara key (HKDF-SHA256 over the master secret)
    /// under its OWN salt, with the tower's id (its provider's node key) as info — so every tower sees a different
    /// key, none of them is the node key, and no two towers can tell they serve the same wallet. Never stored: a
    /// wallet restored from its 12 words finds the same key for the same tower again. A secp256k1 secret: the
    /// counter moves on in the (≈2⁻¹²⁸) case an output is zero or not below the curve order.
    pub fn tower_key(&self, tower_id: &[u8]) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Tower-key-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut n: u32 = 0;
        loop {
            let mut out = [0u8; 32];
            let mut info = tower_id.to_vec();
            info.extend_from_slice(&n.to_be_bytes());
            hk.expand(&info, &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
            if bitcoin::secp256k1::SecretKey::from_slice(&out).is_ok() {
                return out;
            }
            n += 1;
        }
    }

    /// S71 (DP 2026-11-19 13:43, question 1 "Yes" — docs/design/subscriptions/lijox-subscriptions-r2.md §2.2): THE
    /// SUBSCRIPTION KEY. One key for each subscription, made from the 12 words AND the plan — HKDF-SHA256 over the master
    /// secret under its OWN salt, info = the merchant's plan key ‖ the plan id ‖ c (0 for the wallet's first subscription
    /// to that plan, counting up for a later one). The tower key's form: every plan sees a different key, so no merchant
    /// is ever shown a key this wallet uses with another, and a wallet restored from its 12 words finds its key for a
    /// plan from the plan code alone. No coin ever sits on it.
    pub fn subs_key(&self, plan_key: &[u8; 32], plan_id: &str, c: u32) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Subs-key-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut n: u32 = 0;
        loop {
            let mut info = Vec::with_capacity(32 + plan_id.len() + 8);
            info.extend_from_slice(plan_key);
            info.extend_from_slice(plan_id.as_bytes());
            info.extend_from_slice(&c.to_be_bytes());
            info.extend_from_slice(&n.to_be_bytes());
            let mut out = [0u8; 32];
            hk.expand(&info, &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
            if bitcoin::secp256k1::SecretKey::from_slice(&out).is_ok() {
                return out;
            }
            n += 1;
        }
    }

    /// S71 (lijox-subscriptions-r2.md §13): THE SELLING KEY — a LiJ wallet user who sells has ONE key for all its plans.
    /// It signs the plans' terms, the receipts and each payment hash the wallet registers with its provider. HKDF under
    /// its own salt; not the node key, not a subscription key.
    pub fn subs_seller_key(&self) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Subs-seller-key-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut n: u32 = 0;
        loop {
            let mut out = [0u8; 32];
            hk.expand(&n.to_be_bytes(), &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
            if bitcoin::secp256k1::SecretKey::from_slice(&out).is_ok() {
                return out;
            }
            n += 1;
        }
    }

    /// v374 (S70 Sun 2026-11-15, DP "Agree, and go with the build" — docs/design/watchtower/watchtower-r5-voucher.md): THE
    /// VOUCHER KEY. ONE key a wallet, shown at every tower it uses: its own provider signs this key once (the voucher),
    /// and at each tower the wallet signs a use line with it that names that tower and the wallet's tower key there —
    /// so a copied voucher is useless anywhere else. DERIVED like the tower keys (HKDF-SHA256 over the master secret)
    /// under its OWN salt; it is not the node key and not a tower key, no coin ever sits on it, and a wallet restored
    /// from its 12 words finds the same one again (its provider then hands back the same voucher). Said plainly: two
    /// towers CAN tell by this key that they serve the same wallet — they could already, both hold the same items.
    pub fn voucher_key(&self) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Voucher-key-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut n: u32 = 0;
        loop {
            let mut out = [0u8; 32];
            hk.expand(&n.to_be_bytes(), &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
            if bitcoin::secp256k1::SecretKey::from_slice(&out).is_ok() {
                return out;
            }
            n += 1;
        }
    }

    /// v323 (S58, Mix step 7 — DP 2026-10-12 23:21 "Agreed the Tatara key comes from the 12 words on a path of its
    /// own"): the Tatara key — this wallet's place in its provider's weekly ring of Mix-on wallets (door 1). DERIVED like
    /// the LNURLp and push preimages (HKDF-SHA256 over the master secret) under its OWN salt, so it is apart from every
    /// BIP32 path (no coin ever sits on it), from the persistence key and from every preimage; one-way, so the ring's
    /// public key says nothing about the words. Never stored: a wallet restored from its 12 words finds the same key, and
    /// so its place in the ring, again. A secp256k1 secret: the counter in `info` moves on in the (≈2⁻¹²⁸) case an
    /// output is zero or not below the curve order.
    pub fn tatara_key(&self) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Tatara-key-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut n: u32 = 0;
        loop {
            let mut out = [0u8; 32];
            let mut info = b"ring".to_vec();
            info.extend_from_slice(&n.to_be_bytes());
            hk.expand(&info, &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
            if bitcoin::secp256k1::SecretKey::from_slice(&out).is_ok() {
                return out;
            }
            n += 1;
        }
    }

    /// Derive the legacy static_remotekey receive-chain xpriv at m/525h/0/0/0.
    ///
    /// Used by pre-v0.2.0 channels: children of this xpriv (n=0,1,2,...)
    /// were the static_remotekey privkeys for each channel's force-close
    /// to_remote output. As of v0.2.0, LijSignerProvider no longer
    /// overrides the payment_point onto these keys — KeysManager's HKDF
    /// default is used, and OutputSweeper handles the sweep to m/84.
    ///
    /// This function is retained for: (1) the deprecated
    /// `closed_channel_watcher` fallback that scans on-chain for residue
    /// at m/525 addresses from any pre-v0.2.0 channel, and (2) onchain
    /// scan tooling that walks the m/525 chain for the same purpose.
    /// Both consumers will be removed when the seed-only LSP-registry
    /// recovery flow (Phase 1c) supersedes them. At that point this
    /// function should be deleted.
    #[deprecated(
        since = "0.2.0",
        note = "m/525 override removed by Plan A. This derivation is retained \
                only for closed_channel_watcher and onchain_scan, both of \
                which are themselves deprecated. Will be deleted when those go."
    )]
    pub fn static_remotekey_xpriv(&self) -> LijResult<ExtendedPrivKey> {
        let secp = Secp256k1::new();
        let path: DerivationPath = "m/525h/0/0/0"
            .parse()
            .map_err(|e| LijError::Key(format!("Path parse error: {e}")))?;

        self.master_xprv
            .derive_priv(&secp, &path)
            .map_err(|e| LijError::Key(format!("Key derivation failed: {e}")))
    }

    /// The public key at m/525h, hex: THE OLD BACKUP KEY (to v403 the name of the cloud copy and the signer of every
    /// backup request). It is the public half of the Lightning library's seed. From v404 it is sent only by a wallet
    /// that has a copy under it and has not yet moved (backup_pubkey_hex_in_use); the backup key is backup_key().
    pub fn portable_pubkey_hex(&self) -> LijResult<String> {
        let secp = Secp256k1::new();
        let node_xprv = self.lightning_node_key()?;
        let privkey = node_xprv.private_key;
        let pubkey = privkey.public_key(&secp);
        Ok(hex::encode(pubkey.serialize()))
    }

    /// Sign a 32-byte digest with the portable private key (the key whose pubkey
    /// is `portable_pubkey_hex`). Returns a 128-hex compact secp256k1 ECDSA
    /// signature. Used to authenticate backup challenges to the Worker.
    pub fn portable_sign_digest(&self, digest: &[u8; 32]) -> LijResult<String> {
        let secp = Secp256k1::new();
        let privkey = self.lightning_node_key()?.private_key;
        let msg = bitcoin::secp256k1::Message::from_slice(digest)
            .map_err(|e| LijError::Key(format!("digest -> message: {e}")))?;
        let sig = secp.sign_ecdsa(&msg, &privkey);
        Ok(hex::encode(sig.serialize_compact()))
    }

    // ── v404 (S76 Mon 2026-12-07, DP 12:45 "Go on repairs as recommended (1, 3, 4 and 8)", 12:57 "doing it all with one
    // engine release", 13:50 "Go on F" — docs/design/public-keys/public-keys-repair-r1.md, -r2.md, -r3.md; the public key
    // review, finding 1): THE BACKUP KEY. Until v403 the key that named and signed for a wallet's cloud copy was the key
    // at m/525h — the very key whose private half is the seed the Lightning library builds every Lightning key from, so
    // its public half went out with every backup request. The backup key is now a key of its own: HKDF-SHA256 over the
    // master secret under its OWN salt (the tower key's form, a counter as info). It signs backup requests and is the
    // parent of nothing; a copy's NAME is sha256 of its public key. The m/525h key stays the Lightning library's seed
    // (that cannot change without new channels) and signs for the copy only until this wallet has moved.

    /// v404: the backup key's private half. Never stored: a wallet restored from its 12 words finds it again.
    pub fn backup_key(&self) -> bitcoin::secp256k1::SecretKey {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Backup-key-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut n: u32 = 0;
        loop {
            let mut out = [0u8; 32];
            hk.expand(&n.to_be_bytes(), &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
            if let Ok(k) = bitcoin::secp256k1::SecretKey::from_slice(&out) {
                return k;
            }
            n += 1;
        }
    }

    /// v404: the backup key's public half, hex (33 bytes). It goes to the store inside a request's body — a signature
    /// cannot be checked without it — and nowhere else: not into an address, a copy's label or a saved file.
    pub fn backup_pubkey_hex(&self) -> String {
        let secp = Secp256k1::new();
        hex::encode(self.backup_key().public_key(&secp).serialize())
    }

    /// v404: the name of this wallet's cloud copy: sha256 of the backup public key, hex.
    pub fn backup_name(&self) -> String {
        use sha2::{Digest, Sha256};
        let secp = Secp256k1::new();
        hex::encode(Sha256::digest(self.backup_key().public_key(&secp).serialize()))
    }

    /// v404: sha256 of the OLD backup public key (the m/525h key), hex — what a wallet asks the store by before it
    /// would use that key, so a wallet whose old key never named a copy never sends it.
    pub fn backup_name_old(&self) -> LijResult<String> {
        use sha2::{Digest, Sha256};
        let secp = Secp256k1::new();
        Ok(hex::encode(Sha256::digest(self.lightning_node_key()?.private_key.public_key(&secp).serialize())))
    }

    /// v404: sign a 32-byte digest with the backup key (compact ECDSA, as portable_sign_digest).
    pub fn backup_sign_digest(&self, digest: &[u8; 32]) -> LijResult<String> {
        let secp = Secp256k1::new();
        let msg = bitcoin::secp256k1::Message::from_slice(digest)
            .map_err(|e| LijError::Key(format!("digest -> message: {e}")))?;
        Ok(hex::encode(secp.sign_ecdsa(&msg, &self.backup_key()).serialize_compact()))
    }

    /// v404: has this wallet moved to its backup key? (the mark in the wallet's own storage, read at the start and set
    /// by the move — crate::storage::backup_settle_identity). Every copy of this RootKey shares the answer.
    pub fn backup_is_moved(&self) -> bool {
        self.backup_moved.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn set_backup_moved(&self) {
        self.backup_moved.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// v404: the public key that signs this wallet's backup requests NOW: the backup key once moved, the m/525h key before.
    pub fn backup_pubkey_hex_in_use(&self) -> LijResult<String> {
        if self.backup_is_moved() { Ok(self.backup_pubkey_hex()) } else { self.portable_pubkey_hex() }
    }

    /// v404: the label a copy carries (the `pubkey_hex` field of a StateBlob, in the cloud and in a saved file): the
    /// copy's name once moved; before the move the m/525h public key, as every engine to v403 wrote it.
    pub fn backup_label(&self) -> LijResult<String> {
        if self.backup_is_moved() { Ok(self.backup_name()) } else { self.portable_pubkey_hex() }
    }

    /// v404 (the public key review, finding 8 — docs/design/black-start/kit-write-word-r1.md): THE WRITE WORD a
    /// Black start kit carries to ONE holder: HKDF-SHA256 over the master secret under its OWN salt, info = that
    /// holder's node public key. A holder keeps a hash of the first word it is given and from then on takes a kit only
    /// with that word beside the identity's signature. Made by a hash from the 12 words, different at every holder,
    /// never stored: a restored wallet makes the same words again.
    pub fn kit_write_word(&self, holder_pubkey: &[u8]) -> [u8; 32] {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let hk = Hkdf::<Sha256>::new(Some(b"LiJ-Kit-write-v1"), &self.master_xprv.private_key.secret_bytes());
        let mut out = [0u8; 32];
        hk.expand(holder_pubkey, &mut out).expect("32 bytes is well within HKDF-SHA256's output limit");
        out
    }
}

/// v404: the OLD backup key (m/525h) as a signer, whatever this wallet's mark says — for the move, and for reading a
/// copy that a wallet restored from its 12 words finds under the old name.
pub struct OldBackupKey<'a>(pub &'a RootKey);
impl crate::storage::BackupSigner for OldBackupKey<'_> {
    fn portable_pubkey_hex(&self) -> LijResult<String> { RootKey::portable_pubkey_hex(self.0) }
    fn sign_backup(&self, digest: &[u8; 32]) -> LijResult<String> { self.0.portable_sign_digest(digest) }
}

/// v404: the backup key as a signer, whatever this wallet's mark says.
pub struct NewBackupKey<'a>(pub &'a RootKey);
impl crate::storage::BackupSigner for NewBackupKey<'_> {
    fn portable_pubkey_hex(&self) -> LijResult<String> { Ok(self.0.backup_pubkey_hex()) }
    fn sign_backup(&self, digest: &[u8; 32]) -> LijResult<String> { self.0.backup_sign_digest(digest) }
    fn by_name(&self) -> bool { true }
}

/// The wallet's signer for its cloud copy: the backup key once this wallet has moved, the m/525h key before (v404).
impl crate::storage::BackupSigner for RootKey {
    fn portable_pubkey_hex(&self) -> LijResult<String> {
        self.backup_pubkey_hex_in_use()
    }
    fn sign_backup(&self, digest: &[u8; 32]) -> LijResult<String> {
        if self.backup_is_moved() { self.backup_sign_digest(digest) } else { self.portable_sign_digest(digest) }
    }
    fn by_name(&self) -> bool { self.backup_is_moved() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::Secp256k1;

    /// Canonical BIP39 test seed used across LiJ and external verification.
    /// Verified against BlueWallet (Check 1, Check 2 — April 2026) and
    /// against derive.py (Python bip_utils library) for the addresses
    /// pinned in tests below.
    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn test_key_generation_and_restore() {
        let (root, mnemonic) = RootKey::generate(Network::Testnet).unwrap();
        let pubkey_original = root.portable_pubkey_hex().unwrap();

        // Restore from mnemonic — must produce identical pubkey
        let restored = RootKey::from_mnemonic(&mnemonic, Network::Testnet).unwrap();
        let pubkey_restored = restored.portable_pubkey_hex().unwrap();

        assert_eq!(pubkey_original, pubkey_restored);
    }

    // S71: a subscription key is its own derivation — stable across restores, one per plan and per count, apart from
    // the selling key.
    #[test]
    fn s71_subscription_keys_are_derived_stably_one_per_plan() {
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let again = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let (plan_a, plan_b) = ([0x22u8; 32], [0x23u8; 32]);
        let k = root.subs_key(&plan_a, "coffee-club", 0);
        assert_eq!(k, again.subs_key(&plan_a, "coffee-club", 0), "a restore re-derives the same key from the 12 words and the plan");
        assert_ne!(k, root.subs_key(&plan_b, "coffee-club", 0), "another merchant's plan key gives another key");
        assert_ne!(k, root.subs_key(&plan_a, "coffee-club-2", 0), "another plan gives another key");
        assert_ne!(k, root.subs_key(&plan_a, "coffee-club", 1), "a second subscription to the same plan gives another key");
        assert_ne!(k, root.subs_seller_key(), "the selling key is apart");
        assert_eq!(root.subs_seller_key(), again.subs_seller_key());
        assert_eq!(hex::encode(k), "ea2c816b987117ee1f935997ffb63ee3f6a2c1bfb79702108842c80e7424c562");
        assert_eq!(hex::encode(root.subs_seller_key()), "c204f6cf186f3d1ed39bc2b0db91e4fe7d2d31dd3dabe5d54a7507d4631b562b");
        assert_ne!(root.subs_seller_preimage(0), root.lnurlp_preimage(0), "a selling hash is never an address-pool hash");
        assert_ne!(root.subs_seller_preimage(0), root.subs_seller_preimage(1));
        assert_eq!(root.subs_seller_preimage(0), again.subs_seller_preimage(0));
        let secp = Secp256k1::new();
        let _ = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &k).unwrap();
    }

    // v409 (BOLT 12 Step 2a): an offer entry's payment secret and the offer's own keys are their own derivations —
    // stable across restores, apart from every other derived secret, and one number never equals another.
    #[test]
    fn v409_the_offers_secrets_are_derived_stably_and_apart_from_all_others() {
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let again = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        assert_eq!(root.offer_preimage(1_796_800_000), again.offer_preimage(1_796_800_000), "a restore re-derives the same secret");
        assert_ne!(root.offer_preimage(0), root.offer_preimage(1), "each entry is its own secret");
        assert_ne!(root.offer_preimage(1), root.offer_preimage(1 << 32), "the whole 64-bit number counts");
        assert_ne!(root.offer_preimage(7), root.lnurlp_preimage(7), "never an address-pool secret");
        assert_ne!(root.offer_preimage(7), root.push_preimage(7), "never a Push Key");
        assert_ne!(root.offer_preimage(7), root.subs_seller_preimage(7), "never a selling secret");
        assert_ne!(root.offer_preimage(0), root.encryption_key(), "and not the persistence key");
        assert_eq!(root.offer_key(0, 0), again.offer_key(0, 0), "a restore re-derives the offer's signing key");
        let keys = [root.offer_key(0, 0), root.offer_key(0, 1), root.offer_key(0, 2), root.offer_key(1, 0)];
        for i in 0..keys.len() { for j in 0..i { assert_ne!(keys[i], keys[j], "the signing key, each route's secret and another offer's key all differ"); } }
        assert_ne!(root.offer_key(0, 0).secret_bytes(), root.offer_preimage(0), "a key is never an entry's secret");
        assert_ne!(root.offer_key(0, 0), root.backup_key(), "the offer's key is not the backup key");
        assert_ne!(root.offer_key(0, 0).secret_bytes(), root.lightning_node_key().unwrap().private_key.secret_bytes(), "and it is no node's key");
        let (other, _) = RootKey::generate(Network::Bitcoin).unwrap();
        assert_ne!(other.offer_preimage(0), root.offer_preimage(0), "another seed, another secret");
        assert_ne!(other.offer_key(0, 0), root.offer_key(0, 0));
    }

    // v280 (S49): a Push Key's preimage is its own derivation — stable across restores, distinct
    // from the LNURLp pool at the same index, and one index never equals another.
    #[test]
    fn push_preimage_is_derived_stably_and_apart_from_the_lnurlp_pool() {
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let again = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        assert_eq!(root.push_preimage(0), again.push_preimage(0), "a restore re-derives the same key");
        assert_ne!(root.push_preimage(0), root.push_preimage(1), "each index is its own key");
        assert_ne!(root.push_preimage(7), root.lnurlp_preimage(7), "a push index and an LNURLp index never collide");
        assert_ne!(root.push_preimage(0), root.encryption_key(), "and neither is the persistence key");
        let (other, _) = RootKey::generate(Network::Bitcoin).unwrap();
        assert_ne!(other.push_preimage(0), root.push_preimage(0), "another seed, another key");
    }

    // v323 (S58, Mix step 7): the Tatara key is its own derivation, pinned to a value computed apart from this code (a
    // Python HKDF over BIP32's master secret of the test words) — a changed derivation would lose every wallet's place
    // in its ring after a restore, so this test must never be "updated".
    #[test]
    fn v323_the_tatara_key_is_its_own_stable_derivation() {
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let k = root.tatara_key();
        assert_eq!(hex::encode(k), "9099533d18040a9f6ef15d55d247ca229e4d29e2aaf3f5c36a4d188993fa372a");
        assert_eq!(hex::encode(crate::tatara::client::tatara_pk(&k).unwrap()), "03cd7cfdfad0e77605373885cebd09b304efe0af4a3a39e3579fc7efd8495952eb");
        assert_eq!(RootKey::from_mnemonic(&mnemonic, Network::Testnet).unwrap().tatara_key(), k, "the words decide it, not the network");
        assert_ne!(k, root.push_preimage(0));
        assert_ne!(k, root.lnurlp_preimage(0));
        assert_ne!(k, root.encryption_key());
        assert_ne!(k, root.lightning_node_key().unwrap().private_key.secret_bytes(), "not the identity key");
        let (other, _) = RootKey::generate(Network::Bitcoin).unwrap();
        assert_ne!(other.tatara_key(), k);
    }

    #[test]
    fn test_different_mnemonics_give_different_keys() {
        let (_, mnemonic1) = RootKey::generate(Network::Testnet).unwrap();
        let (_, mnemonic2) = RootKey::generate(Network::Testnet).unwrap();
        assert_ne!(mnemonic1.to_string(), mnemonic2.to_string());
    }

    /// Pinned-vector test for shutdown_xpriv at child index 0.
    /// Locks the BIP84 derivation contract for cooperative-close destinations.
    /// If this test fails, the on-chain destination scheme has drifted from
    /// what BlueWallet auto-discovers. Don't change without re-running the
    /// joint verification pass against BlueWallet.
    #[test]
    fn test_shutdown_xpriv_known_address() {
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();

        let xpriv = root.shutdown_xpriv().unwrap();
        let secp = Secp256k1::new();

        // Derive child 0 — first cooperative-close destination
        let child_0 = xpriv
            .derive_priv(&secp, &"m/0".parse::<DerivationPath>().unwrap())
            .unwrap();
        let pubkey = bitcoin::PublicKey::new(child_0.private_key.public_key(&secp));
        let address = bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(pubkey.inner), Network::Bitcoin);

        // Verified externally (Check 1, April 2026):
        //   m/84'/0'/0'/0/0 for abandon...about → bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
        // Source: BlueWallet standard import + iancoleman.io/bip39 BIP84 tab
        assert_eq!(
            address.to_string(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            "shutdown_xpriv child 0 must match BlueWallet's m/84'/0'/0'/0/0"
        );
    }

    /// Pinned-vector test for the deprecated static_remotekey_xpriv at child
    /// index 0. Locks the m/525h derivation contract for the legacy
    /// pre-v0.2.0 force-close residue scan paths. While the function is alive
    /// (consumed by closed_channel_watcher and onchain_scan), this test
    /// guards against accidental derivation drift that would break recovery
    /// of any pre-v0.2.0 channel still sitting unswept on chain. Delete this
    /// test when `static_remotekey_xpriv` is finally removed.
    #[test]
    #[allow(deprecated)]
    fn test_static_remotekey_xpriv_known_address() {
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();

        let xpriv = root.static_remotekey_xpriv().unwrap();
        let secp = Secp256k1::new();

        let child_0 = xpriv
            .derive_priv(&secp, &"m/0".parse::<DerivationPath>().unwrap())
            .unwrap();
        let pubkey = bitcoin::PublicKey::new(child_0.private_key.public_key(&secp));
        let address = bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(pubkey.inner), Network::Bitcoin);

        assert_eq!(
            address.to_string(),
            "bc1qrffjk8zt6uqsv376pfeqkz524llh425m96neru",
            "static_remotekey_xpriv child 0 must match the pinned address for legacy scan paths"
        );
    }


    /// v404: the backup key, its public half, its name and a write word, pinned to values worked out outside the
    /// engine (Python: PBKDF2 → the master secret → HKDF-SHA256 by hand → secp256k1 by hand → sha256).
    #[test]
    fn v404_the_backup_key_is_its_own_stable_derivation_with_pinned_values() {
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        assert_eq!(hex::encode(root.backup_key().secret_bytes()), "8b2913d4f78edfd4050a5378896aaa843ea243e31b32f9076fb818c2f0b63395");
        assert_eq!(root.backup_pubkey_hex(), "02402e513bb98f1d44fbf7cb4400732e63c2fc8b15f04d2bec2996a572d716126c");
        assert_eq!(root.backup_name(), "54e8255fbd18e88e995c158c118e449e2eeb33170c181a88cb7af45503eabcd9");
        let mut holder = [7u8; 33]; holder[0] = 2;
        assert_eq!(hex::encode(root.kit_write_word(&holder)), "fc813a227f765ab09c04673c02ed3dbc32f875acb959ac8f0953f9ca6a52a9e2");
        let mut other = holder; other[32] = 8;
        assert_ne!(root.kit_write_word(&holder), root.kit_write_word(&other), "another holder, another word");
        // apart from every other key the words make
        assert_ne!(root.backup_key().secret_bytes(), root.lightning_node_key().unwrap().private_key.secret_bytes(), "not the Lightning seed");
        assert_ne!(root.backup_key().secret_bytes(), root.tower_key(&holder), "not a tower key");
        assert_ne!(root.backup_key().secret_bytes(), root.voucher_key());
        assert_ne!(root.backup_name(), root.backup_name_old().unwrap());
        assert_ne!(root.backup_pubkey_hex(), root.portable_pubkey_hex().unwrap());
        // other words, other key
        let (r2, _) = RootKey::generate(Network::Bitcoin).unwrap();
        assert_ne!(r2.backup_pubkey_hex(), root.backup_pubkey_hex());
    }

    /// v404: which key signs follows the mark, and a signature made by each verifies under its own public key only.
    #[test]
    fn v404_the_signer_in_use_follows_the_mark() {
        use crate::storage::BackupSigner;
        use bitcoin::secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1};
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let copy = root.clone();
        let d = [9u8; 32];
        let verifies = |pk_hex: &str, sig_hex: &str| {
            let secp = Secp256k1::new();
            let pk = PublicKey::from_slice(&hex::decode(pk_hex).unwrap()).unwrap();
            let sig = Signature::from_compact(&hex::decode(sig_hex).unwrap()).unwrap();
            secp.verify_ecdsa(&Message::from_slice(&d).unwrap(), &sig, &pk).is_ok()
        };
        // before the move: the m/525h key, the challenge by GET, the label the key — as every engine to v403
        assert!(!root.backup_is_moved() && !BackupSigner::by_name(&root));
        assert_eq!(BackupSigner::portable_pubkey_hex(&root).unwrap(), root.portable_pubkey_hex().unwrap());
        assert_eq!(root.backup_label().unwrap(), root.portable_pubkey_hex().unwrap());
        let s_old = BackupSigner::sign_backup(&root, &d).unwrap();
        assert!(verifies(&root.portable_pubkey_hex().unwrap(), &s_old) && !verifies(&root.backup_pubkey_hex(), &s_old));
        // the two fixed signers do not look at the mark
        assert_eq!(OldBackupKey(&root).portable_pubkey_hex().unwrap(), root.portable_pubkey_hex().unwrap());
        assert_eq!(NewBackupKey(&root).portable_pubkey_hex().unwrap(), root.backup_pubkey_hex());
        assert!(NewBackupKey(&root).by_name() && !OldBackupKey(&root).by_name());
        // the move: every copy of the key sees it
        root.set_backup_moved();
        assert!(copy.backup_is_moved() && BackupSigner::by_name(&copy));
        assert_eq!(BackupSigner::portable_pubkey_hex(&copy).unwrap(), root.backup_pubkey_hex());
        assert_eq!(copy.backup_label().unwrap(), root.backup_name());
        let s_new = BackupSigner::sign_backup(&copy, &d).unwrap();
        assert!(verifies(&root.backup_pubkey_hex(), &s_new) && !verifies(&root.portable_pubkey_hex().unwrap(), &s_new));
        assert_eq!(OldBackupKey(&copy).portable_pubkey_hex().unwrap(), root.portable_pubkey_hex().unwrap(), "the old signer still signs with the old key after the move");
    }

    /// Pinned-vector test for the LiJ identity key at m/525h.
    /// Locks the portable_pubkey_hex contract used by KV backup blob keying
    /// (Phase 5 wire-up). If this changes, existing backup blobs will be
    /// orphaned — currently safe because no wallets exist in the wild.
    #[test]
    fn test_portable_pubkey_known_value() {
        let mnemonic: Mnemonic = TEST_MNEMONIC.parse().unwrap();
        let root = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();

        let pubkey_hex = root.portable_pubkey_hex().unwrap();

        // Derived independently via Python bip_utils:
        //   ctx = Bip32Slip10Secp256k1.FromSeed(seed)
        //   pubkey = ctx.DerivePath("m/525'").PublicKey().RawCompressed().ToBytes().hex()
        // Pin the value so future drift is caught.
        // Note: this value will be filled in at first test run — see below.
        // Until then, the test checks that the function produces a 33-byte
        // compressed pubkey (66 hex chars) and is deterministic.
        assert_eq!(pubkey_hex.len(), 66, "Compressed pubkey must be 33 bytes (66 hex)");

        // Re-derive and confirm determinism
        let root2 = RootKey::from_mnemonic(&mnemonic, Network::Bitcoin).unwrap();
        let pubkey_hex_2 = root2.portable_pubkey_hex().unwrap();
        assert_eq!(pubkey_hex, pubkey_hex_2, "portable_pubkey_hex must be deterministic");
    }
}
