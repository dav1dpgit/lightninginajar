// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Implementations of various parts of the Lightning protocol are in this module.

#[cfg(any(test, feature = "_test_utils"))]
#[macro_use]
pub mod functional_test_utils;

pub mod chan_utils;
pub mod channel_keys;
pub mod channel_state;
pub mod channelmanager;
mod features;
pub mod funding;
pub mod inbound_payment;
pub mod msgs;
pub mod onion_payment;
pub mod our_peer_storage;
pub mod peer_handler;
pub mod script;
pub mod types;

// TODO: These modules were moved from lightning-invoice and need to be better integrated into this
// crate now:
pub mod invoice_utils;

#[cfg(fuzzing)]
pub mod peer_channel_encryptor;
#[cfg(not(fuzzing))]
pub(crate) mod peer_channel_encryptor;

#[cfg(fuzzing)]
pub mod channel;
#[cfg(not(fuzzing))]
pub(crate) mod channel;

pub mod onion_utils;
mod outbound_payment;
pub mod wire;

#[allow(dead_code)] // TODO(dual_funding): Remove once contribution to V2 channels is enabled.
pub(crate) mod interactivetxs;

pub use onion_utils::{create_payment_onion, LocalHTLCFailureReason};
// Older rustc (which we support) refuses to let us call the get_payment_preimage_hash!() macro
// without the node parameter being mut. This is incorrect, and thus newer rustcs will complain
// about an unnecessary mut. Thus, we silence the unused_mut warning in two test modules below.

#[cfg(test)]
#[allow(unused_mut)]
mod async_payments_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod async_signer_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod blinded_payment_tests;
#[cfg(test)]
#[allow(unused_mut)]
pub mod bolt11_payment_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod chanmon_update_fail_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod channel_open_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod channel_type_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod dual_funding_tests;
#[cfg(any(test, feature = "_externalize_tests"))]
#[allow(unused_mut)]
pub mod functional_tests;
#[cfg(any(test, feature = "_externalize_tests"))]
#[allow(unused_mut)]
pub mod htlc_reserve_unit_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod max_payment_path_len_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod monitor_tests;
// LiJ (engine v376): the tests of LIJ PATCH v376 in chain/channelmonitor.rs — own sends wait 4,032 blocks
#[cfg(test)]
#[allow(unused_mut)]
mod lij_own_send_tests;
// LiJ (S73): the tests of the balance transfer between providers — one payment hash out through the old
// provider and in through the new one. Tests only; no line of the library is changed for them.
#[cfg(test)]
#[allow(unused_mut)]
mod lij_move_tests;
// LIJ PATCH v395 (2026-11-27): the closing address of a cooperative close, asked of the signer when the close begins
// (the wallet no longer fixes it at the opening). Tests only; no line of the library is changed for them.
#[cfg(test)]
#[allow(unused_mut)]
mod lij_close_script_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod lij_close_into_tests;
// LIJ PATCH v399 (2026-11-29): the closing fee fixed before the close begins, for a channel this wallet opened
// (channelmanager::lij_fixed_close_fee; channel.rs calculate_closing_fee_limits and closing_signed).
#[cfg(test)]
#[allow(unused_mut)]
mod lij_fixed_close_fee_tests;
// LiJ (engine v402, 2026-12-02): the wallet's event pass processes the waiting HTLCs before it reads the events, so
// an arrived payment is claimed by the same pass. Tests only; no line of the library is changed for them.
#[cfg(test)]
#[allow(unused_mut)]
mod lij_claim_same_pass_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod lij_offer_pay_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod lij_offer_stock_tests;
// LiJ (BOLT 12 Step 2b, S76): the provider's own plain payment on an entry's hash, and how many blocks a payment may
// be held before it reaches the wallet. Tests only.
#[cfg(test)]
#[allow(unused_mut)]
mod lij_offer_jit_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod lij_async_tests;
// LiJ (engine v403, S74): an incomplete payment in parts — listed, and returned for one hash by the wallet's own clock
// (`lij_incomplete_mpp`, `lij_fail_incomplete_mpp` in channelmanager.rs). The tests of those two additions.
#[cfg(test)]
#[allow(unused_mut)]
mod lij_parts_return_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod offers_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod onion_route_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod payment_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod priv_short_conf_tests;
#[cfg(test)]
mod quiescence_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod reload_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod reorg_tests;
#[cfg(test)]
#[allow(unused_mut)]
mod shutdown_tests;
#[cfg(any(feature = "_test_utils", test))]
pub mod splicing_tests;
#[cfg(any(test, feature = "_externalize_tests"))]
#[allow(unused_mut)]
pub mod update_fee_tests;
#[cfg(test)]
mod zero_fee_commitment_tests;

pub use self::peer_channel_encryptor::LN_MAX_MSG_LEN;
