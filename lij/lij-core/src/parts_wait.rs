//! parts_wait.rs — v403 (S74, DP 2026-12-02 17:08 "Do all A, B, C and D all together now … Go"; the wallet repo's
//! docs/design/payments-in-parts/payments-in-parts-r1.md, C): THE PARTS OF A PAYMENT THAT WAIT FOR THE REST, AND WHEN
//! THEY GO BACK — BY THE CLOCK.
//!
//! THE FIELD CASE. A payment of 120,000 sats left its sender in two parts; one could not leave, the other (20,120 sats)
//! reached this wallet. A wallet cannot claim a part; it waits for the rest. The library returns an incomplete payment
//! at its third timer tick, but it keeps the count in memory only (zero again whenever the wallet's state is read from
//! storage), and the engine gives it one tick in sixty of the page's one-second ticks. The phone froze the wallet
//! whenever it was off screen and started it fresh twice: it never ran three minutes in one stretch, and the part
//! waited 54 minutes — until the wallet was kept on screen for four.
//!
//! THE REPAIR. The engine writes down WHEN it first saw each incomplete payment (its own storage, so the time is
//! there after a restart) and looks every few seconds. A payment goes back when BOTH hold:
//!   1. `RETURN_AFTER_SECS` have passed by the clock since its first part was seen — the library's own three
//!      one-minute ticks, counted by the clock instead of by ticks in one stretch;
//!   2. the wallet has been connected to its provider, a channel usable, for `QUIET_SECS` without a break, and no
//!      further part of that payment has arrived in those seconds.
//! The second is for a payment a provider held while the wallet was away: when the wallet returns, its parts are
//! handed over in the first seconds of the connection, and they must not be sent back before all could arrive. A
//! wallet that is not connected sends nothing back.
//!
//! The library's own three-tick rule is untouched and still runs: a wallet that stays open returns an incomplete
//! payment as before. This file is the rule only — no library, no storage, no clock of its own — so it is tested as
//! it is (below). node.rs gives it what the library holds (`lij_incomplete_mpp`), the time and the link, and carries
//! out what it says (`lij_fail_incomplete_mpp`).
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// The library's three one-minute ticks, by the clock.
pub const RETURN_AFTER_SECS: u64 = 180;
/// This long connected, with no further part arriving, before a payment is sent back.
pub const QUIET_SECS: u64 = 15;
/// A record is dropped when the library no longer holds the payment; this cap is only against a file that grows.
pub const KEEP: usize = 64;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Waiting {
    /// When the engine first saw a part of it, unix seconds.
    pub first_seen: u64,
    /// When what is held last grew (a further part arrived), unix seconds.
    pub last_part: u64,
    /// Received so far, msat.
    pub got_msat: u64,
    /// The total its sender named, msat.
    pub total_msat: u64,
    /// The number of parts held.
    pub parts: usize,
}

pub type Book = HashMap<String, Waiting>;

/// What one look found.
#[derive(Debug, PartialEq, Default)]
pub struct Look {
    /// Payment hashes (hex) to send back now.
    pub send_back: Vec<String>,
    /// The book was changed and must be written.
    pub changed: bool,
}

/// One look. `held`: what the library holds incomplete now — (payment hash hex, received msat, total msat, parts).
/// `now`: unix seconds. `linked_since`: the unix second since which the wallet has been connected to its provider
/// with a usable channel, without a break, in this run; None when it is not connected.
/// The book is brought up to what is held (a first sighting is written with `now`; a payment that grew gets its new
/// figures and `last_part = now`; a payment no longer held is dropped), and the payments whose time has come are
/// named. A named payment STAYS in the book until the library no longer holds it — if the return could not be
/// carried out, the next look names it again.
pub fn look(book: &mut Book, held: &[(String, u64, u64, usize)], now: u64, linked_since: Option<u64>) -> Look {
    let mut out = Look::default();
    // what is no longer held is done with: complete (the wallet claims it), sent back, or expired
    let before = book.len();
    book.retain(|h, _| held.iter().any(|(hh, _, _, _)| hh == h));
    if book.len() != before { out.changed = true; }
    for (hash, got, total, parts) in held {
        match book.get_mut(hash) {
            None => {
                if book.len() >= KEEP { continue; }   // never reached in a wallet's life; the library still times it by its ticks
                book.insert(hash.clone(), Waiting { first_seen: now, last_part: now, got_msat: *got, total_msat: *total, parts: *parts });
                out.changed = true;
            }
            Some(w) => {
                if *got != w.got_msat || *parts != w.parts || *total != w.total_msat {
                    if *got > w.got_msat || *parts > w.parts { w.last_part = now; }   // a further part: the payment is alive
                    w.got_msat = *got; w.total_msat = *total; w.parts = *parts;
                    out.changed = true;
                }
            }
        }
    }
    let linked = match linked_since { Some(t) => t, None => return out };   // not connected: nothing goes back
    for (hash, _, _, _) in held {
        if let Some(w) = book.get(hash) {
            let age = now.saturating_sub(w.first_seen);   // a clock set back makes the age 0, never a large number
            let quiet_from = linked.max(w.last_part);
            let quiet = now.saturating_sub(quiet_from);
            if age >= RETURN_AFTER_SECS && quiet >= QUIET_SECS && now >= quiet_from { out.send_back.push(hash.clone()); }
        }
    }
    out
}

/// The storage key of the book.
pub const KEY: &str = "lij_parts_wait";

pub fn load(storage: &dyn crate::storage::LijStorage) -> Book {
    match storage.get(KEY) {
        Ok(Some(b)) => serde_json::from_slice(&b).unwrap_or_default(),
        _ => Book::new(),
    }
}

pub fn save(storage: &dyn crate::storage::LijStorage, book: &Book) {
    if book.is_empty() {
        let _ = storage.delete(KEY);
        return;
    }
    if let Ok(b) = serde_json::to_vec(book) {
        let _ = storage.set(KEY, &b);
    }
}

/// For the page: what waits — `[{"hash","got_msat","total_msat","parts","first_seen"}]`, the oldest first.
pub fn to_json(book: &Book) -> String {
    let mut v: Vec<(&String, &Waiting)> = book.iter().collect();
    v.sort_by(|a, b| a.1.first_seen.cmp(&b.1.first_seen).then(a.0.cmp(b.0)));
    let rows: Vec<serde_json::Value> = v.into_iter().map(|(h, w)| serde_json::json!({
        "hash": h, "got_msat": w.got_msat, "total_msat": w.total_msat, "parts": w.parts, "first_seen": w.first_seen,
    })).collect();
    serde_json::to_string(&rows).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";   // a made-up payment hash
    fn one(got: u64, parts: usize) -> Vec<(String, u64, u64, usize)> { vec![(H.to_string(), got, 120_000_000, parts)] }
    const T0: u64 = 1_796_202_378;   // 2026-12-02 09:06:18 UTC — when the part of 20,120 sats reached the wallet

    #[test]
    fn a_first_sighting_is_written_down_and_nothing_goes_back() {
        let mut b = Book::new();
        let l = look(&mut b, &one(20_120_000, 1), T0, Some(T0 - 120));
        assert_eq!(l, Look { send_back: vec![], changed: true });
        assert_eq!(b[H], Waiting { first_seen: T0, last_part: T0, got_msat: 20_120_000, total_msat: 120_000_000, parts: 1 });
        // the next look, five seconds on: nothing new to write
        assert_eq!(look(&mut b, &one(20_120_000, 1), T0 + 5, Some(T0 - 120)), Look { send_back: vec![], changed: false });
    }

    #[test]
    fn a_wallet_that_stays_open_and_connected_sends_it_back_at_180_seconds_not_before() {
        let mut b = Book::new();
        look(&mut b, &one(20_120_000, 1), T0, Some(T0 - 120));
        assert!(look(&mut b, &one(20_120_000, 1), T0 + 179, Some(T0 - 120)).send_back.is_empty());
        assert_eq!(look(&mut b, &one(20_120_000, 1), T0 + 180, Some(T0 - 120)).send_back, vec![H.to_string()]);
        // it stays named until the library no longer holds it (the return may not have gone through yet)
        assert_eq!(look(&mut b, &one(20_120_000, 1), T0 + 185, Some(T0 - 120)).send_back, vec![H.to_string()]);
        // once the library has let it go, the record is dropped
        let l = look(&mut b, &[], T0 + 190, Some(T0 - 120));
        assert_eq!(l, Look { send_back: vec![], changed: true });
        assert!(b.is_empty());
    }

    /// The wallet of 2026-12-02, by LND's own log: the part arrived 09:06:18; the connection ended 09:07:23; it was up
    /// again 09:09:21–09:09:46, 09:13:45–09:14:05 (after a fresh start at 09:13:28) and 09:24:17–09:24:50.
    #[test]
    fn the_wallet_of_the_field_case_sends_it_back_in_its_first_short_stretch_after_three_minutes() {
        let mut b = Book::new();
        // first stretch: connected since 09:04:18; the part is seen at 09:06:18; looks until the connection ends
        let since = T0 - 120;
        for t in (0..=65).step_by(5) { assert!(look(&mut b, &one(20_120_000, 1), T0 + t, Some(since)).send_back.is_empty(), "65 s old at most: stays"); }
        // not connected 09:07:23 → 09:09:21: looks may still run (the page is on screen, the link is down): nothing goes back
        assert!(look(&mut b, &one(20_120_000, 1), T0 + 150, None).send_back.is_empty());
        assert!(look(&mut b, &one(20_120_000, 1), T0 + 182, None).send_back.is_empty(), "three minutes old but not connected: stays");
        // second stretch: connected at 09:09:21 (183 s after the part) for 25 s
        let up2 = T0 + 183;
        assert!(look(&mut b, &one(20_120_000, 1), up2, Some(up2)).send_back.is_empty());
        assert!(look(&mut b, &one(20_120_000, 1), up2 + 10, Some(up2)).send_back.is_empty(), "connected 10 s: the parts a provider held could still be on their way");
        assert_eq!(look(&mut b, &one(20_120_000, 1), up2 + 15, Some(up2)).send_back, vec![H.to_string()], "connected 15 s and nothing further came: back it goes — 54 minutes sooner than it did");
    }

    #[test]
    fn the_time_survives_a_fresh_start_of_the_wallet() {
        let mut b = Book::new();
        look(&mut b, &one(20_120_000, 1), T0, Some(T0 - 120));
        // the wallet is started fresh: the book is written and read back
        let written = serde_json::to_string(&b).unwrap();
        let mut b2: Book = serde_json::from_str(&written).unwrap();
        assert_eq!(b2, b);
        // 09:13:45: connected again, 447 s after the part — first_seen is the first sighting, not the restart
        let up = T0 + 447;
        assert!(look(&mut b2, &one(20_120_000, 1), up + 5, Some(up)).send_back.is_empty());
        assert_eq!(look(&mut b2, &one(20_120_000, 1), up + 15, Some(up)).send_back, vec![H.to_string()]);
        assert_eq!(b2[H].first_seen, T0);
    }

    #[test]
    fn without_a_record_after_a_fresh_start_the_count_begins_at_the_first_look_never_earlier() {
        // the record was lost (storage wiped): the part is treated as first seen now — it waits the whole time again
        let mut b = Book::new();
        let up = T0 + 447;
        assert!(look(&mut b, &one(20_120_000, 1), up, Some(up)).send_back.is_empty());
        assert!(look(&mut b, &one(20_120_000, 1), up + 179, Some(up)).send_back.is_empty());
        assert_eq!(look(&mut b, &one(20_120_000, 1), up + 180, Some(up)).send_back, vec![H.to_string()]);
    }

    #[test]
    fn a_payment_a_provider_held_while_the_wallet_was_away_is_not_sent_back_as_its_parts_come_in() {
        // the first part came just before the wallet was frozen; ten minutes later the wallet is back and the
        // provider hands over the second part 3 s into the connection, the third 9 s in
        let mut b = Book::new();
        look(&mut b, &vec![(H.to_string(), 40_000_000, 120_000_000, 1)], T0, Some(T0 - 5));
        let up = T0 + 600;
        assert!(look(&mut b, &vec![(H.to_string(), 40_000_000, 120_000_000, 1)], up, Some(up)).send_back.is_empty());
        let l = look(&mut b, &vec![(H.to_string(), 80_000_000, 120_000_000, 2)], up + 5, Some(up));
        assert!(l.send_back.is_empty() && l.changed, "a further part: written down, nothing goes back");
        assert_eq!(b[H].last_part, up + 5);
        assert!(look(&mut b, &vec![(H.to_string(), 80_000_000, 120_000_000, 2)], up + 15, Some(up)).send_back.is_empty(), "15 s connected, but a part came 10 s ago: stays");
        // the third part completes it: the library no longer lists it, the wallet claims it, the record is dropped
        let l = look(&mut b, &[], up + 16, Some(up));
        assert!(l.send_back.is_empty() && l.changed && b.is_empty());
    }

    #[test]
    fn a_payment_that_stops_growing_goes_back_15_seconds_after_its_last_part() {
        let mut b = Book::new();
        look(&mut b, &vec![(H.to_string(), 40_000_000, 120_000_000, 1)], T0, Some(T0 - 5));
        let up = T0 + 600;
        look(&mut b, &vec![(H.to_string(), 80_000_000, 120_000_000, 2)], up + 5, Some(up));
        assert!(look(&mut b, &vec![(H.to_string(), 80_000_000, 120_000_000, 2)], up + 19, Some(up)).send_back.is_empty());
        assert_eq!(look(&mut b, &vec![(H.to_string(), 80_000_000, 120_000_000, 2)], up + 20, Some(up)).send_back, vec![H.to_string()]);
    }

    #[test]
    fn a_connection_that_breaks_starts_the_quiet_time_again() {
        let mut b = Book::new();
        look(&mut b, &one(20_120_000, 1), T0, Some(T0 - 120));
        let up = T0 + 300;
        assert!(look(&mut b, &one(20_120_000, 1), up + 10, Some(up)).send_back.is_empty());
        assert!(look(&mut b, &one(20_120_000, 1), up + 12, None).send_back.is_empty(), "the link dropped");
        let up2 = up + 14;
        assert!(look(&mut b, &one(20_120_000, 1), up2 + 10, Some(up2)).send_back.is_empty(), "24 s since the first connection, 10 s since this one: stays");
        assert_eq!(look(&mut b, &one(20_120_000, 1), up2 + 15, Some(up2)).send_back, vec![H.to_string()]);
    }

    #[test]
    fn a_clock_set_back_sends_nothing_back_early() {
        let mut b = Book::new();
        look(&mut b, &one(20_120_000, 1), T0, Some(T0 - 120));
        // the phone's clock jumps an hour back: the age is 0, the quiet time is 0
        assert!(look(&mut b, &one(20_120_000, 1), T0 - 3600, Some(T0 - 120)).send_back.is_empty());
        // and a connection time that lies in the future of the clock is no quiet time either
        assert!(look(&mut b, &one(20_120_000, 1), T0 + 200, Some(T0 + 400)).send_back.is_empty());
    }

    #[test]
    fn two_payments_are_timed_each_on_its_own() {
        let other = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2".to_string();
        let mut b = Book::new();
        let since = T0 - 300;
        look(&mut b, &vec![(other.clone(), 25_120_000, 125_000_000, 1)], T0 - 91, Some(since));
        look(&mut b, &vec![(other.clone(), 25_120_000, 125_000_000, 1), (H.to_string(), 20_120_000, 120_000_000, 1)], T0, Some(since));
        let l = look(&mut b, &vec![(other.clone(), 25_120_000, 125_000_000, 1), (H.to_string(), 20_120_000, 120_000_000, 1)], T0 + 89, Some(since));
        assert_eq!(l.send_back, vec![other.clone()], "the older one's 180 s are up; the newer one is 89 s old");
        let l = look(&mut b, &vec![(H.to_string(), 20_120_000, 120_000_000, 1)], T0 + 180, Some(since));
        assert_eq!(l.send_back, vec![H.to_string()]);
        assert!(!b.contains_key(&other));
    }

    #[test]
    fn the_page_reads_what_waits_oldest_first() {
        let mut b = Book::new();
        b.insert("bb".into(), Waiting { first_seen: 20, last_part: 20, got_msat: 2, total_msat: 9, parts: 1 });
        b.insert("aa".into(), Waiting { first_seen: 10, last_part: 12, got_msat: 20_120_000, total_msat: 120_000_000, parts: 2 });
        assert_eq!(to_json(&b), r#"[{"first_seen":10,"got_msat":20120000,"hash":"aa","parts":2,"total_msat":120000000},{"first_seen":20,"got_msat":2,"hash":"bb","parts":1,"total_msat":9}]"#);
        assert_eq!(to_json(&Book::new()), "[]");
    }

    #[test]
    fn the_two_figures_are_the_ones_the_design_names() {
        assert_eq!((RETURN_AFTER_SECS, QUIET_SECS), (180, 15));
    }
}
