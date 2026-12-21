//! Boundary rules shared by every ledger-sequence and ledger-timestamp check.
//!
//! Two rules cover every deadline in the protocol. See
//! `docs/time-semantics.md` for the table of fields and the rule each uses.
//!
//! * **Half-open window** `[opens_at, closes_at)`: proposals, approvals,
//!   nominations, address rotations, disputes, delegated roles, timelocks and
//!   recovery. The opening instant is inside the window; the closing instant
//!   is not.
//! * **Inclusive proof expiry** `now <= expires_at`: a proof is still valid at
//!   its exact expiry timestamp.
//!
//! Callers pass `now` from the ledger, never from a host clock.

/// Whether an instant has arrived. True at `at` and after it.
///
/// Used both for a window opening (or timelock elapsing) and for an exclusive
/// deadline passing, so adjacent windows never overlap or leave a gap.
pub fn is_reached<T: PartialOrd>(now: T, at: T) -> bool {
    now >= at
}

/// Whether `now` is inside the half-open window `[opens_at, closes_at)`.
pub fn is_within_window<T: PartialOrd + Copy>(now: T, opens_at: T, closes_at: T) -> bool {
    is_reached(now, opens_at) && !is_reached(now, closes_at)
}

/// Whether a proof has expired. False at `expires_at`, true one second later.
pub fn is_proof_expired(now: u64, expires_at: u64) -> bool {
    now > expires_at
}

/// Whether a new or extended proof expiry is acceptable: it must be strictly
/// in the future.
pub fn is_future_expiry(now: u64, expires_at: u64) -> bool {
    expires_at > now
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_include_the_opening_and_exclude_the_closing_instant() {
        for (now, inside) in [(9, false), (10, true), (19, true), (20, false), (21, false)] {
            assert_eq!(is_within_window(now, 10u32, 20), inside, "ledger {now}");
            assert_eq!(is_within_window(u64::from(now), 10, 20), inside);
        }
    }

    #[test]
    fn adjacent_windows_neither_overlap_nor_leave_a_gap() {
        for now in 0..30u32 {
            let first = is_within_window(now, 0, 15);
            let second = is_within_window(now, 15, 30);
            assert!(first ^ second, "ledger {now}");
        }
    }

    #[test]
    fn empty_and_inverted_windows_contain_nothing() {
        assert!(!is_within_window(10u32, 10, 10));
        assert!(!is_within_window(10u32, 20, 5));
    }

    #[test]
    fn proof_expiry_is_inclusive() {
        assert!(!is_proof_expired(99, 100));
        assert!(!is_proof_expired(100, 100));
        assert!(is_proof_expired(101, 100));
        assert!(!is_proof_expired(u64::MAX, u64::MAX));
    }

    #[test]
    fn new_expiry_must_be_strictly_in_the_future() {
        assert!(!is_future_expiry(100, 99));
        assert!(!is_future_expiry(100, 100));
        assert!(is_future_expiry(100, 101));
        assert!(!is_future_expiry(0, 0));
    }
}
