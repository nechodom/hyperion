//! What every hosting on a node costs and when it is next due — the read
//! behind the panel's payments calendar and price list.
//!
//! Nothing here charges anyone. The clocks are the ones the billing sweep
//! reads to send its reminders; this module only reads them and projects
//! them onto a calendar.

use serde::{Deserialize, Serialize};

/// A price as snapshotted at apply / activation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingPrice {
    /// Minor units (haléře / cents).
    pub minor: i64,
    pub currency: String,
    /// `monthly` / `quarterly` / `yearly`.
    pub interval: String,
}

impl BillingPrice {
    /// The price over one year, in minor units. `None` for an interval this
    /// does not know — better left out of a total than counted wrongly.
    pub fn yearly_minor(&self) -> Option<i64> {
        let times = match self.interval.as_str() {
            "monthly" => 12,
            "quarterly" => 4,
            "yearly" => 1,
            _ => return None,
        };
        self.minor.checked_mul(times)
    }
}

/// One care package a hosting holds, with its own price and clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingCharge {
    /// Package name as snapshotted on the activation.
    pub name: String,
    /// `None` for a package sold without a price.
    #[serde(default)]
    pub price: Option<BillingPrice>,
    #[serde(default)]
    pub next_billing_at: Option<i64>,
    /// When the package came into force. No payment is projected before it.
    #[serde(default)]
    pub since: Option<i64>,
}

/// One live hosting on a node: its own price and clock, plus every care
/// package it holds. Trashed sites are never listed; suspended ones are,
/// because suspension is not cancellation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingOverviewRow {
    pub hosting_id: String,
    pub domain: String,
    /// Hosting state as stored (`active`, `suspended`, …).
    #[serde(default)]
    pub state: String,
    /// Id of the applied profile, in the MASTER's numbering: the profile
    /// table lives there, so the panel resolves the name. `None` = no
    /// profile, or it was deleted (the price snapshot survives that).
    #[serde(default)]
    pub profile_id: Option<i64>,
    /// `None` = no price set on this hosting.
    #[serde(default)]
    pub price: Option<BillingPrice>,
    #[serde(default)]
    pub next_billing_at: Option<i64>,
    /// When the price clock started. No payment is projected before it.
    #[serde(default)]
    pub applied_at: Option<i64>,
    #[serde(default)]
    pub charges: Vec<BillingCharge>,
}

/// Length of one billing interval in seconds. The sweep steps its clocks by
/// exactly this, so a "monthly" payment recurs every 30 days, not on the
/// same day of each calendar month. `None` for an unknown interval.
pub fn billing_interval_secs(interval: &str) -> Option<i64> {
    match interval {
        "monthly" => Some(30 * 86400),
        "quarterly" => Some(90 * 86400),
        "yearly" => Some(365 * 86400),
        _ => None,
    }
}

/// Every payment date of one clock that falls in `[from, to)`.
///
/// The stored `next` is one point on a regular grid: the sweep moves it a
/// whole interval ahead as soon as the reminder for it has gone out, days
/// before the payment is actually due. So the dates are `next + k × step`
/// for any integer `k`, backwards as well as forwards — which puts the
/// payment the sweep has already stepped past back on the calendar and
/// fills the months ahead.
///
/// Nothing at or before `start` (when the price came into force) is
/// returned: the first payment the sweep ever reminds about is one interval
/// after the start, so the start day itself is not a payment. A clock with no known interval cannot recur: it yields `next`
/// alone, when that is in range.
pub fn billing_occurrences(
    next: i64,
    interval: Option<&str>,
    start: Option<i64>,
    from: i64,
    to: i64,
) -> Vec<i64> {
    let from = start.map_or(from, |s| from.max(s.saturating_add(1)));
    if from >= to {
        return Vec::new();
    }
    let Some(step) = interval.and_then(billing_interval_secs) else {
        return if next >= from && next < to {
            vec![next]
        } else {
            Vec::new()
        };
    };
    // Smallest k with next + k*step >= from.
    let k = (from - next).div_euclid(step) + i64::from((from - next).rem_euclid(step) != 0);
    let mut out = Vec::new();
    let mut t = next + k * step;
    while t < to {
        out.push(t);
        t += step;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86400;

    #[test]
    fn a_clock_the_sweep_already_advanced_still_shows_this_cycle() {
        // Due in 2 days, reminder sent, clock moved 30 days on.
        let now = 1_000_000 * DAY;
        let stored = now + 2 * DAY + 30 * DAY;
        let got = billing_occurrences(stored, Some("monthly"), None, now, now + 10 * DAY);
        assert_eq!(got, vec![now + 2 * DAY]);
    }

    #[test]
    fn a_window_holds_every_cycle_that_falls_in_it() {
        let next = 500 * DAY;
        // 31-day window starting on a payment day: day 0 and day 30.
        let got = billing_occurrences(next, Some("monthly"), None, next, next + 31 * DAY);
        assert_eq!(got, vec![next, next + 30 * DAY]);
    }

    #[test]
    fn from_is_inclusive_and_to_is_exclusive() {
        let next = 500 * DAY;
        assert_eq!(
            billing_occurrences(next, Some("yearly"), None, next, next + 1),
            vec![next]
        );
        assert!(billing_occurrences(next, Some("yearly"), None, next - DAY, next).is_empty());
    }

    #[test]
    fn a_yearly_clock_appears_once_a_year() {
        let next = 5_000 * DAY;
        let got = billing_occurrences(
            next,
            Some("yearly"),
            None,
            next - 400 * DAY,
            next + 400 * DAY,
        );
        assert_eq!(got, vec![next - 365 * DAY, next, next + 365 * DAY]);
        let month = billing_occurrences(next, Some("yearly"), None, next + DAY, next + 31 * DAY);
        assert!(month.is_empty());
    }

    #[test]
    fn nothing_is_projected_before_the_price_came_into_force() {
        let next = 900 * DAY;
        let start = next - 10 * DAY;
        let got = billing_occurrences(
            next,
            Some("monthly"),
            Some(start),
            next - 100 * DAY,
            next + DAY,
        );
        assert_eq!(got, vec![next]);
        // A window wholly before the start is empty, not inverted.
        assert!(billing_occurrences(
            next,
            Some("monthly"),
            Some(start),
            next - 100 * DAY,
            next - 50 * DAY
        )
        .is_empty());
    }

    #[test]
    fn the_start_day_itself_is_not_a_payment() {
        // Priced just now: the clock reads start + 30 days.
        let start = 800 * DAY;
        let got = billing_occurrences(
            start + 30 * DAY,
            Some("monthly"),
            Some(start),
            start - DAY,
            start + 31 * DAY,
        );
        assert_eq!(got, vec![start + 30 * DAY]);
    }

    #[test]
    fn a_clock_without_an_interval_is_one_date() {
        let next = 700 * DAY;
        assert_eq!(
            billing_occurrences(next, None, None, next - DAY, next + DAY),
            vec![next]
        );
        assert_eq!(
            billing_occurrences(next, Some("weekly"), None, next - DAY, next + DAY),
            vec![next]
        );
        assert!(billing_occurrences(next, None, None, next + DAY, next + 2 * DAY).is_empty());
    }

    #[test]
    fn yearly_equivalent_follows_the_interval() {
        let p = |iv: &str| BillingPrice {
            minor: 19_900,
            currency: "CZK".into(),
            interval: iv.into(),
        };
        assert_eq!(p("monthly").yearly_minor(), Some(238_800));
        assert_eq!(p("quarterly").yearly_minor(), Some(79_600));
        assert_eq!(p("yearly").yearly_minor(), Some(19_900));
        assert_eq!(p("weekly").yearly_minor(), None);
    }

    #[test]
    fn a_row_from_an_older_node_still_decodes() {
        let row: BillingOverviewRow =
            serde_json::from_str(r#"{"hosting_id":"h1","domain":"a.cz"}"#).expect("decode");
        assert!(row.price.is_none() && row.charges.is_empty());
    }
}
