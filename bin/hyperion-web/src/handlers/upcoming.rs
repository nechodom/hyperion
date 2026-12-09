//! "Coming up" on the dashboard: what is scheduled for the next weeks.
//!
//! The rest of the dashboard says what is wrong now. This says what is about
//! to happen without anybody doing anything: a care report leaving for a
//! customer, a billing reminder, a certificate reaching its last day. It is
//! the answer to "do I have to remember anything this week?", built only from
//! dates the panel already holds — nothing here is a forecast.
//!
//! Lazy, like the care list beside it: the care dates live with each hosting,
//! so this asks every node and must not hold the page behind the slowest one.

use askama::Template;
use axum::{
    extract::State,
    response::{Html, IntoResponse, Response},
};
use hyperion_rpc::codec::{Request, Response as RpcResponse};
use hyperion_types::care_check::CareOverviewRow;
use hyperion_types::HostingSummary;

use crate::auth::AuthCtx;
use crate::error::AppError;
use crate::state::SharedState;

/// How far ahead the list looks.
const HORIZON_SECS: i64 = 31 * 86_400;
/// A certificate this close to its last day should have renewed already.
const CERT_LATE_SECS: i64 = 7 * 86_400;
/// Rows shown; the rest are counted in one closing line.
const ROWS: usize = 6;

#[derive(Template)]
#[template(path = "_upcoming_panel.html")]
struct UpcomingPanelTpl {
    rows: Vec<Upcoming>,
    /// Events inside the horizon that did not fit in `rows`.
    more: usize,
    /// Nodes whose care dates are missing, so an empty list is not read as
    /// "nothing is scheduled".
    unreachable: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Upcoming {
    /// Sort key, seconds since the epoch.
    pub at: i64,
    /// "Today", "Tomorrow" or a date.
    pub when: String,
    pub what: String,
    pub note: String,
    /// The event will not go as planned unless somebody acts.
    pub warn: bool,
    pub href: String,
}

/// GET /dashboard/upcoming-panel — lazily swapped into the dashboard.
pub async fn get_upcoming_panel(
    State(state): State<SharedState>,
    ctx: AuthCtx,
) -> Result<Response, AppError> {
    // A cluster-wide schedule: tenant roles get no column at all.
    if ctx.is_tenant_scoped() {
        return Ok(Html(String::new()).into_response());
    }
    let now = hyperion_types::now_secs();
    let period = hyperion_types::care_check::period_key(now);
    let (care, hostings) = tokio::join!(
        crate::handlers::care::collect_overview(&state, &ctx, &period),
        hyperion_rpc_client::call(&state.agent_socket, Request::HostingList),
    );
    let (care_rows, unreachable) = care;
    let hostings = match hostings {
        Ok(RpcResponse::HostingList(v)) => v,
        _ => Vec::new(),
    };
    let all = build_upcoming(now, &care_rows, &hostings);
    let more = all.len().saturating_sub(ROWS);
    let tpl = UpcomingPanelTpl {
        rows: all.into_iter().take(ROWS).collect(),
        more,
        unreachable,
    };
    Ok(Html(tpl.render()?).into_response())
}

/// Everything scheduled inside the horizon, soonest first.
///
/// Care reports and billing reminders that fall on the same day are one row
/// each: twelve sites on a monthly plan are one event for the operator, not
/// twelve.
pub(crate) fn build_upcoming(
    now: i64,
    care: &[CareOverviewRow],
    hostings: &[HostingSummary],
) -> Vec<Upcoming> {
    let end = now + HORIZON_SECS;
    let mut out: Vec<Upcoming> = Vec::new();

    // Care reports, grouped by the day they leave. One already due (its hour
    // has passed and the tick has not run, or something holds it) counts as
    // today rather than vanishing.
    let mut reports: std::collections::BTreeMap<i64, Vec<&CareOverviewRow>> =
        std::collections::BTreeMap::new();
    for r in care {
        if let Some(next) = &r.next_report {
            if next.at <= end {
                reports.entry(day(next.at.max(now))).or_default().push(r);
            }
        }
    }
    for (d, rows) in reports {
        let held = rows
            .iter()
            .filter(|r| r.next_report.as_ref().is_some_and(|n| n.hold.is_some()))
            .count();
        let unchecked = rows.iter().filter(|r| !r.is_complete()).count();
        let what = match rows.as_slice() {
            [one] => format!("Care report for {} goes to the customer", one.domain),
            many => format!("{} care reports go to customers", many.len()),
        };
        let (note, warn) = if held > 0 {
            (
                format!(
                    "{held} cannot be sent: no recipient, no mail relay or the site is not active"
                ),
                true,
            )
        } else if unchecked > 0 {
            (
                format!("{unchecked} not ready: the checks by hand are not finished"),
                true,
            )
        } else {
            ("Ready to send".to_string(), false)
        };
        let at = rows
            .iter()
            .filter_map(|r| r.next_report.as_ref().map(|n| n.at.max(now)))
            .min()
            .unwrap_or(d * 86_400);
        out.push(Upcoming {
            at,
            when: when_label(now, at),
            what,
            note,
            warn,
            href: "/packages".to_string(),
        });
    }

    // Billing reminders, grouped the same way.
    let mut bills: std::collections::BTreeMap<i64, Vec<&CareOverviewRow>> =
        std::collections::BTreeMap::new();
    for r in care {
        if let Some(at) = r.next_billing_at {
            if at > now && at <= end {
                bills.entry(day(at)).or_default().push(r);
            }
        }
    }
    for (_, rows) in bills {
        let at = rows
            .iter()
            .filter_map(|r| r.next_billing_at)
            .min()
            .unwrap_or(now);
        let (what, href) = match rows.as_slice() {
            [one] => (
                format!("Billing reminder for {}", one.domain),
                format!("/hostings/{}", one.hosting_id),
            ),
            many => (
                format!("{} billing reminders", many.len()),
                "/packages".to_string(),
            ),
        };
        out.push(Upcoming {
            at,
            when: when_label(now, at),
            what,
            note: "A reminder to you; nothing is switched off".to_string(),
            warn: false,
            href,
        });
    }

    // Certificates reaching their last day. Renewal is automatic and normally
    // long done by now, so a row here means it has not happened yet.
    for h in hostings {
        let Some(at) = h.cert_not_after else { continue };
        if at <= now || at > end {
            continue;
        }
        let late = at - now <= CERT_LATE_SECS;
        out.push(Upcoming {
            at,
            when: when_label(now, at),
            what: format!("Certificate for {} runs out", h.domain),
            note: if late {
                "It has not renewed by itself. Open the site and renew it".to_string()
            } else {
                "Renews by itself before then".to_string()
            },
            warn: late,
            href: format!("/hostings/{}", h.id.as_str()),
        });
    }

    out.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.what.cmp(&b.what)));
    out
}

/// Whole days since the epoch, UTC — the panel's dates are all UTC.
fn day(ts: i64) -> i64 {
    ts.div_euclid(86_400)
}

fn when_label(now: i64, at: i64) -> String {
    match day(at) - day(now) {
        d if d <= 0 => "Today".to_string(),
        1 => "Tomorrow".to_string(),
        _ => chrono::DateTime::from_timestamp(at, 0)
            .map(|d| d.format("%-d %b").to_string())
            .unwrap_or_else(|| "Soon".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperion_types::care_check::{CareNextReport, CareReportHold};

    /// 2026-11-26 12:00:00 UTC.
    const NOW: i64 = 1_795_694_400;
    const DAY: i64 = 86_400;

    fn care(domain: &str, done: usize, total: usize) -> CareOverviewRow {
        serde_json::from_value(serde_json::json!({
            "hosting_id": format!("id-{domain}"),
            "domain": domain,
            "packages": ["Care Plus"],
            "checks_done": done,
            "checks_total": total,
            "outstanding": if done < total { vec!["Forms and their delivery"] } else { vec![] },
            "prev_outstanding": 0,
        }))
        .expect("care row")
    }

    fn report(mut r: CareOverviewRow, at: i64, hold: Option<CareReportHold>) -> CareOverviewRow {
        r.next_report = Some(CareNextReport { at, hold });
        r
    }

    #[test]
    fn reports_on_one_day_are_one_row_that_says_what_is_missing() {
        let rows = vec![
            report(care("a.example", 4, 4), NOW + 5 * DAY, None),
            report(care("b.example", 1, 4), NOW + 5 * DAY + 60, None),
            report(care("c.example", 4, 4), NOW + 5 * DAY + 120, None),
        ];
        let up = build_upcoming(NOW, &rows, &[]);
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].what, "3 care reports go to customers");
        assert!(up[0].warn);
        assert!(up[0].note.starts_with("1 not ready"), "{}", up[0].note);
        assert_eq!(up[0].when, "1 Dec");
    }

    #[test]
    fn a_held_report_outranks_an_unfinished_check_and_a_lone_site_is_named() {
        let rows = vec![report(
            care("solo.example", 0, 4),
            NOW + DAY,
            Some(CareReportHold::NoRecipient),
        )];
        let up = build_upcoming(NOW, &rows, &[]);
        assert_eq!(
            up[0].what,
            "Care report for solo.example goes to the customer"
        );
        assert!(up[0].note.starts_with("1 cannot be sent"), "{}", up[0].note);
        assert_eq!(up[0].when, "Tomorrow");
    }

    #[test]
    fn a_report_already_due_is_today_and_one_past_the_horizon_is_left_out() {
        let rows = vec![
            report(care("due.example", 4, 4), NOW - 3_600, None),
            report(care("far.example", 4, 4), NOW + 40 * DAY, None),
        ];
        let up = build_upcoming(NOW, &rows, &[]);
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].when, "Today");
        assert_eq!(up[0].note, "Ready to send");
        assert!(!up[0].warn);
    }

    #[test]
    fn events_come_soonest_first_across_kinds() {
        let mut billed = care("bill.example", 4, 4);
        billed.next_billing_at = Some(NOW + 2 * DAY);
        let rows = vec![
            report(care("rep.example", 4, 4), NOW + 5 * DAY, None),
            billed,
        ];
        let up = build_upcoming(NOW, &rows, &[]);
        let whats: Vec<&str> = up.iter().map(|u| u.what.as_str()).collect();
        assert_eq!(
            whats,
            vec![
                "Billing reminder for bill.example",
                "Care report for rep.example goes to the customer"
            ]
        );
        assert_eq!(up[0].href, "/hostings/id-bill.example");
    }

    #[test]
    fn day_boundaries_are_utc() {
        // 23:59 the same UTC day is today; one minute later is tomorrow.
        let end_of_day = (day(NOW) + 1) * DAY - 60;
        assert_eq!(when_label(NOW, end_of_day), "Today");
        assert_eq!(when_label(NOW, end_of_day + 120), "Tomorrow");
        assert_eq!(when_label(NOW, NOW - DAY), "Today");
    }
}
