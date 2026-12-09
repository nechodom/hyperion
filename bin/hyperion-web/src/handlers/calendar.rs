//! The Calendar tab of the Overview: which hosting payments fall in a month,
//! what every hosting costs, and both of those as CSV.
//!
//! Nothing here charges anyone or moves a billing clock. Every node is asked
//! for its `BillingOverview` (prices and clocks live beside the hostings),
//! and each clock is projected onto the shown month — see
//! [`hyperion_types::billing_occurrences`] for why the stored date alone is
//! not enough.

use std::collections::{BTreeMap, HashMap};

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::header;
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::{Datelike, Local, NaiveDate, TimeZone};
use hyperion_rpc::codec::{Request, Response as RpcResponse};
use hyperion_state::capabilities::Capability;
use hyperion_types::calendar_entry::{parse_amount, parse_entries_csv, KIND_EVENT, KIND_HOSTING};
use hyperion_types::{
    billing_occurrences, BillingOverviewRow, BillingPrice, CalendarEntriesOp, CalendarEntry,
    CalendarEntryInput,
};
use serde::Deserialize;

use super::audit::csv_cell;
use crate::auth::AuthCtx;
use crate::error::AppError;
use crate::state::SharedState;

/// Payments shown inside one day cell before the rest fold into "+N more".
/// The full list is always in the table under the grid.
const CELL_ITEMS: usize = 3;

/// Whether a session gets the Calendar tab at all: it lists every site's
/// price across the cluster, so it follows the capability that already
/// guards prices and is closed to sessions scoped to some hostings.
pub(crate) fn may_see(ctx: &AuthCtx) -> bool {
    ctx.can(Capability::ProfilesManage) && !ctx.is_tenant_scoped()
}

#[derive(Deserialize, Default)]
pub struct CalendarQuery {
    #[serde(default)]
    month: Option<String>,
    #[serde(default)]
    what: Option<String>,
    /// Own entry to open in the form.
    #[serde(default)]
    edit: Option<i64>,
    /// What just happened, as a known code — never free text from the URL.
    #[serde(default)]
    done: Option<String>,
}

/// One hosting's billing row and the node it lives on.
pub(crate) struct SiteBilling {
    pub node: String,
    pub row: BillingOverviewRow,
}

/// One expected payment on one day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Payment {
    pub at: i64,
    pub date: NaiveDate,
    pub hosting_id: String,
    pub domain: String,
    pub node: String,
    /// "Hosting", or the care package's name.
    pub item: String,
    pub care: bool,
    /// `None` only for an own entry that carries no amount.
    pub price: Option<BillingPrice>,
    /// The operator's own entry, not one of Hyperion's clocks.
    pub own: bool,
    /// How it recurs: `monthly` / `quarterly` / `yearly`, or `none`. Kept
    /// beside the price because an entry with no amount still repeats.
    pub interval: String,
}

// ── Pure helpers ────────────────────────────────────────────────────────

/// `YYYY-MM` → (year, month). Anything else — missing, malformed, a month
/// that does not exist, a year no calendar here needs — is the current
/// month, so a hand-edited URL can never fail the page.
pub(crate) fn parse_month(s: Option<&str>, today: NaiveDate) -> (i32, u32) {
    let fallback = (today.year(), today.month());
    let Some((y, m)) = s.map(str::trim).and_then(|s| s.split_once('-')) else {
        return fallback;
    };
    match (y.parse::<i32>(), m.parse::<u32>()) {
        (Ok(y), Ok(m)) if (2000..=2100).contains(&y) && (1..=12).contains(&m) => (y, m),
        _ => fallback,
    }
}

fn shift_month(year: i32, month: u32, by: i32) -> (i32, u32) {
    let idx = year * 12 + (month as i32 - 1) + by;
    (idx.div_euclid(12), idx.rem_euclid(12) as u32 + 1)
}

fn month_key(year: i32, month: u32) -> String {
    format!("{year:04}-{month:02}")
}

/// Unix time of local midnight starting `date`. A midnight skipped by a
/// clock change falls back to the UTC reading rather than failing.
fn local_midnight(date: NaiveDate) -> i64 {
    let naive = date.and_time(chrono::NaiveTime::MIN);
    Local
        .from_local_datetime(&naive)
        .earliest()
        .map_or_else(|| naive.and_utc().timestamp(), |d| d.timestamp())
}

fn local_date(ts: i64) -> NaiveDate {
    Local
        .timestamp_opt(ts, 0)
        .single()
        .map_or_else(|| Local::now().date_naive(), |d| d.date_naive())
}

/// Each priced clock of one site: (item name, is care, price, next, start).
fn clocks(
    row: &BillingOverviewRow,
) -> Vec<(String, bool, &BillingPrice, Option<i64>, Option<i64>)> {
    let mut out = Vec::new();
    if let Some(p) = &row.price {
        out.push((
            "Hosting".to_string(),
            false,
            p,
            row.next_billing_at,
            row.applied_at,
        ));
    }
    for c in &row.charges {
        if let Some(p) = &c.price {
            out.push((c.name.clone(), true, p, c.next_billing_at, c.since));
        }
    }
    out
}

/// Every payment that falls in `[from, to)`, oldest first.
pub(crate) fn payments_between(sites: &[SiteBilling], from: i64, to: i64) -> Vec<Payment> {
    let mut out = Vec::new();
    for s in sites {
        for (item, care, price, next, start) in clocks(&s.row) {
            let Some(next) = next else { continue };
            for at in billing_occurrences(next, Some(&price.interval), start, from, to) {
                out.push(Payment {
                    at,
                    date: local_date(at),
                    hosting_id: s.row.hosting_id.clone(),
                    domain: s.row.domain.clone(),
                    node: s.node.clone(),
                    item: item.clone(),
                    care,
                    price: Some(price.clone()),
                    own: false,
                    interval: price.interval.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        a.at.cmp(&b.at)
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.item.cmp(&b.item))
    });
    out
}

/// The payments of one calendar month, in the panel's local time.
pub(crate) fn month_payments(sites: &[SiteBilling], year: i32, month: u32) -> Vec<Payment> {
    let Some(first) = NaiveDate::from_ymd_opt(year, month, 1) else {
        return Vec::new();
    };
    let (ny, nm) = shift_month(year, month, 1);
    let Some(next_first) = NaiveDate::from_ymd_opt(ny, nm, 1) else {
        return Vec::new();
    };
    payments_between(sites, local_midnight(first), local_midnight(next_first))
}

/// Sums per currency, sorted by currency. Never one number across two
/// currencies: that would be a wrong figure quoted with confidence.
pub(crate) fn totals<'a>(parts: impl IntoIterator<Item = (&'a str, i64)>) -> Vec<(String, i64)> {
    let mut by: BTreeMap<String, i64> = BTreeMap::new();
    for (currency, minor) in parts {
        *by.entry(currency.to_string()).or_default() += minor;
    }
    by.into_iter().collect()
}

/// `1234567` minor → `"12 345.67"`.
fn decimal(minor: i64, group: bool) -> String {
    let sign = if minor < 0 { "-" } else { "" };
    let abs = minor.unsigned_abs();
    let whole = (abs / 100).to_string();
    let whole = if group {
        let mut g = String::new();
        for (i, ch) in whole.chars().enumerate() {
            if i > 0 && (whole.len() - i) % 3 == 0 {
                g.push('\u{a0}');
            }
            g.push(ch);
        }
        g
    } else {
        whole
    };
    format!("{sign}{whole}.{:02}", abs % 100)
}

fn money(minor: i64, currency: &str) -> String {
    format!("{} {currency}", decimal(minor, true))
}

fn interval_word(interval: &str) -> &str {
    match interval {
        "monthly" => "month",
        "quarterly" => "quarter",
        "yearly" => "year",
        other => other,
    }
}

fn price_label(p: &BillingPrice) -> String {
    format!(
        "{} / {}",
        money(p.minor, &p.currency),
        interval_word(&p.interval)
    )
}

fn totals_label(t: &[(String, i64)]) -> String {
    t.iter()
        .map(|(c, m)| money(*m, c))
        .collect::<Vec<_>>()
        .join(" + ")
}

// ── Collection ──────────────────────────────────────────────────────────

/// Every live hosting's billing row across the cluster, plus the names of
/// the nodes that did not answer. A node on a version that predates the
/// request counts as not answering: its sites are missing, and the page must
/// say so rather than show a month with fewer payments.
pub(crate) async fn collect_billing(state: &SharedState) -> (Vec<SiteBilling>, Vec<String>) {
    let mut sites: Vec<SiteBilling> = Vec::new();
    let mut unreachable: Vec<String> = Vec::new();

    let master = match hyperion_rpc_client::call(&state.agent_socket, Request::AgentInfo).await {
        Ok(RpcResponse::AgentInfo(i)) => i.hostname,
        _ => "this server".to_string(),
    };
    match hyperion_rpc_client::call(&state.agent_socket, Request::BillingOverview).await {
        Ok(RpcResponse::BillingOverview(v)) => sites.extend(v.into_iter().map(|row| SiteBilling {
            node: master.clone(),
            row,
        })),
        _ => unreachable.push("this server".to_string()),
    }

    let nodes = crate::dispatcher::cached_nodes(state)
        .await
        .unwrap_or_default();
    if !nodes.is_empty() {
        let (answered, failed) =
            crate::dispatcher::fan_out_reporting(state, nodes, Request::BillingOverview).await;
        for (node, resp) in answered {
            let label = super::care::node_label(&node);
            match resp {
                RpcResponse::BillingOverview(v) => {
                    sites.extend(v.into_iter().map(|row| SiteBilling {
                        node: label.clone(),
                        row,
                    }));
                }
                _ => unreachable.push(label),
            }
        }
        for (node, _) in failed {
            unreachable.push(super::care::node_label(&node));
        }
    }

    sites.sort_by(|a, b| a.row.domain.cmp(&b.row.domain));
    unreachable.sort();
    unreachable.dedup();
    (sites, unreachable)
}

/// Master profile id → name. The profile table lives on the master only.
async fn profile_names(state: &SharedState) -> HashMap<i64, String> {
    match hyperion_rpc_client::call(&state.agent_socket, Request::ProfileList).await {
        Ok(RpcResponse::ProfileList(v)) => v.into_iter().map(|p| (p.id, p.name)).collect(),
        _ => HashMap::new(),
    }
}

// ── Page ────────────────────────────────────────────────────────────────

struct CellItem {
    own: bool,
    hosting_id: String,
    domain: String,
    amount: String,
    item: String,
    care: bool,
}

struct DayCell {
    /// 0 = a blank cell before the 1st or after the last day.
    day: u32,
    today: bool,
    past: bool,
    items: Vec<CellItem>,
    more: usize,
    count: usize,
}

struct PaymentRow {
    date: String,
    weekday: &'static str,
    past: bool,
    hosting_id: String,
    domain: String,
    node: String,
    item: String,
    care: bool,
    own: bool,
    amount: String,
    interval: String,
}

struct SiteRow {
    /// A hosting paid for elsewhere, from the operator's own entries.
    external: bool,
    hosting_id: String,
    domain: String,
    node: String,
    suspended: bool,
    profile: String,
    price: String,
    /// "Care Plus — 490.00 CZK / month", one per package held.
    care: Vec<String>,
    next: String,
    yearly: String,
}

#[derive(Template)]
#[template(path = "calendar.html")]
struct CalendarTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    show_calendar: bool,
    tab: &'static str,
    month_name: String,
    month: String,
    prev: String,
    next: String,
    is_current: bool,
    weeks: Vec<Vec<DayCell>>,
    payments: Vec<PaymentRow>,
    month_total: String,
    unreachable: Vec<String>,
    multi_node: bool,
    sites: Vec<SiteRow>,
    unpriced: usize,
    yearly_total: String,
    csrf: String,
    flash: Option<&'static str>,
    error: Option<String>,
    own: Vec<OwnRow>,
    form: FormView,
    import_csv: String,
    preview: Option<Preview>,
}

const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

fn build_weeks(year: i32, month: u32, today: NaiveDate, pays: &[Payment]) -> Vec<Vec<DayCell>> {
    let Some(first) = NaiveDate::from_ymd_opt(year, month, 1) else {
        return Vec::new();
    };
    let blank = || DayCell {
        day: 0,
        today: false,
        past: false,
        items: Vec::new(),
        more: 0,
        count: 0,
    };
    let mut cells: Vec<DayCell> = (0..first.weekday().num_days_from_monday())
        .map(|_| blank())
        .collect();
    let mut date = first;
    while date.month() == month {
        let of_day: Vec<&Payment> = pays.iter().filter(|p| p.date == date).collect();
        cells.push(DayCell {
            day: date.day(),
            today: date == today,
            past: date < today,
            count: of_day.len(),
            more: of_day.len().saturating_sub(CELL_ITEMS),
            items: of_day
                .iter()
                .take(CELL_ITEMS)
                .map(|p| CellItem {
                    hosting_id: p.hosting_id.clone(),
                    domain: p.domain.clone(),
                    amount: amount_label(&p.price),
                    own: p.own,
                    item: p.item.clone(),
                    care: p.care,
                })
                .collect(),
        });
        let Some(next) = date.succ_opt() else { break };
        date = next;
    }
    while cells.len() % 7 != 0 {
        cells.push(blank());
    }
    let mut weeks = Vec::new();
    let mut it = cells.into_iter();
    loop {
        let week: Vec<DayCell> = it.by_ref().take(7).collect();
        if week.is_empty() {
            break;
        }
        weeks.push(week);
    }
    weeks
}

/// The soonest payment of a site from `from` on, as a date.
fn next_payment(site: &SiteBilling, from: i64) -> Option<i64> {
    // 366 days ahead covers one full cycle of the longest interval.
    payments_between(std::slice::from_ref(site), from, from + 366 * 86400)
        .first()
        .map(|p| p.at)
}

fn site_rows(sites: &[SiteBilling], names: &HashMap<i64, String>, today0: i64) -> Vec<SiteRow> {
    sites
        .iter()
        .map(|s| {
            let r = &s.row;
            let yearly = totals(
                clocks(r)
                    .iter()
                    .filter_map(|(_, _, p, _, _)| Some((p.currency.as_str(), p.yearly_minor()?))),
            );
            SiteRow {
                external: false,
                hosting_id: r.hosting_id.clone(),
                domain: r.domain.clone(),
                node: s.node.clone(),
                suspended: r.state == "suspended",
                profile: r
                    .profile_id
                    .and_then(|id| names.get(&id).cloned())
                    .unwrap_or_else(|| "—".into()),
                price: r.price.as_ref().map_or_else(|| "—".into(), price_label),
                care: r
                    .charges
                    .iter()
                    .map(|c| match &c.price {
                        Some(p) => format!("{} — {}", c.name, price_label(p)),
                        None => c.name.clone(),
                    })
                    .collect(),
                next: next_payment(s, today0).map_or_else(
                    || "—".into(),
                    |t| local_date(t).format("%-d %b %Y").to_string(),
                ),
                yearly: if yearly.is_empty() {
                    "—".into()
                } else {
                    totals_label(&yearly)
                },
            }
        })
        .collect()
}

// ── Own entries ─────────────────────────────────────────────────────────

struct OwnRow {
    id: i64,
    name: String,
    event: bool,
    date: String,
    repeat: &'static str,
    amount: String,
    next: String,
    note: String,
}

/// The add / edit form, holding what was typed so a refused save does not
/// wipe it.
#[derive(Default)]
struct FormView {
    open: bool,
    id: String,
    name: String,
    kind: String,
    date: String,
    repeat: String,
    amount: String,
    currency: String,
    note: String,
}

struct PreviewRow {
    name: String,
    event: bool,
    date: String,
    repeat: &'static str,
    amount: String,
    note: String,
}

/// What an import would do, shown before anything is saved.
struct Preview {
    rows: Vec<PreviewRow>,
    /// (line in the pasted text, why it was refused).
    errors: Vec<(usize, String)>,
}

/// What the page shows besides the calendar itself.
#[derive(Default)]
struct PageExtra {
    flash: Option<&'static str>,
    error: Option<String>,
    edit: Option<i64>,
    form: Option<FormView>,
    import_csv: String,
    preview: Option<Preview>,
}

fn repeat_word(repeat: &str) -> &'static str {
    match repeat {
        "monthly" => "Monthly",
        "quarterly" => "Quarterly",
        "yearly" => "Yearly",
        _ => "Once",
    }
}

fn entry_price(e: &CalendarEntry) -> Option<BillingPrice> {
    Some(BillingPrice {
        minor: e.amount_minor?,
        currency: e.currency.clone()?,
        interval: e.repeat.clone(),
    })
}

fn amount_label(p: &Option<BillingPrice>) -> String {
    p.as_ref()
        .map_or_else(|| "—".into(), |p| money(p.minor, &p.currency))
}

/// "per month" / "once" under a payment.
fn cadence_label(p: &Payment) -> String {
    match p.interval.as_str() {
        "monthly" | "quarterly" | "yearly" => format!("per {}", interval_word(&p.interval)),
        _ => "once".into(),
    }
}

/// The operator's own entries that fall in `[from, to)`, as payments.
pub(crate) fn own_payments(
    entries: &[CalendarEntry],
    from: NaiveDate,
    to: NaiveDate,
) -> Vec<Payment> {
    let mut out = Vec::new();
    for e in entries {
        for date in e.dates_between(from, to) {
            out.push(Payment {
                at: local_midnight(date),
                date,
                hosting_id: String::new(),
                domain: e.name.clone(),
                node: String::new(),
                item: if e.kind == KIND_EVENT {
                    "Event".into()
                } else {
                    "External hosting".into()
                },
                care: false,
                price: entry_price(e),
                own: true,
                interval: e.repeat.clone(),
            });
        }
    }
    out
}

/// One month's payments: Hyperion's clocks and the own entries together.
fn month_all(
    sites: &[SiteBilling],
    entries: &[CalendarEntry],
    year: i32,
    month: u32,
) -> Vec<Payment> {
    let mut pays = month_payments(sites, year, month);
    let (ny, nm) = shift_month(year, month, 1);
    if let (Some(from), Some(to)) = (
        NaiveDate::from_ymd_opt(year, month, 1),
        NaiveDate::from_ymd_opt(ny, nm, 1),
    ) {
        pays.extend(own_payments(entries, from, to));
    }
    pays.sort_by(|a, b| {
        a.date
            .cmp(&b.date)
            .then_with(|| a.own.cmp(&b.own))
            .then_with(|| a.at.cmp(&b.at))
            .then_with(|| a.domain.cmp(&b.domain))
    });
    pays
}

async fn entries_call(
    state: &SharedState,
    ctx: &AuthCtx,
    op: CalendarEntriesOp,
) -> Result<Vec<CalendarEntry>, String> {
    let req = Request::CalendarEntries {
        op,
        actor: ctx.username.clone(),
    };
    match hyperion_rpc_client::call(&state.agent_socket, req).await {
        Ok(RpcResponse::CalendarEntries(v)) => Ok(v),
        Ok(RpcResponse::Error(e)) => Err(e.to_string()),
        Ok(_) => Err("unexpected answer from the agent".into()),
        Err(e) => Err(format!("agent unreachable: {e}")),
    }
}

fn form_of(e: &CalendarEntry) -> FormView {
    FormView {
        open: true,
        id: e.id.to_string(),
        name: e.name.clone(),
        kind: e.kind.clone(),
        date: e.date.clone(),
        repeat: e.repeat.clone(),
        amount: e
            .amount_minor
            .map(|m| decimal(m, false))
            .unwrap_or_default(),
        currency: e.currency.clone().unwrap_or_default(),
        note: e.note.clone(),
    }
}

/// External hostings from the own entries, as price-list rows.
fn external_rows(entries: &[CalendarEntry], today: NaiveDate) -> Vec<SiteRow> {
    entries
        .iter()
        .filter(|e| e.kind == KIND_HOSTING)
        .map(|e| {
            let price = entry_price(e);
            SiteRow {
                external: true,
                hosting_id: String::new(),
                domain: e.name.clone(),
                node: "external".into(),
                suspended: false,
                profile: "—".into(),
                price: match &price {
                    Some(p) if p.interval == "none" => {
                        format!("{} once", money(p.minor, &p.currency))
                    }
                    Some(p) => price_label(p),
                    None => "—".into(),
                },
                care: Vec::new(),
                next: e
                    .next_on_or_after(today)
                    .map_or_else(|| "—".into(), |d| d.format("%-d %b %Y").to_string()),
                yearly: match (e.yearly_minor(), &e.currency) {
                    (Some(m), Some(c)) => money(m, c),
                    _ => "—".into(),
                },
            }
        })
        .collect()
}

/// Yearly cost of the external hostings, as (currency, minor) parts.
fn external_yearly(entries: &[CalendarEntry]) -> Vec<(&str, i64)> {
    entries
        .iter()
        .filter(|e| e.kind == KIND_HOSTING)
        .filter_map(|e| Some((e.currency.as_deref()?, e.yearly_minor()?)))
        .collect()
}

// ── Page ────────────────────────────────────────────────────────────────

async fn render_page(
    state: &SharedState,
    ctx: &AuthCtx,
    month_param: Option<&str>,
    extra: PageExtra,
) -> Result<Response, AppError> {
    let today = Local::now().date_naive();
    let (year, month) = parse_month(month_param, today);
    let ((sites, unreachable), names, nodes, entries) = tokio::join!(
        collect_billing(state),
        profile_names(state),
        crate::dispatcher::cached_nodes(state),
        entries_call(state, ctx, CalendarEntriesOp::List),
    );
    // An agent that predates own entries has none; the calendar still works.
    let entries = entries.unwrap_or_default();
    let pays = month_all(&sites, &entries, year, month);
    let month_total = totals(
        pays.iter()
            .filter_map(|p| p.price.as_ref())
            .map(|p| (p.currency.as_str(), p.minor)),
    );
    let yearly_total = totals(
        sites
            .iter()
            .flat_map(|s| {
                clocks(&s.row)
                    .into_iter()
                    .filter_map(|(_, _, p, _, _)| Some((p.currency.as_str(), p.yearly_minor()?)))
            })
            .chain(external_yearly(&entries)),
    );
    let (py, pm) = shift_month(year, month, -1);
    let (ny, nm) = shift_month(year, month, 1);
    let key = month_key(year, month);

    let form = extra.form.unwrap_or_else(|| {
        extra
            .edit
            .and_then(|id| entries.iter().find(|e| e.id == id))
            .map(form_of)
            .unwrap_or_else(|| FormView {
                kind: KIND_HOSTING.into(),
                repeat: "yearly".into(),
                currency: "CZK".into(),
                ..FormView::default()
            })
    });
    let mut site_list = site_rows(&sites, &names, local_midnight(today));
    site_list.extend(external_rows(&entries, today));
    site_list.sort_by(|a, b| a.domain.cmp(&b.domain));

    let tpl = CalendarTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "dashboard",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        show_calendar: true,
        tab: "calendar",
        month_name: super::care::month_label(&key),
        prev: month_key(py, pm),
        next: month_key(ny, nm),
        is_current: (year, month) == (today.year(), today.month()),
        weeks: build_weeks(year, month, today, &pays),
        payments: pays
            .iter()
            .map(|p| PaymentRow {
                date: p.date.format("%-d %b").to_string(),
                weekday: WEEKDAYS[p.date.weekday().num_days_from_monday() as usize],
                past: p.date < today,
                hosting_id: p.hosting_id.clone(),
                domain: p.domain.clone(),
                node: p.node.clone(),
                item: p.item.clone(),
                care: p.care,
                amount: amount_label(&p.price),
                own: p.own,
                interval: cadence_label(p),
            })
            .collect(),
        month_total: totals_label(&month_total),
        month: key,
        unreachable,
        multi_node: nodes.map(|n| !n.is_empty()).unwrap_or(false),
        unpriced: sites.iter().filter(|s| clocks(&s.row).is_empty()).count(),
        sites: site_list,
        yearly_total: totals_label(&yearly_total),
        csrf: super::session_csrf_token(state, ctx),
        flash: extra.flash,
        error: extra.error,
        own: entries
            .iter()
            .map(|e| OwnRow {
                id: e.id,
                name: e.name.clone(),
                event: e.kind == KIND_EVENT,
                date: e
                    .first_date()
                    .map_or_else(|| e.date.clone(), |d| d.format("%-d %b %Y").to_string()),
                repeat: repeat_word(&e.repeat),
                amount: amount_label(&entry_price(e)),
                next: e
                    .next_on_or_after(today)
                    .map_or_else(|| "—".into(), |d| d.format("%-d %b %Y").to_string()),
                note: e.note.clone(),
            })
            .collect(),
        form,
        import_csv: extra.import_csv,
        preview: extra.preview,
    };
    Ok(Html(tpl.render()?).into_response())
}

/// GET /calendar — the Calendar tab of the Overview.
pub async fn get_calendar(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Query(q): Query<CalendarQuery>,
) -> Result<Response, AppError> {
    if !may_see(&ctx) {
        return Ok(Redirect::to("/?flash_error=admin+role+required").into_response());
    }
    let flash = match q.done.as_deref() {
        Some("saved") => Some("Entry saved."),
        Some("deleted") => Some("Entry deleted."),
        Some("imported") => Some("Entries imported."),
        _ => None,
    };
    render_page(
        &state,
        &ctx,
        q.month.as_deref(),
        PageExtra {
            flash,
            edit: q.edit,
            ..PageExtra::default()
        },
    )
    .await
}

#[derive(Deserialize, Default)]
pub struct EntryForm {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    date: String,
    #[serde(default)]
    repeat: String,
    #[serde(default)]
    amount: String,
    #[serde(default)]
    currency: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    month: String,
}

#[derive(Deserialize)]
pub struct EntryDeleteForm {
    id: i64,
    #[serde(default)]
    month: String,
}

#[derive(Deserialize, Default)]
pub struct ImportForm {
    #[serde(default)]
    csv: String,
    /// `1` = the preview was seen; save.
    #[serde(default)]
    confirm: String,
    #[serde(default)]
    month: String,
}

/// Where a finished change lands: the month the operator was looking at.
fn back_to(month: &str, done: &str) -> Redirect {
    // `month` came from a form: only a well-formed key goes back in the URL.
    let ok = month.len() == 7
        && month.bytes().enumerate().all(|(i, b)| {
            if i == 4 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
    Redirect::to(&if ok {
        format!("/calendar?month={month}&done={done}#own")
    } else {
        format!("/calendar?done={done}#own")
    })
}

/// POST /calendar/entries/save — add an own entry, or replace one.
pub async fn post_entry_save(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(f): Form<EntryForm>,
) -> Result<Response, AppError> {
    if !may_see(&ctx) {
        return Err(AppError::Forbidden);
    }
    let id = f.id.trim().parse::<i64>().ok();
    let outcome = match parse_amount(&f.amount) {
        Err(e) => Err(e),
        Ok(amount_minor) => {
            let input = CalendarEntryInput {
                name: f.name.clone(),
                kind: f.kind.clone(),
                date: f.date.clone(),
                repeat: f.repeat.clone(),
                amount_minor,
                currency: Some(f.currency.clone()),
                note: f.note.clone(),
            };
            entries_call(&state, &ctx, CalendarEntriesOp::Save { id, input })
                .await
                .map(|_| ())
        }
    };
    match outcome {
        Ok(()) => Ok(back_to(&f.month, "saved").into_response()),
        // Refused: the page again, with what was typed still in the form.
        Err(e) => {
            render_page(
                &state,
                &ctx,
                Some(&f.month),
                PageExtra {
                    error: Some(format!("Entry not saved: {e}.")),
                    form: Some(FormView {
                        open: true,
                        id: f.id,
                        name: f.name,
                        kind: f.kind,
                        date: f.date,
                        repeat: f.repeat,
                        amount: f.amount,
                        currency: f.currency,
                        note: f.note,
                    }),
                    ..PageExtra::default()
                },
            )
            .await
        }
    }
}

/// POST /calendar/entries/delete
pub async fn post_entry_delete(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(f): Form<EntryDeleteForm>,
) -> Result<Response, AppError> {
    if !may_see(&ctx) {
        return Err(AppError::Forbidden);
    }
    match entries_call(&state, &ctx, CalendarEntriesOp::Delete { id: f.id }).await {
        Ok(_) => Ok(back_to(&f.month, "deleted").into_response()),
        Err(e) => {
            render_page(
                &state,
                &ctx,
                Some(&f.month),
                PageExtra {
                    error: Some(format!("Entry not deleted: {e}.")),
                    ..PageExtra::default()
                },
            )
            .await
        }
    }
}

/// POST /calendar/entries/import — first a preview, then (with `confirm`)
/// the save. Nothing is stored while any line is refused.
pub async fn post_entries_import(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(f): Form<ImportForm>,
) -> Result<Response, AppError> {
    if !may_see(&ctx) {
        return Err(AppError::Forbidden);
    }
    let (rows, errors) = parse_entries_csv(&f.csv);
    let mut error = None;
    if f.confirm == "1" && errors.is_empty() {
        match entries_call(
            &state,
            &ctx,
            CalendarEntriesOp::Import { rows: rows.clone() },
        )
        .await
        {
            Ok(_) => return Ok(back_to(&f.month, "imported").into_response()),
            Err(e) => error = Some(format!("Nothing imported: {e}.")),
        }
    }
    let preview = Preview {
        rows: rows
            .iter()
            .map(|r| PreviewRow {
                name: r.name.clone(),
                event: r.kind == KIND_EVENT,
                date: r.date.clone(),
                repeat: repeat_word(&r.repeat),
                amount: match (r.amount_minor, &r.currency) {
                    (Some(m), Some(c)) => money(m, c),
                    _ => "—".into(),
                },
                note: r.note.clone(),
            })
            .collect(),
        errors: errors.into_iter().map(|e| (e.line, e.message)).collect(),
    };
    render_page(
        &state,
        &ctx,
        Some(&f.month),
        PageExtra {
            error,
            import_csv: f.csv,
            preview: Some(preview),
            ..PageExtra::default()
        },
    )
    .await
}

// ── CSV export ──────────────────────────────────────────────────────────

fn iso_date(ts: i64) -> String {
    local_date(ts).format("%Y-%m-%d").to_string()
}

/// The price list: one line per priced item (the hosting itself, each care
/// package), and one line for a site with no price at all so it is not
/// mistaken for a site that does not exist.
pub(crate) fn sites_csv(
    sites: &[SiteBilling],
    names: &HashMap<i64, String>,
    today0: i64,
) -> String {
    let mut out = String::from(
        "domain,server,state,profile,item,amount,currency,interval,yearly_amount,next_payment\n",
    );
    for s in sites {
        let r = &s.row;
        let profile = r
            .profile_id
            .and_then(|id| names.get(&id).cloned())
            .unwrap_or_default();
        let head = [
            csv_cell(&r.domain),
            csv_cell(&s.node),
            csv_cell(&r.state),
            csv_cell(&profile),
        ]
        .join(",");
        let items = clocks(r);
        if items.is_empty() {
            out.push_str(&format!("{head},{},,,,,\n", csv_cell("")));
            continue;
        }
        for (item, _, price, next, start) in items {
            let next = next
                .and_then(|n| {
                    billing_occurrences(
                        n,
                        Some(&price.interval),
                        start,
                        today0,
                        today0 + 366 * 86400,
                    )
                    .first()
                    .copied()
                })
                .map(iso_date)
                .unwrap_or_default();
            let cells = [
                head.clone(),
                csv_cell(&item),
                decimal(price.minor, false),
                csv_cell(&price.currency),
                csv_cell(&price.interval),
                price
                    .yearly_minor()
                    .map(|m| decimal(m, false))
                    .unwrap_or_default(),
                next,
            ];
            out.push_str(&cells.join(","));
            out.push('\n');
        }
    }
    out
}

/// External hostings from the own entries, as price-list CSV lines (same
/// columns as [`sites_csv`], no header).
pub(crate) fn external_csv(entries: &[CalendarEntry], today: NaiveDate) -> String {
    let mut out = String::new();
    for e in entries.iter().filter(|e| e.kind == KIND_HOSTING) {
        let cells = [
            csv_cell(&e.name),
            csv_cell("external"),
            csv_cell(""),
            csv_cell(""),
            csv_cell(if e.note.is_empty() {
                "External hosting"
            } else {
                &e.note
            }),
            e.amount_minor
                .map(|m| decimal(m, false))
                .unwrap_or_default(),
            csv_cell(e.currency.as_deref().unwrap_or("")),
            csv_cell(&e.repeat),
            e.yearly_minor()
                .map(|m| decimal(m, false))
                .unwrap_or_default(),
            e.next_on_or_after(today)
                .map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_default(),
        ];
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

/// The payments of one month, one line each.
pub(crate) fn month_csv(pays: &[Payment]) -> String {
    let mut out = String::from("date,domain,server,item,amount,currency,interval\n");
    for p in pays {
        let cells = [
            p.date.format("%Y-%m-%d").to_string(),
            csv_cell(&p.domain),
            csv_cell(&p.node),
            csv_cell(&p.item),
            p.price
                .as_ref()
                .map(|x| decimal(x.minor, false))
                .unwrap_or_default(),
            csv_cell(p.price.as_ref().map_or("", |x| x.currency.as_str())),
            csv_cell(&p.interval),
        ];
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

/// GET /calendar/export?what=sites|month[&month=YYYY-MM] — CSV download.
pub async fn get_export(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Query(q): Query<CalendarQuery>,
) -> Result<Response, AppError> {
    if !may_see(&ctx) {
        return Ok(Redirect::to("/?flash_error=admin+role+required").into_response());
    }
    let today = Local::now().date_naive();
    let (sites, unreachable) = collect_billing(&state).await;
    // An export that silently lacks a server's sites would be filed as the
    // whole truth. Refuse it and say which server is missing.
    if !unreachable.is_empty() {
        return Err(AppError::Internal(format!(
            "export not produced: no answer from {} — its sites would be missing",
            unreachable.join(", ")
        )));
    }
    let entries = entries_call(&state, &ctx, CalendarEntriesOp::List)
        .await
        .unwrap_or_default();
    let (name, body) = if q.what.as_deref() == Some("month") {
        let (year, month) = parse_month(q.month.as_deref(), today);
        (
            format!("payments-{}.csv", month_key(year, month)),
            month_csv(&month_all(&sites, &entries, year, month)),
        )
    } else {
        let names = profile_names(&state).await;
        (
            format!("hosting-prices-{}.csv", today.format("%Y-%m-%d")),
            sites_csv(&sites, &names, local_midnight(today)) + &external_csv(&entries, today),
        )
    };
    // BOM so a spreadsheet opens the UTF-8 names (Kč, diacritics) correctly.
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        format!("\u{feff}{body}"),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperion_types::BillingCharge;

    const DAY: i64 = 86400;

    fn price(minor: i64, currency: &str, interval: &str) -> BillingPrice {
        BillingPrice {
            minor,
            currency: currency.into(),
            interval: interval.into(),
        }
    }

    fn site(domain: &str, p: Option<BillingPrice>, next: Option<i64>) -> SiteBilling {
        SiteBilling {
            node: "s1".into(),
            row: BillingOverviewRow {
                hosting_id: format!("id-{domain}"),
                domain: domain.into(),
                state: "active".into(),
                profile_id: None,
                price: p,
                next_billing_at: next,
                applied_at: None,
                charges: Vec::new(),
            },
        }
    }

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    #[test]
    fn a_bad_month_is_the_current_month() {
        let today = d(2026, 11, 30);
        for bad in [
            None,
            Some(""),
            Some("abc"),
            Some("2026-13"),
            Some("2026-00"),
            Some("0000-01"),
            Some("99999-01"),
            Some("2026-1-1"),
        ] {
            assert_eq!(parse_month(bad, today), (2026, 11), "{bad:?}");
        }
        assert_eq!(parse_month(Some("2027-02"), today), (2027, 2));
        assert_eq!(parse_month(Some(" 2026-07 "), today), (2026, 7));
    }

    #[test]
    fn months_step_across_the_year() {
        assert_eq!(shift_month(2026, 12, 1), (2027, 1));
        assert_eq!(shift_month(2026, 1, -1), (2025, 12));
        assert_eq!(shift_month(2026, 6, 0), (2026, 6));
    }

    #[test]
    fn a_month_shows_the_payment_the_sweep_already_stepped_past() {
        // Due on the 15th at noon; the reminder went out and the clock now
        // reads 30 days later, in the next month.
        let due = local_midnight(d(2026, 11, 15)) + 12 * 3600;
        let sites = [
            site(
                "a.cz",
                Some(price(19_900, "CZK", "monthly")),
                Some(due + 30 * DAY),
            ),
            // A price with no clock is in the price list, not on the calendar.
            site("b.cz", Some(price(5_000, "CZK", "yearly")), None),
            site("c.cz", None, None),
        ];
        let got = month_payments(&sites, 2026, 11);
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].domain.as_str(), got[0].date),
            ("a.cz", d(2026, 11, 15))
        );
        assert_eq!(got[0].item, "Hosting");
        // The stored date itself lands in December.
        let dec = month_payments(&sites, 2026, 12);
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].date, d(2026, 12, 15));
    }

    #[test]
    fn a_care_package_is_its_own_payment_and_starts_at_its_start() {
        let mut s = site("a.cz", None, None);
        let start = local_midnight(d(2026, 11, 10));
        s.row.charges.push(BillingCharge {
            name: "Care Plus".into(),
            price: Some(price(49_000, "CZK", "monthly")),
            next_billing_at: Some(start + 30 * DAY),
            since: Some(start),
        });
        s.row.charges.push(BillingCharge {
            name: "Free watch".into(),
            price: None,
            next_billing_at: None,
            since: Some(start),
        });
        let sites = [s];
        // The start day is not a payment; the first one is a cycle later.
        assert!(month_payments(&sites, 2026, 11).is_empty());
        assert!(month_payments(&sites, 2026, 10).is_empty());
        let dec = month_payments(&sites, 2026, 12);
        assert_eq!(dec.len(), 1);
        assert!(dec[0].care && dec[0].item == "Care Plus");
        assert_eq!(dec[0].date, d(2026, 12, 10));
    }

    #[test]
    fn totals_never_mix_currencies() {
        let t = totals([("CZK", 100), ("EUR", 5), ("CZK", 250)]);
        assert_eq!(t, vec![("CZK".to_string(), 350), ("EUR".to_string(), 5)]);
        assert_eq!(totals_label(&t), "3.50 CZK + 0.05 EUR");
        assert!(totals(std::iter::empty::<(&str, i64)>()).is_empty());
    }

    #[test]
    fn money_is_grouped_and_keeps_its_minor_units() {
        assert_eq!(decimal(1_234_567, true), "12\u{a0}345.67");
        assert_eq!(decimal(1_234_567, false), "12345.67");
        assert_eq!(decimal(5, false), "0.05");
        assert_eq!(decimal(100_000, true), "1\u{a0}000.00");
    }

    #[test]
    fn the_grid_is_whole_weeks_starting_monday() {
        // November 2026 starts on a Sunday and has 30 days: 6 blanks + 30
        // days + 6 blanks = 6 weeks.
        let weeks = build_weeks(2026, 11, d(2026, 11, 30), &[]);
        assert_eq!(weeks.len(), 6);
        assert!(weeks.iter().all(|w| w.len() == 7));
        assert_eq!(weeks[0][6].day, 1);
        assert_eq!(weeks[0][5].day, 0);
        let last = weeks.iter().flatten().find(|c| c.day == 30).unwrap();
        assert!(last.today && !last.past);
        assert!(weeks.iter().flatten().find(|c| c.day == 29).unwrap().past);
    }

    #[test]
    fn a_crowded_day_folds_into_more() {
        let at = local_midnight(d(2026, 11, 5)) + 3600;
        let sites: Vec<SiteBilling> = (0..5)
            .map(|i| {
                site(
                    &format!("s{i}.cz"),
                    Some(price(100, "CZK", "yearly")),
                    Some(at),
                )
            })
            .collect();
        let pays = month_payments(&sites, 2026, 11);
        let weeks = build_weeks(2026, 11, d(2026, 11, 1), &pays);
        let cell = weeks.iter().flatten().find(|c| c.day == 5).unwrap();
        assert_eq!(
            (cell.count, cell.items.len(), cell.more),
            (5, CELL_ITEMS, 2)
        );
    }

    #[test]
    fn the_price_list_csv_guards_cells_and_lists_unpriced_sites() {
        let today0 = local_midnight(d(2026, 11, 30));
        let mut paid = site(
            "=cmd.cz",
            Some(price(19_900, "CZK", "monthly")),
            Some(today0 + 5 * DAY + 3600),
        );
        paid.row.profile_id = Some(7);
        paid.row.charges.push(BillingCharge {
            name: "Care \"Plus\"".into(),
            price: Some(price(49_000, "Kč", "quarterly")),
            next_billing_at: None,
            since: None,
        });
        let sites = [paid, site("free.cz", None, None)];
        let names = HashMap::from([(7, "Pro".to_string())]);
        let csv = sites_csv(&sites, &names, today0);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 4, "{csv}");
        assert!(lines[0].starts_with("domain,server,state,profile,item,amount"));
        assert_eq!(
            lines[1],
            "\"'=cmd.cz\",\"s1\",\"active\",\"Pro\",\"Hosting\",199.00,\"CZK\",\"monthly\",2388.00,2026-12-05"
        );
        assert!(lines[2].contains("\"Care \"\"Plus\"\"\",490.00,\"Kč\",\"quarterly\",1960.00,"));
        assert!(lines[2].ends_with(','), "no clock, no next payment");
        assert_eq!(lines[3], "\"free.cz\",\"s1\",\"active\",\"\",\"\",,,,,");
    }

    #[test]
    fn the_month_csv_is_one_line_per_payment() {
        let at = local_midnight(d(2026, 11, 5)) + 3600;
        let sites = [site(
            "a.cz",
            Some(price(19_900, "CZK", "monthly")),
            Some(at),
        )];
        let csv = month_csv(&month_payments(&sites, 2026, 11));
        assert_eq!(
            csv,
            "date,domain,server,item,amount,currency,interval\n\
             2026-11-05,\"a.cz\",\"s1\",\"Hosting\",199.00,\"CZK\",\"monthly\"\n"
        );
    }

    fn own(name: &str, kind: &str, date: &str, repeat: &str, amount: Option<i64>) -> CalendarEntry {
        CalendarEntry {
            id: 1,
            name: name.into(),
            kind: kind.into(),
            date: date.into(),
            repeat: repeat.into(),
            amount_minor: amount,
            currency: amount.map(|_| "CZK".into()),
            note: String::new(),
            created_at: 0,
        }
    }

    #[test]
    fn own_entries_join_the_month_beside_hyperions_payments() {
        let at = local_midnight(d(2026, 12, 5)) + 3600;
        let sites = [site("a.cz", Some(price(19_900, "CZK", "yearly")), Some(at))];
        let entries = [
            own(
                "extern.cz",
                KIND_HOSTING,
                "2025-12-05",
                "yearly",
                Some(120_000),
            ),
            own("Audit", KIND_EVENT, "2026-12-01", "quarterly", None),
            own("Jindy", KIND_EVENT, "2027-01-01", "none", None),
        ];
        let pays = month_all(&sites, &entries, 2026, 12);
        let seen: Vec<(&str, bool, u32)> = pays
            .iter()
            .map(|p| (p.domain.as_str(), p.own, p.date.day()))
            .collect();
        // By day; on a shared day Hyperion's own payment comes first.
        assert_eq!(
            seen,
            [
                ("Audit", true, 1),
                ("a.cz", false, 5),
                ("extern.cz", true, 5)
            ]
        );
        assert_eq!(pays[0].price, None);
        assert_eq!(pays[0].item, "Event");
        assert_eq!(pays[2].item, "External hosting");
        // An entry with no amount adds nothing to the month's total.
        let total = totals(
            pays.iter()
                .filter_map(|p| p.price.as_ref())
                .map(|p| (p.currency.as_str(), p.minor)),
        );
        assert_eq!(total, vec![("CZK".to_string(), 139_900)]);
        // No amount, but it still repeats — and says so.
        assert_eq!(cadence_label(&pays[0]), "per quarter");
        assert_eq!(cadence_label(&pays[2]), "per year");
        let csv = month_csv(&pays);
        assert!(
            csv.contains("2026-12-01,\"Audit\",\"\",\"Event\",,\"\",\"quarterly\"\n"),
            "{csv}"
        );
    }

    #[test]
    fn external_hostings_reach_the_price_list_and_its_export() {
        let today = d(2026, 11, 30);
        let entries = [
            own(
                "extern.cz",
                KIND_HOSTING,
                "2025-12-05",
                "yearly",
                Some(120_000),
            ),
            own(
                "jednou.cz",
                KIND_HOSTING,
                "2027-02-01",
                "none",
                Some(50_000),
            ),
            own("Audit", KIND_EVENT, "2026-12-01", "yearly", Some(1_000)),
        ];
        let rows = external_rows(&entries, today);
        assert_eq!(rows.len(), 2, "events are not websites");
        assert!(rows[0].external && rows[0].hosting_id.is_empty());
        assert_eq!(rows[0].next, "5 Dec 2026");
        assert_eq!(rows[0].yearly, "1\u{a0}200.00 CZK");
        // A one-off is a price, not a yearly cost.
        assert_eq!(rows[1].yearly, "—");
        assert_eq!(external_yearly(&entries), vec![("CZK", 120_000)]);
        let csv = external_csv(&entries, today);
        assert_eq!(csv.lines().count(), 2);
        assert!(csv.starts_with(
            "\"extern.cz\",\"external\",\"\",\"\",\"External hosting\",1200.00,\"CZK\",\"yearly\",1200.00,2026-12-05\n"
        ), "{csv}");
    }

    #[test]
    fn only_a_well_formed_month_goes_back_into_a_redirect() {
        let to = |m: &str| {
            back_to(m, "saved").into_response().headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(to("2026-12"), "/calendar?month=2026-12&done=saved#own");
        for bad in ["", "2026-1", "//evil.example", "2026-12&x=1", "abcd-ef"] {
            assert_eq!(to(bad), "/calendar?done=saved#own", "{bad}");
        }
    }
}
