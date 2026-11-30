# Payments Calendar Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Calendar tab on Overview showing expected hosting payments per month, a price list of every hosting, and CSV export.

**Architecture:** Each node answers a new read-only request `BillingOverview` with one row per live hosting (price snapshot, clock, care charges). The panel fans out like `care::collect_overview`, projects each clock into the shown month with a pure function, and renders `/calendar`.

**Tech Stack:** Rust, sqlx/SQLite, axum, askama, chrono (`Local`), existing `.tabs` / `.group` CSS.

**Spec:** `docs/superpowers/specs/2026-11-30-payments-calendar-design.md`

## Global Constraints

- Read-only: no change to `billing_sweep`, no writes.
- Prices are the apply/activation SNAPSHOTS, never the live definition.
- Trashed hostings excluded, suspended included.
- Totals per currency, never mixed.
- A node that does not answer (or does not know the request) is named on the page.
- Page and export need `Capability::ProfilesManage` and a session that is not tenant-scoped.
- Intervals: `monthly` = 30 d, `quarterly` = 90 d, `yearly` = 365 d (same as the sweep). Yearly equivalent: ×12 / ×4 / ×1.
- New wire fields carry `#[serde(default)]`.

## Review Focus

- Clock already advanced by the sweep (due in 2 days, stored date +30 d): this month's payment must still show.
- `month=` garbage or out of range (`2026-13`, `abc`, year 0): falls back to the current month, no panic.
- A hosting with a price but `next_billing_at = NULL`: in the price list, absent from the calendar.
- Domain or package name starting with `=`/`+`/`-`/`@` in CSV: guarded by `csv_cell`.
- Day with many payments: the cell stays readable (cap + "+N more", full list in the day list below).

---

### Task 1: Wire types and projection

**Files:** Create `crates/hyperion-types/src/billing.rs`; modify `crates/hyperion-types/src/lib.rs` (module + re-export).

**Produces:**
- `BillingPrice { minor: i64, currency: String, interval: String }` with `yearly_minor(&self) -> Option<i64>`
- `BillingCharge { name: String, price: Option<BillingPrice>, next_billing_at: Option<i64>, since: Option<i64> }`
- `BillingOverviewRow { hosting_id: String, domain: String, state: String, profile_id: Option<i64>, price: Option<BillingPrice>, next_billing_at: Option<i64>, applied_at: Option<i64>, charges: Vec<BillingCharge> }`
- `billing_interval_secs(interval: &str) -> Option<i64>`
- `billing_occurrences(next: i64, interval: Option<&str>, start: Option<i64>, from: i64, to: i64) -> Vec<i64>` — every `next + k·step` in `[from, to)`, `k` any integer, none `< start`; no/unknown interval → `next` alone if in range.

- [ ] Tests (in-file `mod tests`): advanced clock (`next = now+28d`, monthly, window containing `now-2d`) yields `next-30d`; yearly yields at most one per 365 d window; nothing before `start`; `to` exclusive, `from` inclusive; no interval → single date; a 31-day window with a monthly clock on its first day yields two.
- [ ] Implement; `cargo test -p hyperion-types billing`.

### Task 2: Node side

**Files:** `crates/hyperion-state/src/profiles.rs` (query), `crates/hyperion-core/src/service/billing.rs` (`billing_overview`, and `billing_interval_secs` delegating to the types crate), `crates/hyperion-core/src/service/tests/billing.rs`, `crates/hyperion-rpc/src/codec.rs`, `crates/hyperion-rpc/src/api.rs`, `crates/hyperion-core/src/agent.rs`, `crates/hyperion-rpc-server/src/lib.rs`, `bin/hctl/src/print.rs`, `bin/hyperion-web/src/dispatcher.rs` (timeout 120, beside `CareOverview`).

**Produces:**
- `profiles::billing_rows(pool) -> Result<Vec<BillingHostingRow>, StateError>` — every hosting with `state != 'trashed'`, LEFT JOIN `hosting_profile_apply`, ordered by domain.
- `HostingService::billing_overview(&self) -> Result<Vec<BillingOverviewRow>, RpcError>` — rows above plus charges from `packages::list_all_in_force` (`since = valid_from.unwrap_or(activated_at)`).
- `Request::BillingOverview`, `Response::BillingOverview(Vec<BillingOverviewRow>)`.

- [ ] Test `billing_overview_lists_live_sites_with_snapshots`: three sites — one priced via profile apply, one unpriced, one trashed; a care package on the first. Assert: two rows, trashed absent, suspended present after `suspend`, price/profile id/charge name present, unpriced row has `price == None`.
- [ ] Implement and wire; `cargo test -p hyperion-core billing`.

### Task 3: Calendar page

**Files:** Create `bin/hyperion-web/src/handlers/calendar.rs`, `bin/hyperion-web/templates/calendar.html`; modify `handlers/mod.rs`, `lib.rs` (routes `/calendar`, `/calendar/export`), `templates/dashboard.html` + `handlers/dashboard.rs` (tab strip, `show_calendar` flag), `static/app.css`, `handlers/audit.rs` (`csv_cell` → `pub(crate)`), `whatsnew.rs`.

**Consumes:** Task 1 and 2 types; `care::node_label`, `dispatcher::fan_out_reporting`, `cached_nodes`.

**Produces:**
- `collect_billing(state) -> (Vec<SiteBilling>, Vec<String>)` where `SiteBilling { node: String, row: BillingOverviewRow }`.
- `parse_month(s: Option<&str>, today: NaiveDate) -> (i32, u32)`.
- `month_payments(sites, year, month) -> Vec<Payment>`; `Payment { at, day, hosting_id, domain, node, label, care: bool, price: BillingPrice }`.
- `totals(iter of (currency, minor)) -> Vec<(String, i64)>` sorted by currency.
- `GET /calendar?month=YYYY-MM`, `GET /calendar/export?what=sites|month&month=YYYY-MM`.

- [ ] Unit tests: `parse_month` fallbacks (`2026-13`, `abc`, empty, `0000-01`); `month_payments` restores the advanced clock and skips an unpriced site; `totals` keeps CZK and EUR apart; CSV has a header, one line per row, guarded cells.
- [ ] Handler tests in the style of the existing web tests: without `ProfilesManage` → redirect; with it → 200 and the month name.
- [ ] Implement; What's new entry (next id, `needs: ProfilesManage`, `all_sites: true`).
- [ ] `cargo test -p hyperion-web calendar`, then `cargo test --workspace` and `cargo clippy --workspace --all-targets`.
- [ ] Walk `/calendar` in `devpanel-demo`: month navigation, totals, price list, both exports.
