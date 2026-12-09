# Payments calendar and hosting price list — design

Date: 2026-11-30. Size: small feature (one new read-only page).

## Intent

The owner wants to see, in one place, which hosting payments are coming and
when, month by month, and to have a list of every hosting with its price that
can be exported. Today the dates and prices exist only per site (hosting
detail) and per care plan (`/packages` roster); nothing shows them together.

## Goals

- A **Calendar** tab on the Overview page: a month grid of expected payments,
  with previous / next month navigation.
- A **price list** of all hostings: site, server, profile, price, care
  packages, next payment, yearly equivalent.
- **Export** of the price list and of the shown month as CSV.

## Non-goals

- No charging, invoicing or "paid" state. The panel only reminds; the
  calendar shows the same clocks the reminder sweep reads.
- No editing of prices or dates from the calendar (links go to the hosting).
- No change to the billing sweep.

## Anti-goals

- A calendar that silently omits a server that did not answer. A missing node
  must be named, never rendered as "no payments".
- A total that adds CZK and EUR together.
- Prices recomputed from the live profile / package definition. Only the
  snapshots taken at apply / activation are shown (what the customer agreed
  to).

## Constraints found in the code

- Billing data lives in each node's own database
  (`hosting_profile_apply`, package activations). The master must ask every
  node.
- `next_billing_at` is the due date, but the sweep advances it by one interval
  as soon as the reminder is sent (3 days before). The stored date alone
  therefore jumps a cycle ahead just before a payment is due.
- Intervals are fixed lengths (`billing_interval_secs`: monthly = 30 days,
  and so on), not calendar months.
- A hosting can produce several payments: its own price, plus one per care
  package, each on its own clock.
- Trashed sites do not bill; suspended sites do.

## Approaches

1. **New node request `BillingOverview`** (picked). One call per node returns
   one row per live hosting with its price snapshot, clock, profile name and
   package charges. The master fans out exactly like `CareOverview`
   (`care::collect_overview`) and lists nodes that did not answer.
   Cost: a new request; a node on an older version is reported as "needs
   update" until it is updated.
2. Compose from existing requests (`list_hostings` + `ProfileGetApply` per
   hosting + `CareOverview`). No wire change, but one request per site on
   every page load — slow with hundreds of sites.
3. Reuse `CareOverview` only. Covers care packages but not the hosting price
   itself, so it cannot answer the question.

## Design

**Where.** Overview (`/`) gets a two-tab strip: *Overview* and *Calendar*.
Calendar is its own page, `/calendar?month=YYYY-MM` (default: current month),
with the nav item Overview staying active. The tab is shown only to roles
that already see prices (`Capability::ProfilesManage`); tenant-scoped
sessions never see it. *(My call; the owner asked only for "a calendar tab in
the overview".)*

**Data.** `Request::BillingOverview` → `Vec<BillingOverviewRow>`:
hosting id, domain, state, profile id (the master resolves the name; the
profile table lives there), hosting price (minor, currency,
interval), `next_billing_at`, `applied_at`, and `charges` (package name,
price, interval, `next_billing_at`, `since`). State query joins `hostings`
and excludes trashed. All fields `serde(default)` so later additions stay
additive.

**Projection.** A pure function turns one clock into the payment dates that
fall inside a month: `next_billing_at + k × interval` for every integer `k`
that lands in the month, and only after the clock's start (`applied_at` /
`since`): the start day itself is not a payment. This restores the payment the sweep has already stepped past and
fills future months. A clock with no interval shows only its stored date.
Days are taken in the panel's local time zone.

**Calendar.** Monday-first month grid. Each day lists its payments
(domain · amount, care packages marked as such), linking to the hosting.
Today is highlighted, past days dimmed. Header: month name, ‹ ›, "Today",
and the month total per currency. Narrow screens fall back to a day list.

**Price list.** Below the calendar, a table of every hosting: site, server,
profile, hosting price, care packages with prices, next payment, yearly
equivalent, plus a yearly total per currency. Sites with no price are listed
with "—" and counted, so nothing looks free by omission.

**Export.** `/calendar/export?what=sites` and
`/calendar/export?what=month&month=YYYY-MM`, CSV, using the audit log's
`csv_cell` (always quoted, formula-injection guard). Amounts as plain decimal
numbers with a separate currency column.

**Other.** A What's new entry (rule: every user-visible feature adds one).
Demo seed already has priced profiles and care activations, so the page can
be walked in `devpanel-demo`.

## Tests

- Projection: sweep-advanced clock still shows this month's payment; yearly
  clock appears once a year; nothing before the start; month boundaries.
- State query: trashed excluded, suspended included, packages attached.
- Totals: per currency, never mixed.
- Handler: gated by capability; unreachable node is named; CSV escaping.

## Left to the builder

Exact markup and CSS (reuse `.group` / `.ghead` / `.tabs`), wording, and how
the day cell truncates when a day holds many payments.

## Addendum: own entries (same day)

The owner asked to also put his own things on the calendar: websites hosted
elsewhere, and plain events.

- **Entry:** name, kind (`hosting` | `event`), first date, repeat
  (`none` | `monthly` | `quarterly` | `yearly`), optional amount + currency,
  note. Stored on the master only (migration 094, `calendar_entries`).
- **Repeat follows the calendar**, unlike Hyperion's 30-day clocks: same day
  every month / year; a day the month lacks falls on its last day, counted
  from the first date each time. The first date itself is an occurrence.
- **In:** a form on the Calendar tab (add, edit, delete) and a CSV import
  with a preview. All rows or none. The calendar's own exports import back.
- **Shown:** in the month grid and payment list (marked "Own"), external
  hostings also in the price list and yearly total, both in the exports.
- **No reminders.** Nothing is sent for own entries.
- One request, `CalendarEntries { op, actor }`, answering with the full list;
  every change is audited. Same gate as the calendar.
