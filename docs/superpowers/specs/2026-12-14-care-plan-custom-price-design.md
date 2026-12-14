# Care plan: a price of its own per site

Approved by the owner on 2026-12-14 ("ano, postav").

## Intent

A care plan has one list price. Some customers have a price agreed by hand.
Today the only way to record that is a second plan per customer. The owner
wants the plan's price to stay the default and to be able to change it for
one site.

## Goals

- At activation the price defaults to the plan's and can be changed.
- The price of a running activation can be changed later, and put back to the
  plan's price.
- Every reader of the activation price (billing reminders, payments calendar,
  Slack lines, "Sites on care" roster, price list export) shows the custom
  price without further work: they already read the activation's snapshot.
- A site with a custom price is marked as such, with the plan's price next to it.
- When the node that owns the site runs an older Hyperion that cannot store a
  custom price, the panel says so in a visible warning. It never reports
  success for a price that was not stored.

## Non-goals

- A price per customer (across all their sites). Plans are activated per
  hosting; the price is per activation.
- Changing the currency of one activation. It stays the plan's.
- Discounts, coupons, price history beyond the audit log.

## Anti-goal

"Apply the new price to sites already on this plan" must never overwrite a
price set by hand.

## Approaches

1. **Flag on the activation (picked).** `hosting_packages.price_custom`
   (0/1). The existing snapshot columns hold the price in force either way,
   so no reader changes. Bulk re-price adds `AND price_custom = 0`.
2. Separate override columns next to the snapshot. Every reader would have to
   prefer the override; the calendar, reminders and letters would each need
   the change, and one missed reader would bill the wrong amount.
3. One plan per customer. No code, but the plan list fills with copies and
   the checklist, report sections and features drift between them.

## Design

- Migration 095: `ALTER TABLE hosting_packages ADD COLUMN price_custom
  INTEGER NOT NULL DEFAULT 0`.
- `HostingPackageRow.price_custom`, wire `HostingPackage.price_custom`
  (`#[serde(default)]`), `CareCharge`/billing rows carry it where they are
  built so the roster and calendar can mark it.
- `Request::PackageActivate` gains `#[serde(default)] custom_price:
  Option<CustomPrice>` (`price_minor: Option<i64>`, `price_interval:
  Option<String>`). When present the activation stores it with
  `price_custom = 1`; currency stays the plan's.
- New `Request::PackageSetPrice { sel, activation_id, custom:
  Option<CustomPrice>, plan_price: Option<PlanPrice> }` → the updated
  `HostingPackage`. `custom = Some` sets a custom price. `custom = None`
  returns to the plan's price, which the master passes in `plan_price`
  because a worker has no definitions table.
- Billing clock: a change of amount alone leaves `next_billing_at` alone. A
  change of interval recomputes it from the start of the term with the same
  helper activation uses. No interval → no clock.
- `packages::set_price` (bulk) skips `price_custom = 1`.
- Validation on the node: amount not negative, interval one of monthly |
  quarterly | yearly, activation active and belonging to the hosting.
- Audit: `package.set_price` with old and new amount, interval, and whether
  it is now custom.
- Panel, care card on the hosting detail: a "Price" amount + interval pair in
  the activate form, filled from the picked plan; per held plan a folded
  "Change price" form and, when custom, a "custom price" pill, the plan's
  price beside it and "Back to plan price".
- "Sites on care" roster and the payments calendar mark custom prices.
- Older node:
  - activate with a custom price → the answer comes back with
    `price_custom = false`: the card shows a warning that the plan is active
    at the plan's price and the server needs an upgrade.
  - set price → the node cannot decode the request and answers with an
    error: the card shows a warning naming the cause, not the raw error.
- What's new entry, `docs/` mention where care plans are described, hctl
  prints the custom mark.

## Left to the builder

Exact wording, form layout within the existing card patterns, test names.
