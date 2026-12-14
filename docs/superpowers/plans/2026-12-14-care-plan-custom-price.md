# Care Plan Custom Price Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the operator give one site's care plan a price of its own, defaulting to the plan's price.

**Architecture:** A `price_custom` flag on the activation row. The existing snapshot columns keep holding the price in force, so billing reminders, the calendar and letters need no change. A new node request sets or clears the custom price; the bulk re-price skips flagged rows.

**Tech Stack:** Rust workspace (sqlx/SQLite, axum, askama, htmx).

**Spec:** `docs/superpowers/specs/2026-12-14-care-plan-custom-price-design.md`

## Global Constraints

- Currency of an activation is never changed by a custom price.
- Interval is `monthly` | `quarterly` | `yearly` or absent; amount is not negative.
- Every new wire field is `#[serde(default)]`; old nodes and old masters must keep decoding.
- Bulk re-price never touches a row with `price_custom = 1`.
- The repository is public: no client names in code, tests or docs.
- New migration → run tests with `--workspace` (a stale sqlx embed passes `-p`).
- `cargo check` does not compile test targets; use `cargo test --no-run` / `cargo test`.
- Comments and UI copy in English, plain wording, same tone as the surrounding card.
- Sub-agents never start the dev server or the browser.

## Review Focus

1. Operator edits the plan and ticks "apply to sites already on this plan" → custom-priced sites keep their price. (Task 1 test, Task 2 test)
2. Owning node is an older build → the card shows a warning, never "saved". (Task 3 tests)
3. Custom price on a plan that is still waiting for its start date → stored, clock computed from the start date, nothing enforced early. (Task 2 test)
4. "Back to plan price" on a site of a worker node, where `service_packages` is empty → price comes from the request, not a local lookup. (Task 2 test)
5. Amount field left empty or `0` → empty means "no price" (no clock), `0` is a real free price; garbage text is refused with a message, not a 422. (Task 3 test)

---

### Task 1: State and wire types

**Files:**
- Create: `crates/hyperion-state/migrations/095_care_package_custom_price.sql`
- Modify: `crates/hyperion-state/src/packages.rs` (row, raw row, `map_activation`, `NewActivation`, `activate`, `set_price`, tests)
- Modify: `crates/hyperion-types/src/package.rs` (`HostingPackage`, new `CustomPrice`, `PlanPrice`)
- Modify: `crates/hyperion-types/src/care_check.rs` (`CareCharge.custom`)

**Interfaces — Produces:**
- Column `hosting_packages.price_custom INTEGER NOT NULL DEFAULT 0`.
- `HostingPackageRow.price_custom: bool`, `NewActivation.price_custom: bool`.
- `packages::set_price(...)` unchanged signature; `WHERE` gains `AND price_custom = 0`.
- `pub async fn set_activation_price(pool, id: i64, price_minor: Option<i64>, price_currency: Option<&str>, price_interval: Option<&str>, next_billing_at: Option<i64>, custom: bool) -> Result<bool, StateError>` — one ACTIVE row; `false` when absent or cancelled.
- `hyperion_types::CustomPrice { price_minor: Option<i64>, price_interval: Option<String> }` and `hyperion_types::PlanPrice { price_minor: Option<i64>, price_currency: Option<String>, price_interval: Option<String> }`, both `Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default`.
- `HostingPackage.price_custom: bool` (`#[serde(default)]`), `CareCharge.custom: bool` (`#[serde(default)]`).

- [ ] **Step 1: Failing tests** in `packages.rs` `mod tests`, next to `set_price_reprices_active_activations_only`:
  - `set_price_skips_custom_priced_activations`: two active activations of one package, one made custom via `set_activation_price(.., Some(50000), Some("CZK"), Some("monthly"), nb, true)`; `set_price(pkg, Some(99000), ..)` returns `1`; the custom row still reads `50000` and `price_custom == true`.
  - `set_activation_price_sets_and_clears_custom`: set custom → row has the values and `price_custom`; call again with `custom = false` → flag cleared, values replaced; on a cancelled row returns `false` and changes nothing.
  - `activate_stores_custom_flag`: `NewActivation { price_custom: true, .. }` round-trips.
- [ ] **Step 2:** `cargo test -p hyperion-state packages` → fails to compile.
- [ ] **Step 3:** Migration, fields, binds. Keep the "N placeholders, N binds" comment in `activate` correct (see the sqlx misalignment note there).
- [ ] **Step 4:** Add the types; fix every struct literal the compiler reports across the workspace with `price_custom: false` / `custom: false` (wire conversion `activation_row_to_wire` copies the flag; `CareCharge` built in `care_packages.rs:514` copies `r.price_custom`).
- [ ] **Step 5:** `cargo test --workspace --no-run` compiles; `cargo test -p hyperion-state packages` passes.
- [ ] **Step 6:** Commit `feat(care): custom price flag on a plan activation`.

### Task 2: Node behaviour, RPC, hctl

**Files:**
- Modify: `crates/hyperion-core/src/service/care_packages.rs` (`package_activate`, new `package_set_price`)
- Modify: `crates/hyperion-core/src/service/tests/` (the file that holds the care package tests; add there)
- Modify: `crates/hyperion-rpc/src/codec.rs` (`Request::PackageActivate.custom_price`, `Request::PackageSetPrice`, `Response::PackageSetPrice`)
- Modify: `crates/hyperion-rpc-server/src/lib.rs`, `bin/hctl/src/print.rs`, and any exhaustive match the compiler reports (request names for debug logging, authz tables)
- Modify: `docs/cli.md` only if hctl output listed there changes (it is test-guarded)

**Interfaces — Consumes:** everything Task 1 produces.

**Interfaces — Produces:**
- `Request::PackageActivate { sel, package_id, package, valid_from, #[serde(default)] custom_price: Option<CustomPrice> }`.
- `Request::PackageSetPrice { sel: HostingSelector, activation_id: i64, #[serde(default)] custom: Option<CustomPrice>, #[serde(default)] plan_price: Option<PlanPrice> }` → `Response::PackageSetPrice(HostingPackage)`. Same authorisation class as `PackageSetValidFrom`.
- `package_activate(&self, sel, package_id, package, valid_from, custom_price: Option<CustomPrice>)`.
- `pub async fn package_set_price(&self, sel: HostingSelector, activation_id: i64, custom: Option<CustomPrice>, plan_price: Option<PlanPrice>) -> Result<HostingPackage, RpcError>`.

**Rules:**
- Activate with `custom_price = Some(c)`: store `c.price_minor`, `c.price_interval` (trimmed, lower-cased, empty → `None`), the plan's currency, `price_custom = true`; clock from `c.price_interval` with the same `advance_billing_date(valid_from.unwrap_or(now), iv, now)` call. Re-activating a plan the site already holds ignores `custom_price` (it returns the existing row, as today).
- `package_set_price`: the activation must be active and belong to the hosting `sel` resolves to (model on `package_set_valid_from`); otherwise `RpcError::NotFound`/`Conflict` as that function does.
  - `custom = Some(c)`: validate; currency stays the row's; `price_custom = true`.
  - `custom = None`: take all three values from `plan_price`; when `plan_price` is `None`, fall back to `self.package_get(package_id)` (right only on the master); when the definition is gone, `RpcError::Conflict` "the plan no longer exists, so there is no plan price to return to". `price_custom = false`.
  - Clock: interval unchanged → keep `next_billing_at`; interval changed → `advance_billing_date(row.valid_from.unwrap_or(row.activated_at), iv, now)`; no interval → `None`.
  - Validation errors use the same messages as `package_reprice`.
  - Audit `package.set_price` with `activation_id`, `old_price_minor`, `price_minor`, `old_price_interval`, `price_interval`, `custom`.

- [ ] **Step 1: Failing tests** (follow the existing care-package service tests for setup):
  - `activate_with_custom_price_stores_it_and_marks_custom` — plan 99000 CZK monthly, custom 50000 quarterly → row 50000, CZK, quarterly, `price_custom`, clock one quarter after start.
  - `activate_pending_plan_with_custom_price_enforces_nothing` — future `valid_from` + custom price → `is_pending()`, custom price stored, clock after the start date.
  - `set_price_amount_only_keeps_the_clock` — `next_billing_at` unchanged.
  - `set_price_interval_change_reaims_the_clock`.
  - `set_price_back_to_plan_uses_the_passed_plan_price` — no `service_packages` row present; `plan_price` supplied → values taken, `price_custom == false`.
  - `set_price_refuses_negative_amount_and_bad_interval`, `set_price_refuses_another_hostings_activation`, `set_price_refuses_cancelled_activation`.
  - `reprice_leaves_custom_priced_site_alone` — through `package_reprice`.
  - Codec: `package_activate_without_custom_price_still_decodes` — a JSON/encoded request lacking the field decodes with `None` (use whatever round-trip style the codec tests already use).
- [ ] **Step 2:** run them → fail.
- [ ] **Step 3:** Implement; wire RPC server and hctl (`hctl` prints `custom price` beside the price of an activation when the flag is set).
- [ ] **Step 4:** `cargo test --workspace` passes (run with a time limit; note any pre-existing failure separately instead of fixing it).
- [ ] **Step 5:** Commit `feat(care): set a custom price on one activation`.

### Task 3: Panel

**Files:**
- Modify: `bin/hyperion-web/src/handlers/packages.rs` (`ActivateForm`, `post_activate`, new `PriceForm` + `post_set_price`, card view model, roster rows)
- Modify: `bin/hyperion-web/src/lib.rs` (route `/hostings/packages/price`, beside `/hostings/packages/valid-from`)
- Modify: `bin/hyperion-web/templates/_hosting_packages_card.html`, `_packages_sites.html`; calendar price list only if its rows are built from `CareCharge`
- Modify: `bin/hyperion-web/src/whatsnew.rs` (one `Entry`)
- Modify: `bin/hyperion-web/src/devserver.rs` (demo seed: one activation with a custom price, so the card and roster can be looked at)

**Interfaces — Consumes:** `Request::PackageActivate.custom_price`, `Request::PackageSetPrice`, `HostingPackage.price_custom`, `CareCharge.custom`.

**Behaviour:**
- Activate form: fields `price` (text, major units, e.g. `990` or `990.50`) and `price_interval` (select: plan default / monthly / quarterly / yearly). Both empty/default → `custom_price: None`. Each plan `<option>` carries `data-price` / `data-interval`; the amount field shows the picked plan's price as its `placeholder` (no new JS file: a few lines in `static/app.js` next to the other card helpers, delegated so it survives the htmx swap). Parse on the server with the amount parser the plan editor (`PackageForm`) already uses; a bad amount re-renders the card with a message.
- A custom price is sent only when the typed amount or interval differs from the plan's.
- Older node on activate: asked for `custom_price` and the answer has `price_custom == false` → error-toned message: `"<plan>" was activated at the plan's price. The server that owns this site runs an older Hyperion that cannot store a price of its own. Upgrade that server, then change the price here.`
- Per held plan, under the price: `custom price` pill (`.pill.warn`), `plan price <x>` beside it when the definition still exists and is priced, and a folded `<details>` "Change price" with the same two fields prefilled plus, when custom, a separate "Back to plan price" form (`reset=1`). Both post to `/hostings/packages/price`, `hx-target="#packages-card"`. Shown only when `can_manage`.
- `post_set_price`: capability `ProfilesManage` through `require_manage_for_selector`, exactly like `post_valid_from`. For `reset=1` fetch the definition with `Request::PackageGet` on the master and pass it as `plan_price`.
- Older node on set price: the node answers with an error for a request it cannot decode. Detect it the way the re-price fan-out in this file already tells an old node apart (see `post_update`'s handling of `PackageReprice`), and show: `The price was not changed. The server that owns this site runs an older Hyperion that cannot store a price of its own. Upgrade that server and try again.`
- Roster (`_packages_sites.html`) appends ` · custom price` to a site's price text when any of its charges is custom.
- What's new: title "A price of its own for one site's care plan", two plain sentences, audience as the other entries.
- `data-confirm-*` attributes go on the `<form>`, never on the button.

- [ ] **Step 1: Failing tests** (handler/unit level, the style already used in `packages.rs` tests and `tests/`):
  - `custom_price_from_form`: (`""`, default) → `None`; (`"500"`, default) with plan 990 monthly → `Some(50000, monthly)`; (`"990"`, default) with plan 990 monthly → `None`; (`"0"`, default) → `Some(0, ..)`; (`"abc"`, _) → `Err`.
  - `old_node_activate_warning`: response with `price_custom == false` after a custom request yields the error message above, not a flash.
  - `old_node_set_price_warning`: a decode-error response yields the message above.
  - Template lint / render tests that exist for the card still pass with a custom-priced row in the fixture.
- [ ] **Step 2:** run → fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo test --workspace` and `cargo clippy --workspace --all-targets` clean.
- [ ] **Step 5:** Commit `feat(web): change a care plan's price for one site`.

### After the tasks (supervisor)

Walk the card in the dev panel (`devpanel-demo`): activate with a custom price, change it, put it back, edit the plan with "apply to sites" ticked and confirm the custom site keeps its price; check the roster mark; screenshot.
