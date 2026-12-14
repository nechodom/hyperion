//! `/packages` — care packages ("balíček péče"), the paid entitlement
//! layer, plus the per-hosting card that renders one.
//!
//! Two audiences, one data source:
//!
//!   * the OPERATOR defines packages here and activates them on a site.
//!     Gated exactly like `/profiles` (`Capability::ProfilesManage`) —
//!     a package is the same kind of object: an admin-authored plan
//!     nobody self-serves.
//!   * the CUSTOMER sees, on their own hosting, what they are paying
//!     for and whether it is actually switched on. That view is the
//!     reason the feature exists — it is what justifies the invoice —
//!     so the card never shows a promise without saying whether the
//!     site is currently keeping it.
//!
//! Definitions live in the MASTER's database; activation rows and every
//! feature they force live on the OWNING node. So this module reads
//! definitions over the local socket and everything hosting-scoped
//! through the dispatcher, passing the resolved definition inline on
//! activate (same escape hatch as `profile_apply`).
//!
//! Define no package and none of this renders: the panel is unchanged
//! for an operator who does not sell care.

use crate::auth::AuthCtx;
use crate::error::AppError;
use crate::state::SharedState;
use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use hyperion_rpc::codec::{CareReportMail, Request, Response as RpcResponse};
use hyperion_rpc::wire::HostingSelector;
use hyperion_state::capabilities::Capability;
use hyperion_types::package::ReportCadence;
use hyperion_types::report_sections::{ReportOmit, ReportSection};
use hyperion_types::{
    BackupCadence, CrsPin, FeatureToggle, HostingPackage, LiveFeatureState, PackageFeatures,
    PackageInput, ServicePackage,
};
use serde::Deserialize;

// ============================================================
//  /packages — the operator's definition page
// ============================================================

#[derive(Template)]
#[template(path = "packages.html")]
struct PackagesTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    packages: Vec<PackageView>,
    /// Plans still in the activate picker / retired ones, for the group head.
    offered: usize,
    retired: usize,
    /// The blank "new package" editor.
    new_editor: Editor,
    /// Whether the new-package form starts open: always on an empty page
    /// (it is the only thing to do there), and when the header button asked.
    new_open: bool,
    csrf_token: String,
    flash: Option<String>,
    error: Option<String>,
}

/// One definition as the plan list shows it.
struct PackageView {
    pkg: ServicePackage,
    /// What the plan actually sells, in words. Only what it FORCES — a plan
    /// that says nothing about monitoring must not look like it sells it.
    includes: Vec<Included>,
    /// How many monthly checks the plan promises, and whether they are the
    /// built-in list. Shown on every plan: "4 checks" and "7 checks" are two
    /// different products.
    check_count: usize,
    custom_checks: bool,
    /// "1 500.00 Kč/year", or empty for a plan sold without a price.
    price: String,
    /// The plan's own editor, pre-filled.
    editor: Editor,
}

/// One line of a plan's "includes" list.
struct Included {
    label: &'static str,
    /// The specifics: cadence, retention, sections. Empty when the label says
    /// it all.
    detail: String,
    /// The plan pins this feature OFF rather than selling it. Listed anyway —
    /// it changes the site — but drawn as an exclusion.
    off: bool,
}

/// Every field of the package editor. One shape for the New form and every
/// Edit form, so the two cannot drift: the values differ, the vocabulary must
/// not.
pub struct Editor {
    /// Prefix for element ids, unique on the page.
    prefix: String,
    action: String,
    is_new: bool,
    name: String,
    slug: String,
    description: String,
    price_major: String,
    currency: String,
    interval: String,
    enabled: bool,
    active_count: i64,
    wp: &'static str,
    integrity: &'static str,
    monitoring: &'static str,
    /// `leave` | `off` | `standard` | `strict`.
    firewall: &'static str,
    crs: &'static str,
    bruteforce: &'static str,
    backup: &'static str,
    report: &'static str,
    lang: String,
    /// The plan's checklist as the textarea shows it. Resolved, not raw: a
    /// plan storing "" promises the built-in four, and the form has to say so
    /// in words rather than as an empty box the operator reads as "none".
    checks: String,
    interval_days: i64,
    keep_days: i64,
    keep_last: i64,
    /// One checkbox per care-report section, ticked where the plan SENDS it.
    sections: Vec<SectionChoice>,
}

impl Editor {
    /// The blank form: every feature left alone, the built-in checks spelled
    /// out (an operator has to see what they are selling before they can
    /// decide it is wrong — saved unedited, it collapses back to "the
    /// built-ins"), every report section ticked, billed monthly.
    fn blank() -> Self {
        Self {
            prefix: "n".into(),
            action: "/packages/create".into(),
            is_new: true,
            name: String::new(),
            slug: String::new(),
            description: String::new(),
            price_major: String::new(),
            currency: String::new(),
            interval: "monthly".into(),
            enabled: true,
            active_count: 0,
            wp: "leave",
            integrity: "leave",
            monitoring: "leave",
            firewall: "leave",
            crs: "leave",
            bruteforce: "leave",
            backup: "leave",
            report: "leave",
            lang: String::new(),
            checks: check_items_to_text(&hyperion_types::care_check::builtin_check_items()),
            interval_days: 0,
            keep_days: 0,
            keep_last: 0,
            sections: section_choices(ReportOmit::NONE),
        }
    }

    fn for_package(pkg: &ServicePackage) -> Self {
        let f = &pkg.features;
        Self {
            prefix: format!("e{}", pkg.id),
            action: format!("/packages/{}/update", pkg.id),
            is_new: false,
            name: pkg.name.clone(),
            slug: pkg.slug.clone(),
            description: pkg.description.clone(),
            price_major: price_major(pkg.price_minor),
            currency: pkg.price_currency.clone().unwrap_or_default(),
            interval: pkg.price_interval.clone().unwrap_or_default(),
            enabled: pkg.enabled,
            active_count: pkg.active_count,
            wp: f.wp_auto_update.as_str(),
            integrity: f.integrity_scan.as_str(),
            monitoring: f.monitoring.as_str(),
            firewall: f.firewall_choice(),
            crs: f.crs.as_str(),
            bruteforce: f.bruteforce.as_str(),
            backup: f.backup_cadence.as_str(),
            report: f.report_cadence.as_str(),
            lang: pkg.letters_lang.clone(),
            checks: check_items_to_text(&hyperion_types::care_check::parse_check_items(
                &pkg.check_items,
            )),
            interval_days: f.backup_interval_days,
            keep_days: f.backup_keep_days,
            keep_last: f.backup_keep_last,
            sections: section_choices(ReportOmit::parse(&pkg.report_omit)),
        }
    }
}

/// A plan's forced features as the plan list words them.
fn includes(pkg: &ServicePackage) -> Vec<Included> {
    let f = &pkg.features;
    let mut out = Vec::new();
    let toggles = [
        (f.wp_auto_update, "WordPress updates"),
        (f.integrity_scan, "Integrity & malware scan"),
        (f.monitoring, "Uptime monitoring"),
        (f.bruteforce, "Brute-force protection"),
    ];
    for (t, label) in toggles {
        match t {
            FeatureToggle::Leave => {}
            FeatureToggle::On => out.push(Included {
                label,
                detail: String::new(),
                off: false,
            }),
            FeatureToggle::Off => out.push(Included {
                label,
                detail: "kept off".into(),
                off: true,
            }),
        }
    }
    // The firewall: one line for the level and the Core Rule Set together,
    // the way the form asks for them.
    let crs = match f.crs {
        CrsPin::Leave => None,
        CrsPin::Off => Some("Core Rule Set off"),
        CrsPin::Detect => Some("Core Rule Set detecting"),
        CrsPin::Block => Some("Core Rule Set blocking"),
    };
    match (f.firewall_choice(), crs) {
        ("leave", None) => {}
        ("off", c) => out.push(Included {
            label: "Firewall",
            detail: match c {
                Some(c) if f.crs != CrsPin::Off => format!("kept off · {c}"),
                _ => "kept off".into(),
            },
            off: f.crs == CrsPin::Leave || f.crs == CrsPin::Off,
        }),
        (level, c) => {
            let mut parts = Vec::new();
            if level != "leave" {
                parts.push(level.to_string());
            }
            if let Some(c) = c {
                parts.push(c.to_string());
            }
            out.push(Included {
                label: "Firewall",
                detail: parts.join(" · "),
                off: false,
            });
        }
    }
    match f.backup_cadence {
        BackupCadence::Leave => {}
        BackupCadence::Off => out.push(Included {
            label: "Scheduled backups",
            detail: "kept off".into(),
            off: true,
        }),
        c => {
            let mut parts = vec![if c == BackupCadence::Custom {
                if f.backup_interval_days > 0 {
                    format!("every {} days", f.backup_interval_days)
                } else {
                    "custom period".into()
                }
            } else {
                c.as_str().to_string()
            }];
            if f.backup_keep_days > 0 {
                parts.push(format!("kept {} days", f.backup_keep_days));
            }
            if f.backup_keep_last > 0 {
                parts.push(format!("latest {} always kept", f.backup_keep_last));
            }
            out.push(Included {
                label: "Backups",
                detail: parts.join(" · "),
                off: false,
            });
        }
    }
    match f.report_cadence {
        ReportCadence::Leave => {}
        ReportCadence::Off => out.push(Included {
            label: "Care report",
            detail: "none sent".into(),
            off: true,
        }),
        c => {
            let omit = ReportOmit::parse(&pkg.report_omit);
            let sent = omit.sent_count();
            let total = ReportSection::ALL.len();
            // "8 of 8" on every plan would be noise; say it only when the
            // plan actually trims the letter.
            let detail = if sent < total {
                format!("{} · {sent} of {total} sections", c.as_str())
            } else {
                c.as_str().to_string()
            };
            out.push(Included {
                label: "Care report",
                detail,
                off: false,
            });
        }
    }
    out
}

/// One checkbox in the "report sections" group of the plan editor.
#[derive(Clone)]
pub struct SectionChoice {
    pub id: &'static str,
    pub label: &'static str,
    /// Ticked = the customer's letter carries this section.
    pub sent: bool,
}

/// The eight sections as checkboxes, ticked where `omit` does NOT leave them out.
fn section_choices(omit: ReportOmit) -> Vec<SectionChoice> {
    ReportSection::ALL
        .into_iter()
        .map(|s| SectionChoice {
            id: s.as_str(),
            label: s.label(),
            sent: omit.sends(s),
        })
        .collect()
}

#[derive(Deserialize, Default)]
pub struct PackagesQuery {
    #[serde(default)]
    pub flash: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// `?new=1` — the header's "New package" button: open the form.
    #[serde(default)]
    pub new: Option<String>,
}

/// GET /packages — define what you sell.
pub async fn get_packages(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Query(q): Query<PackagesQuery>,
) -> Result<Response, AppError> {
    if !ctx.can(Capability::ProfilesManage) {
        return Ok(Redirect::to("/?flash_error=admin+role+required").into_response());
    }
    // Best-effort: an agent that can't answer yields an empty list, which
    // renders as the "no packages yet" explainer rather than a 500 on a
    // page whose whole job is to let you create the first one.
    let mut packages: Vec<PackageView> = fetch_packages(&state)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|pkg| {
            let items = hyperion_types::care_check::parse_check_items(&pkg.check_items);
            PackageView {
                includes: includes(&pkg),
                check_count: items.len(),
                custom_checks: !pkg.check_items.trim().is_empty(),
                price: match (pkg.price_minor, &pkg.price_currency) {
                    (Some(m), Some(c)) => format!(
                        "{} {c}{}",
                        fmt_money(m),
                        interval_suffix(pkg.price_interval.as_deref().unwrap_or(""))
                    ),
                    _ => String::new(),
                },
                editor: Editor::for_package(&pkg),
                pkg,
            }
        })
        .collect();
    // What is on sale first, then by how many sites hold it: the plans an
    // operator touches most sit at the top.
    packages.sort_by(|a, b| {
        b.pkg
            .enabled
            .cmp(&a.pkg.enabled)
            .then_with(|| b.pkg.active_count.cmp(&a.pkg.active_count))
            .then_with(|| a.pkg.name.cmp(&b.pkg.name))
    });
    let offered = packages.iter().filter(|v| v.pkg.enabled).count();
    let tpl = PackagesTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "packages",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        new_open: packages.is_empty() || q.new.is_some(),
        retired: packages.len() - offered,
        offered,
        packages,
        new_editor: Editor::blank(),
        csrf_token: super::session_csrf_token(&state, &ctx),
        flash: q.flash,
        error: q.error,
    };
    Ok(Html(tpl.render()?).into_response())
}

// ============================================================
//  /packages/sites-panel — who is on care, lazily
// ============================================================

#[derive(Template)]
#[template(path = "_packages_sites.html")]
struct SitesPanelTpl {
    /// `"October 2026"` — the month the checklist counts belong to.
    period_label: String,
    rows: Vec<SiteRow>,
    complete: usize,
    /// Recurring income per currency, spread over a month, from the prices
    /// each site agreed to (the activation snapshot — not today's list price).
    recurring: Vec<String>,
    /// Sites on care with no priced plan, so the total above is not read as
    /// covering them.
    unpriced: usize,
    /// The soonest billing reminder anywhere: `(domain, when)`.
    next_bill: Option<(String, String)>,
    /// Nodes whose sites are missing from the list.
    unreachable: Vec<String>,
}

struct SiteRow {
    hosting_id: String,
    domain: String,
    packages: String,
    price: String,
    /// Some plan on this site is at a price of its own.
    custom_price: bool,
    since: String,
    next_bill: String,
    /// Reminder due within a week, or already past.
    bill_due: bool,
    done: usize,
    total: usize,
    complete: bool,
    outstanding: String,
    prev_outstanding: usize,
}

/// GET /packages/sites-panel — every site on a plan across the cluster.
///
/// Lazy for the same reason as the dashboard's care card: it asks every
/// node, and the plan list above must not wait for the slowest one.
pub async fn get_sites_panel(
    State(state): State<SharedState>,
    ctx: AuthCtx,
) -> Result<Response, AppError> {
    if !ctx.can(Capability::ProfilesManage) {
        return Err(AppError::Forbidden);
    }
    let now = hyperion_types::now_secs();
    let period = hyperion_types::care_check::period_key(now);
    let (mut rows, unreachable) = super::care::collect_overview(&state, &ctx, &period).await;
    // A roster, not a work list: alphabetical. The dashboard keeps the
    // work-first order.
    rows.sort_by(|a, b| a.domain.cmp(&b.domain));

    let mut recurring: std::collections::BTreeMap<String, i64> = Default::default();
    let mut unpriced = 0;
    let mut next_bill: Option<(i64, String)> = None;
    for r in &rows {
        if r.charges.is_empty() {
            unpriced += 1;
        }
        for c in &r.charges {
            if let Some(m) = c.monthly_minor() {
                let total = recurring.entry(c.currency.clone()).or_default();
                *total = total.saturating_add(m);
            }
        }
        if let Some(nb) = r.next_billing_at {
            if next_bill.as_ref().map_or(true, |(t, _)| nb < *t) {
                next_bill = Some((nb, r.domain.clone()));
            }
        }
    }

    let tpl = SitesPanelTpl {
        period_label: super::care::month_label(&period),
        complete: rows.iter().filter(|r| r.is_complete()).count(),
        recurring: recurring
            .into_iter()
            .map(|(cur, minor)| format!("{} {cur}", fmt_money(minor)))
            .collect(),
        unpriced,
        next_bill: next_bill.map(|(t, d)| (d, super::stats::fmt_future(&t))),
        unreachable,
        rows: rows
            .into_iter()
            .map(|r| SiteRow {
                complete: r.is_complete(),
                custom_price: r.charges.iter().any(|c| c.custom),
                price: if r.charges.is_empty() {
                    "—".into()
                } else {
                    r.charges
                        .iter()
                        .map(|c| {
                            format!(
                                "{} {}{}",
                                fmt_money(c.price_minor),
                                c.currency,
                                interval_suffix(&c.interval)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" + ")
                },
                since: r.since.map(month_year).unwrap_or_else(|| "—".into()),
                bill_due: r.next_billing_at.is_some_and(|t| t - now < 7 * 86_400),
                next_bill: r
                    .next_billing_at
                    .map(|t| super::stats::fmt_future(&t))
                    .unwrap_or_else(|| "—".into()),
                outstanding: r.outstanding.join(", "),
                packages: r.packages.join(", "),
                done: r.checks_done,
                total: r.checks_total,
                prev_outstanding: r.prev_outstanding,
                hosting_id: r.hosting_id,
                domain: r.domain,
            })
            .collect(),
    };
    Ok(Html(tpl.render()?).into_response())
}

/// 490000 → "4 900.00" — a thin space between thousands so a monthly total
/// reads at a glance in either language.
fn fmt_money(minor: i64) -> String {
    let neg = minor < 0;
    let minor = minor.abs();
    let whole = (minor / 100).to_string();
    let mut grouped = String::new();
    for (i, ch) in whole.chars().enumerate() {
        if i > 0 && (whole.len() - i) % 3 == 0 {
            grouped.push('\u{202f}');
        }
        grouped.push(ch);
    }
    format!("{}{grouped}.{:02}", if neg { "-" } else { "" }, minor % 100)
}

fn interval_suffix(iv: &str) -> &'static str {
    match iv {
        "monthly" => "/month",
        "quarterly" => "/quarter",
        "yearly" => "/year",
        _ => "",
    }
}

/// Unix seconds → "Mar 2026".
fn month_year(ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
        .map(|d| d.format("%b %Y").to_string())
        .unwrap_or_else(|| "—".into())
}

/// Definitions from the master. `service_packages` is master-only — a
/// worker has no copy — so this always goes over the local socket.
async fn fetch_packages(state: &SharedState) -> Result<Vec<ServicePackage>, AppError> {
    match hyperion_rpc_client::call(&state.agent_socket, Request::PackageList).await? {
        RpcResponse::PackageList(v) => Ok(v),
        RpcResponse::Error(e) => Err(AppError::from(e)),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

/// Create + edit form. One struct for both, like `profiles::CreateForm`,
/// so the two field lists cannot drift apart.
#[derive(Deserialize)]
pub struct PackageForm {
    pub name: String,
    /// Blank ⇒ the service derives it from the name.
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub description: String,
    /// Unchecked checkboxes are simply absent from the POST body, which
    /// is exactly what `Option` models — and why this is not a `bool`.
    #[serde(default)]
    pub enabled: Option<String>,
    /// Price in major units (e.g. 490.00) — converted to minor here.
    #[serde(default)]
    pub price_major: String,
    #[serde(default)]
    pub price_currency: String,
    #[serde(default)]
    pub price_interval: String,
    /// Edit form only: also move the sites ALREADY on this package to the
    /// price being saved. Absent (unticked) = they keep the price they agreed
    /// to, which is the default on purpose.
    #[serde(default)]
    pub reprice_existing: Option<String>,
    // The tri-state bundle. Parsed through `from_stored`, so a value the
    // browser somehow mangled degrades to "leave" (no opinion) instead of
    // forcing something nobody bought.
    #[serde(default)]
    pub feat_wp_auto_update: String,
    #[serde(default)]
    pub feat_integrity_scan: String,
    #[serde(default)]
    pub feat_monitoring: String,
    /// The firewall level: `leave` | `off` | `standard` | `strict` (an older
    /// form's `on` reads as "at least Standard" — see `into_input`).
    #[serde(default)]
    pub feat_hardening: String,
    /// Core Rule Set: `leave` | `off` | `detect` | `block`. `Option` like the
    /// cadence below: absent (an older cached form) keeps what is stored.
    #[serde(default)]
    pub feat_crs: Option<String>,
    /// Brute-force protection, tri-state. Absent keeps what is stored.
    #[serde(default)]
    pub feat_bruteforce: Option<String>,
    #[serde(default)]
    pub feat_backup_cadence: String,
    /// Custom backup period in days (used when the cadence is "custom") and
    /// the two retention overrides. `Option`, like the cadence below and for
    /// the same reason: an older cached form that does not carry them must
    /// leave the stored values alone, not silently reset a site to the
    /// node-wide schedule / retention. Blank or unparseable ⇒ 0 ("no
    /// opinion"); the service clamps the range.
    #[serde(default)]
    pub feat_backup_interval_days: Option<String>,
    #[serde(default)]
    pub feat_backup_keep_days: Option<String>,
    #[serde(default)]
    pub feat_backup_keep_last: Option<String>,
    /// The care-report cadence. `Option`, not `String`, and the
    /// distinction is load-bearing: `None` means the FORM did not carry
    /// the field at all. `packages.html` posts it today, but an older
    /// cached form — or any other client — must leave the stored cadence
    /// alone: parsing an absent field as "leave" would silently switch off
    /// a report the customer pays for the next time somebody fixes a typo
    /// in the package name.
    #[serde(default)]
    pub feat_report_cadence: Option<String>,
    /// Default language for the CUSTOMER letters of every site on this
    /// package. Empty = no opinion. `Option` for the same reason as the
    /// cadence above: absent must mean "leave what is stored", not "clear it",
    /// so an older cached form cannot silently reset a customer's language.
    #[serde(default)]
    pub letters_lang: Option<String>,
    /// The monthly checklist, one item per line as `Name | note`.
    ///
    /// A textarea rather than a row of inputs with add/remove buttons, for
    /// one reason that outranks the prettier control: `application/x-www-form-
    /// urlencoded` has no ordered repeated-field decoding in serde, so a row
    /// UI would need index-numbered names and a hand-written body parser —
    /// two new ways for the list a customer is billed against to come back in
    /// the wrong order. Lines are ordered by construction.
    ///
    /// `Option` for the same reason as the cadence and the language above:
    /// absent must mean "leave what is stored", never "clear it", or an older
    /// cached form would silently reset a plan's checklist to the built-in
    /// four the next time somebody fixes a typo in the name.
    #[serde(default)]
    pub check_items_text: Option<String>,
    /// Marker that the form carried the report-section checkboxes at all.
    ///
    /// An unticked checkbox is simply ABSENT from a POST body, so eight absent
    /// fields cannot tell "the operator unticked everything" from "this is an
    /// older cached form that never had the group" — and reading the second as
    /// the first would silently strip every section from a plan the next time
    /// somebody fixed a typo in its name. The marker is what separates them:
    /// absent marker = leave the stored choice alone.
    #[serde(default)]
    pub report_sections_form: Option<String>,
    // One field per section, "on" when ticked. Named `rs_<id>` — the ids are
    // `ReportSection::as_str`, and `axum::Form` cannot collect repeated keys
    // into a `Vec`, so a fixed set of fields it is.
    #[serde(default)]
    pub rs_attacks: Option<String>,
    #[serde(default)]
    pub rs_updates: Option<String>,
    #[serde(default)]
    pub rs_traffic: Option<String>,
    #[serde(default)]
    pub rs_uptime: Option<String>,
    #[serde(default)]
    pub rs_backups: Option<String>,
    #[serde(default)]
    pub rs_integrity: Option<String>,
    #[serde(default)]
    pub rs_performance: Option<String>,
    #[serde(default)]
    pub rs_service: Option<String>,
}

/// Render a plan's checklist for the textarea: one item per line.
///
/// The note after `|` is optional and omitted when empty, so a plain list
/// reads as a plain list rather than as a column of trailing pipes.
pub fn check_items_to_text(items: &[hyperion_types::care_check::CheckItemDef]) -> String {
    items
        .iter()
        .map(|i| {
            if i.detail.trim().is_empty() {
                i.label.clone()
            } else {
                format!("{} | {}", i.label, i.detail)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Parse the textarea back into definitions, keeping ids stable.
///
/// The id is what a tick is stored under, so it must survive an edit of the
/// list. It is matched back by LABEL against `current`: re-ordering the list,
/// adding an item or deleting one leaves every other item's id alone. Re-
/// wording an item does start a new one — months already ticked keep the
/// wording they were ticked against (the frozen list on the site), so nothing
/// in the record changes, but from the next tick it is a different item, and
/// the form says so.
///
/// CRLF is stripped first. A textarea posts `\r\n` and the pack file the
/// operator may have pasted from does not; the same mismatch silently forked
/// every multi-line letter override once already.
pub fn parse_check_items_text(
    text: &str,
    current: &[hyperion_types::care_check::CheckItemDef],
) -> Vec<hyperion_types::care_check::CheckItemDef> {
    use hyperion_types::care_check::CheckItemDef;
    let mut out: Vec<CheckItemDef> = Vec::new();
    for line in text.replace("\r\n", "\n").replace('\r', "\n").lines() {
        let line = line.trim();
        // `#` opens a comment line so the hint text in the box can be left in
        // place, the way the letters pack file works.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (label, detail) = match line.split_once('|') {
            Some((l, d)) => (l.trim(), d.trim()),
            None => (line, ""),
        };
        if label.is_empty() {
            continue;
        }
        // Keep the id an existing item already has. Case-insensitive so
        // fixing capitalisation is not a rename.
        let id = current
            .iter()
            .find(|c| c.label.trim().eq_ignore_ascii_case(label))
            .map(|c| c.id.clone())
            .unwrap_or_else(|| slug_id(label));
        // A collision would let one tick satisfy two items. The core rejects
        // it outright; here the duplicate line is simply dropped, because the
        // operator listing the same check twice means one check.
        if id.is_empty() || out.iter().any(|k| k.id == id) {
            continue;
        }
        out.push(CheckItemDef {
            id,
            label: label.to_string(),
            detail: detail.to_string(),
        });
    }
    out
}

/// `a-z0-9-` from a label, Czech diacritics folded.
///
/// Mirrors the package slug rule rather than importing it: `hyperion-core` is
/// not a dependency of the web binary, and the agent re-derives the id anyway
/// — this only has to agree with it.
fn slug_id(input: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true;
    for ch in input.trim().to_lowercase().chars() {
        let mapped = match ch {
            'á' | 'à' | 'â' | 'ä' | 'ą' | 'å' => 'a',
            'č' | 'ć' | 'ç' => 'c',
            'ď' => 'd',
            'é' | 'ě' | 'è' | 'ê' | 'ë' | 'ę' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ľ' | 'ł' => 'l',
            'ň' | 'ń' => 'n',
            'ó' | 'ò' | 'ô' | 'ö' | 'ő' => 'o',
            'ř' => 'r',
            'š' | 'ś' => 's',
            'ť' => 't',
            'ú' | 'ů' | 'ù' | 'û' | 'ü' | 'ű' => 'u',
            'ý' | 'ÿ' => 'y',
            'ž' | 'ź' | 'ż' => 'z',
            c => c,
        };
        if mapped.is_ascii_alphanumeric() {
            out.push(mapped);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

impl PackageForm {
    /// `current` is the cadence already stored on the definition, for an
    /// edit; `None` on create (where "not in the form" really does mean
    /// "no opinion").
    fn into_input(
        self,
        current: Option<ReportCadence>,
        current_lang: Option<&str>,
        current_items: Option<&str>,
        current_backup: Option<(i64, i64, i64)>,
        current_omit: Option<&str>,
        current_protection: Option<(bool, CrsPin, FeatureToggle)>,
    ) -> Result<PackageInput, AppError> {
        let price_minor = parse_price_major(&self.price_major)?;
        let (cur_strict, cur_crs, cur_bf) =
            current_protection.unwrap_or((false, CrsPin::Leave, FeatureToggle::Leave));
        let mut firewall = PackageFeatures::default();
        firewall.set_firewall_choice(&self.feat_hardening);
        // An older form only knew on/off: its "on" must not quietly demote a
        // plan that is held at Strict.
        if self.feat_hardening.trim() == "on" && cur_strict {
            firewall.firewall_strict = true;
        }
        let currency = self.price_currency.trim().to_string();
        let interval = self.price_interval.trim().to_string();
        let report_cadence = match self.feat_report_cadence.as_deref() {
            Some(v) => ReportCadence::from_stored(v),
            None => current.unwrap_or_default(),
        };
        // Absent field = leave what is stored. Only "en", "cs" and empty are
        // accepted; anything else is treated as no opinion rather than written
        // through, because a stored language the pack does not know would
        // resolve to English silently.
        let letters_lang = match self.letters_lang.as_deref().map(str::trim) {
            Some("en") => "en".to_string(),
            Some("cs") => "cs".to_string(),
            Some("") => String::new(),
            Some(_) | None => current_lang.unwrap_or("").to_string(),
        };
        // Absent field = leave what is stored, as above. A field that IS
        // present and empty does mean "clear it" — which the core reads back
        // as the built-in four, never as a plan that promises nothing.
        let check_items = match self.check_items_text.as_deref() {
            Some(text) => {
                let current = hyperion_types::care_check::parse_check_items(
                    current_items.unwrap_or_default(),
                );
                let items = parse_check_items_text(text, &current);
                if items.is_empty() {
                    String::new()
                } else {
                    hyperion_types::care_check::check_items_to_json(&items)
                }
            }
            None => current_items.unwrap_or_default().to_string(),
        };
        // The sections the plan LEAVES OUT are the ones whose box is unticked.
        // Only when the form carried the group (see `report_sections_form`);
        // otherwise the stored choice stands. Creating a plan has no stored
        // choice, so a form without the group sends everything.
        let report_omit = if self.report_sections_form.is_some() {
            let ticked = [
                (ReportSection::Attacks, &self.rs_attacks),
                (ReportSection::Updates, &self.rs_updates),
                (ReportSection::Traffic, &self.rs_traffic),
                (ReportSection::Uptime, &self.rs_uptime),
                (ReportSection::Backups, &self.rs_backups),
                (ReportSection::Integrity, &self.rs_integrity),
                (ReportSection::Performance, &self.rs_performance),
                (ReportSection::Service, &self.rs_service),
            ];
            ReportOmit::from_sections(ticked.iter().filter(|(_, v)| v.is_none()).map(|(s, _)| *s))
                .to_stored()
        } else {
            current_omit.unwrap_or("").to_string()
        };
        // Absent field = leave what is stored (older cached form); present =
        // take it, blank/unparseable folding to 0. The service clamps the
        // range, so this only has to decide carry-over vs. overwrite.
        let (cur_iv, cur_kd, cur_kl) = current_backup.unwrap_or((0, 0, 0));
        let num = |field: &Option<String>, cur: i64| -> i64 {
            match field.as_deref() {
                Some(s) => s.trim().parse::<i64>().unwrap_or(0),
                None => cur,
            }
        };
        Ok(PackageInput {
            name: self.name.trim().to_string(),
            slug: self.slug.trim().to_string(),
            description: self.description.trim().to_string(),
            enabled: self.enabled.is_some(),
            price_minor,
            price_currency: (!currency.is_empty()).then_some(currency),
            price_interval: (!interval.is_empty()).then_some(interval),
            letters_lang,
            check_items,
            report_omit,
            features: PackageFeatures {
                wp_auto_update: FeatureToggle::from_stored(&self.feat_wp_auto_update),
                integrity_scan: FeatureToggle::from_stored(&self.feat_integrity_scan),
                monitoring: FeatureToggle::from_stored(&self.feat_monitoring),
                hardening: firewall.hardening,
                firewall_strict: firewall.firewall_strict,
                crs: match self.feat_crs.as_deref() {
                    Some(v) => CrsPin::from_stored(v),
                    None => cur_crs,
                },
                bruteforce: match self.feat_bruteforce.as_deref() {
                    Some(v) => FeatureToggle::from_stored(v),
                    None => cur_bf,
                },
                backup_cadence: BackupCadence::from_stored(&self.feat_backup_cadence),
                backup_interval_days: num(&self.feat_backup_interval_days, cur_iv),
                backup_keep_days: num(&self.feat_backup_keep_days, cur_kd),
                backup_keep_last: num(&self.feat_backup_keep_last, cur_kl),
                report_cadence,
            },
        })
    }
}

pub async fn post_create(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<PackageForm>,
) -> Result<Response, AppError> {
    if !ctx.can(Capability::ProfilesManage) {
        return Err(AppError::Forbidden);
    }
    let input = form.into_input(None, None, None, None, None, None)?;
    match hyperion_rpc_client::call(&state.agent_socket, Request::PackageCreate(input)).await? {
        RpcResponse::PackageCreate(p) => Ok(redirect_flash(&format!(
            "Package \"{}\" created. Activate it on a website from that site's detail page.",
            p.name
        ))),
        RpcResponse::Error(e) => Ok(redirect_error(&e.to_string())),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

pub async fn post_update(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(id): Path<i64>,
    Form(form): Form<PackageForm>,
) -> Result<Response, AppError> {
    if !ctx.can(Capability::ProfilesManage) {
        return Err(AppError::Forbidden);
    }
    // Read the definition first, purely to carry over any feature an
    // incoming form might not post back — see
    // `PackageForm::feat_report_cadence` for why absent must not mean
    // "leave".
    let (current, current_lang, current_items, current_backup, current_omit, current_protection) =
        match hyperion_rpc_client::call(&state.agent_socket, Request::PackageGet { id }).await? {
            RpcResponse::PackageGet(p) => (
                Some(p.features.report_cadence),
                p.letters_lang,
                p.check_items,
                (
                    p.features.backup_interval_days,
                    p.features.backup_keep_days,
                    p.features.backup_keep_last,
                ),
                p.report_omit,
                (
                    p.features.firewall_strict,
                    p.features.crs,
                    p.features.bruteforce,
                ),
            ),
            RpcResponse::Error(e) => return Ok(redirect_error(&e.to_string())),
            _ => return Err(AppError::Internal("unexpected response".into())),
        };
    let reprice = form.reprice_existing.is_some();
    let input = form.into_input(
        current,
        Some(&current_lang),
        Some(&current_items),
        Some(current_backup),
        Some(&current_omit),
        Some(current_protection),
    )?;
    match hyperion_rpc_client::call(&state.agent_socket, Request::PackageUpdate { id, input })
        .await?
    {
        // Edits reach every ACTIVE activation on the next enforcement pass
        // — that liveness is the point of a package, and the operator
        // should not be surprised by it.
        RpcResponse::PackageUpdate(p) => {
            // The master's own UPDATE reached only the sites the master owns.
            // Every other activation lives in its own node's database, so the
            // edit has to be carried there explicitly — and a node that does
            // not answer keeps selling the old checklist and the old letter
            // language with nothing on screen to say so, which is the one
            // outcome this must not produce silently.
            let missed = relist_on_every_node(
                &state,
                p.id,
                &p.letters_lang,
                &p.check_items,
                &p.report_omit,
            )
            .await;
            // Opt-in: the price on an activation is what that customer agreed
            // to, so it only moves when the operator asked for it on this save.
            let repriced = if reprice {
                Some(reprice_on_every_node(&state, &p).await)
            } else {
                None
            };
            if let Some((_, reprice_missed)) = repriced.as_ref().filter(|(_, m)| !m.is_empty()) {
                return Ok(redirect_error(&format!(
                    "Package \"{}\" was saved, but {} did not take the new price, so sites there \
                     still show and remind the previous one. Save again with the price option \
                     ticked once {} reachable.",
                    p.name,
                    reprice_missed.join(", "),
                    if reprice_missed.len() == 1 {
                        "it is"
                    } else {
                        "they are"
                    },
                )));
            }
            if missed.is_empty() {
                let price_note = reprice_note(repriced.map(|(n, _)| n));
                Ok(redirect_flash(&format!(
                    "Package \"{}\" updated. Sites already holding it pick the change up on the next enforcement pass.{}",
                    p.name, price_note
                )))
            } else {
                Ok(redirect_error(&format!(
                    "Package \"{}\" was saved, but {} did not answer, so sites there still hold the \
                     previous checklist, letter language and report sections. Re-save this package once {} reachable.",
                    p.name,
                    missed.join(", "),
                    if missed.len() == 1 { "it is" } else { "they are" },
                )))
            }
        }
        RpcResponse::Error(e) => Ok(redirect_error(&e.to_string())),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

/// The price half of the "plan updated" flash. A re-price moves only the
/// sites on the plan's price, so the count is theirs — said as such, or a site
/// with a price of its own reads as missing from the total.
fn reprice_note(repriced: Option<u64>) -> String {
    match repriced {
        Some(n) => format!(
            " {n} site{} on the plan's price now use the new price. Sites with a price of \
             their own keep it.",
            if n == 1 { "" } else { "s" }
        ),
        None => " Sites already on it keep the price they agreed to.".to_string(),
    }
}

#[derive(Deserialize)]
pub struct DeleteForm {
    pub id: i64,
}

/// POST /packages/delete — remove a definition.
///
/// Deliberately NOT a cascade: activations survive with `package_id`
/// NULLed, keeping the price the customer agreed to and the prior state
/// a clean cancellation needs. What they lose is enforcement, which is
/// why the confirm dialog quotes `active_count` and why retiring a
/// package you still sell is the `enabled` checkbox instead.
pub async fn post_delete(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<DeleteForm>,
) -> Result<Response, AppError> {
    if !ctx.can(Capability::ProfilesManage) {
        return Err(AppError::Forbidden);
    }
    match hyperion_rpc_client::call(&state.agent_socket, Request::PackageDelete { id: form.id })
        .await?
    {
        RpcResponse::PackageDelete => Ok(redirect_flash(
            "Package deleted. Sites that held it keep their record and price, but it is no longer enforced.",
        )),
        RpcResponse::Error(e) => Ok(redirect_error(&e.to_string())),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

// ============================================================
//  The hosting-detail card
// ============================================================

#[derive(Template)]
#[template(path = "_hosting_packages_card.html")]
struct PackagesCardTpl {
    /// What the card's forms post back with.
    selector: String,
    csrf_token: String,
    /// Packages this hosting holds right now, oldest activation first.
    held: Vec<HeldPackage>,
    /// How many of them are in force — the header badge. A plan waiting for
    /// its start date is held but is not "active".
    in_force_count: usize,
    /// Definitions an admin could still activate here (enabled, and not
    /// already held — the state layer refuses a second active row for
    /// the same package, so offering one would only produce an error).
    offerable: Vec<Offerable>,
    /// Server-side answer to "may THIS session activate or cancel on
    /// THIS hosting?" — computed with the same call the two POST
    /// handlers gate on, so the buttons can never offer what the action
    /// would refuse. The template also carries `data-require-caps`, but
    /// that is only for the customer's benefit, not the boundary.
    can_manage: bool,
    /// May this session install ModSecurity on the owning node? Same gate
    /// as `post_modsec_install` (administrators only — it is a node-wide
    /// package install, not a setting of this site).
    can_install_modsec: bool,
    /// True when at least one held package sells a periodic care report —
    /// the only thing that makes the preview / send-now controls
    /// meaningful, so they are absent otherwise.
    sells_report: bool,
    /// Where a care report would be sent — the care plan's own recipient
    /// list, NOT the expiry owner e-mail.
    /// Empty when none is set, which is the case worth shouting about: a
    /// package that SELLS a periodic report and has nowhere to send it is
    /// a promise the customer paid for and will never receive, and nothing
    /// used to say so.
    report_to: String,
    /// The rendered mail, shown in place after the operator asks for a
    /// preview. `None` on every other render; a preview is never sticky,
    /// because a stale one would show a period that has since moved.
    preview: Option<ReportPreview>,
    /// `YYYY-MM-DD` (UTC) — the latest day the custom-range picker offers.
    today: String,
    /// Set after an action so the swapped-in card carries its own result.
    flash: Option<String>,
    error: Option<String>,
    /// `YYYY-MM` the checklist below is filing ticks under, and how to say
    /// it to a person.
    check_period: String,
    check_period_label: String,
    /// The four monthly service checks, in list order.
    checks: Vec<ServiceCheckRow>,
    checks_done: usize,
    checks_total: usize,
    /// Last month, and whether it was left unfinished. A checklist nobody
    /// looks at is the same as no checklist, so the card says out loud when
    /// a month closed with work outstanding — that is the state a customer
    /// discovers on your behalf.
    prev_period_label: String,
    prev_outstanding: usize,
    /// LAST month's denominator, which is not this month's: a plan edited
    /// since then changed the list, and "3 of 5 still unchecked" against a
    /// four-item month is a sentence about a month that never existed.
    prev_total: usize,
    /// Only shown when a package is actually held: an operator who sells no
    /// care plan is not promising anybody a monthly look.
    show_checks: bool,
}

/// One row in the monthly service checklist.
pub struct ServiceCheckRow {
    pub id: String,
    pub label: String,
    pub detail: String,
    pub checked: bool,
    /// Who ticked it and when, already worded. Empty when untouched.
    pub by: String,
    pub at: String,
    pub note: String,
}

/// The care report as the preview block renders it — the operator reading
/// exactly what their customer will receive, before it goes.
struct ReportPreview {
    subject: String,
    /// Plain text, rendered inside a `<pre>`. Not summarised, not
    /// reformatted: a preview that differs from the mail is worse than no
    /// preview at all.
    body: String,
    /// Empty when the site has no owner e-mail — the template says so
    /// loudly, because that is the state in which the scheduled send has
    /// nowhere to go.
    to: String,
    /// "weekly" | "monthly" | "quarterly" — or "leave" / "off" when
    /// nothing schedules this report and it would only ever go out by
    /// hand.
    cadence: String,
    /// "1. 6. 2026 – 30. 6. 2026", the period the body covers.
    period: String,
    /// Not one section could be measured. The scheduled send skips such a
    /// report; the operator should see why rather than wonder where their
    /// customer's mail went.
    entirely_unmeasured: bool,
    /// The operator's own range, as the date inputs took it, when this is a
    /// one-off custom-range preview — empty for the scheduled period. The
    /// "Send this report" button posts these back verbatim, so what goes out
    /// is the range that was just read, not whatever the pickers say now.
    range_from: String,
    range_to: String,
}

impl ReportPreview {
    /// Straight from the wire, with one thing added: the period as a date
    /// range. Subject and body are passed through untouched — see the
    /// struct's doc.
    fn from_mail(m: CareReportMail) -> Self {
        // The period is half-open, so the last day INSIDE it is `end - 1`.
        // Same arithmetic as the renderer, so the range above the preview
        // agrees with the one in the subject line the operator is reading.
        let last_day = (m.period_end - 1).max(m.period_start);
        Self {
            period: format!(
                "{} – {}",
                preview_date(m.period_start),
                preview_date(last_day)
            ),
            subject: m.subject,
            body: m.body,
            to: m.to,
            cadence: m.cadence,
            entirely_unmeasured: m.entirely_unmeasured,
            range_from: String::new(),
            range_to: String::new(),
        }
    }
}

/// "1. 6. 2026" — the shape `care_report_render` puts in the mail, so the
/// period shown above the preview reads like the one inside it.
fn preview_date(ts: i64) -> String {
    use chrono::Datelike;
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    match chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0) {
        Some(dt) => {
            let m = MONTHS
                .get((dt.month() as usize).saturating_sub(1))
                .copied()
                .unwrap_or("???");
            format!("{} {} {}", dt.day(), m, dt.year())
        }
        None => "unknown date".to_string(),
    }
}

/// One activation as the card renders it: the money (snapshotted at
/// activation) joined to the promise (the definition) joined to what the
/// site is actually doing (read off the owning node).
struct HeldPackage {
    activation_id: i64,
    name: String,
    description: String,
    price: String,
    /// The site pays a price of its own, not the plan's.
    price_custom: bool,
    /// The plan's current price, worded, beside a custom one. Empty when
    /// the plan is gone or has no price.
    plan_price: String,
    /// What the price form is filled with: the amount in major units and
    /// the interval this site is billed on.
    price_input: String,
    price_interval: String,
    /// The currency the price is in; a price of its own keeps it.
    price_currency: String,
    next_billing_at: Option<i64>,
    /// One line per feature the package forces. Empty for a package that
    /// forces nothing — which is worth showing plainly rather than
    /// padding out with invented bullets.
    included: Vec<IncludedFeature>,
    /// The definition was deleted: the record and its price survive, but
    /// there is no bundle left to enforce. Says so instead of rendering
    /// an empty feature list that looks like a package selling nothing.
    orphaned: bool,
    /// The plan has not started: nothing is enforced and no report is sent
    /// until its start date. The feature lines below say "waiting" rather
    /// than "on" / "not on", which would describe a site that is not yet
    /// supposed to be doing anything.
    pending: bool,
    /// "in 12 days" while waiting for a future date, or "on the next
    /// enforcement pass" once the date has arrived but the node has not yet
    /// started it. Empty for a plan in force.
    starts_label: String,
    /// The term's start as the card words it ("1 Sep 2026"), and as a date
    /// input wants it ("2026-09-01").
    valid_from_label: String,
    valid_from_input: String,
    /// Latest date the picker accepts: today for a plan in force (which may
    /// be backdated but not postponed), a year ahead for one that is waiting.
    max_date: String,
    /// "6 of 8 report sections" when this activation leaves some out, else
    /// empty. Read from the activation's own snapshot, which is what the
    /// letter is rendered from.
    sections_note: String,
    /// Some line is not what was sold and an enforcement pass can fix it
    /// now — the "Switch on now" button. Set by `render_card`, after the
    /// engine check below has had its say.
    can_switch_now: bool,
    /// The Core Rule Set waits for ModSecurity on the owning node.
    needs_engine: bool,
}

/// One capability a package promises, and whether the site is keeping it.
struct IncludedFeature {
    label: String,
    /// Customer-facing "what this actually does" — no jargon, because
    /// the person reading it is the person paying for it. Owned, because the
    /// care report's line is built from the sections the plan sends.
    detail: String,
    /// "active" | "inactive" | "unknown" | "pending". Precomputed so the template
    /// stays layout rather than becoming a rules engine, and so
    /// "couldn't read the node" can never render as a green tick.
    status: &'static str,
    /// What the site is doing instead, when it isn't what was bought.
    live_label: String,
    /// The Core Rule Set line is off because the owning node has no
    /// ModSecurity engine, so no enforcement pass can switch it on until one
    /// is installed. `included_features` only proposes it; `render_card`
    /// keeps it only once the node has confirmed the engine is missing.
    needs_engine: bool,
}

struct Offerable {
    id: i64,
    name: String,
    price: String,
    /// The plan's amount in major units and its interval, for the activate
    /// form's price field to show as its placeholder.
    price_major: String,
    interval: String,
}

fn offerable_from(d: &ServicePackage) -> Offerable {
    Offerable {
        id: d.id,
        name: d.name.clone(),
        price: d.pretty_price(),
        price_major: price_major(d.price_minor),
        interval: d.price_interval.clone().unwrap_or_default(),
    }
}

/// Whether this site's customer actually receives a care report, how often,
/// and when the last one went out.
///
/// Site-level on purpose: the cadence is the FOLD of every package the site
/// holds (the send tick folds it the same way, so a weekly package next to
/// a quarterly one delivers weekly), while each held package's line only
/// says what THAT package sells. Passed into `build_held` for the same
/// reason `LiveFeatureState` is — the definition states the promise, this
/// states what the site is really doing about it.
enum ReportDelivery {
    /// The owning node couldn't be read. Renders as "couldn't check" and
    /// never as a report that did (or didn't) arrive — the same rule the
    /// other five features follow.
    Unknown,
    /// Nothing this site holds schedules a report, so there is no marker to
    /// read: a package that pins reports `off` is keeping that promise by
    /// construction.
    NotScheduled,
    /// The customer is entitled to a report on `cadence`, and `last_sent`
    /// is the end of the last period actually mailed (`None` = they have
    /// had none yet).
    Scheduled {
        cadence: ReportCadence,
        last_sent: Option<i64>,
    },
}

/// GET /hostings/:selector/packages-panel — lazily swapped into the
/// detail page.
///
/// Lazy like the SPF / DKIM / integrity cards, and for the same reason:
/// it reads the owning node (activations + the live state of five
/// features) and must not hold the whole detail render behind that.
pub async fn get_packages_panel(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
) -> Result<Response, AppError> {
    render_card(&state, &ctx, selector, None, None, None).await
}

/// A price of its own on a plan (or activation) with no currency.
const NO_CURRENCY: &str = "This plan has no price or currency yet. Give the plan a price first, \
                           then change it for this site.";
/// A price of its own that would lack an amount or an interval.
const NEEDS_BOTH: &str = "A price of its own needs both an amount and how often it is billed.";

#[derive(Deserialize)]
pub struct ActivateForm {
    pub selector: String,
    pub package_id: i64,
    /// When the plan's term begins, a `YYYY-MM-DD` date. Empty = today.
    #[serde(default)]
    pub valid_from: String,
    /// A price of this site's own, in major units. Empty = the plan's.
    #[serde(default)]
    pub price: String,
    /// `monthly` | `quarterly` | `yearly`, or empty for the plan's.
    #[serde(default)]
    pub price_interval: String,
}

/// What the operator typed into the two price fields, as a custom price —
/// or `None` when it says nothing the plan does not already say. An empty
/// field takes the plan's value, so typing only an amount keeps the plan's
/// interval and the other way round. The currency is never here: it stays
/// the plan's (`currency`: the plan's at activation, `price_change_currency`'s
/// on a price change).
///
/// A price of its own must be billable — an amount, an interval and a
/// currency — or the site shows no price and is never billed.
fn custom_price_from_form(
    amount: &str,
    interval: &str,
    plan: Option<&ServicePackage>,
    currency: Option<&str>,
) -> Result<Option<hyperion_types::CustomPrice>, String> {
    let amount = parse_price_major(amount).map_err(|_| PRICE_NOT_A_NUMBER)?;
    let interval = match interval.trim() {
        "" => None,
        iv @ ("monthly" | "quarterly" | "yearly") => Some(iv.to_string()),
        _ => return Err("Pick monthly, quarterly or yearly.".into()),
    };
    if amount.is_none() && interval.is_none() {
        return Ok(None);
    }
    let plan_minor = plan.and_then(|p| p.price_minor);
    let plan_interval = plan.and_then(|p| p.price_interval.clone());
    let price_minor = amount.or(plan_minor);
    let price_interval = interval.or_else(|| plan_interval.clone());
    if price_minor == plan_minor && price_interval == plan_interval {
        return Ok(None);
    }
    if currency.map_or(true, |c| c.trim().is_empty()) {
        return Err(NO_CURRENCY.into());
    }
    if price_minor.is_none() || price_interval.is_none() {
        return Err(NEEDS_BOTH.into());
    }
    Ok(Some(hyperion_types::CustomPrice {
        price_minor,
        price_interval,
    }))
}

/// The card's message after an activation: `(flash, error)`.
///
/// `asked_date` / `asked_custom`: the operator gave a start date / a price of
/// the site's own. An answer without them is an owning node too old to know
/// the field — serde skipped it, and the plan is on without it.
fn activate_outcome(
    resp: Result<RpcResponse, crate::dispatcher::DispatchError>,
    name: &str,
    asked_date: bool,
    asked_custom: bool,
) -> (Option<String>, Option<String>) {
    let ignored_date = format!(
        "\"{name}\" was activated, but the server that owns this site runs an older \
         Hyperion that ignores start dates, so it started today. Upgrade that server, \
         then set the date here."
    );
    let ignored_price = format!(
        "\"{name}\" was activated at the plan's price. The server that owns this site \
         runs an older Hyperion that cannot store a price of its own. Upgrade that \
         server, then change the price here."
    );
    match resp {
        // Both were asked for and both were dropped: say both, or the operator
        // fixes the date and never learns the price is the plan's.
        Ok(RpcResponse::PackageActivate(a))
            if asked_date && a.valid_from.is_none() && asked_custom && !a.price_custom =>
        {
            (None, Some(format!("{ignored_date} {ignored_price}")))
        }
        // We asked for a date and the activation that came back has none: the
        // owning node is an older build that does not know the field, and
        // serde skipped it. The plan IS active — from today, with features
        // forced — which is not what was asked, and nothing else would say so.
        Ok(RpcResponse::PackageActivate(a)) if asked_date && a.valid_from.is_none() => {
            (None, Some(ignored_date))
        }
        // Same for a price of its own: the site is billed the plan's price.
        Ok(RpcResponse::PackageActivate(a)) if asked_custom && !a.price_custom => {
            (None, Some(ignored_price))
        }
        // A plan dated for the future is recorded, not enforced: say so, or the
        // operator reads "active" and expects features that are not on yet.
        Ok(RpcResponse::PackageActivate(a)) if a.is_pending() => (
            Some(format!(
                "\"{name}\" is recorded and starts {}. Nothing is switched on, and no report is sent, until then.",
                preview_date(a.effective_start())
            )),
            None,
        ),
        // Deliberately doesn't claim every feature landed: the card
        // re-renders from the node's LIVE state right below this message,
        // and a setter that failed shows there as "not on".
        Ok(RpcResponse::PackageActivate(_)) => (
            Some(format!("\"{name}\" is now active on this site.")),
            None,
        ),
        Ok(RpcResponse::Error(e)) => (None, Some(e.to_string())),
        Ok(_) => (None, Some("unexpected response".into())),
        Err(e) => (None, Some(e.to_string())),
    }
}

/// POST /hostings/packages/activate — an admin puts a package on a site.
///
/// The definition is resolved on the MASTER and passed inline, because
/// `service_packages` lives only there: a worker asked for package 3 by
/// id would find nothing. Same split as `profile_apply`.
pub async fn post_activate(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ActivateForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let def = match hyperion_rpc_client::call(
        &state.agent_socket,
        Request::PackageGet {
            id: form.package_id,
        },
    )
    .await?
    {
        RpcResponse::PackageGet(p) => Some(p),
        RpcResponse::Error(e) => {
            return render_card(&state, &ctx, form.selector, None, Some(e.to_string()), None).await;
        }
        _ => return Err(AppError::Internal("unexpected response".into())),
    };
    let name = def.as_ref().map(|p| p.name.clone()).unwrap_or_default();
    let valid_from = match parse_date_input(&form.valid_from) {
        Ok(v) => v,
        Err(e) => return render_card(&state, &ctx, form.selector, None, Some(e), None).await,
    };
    let custom_price = match custom_price_from_form(
        &form.price,
        &form.price_interval,
        def.as_ref(),
        def.as_ref().and_then(|d| d.price_currency.as_deref()),
    ) {
        Ok(c) => c,
        Err(e) => return render_card(&state, &ctx, form.selector, None, Some(e), None).await,
    };
    let owner = owner_node(&state, &form.selector).await;
    // Activating a plan the site already holds returns the row it has and
    // ignores the price, so a price typed here would be dropped without a
    // word — and then read as an older node below. Send it to the row's own
    // price form instead. A node that cannot list the rows is left to answer
    // the activation itself.
    if custom_price.is_some() {
        let held = fetch_activations(&state, sel.clone(), owner.as_deref()).await;
        if held.is_some_and(|v| v.iter().any(|a| a.package_id == Some(form.package_id))) {
            return render_card(
                &state,
                &ctx,
                form.selector,
                None,
                Some(format!(
                    "This site already has \"{name}\", so nothing was changed. To give it a \
                     price of its own, use \"Change price\" on it."
                )),
                None,
            )
            .await;
        }
    }
    let asked_custom = custom_price.is_some();
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::PackageActivate {
            sel,
            package_id: form.package_id,
            package: def,
            valid_from,
            custom_price,
        },
    )
    .await;
    let (flash, error) = activate_outcome(resp, &name, valid_from.is_some(), asked_custom);
    render_card(&state, &ctx, form.selector, flash, error, None).await
}

#[derive(Deserialize)]
pub struct PriceForm {
    pub selector: String,
    pub activation_id: i64,
    #[serde(default)]
    pub price: String,
    #[serde(default)]
    pub price_interval: String,
    /// `1` = "Back to plan price".
    #[serde(default)]
    pub reset: Option<String>,
}

/// The card's message after a price change: `(flash, error)`.
///
/// An owning node older than this request cannot decode it: over the network
/// it refuses the body ("bad request body", as the other new-request checks
/// in this crate read it), over the local socket serde names the unknown
/// variant. Either way nothing changed, which the operator must be told in
/// plain words rather than as a transport fault.
fn set_price_outcome(
    resp: Result<RpcResponse, crate::dispatcher::DispatchError>,
    reset: bool,
) -> (Option<String>, Option<String>) {
    const OLD_NODE: &str = "The price was not changed. The server that owns this site runs an \
                            older Hyperion that cannot store a price of its own. Upgrade that \
                            server and try again.";
    match resp {
        Ok(RpcResponse::PackageSetPrice(a)) => {
            let name = if a.package_name.is_empty() {
                "The plan".to_string()
            } else {
                format!("\"{}\"", a.package_name)
            };
            let msg = if reset {
                format!(
                    "{name} is back on the plan's price, {}. A new price for the plan moves it again.",
                    a.pretty_price()
                )
            } else {
                format!(
                    "{name} now costs {} on this site. A new price for the plan leaves it as it is.",
                    a.pretty_price()
                )
            };
            (Some(msg), None)
        }
        Ok(RpcResponse::Error(e)) if e.to_string().contains("unknown variant") => {
            (None, Some(OLD_NODE.into()))
        }
        Err(crate::dispatcher::DispatchError::Remote(inner))
            if inner.to_string().contains("bad request body") =>
        {
            (None, Some(OLD_NODE.into()))
        }
        Ok(RpcResponse::Error(e)) => (None, Some(e.to_string())),
        Ok(_) => (None, Some("unexpected response".into())),
        Err(e) => (None, Some(e.to_string())),
    }
}

/// The currency a price change is checked in: the activation's own, or the
/// plan's when an older activation was stored without one. The node resolves
/// it the same way and stores it, and never lets the plan's replace one the
/// site already has.
fn price_change_currency<'a>(
    activation: Option<&'a str>,
    plan: Option<&'a ServicePackage>,
) -> Option<&'a str> {
    activation
        .filter(|c| !c.trim().is_empty())
        .or_else(|| plan.and_then(|p| p.price_currency.as_deref()))
        .filter(|c| !c.trim().is_empty())
}

/// The site's activations for a price change, or the card's error.
///
/// Unlike `fetch_activations`, a node that answered with a refusal is not
/// "did not answer": the operator needs its words to act on them.
fn price_change_activations(
    resp: Result<RpcResponse, crate::dispatcher::DispatchError>,
) -> Result<Vec<HostingPackage>, String> {
    match resp {
        Ok(RpcResponse::PackageActivations(v)) => Ok(v),
        Ok(RpcResponse::Error(e)) => Err(format!(
            "The price was not changed. The server that owns this site answered: {e}"
        )),
        Ok(_) => Err("The price was not changed: unexpected response.".into()),
        Err(e) => Err(format!(
            "The price was not changed. The server that owns this site could not be \
             reached: {e}"
        )),
    }
}

/// POST /hostings/packages/price — give one site's plan a price of its own,
/// or put it back on the plan's.
///
/// Gated like the start date. The plan's price is read on the MASTER (the
/// only place definitions live) and carried to the owning node, which has
/// none to look it up in.
pub async fn post_set_price(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<PriceForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    // The plan and the currency come from the site's OWN activation, read off
    // the owning node (the currency from its plan only when the row has none)
    // — never from the form, which anyone can edit to point at a cheaper
    // plan's price.
    let owner = owner_node(&state, &form.selector).await;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::PackageActivations {
            sel: sel.clone(),
            history: false,
        },
    )
    .await;
    let held = match price_change_activations(resp) {
        Ok(v) => v,
        Err(e) => return render_card(&state, &ctx, form.selector, None, Some(e), None).await,
    };
    let Some(activation) = held.into_iter().find(|a| a.id == form.activation_id) else {
        let e = hyperion_rpc::RpcError::NotFound {
            kind: "package activation".into(),
            id: form.activation_id.to_string(),
        };
        return render_card(&state, &ctx, form.selector, None, Some(e.to_string()), None).await;
    };
    let def = match activation.package_id {
        // The plan the activation came from. Absent once its definition was
        // deleted: there is no plan price then to compare with or go back to.
        Some(id) => {
            match hyperion_rpc_client::call(&state.agent_socket, Request::PackageGet { id }).await?
            {
                RpcResponse::PackageGet(p) => Some(p),
                RpcResponse::Error(hyperion_rpc::RpcError::NotFound { .. }) => None,
                RpcResponse::Error(e) => {
                    return render_card(
                        &state,
                        &ctx,
                        form.selector,
                        None,
                        Some(e.to_string()),
                        None,
                    )
                    .await;
                }
                _ => return Err(AppError::Internal("unexpected response".into())),
            }
        }
        None => None,
    };
    // Typing the plan's own price is going back to it, so the site follows
    // the plan again rather than carrying a "custom" price that is not.
    let custom = if form.reset.is_some() {
        None
    } else {
        match custom_price_from_form(
            &form.price,
            &form.price_interval,
            def.as_ref(),
            price_change_currency(activation.price_currency.as_deref(), def.as_ref()),
        ) {
            Ok(c) => c,
            Err(e) => return render_card(&state, &ctx, form.selector, None, Some(e), None).await,
        }
    };
    let reset = custom.is_none();
    if reset && def.is_none() {
        return render_card(
            &state,
            &ctx,
            form.selector,
            None,
            Some(
                "The plan behind this site's price was deleted, so there is no plan price to go \
                 back to. Type the price this site pays instead."
                    .into(),
            ),
            None,
        )
        .await;
    }
    let plan_price = def.map(|d| hyperion_types::PlanPrice {
        price_minor: d.price_minor,
        price_currency: d.price_currency,
        price_interval: d.price_interval,
    });
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::PackageSetPrice {
            sel,
            activation_id: form.activation_id,
            custom,
            plan_price,
        },
    )
    .await;
    let (flash, error) = set_price_outcome(resp, reset);
    render_card(&state, &ctx, form.selector, flash, error, None).await
}

#[derive(Deserialize)]
pub struct CancelForm {
    pub selector: String,
    pub activation_id: i64,
}

/// POST /hostings/packages/cancel — stop an entitlement.
///
/// The node restores what this package switched on, except where another
/// package the site still holds forces the same feature. Nothing here
/// needs to know that rule; it just has to reach the owning node.
pub async fn post_cancel(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<CancelForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let owner = owner_node(&state, &form.selector).await;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::PackageCancel {
            sel,
            activation_id: form.activation_id,
        },
    )
    .await;
    let (flash, error) = match resp {
        Ok(RpcResponse::PackageCancel(a)) => (
            Some(format!(
                "\"{}\" cancelled. Anything it had switched on — and that nothing else pays for — has been put back the way it was.",
                if a.package_name.is_empty() { "Package".into() } else { a.package_name }
            )),
            None,
        ),
        Ok(RpcResponse::Error(e)) => (None, Some(e.to_string())),
        Ok(_) => (None, Some("unexpected response".into())),
        Err(e) => (None, Some(e.to_string())),
    };
    render_card(&state, &ctx, form.selector, flash, error, None).await
}

#[derive(Deserialize)]
pub struct EnforceForm {
    pub selector: String,
}

/// POST /hostings/packages/enforce — "Switch on now".
///
/// Runs the owning node's drift pass immediately instead of waiting up to an
/// hour for the scheduled one. The pass is node-wide and idempotent (it
/// writes only where something drifted), which is exactly what the hourly
/// tick already does — so there is nothing here this site could do to its
/// neighbours that the clock wouldn't. It never installs ModSecurity (that
/// is apt, minutes, a background job — `post_modsec_install`).
pub async fn post_enforce(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<EnforceForm>,
) -> Result<Response, AppError> {
    if let Err(r) = super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        return Ok(r);
    }
    let owner = owner_node(&state, &form.selector).await;
    let resp =
        crate::dispatcher::dispatch_to_node(&state, owner.as_deref(), Request::PackageEnforceTick)
            .await;
    // The outcome is read off this site's own lines after the pass (see
    // `render_card_inner`), never from the pass's node-wide count: that
    // counted other sites' fixes as this one's, and called a suspended site
    // (which the pass skips) a refusal.
    let error = match resp {
        Ok(RpcResponse::PackageEnforceTick { .. }) => None,
        Ok(RpcResponse::Error(e)) => Some(e.to_string()),
        Ok(_) => Some("unexpected response".into()),
        Err(e) => Some(e.to_string()),
    };
    render_card_inner(&state, &ctx, form.selector, None, error, None, true).await
}

#[derive(Deserialize)]
pub struct ValidFromForm {
    pub selector: String,
    pub activation_id: i64,
    /// `YYYY-MM-DD`, required here: saving an empty date has no meaning.
    pub valid_from: String,
}

/// POST /hostings/packages/valid-from — change when a plan's term begins.
///
/// Backdating moves where the first care report and the billing clock count
/// from; a date in the future is accepted only while the plan has not started.
/// The rule lives on the owning node, which knows whether the plan is in force
/// — this handler only has to carry the date there.
pub async fn post_valid_from(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ValidFromForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let valid_from = match parse_date_input(&form.valid_from) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return render_card(
                &state,
                &ctx,
                form.selector,
                None,
                Some("Pick a start date.".into()),
                None,
            )
            .await;
        }
        Err(e) => return render_card(&state, &ctx, form.selector, None, Some(e), None).await,
    };
    let owner = owner_node(&state, &form.selector).await;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::PackageSetValidFrom {
            sel,
            activation_id: form.activation_id,
            valid_from,
        },
    )
    .await;
    let (flash, error) = match resp {
        Ok(RpcResponse::PackageSetValidFrom(a)) if a.is_pending() => (
            Some(format!(
                "Start date set to {}. The plan is switched on then.",
                preview_date(a.effective_start())
            )),
            None,
        ),
        Ok(RpcResponse::PackageSetValidFrom(a)) => (
            Some(format!(
                "Start date set to {}. The first care report and the billing clock count from it.",
                preview_date(a.effective_start())
            )),
            None,
        ),
        Ok(RpcResponse::Error(e)) => (None, Some(e.to_string())),
        Ok(_) => (None, Some("unexpected response".into())),
        Err(e) => (None, Some(e.to_string())),
    };
    render_card(&state, &ctx, form.selector, flash, error, None).await
}

#[derive(Deserialize)]
pub struct ReportForm {
    pub selector: String,
}

#[derive(Deserialize)]
pub struct ReportRecipientsForm {
    pub selector: String,
    #[serde(default)]
    pub recipients: String,
}

/// Split a free-typed recipient list and check each entry looks like an
/// address. `Err` names the first bad one; an empty list is valid (it clears
/// the setting, and the scheduled report then waits for one).
fn parse_report_recipients(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split([',', ';', '\n', '\r', ' ', '\t']) {
        let a = part.trim();
        if a.is_empty() {
            continue;
        }
        let ok = a.len() <= 254
            && a.matches('@').count() == 1
            && !a.starts_with('@')
            && !a.ends_with('@')
            && a.rsplit('@').next().is_some_and(|d| d.contains('.'))
            && !a
                .chars()
                .any(|c| c.is_control() || c == '<' || c == '>' || c == '"');
        if !ok {
            return Err(format!("\"{a}\" is not a valid e-mail address."));
        }
        if !out.iter().any(|e| e.eq_ignore_ascii_case(a)) {
            out.push(a.to_string());
        }
    }
    if out.len() > 10 {
        return Err("At most 10 addresses.".into());
    }
    Ok(out)
}

/// POST /hostings/packages/report-recipients — who the care report is mailed
/// to. Kept on the owning node in `hosting_kv`, apart from the expiry owner
/// e-mail: different mail, different readers.
pub async fn post_report_recipients(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ReportRecipientsForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let list = match parse_report_recipients(&form.recipients) {
        Ok(l) => l,
        Err(e) => return render_card(&state, &ctx, form.selector, None, Some(e), None).await,
    };
    let (detail, owner) = super::hostings::find_hosting_anywhere(&state, sel).await?;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::HostingKvSet {
            hosting_id: detail.id.as_str().to_string(),
            key: "care_report_recipients".into(),
            value: list.join(", "),
        },
    )
    .await;
    let (flash, error) = match resp {
        Ok(RpcResponse::HostingKvSet) => (
            Some(if list.is_empty() {
                "Care report recipients cleared — reports are held until one is set.".to_string()
            } else {
                format!("Care report will go to {}.", list.join(", "))
            }),
            None,
        ),
        Ok(RpcResponse::Error(e)) => (
            None,
            Some(format!("the server it lives on refused the change: {e}")),
        ),
        Ok(_) => (
            None,
            Some("unexpected response from the server it lives on".into()),
        ),
        Err(e) => (
            None,
            Some(format!("the server it lives on could not be reached: {e}")),
        ),
    };
    render_card(&state, &ctx, form.selector, flash, error, None).await
}

/// POST /hostings/packages/report-preview — render the report and send
/// NOTHING.
///
/// The important half of the pair: the operator reads the exact text their
/// customer will receive before any of it goes out. The node builds it with
/// the same period, recipient and renderer the scheduled send uses, so this
/// is a rehearsal rather than an approximation.
///
/// Gated exactly like activate / cancel. Not a formality: the report quotes
/// the site's traffic, the attacks against it and its integrity-scan
/// verdict, so "it only reads" is not a reason to widen who may ask for it.
pub async fn post_report_preview(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ReportForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    // Hosting-scoped, so it must reach the OWNING node: every metric behind
    // the report is per-node, and the master would truthfully answer "not
    // measured" for all six sections of a worker's site.
    let owner = owner_node(&state, &form.selector).await;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::CareReportPreview { sel },
    )
    .await;
    let (preview, error) = match resp {
        Ok(RpcResponse::CareReportPreview(m)) => (Some(ReportPreview::from_mail(m)), None),
        Ok(RpcResponse::Error(e)) => (None, Some(e.to_string())),
        Ok(_) => (None, Some("unexpected response".into())),
        Err(e) => (None, Some(e.to_string())),
    };
    // No flash on success: the preview block below IS the result, and a
    // "preview rendered" banner over it would only compete with it.
    render_card(&state, &ctx, form.selector, None, error, preview).await
}

/// POST /hostings/packages/report-send — send it now, for real.
///
/// A real send, with the marker to match: the period it covers is recorded
/// as reported, so the scheduled report neither repeats it an hour later
/// nor loses the days before it. The node refuses outright when the site
/// has no owner e-mail or the node has no relay — both come back as an
/// error on the card rather than as a silent success.
pub async fn post_report_send(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ReportForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let owner = owner_node(&state, &form.selector).await;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::CareReportSend { sel },
    )
    .await;
    let (flash, error) = match resp {
        Ok(RpcResponse::CareReportSend(m)) => (
            Some(format!(
                "Care report sent to {}. The period it covers is now recorded as reported, \
                 so the scheduled one won't repeat it.",
                m.to
            )),
            None,
        ),
        Ok(RpcResponse::Error(e)) => (None, Some(e.to_string())),
        Ok(_) => (None, Some("unexpected response".into())),
        Err(e) => (None, Some(e.to_string())),
    };
    // Deliberately no preview of what was just sent: the marker has moved,
    // so re-rendering the mail would show a period that no longer exists.
    render_card(&state, &ctx, form.selector, flash, error, None).await
}

#[derive(Deserialize)]
pub struct ReportRangeForm {
    pub selector: String,
    /// First day the report covers, `YYYY-MM-DD` (UTC).
    #[serde(default)]
    pub from: String,
    /// Last day it covers, inclusive, `YYYY-MM-DD` (UTC).
    #[serde(default)]
    pub to: String,
}

/// The picker's two inclusive UTC days as the half-open `[from, to)` every
/// report period uses: midnight of the first day up to midnight AFTER the
/// last one. The node clamps the end to now, so "to: today" covers today so
/// far.
fn report_range(form: &ReportRangeForm) -> Result<(i64, i64), String> {
    let from = parse_date_input(&form.from)?.ok_or("pick the first day of the report")?;
    let to = parse_date_input(&form.to)?.ok_or("pick the last day of the report")?;
    if to < from {
        return Err("the last day is before the first one".into());
    }
    Ok((from, to + 86_400))
}

/// POST /hostings/packages/report-range-preview — render a one-off report
/// for a range the operator picks, and send NOTHING.
///
/// Same gate, same owning-node dispatch and same renderer as
/// [`post_report_preview`]; only the period differs. The preview it returns
/// carries the range, so its "Send this report" button can only ever send
/// what was just read.
pub async fn post_report_range_preview(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ReportRangeForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let (from, to) = match report_range(&form) {
        Ok(r) => r,
        Err(e) => return render_card(&state, &ctx, form.selector, None, Some(e), None).await,
    };
    let owner = owner_node(&state, &form.selector).await;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::CareReportPreviewRange { sel, from, to },
    )
    .await;
    let (preview, error) = match resp {
        Ok(RpcResponse::CareReportPreviewRange(m)) => {
            let mut p = ReportPreview::from_mail(m);
            p.range_from = form.from.trim().to_string();
            p.range_to = form.to.trim().to_string();
            (Some(p), None)
        }
        Ok(RpcResponse::Error(e)) => (None, Some(e.to_string())),
        Ok(_) => (None, Some("unexpected response".into())),
        Err(e) => (None, Some(e.to_string())),
    };
    render_card(&state, &ctx, form.selector, None, error, preview).await
}

/// POST /hostings/packages/report-range-send — mail that one-off report.
///
/// Outside the schedule: the node leaves the period marker alone, so the
/// next scheduled report covers exactly what it would have anyway. Refuses
/// like Send now does (no recipient, no relay, relay said no).
pub async fn post_report_range_send(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ReportRangeForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let (from, to) = match report_range(&form) {
        Ok(r) => r,
        Err(e) => return render_card(&state, &ctx, form.selector, None, Some(e), None).await,
    };
    let owner = owner_node(&state, &form.selector).await;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::CareReportSendRange { sel, from, to },
    )
    .await;
    let (flash, error) = match resp {
        Ok(RpcResponse::CareReportSendRange(m)) => {
            let p = ReportPreview::from_mail(m);
            (
                Some(format!(
                    "Care report for {} sent to {}. The scheduled report is unaffected.",
                    p.period, p.to
                )),
                None,
            )
        }
        Ok(RpcResponse::Error(e)) => (None, Some(e.to_string())),
        Ok(_) => (None, Some("unexpected response".into())),
        Err(e) => (None, Some(e.to_string())),
    };
    render_card(&state, &ctx, form.selector, flash, error, None).await
}

/// Build and render the card, or collapse to nothing.
///
/// Empty response (the HTMX swap removes the skeleton) in two cases:
///   * no package was ever defined AND this site holds none — the
///     operator does not sell care, so the feature stays invisible;
///   * this site holds none and the viewer can't activate any — an
///     empty "you have no packages" card on a customer's site is an
///     upsell nobody asked this panel to run.
async fn render_card(
    state: &SharedState,
    ctx: &AuthCtx,
    selector: String,
    flash: Option<String>,
    error: Option<String>,
    preview: Option<ReportPreview>,
) -> Result<Response, AppError> {
    render_card_inner(state, ctx, selector, flash, error, preview, false).await
}

/// [`render_card`], plus — when `after_enforce` — the outcome of a "Switch on
/// now" pass for THIS site, judged from the card's own lines once they are
/// re-read: the pass is node-wide, so its count of corrected settings says
/// nothing about this site.
async fn render_card_inner(
    state: &SharedState,
    ctx: &AuthCtx,
    selector: String,
    mut flash: Option<String>,
    mut error: Option<String>,
    preview: Option<ReportPreview>,
    after_enforce: bool,
) -> Result<Response, AppError> {
    let sel = super::hostings::parse_selector_public(&selector)?;
    let (detail, owner) = super::hostings::find_hosting_anywhere(state, sel.clone()).await?;
    // Reading the card is ordinary hosting-detail access — the customer
    // whose invoice this justifies holds exactly that and nothing more.
    if let Err(r) = super::hostings::require_hosting_access(
        state,
        ctx,
        detail.id.as_str(),
        false,
        Capability::HostingView,
    )
    .await
    {
        return Ok(r);
    }
    // The same evaluation the activate / cancel handlers run, so a
    // rendered button always corresponds to an action that will be
    // allowed. Server-side: hiding a button is not a permission check.
    let can_manage = super::hostings::require_manage_for_selector(
        state,
        ctx,
        &selector,
        Capability::ProfilesManage,
    )
    .await
    .is_ok();

    let activations = match crate::dispatcher::dispatch_to_node(
        state,
        owner.as_deref(),
        Request::PackageActivations {
            sel: sel.clone(),
            history: false,
        },
    )
    .await
    {
        Ok(RpcResponse::PackageActivations(v)) => v,
        // A node that can't answer must not render as "you hold nothing"
        // — that reads as a cancelled entitlement. Collapse instead.
        _ => return Ok(Html(String::new()).into_response()),
    };
    let definitions = fetch_packages(state).await.unwrap_or_default();
    if definitions.is_empty() && activations.is_empty() {
        return Ok(Html(String::new()).into_response());
    }
    if activations.is_empty() && !can_manage {
        return Ok(Html(String::new()).into_response());
    }

    let live = live_feature_state(state, owner.as_deref(), &detail).await;
    // The reporting cadence this site adds up to, folded with the package
    // layer's own rule — the customer keeps the most they paid for, so a
    // weekly package next to a quarterly one delivers weekly and a package
    // pinning reports off cannot silence one that sells them.
    //
    // Folded off the CURRENT definitions rather than the activation's
    // snapshot: the snapshot lives on the owning node and never crosses the
    // wire. The two differ only between an edit and the next enforcement
    // pass, and everywhere else on this card an edited package already
    // shows what it is about to do.
    let cadence = activations
        .iter()
        // A plan waiting for its start date sells nothing yet.
        .filter(|a| !a.is_pending())
        .filter_map(|a| {
            a.package_id
                .and_then(|pid| definitions.iter().find(|d| d.id == pid))
        })
        .fold(ReportCadence::Leave, |acc, d| {
            acc.combine(d.features.report_cadence)
        });
    // Does anything this site holds actually sell a report? Only then is
    // the delivery marker worth an extra round trip — and only then do the
    // preview / send controls belong on the card at all.
    let sells_report = schedules_report(cadence);
    let delivery = if sells_report {
        report_delivery(state, owner.as_deref(), &detail, cadence).await
    } else {
        ReportDelivery::NotScheduled
    };
    let now = hyperion_types::now_secs();
    let held: Vec<HeldPackage> = activations
        .iter()
        .map(|a| {
            let def = a
                .package_id
                .and_then(|pid| definitions.iter().find(|d| d.id == pid));
            build_held(a, def, live.as_ref(), &delivery, now)
        })
        .collect();
    // A Core Rule Set line that is off on a node with no ModSecurity can't
    // come back on any pass until the engine is installed — say so, and offer
    // the install, rather than "it will be switched back on automatically".
    // Only a node that ANSWERS "no engine" counts; one that can't say keeps
    // the ordinary wording.
    let mut held = held;
    let engine_missing = if held
        .iter()
        .flat_map(|h| &h.included)
        .any(|l| l.needs_engine)
    {
        super::hostings::fetch_modsec_status(state, owner.as_deref())
            .await
            .is_some_and(|st| !st.available())
    } else {
        false
    };
    mark_fixable(&mut held, engine_missing);
    if after_enforce && error.is_none() {
        let still_off = held.iter().any(|h| h.can_switch_now);
        if detail.state != hyperion_types::HostingState::Active {
            error = Some(
                "This site is not active, so the pass leaves it alone; what the plan sells \
                 is switched on once the site is active again."
                    .into(),
            );
        } else if still_off {
            error = Some(
                "Some of it is still off. The server refused the change — its log has the \
                 reason (look for \"could not apply a paid feature\")."
                    .into(),
            );
        } else {
            flash = Some("Everything this plan sells is switched on.".into());
        }
    }
    // Don't offer what the site already holds: the partial unique index
    // rejects a second active row for the same package, so the only
    // thing that picker entry could produce is an error message.
    let offerable: Vec<Offerable> = definitions
        .iter()
        .filter(|d| d.enabled)
        .filter(|d| !activations.iter().any(|a| a.package_id == Some(d.id)))
        .map(offerable_from)
        .collect();

    // Read from the same kv list as everything else on this card; an
    // unreadable node shows as "no recipient", which is also what it sends.
    let report_to = crate::dispatcher::dispatch_to_node(
        state,
        owner.as_deref(),
        Request::HostingKvList {
            hosting_id: detail.id.as_str().to_string(),
        },
    )
    .await
    .ok()
    .and_then(|r| match r {
        RpcResponse::HostingKvList(v) => v
            .into_iter()
            .find(|(k, _)| k == "care_report_recipients")
            .map(|(_, v)| v.trim().to_string()),
        _ => None,
    })
    .unwrap_or_default();

    // The monthly checklist lives on the owning node beside the feature
    // toggles, which is also where the customer's report is assembled.
    // For DISPLAY, an unreadable record shows as nothing ticked: untouched
    // is undone, and a read we could not make is not evidence of work.
    let checks = read_service_checks(state, owner.as_deref(), detail.id.as_str())
        .await
        .unwrap_or_default();
    let period = hyperion_types::care_check::period_key(now);
    let prev = hyperion_types::care_check::previous_period(&period).unwrap_or_default();
    // What THIS site is asked, from the packages it holds — read off the
    // activation snapshots that came back with the card, not from the
    // definitions: the snapshot is what the owning node ticks against, and
    // showing the operator a different list from the one their tick lands in
    // is the seam this whole feature could fail at.
    // Plans still waiting for their start date ask for nothing.
    let in_force: Vec<HostingPackage> = activations
        .iter()
        .filter(|a| !a.is_pending())
        .cloned()
        .collect();
    let live_items = resolve_site_check_items(&in_force);
    // A month already ticked keeps the list it was ticked against, so editing
    // a plan mid-month never rescores what somebody already signed off.
    let check_rows: Vec<ServiceCheckRow> = checks
        .items_now(&period, &live_items)
        .into_iter()
        .map(|item| {
            let mark = checks.month(&period).and_then(|m| m.get(&item.id));
            ServiceCheckRow {
                id: item.id,
                label: item.label,
                detail: item.detail,
                checked: mark.is_some(),
                by: mark.map(|m| m.by.clone()).unwrap_or_default(),
                at: mark
                    .map(|m| crate::handlers::stats::fmt_ago(&m.at))
                    .unwrap_or_default(),
                note: mark.map(|m| m.note.clone()).unwrap_or_default(),
            }
        })
        .collect();
    let checks_done = check_rows.iter().filter(|r| r.checked).count();
    let check_rows_total = check_rows.len();
    // A month with nothing ticked at all is far more likely to be "this site
    // was never on a plan then" than "we skipped it", so it is not nagged
    // about; a month someone STARTED and left half-done is the real signal.
    let (prev_outstanding, prev_total) = if checks.month(&prev).is_some() {
        (
            checks.outstanding_defs(&prev).len(),
            checks.items_for(&prev).len(),
        )
    } else {
        (0, 0)
    };

    let tpl = PackagesCardTpl {
        report_to,
        check_period: period.clone(),
        check_period_label: month_label(&period),
        checks: check_rows,
        checks_total: check_rows_total,
        checks_done,
        prev_period_label: month_label(&prev),
        prev_outstanding,
        prev_total,
        show_checks: held.iter().any(|h| !h.pending),
        in_force_count: held.iter().filter(|h| !h.pending).count(),
        selector,
        csrf_token: super::session_csrf_token(state, ctx),
        held,
        offerable,
        can_manage,
        can_install_modsec: ctx.is_admin_or_higher(),
        sells_report,
        preview,
        today: date_input(chrono::Utc::now().timestamp()),
        flash,
        error,
    };
    Ok(Html(tpl.render()?).into_response())
}

/// Carry a package edit to the activations on every OTHER node.
///
/// `hosting_packages` rows are co-located with their hosting, so the UPDATE
/// the agent just ran covers the sites this server owns and no others. The
/// price, the name and the feature bundle are snapshotted on purpose and stay
/// put; the letter language and the monthly checklist are not — they are what
/// the operator expects to change under the sites already sold, and nothing on
/// a worker ever re-derives them from the definition.
///
/// Returns the nodes that could not be told, by label. An empty vector means
/// every node applied it. Callers MUST surface a non-empty result: a node that
/// missed the edit goes on checking last month's list for ever, and the only
/// place that would ever show up is a customer's report.
async fn relist_on_every_node(
    state: &SharedState,
    package_id: i64,
    letters_lang: &str,
    check_items: &str,
    report_omit: &str,
) -> Vec<String> {
    let nodes: Vec<hyperion_types::NodeSummary> = match crate::dispatcher::cached_nodes(state)
        .await
        .map(hyperion_rpc::codec::Response::NodesList)
    {
        // A standalone install answers with an EMPTY list, not an error, so
        // an error here is not "there are no nodes" — it is "nobody could
        // say". Reporting that as a clean save is the same failure this
        // whole function exists to fix, one level up: the operator would
        // be told the edit landed everywhere when it may have landed
        // nowhere but here.
        Ok(RpcResponse::NodesList(v)) => v,
        _ => return vec!["this server (could not list its servers)".to_string()],
    };
    if nodes.is_empty() {
        return Vec::new();
    }
    let req = Request::PackageRelist {
        package_id,
        letters_lang: letters_lang.to_string(),
        check_items: check_items.to_string(),
        report_omit: report_omit.to_string(),
    };
    let (answered, failed) = crate::dispatcher::fan_out_reporting(state, nodes, req).await;
    let mut missed: Vec<String> = Vec::new();
    for (node, resp) in answered {
        match resp {
            RpcResponse::PackageRelist { .. } => {}
            // An agent too old to know the request answers with an error, and
            // that node's sites are exactly as stale as an unreachable one's.
            _ => missed.push(super::care::node_label(&node)),
        }
    }
    for (node, _) in failed {
        missed.push(super::care::node_label(&node));
    }
    missed.sort();
    missed.dedup();
    missed
}

/// Move every ACTIVE activation of `pkg` — on this server and on every node —
/// to the definition's current price. Returns how many moved and the nodes
/// that could not be told (by label), which a caller MUST surface: those
/// sites go on showing and reminding the old price.
///
/// The master is asked over its own socket, and skipped in the node list if
/// it appears there, so its sites are counted once.
async fn reprice_on_every_node(state: &SharedState, pkg: &ServicePackage) -> (u64, Vec<String>) {
    let req = Request::PackageReprice {
        package_id: pkg.id,
        price_minor: pkg.price_minor,
        price_currency: pkg.price_currency.clone(),
        price_interval: pkg.price_interval.clone(),
    };
    let mut moved = 0u64;
    let mut missed: Vec<String> = Vec::new();
    match hyperion_rpc_client::call(&state.agent_socket, req.clone()).await {
        Ok(RpcResponse::PackageReprice { repriced }) => moved += repriced,
        _ => missed.push("this server".to_string()),
    }
    let nodes: Vec<hyperion_types::NodeSummary> = match crate::dispatcher::cached_nodes(state)
        .await
        .map(hyperion_rpc::codec::Response::NodesList)
    {
        Ok(RpcResponse::NodesList(v)) => v,
        _ => {
            missed.push("the other servers (could not list them)".to_string());
            return (moved, missed);
        }
    };
    let mut remote = Vec::with_capacity(nodes.len());
    for n in nodes {
        if n.node_id != crate::dispatcher::LOCAL_NODE_SENTINEL
            && !crate::dispatcher::is_master_hostname(state, &n.node_id).await
        {
            remote.push(n);
        }
    }
    if remote.is_empty() {
        return (moved, missed);
    }
    let (answered, failed) = crate::dispatcher::fan_out_reporting(state, remote, req).await;
    for (node, resp) in answered {
        match resp {
            RpcResponse::PackageReprice { repriced } => moved += repriced,
            // An agent too old to know the request answers with an error.
            _ => missed.push(super::care::node_label(&node)),
        }
    }
    for (node, _) in failed {
        missed.push(super::care::node_label(&node));
    }
    missed.sort();
    missed.dedup();
    (moved, missed)
}

/// The site's ACTIVE activations, from the node that owns it.
///
/// `None` when the node did not answer — which a caller must not read as
/// "this site holds nothing": on this card that is the difference between a
/// silent collapse and rendering a cancelled entitlement.
async fn fetch_activations(
    state: &SharedState,
    sel: HostingSelector,
    owner: Option<&str>,
) -> Option<Vec<HostingPackage>> {
    match crate::dispatcher::dispatch_to_node(
        state,
        owner,
        Request::PackageActivations {
            sel,
            history: false,
        },
    )
    .await
    {
        Ok(RpcResponse::PackageActivations(v)) => Some(v),
        _ => None,
    }
}

/// The checklist a site is on, from the packages it HOLDS.
///
/// Union across activations, deduped by id, built-in four when none of them
/// says anything. Only ACTIVE activations count: a cancelled plan is not a
/// promise, and its items must stop being asked for the month after it ends.
pub fn resolve_site_check_items(
    activations: &[HostingPackage],
) -> Vec<hyperion_types::care_check::CheckItemDef> {
    let snapshots: Vec<&str> = activations
        .iter()
        .filter(|a| a.state == hyperion_types::package::PackageState::Active)
        .map(|a| a.check_items.as_str())
        .collect();
    hyperion_types::care_check::resolve_check_items(&snapshots)
}

fn build_held(
    a: &HostingPackage,
    def: Option<&ServicePackage>,
    live: Option<&LiveFeatureState>,
    delivery: &ReportDelivery,
    now: i64,
) -> HeldPackage {
    let pending = a.is_pending();
    let start = a.effective_start();
    let omit = a.report_omit_set();
    let mut included = def
        .map(|d| {
            let mut lines = included_features(&d.features, live);
            // The report is the sixth feature the bundle sells, and the
            // only one whose "is it actually happening?" is a send
            // marker rather than a live setting — hence its own builder
            // and its own site-level input.
            lines.extend(report_feature(d.features.report_cadence, delivery, omit));
            lines
        })
        .unwrap_or_default();
    if pending {
        // A plan that has not started is not "not on" — it is not supposed to
        // be on yet. Reporting the site's live state against it would put an
        // amber "not on" next to every line of a plan that is behaving exactly
        // as scheduled.
        for line in &mut included {
            line.status = "pending";
            line.live_label = String::new();
        }
    }
    HeldPackage {
        pending,
        starts_label: if !pending {
            String::new()
        } else if start > now {
            // Whole days, rounded UP: "in 0 days" for a plan that starts in
            // five hours would read as already started.
            match (start - now + 86_399) / 86_400 {
                1 => "tomorrow".to_string(),
                n => format!("in {n} days"),
            }
        } else {
            "on the next enforcement pass".to_string()
        },
        valid_from_label: preview_date(start),
        valid_from_input: date_input(start),
        max_date: date_input(if pending { now + 365 * 86_400 } else { now }),
        sections_note: if omit.is_empty() {
            String::new()
        } else {
            format!(
                "{} of {} report sections",
                omit.sent_count(),
                ReportSection::ALL.len()
            )
        },
        activation_id: a.id,
        // The activation carries the name; the definition carries the
        // sales copy. Falling back to the activation's copy keeps a
        // deleted definition's row readable.
        name: if a.package_name.is_empty() {
            def.map(|d| d.name.clone())
                .unwrap_or_else(|| "Care package".into())
        } else {
            a.package_name.clone()
        },
        description: def.map(|d| d.description.clone()).unwrap_or_default(),
        // The PRICE SNAPSHOT, never the definition's current price: what
        // the customer agreed to is what the card must show.
        price: a.pretty_price(),
        price_custom: a.price_custom,
        plan_price: def
            .map(|d| d.pretty_price())
            .filter(|p| p != "—")
            .unwrap_or_default(),
        price_input: price_major(a.price_minor),
        price_interval: a.price_interval.clone().unwrap_or_default(),
        price_currency: a.price_currency.clone().unwrap_or_default(),
        next_billing_at: a.next_billing_at,
        included,
        orphaned: def.is_none(),
        can_switch_now: false,
        needs_engine: false,
    }
}

/// Which buttons each held package gets: "Switch on now" where a pass can
/// fix a line, the ModSecurity install where the Core Rule Set waits for the
/// engine. `engine_missing` must be the node's own answer — a node that
/// could not say keeps the ordinary "switched back on automatically".
fn mark_fixable(held: &mut [HeldPackage], engine_missing: bool) {
    for h in held {
        for line in &mut h.included {
            line.needs_engine &= engine_missing;
        }
        h.needs_engine = h.included.iter().any(|l| l.needs_engine);
        h.can_switch_now = h
            .included
            .iter()
            .any(|l| l.status == "inactive" && !l.needs_engine);
    }
}

/// `YYYY-MM-DD` (UTC) — what `<input type="date">` takes and returns.
fn date_input(ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// A date input back to midnight UTC. Empty = no date given. UTC because every
/// period key and report window in the product is UTC, so a date the operator
/// types means the same instant on every node.
fn parse_date_input(raw: &str) -> Result<Option<i64>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let d = chrono::NaiveDate::parse_from_str(raw, "%Y-%m-%d")
        .map_err(|_| format!("\"{raw}\" is not a date — expected YYYY-MM-DD"))?;
    let midnight = d
        .and_hms_opt(0, 0, 0)
        .ok_or_else(|| format!("\"{raw}\" is not a date"))?;
    Ok(Some(midnight.and_utc().timestamp()))
}

/// Turn a bundle into customer-facing lines, one per feature the package
/// actually FORCES. `Leave` produces no line at all — a package that
/// says nothing about monitoring must not appear to sell it.
fn included_features(f: &PackageFeatures, live: Option<&LiveFeatureState>) -> Vec<IncludedFeature> {
    let mut out = Vec::new();
    out.extend(bool_feature(
        f.wp_auto_update,
        live.map(|l| l.wp_auto_update),
        "Automatic WordPress updates",
        "WordPress updates left manual",
        "Minor and security releases are applied for you, so a published \
         vulnerability isn't left open for weeks.",
    ));
    out.extend(bool_feature(
        f.integrity_scan,
        live.map(|l| l.integrity_scan),
        "File integrity and malware scanning",
        "File integrity scanning switched off",
        "Every core and plugin file is compared against what WordPress.org \
         published, and the site's files are scanned for known malware.",
    ));
    out.extend(bool_feature(
        f.monitoring,
        live.map(|l| l.monitoring),
        "Uptime monitoring",
        "Uptime monitoring switched off",
        "The site is fetched on a schedule and an alert goes out when it \
         stops answering — you hear it from us, not from a customer.",
    ));
    if let Some(want) = f.firewall_level() {
        use hyperion_types::waf::WafLevel;
        let (status, live_label) = match live.map(|l| l.waf_level) {
            None => ("unknown", String::new()),
            // "At least Standard" is kept by Strict too.
            Some(l) if l == want || (want == WafLevel::Standard && l == WafLevel::Strict) => {
                ("active", String::new())
            }
            Some(l) => (
                "inactive",
                format!("currently {}", l.label().to_lowercase()),
            ),
        };
        out.push(IncludedFeature {
            label: match want {
                WafLevel::Off => "Firewall switched off".to_string(),
                WafLevel::Standard => "Web-application firewall".to_string(),
                WafLevel::Strict => "Web-application firewall, strict rules".to_string(),
            },
            detail: "Common attack patterns are blocked at the web server, before they \
                     ever reach WordPress."
                .to_string(),
            status,
            live_label,
            needs_engine: false,
        });
    }
    if let Some(want) = f.crs.forces() {
        use hyperion_types::crs::CrsMode;
        let (status, live_label) = match live.map(|l| l.crs) {
            None => ("unknown", String::new()),
            Some(m) if m == want => ("active", String::new()),
            Some(m) => (
                "inactive",
                format!("currently {}", m.label().to_lowercase()),
            ),
        };
        out.push(IncludedFeature {
            label: match want {
                CrsMode::Off => "OWASP Core Rule Set switched off".to_string(),
                CrsMode::Detect => "OWASP Core Rule Set, detection".to_string(),
                CrsMode::Block => "OWASP Core Rule Set".to_string(),
            },
            detail: "Every request is checked against the OWASP Core Rule Set, the \
                     industry-standard rules for SQL injection, cross-site scripting and \
                     other attacks."
                .to_string(),
            status,
            live_label,
            // Switching it ON from off is the only move that needs the engine.
            needs_engine: want != CrsMode::Off
                && status == "inactive"
                && live.map(|l| l.crs) == Some(CrsMode::Off),
        });
    }
    out.extend(bool_feature(
        f.bruteforce,
        live.map(|l| l.bruteforce),
        "Brute-force protection",
        "Brute-force protection switched off",
        "Repeated failed logins to WordPress get the address blocked at the \
         server's firewall.",
    ));
    if let Some(want) = f.backup_cadence.kv_value() {
        let (status, live_label) = match live.map(|l| l.backup_cadence) {
            None => ("unknown", String::new()),
            Some(c) if c.as_str() == want => ("active", String::new()),
            Some(c) => ("inactive", format!("currently {}", c.as_str())),
        };
        // Say what was actually bought: "every 3 days", not the bare word
        // "custom", and note a retention promise when the package carries one.
        let cadence_phrase = match f.backup_cadence {
            BackupCadence::Custom => match f.backup_interval_days {
                1 => "every day".to_string(),
                n if n > 0 => format!("every {n} days"),
                _ => "custom".to_string(),
            },
            _ => want.to_string(),
        };
        let label = if want == "off" {
            "Automatic backups switched off".into()
        } else {
            let mut l = format!("Automatic backups — {cadence_phrase}");
            match (f.backup_keep_days, f.backup_keep_last) {
                (d, _) if d > 0 => l.push_str(&format!(", kept {d} days")),
                (_, n) if n > 0 => l.push_str(&format!(", keeping the last {n}")),
                _ => {}
            }
            l
        };
        out.push(IncludedFeature {
            label,
            detail: "A full copy of the files and the database is taken on \
                     that cadence and kept, so a bad update or a broken \
                     plugin is an hour's problem rather than a lost site."
                .to_string(),
            status,
            live_label,
            needs_engine: false,
        });
    }
    out
}

/// One boolean feature's line, or `None` when the package leaves it
/// alone. `live == None` means the node couldn't be read, and renders as
/// "couldn't check" — never as a tick, because a false all-clear on a
/// paid feature is the one failure mode that costs the operator a
/// customer.
fn bool_feature(
    toggle: FeatureToggle,
    live: Option<bool>,
    on_label: &str,
    off_label: &str,
    detail: &'static str,
) -> Option<IncludedFeature> {
    let want = toggle.forces()?;
    let (status, live_label) = match live {
        None => ("unknown", String::new()),
        Some(v) if v == want => ("active", String::new()),
        Some(true) => ("inactive", "currently on".to_string()),
        Some(false) => ("inactive", "currently off".to_string()),
    };
    Some(IncludedFeature {
        label: if want { on_label } else { off_label }.to_string(),
        detail: detail.to_string(),
        status,
        live_label,
        needs_engine: false,
    })
}

/// The care report's line: the cadence this package sells, and whether the
/// customer is really getting it.
///
/// Same three states as `bool_feature`, and the same rule behind them — a
/// node we couldn't read renders "couldn't check", never a report that went
/// out. `Leave` produces no line at all: a package with no opinion about
/// reports must not appear to sell one.
fn report_feature(
    cadence: ReportCadence,
    delivery: &ReportDelivery,
    omit: ReportOmit,
) -> Option<IncludedFeature> {
    let label = report_cadence_label(cadence)?;
    let (status, live_label) = match delivery {
        ReportDelivery::Unknown => ("unknown", String::new()),
        // Reachable only for `Off`, whose promise is the ABSENCE of a mail
        // and is therefore kept by there being nothing scheduled. Anything
        // else here would mean we were asked about a cadence nobody sells,
        // and "couldn't check" is the honest answer to that.
        ReportDelivery::NotScheduled => {
            if cadence == ReportCadence::Off {
                ("active", String::new())
            } else {
                ("unknown", String::new())
            }
        }
        ReportDelivery::Scheduled {
            cadence: got,
            last_sent,
        } => {
            // The fold takes the most frequent cadence the site holds, so
            // another package can only ever make the report arrive MORE
            // often than this one promises — never less. That is a promise
            // kept, not drift, so it stays "on" and simply names what the
            // customer actually receives.
            let mut note = if *got == cadence {
                String::new()
            } else {
                format!(
                    "arrives {} — another package on this site pays for that; ",
                    report_cadence_label(*got).unwrap_or("—")
                )
            };
            note.push_str(&match last_sent {
                Some(ts) => format!("last sent {}", crate::handlers::stats::fmt_ago(ts)),
                // Not an error: a fresh activation's first period simply
                // hasn't elapsed yet.
                None => "none sent yet".to_string(),
            });
            ("active", note)
        }
    };
    Some(IncludedFeature {
        label: format!("Care report — {label}"),
        detail: report_detail(omit),
        status,
        live_label,
        needs_engine: false,
    })
}

/// What the care report covers, in the words the card uses.
///
/// The long-standing sentence when the plan sends everything — unchanged, so a
/// plan nobody trimmed reads exactly as before. When it leaves sections out the
/// sentence names the ones it SENDS: a card that listed "attacks blocked" for a
/// plan that does not send them would be selling something the customer never
/// receives.
fn report_detail(omit: ReportOmit) -> String {
    if omit.is_empty() {
        return "A plain-language e-mail to the site's owner covering the \
                period: attacks blocked, updates applied, traffic, uptime, \
                backups taken and what the integrity scan found. It is what \
                makes work nobody notices visible."
            .to_string();
    }
    let phrases: Vec<&str> = ReportSection::ALL
        .into_iter()
        .filter(|s| omit.sends(*s))
        .map(|s| match s {
            ReportSection::Attacks => "attacks blocked",
            ReportSection::Updates => "updates applied",
            ReportSection::Traffic => "traffic",
            ReportSection::Uptime => "uptime",
            ReportSection::Backups => "backups taken",
            ReportSection::Integrity => "what the integrity scan found",
            ReportSection::Performance => "speed and Core Web Vitals",
            ReportSection::Service => "the monthly checks done by hand",
        })
        .collect();
    let list = match phrases.as_slice() {
        [] => String::new(),
        [one] => (*one).to_string(),
        [rest @ .., last] => format!("{} and {}", rest.join(", "), last),
    };
    format!(
        "A plain-language e-mail to the site's owner covering the period: {list}. \
         It is what makes work nobody notices visible."
    )
}

/// Czech label for a report cadence, or `None` when the package has no
/// opinion at all (`Leave`) — callers that must print something render
/// that as "—".
///
/// Czech because the report itself is: the customer's mail, its subject and
/// its period all speak Czech, so naming the cadence in English here would
/// describe a thing that doesn't exist under that name.
fn report_cadence_label(c: ReportCadence) -> Option<&'static str> {
    match c {
        ReportCadence::Leave => None,
        ReportCadence::Off => Some("off"),
        ReportCadence::Weekly => Some("weekly"),
        ReportCadence::Monthly => Some("monthly"),
        ReportCadence::Quarterly => Some("quarterly"),
    }
}

/// Does this cadence actually put a report in the customer's inbox?
///
/// `Off` and `Leave` do not — the first pins reports off, the second has no
/// opinion — which is exactly the split the send tick makes with its own
/// (service-private) `report_cadence_secs`. Anything that hides the
/// preview / send controls has to agree with what the tick would do.
fn schedules_report(c: ReportCadence) -> bool {
    matches!(
        c,
        ReportCadence::Weekly | ReportCadence::Monthly | ReportCadence::Quarterly
    )
}

/// What the five package features are set to on this site RIGHT NOW.
///
/// Mirrors `Service::package_live_state` through the same four sources:
/// two `hosting_kv` keys on the owning node, the monitor row, and the
/// vhost options already on the detail we hold. `None` when the kv read
/// failed — the card then claims nothing rather than guessing, which is
/// also why `LiveFeatureState` has no `Default`.
async fn live_feature_state(
    state: &SharedState,
    owner: Option<&str>,
    detail: &hyperion_types::HostingDetail,
) -> Option<LiveFeatureState> {
    let kv: Vec<(String, String)> = match crate::dispatcher::dispatch_to_node(
        state,
        owner,
        Request::HostingKvList {
            hosting_id: detail.id.as_str().to_string(),
        },
    )
    .await
    {
        Ok(RpcResponse::HostingKvList(v)) => v,
        _ => return None,
    };
    let value = |key: &str| -> Option<String> {
        kv.iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.trim().to_string())
    };
    // Both toggles default ON when the key is absent, matching the
    // service-side getters — "never configured" is not "switched off".
    let wp_auto_update = value("wp_auto_update").map(|v| v != "off").unwrap_or(true);
    let integrity_scan = value("integrity_scan_enabled")
        .map(|v| v != "off")
        .unwrap_or(true);
    // A site state, never `Leave`: an unset or unrecognised cadence means
    // no scheduled backup, which is `Off`.
    let backup_cadence = match value("backup_cadence").as_deref() {
        Some("daily") => BackupCadence::Daily,
        Some("weekly") => BackupCadence::Weekly,
        Some("monthly") => BackupCadence::Monthly,
        Some("custom") => BackupCadence::Custom,
        _ => BackupCadence::Off,
    };
    // The custom period + retention overrides the site currently carries;
    // absent or unparseable is 0 ("no opinion"), matching the service side.
    let num = |key: &str| value(key).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let backup_interval_days = num("backup_interval_days");
    let backup_keep_days = num("backup_keep_days");
    let backup_keep_last = num("backup_keep_last");
    // A hosting with no monitor row is not being monitored, and a missing
    // row is exactly what MonitorGet answers with NotFound — so anything
    // other than a config that says enabled reads as off.
    let monitor = crate::dispatcher::dispatch_to_node(
        state,
        owner,
        Request::MonitorGet {
            sel: HostingSelector::Id(detail.id.clone()),
        },
    )
    .await;
    let monitoring =
        matches!(monitor, Ok(RpcResponse::MonitorGet { ref config, .. }) if config.enabled);
    Some(LiveFeatureState {
        wp_auto_update,
        integrity_scan,
        monitoring,
        hardening: detail.vhost_options.effective_waf_level() != hyperion_types::waf::WafLevel::Off,
        waf_level: detail.vhost_options.effective_waf_level(),
        crs: detail.vhost_options.crs_settings().mode,
        // Default ON when absent, like the scanner's own reading.
        bruteforce: value("http_bruteforce_scan_enabled")
            .map(|v| v != "off")
            .unwrap_or(true),
        backup_cadence,
        backup_interval_days,
        backup_keep_days,
        backup_keep_last,
    })
}

/// `hosting_kv` key the service writes after a care report actually goes
/// out — the end of the last period the customer was told about.
///
/// Spelled out here rather than imported because it is private to
/// `hyperion-core`: the service owns every write, this only reads it, and a
/// read that finds nothing means "no report has been sent yet", never
/// "reports are off".
const CARE_REPORT_KV_PERIOD_END: &str = "care_report_period_end";

/// The delivery half of the report — the one thing the panel cannot work
/// out for itself: when a report was last really sent.
///
/// `cadence` is folded by the caller from the packages the site holds; this
/// only adds the marker, which is why an unreadable node collapses the
/// whole thing to `Unknown` instead of answering "never sent" and painting
/// a paid feature as silently broken.
async fn report_delivery(
    state: &SharedState,
    owner: Option<&str>,
    detail: &hyperion_types::HostingDetail,
    cadence: ReportCadence,
) -> ReportDelivery {
    let kv: Vec<(String, String)> = match crate::dispatcher::dispatch_to_node(
        state,
        owner,
        Request::HostingKvList {
            hosting_id: detail.id.as_str().to_string(),
        },
    )
    .await
    {
        Ok(RpcResponse::HostingKvList(v)) => v,
        _ => return ReportDelivery::Unknown,
    };
    let last_sent = kv
        .iter()
        .find(|(k, _)| k == CARE_REPORT_KV_PERIOD_END)
        .and_then(|(_, v)| v.trim().parse::<i64>().ok());
    ReportDelivery::Scheduled { cadence, last_sent }
}

/// The node id the hosting lives on (`None` = master), for dispatch.
/// Failure collapses to `None`: the local agent then answers, and it
/// answers "no such hosting" rather than silently writing to the wrong
/// site.
async fn owner_node(state: &SharedState, selector: &str) -> Option<String> {
    let sel = super::hostings::parse_selector_public(selector).ok()?;
    super::hostings::find_hosting_anywhere(state, sel)
        .await
        .ok()
        .and_then(|(_, node)| node)
}

// ============================================================
//  Small shared helpers
// ============================================================

/// "49000" → "490.00" for the edit form; empty for an unpriced package.
fn price_major(minor: Option<i64>) -> String {
    match minor {
        Some(m) => format!("{:.2}", m as f64 / 100.0),
        None => String::new(),
    }
}

/// Parse "490.00" / "490,00" / "490" → 49000 (minor units).
fn parse_price_major(s: &str) -> Result<Option<i64>, AppError> {
    let s = s.trim().replace(',', ".");
    if s.is_empty() {
        return Ok(None);
    }
    let n: f64 = s
        .parse()
        .map_err(|_| AppError::BadRequest(format!("price not numeric: {s}")))?;
    if n < 0.0 {
        return Err(AppError::BadRequest("price must be ≥ 0".into()));
    }
    // `nan` / `inf` parse as f64, and a huge number saturates the cast to
    // i64::MAX, which overflows every sum it joins.
    let minor = (n * 100.0).round();
    if !minor.is_finite() || minor >= MAX_PRICE_MINOR as f64 {
        return Err(AppError::BadRequest(PRICE_NOT_A_NUMBER.into()));
    }
    Ok(Some(minor as i64))
}

/// The first amount, in minor units, a typed price may not reach.
const MAX_PRICE_MINOR: i64 = 1_000_000_000_000;
const PRICE_NOT_A_NUMBER: &str =
    "Type the price as a number that is not negative, e.g. 990 or 990.50.";

fn redirect_flash(msg: &str) -> Response {
    Redirect::to(&format!("/packages?flash={}", urlencoding(msg))).into_response()
}

fn redirect_error(msg: &str) -> Response {
    Redirect::to(&format!("/packages?error={}", urlencoding(msg))).into_response()
}

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn money_groups_thousands_and_keeps_the_cents() {
        assert_eq!(fmt_money(49_000), "490.00");
        assert_eq!(fmt_money(150_000), "1\u{202f}500.00");
        assert_eq!(fmt_money(123_456_789), "1\u{202f}234\u{202f}567.89");
        assert_eq!(fmt_money(5), "0.05");
    }

    fn pkg_with(features: PackageFeatures, report_omit: &str) -> ServicePackage {
        ServicePackage {
            id: 1,
            name: "Care".into(),
            slug: "care".into(),
            description: String::new(),
            enabled: true,
            price_minor: None,
            price_currency: None,
            price_interval: None,
            letters_lang: String::new(),
            check_items: String::new(),
            report_omit: report_omit.into(),
            features,
            active_count: 0,
            created_at: 0,
            updated_at: 0,
        }
    }

    /// The plan list must never show a feature the plan leaves alone — that
    /// would read as selling it — and must show a pinned-off one as an
    /// exclusion, not as included.
    #[test]
    fn includes_lists_only_what_the_plan_forces() {
        let p = pkg_with(
            PackageFeatures {
                wp_auto_update: FeatureToggle::On,
                hardening: FeatureToggle::Off,
                backup_cadence: BackupCadence::Custom,
                backup_interval_days: 3,
                backup_keep_days: 30,
                report_cadence: ReportCadence::Monthly,
                ..Default::default()
            },
            "attacks,traffic",
        );
        let got: Vec<(&str, String, bool)> = includes(&p)
            .into_iter()
            .map(|i| (i.label, i.detail, i.off))
            .collect();
        assert_eq!(
            got,
            vec![
                ("WordPress updates", String::new(), false),
                ("Firewall", "kept off".to_string(), true),
                ("Backups", "every 3 days · kept 30 days".to_string(), false),
                (
                    "Care report",
                    "monthly · 6 of 8 sections".to_string(),
                    false
                ),
            ]
        );
        assert!(includes(&pkg_with(PackageFeatures::default(), "")).is_empty());
    }

    fn range(from: &str, to: &str) -> Result<(i64, i64), String> {
        report_range(&ReportRangeForm {
            selector: "x".into(),
            from: from.into(),
            to: to.into(),
        })
    }

    fn card(preview: Option<ReportPreview>) -> String {
        PackagesCardTpl {
            selector: "id:abc".into(),
            csrf_token: "tok".into(),
            held: Vec::new(),
            in_force_count: 1,
            offerable: Vec::new(),
            can_manage: true,
            can_install_modsec: false,
            sells_report: true,
            report_to: "zakaznik@pece.cz".into(),
            preview,
            today: "2026-10-05".into(),
            flash: None,
            error: None,
            check_period: "2026-10".into(),
            check_period_label: String::new(),
            checks: Vec::new(),
            checks_done: 0,
            checks_total: 0,
            prev_period_label: String::new(),
            prev_outstanding: 0,
            prev_total: 0,
            show_checks: false,
        }
        .render()
        .expect("render")
    }

    fn mail() -> CareReportMail {
        CareReportMail {
            subject: "Report".into(),
            body: "body".into(),
            period_start: 1_767_225_600,
            period_end: 1_769_904_000,
            to: "zakaznik@pece.cz".into(),
            cadence: "monthly".into(),
            entirely_unmeasured: false,
        }
    }

    /// The range picker is always there; the send button only on a
    /// custom-range preview, carrying exactly the range that was rendered.
    #[test]
    fn card_offers_a_range_send_only_for_a_range_preview() {
        let html = card(None);
        assert!(html.contains("/hostings/packages/report-range-preview"));
        assert!(!html.contains("/hostings/packages/report-range-send"));

        let scheduled = card(Some(ReportPreview::from_mail(mail())));
        assert!(!scheduled.contains("/hostings/packages/report-range-send"));

        let mut p = ReportPreview::from_mail(mail());
        p.range_from = "2026-01-01".into();
        p.range_to = "2026-01-31".into();
        let html = card(Some(p));
        assert!(html.contains("/hostings/packages/report-range-send"));
        assert!(html.contains(r#"name="from" value="2026-01-01""#), "{html}");
        assert!(html.contains(r#"name="to" value="2026-01-31""#), "{html}");
        assert!(html.contains("custom range preview"));
        assert!(html.contains("1 Jan 2026 – 31 Jan 2026"), "{html}");
    }

    #[test]
    fn report_range_is_half_open_over_inclusive_days() {
        // 1 Jan 2026 .. 31 Jan 2026 inclusive = [1 Jan 00:00, 1 Feb 00:00).
        assert_eq!(
            range("2026-01-01", "2026-01-31"),
            Ok((1_767_225_600, 1_769_904_000))
        );
        // One day is a real window.
        let (a, b) = range("2026-01-01", "2026-01-01").expect("one day");
        assert_eq!(b - a, 86_400);
        assert!(range("2026-02-01", "2026-01-31").is_err(), "reversed");
        assert!(range("", "2026-01-31").is_err(), "missing start");
        assert!(range("2026-01-01", "").is_err(), "missing end");
        assert!(range("nope", "2026-01-31").is_err(), "not a date");
    }

    fn live(monitoring: bool, cadence: BackupCadence) -> LiveFeatureState {
        LiveFeatureState {
            wp_auto_update: true,
            integrity_scan: false,
            monitoring,
            hardening: false,
            waf_level: hyperion_types::waf::WafLevel::Off,
            crs: hyperion_types::crs::CrsMode::Off,
            bruteforce: true,
            backup_cadence: cadence,
            backup_interval_days: 0,
            backup_keep_days: 0,
            backup_keep_last: 0,
        }
    }

    #[test]
    fn only_forced_features_get_a_line() {
        let f = PackageFeatures {
            monitoring: FeatureToggle::On,
            backup_cadence: BackupCadence::Daily,
            ..Default::default()
        };
        let lines = included_features(&f, Some(&live(true, BackupCadence::Daily)));
        assert_eq!(lines.len(), 2, "leave ⇒ no line at all");
        assert!(lines.iter().all(|l| l.status == "active"));
        // The customer is told the cadence they bought, not just "backups".
        assert!(lines[1].label.contains("daily"), "{}", lines[1].label);
    }

    #[test]
    fn a_paid_feature_that_is_off_reads_as_not_active() {
        let f = PackageFeatures {
            monitoring: FeatureToggle::On,
            backup_cadence: BackupCadence::Daily,
            ..Default::default()
        };
        let lines = included_features(&f, Some(&live(false, BackupCadence::Weekly)));
        assert_eq!(lines[0].status, "inactive");
        assert_eq!(lines[0].live_label, "currently off");
        assert_eq!(lines[1].status, "inactive");
        assert_eq!(lines[1].live_label, "currently weekly");
        assert!(lines.iter().all(|l| !l.needs_engine));
    }

    /// A Core Rule Set line that is off may be waiting for ModSecurity —
    /// the card then offers the install instead of promising a pass that
    /// cannot switch it on. Only switching ON from off needs the engine.
    #[test]
    fn crs_off_but_sold_may_need_the_engine() {
        use hyperion_types::crs::CrsMode;
        let f = PackageFeatures {
            crs: CrsPin::Detect,
            ..Default::default()
        };
        let mut l = live(true, BackupCadence::Off);
        let lines = included_features(&f, Some(&l));
        assert_eq!(lines[0].status, "inactive");
        assert!(lines[0].needs_engine);

        // Blocking instead of detecting: the engine is there, a pass fixes it.
        l.crs = CrsMode::Block;
        let lines = included_features(&f, Some(&l));
        assert_eq!(lines[0].status, "inactive");
        assert!(!lines[0].needs_engine);

        // Unreadable node: "couldn't check", never an install offer.
        let lines = included_features(&f, None);
        assert_eq!(lines[0].status, "unknown");
        assert!(!lines[0].needs_engine);
    }

    /// The create form is pre-filled with the built-ins. Saved untouched,
    /// that has to come back as the BUILT-INS — same ids, so
    /// `validate_check_items` collapses it to "" — and not as four look-alike
    /// custom items whose ids nothing in 24 months of history matches.
    #[test]
    fn the_prefilled_builtin_list_round_trips_to_the_builtin_ids() {
        use hyperion_types::care_check::{builtin_check_items, parse_check_items};
        let text = check_items_to_text(&builtin_check_items());
        // `current` on the create path is `parse_check_items("")`, i.e. the
        // built-ins — which is what makes the label match find their ids.
        let back = parse_check_items_text(&text, &parse_check_items(""));
        assert_eq!(back, builtin_check_items());
        // Including the one id with an underscore, which the package slug
        // rule would have rewritten to `post-update`.
        assert!(back.iter().any(|i| i.id == "post_update"));
    }

    /// Re-ordering, adding and deleting must leave every surviving item's id
    /// alone — the id is what 24 months of ticks are filed under.
    #[test]
    fn editing_the_list_keeps_the_ids_of_the_items_that_stay() {
        use hyperion_types::care_check::CheckItemDef;
        let current = vec![
            CheckItemDef {
                id: "post_update".into(),
                label: "Still working after updates".into(),
                detail: String::new(),
            },
            CheckItemDef {
                id: "gdpr-review".into(),
                label: "GDPR review".into(),
                detail: "Cookie banner".into(),
            },
        ];
        // Re-ordered, one deleted, one added, one note edited, and one
        // capitalisation fixed.
        let text = "gdpr review | Cookie banner and the DPA\nStock feed | Ran the importer by hand";
        let back = parse_check_items_text(text, &current);
        assert_eq!(
            back.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            vec!["gdpr-review", "stock-feed"],
            "a kept item keeps its id; a new one is slugged from its name"
        );
        assert_eq!(back[0].detail, "Cookie banner and the DPA");
    }

    /// A textarea posts CRLF; nothing else in the panel does. The same
    /// mismatch silently forked every multi-line letter override once.
    #[test]
    fn crlf_and_blank_lines_and_comments_are_not_items() {
        let back = parse_check_items_text(
            "Render\r\n\r\n# a note to self\r\nForms | and their delivery\r\n   \r\n",
            &[],
        );
        assert_eq!(
            back.iter().map(|i| i.label.as_str()).collect::<Vec<_>>(),
            vec!["Render", "Forms"]
        );
        assert_eq!(back[1].detail, "and their delivery");
    }

    /// Two lines naming the same check are one check, not a pair that can
    /// disagree about whether it was done.
    #[test]
    fn a_repeated_line_is_one_item() {
        let back = parse_check_items_text("GDPR review\nGDPR  review | again", &[]);
        assert_eq!(back.len(), 1);
    }

    #[test]
    fn a_name_with_no_letters_is_not_an_item() {
        // Would otherwise slug to "", and an empty id is a mark filed under
        // nothing.
        assert!(parse_check_items_text("---\n|||\n   ", &[]).is_empty());
    }

    #[test]
    fn czech_names_slug_without_diacritics() {
        let back = parse_check_items_text("Kontrola záloh a obnovy", &[]);
        assert_eq!(back[0].id, "kontrola-zaloh-a-obnovy");
    }

    #[test]
    fn unreadable_node_never_renders_a_tick() {
        let f = PackageFeatures {
            monitoring: FeatureToggle::On,
            backup_cadence: BackupCadence::Daily,
            ..Default::default()
        };
        let lines = included_features(&f, None);
        assert!(
            lines.iter().all(|l| l.status == "unknown"),
            "a server we couldn't read must not paint a paid feature green"
        );
    }

    /// `Off` is a promise too ("this package keeps X off"), and it is
    /// kept when the site has X off — the inverse of the On case.
    #[test]
    fn a_feature_pinned_off_is_active_when_the_site_has_it_off() {
        let f = PackageFeatures {
            integrity_scan: FeatureToggle::Off,
            ..Default::default()
        };
        let lines = included_features(&f, Some(&live(true, BackupCadence::Off)));
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].status, "active");
        assert!(lines[0].label.contains("off"), "{}", lines[0].label);
    }

    #[test]
    fn price_round_trips_through_the_form() {
        assert_eq!(parse_price_major("490.00").expect("parse"), Some(49_000));
        assert_eq!(parse_price_major("490,00").expect("parse"), Some(49_000));
        assert_eq!(parse_price_major("  ").expect("parse"), None);
        assert!(parse_price_major("-1").is_err());
        assert!(parse_price_major("free").is_err());
        for bad in [
            "nan",
            "NaN",
            "inf",
            "-inf",
            "infinity",
            "1e300",
            "10000000000",
        ] {
            assert!(parse_price_major(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_price_major("9999999999.99").expect("just under the cap"),
            Some(999_999_999_999)
        );
        // The card's own fields refuse them with the usual words.
        let plan = priced_plan(99_000, "monthly");
        assert_eq!(
            super::custom_price_from_form("inf", "", Some(&plan), Some("Kč")),
            Err(PRICE_NOT_A_NUMBER.to_string())
        );
        assert_eq!(price_major(Some(49_000)), "490.00");
        assert_eq!(price_major(None), "");
    }

    /// Saving the Edit form untouched must not change the plan's checklist.
    ///
    /// The class of bug this guards is the one that has landed twice: a form
    /// round-trip that looks lossless and is not, so fixing a typo in the
    /// package name quietly rewrites something the customer is billed
    /// against. Both directions matter — a plan on the built-ins must stay on
    /// the built-ins (stored as ""), and a custom plan must come back
    /// byte-identical.
    #[test]
    fn saving_the_edit_form_untouched_changes_nothing() {
        use hyperion_types::care_check::{check_items_to_json, parse_check_items, CheckItemDef};
        let form = |text: Option<String>| PackageForm {
            name: "Péče Plus".into(),
            slug: String::new(),
            description: String::new(),
            enabled: Some("1".into()),
            price_major: String::new(),
            price_currency: String::new(),
            price_interval: String::new(),
            reprice_existing: None,
            feat_wp_auto_update: "leave".into(),
            feat_integrity_scan: "leave".into(),
            feat_monitoring: "leave".into(),
            feat_hardening: "leave".into(),
            feat_crs: None,
            feat_bruteforce: None,
            feat_backup_cadence: "leave".into(),
            feat_backup_interval_days: None,
            feat_backup_keep_days: None,
            feat_backup_keep_last: None,
            feat_report_cadence: Some("leave".into()),
            letters_lang: Some(String::new()),
            check_items_text: text,
            report_sections_form: None,
            rs_attacks: None,
            rs_updates: None,
            rs_traffic: None,
            rs_uptime: None,
            rs_backups: None,
            rs_integrity: None,
            rs_performance: None,
            rs_service: None,
        };

        // A plan on the built-ins: the textarea shows them, and saving them
        // back has to resolve to the built-in IDS so the agent collapses it
        // to "" — not to four look-alikes with slugged-from-label ids.
        let stored = "";
        let shown = check_items_to_text(&parse_check_items(stored));
        let out = form(Some(shown))
            .into_input(None, None, Some(stored), None, None, None)
            .expect("input");
        assert_eq!(
            parse_check_items(&out.check_items),
            hyperion_types::care_check::builtin_check_items()
        );

        // A custom plan comes back byte-identical.
        let custom = check_items_to_json(&[
            CheckItemDef {
                id: "gdpr-review".into(),
                label: "GDPR revize".into(),
                detail: "Cookie lišta a DPA".into(),
            },
            CheckItemDef {
                id: "stock-feed".into(),
                label: "Import skladu".into(),
                detail: String::new(),
            },
        ]);
        let shown = check_items_to_text(&parse_check_items(&custom));
        let out = form(Some(shown))
            .into_input(None, None, Some(&custom), None, None, None)
            .expect("input");
        assert_eq!(out.check_items, custom);

        // A form that does not carry the field at all leaves the stored list
        // alone. Absent must never mean "clear it".
        let out = form(None)
            .into_input(None, None, Some(&custom), None, None, None)
            .expect("input");
        assert_eq!(out.check_items, custom);

        // A form that carries it EMPTY does mean "clear it" — which the agent
        // reads back as the built-in four, never as a plan promising nothing.
        let out = form(Some(String::new()))
            .into_input(None, None, Some(&custom), None, None, None)
            .expect("input");
        assert_eq!(out.check_items, "");
    }

    /// An unticked checkbox is ABSENT from a POST body, so the form carries a
    /// marker that says the group was there at all. Without it, saving a typo
    /// fix from an older cached form would silently strip every section.
    #[test]
    fn the_section_choice_round_trips_and_absent_never_means_leave_out() {
        let base = || PackageForm {
            name: "Péče Plus".into(),
            slug: String::new(),
            description: String::new(),
            enabled: Some("1".into()),
            price_major: String::new(),
            price_currency: String::new(),
            price_interval: String::new(),
            reprice_existing: None,
            feat_wp_auto_update: "leave".into(),
            feat_integrity_scan: "leave".into(),
            feat_monitoring: "leave".into(),
            feat_hardening: "leave".into(),
            feat_crs: None,
            feat_bruteforce: None,
            feat_backup_cadence: "leave".into(),
            feat_backup_interval_days: None,
            feat_backup_keep_days: None,
            feat_backup_keep_last: None,
            feat_report_cadence: Some("monthly".into()),
            letters_lang: None,
            check_items_text: None,
            report_sections_form: None,
            rs_attacks: None,
            rs_updates: None,
            rs_traffic: None,
            rs_uptime: None,
            rs_backups: None,
            rs_integrity: None,
            rs_performance: None,
            rs_service: None,
        };

        // No marker: the stored choice stands, ticked boxes or not.
        let out = base()
            .into_input(None, None, None, None, Some("attacks,uptime"), None)
            .expect("input");
        assert_eq!(out.report_omit, "attacks,uptime");
        // …and creating a plan from a form with no group sends everything.
        let out = base()
            .into_input(None, None, None, None, None, None)
            .expect("input");
        assert_eq!(out.report_omit, "");

        // Marker present: the UNticked boxes are the ones left out.
        let mut f = base();
        f.report_sections_form = Some("1".into());
        for slot in [
            &mut f.rs_updates,
            &mut f.rs_traffic,
            &mut f.rs_backups,
            &mut f.rs_integrity,
            &mut f.rs_performance,
            &mut f.rs_service,
        ] {
            *slot = Some("on".into());
        }
        let out = f
            .into_input(None, None, None, None, Some(""), None)
            .expect("input");
        assert_eq!(out.report_omit, "attacks,uptime");

        // Marker present, everything ticked: nothing left out, stored as "".
        let mut f = base();
        f.report_sections_form = Some("1".into());
        for slot in [
            &mut f.rs_attacks,
            &mut f.rs_updates,
            &mut f.rs_traffic,
            &mut f.rs_uptime,
            &mut f.rs_backups,
            &mut f.rs_integrity,
            &mut f.rs_performance,
            &mut f.rs_service,
        ] {
            *slot = Some("on".into());
        }
        let out = f
            .into_input(None, None, None, None, Some("attacks"), None)
            .expect("input");
        assert_eq!(out.report_omit, "");
    }

    #[test]
    fn a_start_date_is_midnight_utc_and_empty_means_none() {
        assert_eq!(parse_date_input(""), Ok(None));
        assert_eq!(parse_date_input("   "), Ok(None));
        // 2026-09-01 00:00:00 UTC
        assert_eq!(parse_date_input("2026-09-01"), Ok(Some(1_788_220_800)));
        assert_eq!(date_input(1_788_220_800), "2026-09-01");
        assert_eq!(date_input(1_788_220_800 + 86_399), "2026-09-01");
        assert!(parse_date_input("1.9.2026").is_err());
        assert!(parse_date_input("2026-13-40").is_err());
    }

    /// The two fixes the card offers for a plan that isn't what was sold:
    /// "Switch on now" when a pass can do it, the ModSecurity install when
    /// the Core Rule Set waits for an engine the node doesn't have — and
    /// never "switched back on automatically" over a line no pass can fix.
    #[test]
    fn card_offers_the_fix_that_can_actually_switch_it_on() {
        let a = HostingPackage {
            id: 9,
            hosting_id: hyperion_types::HostingId("h1".into()),
            package_id: Some(1),
            package_name: "Security".into(),
            letters_lang: String::new(),
            check_items: String::new(),
            report_omit: String::new(),
            valid_from: None,
            enforcement_started: true,
            price_minor: None,
            price_currency: None,
            price_interval: None,
            price_custom: false,
            next_billing_at: None,
            state: hyperion_types::PackageState::Active,
            activated_at: 1,
            cancelled_at: None,
            prior_state_json: None,
        };
        let def = pkg_with(
            PackageFeatures {
                crs: CrsPin::Detect,
                ..Default::default()
            },
            "",
        );
        let render = |engine_missing: bool, admin: bool| {
            let mut held = vec![build_held(
                &a,
                Some(&def),
                Some(&live(true, BackupCadence::Off)),
                &ReportDelivery::NotScheduled,
                1_000_000_000,
            )];
            mark_fixable(&mut held, engine_missing);
            PackagesCardTpl {
                selector: "id:abc".into(),
                csrf_token: "tok".into(),
                held,
                in_force_count: 1,
                offerable: Vec::new(),
                can_manage: true,
                can_install_modsec: admin,
                sells_report: false,
                report_to: String::new(),
                preview: None,
                today: "2026-10-05".into(),
                flash: None,
                error: None,
                check_period: "2026-10".into(),
                check_period_label: String::new(),
                checks: Vec::new(),
                checks_done: 0,
                checks_total: 0,
                prev_period_label: String::new(),
                prev_outstanding: 0,
                prev_total: 0,
                show_checks: false,
            }
            .render()
            .expect("render")
        };

        // Engine there: a pass fixes it, so offer the pass.
        let html = render(false, true);
        assert!(html.contains("/hostings/packages/enforce"), "{html}");
        assert!(html.contains("switched back on automatically"));
        assert!(!html.contains("/hostings/modsec-install"));

        // No engine: the install, not a pass that would change nothing.
        let html = render(true, true);
        assert!(html.contains("/hostings/modsec-install"), "{html}");
        assert!(
            html.contains("isn&#x27;t installed on this server")
                || html.contains("isn't installed on this server"),
            "{html}"
        );
        assert!(!html.contains("/hostings/packages/enforce"));

        // …and only for someone allowed to install packages on a node.
        let html = render(true, false);
        assert!(!html.contains("/hostings/modsec-install"));
    }

    #[test]
    fn a_waiting_plan_shows_waiting_not_not_on() {
        let a = HostingPackage {
            id: 8,
            hosting_id: hyperion_types::HostingId("h1".into()),
            package_id: None,
            package_name: "Plus".into(),
            letters_lang: String::new(),
            check_items: String::new(),
            report_omit: "attacks,uptime".into(),
            valid_from: Some(2_000_000_000),
            enforcement_started: false,
            price_minor: None,
            price_currency: None,
            price_interval: None,
            price_custom: false,
            next_billing_at: None,
            state: hyperion_types::PackageState::Active,
            activated_at: 1,
            cancelled_at: None,
            prior_state_json: None,
        };
        let held = build_held(&a, None, None, &ReportDelivery::Unknown, 1_000_000_000);
        assert!(held.pending);
        assert_eq!(
            held.starts_label,
            format!(
                "in {} days",
                (2_000_000_000 - 1_000_000_000 + 86_399) / 86_400
            )
        );
        assert_eq!(held.valid_from_input, "2033-05-18");
        assert_eq!(held.sections_note, "6 of 8 report sections");
        // A plan in force may be backdated, not postponed.
        let mut live = a.clone();
        live.enforcement_started = true;
        let held = build_held(&live, None, None, &ReportDelivery::Unknown, 1_000_000_000);
        assert!(!held.pending);
        assert_eq!(held.max_date, date_input(1_000_000_000));
    }

    /// The card must not sell what the customer is not sent: the report line
    /// names the sections the plan carries, and is the old sentence unchanged
    /// when it carries them all.
    #[test]
    fn the_report_line_names_only_the_sections_that_are_sent() {
        let all = report_detail(ReportOmit::NONE);
        assert!(
            all.contains("attacks blocked") && all.contains("uptime"),
            "{all}"
        );
        let trimmed = report_detail(ReportOmit::parse(
            "attacks,uptime,traffic,performance,service",
        ));
        assert_eq!(
            trimmed,
            "A plain-language e-mail to the site's owner covering the period: \
             updates applied, backups taken and what the integrity scan found. \
             It is what makes work nobody notices visible."
        );
        let one = report_detail(ReportOmit::parse(
            "attacks,updates,traffic,uptime,integrity,performance,service",
        ));
        assert!(one.contains("period: backups taken. It is"), "{one}");
    }

    #[test]
    fn an_orphaned_activation_still_shows_its_price() {
        let a = HostingPackage {
            id: 7,
            hosting_id: hyperion_types::HostingId("h1".into()),
            package_id: None,
            package_name: String::new(),
            letters_lang: String::new(),
            check_items: String::new(),
            report_omit: String::new(),
            valid_from: None,
            enforcement_started: true,
            price_minor: Some(49_000),
            price_currency: Some("Kč".into()),
            price_interval: Some("monthly".into()),
            price_custom: false,
            next_billing_at: None,
            state: hyperion_types::PackageState::Active,
            activated_at: 0,
            cancelled_at: None,
            prior_state_json: None,
        };
        let held = build_held(&a, None, None, &ReportDelivery::Unknown, 0);
        assert!(held.orphaned);
        assert_eq!(held.price, "490.00 Kč/month");
        assert!(held.included.is_empty());
        assert_eq!(held.name, "Care package", "never renders as a blank row");
    }

    fn priced_plan(minor: i64, interval: &str) -> ServicePackage {
        let mut p = pkg_with(PackageFeatures::default(), "");
        p.price_minor = Some(minor);
        p.price_currency = Some("Kč".into());
        p.price_interval = Some(interval.into());
        p
    }

    fn custom(minor: i64, interval: &str) -> hyperion_types::CustomPrice {
        hyperion_types::CustomPrice {
            price_minor: Some(minor),
            price_interval: Some(interval.into()),
        }
    }

    /// Only a price that differs from the plan's is sent; a field left at the
    /// plan's default takes the plan's value; a bad amount is refused.
    #[test]
    fn custom_price_from_form() {
        let plan = priced_plan(99_000, "monthly");
        let p = Some(&plan);
        const KC: Option<&str> = Some("Kč");
        assert_eq!(super::custom_price_from_form("", "", p, KC), Ok(None));
        assert_eq!(
            super::custom_price_from_form("500", "", p, KC),
            Ok(Some(custom(50_000, "monthly")))
        );
        assert_eq!(super::custom_price_from_form("990", "", p, KC), Ok(None));
        assert_eq!(
            super::custom_price_from_form("990.00", "monthly", p, KC),
            Ok(None)
        );
        assert_eq!(
            super::custom_price_from_form("0", "", p, KC),
            Ok(Some(custom(0, "monthly")))
        );
        assert_eq!(
            super::custom_price_from_form("", "yearly", p, KC),
            Ok(Some(custom(99_000, "yearly")))
        );
        assert!(super::custom_price_from_form("abc", "", p, KC).is_err());
        assert!(super::custom_price_from_form("abc", "yearly", p, KC).is_err());
        assert!(super::custom_price_from_form("-5", "", p, KC).is_err());
        assert!(super::custom_price_from_form("500", "weekly", p, KC).is_err());
    }

    /// A price of its own nobody could be billed for is refused: no currency
    /// to bill it in, or no amount / no interval in the result.
    #[test]
    fn custom_price_must_be_billable() {
        const KC: Option<&str> = Some("Kč");
        // A plan with an amount and an interval but no currency.
        let mut no_cur = priced_plan(99_000, "monthly");
        no_cur.price_currency = None;
        assert_eq!(
            super::custom_price_from_form("500", "", Some(&no_cur), None),
            Err(NO_CURRENCY.to_string())
        );
        // Nothing typed is no price of its own, currency or not.
        assert_eq!(
            super::custom_price_from_form("", "", Some(&no_cur), None),
            Ok(None)
        );
        // A plan with a currency but no amount and no interval.
        let mut unpriced = pkg_with(PackageFeatures::default(), "");
        unpriced.price_currency = Some("Kč".into());
        assert_eq!(
            super::custom_price_from_form("500", "", Some(&unpriced), KC),
            Err(NEEDS_BOTH.to_string())
        );
        assert_eq!(
            super::custom_price_from_form("", "monthly", Some(&unpriced), KC),
            Err(NEEDS_BOTH.to_string())
        );
        assert_eq!(
            super::custom_price_from_form("500", "monthly", Some(&unpriced), KC),
            Ok(Some(custom(50_000, "monthly")))
        );
        // The plan was deleted: the operator types both.
        assert_eq!(
            super::custom_price_from_form("500", "", None, KC),
            Err(NEEDS_BOTH.to_string())
        );
        assert_eq!(
            super::custom_price_from_form("500", "yearly", None, KC),
            Ok(Some(custom(50_000, "yearly")))
        );
        // Only an interval on a priced plan: the amount is the plan's.
        let plan = priced_plan(99_000, "monthly");
        assert_eq!(
            super::custom_price_from_form("", "quarterly", Some(&plan), KC),
            Ok(Some(custom(99_000, "quarterly")))
        );
    }

    /// An old node that dropped both the start date and the price: both are
    /// said, and nothing reads as a success.
    #[test]
    fn old_node_dropping_date_and_price_says_both() {
        let (flash, error) = activate_outcome(
            Ok(RpcResponse::PackageActivate(activation(false))),
            "Care",
            true,
            true,
        );
        assert_eq!(flash, None);
        let error = error.expect("an error");
        assert!(error.contains("ignores start dates"), "{error}");
        assert!(error.contains("cannot store a price of its own"), "{error}");
    }

    #[test]
    fn the_reprice_flash_counts_only_sites_on_the_plans_price() {
        assert_eq!(
            reprice_note(Some(2)),
            " 2 sites on the plan's price now use the new price. Sites with a price of their \
             own keep it."
        );
        assert!(reprice_note(Some(1)).starts_with(" 1 site on the plan's price"));
        assert_eq!(
            reprice_note(None),
            " Sites already on it keep the price they agreed to."
        );
    }

    #[test]
    fn the_plan_editor_says_custom_priced_sites_keep_their_price() {
        let mut pkg = priced_plan(99_000, "monthly");
        pkg.active_count = 3;
        let html = PackagesTpl {
            username: "kevin",
            user_initial: 'k',
            active: "packages",
            css_version: "1",
            htmx_version: "1",
            packages: vec![PackageView {
                includes: Vec::new(),
                check_count: 4,
                custom_checks: false,
                price: "990.00 Kč/month".into(),
                editor: Editor::for_package(&pkg),
                pkg,
            }],
            offered: 1,
            retired: 0,
            new_editor: Editor::blank(),
            new_open: false,
            csrf_token: "tok".into(),
            flash: None,
            error: None,
        }
        .render()
        .expect("render");
        assert!(
            html.contains(
                "Also apply this price to the sites on the plan's price. Sites with a price \
                 of their own keep it."
            ),
            "{html}"
        );
        assert!(!html.contains("Also apply this price to the 3 sites"));
    }

    fn activation(price_custom: bool) -> HostingPackage {
        HostingPackage {
            id: 5,
            hosting_id: hyperion_types::HostingId("h1".into()),
            package_id: Some(1),
            package_name: "Care".into(),
            letters_lang: String::new(),
            check_items: String::new(),
            report_omit: String::new(),
            valid_from: None,
            enforcement_started: true,
            price_minor: Some(if price_custom { 50_000 } else { 99_000 }),
            price_currency: Some("Kč".into()),
            price_interval: Some("monthly".into()),
            price_custom,
            next_billing_at: None,
            state: hyperion_types::PackageState::Active,
            activated_at: 1,
            cancelled_at: None,
            prior_state_json: None,
        }
    }

    /// A node that cannot store a price of its own answers with the plan's
    /// price: the plan is on, at a price nobody asked for, and the card must
    /// say so as an error.
    #[test]
    fn old_node_activate_warning() {
        let (flash, error) = activate_outcome(
            Ok(RpcResponse::PackageActivate(activation(false))),
            "Care",
            false,
            true,
        );
        assert_eq!(flash, None);
        assert_eq!(
            error.as_deref(),
            Some(
                "\"Care\" was activated at the plan's price. The server that owns this site \
                 runs an older Hyperion that cannot store a price of its own. Upgrade that \
                 server, then change the price here."
            )
        );
        // A node that stored it: an ordinary success.
        let (flash, error) = activate_outcome(
            Ok(RpcResponse::PackageActivate(activation(true))),
            "Care",
            false,
            true,
        );
        assert!(flash.is_some() && error.is_none());
        // Nothing custom was asked for: the plan's price is no warning.
        let (flash, error) = activate_outcome(
            Ok(RpcResponse::PackageActivate(activation(false))),
            "Care",
            false,
            false,
        );
        assert!(flash.is_some() && error.is_none());
    }

    const OLD_SET_PRICE: &str = "The price was not changed. The server that owns this site \
                                 runs an older Hyperion that cannot store a price of its own. \
                                 Upgrade that server and try again.";

    #[test]
    fn old_node_set_price_warning() {
        use hyperion_rpc_client::remote::RemoteClientError;
        let refused = Err(crate::dispatcher::DispatchError::Remote(
            RemoteClientError::HttpError {
                code: Some(22),
                stderr: "HTTP 400: bad request body".into(),
            },
        ));
        let (flash, error) = set_price_outcome(refused, false);
        assert_eq!(flash, None);
        assert_eq!(error.as_deref(), Some(OLD_SET_PRICE));
        // The local socket's decode refusal reads the same.
        let (_, error) = set_price_outcome(
            Ok(RpcResponse::Error(hyperion_rpc::RpcError::Validation {
                message: "unknown variant `package_set_price`".into(),
            })),
            false,
        );
        assert_eq!(error.as_deref(), Some(OLD_SET_PRICE));
        // Any other refusal is the node's own words.
        let (_, error) = set_price_outcome(
            Ok(RpcResponse::Error(hyperion_rpc::RpcError::Validation {
                message: "price must not be negative".into(),
            })),
            false,
        );
        assert!(error.is_some_and(|e| e.contains("price must not be negative")));
        // Success names the price the site now pays.
        let (flash, error) =
            set_price_outcome(Ok(RpcResponse::PackageSetPrice(activation(true))), false);
        assert!(error.is_none());
        assert!(flash.is_some_and(|f| f.contains("500.00 Kč/month")));
    }

    /// The activation's own currency wins; the plan's fills in only for an
    /// older activation stored without one.
    #[test]
    fn price_change_currency_prefers_the_activation() {
        let plan = priced_plan(99_000, "monthly");
        let mut eur = plan.clone();
        eur.price_currency = Some("EUR".into());
        assert_eq!(price_change_currency(Some("Kč"), Some(&eur)), Some("Kč"));
        assert_eq!(
            price_change_currency(None, Some(&eur)),
            Some("EUR"),
            "no currency of its own"
        );
        assert_eq!(price_change_currency(Some("  "), Some(&eur)), Some("EUR"));
        let mut no_cur = plan;
        no_cur.price_currency = Some(" ".into());
        assert_eq!(price_change_currency(None, Some(&no_cur)), None);
        assert_eq!(price_change_currency(None, None), None);
        assert_eq!(price_change_currency(Some("Kč"), None), Some("Kč"));
    }

    /// A node that answered with a refusal is quoted, not reported as silent;
    /// one that could not be reached says so.
    #[test]
    fn price_change_activations_says_what_the_node_did() {
        assert_eq!(
            price_change_activations(Ok(RpcResponse::PackageActivations(vec![activation(false)])))
                .map(|v| v.len()),
            Ok(1)
        );
        let err =
            price_change_activations(Ok(RpcResponse::Error(hyperion_rpc::RpcError::Validation {
                message: "the site is in the trash".into(),
            })))
            .expect_err("a refusal");
        assert!(
            err.starts_with("The price was not changed. The server that owns this site answered: ")
                && err.contains("the site is in the trash"),
            "{err}"
        );
        let err =
            price_change_activations(Err(crate::dispatcher::DispatchError::NodeUnreachable {
                node_id: "w1".into(),
                kind: "timeout".into(),
            }))
            .expect_err("unreachable");
        assert!(
            err.starts_with(
                "The price was not changed. The server that owns this site could not be \
                 reached: "
            ) && err.contains("w1"),
            "{err}"
        );
        assert!(price_change_activations(Ok(RpcResponse::HostingDelete))
            .expect_err("odd answer")
            .contains("unexpected response"));
    }

    /// The custom-priced row shows its mark, the plan's own price beside it
    /// and both ways to change it; the roster marks it too.
    #[test]
    fn card_marks_a_custom_price_and_offers_the_way_back() {
        let def = priced_plan(99_000, "monthly");
        let render = |a: &HostingPackage, can_manage: bool| {
            PackagesCardTpl {
                selector: "id:abc".into(),
                csrf_token: "tok".into(),
                held: vec![build_held(
                    a,
                    Some(&def),
                    None,
                    &ReportDelivery::NotScheduled,
                    1_000_000_000,
                )],
                in_force_count: 1,
                offerable: Vec::new(),
                can_manage,
                can_install_modsec: false,
                sells_report: false,
                report_to: String::new(),
                preview: None,
                today: "2026-10-05".into(),
                flash: None,
                error: None,
                check_period: "2026-10".into(),
                check_period_label: String::new(),
                checks: Vec::new(),
                checks_done: 0,
                checks_total: 0,
                prev_period_label: String::new(),
                prev_outstanding: 0,
                prev_total: 0,
                show_checks: false,
            }
            .render()
            .expect("render")
        };
        let html = render(&activation(true), true);
        assert!(html.contains(r#"class="pill warn""#) && html.contains("custom price"));
        assert!(html.contains("plan price"), "{html}");
        assert!(html.contains("990.00 Kč/month"), "{html}");
        assert!(html.contains("/hostings/packages/price"));
        assert!(html.contains("Change price"));
        assert!(html.contains(r#"name="price" value="500.00""#), "{html}");
        assert!(html.contains(r#"name="reset" value="1""#));
        assert!(html.contains("Back to plan price"));
        // The plan is read from the site's own activation, never the form.
        assert!(!html.contains(r#"name="package_id""#), "{html}");
        assert!(!html.contains("The currency stays the same"));
        assert!(html.contains("keeps the plan's currency"));

        // On the plan's price: no mark, no way back, still a way to change it.
        let html = render(&activation(false), true);
        assert!(!html.contains("custom price"));
        assert!(!html.contains("Back to plan price"));
        assert!(html.contains("Change price"));

        // Somebody who may not manage the plan sees none of it.
        let html = render(&activation(true), false);
        assert!(!html.contains("/hostings/packages/price"));
        assert!(!html.contains("custom price"));
    }

    #[test]
    fn the_activate_form_carries_each_plans_price() {
        let html = PackagesCardTpl {
            selector: "id:abc".into(),
            csrf_token: "tok".into(),
            held: Vec::new(),
            in_force_count: 0,
            offerable: vec![offerable_from(&priced_plan(99_000, "monthly"))],
            can_manage: true,
            can_install_modsec: false,
            sells_report: false,
            report_to: String::new(),
            preview: None,
            today: "2026-10-05".into(),
            flash: None,
            error: None,
            check_period: "2026-10".into(),
            check_period_label: String::new(),
            checks: Vec::new(),
            checks_done: 0,
            checks_total: 0,
            prev_period_label: String::new(),
            prev_outstanding: 0,
            prev_total: 0,
            show_checks: false,
        }
        .render()
        .expect("render");
        assert!(
            html.contains(
                r#"data-price="990.00" data-interval="monthly">Care — 990.00 Kč/month</option>"#
            ),
            "{html}"
        );
        assert!(html.contains(r#"placeholder="990.00""#), "{html}");
        assert!(html.contains(r#"name="price_interval""#));
    }

    #[test]
    fn the_roster_marks_a_custom_price() {
        let row = |custom: bool| SiteRow {
            hosting_id: "h1".into(),
            domain: "example.com".into(),
            packages: "Care".into(),
            price: "500.00 Kč/month".into(),
            custom_price: custom,
            since: "Mar 2026".into(),
            next_bill: "in 3 days".into(),
            bill_due: false,
            done: 0,
            total: 4,
            complete: false,
            outstanding: String::new(),
            prev_outstanding: 0,
        };
        let render = |r: SiteRow| {
            SitesPanelTpl {
                period_label: "October 2026".into(),
                rows: vec![r],
                complete: 0,
                recurring: Vec::new(),
                unpriced: 0,
                next_bill: None,
                unreachable: Vec::new(),
            }
            .render()
            .expect("render")
        };
        assert!(render(row(true)).contains("500.00 Kč/month · custom price"));
        assert!(!render(row(false)).contains("custom price"));
    }
}

/// Read the monthly service checklist off the owning node.
///
/// An unreadable node yields an EMPTY checklist, i.e. "nothing was checked".
/// The alternative — treating a failed read as "probably fine" — would let a
/// node being down mark a month done, which is the one direction this record
/// must never fail in.
async fn read_service_checks(
    state: &SharedState,
    owner: Option<&str>,
    hosting_id: &str,
) -> Option<hyperion_types::care_check::CareServiceChecks> {
    let kv: Vec<(String, String)> = match crate::dispatcher::dispatch_to_node(
        state,
        owner,
        Request::HostingKvList {
            hosting_id: hosting_id.to_string(),
        },
    )
    .await
    {
        Ok(RpcResponse::HostingKvList(v)) => v,
        // `None` means "could not read", which is NOT an empty checklist.
        // Collapsing the two was a way to lose a month's work: a failed read
        // followed by one tick wrote the empty value back over everything
        // that was there. Display sites still collapse it to empty — that is
        // the "untouched is undone" direction — but the WRITE path refuses.
        _ => return None,
    };
    Some(
        kv.iter()
            .find(|(k, _)| k == "care_service_checks")
            .map(|(_, v)| hyperion_types::care_check::CareServiceChecks::parse(v))
            .unwrap_or_default(),
    )
}

/// `"2026-09"` → `"September 2026"`. A bare `YYYY-MM` beside a checkbox
/// reads as a version number.
fn month_label(period: &str) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let Some((y, m)) = period.split_once('-') else {
        return period.to_string();
    };
    match m.parse::<usize>() {
        Ok(n) if (1..=12).contains(&n) => format!("{} {y}", MONTHS[n - 1]),
        _ => period.to_string(),
    }
}

#[derive(Deserialize)]
pub struct ServiceCheckForm {
    pub selector: String,
    pub period: String,
    pub item: String,
    /// Absent when the box was unticked — that is how an HTML checkbox
    /// reports "off", and un-ticking has to work: a mark is a claim that
    /// somebody looked, and a claim made by mistake must be retractable.
    #[serde(default)]
    pub checked: Option<String>,
    #[serde(default)]
    pub note: String,
}

/// POST /hostings/packages/service-check — tick or clear one monthly item.
///
/// Gated on manage-level access plus `ProfilesManage`, the same pair the
/// activate / cancel handlers use: this is a record the customer may later
/// be shown, so it is not something a read-only session gets to write.
pub async fn post_service_check(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ServiceCheckForm>,
) -> Result<Response, AppError> {
    let sel = match super::hostings::require_manage_for_selector(
        &state,
        &ctx,
        &form.selector,
        Capability::ProfilesManage,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let (detail, owner) = super::hostings::find_hosting_anywhere(&state, sel.clone()).await?;
    // The list this site is actually on, resolved exactly the way the card
    // renders it. A tick is checked against it: an id the site is not asked
    // for would sit in the record for months, counted by nothing and shown by
    // nothing, and would surface only in a customer's report.
    //
    // A node that cannot be asked what the site holds must therefore not be
    // told a tick at all. Guessing the built-in four here would file the
    // operator's work under a checklist their customer never bought.
    let Some(activations) = fetch_activations(&state, sel, owner.as_deref()).await else {
        return render_card(
            &state,
            &ctx,
            form.selector.clone(),
            None,
            Some(
                "The server it lives on did not answer with this site's care plans, so the tick was not \
                 saved — there is no way to tell which checklist it belongs to. Try again once \
                 the server is reachable."
                    .into(),
            ),
            None,
        )
        .await;
    };
    let live = resolve_site_check_items(&activations);
    // Read-modify-write over one JSON blob, so a read we could not make must
    // NOT become a write: it would put an empty checklist over the whole
    // month's record. Refusing costs one click; the alternative silently
    // destroys the thing this feature exists to keep.
    let Some(mut checks) = read_service_checks(&state, owner.as_deref(), detail.id.as_str()).await
    else {
        return render_card(
            &state,
            &ctx,
            form.selector.clone(),
            None,
            Some(
                "The server it lives on did not answer, so this tick was not saved — writing now would \
                 have overwritten the month's record with an empty one. Try again once the server \
                 is reachable."
                    .into(),
            ),
            None,
        )
        .await;
    };
    // The period comes from the form rather than the clock so the tick lands
    // in the month the operator was looking at — a submit that crosses
    // midnight on the 1st must not file itself under the new month.
    let period = if form.period.trim().is_empty() {
        hyperion_types::care_check::period_key(hyperion_types::now_secs())
    } else {
        form.period.trim().to_string()
    };
    // Scored against the frozen list, which for a month already under way is
    // what the operator was looking at — not what the plan says today.
    let allowed = checks.items_now(&period, &live);
    let item_id = form.item.trim();
    if !allowed.iter().any(|i| i.id == item_id) {
        return render_card(
            &state,
            &ctx,
            form.selector.clone(),
            None,
            Some(format!(
                "\"{item_id}\" is not on this site's checklist for {period} — the care plan may \
                 have been edited since this page was loaded. Reload and try again."
            )),
            None,
        )
        .await;
    }
    // `record`, not `freeze_items` + `set_id`: the decision about WHEN a month
    // becomes a frozen record belongs to the type, because this same form also
    // saves a note and retracts a mistake. See `CareServiceChecks::record`.
    let who = ctx.username.clone();
    checks.record(
        &period,
        item_id,
        form.checked.is_some(),
        &who,
        form.note.trim(),
        hyperion_types::now_secs(),
        &live,
    );
    let saved = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::HostingKvSet {
            hosting_id: detail.id.as_str().to_string(),
            key: "care_service_checks".into(),
            value: checks.to_json(),
        },
    )
    .await;
    let error = match saved {
        Ok(RpcResponse::HostingKvSet) => None,
        Ok(RpcResponse::Error(e)) => {
            Some(format!("the server it lives on refused the change: {e}"))
        }
        Ok(_) => Some("unexpected response from the server it lives on".into()),
        Err(e) => Some(format!("the server it lives on could not be reached: {e}")),
    };
    // Re-render from the node either way, so a refused write shows the
    // checklist as the node actually holds it rather than as the click
    // implied.
    render_card(&state, &ctx, form.selector, None, error, None).await
}
