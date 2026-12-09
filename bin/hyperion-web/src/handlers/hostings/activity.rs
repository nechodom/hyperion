//! "What happened": one time-ordered list of what happened to a website, on
//! its Activity tab.
//!
//! Nothing new is recorded for it. The list is merged, per request, from
//! records that already exist and each of which already has its own page:
//!
//! * the reader's own notifications about the website (problems found,
//!   alerts sent),
//! * the e-mail log of the website (what Hyperion sent about it, and what
//!   did not arrive),
//! * background jobs on the website (backups, restores, moves),
//! * the audit log (changes people and Hyperion made, logins made from the
//!   panel, uptime state changes).
//!
//! Who sees what is decided twice: the handler asks a source only for a
//! reader who may open that source's own page, and [`build_feed`] drops every
//! record that is not about this one website, whatever it was handed. A
//! search that matches by substring ("example.com" also finds
//! "shop.example.com") therefore cannot leak a neighbour's line.

use super::*;
use hyperion_rpc::codec::AuditEntryWire;
use hyperion_types::{EmailLogEntry, JobView, NotificationView};

/// Lines shown at first, and how many "Show older" adds.
const FEED_PAGE: usize = 50;
/// The most the list ever grows to.
const FEED_MAX: usize = 300;
/// Records asked of each source.
const FEED_FETCH: i64 = 300;

/// What a line is about. The buttons above the list filter by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FeedKind {
    /// Something Hyperion noticed and told people about.
    Alert,
    /// Something somebody (or Hyperion) changed.
    Change,
    /// A background job.
    Job,
    /// An e-mail Hyperion sent about the website.
    Mail,
}

impl FeedKind {
    pub(super) const ALL: [FeedKind; 4] = [
        FeedKind::Alert,
        FeedKind::Change,
        FeedKind::Job,
        FeedKind::Mail,
    ];

    pub(super) fn key(self) -> &'static str {
        match self {
            FeedKind::Alert => "alert",
            FeedKind::Change => "change",
            FeedKind::Job => "job",
            FeedKind::Mail => "mail",
        }
    }

    fn button(self) -> &'static str {
        match self {
            FeedKind::Alert => "Problems",
            FeedKind::Change => "Changes",
            FeedKind::Job => "Jobs",
            FeedKind::Mail => "E-mails",
        }
    }

    fn parse(s: Option<&str>) -> Option<FeedKind> {
        FeedKind::ALL.into_iter().find(|k| Some(k.key()) == s)
    }
}

/// One line of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FeedItem {
    pub(super) at: i64,
    pub(super) kind: FeedKind,
    /// The word in the second column: "Problem", "Notice", "Change", …
    pub(super) label: &'static str,
    /// Something went wrong: the line is drawn heavier, in the warning tone.
    pub(super) problem: bool,
    /// One plain sentence.
    pub(super) what: String,
    /// The detail under it; may be empty.
    pub(super) detail: String,
    /// Where it can be looked at, and what the link says.
    pub(super) href: String,
    pub(super) link: &'static str,
}

/// Which sources this reader may see. Each flag is the gate of that
/// source's own page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct FeedAccess {
    /// The reader's own notifications (they have an account's bell).
    pub(super) notifications: bool,
    /// The audit log: `AuditView`. The log is cross-tenant.
    pub(super) audit: bool,
    /// Background jobs: administrators, as on `/jobs`.
    pub(super) jobs: bool,
    /// The cluster-wide e-mail log page: `EmailLogView`. The website's own
    /// e-mails are on its tab for everybody who may open the website; this
    /// only decides where the link goes.
    pub(super) email_log_page: bool,
}

pub(super) fn feed_access(ctx: &AuthCtx) -> FeedAccess {
    FeedAccess {
        notifications: ctx.session.is_some(),
        audit: ctx.can(Capability::AuditView),
        jobs: ctx.is_admin_or_higher(),
        email_log_page: ctx.can(Capability::EmailLogView),
    }
}

/// What the sources answered. A source nobody asked is empty.
#[derive(Debug, Clone, Default)]
pub(super) struct FeedSources {
    pub(super) notifications: Vec<NotificationView>,
    pub(super) audit: Vec<AuditEntryWire>,
    pub(super) jobs: Vec<JobView>,
    pub(super) mails: Vec<EmailLogEntry>,
}

fn first_line(s: &str, max: usize) -> String {
    let line = s
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    if line.chars().count() > max {
        format!("{}…", line.chars().take(max).collect::<String>())
    } else {
        line.to_string()
    }
}

/// Is this notification about the website? Its link opens the website's
/// page, or its kind names the domain (`monitor.down:<domain>`). Compared
/// whole, never by substring.
pub(super) fn notification_about(n: &NotificationView, id: &str, domain: &str) -> bool {
    let path = n.href.split(['#', '?']).next().unwrap_or("");
    let on_page = path
        .strip_prefix("/hostings/")
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|seg| seg == id || seg.eq_ignore_ascii_case(domain));
    let in_kind = n
        .kind
        .split(':')
        .skip(1)
        .any(|seg| seg.eq_ignore_ascii_case(domain));
    on_page || in_kind
}

/// A link stored with a notification, kept only when it is a path inside
/// the panel.
fn internal_href(href: &str) -> String {
    if href.starts_with('/') && !href.starts_with("//") && !href.contains('\\') {
        href.to_string()
    } else {
        "/notifications".to_string()
    }
}

fn job_item(j: &JobView) -> FeedItem {
    let label = crate::handlers::jobs::job_kind_label(&j.kind);
    let by = if j.actor_label.is_empty() {
        String::new()
    } else {
        format!("Started by {}", j.actor_label)
    };
    let took = j.finished_at.map(|end| {
        let secs = (end - j.started_at).max(0);
        if secs < 60 {
            format!("Took {secs} s")
        } else {
            format!("Took {} min {} s", secs / 60, secs % 60)
        }
    });
    let join = |a: String, b: String| match (a.is_empty(), b.is_empty()) {
        (false, false) => format!("{a} · {b}"),
        (false, true) => a,
        _ => b,
    };
    let (what, detail, problem) = match j.state.as_str() {
        "done" => (
            format!("{label} finished"),
            join(took.unwrap_or_default(), by),
            false,
        ),
        "failed" => (
            format!("{label} did not finish"),
            join(first_line(j.error.as_deref().unwrap_or(""), 160), by),
            true,
        ),
        "cancelled" => (format!("{label} was cancelled"), by, false),
        _ => (
            format!("{label} is running"),
            join(first_line(&j.step_label, 120), by),
            false,
        ),
    };
    FeedItem {
        at: j.finished_at.unwrap_or(j.started_at),
        kind: FeedKind::Job,
        label: "Job",
        problem,
        what,
        detail,
        href: format!("/jobs/{}", crate::handlers::jobs::urlencode(&j.id)),
        link: "Job",
    }
}

fn mail_item(m: &EmailLogEntry, id: &str, access: &FeedAccess) -> FeedItem {
    let failed = m.state != "ok";
    let about = format!(
        "{}: {}",
        crate::handlers::emails::kind_label(&m.kind),
        first_line(&m.subject, 120)
    );
    let (what, detail) = if failed {
        let why = first_line(m.error.as_deref().unwrap_or(""), 160);
        (
            format!("An e-mail to {} was not delivered", m.to_address),
            if why.is_empty() {
                about
            } else {
                format!("{about} · {why}")
            },
        )
    } else {
        (format!("E-mail sent to {}", m.to_address), about)
    };
    let (href, link) = if access.email_log_page {
        (
            format!("/emails?hosting={}", crate::handlers::jobs::urlencode(id)),
            "E-mail log",
        )
    } else {
        (format!("/hostings/{id}#emails"), "E-mails")
    };
    FeedItem {
        at: m.sent_at,
        kind: FeedKind::Mail,
        label: "E-mail",
        problem: failed,
        what,
        detail,
        href,
        link,
    }
}

fn audit_item(e: &AuditEntryWire, domain: &str) -> FeedItem {
    // "skipped" (a certificate not due yet) is not a problem.
    let failed = !matches!(e.result.as_str(), "ok" | "skipped");
    let who = if e.actor_label.is_empty() {
        "Hyperion"
    } else {
        e.actor_label.as_str()
    };
    let payload: serde_json::Value =
        serde_json::from_str(&e.payload_json).unwrap_or(serde_json::Value::Null);
    let field = |k: &str| payload.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let (what, detail) = match (e.action.as_str(), failed) {
        ("wordpress.login_link", false) => (
            format!("{who} logged in to WordPress from this panel"),
            match field("wp_user") {
                "" => "One-time login link".to_string(),
                u => format!("One-time login link, signed in as {u}"),
            },
        ),
        ("wordpress.login_link", true) => (
            format!("{who} asked for a WordPress login and did not get one"),
            first_line(field("reason"), 160),
        ),
        // Everything else: one plain sentence from the catalogue, and who
        // did it. The row's payload never reaches the line as it is.
        _ => (
            super::activity_words::audit_sentence(&e.action, &e.payload_json, &e.result, e.ts),
            super::activity_words::who_did_it(&e.actor_label),
        ),
    };
    FeedItem {
        at: e.ts,
        kind: FeedKind::Change,
        label: "Change",
        problem: failed,
        what,
        detail,
        href: format!("/audit?q={}", crate::handlers::jobs::urlencode(domain)),
        link: "Audit log",
    }
}

/// Merge the sources into one list, newest first.
///
/// Scoping is enforced here, not trusted from the caller: a source the
/// reader may not see contributes nothing, and a record that is not about
/// this website (`id`, `domain`) is dropped.
pub(super) fn build_feed(
    id: &str,
    domain: &str,
    src: &FeedSources,
    access: &FeedAccess,
) -> Vec<FeedItem> {
    let mut out: Vec<FeedItem> = Vec::new();
    let is_site = |t: &str| t == id || t.eq_ignore_ascii_case(domain);

    if access.notifications {
        for n in &src.notifications {
            if !notification_about(n, id, domain) {
                continue;
            }
            let problem = matches!(n.severity.as_str(), "error" | "warn");
            out.push(FeedItem {
                at: n.created_at,
                kind: FeedKind::Alert,
                label: if problem { "Problem" } else { "Notice" },
                problem,
                what: n.title.clone(),
                detail: first_line(&n.body, 240),
                href: internal_href(&n.href),
                link: "Open",
            });
        }
    }
    if access.audit {
        for e in &src.audit {
            if !e.target.as_deref().is_some_and(is_site) {
                continue;
            }
            // An uptime state change is on the list once, as the alert the
            // reader was sent. Without the bell the log's line stands in.
            if access.notifications && e.action == "monitor.alert" {
                continue;
            }
            out.push(audit_item(e, domain));
        }
    }
    if access.jobs {
        for j in &src.jobs {
            if j.target.as_deref().is_some_and(is_site) {
                out.push(job_item(j));
            }
        }
    }
    for m in &src.mails {
        if m.hosting_id.as_deref() == Some(id) {
            out.push(mail_item(m, id, access));
        }
    }
    // Newest first. Equal times keep the order above (alert, change, job,
    // e-mail), which reads as cause before consequence.
    out.sort_by_key(|i| std::cmp::Reverse(i.at));
    out
}

/// "Today 08:16", "Yesterday 22:40", "24 November", "24 November 2025".
/// `offset_secs` is the panel's distance from UTC.
pub(super) fn feed_when(ts: i64, now: i64, offset_secs: i64) -> String {
    let local = |t: i64| chrono::DateTime::from_timestamp(t + offset_secs, 0);
    let (Some(d), Some(n)) = (local(ts), local(now)) else {
        return String::new();
    };
    let days = (now + offset_secs).div_euclid(86_400) - (ts + offset_secs).div_euclid(86_400);
    use chrono::Datelike;
    match days {
        0 => format!("Today {}", d.format("%H:%M")),
        1 => format!("Yesterday {}", d.format("%H:%M")),
        _ if d.year() == n.year() => d.format("%-d %B").to_string(),
        _ => d.format("%-d %B %Y").to_string(),
    }
}

/// A line as the template draws it.
pub(super) struct FeedRow {
    pub(super) when: String,
    pub(super) when_abs: String,
    pub(super) item: FeedItem,
}

/// One filter button.
pub(super) struct FeedButton {
    pub(super) label: &'static str,
    pub(super) count: usize,
    pub(super) active: bool,
    pub(super) href: String,
}

#[derive(Template)]
#[template(path = "_hosting_activity_feed.html")]
pub(super) struct ActivityFeedTpl {
    pub(super) buttons: Vec<FeedButton>,
    pub(super) rows: Vec<FeedRow>,
    /// Lines of the chosen kind, shown or not.
    pub(super) total: usize,
    /// Lines of every kind; zero means nothing is on record at all.
    pub(super) total_all: usize,
    /// The request that shows more, when there is more.
    pub(super) older_href: Option<String>,
    /// Sentences about a source that could not be read.
    pub(super) missing: Vec<String>,
}

/// Lay the merged list out as the fragment: the buttons with their counts,
/// the newest `show` lines of the chosen kind, and the way to the rest.
pub(super) fn feed_page(
    selector: &str,
    items: Vec<FeedItem>,
    kind: Option<FeedKind>,
    show: usize,
    now: i64,
    offset_secs: i64,
    missing: Vec<String>,
) -> ActivityFeedTpl {
    let base = format!("/hostings/{selector}/activity-feed");
    let href = |k: Option<FeedKind>, show: Option<usize>| {
        let mut parts = Vec::new();
        if let Some(k) = k {
            parts.push(format!("kind={}", k.key()));
        }
        if let Some(n) = show {
            parts.push(format!("show={n}"));
        }
        if parts.is_empty() {
            base.clone()
        } else {
            format!("{base}?{}", parts.join("&"))
        }
    };
    let total_all = items.len();
    let mut buttons = vec![FeedButton {
        label: "Everything",
        count: total_all,
        active: kind.is_none(),
        href: href(None, None),
    }];
    for k in FeedKind::ALL {
        let count = items.iter().filter(|i| i.kind == k).count();
        // A kind the reader has nothing of (or may not see) has no button.
        if count > 0 || kind == Some(k) {
            buttons.push(FeedButton {
                label: k.button(),
                count,
                active: kind == Some(k),
                href: href(Some(k), None),
            });
        }
    }
    let chosen: Vec<FeedItem> = items
        .into_iter()
        .filter(|i| kind.map_or(true, |k| i.kind == k))
        .collect();
    let total = chosen.len();
    let show = show.clamp(FEED_PAGE, FEED_MAX);
    let older_href = (total > show && show < FEED_MAX).then(|| href(kind, Some(show + FEED_PAGE)));
    let rows = chosen
        .into_iter()
        .take(show)
        .map(|item| FeedRow {
            when: feed_when(item.at, now, offset_secs),
            when_abs: crate::handlers::jobs::fmt_local(item.at, "%Y-%m-%d %H:%M:%S %:z"),
            item,
        })
        .collect();
    ActivityFeedTpl {
        buttons,
        rows,
        total,
        total_all,
        older_href,
        missing,
    }
}

#[derive(Deserialize)]
pub struct ActivityFeedQuery {
    /// `alert`, `change`, `job` or `mail`; anything else is everything.
    pub kind: Option<String>,
    /// How many lines to show.
    pub show: Option<usize>,
}

fn local_offset_secs(now: i64) -> i64 {
    use chrono::{Local, Offset, TimeZone};
    Local
        .timestamp_opt(now, 0)
        .single()
        .map(|d| d.offset().fix().local_minus_utc() as i64)
        .unwrap_or(0)
}

/// GET /hostings/:selector/activity-feed[?kind=…&show=…] — the list, as a
/// fragment the Activity tab swaps in and the list's own buttons re-request.
///
/// Somebody who may not open the website gets nothing. Everybody else gets
/// the sources they may see (see [`feed_access`]); a source that could not be
/// read is named under the list instead of silently missing.
pub async fn get_activity_feed(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    axum::extract::Query(q): axum::extract::Query<ActivityFeedQuery>,
) -> Result<Response, AppError> {
    let empty = || Ok(Html(String::new()).into_response());
    let Ok(sel) = parse_selector(&selector) else {
        return empty();
    };
    let Ok((detail, owner)) = find_hosting_anywhere(&state, sel).await else {
        return empty();
    };
    let id = detail.id.as_str().to_string();
    if require_hosting_access(&state, &ctx, &id, false, Capability::HostingView)
        .await
        .is_err()
    {
        return empty();
    }
    let access = feed_access(&ctx);
    let user_id = ctx.session.as_ref().map(|s| s.user_id);
    let mut missing: Vec<String> = Vec::new();

    let notifications = async {
        let Some(user_id) = user_id else {
            return Some(Vec::new());
        };
        match hyperion_rpc_client::call(
            &state.agent_socket,
            Request::NotificationsSearch {
                user_id,
                filter: hyperion_types::NotificationSearchFilter {
                    q: detail.domain.clone(),
                    limit: FEED_FETCH,
                    ..Default::default()
                },
            },
        )
        .await
        {
            Ok(RpcResponse::NotificationsSearch(r)) => Some(r.items),
            _ => None,
        }
    };
    let audit = async {
        if !access.audit {
            return Some((Vec::new(), Vec::new()));
        }
        crate::handlers::audit::recent_about(&state, &detail.domain, FEED_FETCH as usize)
            .await
            .ok()
    };
    let jobs = async {
        if !access.jobs {
            return Some(Vec::new());
        }
        match hyperion_rpc_client::call(
            &state.agent_socket,
            Request::JobList {
                kind: None,
                state: None,
                limit: 500,
            },
        )
        .await
        {
            Ok(RpcResponse::JobList(v)) => Some(v),
            _ => None,
        }
    };
    let mails = async {
        match crate::dispatcher::dispatch_to_node(
            &state,
            owner.as_deref(),
            Request::EmailLogList {
                hosting_id: Some(id.clone()),
                limit: FEED_FETCH,
            },
        )
        .await
        {
            Ok(RpcResponse::EmailLogList(v)) => Some(v),
            _ => None,
        }
    };
    let (notifications, audit, jobs, mails) = tokio::join!(notifications, audit, jobs, mails);

    let mut src = FeedSources::default();
    match notifications {
        Some(v) => src.notifications = v,
        None => missing.push(
            "Your notifications could not be read, so problems found are missing from this list."
                .into(),
        ),
    }
    match audit {
        Some((rows, silent)) => {
            src.audit = rows;
            if !silent.is_empty() {
                missing.push(format!(
                    "No answer from {}; changes recorded there are missing from this list.",
                    silent.join(", ")
                ));
            }
        }
        None => missing
            .push("The audit log could not be read, so changes are missing from this list.".into()),
    }
    match jobs {
        Some(v) => src.jobs = v,
        None => missing
            .push("The job list could not be read, so jobs are missing from this list.".into()),
    }
    match mails {
        Some(v) => src.mails = v,
        None => missing.push(
            "The server this website is on did not answer, so e-mails are missing from this list."
                .into(),
        ),
    }

    let now = hyperion_types::now_secs();
    let items = build_feed(&id, &detail.domain, &src, &access);
    let tpl = feed_page(
        &id,
        items,
        FeedKind::parse(q.kind.as_deref()),
        q.show.unwrap_or(FEED_PAGE),
        now,
        local_offset_secs(now),
        missing,
    );
    Ok(Html(tpl.render()?).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "01JTESTSITE0000000000000AA";
    const DOMAIN: &str = "shop.example.com";
    /// 2026-12-09 10:20:30 UTC.
    const NOW: i64 = 1_796_811_630;

    const ADMIN: FeedAccess = FeedAccess {
        notifications: true,
        audit: true,
        jobs: true,
        email_log_page: true,
    };

    fn notif(at: i64, severity: &str, title: &str, href: &str, kind: &str) -> NotificationView {
        NotificationView {
            id: at,
            severity: severity.into(),
            title: title.into(),
            body: format!("{DOMAIN} — detail of {title}\nsecond line"),
            href: href.into(),
            kind: kind.into(),
            created_at: at,
            read_at: None,
            node_id: String::new(),
        }
    }

    fn audit(at: i64, action: &str, target: &str, actor: &str, payload: &str) -> AuditEntryWire {
        AuditEntryWire {
            id: at,
            ts: at,
            actor_uid: 0,
            actor_label: actor.into(),
            action: action.into(),
            target: Some(target.into()),
            payload_json: payload.into(),
            result: "ok".into(),
            node: None,
            row_hash: String::new(),
        }
    }

    fn job(started: i64, kind: &str, target: &str, state: &str) -> JobView {
        JobView {
            id: format!("job-{started}"),
            kind: kind.into(),
            target: Some(target.into()),
            state: state.into(),
            step_label: "Packing files".into(),
            progress_pct: 40,
            substeps: Vec::new(),
            log_tail: "secret log line".into(),
            error: (state == "failed").then(|| "\n  disk full while packing\nmore".to_string()),
            payload_json: "{}".into(),
            actor_uid: 0,
            actor_label: "kevin".into(),
            started_at: started,
            updated_at: started + 130,
            finished_at: (state != "running").then_some(started + 130),
        }
    }

    fn mail(at: i64, hosting: Option<&str>, state: &str) -> EmailLogEntry {
        EmailLogEntry {
            id: at,
            hosting_id: hosting.map(str::to_string),
            to_address: "owner@example.com".into(),
            subject: "[Hyperion] The website stopped answering: shop.example.com".into(),
            body_preview: String::new(),
            kind: "monitor".into(),
            state: state.into(),
            error: (state != "ok").then(|| "relay refused: 550 mailbox unavailable".to_string()),
            smtp_code: None,
            sent_at: at,
            node: None,
        }
    }

    fn everything() -> FeedSources {
        FeedSources {
            notifications: vec![
                notif(
                    NOW - 100,
                    "error",
                    "The website stopped answering",
                    &format!("/hostings/{DOMAIN}"),
                    &format!("monitor.down:{DOMAIN}"),
                ),
                notif(
                    NOW - 40,
                    "info",
                    "The website is answering again",
                    &format!("/hostings/{DOMAIN}"),
                    &format!("monitor.up:{DOMAIN}"),
                ),
            ],
            audit: vec![
                audit(
                    NOW - 100,
                    "monitor.alert",
                    ID,
                    "agent",
                    r#"{"kind":"DOWN"}"#,
                ),
                audit(
                    NOW - 5000,
                    "wordpress.login_link",
                    DOMAIN,
                    "jana",
                    r#"{"domain":"shop.example.com","wp_user":"admin","wp_user_id":1}"#,
                ),
                audit(
                    NOW - 90_000,
                    "hosting.set_limits",
                    ID,
                    "kevin",
                    r#"{"memory":"384"}"#,
                ),
            ],
            jobs: vec![
                job(NOW - 7000, "backup", DOMAIN, "done"),
                job(NOW - 200_000, "backup", ID, "failed"),
            ],
            mails: vec![
                mail(NOW - 95, Some(ID), "failed"),
                mail(NOW - 39, Some(ID), "ok"),
            ],
        }
    }

    #[test]
    fn the_sources_merge_into_one_list_newest_first() {
        let feed = build_feed(ID, DOMAIN, &everything(), &ADMIN);
        let ats: Vec<i64> = feed.iter().map(|i| i.at).collect();
        let mut sorted = ats.clone();
        sorted.sort_by_key(|a| std::cmp::Reverse(*a));
        assert_eq!(ats, sorted, "newest first");
        let whats: Vec<&str> = feed.iter().map(|i| i.what.as_str()).collect();
        assert_eq!(
            whats,
            [
                "E-mail sent to owner@example.com",
                "The website is answering again",
                "An e-mail to owner@example.com was not delivered",
                "The website stopped answering",
                "jana logged in to WordPress from this panel",
                "Backup finished",
                "The website's limits were changed",
                "Backup did not finish",
            ]
        );
        // The outage is on the list once: the alert, not also the log's line.
        assert!(!feed.iter().any(|i| i.what.contains("monitor")));
        // Every line says when, what, and where it can be looked at.
        for i in &feed {
            assert!(i.at > 0 && !i.what.is_empty(), "{i:?}");
            assert!(i.href.starts_with('/') && !i.link.is_empty(), "{i:?}");
        }
        let login = &feed[4];
        assert_eq!(login.detail, "One-time login link, signed in as admin");
        assert_eq!(login.href, "/audit?q=shop.example.com");
        let failed_job = &feed[7];
        assert!(failed_job.problem);
        assert_eq!(
            failed_job.detail,
            "disk full while packing · Started by kevin"
        );
        assert_eq!(feed[5].detail, "Took 2 min 10 s · Started by kevin");
        assert!(feed[5].href.starts_with("/jobs/job-"));
        // A job's log never reaches the list.
        assert!(!feed.iter().any(|i| i.detail.contains("secret log line")));
        let bounced = &feed[2];
        assert!(bounced.problem && bounced.detail.contains("550 mailbox unavailable"));
        assert_eq!(bounced.href, format!("/emails?hosting={ID}"));
        // An alert keeps its plain title and the first line of its detail.
        assert_eq!(feed[3].label, "Problem");
        assert_eq!(feed[1].label, "Notice");
        assert!(!feed[3].detail.contains("second line"));
    }

    /// The two lines the owner was shown raw now read as sentences, with
    /// who did it in words and nothing of the row's payload.
    #[test]
    fn a_change_reads_as_a_sentence_and_says_who() {
        let src = FeedSources {
            audit: vec![
                audit(
                    NOW - 10,
                    "package.activate",
                    ID,
                    "agent",
                    r#"{"package_id":7,"activation_id":1,"changed":[{"feature":"backup_cadence","from":"off","to":"daily"}],"next_billing_at":1797712413}"#,
                ),
                audit(
                    NOW - 20,
                    "hosting.kv.set",
                    ID,
                    "kevin",
                    r#"{"key":"backup_keep_days"}"#,
                ),
            ],
            ..FeedSources::default()
        };
        let feed = build_feed(ID, DOMAIN, &src, &ADMIN);
        let lines: Vec<(&str, &str)> = feed
            .iter()
            .map(|i| (i.what.as_str(), i.detail.as_str()))
            .collect();
        assert_eq!(
            lines,
            [
                ("A care package was switched on", "By Hyperion itself"),
                ("How long backups are kept was changed", "By kevin"),
            ]
        );
    }

    #[test]
    fn equal_times_put_the_alert_before_what_followed_from_it() {
        let src = FeedSources {
            notifications: vec![notif(
                NOW,
                "error",
                "The website stopped answering",
                &format!("/hostings/{DOMAIN}"),
                "x",
            )],
            audit: vec![audit(NOW, "hosting.suspend", ID, "kevin", "{}")],
            jobs: vec![job(NOW - 130, "backup", ID, "done")],
            mails: vec![mail(NOW, Some(ID), "ok")],
        };
        let kinds: Vec<FeedKind> = build_feed(ID, DOMAIN, &src, &ADMIN)
            .iter()
            .map(|i| i.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                FeedKind::Alert,
                FeedKind::Change,
                FeedKind::Job,
                FeedKind::Mail
            ]
        );
    }

    /// The searches underneath match by substring, so a neighbour's records
    /// can arrive. None of them may reach the list.
    #[test]
    fn records_about_another_website_never_reach_the_list() {
        let other = "example.com";
        let longer = "myshop.example.com";
        let src = FeedSources {
            notifications: vec![
                notif(
                    NOW - 1,
                    "error",
                    "neighbour by link",
                    &format!("/hostings/{longer}"),
                    "site_check_broken",
                ),
                notif(
                    NOW - 2,
                    "error",
                    "neighbour by kind",
                    "/security",
                    &format!("monitor.down:{other}"),
                ),
                notif(NOW - 3, "warn", "cluster wide", "/services", "system.rofs"),
                notif(
                    NOW - 4,
                    "warn",
                    "ours by link with an anchor",
                    &format!("/hostings/{DOMAIN}#wordpress"),
                    "wp_mail_override",
                ),
                notif(
                    NOW - 5,
                    "warn",
                    "ours by id",
                    &format!("/hostings/{ID}?x=1"),
                    "php_mem_auto",
                ),
                notif(
                    NOW - 6,
                    "warn",
                    "ours by kind",
                    "/settings/https",
                    &format!("wp.update.paused:{DOMAIN}:akismet"),
                ),
            ],
            audit: vec![
                audit(NOW - 7, "hosting.suspend", longer, "kevin", "{}"),
                audit(
                    NOW - 8,
                    "hosting.suspend",
                    "01JOTHERSITE00000000000000",
                    "kevin",
                    "{}",
                ),
                AuditEntryWire {
                    target: None,
                    ..audit(NOW - 9, "settings.save", "", "kevin", "{}")
                },
            ],
            jobs: vec![
                job(NOW - 500, "backup", other, "done"),
                JobView {
                    target: None,
                    ..job(NOW - 600, "cert_renew_all", "", "done")
                },
            ],
            mails: vec![
                mail(NOW - 10, Some("01JOTHERSITE00000000000000"), "failed"),
                mail(NOW - 11, None, "failed"),
            ],
        };
        let feed = build_feed(ID, DOMAIN, &src, &ADMIN);
        let whats: Vec<&str> = feed.iter().map(|i| i.what.as_str()).collect();
        assert_eq!(
            whats,
            ["ours by link with an anchor", "ours by id", "ours by kind"]
        );
    }

    /// A reader gets only the sources whose own pages they may open.
    #[test]
    fn a_source_the_reader_may_not_see_contributes_nothing() {
        // A customer with access to this one website: no bell rows of their
        // own were handed in, no audit log, no jobs page.
        let tenant = FeedAccess {
            notifications: true,
            audit: false,
            jobs: false,
            email_log_page: false,
        };
        let mut src = everything();
        src.notifications.clear();
        let feed = build_feed(ID, DOMAIN, &src, &tenant);
        assert!(feed.iter().all(|i| i.kind == FeedKind::Mail), "{feed:?}");
        assert_eq!(feed.len(), 2);
        // The link stays on the website's own page: /emails is not theirs.
        assert!(feed
            .iter()
            .all(|i| i.href == format!("/hostings/{ID}#emails")));

        // Even when a caller hands the records in by mistake, the flags hold.
        let feed = build_feed(ID, DOMAIN, &everything(), &FeedAccess::default());
        assert!(feed.iter().all(|i| i.kind == FeedKind::Mail));

        // The audit log without the bell (an API-less auditor): the log's
        // own line about the outage stands in for the alert.
        let auditor = FeedAccess {
            audit: true,
            ..FeedAccess::default()
        };
        let feed = build_feed(ID, DOMAIN, &everything(), &auditor);
        assert!(feed
            .iter()
            .any(|i| i.kind == FeedKind::Change && i.href == "/audit?q=shop.example.com"));
        assert!(!feed
            .iter()
            .any(|i| i.kind == FeedKind::Alert || i.kind == FeedKind::Job));
        assert_eq!(
            feed.iter().filter(|i| i.kind == FeedKind::Change).count(),
            3,
            "monitor.alert is kept when there is no alert to stand for it"
        );
    }

    #[test]
    fn a_stored_link_that_leaves_the_panel_is_not_followed() {
        for bad in [
            "https://evil.example/x",
            "//evil.example",
            "javascript:alert(1)",
            "",
        ] {
            assert_eq!(internal_href(bad), "/notifications", "{bad}");
        }
        assert_eq!(internal_href("/hostings/a.cz#ssl"), "/hostings/a.cz#ssl");
    }

    #[test]
    fn when_reads_like_a_person_says_it() {
        assert_eq!(feed_when(NOW - 3600, NOW, 0), "Today 09:20");
        assert_eq!(feed_when(NOW - 12 * 3600, NOW, 0), "Yesterday 22:20");
        assert_eq!(feed_when(NOW - 15 * 86_400, NOW, 0), "24 November");
        assert_eq!(feed_when(NOW - 400 * 86_400, NOW, 0), "4 November 2025");
        // The day is the reader's: 22:20 UTC yesterday is 00:20 today at +2.
        assert_eq!(feed_when(NOW - 12 * 3600, NOW, 2 * 3600), "Today 00:20");
    }

    fn many(n: usize) -> Vec<FeedItem> {
        (0..n)
            .map(|k| FeedItem {
                at: NOW - k as i64 * 60,
                kind: if k % 3 == 0 {
                    FeedKind::Job
                } else {
                    FeedKind::Change
                },
                label: "Change",
                problem: false,
                what: format!("line {k}"),
                detail: String::new(),
                href: "/audit".into(),
                link: "Audit log",
            })
            .collect()
    }

    #[test]
    fn the_list_is_capped_and_show_older_asks_for_the_next_fifty() {
        let page = feed_page(ID, many(120), None, 50, NOW, 0, vec![]);
        assert_eq!(page.rows.len(), 50);
        assert_eq!((page.total, page.total_all), (120, 120));
        assert_eq!(
            page.older_href.as_deref(),
            Some(format!("/hostings/{ID}/activity-feed?show=100").as_str())
        );
        let page = feed_page(ID, many(120), None, 150, NOW, 0, vec![]);
        assert_eq!(page.rows.len(), 120);
        assert!(page.older_href.is_none());
        // A silly number is not a way to unload the whole history.
        let page = feed_page(ID, many(400), None, 100_000, NOW, 0, vec![]);
        assert_eq!(page.rows.len(), 300);
        assert!(page.older_href.is_none());
        let page = feed_page(ID, many(400), None, 0, NOW, 0, vec![]);
        assert_eq!(page.rows.len(), 50);

        // A kind keeps its filter while showing older.
        let page = feed_page(ID, many(200), Some(FeedKind::Change), 50, NOW, 0, vec![]);
        assert!(page.rows.iter().all(|r| r.item.kind == FeedKind::Change));
        assert_eq!(page.total, 133);
        assert_eq!(page.total_all, 200);
        assert_eq!(
            page.older_href.as_deref(),
            Some(format!("/hostings/{ID}/activity-feed?kind=change&show=100").as_str())
        );
        // Buttons: everything, then only the kinds that have lines.
        let labels: Vec<(&str, usize, bool)> = page
            .buttons
            .iter()
            .map(|b| (b.label, b.count, b.active))
            .collect();
        assert_eq!(
            labels,
            [
                ("Everything", 200, false),
                ("Changes", 133, true),
                ("Jobs", 67, false)
            ]
        );
    }

    #[test]
    fn the_fragment_draws_each_line_with_its_time_sentence_and_link() {
        let items = build_feed(ID, DOMAIN, &everything(), &ADMIN);
        let html = feed_page(ID, items, None, 50, NOW, 0, vec![])
            .render()
            .expect("render");
        assert!(html.contains(r#"id="act-feed""#));
        assert!(html.contains("What happened"));
        assert_eq!(html.matches(r#"class="act-row act-ev"#).count(), 8);
        assert!(html.contains("The website stopped answering"));
        assert!(html.contains("jana logged in to WordPress from this panel"));
        assert!(html.contains(r#"href="/audit?q=shop.example.com""#));
        assert!(html.contains(">Problem<") && html.contains(">E-mail<") && html.contains(">Job<"));
        assert!(html.contains("Today 10:1"), "a time on each line: {html}");
        // The buttons re-request the fragment into itself.
        assert!(html.contains(&format!(
            r##"hx-get="/hostings/{ID}/activity-feed?kind=alert" hx-target="#act-feed""##
        )));
        assert!(html.contains(r#"aria-pressed="true">Everything"#));
        assert!(!html.contains("Show older"));
    }

    #[test]
    fn nothing_on_record_an_empty_kind_and_a_silent_source_are_said_plainly() {
        let html = feed_page(ID, vec![], None, 50, NOW, 0, vec![])
            .render()
            .expect("render");
        assert!(html.contains("Nothing has been recorded about this website yet."));
        assert!(!html.contains("act-ev"));

        let html = feed_page(ID, many(3), Some(FeedKind::Mail), 50, NOW, 0, vec![])
            .render()
            .expect("render");
        assert!(html.contains("Nothing of this kind is on the list."));

        let html = feed_page(
            ID,
            many(60),
            None,
            50,
            NOW,
            0,
            vec!["No answer from s5; changes recorded there are missing from this list.".into()],
        )
        .render()
        .expect("render");
        assert!(html.contains("No answer from s5"));
        assert!(html.contains("Show older"));
        assert!(html.contains("Showing the newest 50 of 60."));
    }

    #[test]
    fn text_from_a_website_is_escaped() {
        let mut src = FeedSources::default();
        src.mails.push(EmailLogEntry {
            subject: "<script>alert(1)</script>".into(),
            to_address: "a\"b@example.com".into(),
            ..mail(NOW, Some(ID), "ok")
        });
        let html = feed_page(
            ID,
            build_feed(ID, DOMAIN, &src, &ADMIN),
            None,
            50,
            NOW,
            0,
            vec![],
        )
        .render()
        .expect("render");
        assert!(!html.contains("<script>alert(1)"));
        assert!(html.contains("&lt;script&gt;") || html.contains("&#60;script&#62;"));
    }
}
