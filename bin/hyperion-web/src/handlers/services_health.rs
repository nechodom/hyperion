//! `/services` — operator-facing system services health page.
//!
//! Lists the systemd units Hyperion depends on (nginx, mariadb,
//! postgresql, php-fpm versions, vsftpd, hyperion-agent, hyperion-web)
//! with active/enabled/sub-state for each, colour-coded by severity.
//! Includes per-row Restart / Install buttons for super_admin.

use crate::auth::AuthCtx;
use crate::error::AppError;
use crate::state::SharedState;
use askama::Template;
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use hyperion_rpc::codec::{Request, Response as RpcResponse};
use hyperion_state::capabilities::Capability;
use hyperion_types::{NodeSummary, ServicesHealth};
use serde::Deserialize;

#[derive(Template)]
#[template(path = "services_health.html")]
struct ServicesHealthTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    view: ServicesView,
    error: Option<String>,
    flash: Option<String>,
    flash_error: Option<String>,
    is_super_admin: bool,
    csrf_token: String,
    /// All enrolled remote nodes (used to render the node switcher).
    /// Empty on single-node setups.
    nodes: Vec<NodeSummary>,
    /// Currently-displayed node — "" / "local" for master, else
    /// the node_id we dispatched to.
    current_node: String,
    /// Human label for the page header ("master" / node label).
    current_label: String,
    /// Show the install-progress panel: an install is running on this
    /// node or finished in the last few minutes. Otherwise it stays out
    /// of the way — nothing to look at.
    show_install: bool,
    /// The last install hit a read-only filesystem, so the troubleshooting
    /// fold opens by itself instead of waiting to be found.
    rofs_suspected: bool,
}

/// Units the panel cannot run without. Everything else the agent probes is
/// optional. Kept here rather than on the wire: old agents don't say which
/// is which, and the set has not changed since the page existed.
const CORE_UNITS: &[&str] = &["nginx", "hyperion-agent", "hyperion-web"];

/// How long a finished install stays on the page before the panel hides.
const INSTALL_PANEL_LINGER_SECS: i64 = 10 * 60;

/// One service row, already reduced to what the operator reads: a single
/// status pill instead of four overlapping columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SvcRow {
    pub name: String,
    pub label: String,
    /// Pill class: `ok` / `warn` / `err` / `muted`.
    pub tone: &'static str,
    pub status: String,
    /// Extra fact shown only when it matters ("won't start at boot").
    pub note: Option<String>,
    /// Detail facts in reading order: "up 3d 4h", "142.0 MiB", "PID 1234",
    /// "1.26.3" — or "down 12m", "oom-kill". Empty from an older agent.
    pub facts: Vec<String>,
    /// Why systemd says it stopped (`oom-kill`, `exit-code`…) — the overview
    /// shows it next to the problem pill.
    pub cause: Option<String>,
    /// systemd restarted it on its own — "restarted 4×". Shown in warn colour.
    pub restarts: Option<String>,
    /// Counts against health — sorts first and lands in the verdict.
    pub problem: bool,
    pub can_restart: bool,
    pub can_install: bool,
    pub can_start: bool,
    /// Stop / disable are never offered for core units: the agent refuses
    /// them (it would lock the operator out of the panel).
    pub can_stop: bool,
    pub can_enable: bool,
    pub can_disable: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ServicesView {
    pub core: Vec<SvcRow>,
    pub optional: Vec<SvcRow>,
    /// Optional units that are not on this node at all, behind a fold.
    pub not_installed: Vec<SvcRow>,
    /// `ok` / `warn` / `err` / `muted` (unknown) — colours the verdict.
    pub tone: &'static str,
    /// One line: "All 9 services running" / "nginx failed · postfix stopped".
    pub verdict: String,
    /// The rest of the tally beside the verdict, without repeating it:
    /// "7 running · 4 not installed". Empty when there is nothing to add.
    pub counts: String,
    /// The probe answered with rows. False = the verdict is "Unknown".
    pub known: bool,
}

fn facts_for(s: &hyperion_types::ServiceHealth, now: i64) -> Vec<String> {
    let mut f = Vec::new();
    if !s.present {
        return f;
    }
    let age = s
        .since
        .map(|t| super::stats::fmt_uptime(&(now - t).max(60)));
    if s.active {
        if let Some(a) = age {
            f.push(format!("up {a}"));
        }
        if let Some(m) = s.memory_bytes {
            f.push(super::stats::fmt_bytes(&(m.min(i64::MAX as u64) as i64)));
        }
        if let Some(p) = s.main_pid {
            f.push(format!("PID {p}"));
        }
    } else if let Some(a) = age {
        f.push(format!("down {a}"));
    }
    if let Some(r) = &s.result {
        f.push(r.clone());
    }
    if let Some(v) = &s.version {
        f.push(v.clone());
    }
    f
}

fn row_for(s: &hyperion_types::ServiceHealth, now: i64) -> SvcRow {
    let core = CORE_UNITS.contains(&s.name.as_str());
    let masked = s.sub_state == "masked";
    let (tone, status, problem) = if !s.present {
        if core {
            ("err", "missing".to_string(), true)
        } else {
            ("muted", "not installed".to_string(), false)
        }
    } else if masked {
        ("muted", "masked".to_string(), false)
    } else if s.transient {
        ("warn", "restarting…".to_string(), false)
    } else if s.active_state == "failed" {
        ("err", "failed".to_string(), true)
    } else if s.active {
        let st = if s.active_state == "active" || s.active_state.is_empty() {
            "running".to_string()
        } else {
            s.active_state.clone()
        };
        ("ok", st, false)
    } else if core {
        ("err", "stopped".to_string(), true)
    } else {
        ("warn", "stopped".to_string(), true)
    };
    let note = if !s.present {
        None
    } else if masked {
        Some("Masked on purpose; systemd will not start it.".to_string())
    } else if !s.enabled {
        Some("Won't start at boot.".to_string())
    } else if s.active && !s.transient && !s.sub_state.is_empty() && s.sub_state != "running" {
        // e.g. `exited` for a oneshot-style unit — worth saying, not alarming.
        Some(format!("systemd sub-state: {}", s.sub_state))
    } else {
        None
    };
    // A PHP branch past end of life: say so on its row, installed or not —
    // installing it is one click away in the "Not installed" fold.
    let unfixable = s
        .name
        .strip_prefix("php")
        .and_then(|r| r.strip_suffix("-fpm"))
        .filter(|b| hyperion_types::php_security::branch_unfixable(b));
    let note = match unfixable {
        Some(b) => Some(format!(
            "No security fixes: PHP {b} is past end of life and its known \
             remote-code-execution holes ({}) will never be closed. See PHP versions below.",
            hyperion_types::php_security::unfixable_cves(b)
        )),
        None => note,
    };
    let own = s.name == "hyperion-agent" || s.name == "hyperion-web";
    let controllable = s.present && !masked && s.name != "hyperion-agent";
    SvcRow {
        name: s.name.clone(),
        label: s.label.clone(),
        tone,
        status,
        note,
        facts: facts_for(s, now),
        cause: s.result.clone().filter(|_| s.present),
        restarts: s
            .restarts
            .filter(|n| *n > 0 && s.present)
            .map(|n| format!("restarted {n}×")),
        problem,
        // Restarting the agent would cut the very RPC pipe carrying the order.
        can_restart: s.present && s.active && s.name != "hyperion-agent",
        // The panel's own units are this binary — nothing for apt to install.
        can_install: !s.present && !own,
        can_start: controllable && !s.active,
        can_stop: controllable && s.active && !core,
        can_enable: controllable && !s.enabled,
        can_disable: controllable && s.enabled && !core,
    }
}

/// Reduce the agent's rows to the page: core vs optional, problems first,
/// absent optional units folded away, and a verdict that names what is wrong.
pub(crate) fn build_view(h: &ServicesHealth, probe_failed: bool, now: i64) -> ServicesView {
    if probe_failed || h.services.is_empty() {
        return ServicesView {
            tone: "muted",
            verdict: "Status unknown — the server did not answer the probe.".into(),
            ..Default::default()
        };
    }
    let mut v = ServicesView {
        known: true,
        ..Default::default()
    };
    for s in &h.services {
        let row = row_for(s, now);
        if CORE_UNITS.contains(&s.name.as_str()) {
            v.core.push(row);
        } else if !s.present {
            v.not_installed.push(row);
        } else {
            v.optional.push(row);
        }
    }
    // Stable sort: problems float up, agent order kept otherwise.
    v.core.sort_by_key(|r| !r.problem);
    v.optional.sort_by_key(|r| !r.problem);
    let problems: Vec<&SvcRow> = v
        .core
        .iter()
        .chain(v.optional.iter())
        .filter(|r| r.problem)
        .collect();
    let core_down = v.core.iter().any(|r| r.problem);
    if problems.is_empty() {
        let running = v.core.len() + v.optional.len();
        v.tone = "ok";
        v.verdict = format!(
            "All {running} installed service{} running.",
            if running == 1 { "" } else { "s" }
        );
    } else {
        v.tone = if core_down { "err" } else { "warn" };
        v.verdict = problems
            .iter()
            .map(|r| format!("{} {}", r.name, r.status))
            .collect::<Vec<_>>()
            .join(" · ");
    }
    let mut counts = Vec::new();
    if !problems.is_empty() {
        let running = v
            .core
            .iter()
            .chain(v.optional.iter())
            .filter(|r| r.tone == "ok")
            .count();
        counts.push(format!("{running} running"));
    }
    if !v.not_installed.is_empty() {
        counts.push(format!("{} not installed", v.not_installed.len()));
    }
    v.counts = counts.join(" · ");
    v
}

/// Whether the install panel is worth showing, and whether the last install
/// tripped over a read-only filesystem.
pub(crate) fn install_flags(
    s: Option<&hyperion_types::ServiceInstallStatus>,
    now: i64,
) -> (bool, bool) {
    let Some(s) = s else { return (false, false) };
    if s.started_at == 0 {
        return (false, false);
    }
    let show = s.state == "running"
        || (s.finished_at > 0 && now - s.finished_at < INSTALL_PANEL_LINGER_SECS);
    let rofs = s.state == "failed"
        && (s.log_tail.contains("Read-only file system") || s.log_tail.contains("not writable"));
    (show, rofs)
}

#[derive(Template)]
#[template(path = "services_overview.html")]
struct ServicesOverviewTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    cards: Vec<NodeCard>,
    /// Services every website needs, one row each, one cell per server.
    needed: Vec<MatrixRow>,
    /// The other installed services.
    other: Vec<MatrixRow>,
    /// `ok` / `warn` / `err` — colours the cluster verdict.
    tone: &'static str,
    verdict: String,
    flash: Option<String>,
    flash_error: Option<String>,
    node_auth_warning: Option<String>,
}

/// Why a node has no rows on the overview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NodeProbeFail {
    /// Plain downtime — the reason is already IP-free.
    Unreachable(String),
    /// The node answered but the master could not authenticate the answer.
    /// Must not read as downtime: it may be a forged response.
    AuthFailed,
}

/// One node on the all-nodes overview: its verdict and only the units that
/// need a look. Healthy units collapse into a count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeCard {
    /// Value for `?node=` — `local` for the master.
    pub param: String,
    pub label: String,
    pub ip: Option<String>,
    pub tone: &'static str,
    pub verdict: String,
    pub attention: Vec<SvcRow>,
    pub healthy: usize,
    pub fail: Option<NodeProbeFail>,
    /// Every unit the server reported, for the table of services by server.
    pub units: Vec<SvcRow>,
}

/// What a service is for, in words a new user knows: `(name, what it does)`.
/// A unit that is not listed keeps the agent's own label.
pub(crate) fn unit_plain(unit: &str) -> Option<(&'static str, &'static str)> {
    let php = unit.starts_with("php") && unit.ends_with("-fpm");
    Some(match unit {
        "nginx" => ("Web server", "Answers visitors and hands pages to them"),
        "mariadb" | "mysql" => ("Database", "Stores posts, orders and settings"),
        "postfix" => (
            "Outgoing mail",
            "Sends e-mails from contact forms and shops",
        ),
        "opendkim" => ("Mail signing", "Signs e-mails so they do not land in spam"),
        "vsftpd" => ("FTP", "Lets developers upload files"),
        "hyperion-agent" => ("Hyperion agent", "Carries out what you click here"),
        "hyperion-web" => ("Hyperion panel", "Shows the pages you are looking at"),
        "redis-server" => (
            "Object cache",
            "Speeds up WordPress for websites that switched it on",
        ),
        "memcached" => ("Memory cache", "Keeps often used data ready for websites"),
        "docker" => ("Docker", "Runs applications in containers"),
        "fail2ban" => ("Login guard", "Bans addresses that guess passwords"),
        "clamav-daemon" => ("Virus scanner", "Checks uploaded files"),
        "cron" => ("Scheduler", "Runs timed tasks"),
        "ssh" | "sshd" => ("Remote login", "Lets administrators in over SSH"),
        _ if php => ("PHP", "Runs WordPress and other PHP websites"),
        _ => return None,
    })
}

/// One server's answer for one service on the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatrixCell {
    pub tone: &'static str,
    pub status: String,
    /// `/services/unit?…` when the server has the unit.
    pub href: Option<String>,
}

/// One service across every server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatrixRow {
    pub unit: String,
    pub title: String,
    pub what: String,
    pub cells: Vec<MatrixCell>,
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn sentence_case(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// The services of every server as two tables: what every website needs,
/// then the rest. Rows keep the order servers reported them in; a server
/// that did not answer has "No answer" in each of its cells.
pub(crate) fn matrix(cards: &[NodeCard]) -> (Vec<MatrixRow>, Vec<MatrixRow>) {
    let mut names: Vec<&SvcRow> = Vec::new();
    for c in cards {
        for u in &c.units {
            if !names.iter().any(|n| n.name == u.name) {
                names.push(u);
            }
        }
    }
    let (mut core, mut other) = (Vec::new(), Vec::new());
    for n in names {
        let cells: Vec<MatrixCell> = cards
            .iter()
            .map(|c| match c.units.iter().find(|u| u.name == n.name) {
                Some(u) => MatrixCell {
                    tone: u.tone,
                    status: sentence_case(u.status.trim_end_matches('…')),
                    href: (u.status != "not installed").then(|| {
                        format!(
                            "/services/unit?node={}&name={}",
                            enc(&c.param),
                            enc(&u.name)
                        )
                    }),
                },
                None => MatrixCell {
                    tone: "muted",
                    status: if c.fail.is_some() {
                        "No answer".into()
                    } else {
                        "Not installed".into()
                    },
                    href: None,
                },
            })
            .collect();
        // A unit no server has installed says nothing on this page.
        if cells.iter().all(|c| c.href.is_none()) && !CORE_UNITS.contains(&n.name.as_str()) {
            continue;
        }
        let (title, what) = match unit_plain(&n.name) {
            Some(("PHP", w)) => {
                let v = n.name.trim_start_matches("php").trim_end_matches("-fpm");
                (format!("PHP {v}"), w.to_string())
            }
            Some((t, w)) => (t.to_string(), w.to_string()),
            None => (n.label.clone(), String::new()),
        };
        let row = MatrixRow {
            unit: n.name.clone(),
            title,
            what,
            cells,
        };
        let needed = CORE_UNITS.contains(&n.name.as_str())
            || matches!(n.name.as_str(), "mariadb" | "mysql")
            || (n.name.starts_with("php") && n.name.ends_with("-fpm"));
        if needed {
            core.push(row);
        } else {
            other.push(row);
        }
    }
    (core, other)
}

impl NodeCard {
    fn rank(&self) -> u8 {
        match (&self.fail, self.tone) {
            (Some(NodeProbeFail::AuthFailed), _) => 0,
            (Some(_), _) => 1,
            (None, "err") => 2,
            (None, "warn") => 3,
            (None, "muted") => 4,
            _ => 5,
        }
    }
    pub fn auth_failed(&self) -> bool {
        matches!(self.fail, Some(NodeProbeFail::AuthFailed))
    }
    pub fn unreachable_reason(&self) -> Option<&str> {
        match &self.fail {
            Some(NodeProbeFail::Unreachable(r)) => Some(r.as_str()),
            _ => None,
        }
    }
}

pub(crate) fn node_card(
    param: String,
    label: String,
    ip: Option<String>,
    probe: Result<&ServicesHealth, NodeProbeFail>,
) -> NodeCard {
    match probe {
        Err(fail) => NodeCard {
            param,
            label,
            ip,
            tone: "err",
            verdict: match &fail {
                NodeProbeFail::AuthFailed => {
                    "Answer failed signature check — discarded, status not shown.".into()
                }
                NodeProbeFail::Unreachable(_) => "Unreachable, status unknown:".into(),
            },
            attention: Vec::new(),
            healthy: 0,
            fail: Some(fail),
            units: Vec::new(),
        },
        Ok(h) => {
            let v = build_view(h, false, hyperion_types::now_secs());
            let units: Vec<SvcRow> = v
                .core
                .iter()
                .chain(v.optional.iter())
                .chain(v.not_installed.iter())
                .cloned()
                .collect();
            let (attention, healthy): (Vec<SvcRow>, Vec<SvcRow>) = v
                .core
                .into_iter()
                .chain(v.optional)
                .partition(|r| r.problem || r.tone == "warn");
            NodeCard {
                param,
                label,
                ip,
                tone: v.tone,
                verdict: v.verdict,
                attention,
                healthy: healthy.len(),
                fail: None,
                units,
            }
        }
    }
}

/// Order cards worst-first and phrase the cluster-wide verdict.
pub(crate) fn overview_verdict(cards: &mut [NodeCard]) -> (&'static str, String) {
    cards.sort_by(|a, b| a.rank().cmp(&b.rank()).then_with(|| a.label.cmp(&b.label)));
    let n = cards.len();
    let bad = cards.iter().filter(|c| c.tone != "ok").count();
    let core_bad = cards.iter().any(|c| c.tone == "err");
    let nodes = if n == 1 { "server" } else { "servers" };
    if bad == 0 {
        (
            "ok",
            format!("{n} {nodes} · every installed service running."),
        )
    } else {
        (
            if core_bad { "err" } else { "warn" },
            format!("{bad} of {n} {nodes} need attention."),
        )
    }
}

#[derive(Deserialize, Default)]
pub struct ServicesQuery {
    #[serde(default)]
    flash: Option<String>,
    #[serde(default)]
    flash_error: Option<String>,
    /// Target node for the probe — "" / missing = master.
    #[serde(default)]
    node: Option<String>,
}

pub async fn get_services_health(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Query(q): Query<ServicesQuery>,
) -> Result<Response, AppError> {
    // Cluster service-health overview reveals every node's service topology —
    // admin-level info. ServicesView is an admin-only capability (not in any
    // tenant preset), so the cap check alone restricts it correctly.
    if !ctx.can(Capability::ServicesView) {
        return Ok(Redirect::to("/?flash_error=admin+role+required").into_response());
    }
    let nodes = fetch_node_list(&state).await.unwrap_or_default();
    // Multi-node cluster with no node picked: the all-nodes overview.
    // Single-node setups go straight to the one detail page, as before.
    if q.node.is_none() && !nodes.is_empty() {
        return overview(&state, &ctx, nodes, q).await;
    }
    let target = q.node.as_deref();
    let (dispatch, install) = tokio::join!(
        crate::dispatcher::dispatch_to_node(&state, target, Request::ServicesHealth),
        crate::dispatcher::dispatch_to_node(&state, target, Request::ServiceInstallStatus),
    );
    let install = match install {
        Ok(RpcResponse::ServiceInstallStatus(s)) => Some(s),
        _ => None,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (show_install, rofs_suspected) = install_flags(install.as_ref(), now);
    let (health, error) = match dispatch {
        Ok(RpcResponse::ServicesHealth(h)) => (h, None),
        Ok(RpcResponse::Error(e)) => (ServicesHealth::default(), Some(e.to_string())),
        Ok(_) => (
            ServicesHealth::default(),
            Some("unexpected agent response".into()),
        ),
        Err(e) => (ServicesHealth::default(), Some(e.to_string())),
    };
    let current_node = match target {
        None | Some("") | Some("local") => String::new(),
        Some(s) => s.to_string(),
    };
    let current_label = label_for_node(&current_node, &nodes);
    let csrf_token = super::session_csrf_token(&state, &ctx);
    let tpl = ServicesHealthTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "services",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        view: build_view(&health, error.is_some(), now),
        error,
        flash: q.flash,
        flash_error: q.flash_error,
        is_super_admin: ctx.is_super_admin(),
        csrf_token,
        nodes,
        current_node,
        current_label,
        show_install,
        rofs_suspected,
    };
    Ok(Html(tpl.render()?).into_response())
}

async fn overview(
    state: &SharedState,
    ctx: &AuthCtx,
    nodes: Vec<NodeSummary>,
    q: ServicesQuery,
) -> Result<Response, AppError> {
    // The master answers over the local socket; workers fan out in
    // parallel, so the page waits for the slowest node, not the sum.
    let (local, (answered, failed)) = tokio::join!(
        crate::dispatcher::dispatch_to_node(state, None, Request::ServicesHealth),
        crate::dispatcher::fan_out_reporting(state, nodes, Request::ServicesHealth),
    );
    let node_auth_warning = super::node_auth_warning(&failed);
    let mut cards = Vec::with_capacity(answered.len() + failed.len() + 1);
    let master_label = "main server".to_string();
    let master_param = crate::dispatcher::LOCAL_NODE_SENTINEL.to_string();
    cards.push(match local {
        Ok(RpcResponse::ServicesHealth(h)) => node_card(master_param, master_label, None, Ok(&h)),
        Ok(_) => node_card(
            master_param,
            master_label,
            None,
            Err(NodeProbeFail::Unreachable("unexpected agent answer".into())),
        ),
        Err(_) => node_card(
            master_param,
            master_label,
            None,
            Err(NodeProbeFail::Unreachable(
                "local agent did not answer".into(),
            )),
        ),
    });
    for (n, resp) in answered {
        let label = if n.label.is_empty() {
            n.node_id.clone()
        } else {
            n.label.clone()
        };
        cards.push(match resp {
            RpcResponse::ServicesHealth(h) => node_card(n.node_id, label, n.public_ip, Ok(&h)),
            RpcResponse::Error(e) => node_card(
                n.node_id,
                label,
                n.public_ip,
                Err(NodeProbeFail::Unreachable(format!("agent error: {e}"))),
            ),
            _ => node_card(
                n.node_id,
                label,
                n.public_ip,
                Err(NodeProbeFail::Unreachable("unexpected agent answer".into())),
            ),
        });
    }
    for (n, e) in failed {
        let label = if n.label.is_empty() {
            n.node_id.clone()
        } else {
            n.label.clone()
        };
        // Only the pre-scrubbed `kind` is shown: a raw transport error can
        // carry the worker's IP.
        let fail = match e {
            crate::dispatcher::DispatchError::ResponseAuthFailed { .. }
            | crate::dispatcher::DispatchError::CertPinMissing { .. } => NodeProbeFail::AuthFailed,
            crate::dispatcher::DispatchError::NodeUnreachable { kind, .. } => {
                NodeProbeFail::Unreachable(kind)
            }
            _ => NodeProbeFail::Unreachable("no answer to the probe".into()),
        };
        cards.push(node_card(n.node_id, label, n.public_ip, Err(fail)));
    }
    let (tone, verdict) = overview_verdict(&mut cards);
    let (needed, other) = matrix(&cards);
    let tpl = ServicesOverviewTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "services",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        cards,
        needed,
        other,
        tone,
        verdict,
        flash: q.flash,
        flash_error: q.flash_error,
        node_auth_warning,
    };
    Ok(Html(tpl.render()?).into_response())
}

/// Fetch enrolled nodes from the master so the page can render the
/// "View on node:" switcher. Failure logs + leaves the switcher
/// empty — single-node UX still works.
async fn fetch_node_list(state: &SharedState) -> Result<Vec<NodeSummary>, AppError> {
    let resp = hyperion_rpc_client::call(&state.agent_socket, Request::NodesList).await?;
    match resp {
        RpcResponse::NodesList(v) => Ok(v),
        _ => Err(AppError::Internal("unexpected NodesList response".into())),
    }
}

fn label_for_node(current: &str, nodes: &[NodeSummary]) -> String {
    if current.is_empty() {
        return "main server".to_string();
    }
    nodes
        .iter()
        .find(|n| n.node_id == current)
        .map(|n| match n.public_ip.as_deref() {
            Some(ip) if !ip.is_empty() => format!("{} ({})", n.label, ip),
            _ => n.label.clone(),
        })
        .unwrap_or_else(|| current.to_string())
}

#[derive(Deserialize)]
pub struct ServiceActionForm {
    pub name: String,
    /// "unit" to come back to the unit page, else the list.
    #[serde(default)]
    pub back: String,
    /// Target node ("" / "local" / node_id). Same convention as
    /// the GET handler.
    #[serde(default)]
    pub node: String,
}

/// POST /services/restart — super_admin only.
pub async fn post_service_restart(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ServiceActionForm>,
) -> Result<Response, AppError> {
    if !ctx.is_super_admin() {
        return Ok(Redirect::to("/").into_response());
    }
    let target = if form.node.is_empty() || form.node == crate::dispatcher::LOCAL_NODE_SENTINEL {
        None
    } else {
        Some(form.node.as_str())
    };
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        target,
        Request::ServiceRestart {
            name: form.name.clone(),
        },
    )
    .await?;
    let dest = match resp {
        RpcResponse::ServiceRestart if form.back == "unit" => format!(
            "/services/unit?{}name={}&flash=Service+restarted",
            query_node_prefix(target),
            urlencode(&form.name),
        ),
        RpcResponse::ServiceRestart => format!(
            "/services?{}flash=Service+{}+restarted",
            query_node_prefix(target),
            urlencode(&form.name),
        ),
        RpcResponse::Error(e) => format!(
            "/services?{}flash_error={}",
            query_node_prefix(target),
            urlencode(&e.to_string()),
        ),
        _ => return Err(AppError::Internal("unexpected response".into())),
    };
    Ok(Redirect::to(&dest).into_response())
}

#[derive(Template)]
#[template(path = "services_unit.html")]
struct ServiceUnitTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    row: SvcRow,
    /// Journal tail; `Err` carries why it could not be read.
    journal: Result<String, String>,
    lines: u32,
    flash: Option<String>,
    flash_error: Option<String>,
    is_super_admin: bool,
    csrf_token: String,
    current_node: String,
    current_label: String,
    /// Whether the cluster has workers (shows the "All nodes" crumb).
    clustered: bool,
}

#[derive(Deserialize, Default)]
pub struct UnitQuery {
    #[serde(default)]
    name: String,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    lines: Option<u32>,
    #[serde(default)]
    flash: Option<String>,
    #[serde(default)]
    flash_error: Option<String>,
}

/// Phrase an agent error for the operator; an agent from before this RPC
/// existed rejects the method name, which reads as gibberish otherwise.
fn agent_error_text(e: &str) -> String {
    if e.contains("unknown variant") {
        "This server's agent is too old for that — update the server first.".into()
    } else {
        e.to_string()
    }
}

/// GET /services/unit?node=…&name=… — one unit: status, every control,
/// and the journal tail.
pub async fn get_service_unit(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Query(q): Query<UnitQuery>,
) -> Result<Response, AppError> {
    if !ctx.can(Capability::ServicesView) {
        return Ok(Redirect::to("/?flash_error=admin+role+required").into_response());
    }
    let target = match q.node.as_deref() {
        None | Some("") | Some("local") => None,
        Some(s) => Some(s),
    };
    let lines = q.lines.unwrap_or(100).clamp(20, 500);
    // Journals can carry anything a service logs; keep them to the role that
    // can also act on the unit.
    let want_journal = ctx.is_super_admin();
    let journal_req = Request::ServiceJournal {
        name: q.name.clone(),
        lines,
    };
    let (health, journal, nodes) = tokio::join!(
        crate::dispatcher::dispatch_to_node(&state, target, Request::ServicesHealth),
        async {
            if want_journal {
                Some(crate::dispatcher::dispatch_to_node(&state, target, journal_req).await)
            } else {
                None
            }
        },
        fetch_node_list(&state),
    );
    let nodes = nodes.unwrap_or_default();
    let back = format!(
        "/services?{}",
        query_node_prefix(target).trim_end_matches('&')
    );
    let health = match health {
        Ok(RpcResponse::ServicesHealth(h)) => h,
        Ok(RpcResponse::Error(e)) => {
            return Ok(
                Redirect::to(&format!("{back}&flash_error={}", urlencode(&e.to_string())))
                    .into_response(),
            )
        }
        Ok(_) => return Err(AppError::Internal("unexpected response".into())),
        Err(e) => {
            return Ok(
                Redirect::to(&format!("{back}&flash_error={}", urlencode(&e.to_string())))
                    .into_response(),
            )
        }
    };
    let now = hyperion_types::now_secs();
    let Some(row) = health
        .services
        .iter()
        .find(|s| s.name == q.name)
        .map(|s| row_for(s, now))
    else {
        return Ok(Redirect::to(&format!(
            "{back}&flash_error={}",
            urlencode(&format!(
                "No service `{}` is tracked on that server.",
                q.name
            ))
        ))
        .into_response());
    };
    let journal = match journal {
        None => Err("Logs are visible to super-admins only.".into()),
        Some(Ok(RpcResponse::ServiceJournal { text })) => Ok(text),
        Some(Ok(RpcResponse::Error(e))) => Err(agent_error_text(&e.to_string())),
        Some(Ok(_)) => Err("unexpected agent response".into()),
        Some(Err(e)) => Err(agent_error_text(&e.to_string())),
    };
    let current_node = match target {
        None => String::new(),
        Some(s) => s.to_string(),
    };
    let current_label = label_for_node(&current_node, &nodes);
    let tpl = ServiceUnitTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "services",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        row,
        journal,
        lines,
        flash: q.flash,
        flash_error: q.flash_error,
        is_super_admin: ctx.is_super_admin(),
        csrf_token: super::session_csrf_token(&state, &ctx),
        current_node,
        current_label,
        clustered: !nodes.is_empty(),
    };
    Ok(Html(tpl.render()?).into_response())
}

#[derive(Deserialize)]
pub struct ServiceControlForm {
    pub name: String,
    #[serde(default)]
    pub node: String,
    /// start | stop | enable | disable — the agent re-checks.
    pub action: String,
    /// "unit" to come back to the unit page, else the list.
    #[serde(default)]
    pub back: String,
}

/// POST /services/control — super_admin only.
pub async fn post_service_control(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ServiceControlForm>,
) -> Result<Response, AppError> {
    if !ctx.is_super_admin() {
        return Ok(Redirect::to("/").into_response());
    }
    let target = if form.node.is_empty() || form.node == crate::dispatcher::LOCAL_NODE_SENTINEL {
        None
    } else {
        Some(form.node.as_str())
    };
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        target,
        Request::ServiceControl {
            name: form.name.clone(),
            action: form.action.clone(),
        },
    )
    .await;
    let base = if form.back == "unit" {
        format!(
            "/services/unit?{}name={}&",
            query_node_prefix(target),
            urlencode(&form.name)
        )
    } else {
        format!("/services?{}", query_node_prefix(target))
    };
    let done = match form.action.as_str() {
        "start" => "started",
        "stop" => "stopped",
        "enable" => "set+to+start+at+boot",
        "disable" => "set+not+to+start+at+boot",
        _ => "updated",
    };
    let dest = match resp {
        Ok(RpcResponse::ServiceControl) => {
            format!("{base}flash=Service+{}+{done}", urlencode(&form.name))
        }
        Ok(RpcResponse::Error(e)) => format!(
            "{base}flash_error={}",
            urlencode(&agent_error_text(&e.to_string()))
        ),
        // A worker on an older agent can reject the unknown method before
        // it reaches the dispatcher; land on the page with the reason.
        Err(e) => format!(
            "{base}flash_error={}",
            urlencode(&agent_error_text(&e.to_string()))
        ),
        Ok(_) => return Err(AppError::Internal("unexpected response".into())),
    };
    Ok(Redirect::to(&dest).into_response())
}

/// POST /services/install — super_admin only.
///
/// The RPC now starts a background apt-get install + systemctl
/// enable task and returns immediately. The page redirect lands
/// the operator on /services where a live-progress panel (polled
/// via HTMX) shows the rolling log tail until the job finishes.
pub async fn post_service_install(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ServiceActionForm>,
) -> Result<Response, AppError> {
    if !ctx.is_super_admin() {
        return Ok(Redirect::to("/").into_response());
    }
    let target = if form.node.is_empty() || form.node == crate::dispatcher::LOCAL_NODE_SENTINEL {
        None
    } else {
        Some(form.node.as_str())
    };
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        target,
        Request::ServiceInstall {
            name: form.name.clone(),
        },
    )
    .await?;
    let dest = match resp {
        RpcResponse::ServiceInstall => format!(
            "/services?{}flash=Install+of+{}+started+%E2%80%94+see+live+progress+below#install-progress",
            query_node_prefix(target),
            urlencode(&form.name),
        ),
        RpcResponse::Error(e) => format!(
            "/services?{}flash_error={}",
            query_node_prefix(target),
            urlencode(&e.to_string()),
        ),
        _ => return Err(AppError::Internal("unexpected response".into())),
    };
    Ok(Redirect::to(&dest).into_response())
}

/// GET /services/install-status?node=… — tiny HTML fragment with
/// the live state pill + log tail. UI polls via HTMX. No-cache.
#[derive(Deserialize, Default)]
pub struct InstallStatusQuery {
    #[serde(default)]
    pub node: Option<String>,
}

pub async fn get_service_install_status(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    axum::extract::Query(q): axum::extract::Query<InstallStatusQuery>,
) -> Response {
    if !ctx.can(Capability::ServicesView) {
        return (
            axum::http::StatusCode::FORBIDDEN,
            [("content-type", "text/html; charset=utf-8")],
            "<span class=\"pill err\">admin only</span>",
        )
            .into_response();
    }
    let target = match q.node.as_deref() {
        None | Some("") | Some("local") => None,
        Some(s) => Some(s),
    };
    let resp =
        crate::dispatcher::dispatch_to_node(&state, target, Request::ServiceInstallStatus).await;
    // Whether the every-2s poller on the page should keep running. An
    // install that has finished — or a node where none ever started — is not
    // going to change on its own, and this poll is an RPC to that node: left
    // running it was a request every two seconds, for ever, to every operator
    // with the Services page open. An RPC error keeps polling on purpose, so
    // a node that is briefly unreachable mid-install resumes by itself.
    let mut still_running = true;
    let body = match resp {
        Ok(RpcResponse::ServiceInstallStatus(s)) => {
            still_running = s.started_at != 0 && s.state == "running";
            render_install_status(&s)
        }
        Ok(RpcResponse::Error(e)) => format!(
            "<div class=\"text-soft small\">status RPC error: {}</div>",
            escape(&e.to_string())
        ),
        Ok(_) => "<div class=\"text-soft small\">unexpected response</div>".to_string(),
        Err(e) => format!(
            "<div class=\"text-soft small\">unreachable: {}</div>",
            escape(&e.to_string())
        ),
    };
    // 286 is htmx's "stop polling": the body is still swapped, so the card
    // shows its final state, but the every-2s trigger is retired. Clicking
    // Install is a plain form POST that re-renders the whole page, so a new
    // install gets a fresh poller.
    let status = if still_running {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::from_u16(286).unwrap_or(axum::http::StatusCode::OK)
    };
    (
        status,
        [
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "no-store"),
        ],
        body,
    )
        .into_response()
}

fn render_install_status(s: &hyperion_types::ServiceInstallStatus) -> String {
    if s.started_at == 0 {
        return "<div class=\"text-soft small\">no service install has run on this server yet — click <strong>Install</strong> on a row above</div>".to_string();
    }
    let removing = s.action == "uninstall";
    let pill = match (s.state.as_str(), removing) {
        ("running", false) => "<span class=\"pill warn pulse\">installing…</span>",
        ("running", true) => "<span class=\"pill warn pulse\">uninstalling…</span>",
        ("succeeded", false) => "<span class=\"pill ok\">installed</span>",
        ("succeeded", true) => "<span class=\"pill ok\">uninstalled</span>",
        ("failed", _) => "<span class=\"pill err\">failed</span>",
        _ => "<span class=\"pill\">unknown</span>",
    };
    let mut out = format!(
        "<div style=\"display:flex;gap:0.6rem;align-items:center;flex-wrap:wrap\">\
            {pill} <strong>{}</strong> <span class=\"text-soft small\">({} <code>{}</code>)</span>",
        escape(&s.service_name),
        if removing { "apt purge" } else { "apt pkg" },
        escape(&s.pkg),
    );
    if s.state == "failed" {
        out.push_str(&format!(
            " <span class=\"text-soft small\">exit {}</span>",
            s.exit_code
        ));
    }
    out.push_str("</div>");
    if !s.log_tail.is_empty() {
        out.push_str(&format!(
            "<pre style=\"max-height:18rem;overflow:auto;background:var(--surface-1);padding:0.6rem 0.8rem;border-radius:6px;margin:0.6rem 0 0;font-size:0.78rem;line-height:1.45\">{}</pre>",
            escape(&s.log_tail)
        ));
    }
    out
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render `node=<id>&` for redirects (`node=local&` for the master). Always include the trailing `&` because
/// the callers chain `flash=` after it.
fn query_node_prefix(target: Option<&str>) -> String {
    // The master gets an explicit `node=local`: a bare /services is the
    // all-nodes overview on a cluster, which is not where the operator was.
    match target {
        Some(id) if !id.is_empty() => format!("node={}&", urlencode(id)),
        _ => format!("node={}&", crate::dispatcher::LOCAL_NODE_SENTINEL),
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b' ' => "+".to_string(),
            b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            b if b.is_ascii_alphanumeric() => (b as char).to_string(),
            b => format!("%{:02X}", b),
        })
        .collect()
}

#[derive(Deserialize)]
pub struct RemountForm {
    /// Target node — empty / "local" = master, otherwise node_id
    /// from /install. Matches the same pattern as the install/
    /// restart forms on this page.
    #[serde(default)]
    pub node: String,
}

#[derive(Deserialize)]
pub struct FsDiagnoseForm {
    #[serde(default)]
    pub node: String,
    /// "1" = dry-run (gather only, no fix attempts); empty / "0"
    /// = run the full fix sequence.
    #[serde(default)]
    pub dry_run: String,
}

/// POST /services/fs-diagnose — runs the full ROFS diagnose +
/// (optionally) auto-fix sequence on the chosen node. Renders the
/// returned `FsDiagnostics` as an HTML fragment that HTMX swaps
/// into a results panel on the page. Used by the "Diagnose &
/// auto-fix" card below the install-progress card.
pub async fn post_fs_diagnose(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<FsDiagnoseForm>,
) -> Response {
    if !ctx.is_super_admin() {
        return (
            axum::http::StatusCode::FORBIDDEN,
            [("content-type", "text/html; charset=utf-8")],
            "<div class=\"flash error\"><div class=\"flash-body\">super_admin required</div></div>",
        )
            .into_response();
    }
    let target = if form.node.is_empty() || form.node == crate::dispatcher::LOCAL_NODE_SENTINEL {
        None
    } else {
        Some(form.node.as_str())
    };
    let dry_run = matches!(form.dry_run.as_str(), "1" | "true" | "on");
    let resp = match crate::dispatcher::dispatch_to_node(
        &state,
        target,
        Request::FsDiagnoseAndFix { dry_run },
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return html_error(&format!("RPC failed: {e}"));
        }
    };
    let d = match resp {
        RpcResponse::FsDiagnoseAndFix(d) => d,
        RpcResponse::Error(e) => {
            return html_error(&format!("Agent error: {e}"));
        }
        _ => return html_error("unexpected response"),
    };
    render_fs_diagnostics(&d)
}

/// Build the HTML fragment shown in the diagnose-result slot.
/// Tiny string templating — askama would be overkill for a leaf
/// fragment that never escapes a single handler.
fn render_fs_diagnostics(d: &hyperion_types::FsDiagnostics) -> Response {
    fn esc(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }
    let pill_class = match d.final_state.as_str() {
        "fixed" | "no-fix-needed" => "ok",
        "dry-run" => "info",
        "image-immutable" | "still-broken" | "agent-sandbox" => "err",
        _ => "warn",
    };
    let mut html = String::with_capacity(2048);
    html.push_str(&format!(
        "<div style=\"margin-top:1rem\">\
         <div class=\"row\" style=\"align-items:center;gap:0.5rem;margin-bottom:0.6rem\">\
         <strong>Final state:</strong>\
         <span class=\"pill {pill_class}\">{state}</span>\
         <span class=\"text-soft small\">image: <strong>{image}</strong> · root fstype: <code>{rft}</code></span>\
         </div>",
        state = esc(&d.final_state),
        image = esc(&d.image_kind),
        rft = esc(&d.root_fstype),
    ));
    // Diagnostic facts in a definition list.
    html.push_str("<dl class=\"kv\" style=\"margin:0 0 0.8rem\">");
    html.push_str(&format!(
        "<dt>/usr writable</dt><dd>{} → <strong>{}</strong></dd>",
        if d.usr_writable_before { "yes" } else { "no" },
        if d.usr_writable_now { "yes" } else { "no" }
    ));
    if !d.root_mount_line.is_empty() {
        html.push_str(&format!(
            "<dt>mount /</dt><dd><code style=\"font-size:0.8rem\">{}</code></dd>",
            esc(&d.root_mount_line)
        ));
    }
    if !d.usr_mount_line.is_empty() {
        html.push_str(&format!(
            "<dt>mount /usr</dt><dd><code style=\"font-size:0.8rem\">{}</code></dd>",
            esc(&d.usr_mount_line)
        ));
    }
    if !d.root_options.is_empty() {
        html.push_str(&format!(
            "<dt>root options</dt><dd><code>{}</code></dd>",
            esc(&d.root_options)
        ));
    }
    if !d.fstab_root_line.is_empty() {
        html.push_str(&format!(
            "<dt>fstab /</dt><dd><code style=\"font-size:0.8rem\">{}</code></dd>",
            esc(&d.fstab_root_line)
        ));
    }
    if d.immutable_attr_set {
        html.push_str("<dt>chattr +i</dt><dd><span class=\"pill warn\">set on /usr</span></dd>");
    }
    html.push_str("</dl>");
    // Fix steps as a small log table.
    if !d.fix_steps.is_empty() {
        html.push_str("<details open style=\"margin:0 0 0.8rem\">\
            <summary style=\"cursor:pointer;font-weight:600;font-size:0.85rem;color:var(--text-dim)\">\
            Fix steps</summary>\
            <table class=\"table small\" style=\"margin-top:0.4rem;width:100%\">\
            <thead><tr><th>Step</th><th>Exit</th><th>Writable after</th><th>Output</th></tr></thead><tbody>");
        for step in &d.fix_steps {
            let exit_pill = if step.exit_code == 0 { "ok" } else { "err" };
            let wpill = if step.now_writable { "ok" } else { "err" };
            html.push_str(&format!(
                "<tr><td><code>{}</code></td>\
                 <td><span class=\"pill {}\">{}</span></td>\
                 <td><span class=\"pill {}\">{}</span></td>\
                 <td><code style=\"font-size:0.74rem\">{}</code></td></tr>",
                esc(&step.label),
                exit_pill,
                step.exit_code,
                wpill,
                if step.now_writable { "yes" } else { "no" },
                esc(&step.message),
            ));
        }
        html.push_str("</tbody></table></details>");
    }
    // Recommendations.
    if !d.recommendations.is_empty() {
        html.push_str("<div class=\"alert alert-info\" style=\"margin:0\"><strong>Next steps:</strong><ul style=\"margin:0.4rem 0 0;padding-left:1.2rem\">");
        for r in &d.recommendations {
            html.push_str(&format!("<li>{}</li>", esc(r)));
        }
        html.push_str("</ul></div>");
    }
    html.push_str("</div>");
    ([("content-type", "text/html; charset=utf-8")], html).into_response()
}

fn html_error(msg: &str) -> Response {
    (
        [("content-type", "text/html; charset=utf-8")],
        format!(
            "<div class=\"alert alert-err\" style=\"margin-top:1rem\">{}</div>",
            msg.replace('<', "&lt;")
        ),
    )
        .into_response()
}

/// POST /services/remount-usr-rw — one-click `mount -o remount,rw /`
/// against the chosen node. Used when the operator hit the
/// "/usr is not writable" preflight on a service-install attempt
/// and would otherwise have to SSH in. Confirmation modal in the
/// template warns about the risk (non-persistent across reboots,
/// might fail on snap-managed images).
pub async fn post_remount_usr_rw(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<RemountForm>,
) -> Result<Response, AppError> {
    if !ctx.is_super_admin() {
        return Ok(Redirect::to("/").into_response());
    }
    let target = if form.node.is_empty() || form.node == crate::dispatcher::LOCAL_NODE_SENTINEL {
        None
    } else {
        Some(form.node.as_str())
    };
    let resp = crate::dispatcher::dispatch_to_node(&state, target, Request::RemountUsrRw).await?;
    let dest = match resp {
        RpcResponse::RemountUsrRw { success, message } => {
            let label = if success { "flash" } else { "flash_error" };
            let head = if success {
                "/usr is now writable — retry the install."
            } else {
                "Remount FAILED — see details:"
            };
            // Strip newlines so the redirect Location header stays
            // single-line; the body is short anyway.
            let msg = format!("{head} {}", message.replace('\n', " "));
            format!(
                "/services?{}{label}={}",
                query_node_prefix(target),
                urlencode(&msg)
            )
        }
        RpcResponse::Error(e) => format!(
            "/services?{}flash_error={}",
            query_node_prefix(target),
            urlencode(&e.to_string())
        ),
        _ => return Err(AppError::Internal("unexpected response".into())),
    };
    Ok(Redirect::to(&dest).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperion_types::{ServiceHealth, ServiceInstallStatus};

    fn svc(name: &str, present: bool, active: bool, active_state: &str) -> ServiceHealth {
        ServiceHealth {
            name: name.into(),
            label: name.into(),
            active,
            enabled: true,
            present,
            sub_state: if active {
                "running".into()
            } else {
                "dead".into()
            },
            severity: String::new(),
            active_state: active_state.into(),
            transient: false,
            since: None,
            memory_bytes: None,
            main_pid: None,
            restarts: None,
            result: None,
            version: None,
        }
    }

    fn health(services: Vec<ServiceHealth>) -> ServicesHealth {
        ServicesHealth {
            services,
            ..Default::default()
        }
    }

    #[test]
    fn all_running_is_ok_and_counts_installed_only() {
        let v = build_view(
            &health(vec![
                svc("nginx", true, true, "active"),
                svc("hyperion-agent", true, true, "active"),
                svc("mariadb", true, true, "active"),
                svc("vsftpd", false, false, "inactive"),
            ]),
            false,
            0,
        );
        assert!(v.known);
        assert_eq!(v.tone, "ok");
        assert_eq!(v.verdict, "All 3 installed services running.");
        assert_eq!(v.counts, "1 not installed");
        assert_eq!(v.core.len(), 2);
        assert_eq!(v.optional.len(), 1);
        assert_eq!(v.not_installed.len(), 1);
        assert!(v.not_installed[0].can_install);
    }

    #[test]
    fn verdict_names_problems_and_core_down_is_err() {
        let v = build_view(
            &health(vec![
                svc("hyperion-agent", true, true, "active"),
                svc("nginx", true, false, "failed"),
                svc("postfix", true, false, "inactive"),
            ]),
            false,
            0,
        );
        assert_eq!(v.tone, "err");
        assert_eq!(v.verdict, "nginx failed · postfix stopped");
        // The tally adds what the verdict leaves out, never repeats it.
        assert_eq!(v.counts, "1 running");
        // Problem rows float to the top of their group.
        assert_eq!(v.core[0].name, "nginx");
        assert_eq!(v.optional[0].tone, "warn");
    }

    #[test]
    fn only_optional_down_is_warn() {
        let v = build_view(
            &health(vec![
                svc("nginx", true, true, "active"),
                svc("postfix", true, false, "inactive"),
            ]),
            false,
            0,
        );
        assert_eq!(v.tone, "warn");
    }

    #[test]
    fn missing_core_unit_stays_in_main_list_as_failure() {
        let v = build_view(
            &health(vec![svc("nginx", false, false, "inactive")]),
            false,
            0,
        );
        assert_eq!(v.core.len(), 1);
        assert!(v.not_installed.is_empty());
        assert_eq!(v.core[0].status, "missing");
        assert!(v.core[0].problem);
    }

    #[test]
    fn own_units_never_offer_install_and_agent_never_restart() {
        let v = build_view(
            &health(vec![
                svc("hyperion-agent", true, true, "active"),
                svc("hyperion-web", false, false, "inactive"),
            ]),
            false,
            0,
        );
        let agent = v.core.iter().find(|r| r.name == "hyperion-agent").unwrap();
        let web = v.core.iter().find(|r| r.name == "hyperion-web").unwrap();
        assert!(!agent.can_restart);
        assert!(!web.can_install);
    }

    #[test]
    fn masked_disabled_and_transient_rows() {
        let mut masked = svc("redis-server", true, false, "inactive");
        masked.sub_state = "masked".into();
        let mut off_at_boot = svc("mariadb", true, true, "active");
        off_at_boot.enabled = false;
        let mut restarting = svc("nginx", true, true, "activating");
        restarting.transient = true;
        let v = build_view(&health(vec![masked, off_at_boot, restarting]), false, 0);
        let r = |n: &str| {
            v.core
                .iter()
                .chain(v.optional.iter())
                .find(|r| r.name == n)
                .unwrap()
                .clone()
        };
        assert_eq!(r("redis-server").tone, "muted");
        assert!(!r("redis-server").problem);
        assert_eq!(r("mariadb").note.as_deref(), Some("Won't start at boot."));
        assert_eq!(r("nginx").status, "restarting…");
        assert_eq!(v.tone, "ok");
    }

    #[test]
    fn an_end_of_life_php_row_says_it_gets_no_fixes() {
        let r = row_for(&svc("php8.1-fpm", false, false, "inactive"), 0);
        assert!(r.note.as_deref().unwrap().contains("No security fixes"));
        let r = row_for(&svc("php8.1-fpm", true, true, "active"), 0);
        assert!(r.note.as_deref().unwrap().contains("CVE-2026-109618"));
        assert_eq!(
            row_for(&svc("php8.3-fpm", true, true, "active"), 0).note,
            None
        );
    }

    #[test]
    fn failed_probe_or_empty_answer_is_unknown_not_healthy() {
        assert!(!build_view(&health(vec![]), false, 0).known);
        let v = build_view(&health(vec![svc("nginx", true, true, "active")]), true, 0);
        assert!(!v.known);
        assert_eq!(v.tone, "muted");
    }

    #[test]
    fn install_panel_shows_while_running_or_recent_only() {
        let mut s = ServiceInstallStatus::default();
        assert_eq!(install_flags(Some(&s), 1_000), (false, false));
        s.started_at = 100;
        s.state = "running".into();
        assert_eq!(install_flags(Some(&s), 10_000), (true, false));
        s.state = "failed".into();
        s.finished_at = 9_500;
        s.log_tail = "dpkg: error: Read-only file system".into();
        assert_eq!(install_flags(Some(&s), 10_000), (true, true));
        assert_eq!(
            install_flags(Some(&s), 9_500 + INSTALL_PANEL_LINGER_SECS),
            (false, true)
        );
        assert_eq!(install_flags(None, 0), (false, false));
    }
    #[test]
    fn detail_facts_running_and_failed() {
        let mut up = svc("nginx", true, true, "active");
        up.since = Some(10_000 - 3 * 86_400 - 4 * 3600);
        up.memory_bytes = Some(148_897_792);
        up.main_pid = Some(1234);
        up.restarts = Some(4);
        up.version = Some("1.26.3".into());
        let mut down = svc("postfix", true, false, "failed");
        down.since = Some(10_000 - 720);
        down.result = Some("oom-kill".into());
        down.memory_bytes = Some(1);
        let v = build_view(&health(vec![up, down]), false, 10_000);
        assert_eq!(
            v.core[0].facts,
            ["up 3d 4h", "142.0 MiB", "PID 1234", "1.26.3"]
        );
        assert_eq!(v.core[0].restarts.as_deref(), Some("restarted 4×"));
        // Memory/PID are running-only facts.
        assert_eq!(v.optional[0].facts, ["down 12m", "oom-kill"]);
    }

    #[test]
    fn old_agent_rows_have_no_detail_line() {
        let v = build_view(
            &health(vec![svc("nginx", true, true, "active")]),
            false,
            10_000,
        );
        assert!(v.core[0].facts.is_empty());
        assert!(v.core[0].restarts.is_none());
        // And an old agent's JSON (no detail keys) still deserializes.
        let json = r#"{"name":"nginx","label":"nginx","active":true,"enabled":true,
            "present":true,"sub_state":"running","severity":"ok"}"#;
        let h: ServiceHealth = serde_json::from_str(json).unwrap();
        assert_eq!(h.since, None);
        assert_eq!(h.version, None);
    }

    fn card(label: &str, probe: Result<&ServicesHealth, NodeProbeFail>) -> NodeCard {
        node_card(label.into(), label.into(), None, probe)
    }

    #[test]
    fn node_card_names_only_units_needing_a_look() {
        let h = health(vec![
            svc("nginx", true, true, "active"),
            svc("postfix", true, false, "inactive"),
            svc("mariadb", true, true, "active"),
            svc("vsftpd", false, false, "inactive"),
        ]);
        let c = card("w1", Ok(&h));
        assert_eq!(c.tone, "warn");
        assert_eq!(c.attention.len(), 1);
        assert_eq!(c.attention[0].name, "postfix");
        // Not-installed optional units are neither healthy nor attention.
        assert_eq!(c.healthy, 2);
    }

    #[test]
    fn overview_sorts_worst_first_and_auth_failure_is_distinct() {
        let ok = health(vec![svc("nginx", true, true, "active")]);
        let down = health(vec![svc("nginx", true, false, "failed")]);
        let mut cards = vec![
            card("a-ok", Ok(&ok)),
            card("b-down", Ok(&down)),
            card(
                "c-gone",
                Err(NodeProbeFail::Unreachable("Timed out".into())),
            ),
            card("d-forged", Err(NodeProbeFail::AuthFailed)),
        ];
        let (tone, verdict) = overview_verdict(&mut cards);
        let order: Vec<&str> = cards.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(order, ["d-forged", "c-gone", "b-down", "a-ok"]);
        assert_eq!(tone, "err");
        assert_eq!(verdict, "3 of 4 servers need attention.");
        assert!(cards[0].auth_failed());
        assert!(cards[0].verdict.contains("signature"));
        assert_eq!(cards[1].unreachable_reason(), Some("Timed out"));
    }

    #[test]
    fn overview_all_healthy() {
        let ok = health(vec![svc("nginx", true, true, "active")]);
        let mut cards = vec![card("a", Ok(&ok)), card("b", Ok(&ok))];
        assert_eq!(
            overview_verdict(&mut cards),
            (
                "ok",
                "2 servers · every installed service running.".to_string()
            )
        );
    }

    #[test]
    fn master_redirects_name_the_master_explicitly() {
        // A bare /services is the overview on a cluster; the master's own
        // actions must land back on the master's detail page.
        assert_eq!(query_node_prefix(None), "node=local&");
        assert_eq!(query_node_prefix(Some("w1")), "node=w1&");
    }
    #[test]
    fn control_buttons_follow_state_and_protect_core_units() {
        let mut stopped = svc("postfix", true, false, "inactive");
        stopped.enabled = false;
        let running = svc("mariadb", true, true, "active");
        let nginx = svc("nginx", true, true, "active");
        let agent = svc("hyperion-agent", true, true, "active");
        let mut masked = svc("redis-server", true, false, "inactive");
        masked.sub_state = "masked".into();
        let v = build_view(
            &health(vec![stopped, running, nginx, agent, masked]),
            false,
            0,
        );
        let r = |n: &str| {
            v.core
                .iter()
                .chain(v.optional.iter())
                .find(|r| r.name == n)
                .unwrap()
                .clone()
        };
        let p = r("postfix");
        assert!(p.can_start && p.can_enable && !p.can_stop && !p.can_restart);
        let m = r("mariadb");
        assert!(m.can_stop && m.can_restart && m.can_disable && !m.can_start);
        let n = r("nginx");
        assert!(n.can_restart && !n.can_stop && !n.can_disable);
        let a = r("hyperion-agent");
        assert!(!a.can_restart && !a.can_stop && !a.can_start && !a.can_disable);
        let rd = r("redis-server");
        assert!(!rd.can_start && !rd.can_enable);
    }

    #[test]
    fn old_agent_rejection_reads_as_update_hint() {
        assert!(
            agent_error_text("invalid request: unknown variant `service_control`")
                .contains("update the server")
        );
        assert_eq!(agent_error_text("boom"), "boom");
    }
}
