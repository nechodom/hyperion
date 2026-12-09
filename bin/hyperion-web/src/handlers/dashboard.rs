use crate::auth::AuthCtx;
use crate::error::AppError;
use crate::state::SharedState;
use askama::Template;
use axum::extract::State;
use axum::response::{Html, IntoResponse, Response};
use hyperion_rpc::codec::{Request, Response as RpcResponse};
use hyperion_rpc::wire::AgentInfo;
use hyperion_types::{ClusterStats, DashboardAlert, HostingSummary, ServicesHealth, UpdateStatus};

/// Truncate a git SHA to the first 12 chars (or fewer if the SHA is
/// shorter). Pre-computed in the handler so the template doesn't need
/// a custom askama filter for this.
fn short_sha(s: &str) -> String {
    s.chars().take(12).collect()
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    /// The Overview / Calendar tab strip, for sessions that may open the
    /// payments calendar.
    show_calendar: bool,
    tab: &'static str,
    agent_info: Option<AgentInfo>,
    recent: Vec<HostingSummary>,
    cluster: Option<ClusterStats>,
    /// Master + every node, each row labelled with the node that raised it.
    alerts: Vec<NodeAlert>,
    services_health: ServicesHealth,
    /// How many rows of the work queue are a problem (not a notice). Zero is
    /// the calm state: the page says so in one sentence and shows no queue.
    attention: usize,
    /// The sentence at the top of the page, built from `attention`.
    verdict: String,
    /// Backup bytes still on node disk vs recorded off-site, cluster-wide.
    backup_on_disk: i64,
    backup_offsite: i64,
    /// Tenant-scoped roles get no cluster tiles, node graphs or audit feed —
    /// the template drops those blocks instead of rendering empty "—" tiles.
    is_tenant: bool,
    update_status: UpdateStatus,
    update_current_short: String,
    update_latest_short: String,
    error: Option<String>,
    /// Set when a node's response failed authentication and its hostings
    /// were therefore discarded — the "recent hostings" card is
    /// INCOMPLETE.
    node_auth_warning: Option<String>,
}

pub async fn get_dashboard(
    State(state): State<SharedState>,
    ctx: AuthCtx,
) -> Result<Response, AppError> {
    let (info, recent, error, node_auth_warning) = fetch(&state).await;
    // Tenant-scoped roles (operator/customer/viewer) land on this shared page
    // too. They must NOT see other tenants' hostings or a cluster-wide audit
    // feed here: filter the hosting cards to their grants and (below) suppress
    // the cluster blocks. Admin+ keeps the full cluster view.
    let is_tenant = ctx.is_tenant_scoped();
    let recent = if is_tenant {
        crate::handlers::hostings::filter_by_access(&state, &ctx, recent).await
    } else {
        recent
    };
    // Fetch all the dashboard inputs in parallel — they're independent
    // and the page renders against whatever survives.
    let (cluster_res, alerts_res, health_res, update_res) = tokio::join!(
        hyperion_rpc_client::call(&state.agent_socket, Request::ClusterStats),
        // Every node, not only this one: a worker's failed site, expired
        // certificate or full disk is just as much "needs attention".
        fetch_alerts(&state, is_tenant),
        hyperion_rpc_client::call(&state.agent_socket, Request::ServicesHealth),
        hyperion_rpc_client::call(
            &state.agent_socket,
            Request::UpdateCheck {
                force_refresh: false
            }
        ),
    );
    let cluster = match cluster_res {
        Ok(RpcResponse::ClusterStats(c)) => Some(c),
        _ => None,
    };
    let (alerts, alerts_failed) = alerts_res;
    // The recent-hostings fan-out may have answered where this one did not:
    // a node whose alerts were thrown away for a bad signature still says so.
    let node_auth_warning =
        node_auth_warning.or_else(|| crate::handlers::node_auth_warning(&alerts_failed));
    let services_health = match health_res {
        Ok(RpcResponse::ServicesHealth(h)) => h,
        _ => ServicesHealth::default(),
    };
    let update_status: UpdateStatus = match update_res {
        Ok(RpcResponse::UpdateCheck(u)) => u,
        _ => UpdateStatus::default(),
    };
    // Suppress cluster-wide blocks for tenant-scoped roles — these aggregate
    // across all tenants (cluster stats, the global audit feed, cluster alerts).
    let (cluster, alerts) = if is_tenant {
        (None, Vec::new())
    } else {
        (cluster, alerts)
    };
    let update_current_short = short_sha(&update_status.current_sha);
    let update_latest_short = short_sha(&update_status.latest_sha);
    // The backup on-disk/off-site split, summed across whatever nodes
    // answered. Zero for tenant-scoped roles (no cluster view).
    let (backup_on_disk, backup_offsite) = cluster
        .as_ref()
        .map(|c| {
            (
                c.nodes.iter().map(|n| n.backup_bytes).sum(),
                c.nodes
                    .iter()
                    .flat_map(|n| n.backup_storage.iter())
                    .map(|r| r.offsite_bytes)
                    .sum(),
            )
        })
        .unwrap_or((0, 0));
    let attention = attention_count(&services_health, &alerts);
    let verdict = verdict(attention);
    let tpl = DashboardTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "dashboard",
        show_calendar: crate::handlers::calendar::may_see(&ctx),
        tab: "overview",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        agent_info: info,
        recent,
        cluster,
        alerts,
        services_health,
        attention,
        verdict,
        backup_on_disk,
        backup_offsite,
        is_tenant,
        update_status,
        update_current_short,
        update_latest_short,
        error,
        node_auth_warning,
    };
    Ok(Html(tpl.render()?).into_response())
}

/// Rows of the work queue that are a problem. Services count once however
/// many of them are down (they share one row and one fix page); a notice
/// such as "update available" is not a problem and does not count.
fn attention_count(health: &ServicesHealth, alerts: &[NodeAlert]) -> usize {
    let services = usize::from(health.critical_down > 0 || health.warn_down > 0);
    services
        + alerts
            .iter()
            .filter(|a| matches!(a.severity.as_str(), "error" | "warn"))
            .count()
}

/// The sentence the dashboard opens with.
fn verdict(attention: usize) -> String {
    match attention {
        0 => "Everything is running.".to_string(),
        1 => "1 thing needs you.".to_string(),
        n => format!("{n} things need you."),
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "error" => 0,
        "warn" => 1,
        _ => 2,
    }
}

/// One "needs attention" row: an agent's [`DashboardAlert`] plus the node
/// that raised it (`None` = this master).
pub(crate) struct NodeAlert {
    pub kind: String,
    pub severity: String,
    /// One plain sentence; empty from a server too old to send one, and the
    /// row then leads with `message`.
    pub title: String,
    pub message: String,
    pub hosting: Option<String>,
    pub node: Option<String>,
    /// `(href, label)` for an alert fixed on a page other than a site's.
    pub link: Option<(String, String)>,
}

impl NodeAlert {
    /// `node_id` = the enrolled id the alert came from, `None` for the master.
    fn from_agent(a: DashboardAlert, node: Option<String>, node_id: Option<&str>) -> Self {
        let link = alert_link(&a.kind, node_id);
        NodeAlert {
            kind: a.kind,
            severity: a.severity,
            title: a.title,
            message: a.message,
            hosting: a.hosting,
            node,
            link,
        }
    }
}

/// Where an alert that is not about one site gets fixed.
fn alert_link(kind: &str, node_id: Option<&str>) -> Option<(String, String)> {
    match kind {
        // Both are about a PHP branch on one node — the Services page for
        // that node lists its sites and has the uninstall.
        "php_unfixable" | "php_outdated" => Some((
            match node_id {
                Some(id) => format!(
                    "/services?node={}#php-versions",
                    crate::handlers::jobs::urlencode(id)
                ),
                None => "/services?node=local#php-versions".to_string(),
            },
            "Review PHP versions".to_string(),
        )),
        _ => None,
    }
}

/// `DashboardAlerts` from the master and every enrolled node, merged. Each
/// agent only knows its own sites, disks and load, so asking the master alone
/// hid every worker's failed site, expired certificate and full disk. The
/// failed half is handed back for the authentication banner.
async fn fetch_alerts(
    state: &SharedState,
    is_tenant: bool,
) -> (
    Vec<NodeAlert>,
    Vec<(
        hyperion_types::NodeSummary,
        crate::dispatcher::DispatchError,
    )>,
) {
    // Cluster alerts are not shown to tenant roles at all — skip the fan-out.
    if is_tenant {
        return (Vec::new(), Vec::new());
    }
    let local = async {
        match hyperion_rpc_client::call(&state.agent_socket, Request::DashboardAlerts).await {
            Ok(RpcResponse::DashboardAlerts(v)) => v,
            _ => Vec::new(),
        }
    };
    let remote = async {
        let nodes = crate::dispatcher::cached_nodes(state)
            .await
            .unwrap_or_default();
        crate::dispatcher::fan_out_reporting(state, nodes, Request::DashboardAlerts).await
    };
    let (local, (answered, failed)) = tokio::join!(local, remote);
    let answered = answered
        .into_iter()
        .filter_map(|(n, resp)| match resp {
            RpcResponse::DashboardAlerts(v) => Some((n, v)),
            _ => None,
        })
        .collect();
    (merge_alerts(local, answered, &failed), failed)
}

/// The operator-chosen name of a node, falling back to its id.
fn node_name(n: &hyperion_types::NodeSummary) -> String {
    if n.label.trim().is_empty() {
        n.node_id.clone()
    } else {
        n.label.clone()
    }
}

/// Merge the master's alerts with each node's, label the node rows, and add
/// a row for every node that did not answer — "no alerts" from a node nobody
/// heard from is not "nothing needs attention". Errors sort first: only three
/// alerts show before the fold, and those three should be the ones broken
/// now, not the oldest warnings.
///
/// A node whose answer failed AUTHENTICATION is left out here: the page's
/// security banner names it, and a "did not answer" row would dress a forged
/// response up as downtime.
fn merge_alerts(
    local: Vec<DashboardAlert>,
    answered: Vec<(hyperion_types::NodeSummary, Vec<DashboardAlert>)>,
    failed: &[(
        hyperion_types::NodeSummary,
        crate::dispatcher::DispatchError,
    )],
) -> Vec<NodeAlert> {
    use crate::dispatcher::DispatchError;
    let mut out: Vec<NodeAlert> = local
        .into_iter()
        .map(|a| NodeAlert::from_agent(a, None, None))
        .collect();
    for (n, alerts) in answered {
        let name = node_name(&n);
        out.extend(
            alerts
                .into_iter()
                .map(|a| NodeAlert::from_agent(a, Some(name.clone()), Some(&n.node_id))),
        );
    }
    for (n, e) in failed {
        // Only pre-scrubbed, fixed text: a raw transport error can carry
        // the worker's address.
        let (severity, why) = match e {
            DispatchError::ResponseAuthFailed { .. } => continue,
            DispatchError::NodeUnreachable { kind, .. } => ("error", kind.clone()),
            DispatchError::CertPinMissing { .. } => (
                "warn",
                "it has no TLS certificate pin on file while pinning is enforced".to_string(),
            ),
            DispatchError::NoEndpoint(_) => ("warn", "it has no address on record".to_string()),
            _ => ("warn", "its agent did not give an answer".to_string()),
        };
        out.push(NodeAlert {
            kind: "node_unreachable".into(),
            severity: severity.into(),
            title: "A server could not be checked".into(),
            message: format!(
                "Could not check this node: {why}. Its sites' alerts are not shown here."
            ),
            hosting: None,
            node: Some(node_name(n)),
            link: None,
        });
    }
    out.sort_by_key(|a| severity_rank(&a.severity));
    out
}

/// Returns `(agent info, recent hostings, page error, node-auth warning)`.
/// The last element is `Some` when a node's hostings were dropped because
/// its response failed authentication — the card must not read as "this
/// operator has fewer sites than they do".
async fn fetch(
    state: &SharedState,
) -> (
    Option<AgentInfo>,
    Vec<HostingSummary>,
    Option<String>,
    Option<String>,
) {
    let info = match hyperion_rpc_client::call(&state.agent_socket, Request::AgentInfo).await {
        Ok(RpcResponse::AgentInfo(i)) => Some(i),
        Ok(RpcResponse::Error(e)) => {
            return (None, vec![], Some(format!("agent: {e}")), None);
        }
        Ok(_) => return (None, vec![], Some("unexpected agent response".into()), None),
        Err(e) => return (None, vec![], Some(format!("rpc: {e}")), None),
    };
    // Recent hostings — fan-out across master + every enrolled
    // worker so a hosting created on `s4` shows up on the master's
    // dashboard. Previously only master-local was probed which
    // matched what /hostings did pre-fanout, but now the operator
    // expects parity. RECENT_ROWS of them, with "View all →" on
    // the card linking to /hostings for the full table.
    let (recent, node_auth_warning) = fetch_recent_multi_node(state).await;
    (info, recent, None, node_auth_warning)
}

/// Newest websites shown on the dashboard; "View all" links to /hostings.
const RECENT_ROWS: usize = 10;

async fn fetch_recent_multi_node(state: &SharedState) -> (Vec<HostingSummary>, Option<String>) {
    // Master's own hostings — tag with the LOCAL sentinel so the
    // dashboard's node-chip rendering keeps working.
    let mut all: Vec<HostingSummary> =
        match hyperion_rpc_client::call(&state.agent_socket, Request::HostingList).await {
            Ok(RpcResponse::HostingList(mut v)) => {
                for r in &mut v {
                    r.node_id = Some(crate::dispatcher::LOCAL_NODE_SENTINEL.to_string());
                }
                v
            }
            _ => Vec::new(),
        };
    // Each enrolled remote node, best-effort.
    let nodes: Vec<hyperion_types::NodeSummary> = match crate::dispatcher::cached_nodes(state)
        .await
        .map(hyperion_rpc::codec::Response::NodesList)
    {
        Ok(RpcResponse::NodesList(v)) => v,
        _ => Vec::new(),
    };
    // Concurrent fan-out (see dispatcher::fan_out): the landing page must not
    // block on the slowest worker.
    let (answered, failed) =
        crate::dispatcher::fan_out_reporting(state, nodes, Request::HostingList).await;
    for (n, resp) in answered {
        if let RpcResponse::HostingList(mut remote) = resp {
            for r in &mut remote {
                r.node_id = Some(n.node_id.clone());
            }
            all.extend(remote);
        }
    }
    all.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    (
        all.into_iter().take(RECENT_ROWS).collect(),
        crate::handlers::node_auth_warning(&failed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_counts_problems_in_plain_words() {
        assert_eq!(verdict(0), "Everything is running.");
        assert_eq!(verdict(1), "1 thing needs you.");
        assert_eq!(verdict(4), "4 things need you.");
    }

    #[test]
    fn attention_counts_problems_and_not_notices() {
        let row = |severity: &str| NodeAlert {
            kind: "x".into(),
            severity: severity.into(),
            title: String::new(),
            message: String::new(),
            hosting: None,
            node: None,
            link: None,
        };
        let calm = ServicesHealth::default();
        assert_eq!(attention_count(&calm, &[]), 0);
        // A notice is not a problem.
        assert_eq!(attention_count(&calm, &[row("info")]), 0);
        assert_eq!(
            attention_count(&calm, &[row("error"), row("warn"), row("info")]),
            2
        );
        // Three services down are one row, fixed on one page.
        let down = ServicesHealth {
            critical_down: 2,
            warn_down: 1,
            ..ServicesHealth::default()
        };
        assert_eq!(attention_count(&down, &[row("warn")]), 2);
    }

    fn node(node_id: &str, label: &str) -> hyperion_types::NodeSummary {
        hyperion_types::NodeSummary {
            node_id: node_id.to_string(),
            label: label.to_string(),
            master_url: None,
            agent_version: String::new(),
            public_ip: None,
            enrolled_at: 0,
            last_seen_at: 0,
            is_drained: false,
            drain_reason: String::new(),
            tls_spki_pin: None,
            resp_pubkey: None,
            rpc_port: None,
            external_ip: None,
        }
    }

    fn alert(kind: &str, severity: &str, hosting: Option<&str>) -> DashboardAlert {
        DashboardAlert {
            title: String::new(),
            kind: kind.into(),
            severity: severity.into(),
            message: format!("{kind} happened"),
            hosting: hosting.map(Into::into),
        }
    }

    /// The worker's broken site and full disk used to be invisible: only the
    /// master's agent was asked. Every row says which node raised it, and a
    /// node that did not answer is itself on the list.
    #[test]
    fn worker_alerts_join_the_list_labelled_and_a_silent_node_is_listed() {
        use crate::dispatcher::DispatchError;
        let local = vec![alert("backup_stale", "warn", Some("a.cz"))];
        let answered = vec![(
            node("n-5", "s5"),
            vec![
                alert("hosting_failed", "error", Some("w.cz")),
                alert("disk_critical", "error", None),
            ],
        )];
        let failed = vec![(
            node("n-6", "s6"),
            DispatchError::NodeUnreachable {
                node_id: "n-6".into(),
                kind: "TCP connect refused".into(),
            },
        )];
        let got = merge_alerts(local, answered, &failed);
        // Errors first, master row kept.
        assert_eq!(got[0].severity, "error");
        assert!(got
            .iter()
            .any(|a| a.node.is_none() && a.kind == "backup_stale"));
        let failed_site = got.iter().find(|a| a.kind == "hosting_failed").unwrap();
        assert_eq!(failed_site.node.as_deref(), Some("s5"));
        assert_eq!(failed_site.hosting.as_deref(), Some("w.cz"));
        let disk = got.iter().find(|a| a.kind == "disk_critical").unwrap();
        assert_eq!(disk.node.as_deref(), Some("s5"));
        let silent = got.iter().find(|a| a.kind == "node_unreachable").unwrap();
        assert_eq!(silent.node.as_deref(), Some("s6"));
        assert!(
            silent.message.contains("TCP connect refused"),
            "{}",
            silent.message
        );
    }

    /// A forged answer has its own banner; listing it here as "did not
    /// answer" would dress a security event up as downtime.
    #[test]
    fn an_unauthenticated_node_is_left_to_the_banner() {
        use crate::dispatcher::DispatchError;
        let failed = vec![(
            node("n-6", "s6"),
            DispatchError::ResponseAuthFailed {
                node_id: "n-6".into(),
                reason: "bad signature".into(),
            },
        )];
        assert!(merge_alerts(vec![], vec![], &failed).is_empty());
    }

    /// A row keeps the plain title its server sent. A server from before
    /// titles sends none: the row still parses and leads with its own text.
    #[test]
    fn a_rows_plain_title_travels_with_it_and_an_older_server_has_none() {
        let mut titled = alert("cert_expiring", "warn", Some("a.cz"));
        titled.title = "The certificate runs out in 5 days".into();
        let old: DashboardAlert = serde_json::from_str(
            r#"{"kind":"disk_warn","severity":"warn","message":"Disk / is 81% full","hosting":null}"#,
        )
        .expect("an older server's row");
        assert_eq!(old.title, "");
        let got = merge_alerts(vec![titled], vec![(node("n-5", "s5"), vec![old])], &[]);
        let cert = got.iter().find(|a| a.kind == "cert_expiring").unwrap();
        assert_eq!(cert.title, "The certificate runs out in 5 days");
        assert_eq!(cert.message, "cert_expiring happened");
        let disk = got.iter().find(|a| a.kind == "disk_warn").unwrap();
        assert!(disk.title.is_empty());
        assert_eq!(disk.message, "Disk / is 81% full");
    }

    #[test]
    fn alerts_sort_errors_first() {
        let mut v = vec!["info", "warn", "error", "warn"];
        v.sort_by_key(|s| severity_rank(s));
        assert_eq!(v, ["error", "warn", "warn", "info"]);
    }
}
