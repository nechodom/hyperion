//! `/stats` — cluster, per-node, and overall stats page.

use crate::auth::AuthCtx;
use crate::error::AppError;
use crate::state::SharedState;
use askama::Template;
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Response};
use hyperion_rpc::codec::{Request, Response as RpcResponse};
use hyperion_state::capabilities::Capability;
use hyperion_types::{ClusterStats, NodeMetricsHistory, NodeStats};
use serde::Deserialize;

/// Inline-SVG sparkline derived from a metric series. The template
/// pastes `path_d` directly into an SVG `<path d="...">` element AND
/// exposes `points_json` on the SVG as `data-points` so the
/// interactive-chart JS in base.html can render hover tooltips.
#[derive(Debug, Clone)]
pub struct Sparkline {
    /// SVG path data — single polyline from (0,h) → (w,h) baseline.
    pub path_d: String,
    /// Path for the area fill below the line (closed polygon).
    pub area_d: String,
    /// Latest sample value, formatted for display ("1.42", "73%", etc.)
    pub latest_label: String,
    /// Peak value seen in the window ("1.8 max").
    pub peak_label: String,
    /// Average value across the window.
    pub avg_label: String,
    /// "load" | "mem" | "bw" | "reqs" — drives the colour class in CSS.
    pub kind: &'static str,
    /// Whether we had enough data for a meaningful chart (≥2 samples).
    pub has_data: bool,
    /// JSON-serialized list of `{x, y, v, t}` for every sample, in
    /// viewBox coordinates. JS uses this to locate the nearest point
    /// on mousemove and pop a tooltip. `v` is the formatted value
    /// label, `t` is the formatted time label. Empty when has_data
    /// is false; the JS no-ops in that case.
    pub points_json: String,
}

/// One line of the per-site breakdown table.
///
/// [`hyperion_types::HostingUsageRange`] carries no `node_id` — attribution
/// comes from *which node answered* — so the node's display label is
/// stapled on here as the rows are collected.
#[derive(Debug, Clone)]
pub struct SiteRow {
    pub hosting_id: String,
    pub domain: String,
    /// Display label of the node this site lives on. Only rendered in
    /// the cluster view; in a single-node view the column is dropped.
    pub node_label: String,
    /// Share of the site's own node × 100: the last minute when live, the
    /// average otherwise. `None` = not measured, which is not idle.
    pub cpu_pct_x100: Option<i64>,
    /// Highest one-minute average in the range. `None` when live.
    pub cpu_peak_x100: Option<i64>,
    /// Cores on the site's node, 0 when unknown.
    pub cpu_cores: i64,
    /// RAM now when live, otherwise the peak in the range.
    pub mem_bytes: i64,
    pub mem_avg_bytes: i64,
    pub disk_bytes: i64,
    /// `bw_in + bw_out` over the range — what the Traffic column sorts on.
    pub bw_bytes: i64,
    pub bw_in_bytes: i64,
    pub bw_out_bytes: i64,
    pub requests: i64,
    pub first_at: i64,
    pub last_at: i64,
    /// False when the sampler has not written anything for this site yet.
    /// The row still renders — "not measured yet" is not an error, and
    /// dropping the row would make a fresh site look missing.
    pub has_samples: bool,
    /// Sites on this system user, this one included. CPU and memory can only
    /// be measured per user, so each of them shows the user's whole figure.
    pub shared_user_sites: i64,
    /// Answered by a node too old for usage over time: only disk and RAM mean
    /// anything on this row.
    pub legacy: bool,
    /// Width % of the share bar drawn in the ACTIVE sort column, relative
    /// to the heaviest row. 0 when that column is all zeros (or when
    /// sorting by domain, where a bar would mean nothing).
    pub bar_pct: i64,
}

impl SiteRow {
    /// Why this row's figures may be old, or `""`. A site the sampler keeps
    /// skipping must not read as a quiet site.
    pub fn stale_note(&self) -> String {
        if self.legacy || !self.has_samples {
            return String::new();
        }
        if self.last_at == 0 {
            return "no sample in this period".into();
        }
        if hyperion_types::now_secs() - self.last_at > 15 * 60 {
            return format!("last sampled {}", fmt_ago(&self.last_at));
        }
        String::new()
    }

    /// The tooltip on a CPU cell: the share read as cores.
    pub fn cpu_hint(&self, pct_x100: &i64) -> String {
        if self.cpu_cores <= 0 {
            return "Share of everything this site's server can do".into();
        }
        format!(
            "About {} of this server's {} cores",
            fmt_cores(&(pct_x100 * self.cpu_cores / 100)),
            self.cpu_cores
        )
    }
}

/// One choice in the per-site table's range picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageRange {
    pub key: &'static str,
    pub label: &'static str,
    /// 0 = live.
    pub secs: i64,
}

impl UsageRange {
    pub fn is_live(&self) -> bool {
        self.secs == 0
    }
    /// What the Traffic and Requests columns cover.
    pub fn traffic_label(&self) -> &'static str {
        if self.is_live() {
            "5 min"
        } else {
            self.label
        }
    }
}

pub const USAGE_RANGES: [UsageRange; 6] = [
    UsageRange {
        key: "live",
        label: "Live",
        secs: 0,
    },
    UsageRange {
        key: "30m",
        label: "30 min",
        secs: 30 * 60,
    },
    UsageRange {
        key: "6h",
        label: "6 h",
        secs: 6 * 3600,
    },
    UsageRange {
        key: "12h",
        label: "12 h",
        secs: 12 * 3600,
    },
    UsageRange {
        key: "24h",
        label: "24 h",
        secs: 24 * 3600,
    },
    UsageRange {
        key: "2d",
        label: "2 days",
        secs: 48 * 3600,
    },
];

/// Map `?range=` onto a choice. Anything unrecognised is live.
pub fn normalize_usage_range(s: &str) -> UsageRange {
    USAGE_RANGES
        .iter()
        .find(|r| r.key == s)
        .copied()
        .unwrap_or(USAGE_RANGES[0])
}

/// One stretch of the "Where the CPU goes" bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuSplitPart {
    pub label: &'static str,
    pub hint: &'static str,
    /// Fill colour class. Empty for idle, which shows as the bar's track.
    pub viz: &'static str,
    pub pct_x100: i64,
}

/// The bar's stretches in a fixed order, so a colour always means the same
/// thing. That order keeps magenta and aqua apart: side by side they are nearly
/// indistinguishable for deuteranopes.
pub fn cpu_split_parts(b: &hyperion_types::CpuBreakdown) -> Vec<CpuSplitPart> {
    let busy = b.sites_x100 + b.database_x100 + b.web_x100 + b.panel_x100 + b.other_x100;
    vec![
        CpuSplitPart {
            label: "Sites",
            hint: "PHP and cron of every site: the total of the table below",
            viz: "viz-blue",
            pct_x100: b.sites_x100,
        },
        CpuSplitPart {
            label: "Database",
            hint: "MariaDB and Redis. Shared by all sites, so not part of any site's figure",
            viz: "viz-magenta",
            pct_x100: b.database_x100,
        },
        CpuSplitPart {
            label: "Web server",
            hint: "nginx and the PHP-FPM master process",
            viz: "viz-violet",
            pct_x100: b.web_x100,
        },
        CpuSplitPart {
            label: "Panel",
            hint: "Hyperion itself",
            viz: "viz-aqua",
            pct_x100: b.panel_x100,
        },
        CpuSplitPart {
            label: "Other",
            hint: "The operating system and everything else, backups included",
            viz: "viz-other",
            pct_x100: b.other_x100,
        },
        CpuSplitPart {
            label: "Idle",
            hint: "Not used",
            viz: "",
            pct_x100: (10_000 - busy).max(0),
        },
    ]
}

#[derive(Template)]
#[template(path = "stats.html")]
struct StatsTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    cluster: Option<ClusterStats>,
    /// Σ of every node's local backup archives, and how many. Kept out of
    /// ClusterStats because it is a property of the BOX, not of the sites
    /// it hosts — the two disk figures above deliberately exclude it.
    backup_bytes_total: i64,
    backup_count_total: i64,
    /// Per-hosting backup footprint across every node that answered — on this
    /// node's disk vs recorded off-site. Biggest local footprint first. Drives
    /// the "Backups by site" review that answers "where are my backups?".
    backup_storage: Vec<BackupSiteRow>,
    /// May this user delete untracked backup files (the row's button)?
    can_clean_backups: bool,
    csrf_token: String,
    /// Outcome of a cleanup, echoed from the redirect.
    flash: String,
    flash_error: String,
    /// Σ of `backup_storage` off-site bytes — the header total for the review.
    backup_offsite_bytes_total: i64,
    /// The node selected via `?node=<id>`; defaults to the first node
    /// when the cluster has any. None means "no nodes yet".
    selected_node: Option<NodeStats>,
    /// Inline sparkline data for the selected node.
    spark_load: Sparkline,
    spark_mem: Sparkline,
    spark_bw: Sparkline,
    spark_reqs: Sparkline,
    /// Realtime network throughput — rx and tx on one shared-scale chart,
    /// distinct from `spark_bw` which is the cumulative 24 h bandwidth-out
    /// counter.
    spark_net: DualSparkline,
    /// Live rx/tx rate of the selected node, read from /proc on each refresh —
    /// the realtime headline the sparklines trend toward.
    net_in_now: i64,
    net_out_now: i64,
    /// Sample window size used for sparklines (oldest..=newest).
    samples_in_window: usize,
    /// How many minutes the sparkline window covers, for the legend.
    window_minutes: i64,
    error: Option<String>,
    /// All enrolled remote nodes — drives the "View on node:"
    /// switcher in the page header. Empty on single-node setups.
    all_nodes: Vec<hyperion_types::NodeSummary>,
    /// Echoes `query.node` so the switcher highlights the
    /// currently-displayed node.
    current_node: String,
    /// Human-friendly label of the displayed node ("master" / node label).
    current_label: String,
    /// Set when a node's response failed authentication and its stats were
    /// therefore discarded — the cluster totals below UNDERCOUNT.
    node_auth_warning: Option<String>,
    /// Per-site breakdown — "which site is eating the box?". Already
    /// sorted heaviest-first by `sort`.
    sites: Vec<SiteRow>,
    /// Canonical sort key echoed back so the column headers can mark the
    /// active one. One of disk|cpu|peak|ram|traffic|requests|domain.
    sort: &'static str,
    /// The range picker's choice, and every choice it offers.
    range: UsageRange,
    ranges: &'static [UsageRange],
    /// Oldest sample behind the table when the history does not reach back as
    /// far as the range asks, else 0.
    history_since: i64,
    /// Newest sample behind the table, for the freshness note. 0 when none.
    newest_sample: i64,
    /// True once any row spans more than one node, where percentages of
    /// different-sized boxes cannot be added.
    sites_multi_node: bool,
    /// The selected node's CPU, split by what is using it.
    cpu_split: Vec<CpuSplitPart>,
    spark_cpu: Sparkline,
    /// True in the cluster view only — the Node column is dead weight
    /// when every row belongs to the same node.
    show_node_col: bool,
    /// Column totals, so each cell can show its share via `fmt_percent`
    /// and the table can foot with a Σ row. CPU is already formatted: it is a
    /// percentage on one node and a core count across several.
    sites_total_cpu: String,
    sites_total_mem: i64,
    sites_total_disk: i64,
    sites_total_bw: i64,
    sites_total_reqs: i64,
    /// Every node in view, with its state tones — the Nodes table (cluster
    /// view, more than one node) and the verdict line read these.
    node_views: Vec<NodeView>,
    /// `node_views` entry for `selected_node`, for the health cells' tones.
    selected_view: Option<NodeView>,
    verdict: Verdict,
    /// True when the history charts describe the same thing as the totals
    /// next to them. In the multi-node cluster view the history is the
    /// master's alone, so a chart beside a cluster-wide total would mislead
    /// — the Sites charts are dropped there instead of explained away.
    history_matches_totals: bool,
}

/// One "Backups by site" row and the node it was read from — the untracked
/// cleanup must go to THAT node, the one whose disk holds the files.
pub struct BackupSiteRow {
    pub node_id: String,
    pub r: hyperion_types::BackupStorageRow,
}

#[derive(Deserialize, Default)]
pub struct StatsQuery {
    #[serde(default)]
    node: String,
    #[serde(default)]
    flash: String,
    #[serde(default)]
    flash_error: String,
    /// Per-site table sort column. Server-side on purpose: the table
    /// lives inside the 30 s live-refresh region, and client-side sorting
    /// would be undone by every swap.
    #[serde(default)]
    sort: String,
    /// Per-site table range: live|30m|6h|12h|24h|2d.
    #[serde(default)]
    range: String,
}

pub async fn get_stats(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Query(query): Query<StatsQuery>,
) -> Result<Response, AppError> {
    // Cluster/node-aggregate stats expose every tenant's resource usage, so
    // gate on MonitoringView + all-hostings scope (admin-equivalent). Tenant
    // roles see their own usage on each hosting's detail page instead.
    if !(ctx.can(Capability::MonitoringView) && ctx.scope_all()) {
        return Ok(axum::response::Redirect::to("/").into_response());
    }
    // View mode:
    //   - empty / "cluster" → AGGREGATE across master + all enrolled nodes
    //   - "local"           → master local only
    //   - "<node_id>"       → single-node view via signed RPC
    //
    // The cluster default makes /stats with no params show the
    // multi-node overview, which is what most operators want first.
    // To see just the master's view they pick "master only".
    let is_cluster_view = query.node.is_empty() || query.node == "cluster";
    let target_owned = query.node.clone();
    let target = if is_cluster_view || target_owned == crate::dispatcher::LOCAL_NODE_SENTINEL {
        None
    } else {
        Some(target_owned.as_str())
    };

    // Always fetch the list of enrolled nodes from the master.
    let all_nodes = match crate::dispatcher::cached_nodes(&state)
        .await
        .map(hyperion_rpc::codec::Response::NodesList)
    {
        Ok(RpcResponse::NodesList(v)) => v,
        _ => Vec::new(),
    };

    // Cluster aggregate: fetch ClusterStats from master + every
    // enrolled node in parallel, sum the totals, concatenate the
    // nodes arrays. Single-node mode just hits one agent.
    let (cluster, mut error, node_auth_warning) = if is_cluster_view {
        let agg = aggregate_cluster_stats(&state, &all_nodes).await;
        match agg {
            Ok((c, warning)) => (Some(c), None, warning),
            Err(e) => (None, Some(e), None),
        }
    } else {
        let cluster_res =
            crate::dispatcher::dispatch_to_node(&state, target, Request::ClusterStats).await;
        match cluster_res {
            Ok(RpcResponse::ClusterStats(mut c)) => {
                // The agent fills NodeStats.node_id with its own hostname.
                // Rewrite it to the dispatch target (LOCAL sentinel for
                // master, else the enrolled id) — mirrors
                // aggregate_cluster_stats. Without this the node-switcher
                // tabs link to ?node=<hostname>, which 400s with "node
                // <hostname> is not enrolled", and selected_node (compared
                // against query.node = "local"/enrolled id) never matches,
                // so the master view loses its load/memory cards.
                let id = target
                    .unwrap_or(crate::dispatcher::LOCAL_NODE_SENTINEL)
                    .to_string();
                for n in &mut c.nodes {
                    n.node_id = id.clone();
                }
                (Some(c), None, None)
            }
            Ok(RpcResponse::Error(e)) => (None, Some(e.to_string()), None),
            Ok(_) => (None, Some("unexpected agent response".into()), None),
            // Single-node view: DispatchError's own Display already spells
            // out "response failed authentication", and it lands in the
            // page's error banner, so there is nothing to add here.
            Err(e) => (None, Some(e.to_string()), None),
        }
    };

    let current_label = if is_cluster_view {
        "cluster (all servers)".to_string()
    } else {
        label_for_node(&query.node, &all_nodes)
    };

    // History (sparklines) is per-node: in cluster mode we pull
    // master's history as a representative — sparklines for "the
    // cluster" don't have a single agent-level meaning. Operators
    // who want a node-specific history switch the dropdown.
    let history_target = if is_cluster_view { None } else { target };
    let range = normalize_usage_range(&query.range);
    // The per-site breakdown is its own fan-out round. Run it CONCURRENTLY
    // with the history fetch — serialising a third cluster-wide round trip
    // would add a whole RPC latency to every /stats load on a multi-node
    // setup, and the two answers don't depend on each other.
    let (history_res, net_history_res, (mut sites, sites_auth_warning)) = tokio::join!(
        crate::dispatcher::dispatch_to_node(
            &state,
            history_target,
            Request::NodeMetricsHistory { limit: 48 },
        ),
        // The realtime net ring — seconds-scale samples, its own fetch so the
        // network sparkline has fine resolution independent of the 5-min
        // metrics history. limit 240 ≈ the last hour at a 15s cadence.
        crate::dispatcher::dispatch_to_node(
            &state,
            history_target,
            Request::NetHistory { limit: 240 }
        ),
        collect_site_rows(
            &state,
            target,
            is_cluster_view,
            &all_nodes,
            &current_label,
            range.secs,
        ),
    );

    // A node whose sites were discarded for a bad signature must be
    // reported even if the ClusterStats round happened to authenticate.
    let node_auth_warning = node_auth_warning.or(sites_auth_warning);

    let sort = normalize_site_sort(&query.sort);
    sort_site_rows(&mut sites, sort);
    let sites_multi_node = sites.iter().any(|r| r.node_label != sites[0].node_label);
    let sites_total_cpu = fmt_sites_total_cpu(&sites);
    // CPU and memory belong to the system user, so a user behind several rows
    // counts once.
    let sites_total_mem = sites
        .iter()
        .map(|r| r.mem_bytes / r.shared_user_sites.max(1))
        .sum();
    let sites_total_disk = sites.iter().map(|r| r.disk_bytes).sum();
    let sites_total_bw = sites.iter().map(|r| r.bw_bytes).sum();
    let sites_total_reqs = sites.iter().map(|r| r.requests).sum();
    let newest_sample = sites.iter().map(|r| r.last_at).max().unwrap_or(0);
    let history_since = history_since(&sites, range, hyperion_types::now_secs());

    let history: NodeMetricsHistory = match history_res {
        Ok(RpcResponse::NodeMetricsHistory(h)) => h,
        Ok(RpcResponse::Error(e)) => {
            if error.is_none() {
                error = Some(format!("history: {e}"));
            }
            NodeMetricsHistory::default()
        }
        _ => NodeMetricsHistory::default(),
    };
    // Best-effort: an old node without the net ring, or a fetch error, just
    // leaves the realtime sparkline empty ("needs samples") rather than
    // failing the page.
    let net_history: hyperion_types::NetHistory = match net_history_res {
        Ok(RpcResponse::NetHistory(h)) => h,
        _ => hyperion_types::NetHistory::default(),
    };

    let selected_node = cluster.as_ref().and_then(|c| {
        if !query.node.is_empty() {
            c.nodes.iter().find(|n| n.node_id == query.node).cloned()
        } else {
            c.nodes.first().cloned()
        }
    });

    let gauges = gauge_points(&history, &net_history);
    let samples_in_window = gauges.len();
    let window_minutes = if samples_in_window >= 2 {
        let first = gauges.first().map(|g| g.at).unwrap_or(0);
        let last = gauges.last().map(|g| g.at).unwrap_or(0);
        ((last - first) / 60).max(0)
    } else {
        0
    };

    let spark_cpu = build_sparkline(gauges.iter().map(|g| (g.at, g.cpu_pct)), "cpu", |v| {
        format!("{v:.1}%")
    });
    let cpu_split = selected_node
        .as_ref()
        .and_then(|n| n.cpu_breakdown.as_ref())
        .map(cpu_split_parts)
        .unwrap_or_default();
    let spark_load = build_sparkline(gauges.iter().map(|g| (g.at, g.load)), "load", |v| {
        format!("{v:.2}")
    });
    let spark_mem = build_sparkline(gauges.iter().map(|g| (g.at, g.mem_pct)), "mem", |v| {
        format!("{:.0}%", v)
    });
    let spark_bw = build_sparkline(
        history
            .samples
            .iter()
            .map(|s| (s.at, s.total_bw_out_24h as f64)),
        "bw",
        |v| fmt_bytes(&(v as i64)),
    );
    let spark_reqs = build_sparkline(
        history
            .samples
            .iter()
            .map(|s| (s.at, s.total_requests_24h as f64)),
        "reqs",
        |v| format!("{}", v as i64),
    );
    // Realtime rx/tx from the dedicated seconds-scale ring, drawn as ONE chart
    // with a shared y-scale so in and out cross where they actually cross.
    let net_in_pts: Vec<(i64, f64)> = net_history
        .samples
        .iter()
        .map(|s| (s.at, s.rx_bps as f64))
        .collect();
    let net_out_pts: Vec<(i64, f64)> = net_history
        .samples
        .iter()
        .map(|s| (s.at, s.tx_bps as f64))
        .collect();
    let spark_net = build_dual_sparkline(&net_in_pts, &net_out_pts, |v| fmt_rate(&(v as i64)));
    // Live headline rate: the selected node's just-read /proc value, or the
    // cluster sum when no single node is selected.
    let (net_in_now, net_out_now) = match selected_node.as_ref() {
        Some(n) => (n.net_rx_bps, n.net_tx_bps),
        None => cluster
            .as_ref()
            .map(|c| {
                (
                    c.nodes.iter().map(|n| n.net_rx_bps).sum(),
                    c.nodes.iter().map(|n| n.net_tx_bps).sum(),
                )
            })
            .unwrap_or((0, 0)),
    };

    let node_views: Vec<NodeView> = cluster
        .as_ref()
        .map(|c| c.nodes.iter().map(NodeView::from_stats).collect())
        .unwrap_or_default();
    let selected_view = selected_node.as_ref().map(NodeView::from_stats);
    let verdict = build_verdict(&node_views);
    let history_matches_totals = !is_cluster_view || node_views.len() <= 1;

    let tpl = StatsTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "stats",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        // Sum across whatever nodes answered — an unreachable node
        // contributes 0 rather than making the whole figure unavailable.
        backup_bytes_total: cluster
            .as_ref()
            .map(|c| c.nodes.iter().map(|n| n.backup_bytes).sum())
            .unwrap_or(0),
        backup_count_total: cluster
            .as_ref()
            .map(|c| c.nodes.iter().map(|n| n.backup_count).sum())
            .unwrap_or(0),
        backup_storage: {
            // Concatenate every answering node's per-hosting rows, then re-sort
            // across nodes so the biggest LOCAL footprint leads regardless of
            // which node it is on.
            let mut v: Vec<BackupSiteRow> = cluster
                .as_ref()
                .map(|c| {
                    c.nodes
                        .iter()
                        .flat_map(|n| {
                            n.backup_storage.iter().map(|r| BackupSiteRow {
                                node_id: n.node_id.clone(),
                                r: r.clone(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            v.sort_by(|a, b| {
                (b.r.local_bytes + b.r.untracked_bytes)
                    .cmp(&(a.r.local_bytes + a.r.untracked_bytes))
                    .then(b.r.offsite_bytes.cmp(&a.r.offsite_bytes))
            });
            v
        },
        can_clean_backups: can_clean_backups(&ctx),
        csrf_token: super::session_csrf_token(&state, &ctx),
        flash: query.flash.clone(),
        flash_error: query.flash_error.clone(),
        backup_offsite_bytes_total: cluster
            .as_ref()
            .map(|c| {
                c.nodes
                    .iter()
                    .flat_map(|n| n.backup_storage.iter())
                    .map(|r| r.offsite_bytes)
                    .sum()
            })
            .unwrap_or(0),
        cluster,
        selected_node,
        spark_cpu,
        cpu_split,
        spark_load,
        spark_mem,
        spark_bw,
        spark_reqs,
        spark_net,
        net_in_now,
        net_out_now,
        samples_in_window,
        window_minutes,
        error,
        all_nodes,
        current_node: query.node.clone(),
        current_label,
        node_auth_warning,
        sites,
        sort,
        range,
        ranges: &USAGE_RANGES,
        history_since,
        newest_sample,
        sites_multi_node,
        show_node_col: is_cluster_view,
        sites_total_cpu,
        sites_total_mem,
        sites_total_disk,
        sites_total_bw,
        sites_total_reqs,
        node_views,
        selected_view,
        verdict,
        history_matches_totals,
    };
    Ok(Html(tpl.render()?).into_response())
}

/// Collect the per-site breakdown for the current view.
///
/// Mirrors the node switcher exactly: a specific node gets exactly that
/// node's sites, the cluster view fans out over master + every enrolled
/// node. Returns the rows plus the banner text for any node whose
/// response failed AUTHENTICATION — those sites are missing from the
/// table, and a short table must never read as "the sites are gone".
async fn collect_site_rows(
    state: &SharedState,
    target: Option<&str>,
    is_cluster_view: bool,
    all_nodes: &[hyperion_types::NodeSummary],
    single_node_label: &str,
    window_secs: i64,
) -> (Vec<SiteRow>, Option<String>) {
    let mut rows: Vec<SiteRow> = Vec::new();
    let request = Request::HostingUsageRange { window_secs };
    if !is_cluster_view {
        // Single node: one dispatch. A failure here is already spelled out
        // by the ClusterStats round's error banner, so stay quiet.
        match crate::dispatcher::dispatch_to_node(state, target, request).await {
            Ok(RpcResponse::HostingUsageRange(v)) => {
                push_site_rows(&mut rows, v, single_node_label)
            }
            Ok(_) | Err(crate::dispatcher::DispatchError::Remote(_)) => {
                push_legacy_rows(&mut rows, state, target, single_node_label).await
            }
            Err(_) => {}
        }
        return (rows, None);
    }

    // Master first, then every enrolled node through the shared fan-out.
    // Just "master" — this label sits in a per-row tag in a table that is
    // already tight on width; the long form belongs in the node switcher and
    // the node detail card, not on every line.
    match crate::dispatcher::dispatch_to_node(state, None, request.clone()).await {
        Ok(RpcResponse::HostingUsageRange(v)) => push_site_rows(&mut rows, v, "master"),
        // The master answers through its own socket, which during an update
        // can briefly be an older agent.
        Ok(_) | Err(crate::dispatcher::DispatchError::Remote(_)) => {
            push_legacy_rows(&mut rows, state, None, "master").await
        }
        Err(_) => {}
    }
    let label_of = |n: &hyperion_types::NodeSummary| {
        if n.label.is_empty() {
            n.node_id.clone()
        } else {
            n.label.clone()
        }
    };
    let (answered, failed) =
        crate::dispatcher::fan_out_reporting(state, all_nodes.to_vec(), request).await;
    for (n, resp) in answered {
        if let RpcResponse::HostingUsageRange(v) = resp {
            push_site_rows(&mut rows, v, &label_of(&n));
        } else {
            push_legacy_rows(&mut rows, state, Some(&n.node_id), &label_of(&n)).await;
        }
    }
    for (n, e) in &failed {
        // An older agent can't decode the request and answers 400.
        if matches!(e, crate::dispatcher::DispatchError::Remote(_)) {
            push_legacy_rows(&mut rows, state, Some(&n.node_id), &label_of(n)).await;
        }
    }
    (rows, crate::handlers::node_auth_warning(&failed))
}

/// Convert one node's batch into table rows, stamping the node label the
/// answer arrived from.
fn push_site_rows(
    out: &mut Vec<SiteRow>,
    stats: Vec<hyperion_types::HostingUsageRange>,
    node: &str,
) {
    out.extend(stats.into_iter().map(|s| SiteRow {
        hosting_id: s.hosting_id.0,
        domain: s.domain,
        node_label: node.to_string(),
        cpu_pct_x100: s.cpu_pct_x100,
        cpu_peak_x100: s.cpu_peak_x100,
        cpu_cores: s.cpu_cores,
        mem_bytes: s.mem_peak_bytes,
        mem_avg_bytes: s.mem_avg_bytes,
        disk_bytes: s.disk_bytes,
        bw_bytes: s.bw_in_bytes.saturating_add(s.bw_out_bytes),
        bw_in_bytes: s.bw_in_bytes,
        bw_out_bytes: s.bw_out_bytes,
        requests: s.requests,
        first_at: s.first_at,
        last_at: s.last_at,
        has_samples: s.has_samples,
        shared_user_sites: s.shared_user_sites.max(1),
        legacy: false,
        bar_pct: 0,
    }));
}

/// A node too old for `HostingUsageRange` still has rows to show: asked the old
/// way, with its CPU left blank because that figure is the 200 ms snapshot this
/// page no longer trusts, and its traffic left blank because it covers 24 h
/// whatever the range says.
async fn push_legacy_rows(
    out: &mut Vec<SiteRow>,
    state: &SharedState,
    target: Option<&str>,
    node: &str,
) {
    if let Ok(RpcResponse::HostingStatsAll(v)) =
        crate::dispatcher::dispatch_to_node(state, target, Request::HostingStatsAll).await
    {
        out.extend(v.into_iter().map(|s| legacy_row(s, node)));
    }
}

fn legacy_row(s: hyperion_types::HostingStats, node: &str) -> SiteRow {
    SiteRow {
        hosting_id: s.hosting_id.0,
        domain: s.domain,
        node_label: node.to_string(),
        cpu_pct_x100: None,
        cpu_peak_x100: None,
        cpu_cores: 0,
        mem_bytes: s.mem_rss_bytes,
        mem_avg_bytes: s.mem_rss_bytes,
        disk_bytes: s.disk_bytes,
        bw_bytes: 0,
        bw_in_bytes: 0,
        bw_out_bytes: 0,
        requests: 0,
        first_at: 0,
        last_at: 0,
        has_samples: s.last_request_at.is_some(),
        shared_user_sites: 1,
        legacy: true,
        bar_pct: 0,
    }
}

/// The CPU column's footer. On one node the shares add up to a share of that
/// node. Across nodes they do not — 50% of a 2-core box and 50% of a 32-core
/// box are not 100% of anything — so the total is in cores. A system user
/// behind several rows counts once.
pub fn fmt_sites_total_cpu(rows: &[SiteRow]) -> String {
    if rows.iter().all(|r| r.cpu_pct_x100.is_none()) {
        return "—".into();
    }
    let pct = |r: &SiteRow| r.cpu_pct_x100.unwrap_or(0) / r.shared_user_sites.max(1);
    let multi_node = rows.iter().any(|r| r.node_label != rows[0].node_label);
    if multi_node {
        let cores_x100: i64 = rows.iter().map(|r| pct(r) * r.cpu_cores / 100).sum();
        fmt_cores(&cores_x100)
    } else {
        fmt_cpu(&rows.iter().map(pct).sum())
    }
}

/// When the samples start, if that is later than the range asks for: for the
/// first two days after an update the "2 days" view has less to show, and the
/// page must say so rather than present it as two days. One tick of slack,
/// since the oldest sample can only ever be that close to the edge.
pub fn history_since(rows: &[SiteRow], range: UsageRange, now: i64) -> i64 {
    if range.is_live() {
        return 0;
    }
    let oldest = rows.iter().map(|r| r.first_at).filter(|t| *t > 0).min();
    match oldest {
        Some(t) if t > now - range.secs + 10 * 60 => t,
        _ => 0,
    }
}

/// Map `?sort=` onto a canonical column key. Anything unrecognised
/// (including the empty default) falls back to **disk**: it is the one
/// column populated for every site from the first `du` sweep, so the
/// default ordering is meaningful even before the CPU/RSS sampler has
/// ticked.
pub fn normalize_site_sort(s: &str) -> &'static str {
    match s {
        "cpu" => "cpu",
        "peak" => "peak",
        "ram" | "mem" => "ram",
        "traffic" | "bw" => "traffic",
        "requests" | "reqs" => "requests",
        "domain" | "site" => "domain",
        _ => "disk",
    }
}

/// The numeric value the given column sorts on. `domain` has none.
fn site_sort_key(r: &SiteRow, sort: &str) -> i64 {
    match sort {
        "cpu" => r.cpu_pct_x100.unwrap_or(0),
        "peak" => r.cpu_peak_x100.unwrap_or(0),
        "ram" => r.mem_bytes,
        "traffic" => r.bw_bytes,
        "requests" => r.requests,
        _ => r.disk_bytes,
    }
}

/// Sort heaviest-first on `sort` (A→Z for `domain`) and fill in `bar_pct`
/// for the active column, scaled against the heaviest row so the top site
/// reads as a full bar.
pub fn sort_site_rows(rows: &mut [SiteRow], sort: &str) {
    if sort == "domain" {
        rows.sort_by(|a, b| a.domain.cmp(&b.domain));
        for r in rows.iter_mut() {
            r.bar_pct = 0;
        }
        return;
    }
    // Domain is the tie-break so equal-usage rows (very common: a shelf of
    // idle sites all at 0 CPU) keep a stable, alphabetical order instead of
    // reshuffling on every 30 s live refresh.
    rows.sort_by(|a, b| {
        site_sort_key(b, sort)
            .cmp(&site_sort_key(a, sort))
            .then_with(|| a.domain.cmp(&b.domain))
    });
    let max = rows
        .iter()
        .map(|r| site_sort_key(r, sort))
        .max()
        .unwrap_or(0);
    for r in rows.iter_mut() {
        r.bar_pct = if max > 0 {
            (site_sort_key(r, sort).saturating_mul(100) / max).clamp(0, 100)
        } else {
            0
        };
    }
}

/// State tone for a percentage against two thresholds: `""` (fine),
/// `"warn"`, `"err"`. Drives the only colour on the page — the stats
/// page follows the panel rule that accent colour means state, never
/// decoration, so a calm node renders entirely in greys.
pub fn tone_for(pct: i64, warn_at: i64, err_at: i64) -> &'static str {
    if pct >= err_at {
        "err"
    } else if pct >= warn_at {
        "warn"
    } else {
        ""
    }
}

/// Integer percent `used / total`, 0 when the total is unknown.
fn pct_of(used: i64, total: i64) -> i64 {
    if total > 0 {
        (used.saturating_mul(100) / total).clamp(0, 100)
    } else {
        0
    }
}

/// One node, reduced to what the page colours and the verdict line read.
/// Thresholds live here, once, so the node table, the health cells and
/// the verdict can never disagree about whether something is hot.
#[derive(Debug, Clone)]
pub struct NodeView {
    pub node_id: String,
    pub label: String,
    pub online: bool,
    pub cpu_pct_x100: i64,
    pub cpu_tone: &'static str,
    pub mem_pct: i64,
    pub mem_tone: &'static str,
    pub disk_pct: i64,
    pub disk_tone: &'static str,
    pub swap_tone: &'static str,
    pub net_rx_bps: i64,
    pub net_tx_bps: i64,
    pub hostings_count: i64,
    pub agent_version: String,
    /// Plain-language problems, worst first: `(tone, text)`.
    pub issues: Vec<(&'static str, String)>,
}

impl NodeView {
    pub fn from_stats(n: &NodeStats) -> Self {
        let mem_pct = pct_of(n.mem_used_kib, n.mem_total_kib);
        let disk_pct = pct_of(n.total_disk_bytes, n.node_disk_total_bytes);
        let cpu_pct = n.cpu_pct_x100 / 100;
        let cpu_tone = tone_for(cpu_pct, 75, 90);
        let mem_tone = tone_for(mem_pct, 80, 90);
        let disk_tone = tone_for(disk_pct, 80, 90);
        // Swap in use is normal on a small box; a fifth of it in use is
        // where page-ins start to show up as slow requests.
        let swap_tone = if n.swap_total_kib > 0 && n.swap_used_kib * 100 > n.swap_total_kib * 20 {
            "warn"
        } else {
            ""
        };
        let mut issues: Vec<(&'static str, String)> = Vec::new();
        if !n.agent_online {
            issues.push(("err", "not answering".into()));
        } else {
            if !mem_tone.is_empty() {
                issues.push((mem_tone, format!("memory {mem_pct}% used")));
            }
            if !disk_tone.is_empty() {
                issues.push((disk_tone, format!("disk {disk_pct}% full")));
            }
            if !cpu_tone.is_empty() {
                issues.push((cpu_tone, format!("CPU {cpu_pct}% busy")));
            }
            if !swap_tone.is_empty() {
                issues.push((
                    swap_tone,
                    format!(
                        "swapping ({} in swap)",
                        fmt_bytes(&(n.swap_used_kib * 1024))
                    ),
                ));
            }
            if n.oom_kills_24h > 0 {
                issues.push((
                    "warn",
                    format!(
                        "{} out-of-memory kill{} in 24 h",
                        n.oom_kills_24h,
                        if n.oom_kills_24h == 1 { "" } else { "s" }
                    ),
                ));
            }
        }
        // Stable: errors before warnings, original order within each.
        issues.sort_by_key(|(t, _)| if *t == "err" { 0 } else { 1 });
        NodeView {
            node_id: n.node_id.clone(),
            label: n.label.clone(),
            online: n.agent_online,
            cpu_pct_x100: n.cpu_pct_x100,
            cpu_tone,
            mem_pct,
            mem_tone,
            disk_pct,
            disk_tone,
            swap_tone,
            net_rx_bps: n.net_rx_bps,
            net_tx_bps: n.net_tx_bps,
            hostings_count: n.hostings_count,
            agent_version: n.agent_version.clone(),
            issues,
        }
    }

    /// The worst tone among this node's issues, `""` when there are none.
    pub fn tone(&self) -> &'static str {
        self.issues.first().map(|(t, _)| *t).unwrap_or("")
    }
}

/// The one-line answer at the top of the page: is anything hot, and
/// where. Names the node only when there is more than one to tell apart.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub tone: &'static str,
    pub text: String,
}

pub fn build_verdict(nodes: &[NodeView]) -> Verdict {
    let multi = nodes.len() > 1;
    let mut parts: Vec<(&'static str, String)> = Vec::new();
    for n in nodes {
        for (t, msg) in &n.issues {
            let text = if multi {
                format!("{}: {msg}", n.label)
            } else {
                msg.clone()
            };
            parts.push((t, text));
        }
    }
    if parts.is_empty() {
        let text = match nodes.len() {
            0 => "No server has reported yet".to_string(),
            1 => "Healthy — nothing running hot".to_string(),
            n => format!("All {n} servers healthy — nothing running hot"),
        };
        return Verdict {
            tone: if nodes.is_empty() { "" } else { "ok" },
            text,
        };
    }
    parts.sort_by_key(|(t, _)| if *t == "err" { 0 } else { 1 });
    let tone = parts[0].0;
    // Three is what fits on one line; the rest is a count, and the node
    // table below shows every one of them in colour anyway.
    let shown: Vec<String> = parts.iter().take(3).map(|(_, s)| s.clone()).collect();
    let mut text = shown.join(" · ");
    if parts.len() > 3 {
        text.push_str(&format!(" · +{} more", parts.len() - 3));
    }
    Verdict { tone, text }
}

/// Build a synthetic cluster-wide ClusterStats by fan-out:
///   - master local socket
///   - signed RPC to every enrolled node
/// Sums the numeric totals, concatenates per-node arrays.
/// Failing fetches are logged + skipped — partial answers are
/// better than no answer.
///
/// Also returns the banner text for any node whose response failed
/// AUTHENTICATION. Those nodes get no placeholder row: an `agent_online:
/// false` line would file a possible forgery under "the worker is down",
/// which is the one reading the operator must not take away.
async fn aggregate_cluster_stats(
    state: &SharedState,
    nodes: &[hyperion_types::NodeSummary],
) -> Result<(ClusterStats, Option<String>), String> {
    let mut total = ClusterStats::default();

    // Master local. We rewrite the returned NodeStats's node_id
    // to the "local" sentinel so the template's per-node tab links
    // (?node=<n.node_id>) route back through dispatch_to_node
    // correctly. Without this rewrite the master's tab would link
    // to ?node=s4 (the hostname), and the dispatcher — which only
    // knows about ENROLLED nodes — would error out with
    // "target node s4 is not enrolled".
    match crate::dispatcher::dispatch_to_node(state, None, Request::ClusterStats).await {
        Ok(RpcResponse::ClusterStats(mut c)) => {
            for n in &mut c.nodes {
                n.node_id = crate::dispatcher::LOCAL_NODE_SENTINEL.to_string();
                if n.label.is_empty() {
                    n.label = "main server".to_string();
                }
            }
            merge_cluster(&mut total, &c);
        }
        Ok(RpcResponse::Error(e)) => {
            tracing::warn!(error=%e, "cluster aggregate: master fetch errored");
        }
        Err(e) => {
            tracing::warn!(error=%e, "cluster aggregate: master fetch unreachable");
        }
        _ => {}
    }

    // Every enrolled node, through the shared concurrent fan-out helper.
    // Same helper as every other aggregate page: it logs an excluded node
    // and hands back WHY, so a response that failed authentication stops
    // being indistinguishable from a quiet worker.
    let (answered, failed) =
        crate::dispatcher::fan_out_reporting(state, nodes.to_vec(), Request::ClusterStats).await;
    for (n, resp) in answered {
        match resp {
            RpcResponse::ClusterStats(mut c) => {
                // Same node_id rewrite as for master — the worker
                // returns its OWN hostname-based node_id, but the
                // master's dispatcher only knows the enrolled id.
                // Rewrite so per-node tab links route correctly.
                for row in &mut c.nodes {
                    row.node_id = n.node_id.clone();
                }
                merge_cluster(&mut total, &c);
            }
            RpcResponse::Error(e) => {
                tracing::warn!(node=%n.node_id, error=%e, "cluster aggregate: remote fetch errored");
                // Surface as a placeholder NodeStats so the operator
                // sees "this node didn't answer" instead of just
                // missing from the table.
                total.nodes.push(offline_placeholder(&n.node_id));
            }
            _ => {}
        }
    }
    for (n, e) in &failed {
        // Downtime keeps its "agent offline" placeholder row. A response
        // that failed AUTHENTICATION does not get one — see this
        // function's doc comment — the banner tells that story instead.
        if !matches!(
            e,
            crate::dispatcher::DispatchError::ResponseAuthFailed { .. }
        ) {
            total.nodes.push(offline_placeholder(&n.node_id));
        }
    }
    Ok((total, crate::handlers::node_auth_warning(&failed)))
}

/// A zeroed `NodeStats` row for a node that didn't answer, so the node
/// table shows "agent offline" instead of quietly losing the row.
fn offline_placeholder(node_id: &str) -> hyperion_types::NodeStats {
    hyperion_types::NodeStats {
        backup_bytes: 0,
        backup_count: 0,
        node_id: node_id.to_string(),
        label: node_id.to_string(),
        hostings_count: 0,
        hostings_active: 0,
        hostings_suspended: 0,
        hostings_failed: 0,
        total_disk_bytes: 0,
        hostings_disk_bytes: 0,
        node_disk_total_bytes: 0,
        total_bw_out_24h: 0,
        total_requests_24h: 0,
        loadavg_1m_x100: 0,
        mem_total_kib: 0,
        mem_used_kib: 0,
        uptime_secs: 0,
        sampled_at: 0,
        agent_version: String::new(),
        agent_online: false,
        cpu_pct_x100: 0,
        cpu_cores: 0,
        cpu_breakdown: None,
        swap_total_kib: 0,
        swap_used_kib: 0,
        psi_cpu_x100: 0,
        psi_mem_x100: 0,
        psi_io_x100: 0,
        net_rx_bps: 0,
        net_tx_bps: 0,
        oom_kills_24h: 0,
        last_oom_at: 0,
        backup_storage: Vec::new(),
    }
}

/// Add `src`'s totals into `dst` and append its nodes array.
fn merge_cluster(dst: &mut ClusterStats, src: &ClusterStats) {
    dst.total_hostings += src.total_hostings;
    dst.total_active += src.total_active;
    dst.total_suspended += src.total_suspended;
    dst.total_failed += src.total_failed;
    dst.total_disk_bytes += src.total_disk_bytes;
    dst.total_hostings_disk_bytes += src.total_hostings_disk_bytes;
    dst.total_node_disk_total_bytes += src.total_node_disk_total_bytes;
    dst.total_bw_out_24h += src.total_bw_out_24h;
    dst.total_requests_24h += src.total_requests_24h;
    dst.nodes.extend(src.nodes.iter().cloned());
}

fn label_for_node(current: &str, nodes: &[hyperion_types::NodeSummary]) -> String {
    if current.is_empty() || current == crate::dispatcher::LOCAL_NODE_SENTINEL {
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

/// One point of the CPU, load and memory graphs.
#[derive(Debug, Clone, Copy, PartialEq)]
struct GaugePoint {
    at: i64,
    cpu_pct: f64,
    load: f64,
    mem_pct: f64,
}

/// A chart of fewer samples than this says nothing yet, so the page keeps
/// showing the 5-minute history (the first minute after an upgrade).
const MIN_RING_POINTS: usize = 4;

/// What the CPU, load and memory graphs draw: the seconds-scale ring, so they
/// move with the figures above them, or the 5-minute history where the ring
/// has no gauges (an older node, or too soon after an upgrade).
fn gauge_points(history: &NodeMetricsHistory, net: &hyperion_types::NetHistory) -> Vec<GaugePoint> {
    let mem_pct = |used: i64, total: i64| {
        if total > 0 {
            (used as f64 / total as f64) * 100.0
        } else {
            0.0
        }
    };
    let ring: Vec<GaugePoint> = net
        .samples
        .iter()
        .filter(|s| s.mem_total_kib > 0)
        .map(|s| GaugePoint {
            at: s.at,
            cpu_pct: s.cpu_pct_x100 as f64 / 100.0,
            load: s.loadavg_1m_x100 as f64 / 100.0,
            mem_pct: mem_pct(s.mem_used_kib, s.mem_total_kib),
        })
        .collect();
    if ring.len() >= MIN_RING_POINTS {
        return ring;
    }
    history
        .samples
        .iter()
        .map(|s| GaugePoint {
            at: s.at,
            cpu_pct: s.cpu_pct_x100 as f64 / 100.0,
            load: s.loadavg_1m_x100 as f64 / 100.0,
            mem_pct: mem_pct(s.mem_used_kib, s.mem_total_kib),
        })
        .collect()
}

/// Generate an SVG path + per-point JSON for hover tooltips. Callers
/// pass `(timestamp_unix, value)` pairs so the tooltip can show the
/// real time bucket instead of just an index.
pub fn build_sparkline<I, F>(points: I, kind: &'static str, fmt: F) -> Sparkline
where
    I: IntoIterator<Item = (i64, f64)>,
    F: Fn(f64) -> String,
{
    const W: f64 = 600.0;
    const H: f64 = 60.0;
    const PAD: f64 = 4.0;

    let pts: Vec<(i64, f64)> = points.into_iter().collect();
    if pts.len() < 2 {
        return Sparkline {
            path_d: String::new(),
            area_d: String::new(),
            latest_label: "—".into(),
            peak_label: "—".into(),
            avg_label: "—".into(),
            kind,
            has_data: false,
            points_json: "[]".into(),
        };
    }
    let values: Vec<f64> = pts.iter().map(|(_, v)| *v).collect();
    let max = values
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max)
        .max(0.0);
    // Zero-base the y-axis. These series are all non-negative magnitudes
    // (load, memory %, requests, bandwidth, response time), so anchoring at 0
    // shows the TRUE size of each change. Auto-scaling to the series minimum
    // made a 71%→73% memory wobble fill the whole chart and look alarming.
    let min = 0.0_f64;
    let range = (max - min).max(1e-9);
    let n = pts.len() as f64;
    let dx = W / (n - 1.0);

    let seconds = samples_under_a_minute_apart(&pts);
    let mut path = String::with_capacity(pts.len() * 16);
    // Build the points_json on the same pass so they share coords.
    let mut pj: Vec<String> = Vec::with_capacity(pts.len());
    for (i, (ts, v)) in pts.iter().enumerate() {
        let x = i as f64 * dx;
        let norm = (*v - min) / range;
        let y = PAD + (1.0 - norm) * (H - 2.0 * PAD);
        if i == 0 {
            path.push_str(&format!("M{x:.1},{y:.1}"));
        } else {
            path.push_str(&format!(" L{x:.1},{y:.1}"));
        }
        // Escape the value label for JSON — it's already operator-
        // generated text but may contain quotes (unlikely) or
        // backslashes (also unlikely). serde_json handles it cleanly.
        let v_label = fmt(*v);
        let t_label = fmt_time_label(*ts, seconds);
        pj.push(format!(
            "{{\"x\":{:.1},\"y\":{:.1},\"v\":{},\"t\":{}}}",
            x,
            y,
            json_str(&v_label),
            json_str(&t_label),
        ));
    }
    let area = format!("{path} L{:.1},{H} L0,{H} Z", W);
    let points_json = format!("[{}]", pj.join(","));

    let latest = *values.last().unwrap_or(&0.0);
    let sum: f64 = values.iter().sum();
    let avg = sum / n;
    Sparkline {
        path_d: path,
        area_d: area,
        latest_label: fmt(latest),
        peak_label: fmt(max),
        avg_label: fmt(avg),
        kind,
        has_data: true,
        points_json,
    }
}

/// Two series drawn on ONE chart with a SHARED y-axis, so the lines actually
/// cross where the two magnitudes cross (used for network in vs out).
pub struct DualSparkline {
    pub path_in: String,
    pub area_in: String,
    pub path_out: String,
    pub in_latest: String,
    pub out_latest: String,
    pub in_peak: String,
    pub out_peak: String,
    pub has_data: bool,
    /// Same shape as [`Sparkline::points_json`]: one point per sample at the
    /// height of the "in" line, its label naming both rates.
    pub points_json: String,
}

/// Build a two-line sparkline: `a` ("in") and `b` ("out") scaled to the SAME
/// max over both series and zero-based, so their crossings are meaningful. `a`
/// gets a filled area for depth; `b` is a bare line so both stay readable where
/// they overlap.
pub fn build_dual_sparkline<F>(a: &[(i64, f64)], b: &[(i64, f64)], fmt: F) -> DualSparkline
where
    F: Fn(f64) -> String,
{
    const W: f64 = 600.0;
    const H: f64 = 60.0;
    const PAD: f64 = 4.0;

    if a.len() < 2 && b.len() < 2 {
        return DualSparkline {
            path_in: String::new(),
            area_in: String::new(),
            path_out: String::new(),
            in_latest: "—".into(),
            out_latest: "—".into(),
            in_peak: "—".into(),
            out_peak: "—".into(),
            has_data: false,
            points_json: "[]".into(),
        };
    }
    // Shared scale: the max over BOTH series, zero-based.
    let max = a
        .iter()
        .chain(b.iter())
        .map(|(_, v)| *v)
        .fold(0.0_f64, f64::max);
    let range = max.max(1e-9);
    let line = |s: &[(i64, f64)]| -> (String, String) {
        if s.len() < 2 {
            return (String::new(), String::new());
        }
        let dx = W / (s.len() as f64 - 1.0);
        let mut p = String::with_capacity(s.len() * 16);
        for (i, (_, v)) in s.iter().enumerate() {
            let x = i as f64 * dx;
            let y = PAD + (1.0 - (*v / range)) * (H - 2.0 * PAD);
            if i == 0 {
                p.push_str(&format!("M{x:.1},{y:.1}"));
            } else {
                p.push_str(&format!(" L{x:.1},{y:.1}"));
            }
        }
        let area = format!("{p} L{:.1},{H} L0,{H} Z", W);
        (p, area)
    };
    let (path_in, area_in) = line(a);
    let (path_out, _) = line(b);
    let latest = |s: &[(i64, f64)]| s.last().map(|(_, v)| *v).unwrap_or(0.0);
    let peak = |s: &[(i64, f64)]| s.iter().map(|(_, v)| *v).fold(0.0_f64, f64::max);
    let height = |v: f64| PAD + (1.0 - (v / range)) * (H - 2.0 * PAD);
    let longest = if a.len() >= b.len() { a } else { b };
    let seconds = samples_under_a_minute_apart(longest);
    let dx = W / (longest.len() as f64 - 1.0);
    let points: Vec<String> = longest
        .iter()
        .enumerate()
        .map(|(i, (ts, v))| {
            let in_v = a.get(i).map_or(*v, |(_, v)| *v);
            let out_v = b.get(i).map_or(0.0, |(_, v)| *v);
            format!(
                "{{\"x\":{:.1},\"y\":{:.1},\"v\":{},\"t\":{}}}",
                i as f64 * dx,
                height(in_v),
                json_str(&format!("{} in · {} out", fmt(in_v), fmt(out_v))),
                json_str(&fmt_time_label(*ts, seconds)),
            )
        })
        .collect();
    DualSparkline {
        path_in,
        area_in,
        path_out,
        in_latest: fmt(latest(a)),
        out_latest: fmt(latest(b)),
        in_peak: fmt(peak(a)),
        out_peak: fmt(peak(b)),
        has_data: a.len() >= 2 || b.len() >= 2,
        points_json: format!("[{}]", points.join(",")),
    }
}

/// A series this dense needs seconds in its tooltip, or several neighbouring
/// points read as the same moment.
fn samples_under_a_minute_apart(pts: &[(i64, f64)]) -> bool {
    matches!(pts, [(first, _), (second, _), ..] if second - first < 60)
}

/// Render a Unix timestamp as `HH:MM` UTC for the chart tooltip, or `HH:MM:SS`
/// with `seconds`. We DON'T bother with the operator's local timezone because
/// the stats page is server-internal — UTC is consistent across nodes.
fn fmt_time_label(ts: i64, seconds: bool) -> String {
    use chrono::{DateTime, Utc};
    let format = if seconds { "%H:%M:%S" } else { "%H:%M" };
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|d| d.format(format).to_string())
        .unwrap_or_else(|| "—".into())
}

/// Minimal JSON string escaper. Avoids pulling serde_json into this
/// hot path for the sake of a label that's almost always a clean
/// ASCII number — but we still need to handle the occasional quote.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Clamp a response-time-ish ms value into a 10-100% bar height for
/// the monitor sparkline. <50ms = 30%, 5000ms = 100%, log scale-ish.
pub fn clamp_height_percent(ms: &i64) -> i64 {
    let ms = (*ms).max(0);

    if ms < 50 {
        30
    } else if ms < 200 {
        50
    } else if ms < 1000 {
        70
    } else if ms < 3000 {
        85
    } else {
        100
    }
}

/// Format a byte count as a short string (e.g. "1.4 GiB"). Public for use
/// from other handlers + templates.
pub fn fmt_bytes(n: &i64) -> String {
    let n = *n as f64;
    let units = ["B", "kiB", "MiB", "GiB", "TiB"];
    let mut i = 0;
    let mut v = n;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", n as i64, units[i])
    } else {
        format!("{:.1} {}", v, units[i])
    }
}

/// Integer percent `used / total`, floored and clamped to 0..=100. Returns 0
/// when capacity is unknown (`total <= 0`). Takes `&i64` like `fmt_bytes` so
/// templates call it the same way, e.g.
/// `disk_used_pct(c.total_disk_bytes, c.total_node_disk_total_bytes)`.
pub fn disk_used_pct(used: &i64, total: &i64) -> i64 {
    if *total <= 0 {
        0
    } else {
        (used.saturating_mul(100) / *total).clamp(0, 100)
    }
}

/// Build a tiny inline SVG polyline from a list of i64 values,
/// normalised against the series max. Used by the hosting detail
/// Stats card to render usage trends without pulling in a JS chart
/// library.
///
/// `extractor` projects the bucket to a single i64 (disk, bw_out,
/// requests, etc.). Empty inputs return an empty string.
pub fn sparkline_svg(
    buckets: &[hyperion_types::HostingUsageBucket],
    extractor: fn(&hyperion_types::HostingUsageBucket) -> i64,
) -> String {
    if buckets.len() < 2 {
        return String::new();
    }
    let vals: Vec<i64> = buckets.iter().map(extractor).collect();
    let max = vals.iter().copied().max().unwrap_or(1).max(1);
    let n = vals.len();
    let w: f64 = 220.0;
    let h: f64 = 36.0;
    let dx = if n > 1 { w / (n as f64 - 1.0) } else { 0.0 };
    let mut points = String::with_capacity(n * 12);
    for (i, v) in vals.iter().enumerate() {
        let x = i as f64 * dx;
        // Invert Y because SVG y grows downward, leaving 2 px top/bottom pad.
        let y = h - 2.0 - ((*v as f64 / max as f64) * (h - 4.0));
        if i > 0 {
            points.push(' ');
        }
        points.push_str(&format!("{:.1},{:.1}", x, y));
    }
    format!(
        r##"<svg viewBox="0 0 {w:.0} {h:.0}" preserveAspectRatio="none" style="width:100%;height:36px;display:block">
            <polyline fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" points="{points}"/>
            </svg>"##,
        w = w,
        h = h,
        points = points,
    )
}

/// Convenience projections used by the Stats card.
pub fn bucket_disk(b: &hyperion_types::HostingUsageBucket) -> i64 {
    b.disk_used_bytes
}
pub fn bucket_bw_in(b: &hyperion_types::HostingUsageBucket) -> i64 {
    b.bw_in_bytes
}
pub fn bucket_bw_out(b: &hyperion_types::HostingUsageBucket) -> i64 {
    b.bw_out_bytes
}
pub fn bucket_requests(b: &hyperion_types::HostingUsageBucket) -> i64 {
    b.php_requests
}

/// 0-decimal percent display. Returns "?" if total == 0.
pub fn fmt_percent(num: &i64, total: &i64) -> String {
    if *total <= 0 {
        return "?".into();
    }
    let p = (*num as f64 / *total as f64 * 100.0).round() as i64;
    format!("{p}%")
}

/// Display a "× 100" percentage (CPU %, PSI pressure) with one decimal:
/// `4250` → `42.5%`.
pub fn fmt_pct_x100(v: &i64) -> String {
    format!("{:.1}%", *v as f64 / 100.0)
}

/// A site's CPU share. A site that used anything at all never reads as zero:
/// `<0.1%` on a big box is a different statement from `0%`.
pub fn fmt_cpu(v: &i64) -> String {
    match *v {
        v if v <= 0 => "0%".into(),
        v if v < 10 => "<0.1%".into(),
        v => format!("{:.1}%", v as f64 / 100.0),
    }
}

/// Cores in use from the stored × 100 integer: `34` → `0.34 cores`.
pub fn fmt_cores(v: &i64) -> String {
    match *v {
        v if v <= 0 => "0 cores".into(),
        100 => "1 core".into(),
        v => format!("{:.2} cores", v as f64 / 100.0),
    }
}

/// Bytes/sec → human rate, e.g. `1.2 MB/s`.
pub fn fmt_rate(bps: &i64) -> String {
    format!("{}/s", fmt_bytes(bps))
}

/// Load average from the stored ×100 integer.
pub fn fmt_load(la_x100: &i64) -> String {
    format!("{:.2}", *la_x100 as f64 / 100.0)
}

/// Format a duration as "Xd Yh Zm".
pub fn fmt_uptime(secs: &i64) -> String {
    if *secs <= 0 {
        return "—".into();
    }
    let secs = *secs;
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// Relative timestamp display — "2m ago", "1h 30m ago", "3d ago", "12 Apr".
pub fn fmt_ago(ts: &i64) -> String {
    if *ts <= 0 {
        return "—".into();
    }
    let now = hyperion_types::now_secs();
    let delta = (now - *ts).max(0);
    if delta < 60 {
        return "just now".into();
    }
    if delta < 3600 {
        return format!("{}m ago", delta / 60);
    }
    if delta < 86400 {
        let h = delta / 3600;
        let m = (delta % 3600) / 60;
        if m > 0 && h < 6 {
            return format!("{h}h {m}m ago");
        }
        return format!("{h}h ago");
    }
    if delta < 7 * 86400 {
        let d = delta / 86400;
        return format!("{d}d ago");
    }
    // Older than a week — render a calendar date in UTC.
    use chrono::{TimeZone, Utc};
    Utc.timestamp_opt(*ts, 0)
        .single()
        .map(|dt| dt.format("%d %b %Y").to_string())
        .unwrap_or_else(|| format!("{ts}"))
}

/// Render a FUTURE timestamp (e.g. `next_billing_at`). `fmt_ago` clamps
/// negative deltas to 0, so it renders every future date as "just now";
/// this one shows the calendar date, with an "in Nd" hint when it's
/// close. `due now` / `overdue` when the date has passed.
/// One slice of a server's disk for the "Where the disk space goes" bar.
pub struct DiskPart {
    pub label: &'static str,
    pub viz: &'static str,
    pub bytes: i64,
}

/// A server's disk as website files, backups kept on it, everything else
/// that is used (the system, databases, logs) and what is free. The agent
/// reports the first two and the totals; the third is what remains.
pub fn disk_split(n: &NodeStats) -> Vec<DiskPart> {
    let used = n.total_disk_bytes.max(0);
    let sites = n.hostings_disk_bytes.clamp(0, used);
    let backups = n.backup_bytes.clamp(0, used - sites);
    vec![
        DiskPart {
            label: "Website files",
            viz: "viz-blue",
            bytes: sites,
        },
        DiskPart {
            label: "Backups kept here",
            viz: "viz-magenta",
            bytes: backups,
        },
        DiskPart {
            label: "System, databases and logs",
            viz: "viz-grey",
            bytes: used - sites - backups,
        },
        DiskPart {
            label: "Free",
            viz: "viz-free",
            bytes: (n.node_disk_total_bytes - used).max(0),
        },
    ]
}

pub fn fmt_future(ts: &i64) -> String {
    if *ts <= 0 {
        return "—".into();
    }
    use chrono::{TimeZone, Utc};
    let date = Utc
        .timestamp_opt(*ts, 0)
        .single()
        .map(|dt| dt.format("%d %b %Y").to_string())
        .unwrap_or_else(|| format!("{ts}"));
    let delta = *ts - hyperion_types::now_secs();
    if delta <= 0 {
        return format!("overdue ({date})");
    }
    let days = delta / 86400;
    if days == 0 {
        format!("today ({date})")
    } else if days < 45 {
        format!("in {days}d · {date}")
    } else {
        date
    }
}

/// Time left until `ts`, in the trash's words: "in 23h 10m", "in 2d 4h".
/// Once past, "any minute now" — what acts on it runs every five minutes.
pub fn fmt_until(ts: &i64) -> String {
    let left = *ts - hyperion_types::now_secs();
    if left <= 0 {
        return "any minute now".into();
    }
    format!("in {}", crate::handlers::trash::fmt_remaining(&left))
}

/// `ts` as a day and clock time in the panel host's zone: "30 Oct 03:12".
pub fn fmt_day_time(ts: &i64) -> String {
    crate::handlers::jobs::fmt_local(*ts, "%-d %b %H:%M")
}

/// Truncate a long opaque ID to the first 10 chars + ellipsis. Used for
/// hosting IDs in the activity feed where a full ULID/UUIDv7 line-wraps
/// ugly. Caller is expected to put the full ID in a `title="…"`.
pub fn fmt_short_id(s: &str) -> String {
    if s.chars().count() <= 12 {
        return s.to_string();
    }
    let head: String = s.chars().take(10).collect();
    format!("{head}…")
}

/// Humanize a dotted audit action label for the Recent activity
/// feed. `hosting.resume` → "Resumed", `wp.plugin.action` →
/// "WordPress plugin", `service.install.start` → "Service install
/// started". Falls through to the raw string for unknown codes
/// so we don't lose information.
pub fn fmt_action_label(s: &str) -> String {
    fmt_action_label_inner(s)
}

fn fmt_action_label_inner(s: &str) -> String {
    match s {
        "hosting.create" => "Created website",
        "hosting.delete" => "Deleted website",
        "hosting.suspend" => "Suspended",
        "hosting.resume" => "Resumed",
        "hosting.set_vhost_options" => "Vhost options",
        "hosting.set_wp_debug" => "WP debug toggled",
        "hosting.set_redis" => "Redis toggled",
        "hosting.rotate_redis_password" => "Redis password rotated",
        "hosting.file.write" => "File saved",
        "hosting.file.delete" => "File deleted",
        "hosting.file.mkdir" => "Folder created",
        "hosting.file.rename" => "File renamed",
        "hosting.set_limits" => "Limits updated",
        "hosting.acme_email.set" => "ACME email set",
        "wp.install" => "WordPress installed",
        "wp.plugin.action" => "WordPress plugin",
        "wp.theme.action" => "WordPress theme",
        "wp.reset_password" => "WP password reset",
        "wordpress.login_link" => "WordPress one-time login",
        "db.reset_password" => "DB password reset",
        "ftp.set_password" => "FTP password set",
        "ftp.disable" => "FTP disabled",
        "cert.issue" => "Cert issued",
        "cert.renew" => "Cert renewed",
        "cert.renew.attempt" => "Cert renew attempted",
        "backup.now" => "Backup taken",
        "backup.restore" => "Backup restored",
        "service.install.start" => "Service install started",
        "service.install.finish" => "Service install finished",
        "service.restart" => "Service restarted",
        "agent.config.update" => "Agent config updated",
        // Named explicitly rather than left to the generator, which produced
        // "Web login 2FA succeeded" — a sentence about the mechanism, on the
        // one event where the reader wants a person and a verb.
        "web.login.ok" => "Signed in",
        "web.login.2fa_ok" => "Signed in with 2FA",
        "web.login.failed" => "Sign-in failed",
        "web.login.2fa_failed" => "2FA check failed",
        "web.user.locked" => "Account locked",
        "web.user.create" => "User created",
        "web.user.set_role" => "User role changed",
        "web.user.2fa_disabled" => "2FA disabled",
        "node.enroll" => "Server enrolled",
        "node.revoke" => "Server revoked",
        "hosting.migration.move" => "Website migrated",
        "hosting.rotate_wp_debug_log" => "debug.log rotated",
        "php.mem_auto.raise" => "PHP memory limit raised",
        "php.mem_auto.restore" => "PHP memory limit lowered",
        // Anything not named above gets a GENERATED label instead of the
        // raw kind. The hand map exists for the labels where natural
        // English beats a mechanical one; the generator exists because the
        // codebase writes ~160 distinct kinds and grows more with every
        // feature — a hand list alone is permanently behind, which is
        // exactly how `wp.vuln.scan` reached the operator's screen raw.
        other => return humanize_kind(other),
    }
    .to_string()
}

/// Mechanical kind → label: split on `.`/`_`, expand the abbreviations the
/// codebase actually uses, capitalize once. "wp.vuln.scan" → "WordPress
/// vulnerability scan"; "web.login.2fa_ok" → "Web login 2FA succeeded".
fn humanize_kind(kind: &str) -> String {
    let words: Vec<&str> = kind
        .split(['.', '_', '-'])
        .filter(|w| !w.is_empty())
        .map(|w| match w {
            "wp" => "WordPress",
            "db" => "database",
            "cert" => "certificate",
            "vuln" => "vulnerability",
            "2fa" => "2FA",
            "acme" => "ACME",
            "ftp" => "FTP",
            "dns" => "DNS",
            "dkim" => "DKIM",
            "spf" => "SPF",
            "geoip" => "GeoIP",
            "php" => "PHP",
            "api" => "API",
            "mta" => "MTA",
            "ip" => "IP",
            "smtp" => "SMTP",
            "tls" => "TLS",
            "s3" => "S3",
            "kv" => "settings",
            "ok" => "succeeded",
            "rofs" => "read-only rootfs",
            "autofix" => "auto-repaired",
            "creds" => "credentials",
            "config" => "configuration",
            other => other,
        })
        .collect();
    let joined = words.join(" ");
    let mut c = joined.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => joined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The exact kinds from the operator's notification feed that rendered
    /// raw. Every one must come out readable — and the generator, not the
    /// hand map, is what guarantees the NEXT new kind does too.
    #[test]
    fn action_labels_are_readable() {
        assert_eq!(
            fmt_action_label("wp.vuln.scan"),
            "WordPress vulnerability scan"
        );
        assert_eq!(
            fmt_action_label("wp.integrity.scan"),
            "WordPress integrity scan"
        );
        // The sign-in kinds are now named by hand. The generator produced
        // "Web login 2FA succeeded" — a sentence about the mechanism, on the
        // one event where the reader is looking for a person and a verb.
        assert_eq!(fmt_action_label("web.login.2fa_ok"), "Signed in with 2FA");
        assert_eq!(fmt_action_label("web.login.ok"), "Signed in");
        assert_eq!(fmt_action_label("web.login.failed"), "Sign-in failed");
        assert_eq!(
            fmt_action_label("cert.panel_adopted"),
            "Certificate panel adopted"
        );
        assert_eq!(
            fmt_action_label("system.rofs_autofix"),
            "System read-only rootfs auto-repaired"
        );
        // Hand-mapped ones keep their natural labels.
        assert_eq!(fmt_action_label("hosting.create"), "Created website");
        // No input renders as its raw dotted form.
        assert_ne!(fmt_action_label("geoip.creds.set"), "geoip.creds.set");
    }

    fn site(domain: &str, cpu: i64, mem: i64, disk: i64, bw: i64, reqs: i64) -> SiteRow {
        SiteRow {
            hosting_id: format!("id-{domain}"),
            domain: domain.to_string(),
            node_label: "n1".into(),
            cpu_pct_x100: Some(cpu),
            cpu_peak_x100: Some(cpu * 2),
            cpu_cores: 4,
            mem_bytes: mem,
            mem_avg_bytes: mem / 2,
            disk_bytes: disk,
            bw_bytes: bw,
            bw_in_bytes: bw / 2,
            bw_out_bytes: bw - bw / 2,
            requests: reqs,
            first_at: 1_700_000_000,
            last_at: 1_700_000_000,
            has_samples: true,
            shared_user_sites: 1,
            legacy: false,
            bar_pct: 0,
        }
    }

    #[test]
    fn normalize_site_sort_defaults_to_disk() {
        assert_eq!(normalize_site_sort(""), "disk");
        assert_eq!(normalize_site_sort("nonsense"), "disk");
        assert_eq!(normalize_site_sort("disk"), "disk");
        // Aliases so an operator-typed URL still lands somewhere sane.
        assert_eq!(normalize_site_sort("mem"), "ram");
        assert_eq!(normalize_site_sort("bw"), "traffic");
        assert_eq!(normalize_site_sort("reqs"), "requests");
        assert_eq!(normalize_site_sort("site"), "domain");
    }

    #[test]
    fn sort_site_rows_puts_heaviest_first_and_scales_bars() {
        let mut rows = vec![
            site("small.test", 100, 10, 1_000, 5, 5),
            site("huge.test", 900, 90, 4_000, 50, 50),
            site("mid.test", 500, 50, 2_000, 25, 25),
        ];
        sort_site_rows(&mut rows, "disk");
        assert_eq!(
            rows.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(),
            ["huge.test", "mid.test", "small.test"],
            "default column must lead with the biggest consumer"
        );
        // Bar is scaled against the heaviest row, so the top site is full.
        assert_eq!(rows[0].bar_pct, 100);
        assert_eq!(rows[1].bar_pct, 50);
        assert_eq!(rows[2].bar_pct, 25);
    }

    #[test]
    fn sort_site_rows_honours_every_column() {
        let mut rows = vec![
            site("a.test", 900, 10, 1_000, 5, 500),
            site("b.test", 100, 90, 4_000, 50, 5),
        ];
        for (sort, want_first) in [
            ("cpu", "a.test"),
            ("peak", "a.test"),
            ("ram", "b.test"),
            ("disk", "b.test"),
            ("traffic", "b.test"),
            ("requests", "a.test"),
        ] {
            sort_site_rows(&mut rows, sort);
            assert_eq!(rows[0].domain, want_first, "sort={sort}");
        }
        // Domain sort is alphabetical, and draws no share bar — "a is
        // bigger than b" is not a claim an A→Z listing gets to make.
        sort_site_rows(&mut rows, "domain");
        assert_eq!(rows[0].domain, "a.test");
        assert!(rows.iter().all(|r| r.bar_pct == 0));
    }

    #[test]
    fn sort_site_rows_all_zero_column_does_not_divide_by_zero() {
        // Every site freshly created, sampler hasn't ticked: the whole
        // column is 0. Must render as empty bars, not panic.
        let mut rows = vec![site("a.test", 0, 0, 0, 0, 0), site("b.test", 0, 0, 0, 0, 0)];
        sort_site_rows(&mut rows, "cpu");
        assert!(rows.iter().all(|r| r.bar_pct == 0));
        // Ties fall back to domain order, so the 30 s live refresh can't
        // reshuffle a shelf of idle sites on every swap.
        assert_eq!(rows[0].domain, "a.test");
        assert_eq!(rows[1].domain, "b.test");
    }

    fn usage(domain: &str) -> hyperion_types::HostingUsageRange {
        hyperion_types::HostingUsageRange {
            hosting_id: hyperion_types::HostingId("h1".into()),
            domain: domain.into(),
            disk_bytes: 0,
            cpu_pct_x100: None,
            cpu_peak_x100: None,
            cpu_cores: 0,
            mem_avg_bytes: 0,
            mem_peak_bytes: 0,
            bw_in_bytes: 0,
            bw_out_bytes: 0,
            requests: 0,
            first_at: 0,
            last_at: 0,
            has_samples: false,
            shared_user_sites: 1,
        }
    }

    #[test]
    fn push_site_rows_keeps_unsampled_sites_with_zeros() {
        let mut out = Vec::new();
        push_site_rows(&mut out, vec![usage("fresh.test")], "worker-2");
        assert_eq!(out.len(), 1, "a never-sampled site must still get a row");
        assert!(!out[0].has_samples);
        assert_eq!(out[0].cpu_pct_x100, None, "unmeasured must not read as 0%");
        // The wire type carries no node_id — attribution comes from the
        // node that answered, and must survive the conversion.
        assert_eq!(out[0].node_label, "worker-2");
    }

    #[test]
    fn push_site_rows_traffic_is_in_plus_out() {
        let mut out = Vec::new();
        let mut u = usage("busy.test");
        u.bw_in_bytes = 300;
        u.bw_out_bytes = 700;
        u.has_samples = true;
        push_site_rows(&mut out, vec![u], "main server");
        assert_eq!(out[0].bw_bytes, 1_000);
        assert!(out[0].has_samples);
    }

    #[test]
    fn an_older_nodes_row_leaves_out_what_it_cannot_answer() {
        let row = legacy_row(
            hyperion_types::HostingStats {
                hosting_id: hyperion_types::HostingId("h1".into()),
                domain: "old.test".into(),
                disk_bytes: 10,
                bw_in_bytes_24h: 300,
                bw_out_bytes_24h: 700,
                requests_24h: 42,
                last_request_at: Some(1_700_000_000),
                sampled_at: 1_700_000_000,
                mem_rss_bytes: 5,
                cpu_pct_x100: 250,
                cpu_live: false,
                cpu_avg_24h_x100: None,
                cpu_peak_24h_x100: None,
                cpu_cores: 0,
            },
            "old-node",
        );
        assert!(row.legacy);
        assert_eq!((row.disk_bytes, row.mem_bytes), (10, 5));
        assert_eq!(row.cpu_pct_x100, None, "its 2.5% is a 200 ms snapshot");
        assert_eq!(row.requests, 0, "its 42 cover 24 h whatever the range says");
        assert!(row.stale_note().is_empty());
    }

    #[test]
    fn range_picker_defaults_to_live_and_knows_every_choice() {
        assert!(normalize_usage_range("").is_live());
        assert!(normalize_usage_range("nonsense").is_live());
        let keys: Vec<_> = USAGE_RANGES.iter().map(|r| r.key).collect();
        assert_eq!(keys, ["live", "30m", "6h", "12h", "24h", "2d"]);
        assert_eq!(normalize_usage_range("30m").secs, 1800);
        assert_eq!(normalize_usage_range("2d").secs, 172_800);
        assert_eq!(normalize_site_sort("peak"), "peak");
    }

    #[test]
    fn total_cpu_is_a_percentage_on_one_node_and_cores_across_several() {
        let mut a = site("a.test", 1_000, 0, 0, 0, 0); // 10% of 4 cores
        let b = site("b.test", 500, 0, 0, 0, 0); // 5% of 4 cores
        assert_eq!(fmt_sites_total_cpu(&[a.clone(), b.clone()]), "15.0%");

        // 10% of 4 cores + 5% of 32 cores is not 15% of anything.
        a.node_label = "n2".into();
        a.cpu_cores = 4;
        let mut big = b;
        big.cpu_cores = 32;
        assert_eq!(fmt_sites_total_cpu(&[a, big]), "2.00 cores");
    }

    #[test]
    fn total_cpu_counts_a_shared_user_once() {
        let mut a = site("a.test", 1_000, 0, 0, 0, 0);
        let mut b = site("b.test", 1_000, 0, 0, 0, 0);
        a.shared_user_sites = 2;
        b.shared_user_sites = 2;
        assert_eq!(fmt_sites_total_cpu(&[a, b]), "10.0%");
    }

    #[test]
    fn total_cpu_is_blank_when_nothing_was_measured() {
        let mut a = site("a.test", 0, 0, 0, 0, 0);
        a.cpu_pct_x100 = None;
        assert_eq!(fmt_sites_total_cpu(&[a]), "—");
    }

    #[test]
    fn history_note_only_when_samples_stop_short_of_the_range() {
        let now = 1_700_000_000;
        let day = normalize_usage_range("24h");
        let mut r = site("a.test", 0, 0, 0, 0, 0);
        r.first_at = now - 3 * 3600;
        assert_eq!(history_since(&[r.clone()], day, now), now - 3 * 3600);
        r.first_at = now - 24 * 3600 + 200;
        assert_eq!(history_since(&[r.clone()], day, now), 0, "within one tick");
        r.first_at = now - 60;
        assert_eq!(history_since(&[r], normalize_usage_range("live"), now), 0);
    }

    #[test]
    fn a_site_the_sampler_skips_does_not_read_as_quiet() {
        let now = hyperion_types::now_secs();
        let mut r = site("a.test", 0, 0, 0, 0, 0);
        r.last_at = now - 60;
        assert_eq!(r.stale_note(), "");
        r.last_at = now - 2 * 3600;
        assert!(r.stale_note().starts_with("last sampled 2h"));
        r.last_at = 0;
        assert_eq!(r.stale_note(), "no sample in this period");
        r.has_samples = false;
        assert_eq!(r.stale_note(), "", "a brand new site has its own label");
    }

    #[test]
    fn fmt_cpu_never_rounds_real_use_down_to_nothing() {
        assert_eq!(fmt_cpu(&0), "0%");
        assert_eq!(fmt_cpu(&3), "<0.1%");
        assert_eq!(fmt_cpu(&850), "8.5%");
        assert_eq!(fmt_cores(&34), "0.34 cores");
        assert_eq!(fmt_cores(&100), "1 core");
    }

    #[test]
    fn cpu_split_adds_up_to_the_whole_node() {
        let parts = cpu_split_parts(&hyperion_types::CpuBreakdown {
            window_secs: 60,
            sites_x100: 850,
            database_x100: 1_200,
            web_x100: 100,
            panel_x100: 50,
            other_x100: 300,
        });
        assert_eq!(parts.iter().map(|p| p.pct_x100).sum::<i64>(), 10_000);
        assert_eq!(parts.last().map(|p| p.label), Some("Idle"));
        assert_eq!(parts.last().map(|p| p.pct_x100), Some(7_500));
    }

    #[test]
    fn build_dual_sparkline_shares_scale_across_both_series() {
        // "in" peaks at 100, "out" at 50 — a SHARED zero-based scale means the
        // out line sits at half height where in sits at the top, so the two
        // can cross meaningfully. viewBox is 0..60 high with 4px pad, so the
        // max maps to y≈4 and half to y≈32.
        let a = vec![(1i64, 10.0), (2, 100.0)]; // in
        let b = vec![(1i64, 50.0), (2, 50.0)]; // out
        let d = build_dual_sparkline(&a, &b, |v| format!("{v:.0}"));
        assert!(d.has_data);
        assert!(!d.path_in.is_empty() && !d.path_out.is_empty());
        assert_eq!(d.in_peak, "100");
        assert_eq!(d.out_peak, "50");
        assert_eq!(d.in_latest, "100");
        assert_eq!(d.out_latest, "50");
        // in's second point is the shared max → the top: y = 4 + (1-1)*52 = 4.
        assert!(d.path_in.contains(",4.0"), "in peak at top: {}", d.path_in);
        // out is a flat 50 = half the shared max of 100 → y = 4 + 0.5*52 = 30,
        // NOT the top. (Scaled to its OWN max it would be flat at the top.)
        assert!(
            d.path_out.contains(",30.0"),
            "out at half height on the shared scale: {}",
            d.path_out
        );
    }

    #[test]
    fn build_dual_sparkline_too_few_points_is_no_data() {
        let d = build_dual_sparkline(&[(1i64, 5.0)], &[], |v| format!("{v}"));
        assert!(!d.has_data);
        assert_eq!(d.in_latest, "—");
        assert_eq!(d.points_json, "[]");
    }

    #[test]
    fn build_dual_sparkline_tooltip_points_name_both_rates() {
        let a = vec![(0i64, 10.0), (15, 100.0)];
        let b = vec![(0i64, 50.0), (15, 50.0)];
        let d = build_dual_sparkline(&a, &b, |v| format!("{v:.0}"));
        let pts: serde_json::Value = serde_json::from_str(&d.points_json).expect("valid JSON");
        assert_eq!(pts[1]["x"], 600.0);
        assert_eq!(pts[1]["y"], 4.0, "at the height of the in line");
        assert_eq!(pts[1]["v"], "100 in · 50 out");
        assert_eq!(pts[1]["t"], "00:00:15", "15 s apart needs seconds");
    }

    #[test]
    fn sparkline_tooltip_time_has_seconds_only_for_dense_series() {
        let label = |gap: i64| {
            let s = build_sparkline([(0, 1.0), (gap, 2.0)], "cpu", |v| format!("{v}"));
            let pts: serde_json::Value = serde_json::from_str(&s.points_json).expect("valid JSON");
            pts[1]["t"].as_str().expect("label").to_string()
        };
        assert_eq!(label(15), "00:00:15");
        assert_eq!(label(300), "00:05");
    }

    fn ring_point(at: i64, mem_total_kib: i64) -> hyperion_types::NetSamplePoint {
        hyperion_types::NetSamplePoint {
            at,
            cpu_pct_x100: 2_500,
            loadavg_1m_x100: 150,
            mem_used_kib: mem_total_kib / 2,
            mem_total_kib,
            ..Default::default()
        }
    }

    fn five_minute_history() -> NodeMetricsHistory {
        let point = |at| hyperion_types::NodeMetricPoint {
            at,
            loadavg_1m_x100: 0,
            mem_used_kib: 0,
            mem_total_kib: 0,
            total_bw_out_24h: 0,
            total_requests_24h: 0,
            hostings_count: 0,
            cpu_pct_x100: 0,
            swap_used_kib: 0,
            net_rx_bps: 0,
            net_tx_bps: 0,
        };
        NodeMetricsHistory {
            samples: vec![point(300), point(600)],
        }
    }

    #[test]
    fn gauge_graphs_draw_the_ring_once_it_has_enough_samples() {
        let net = hyperion_types::NetHistory {
            samples: (0..4).map(|i| ring_point(i * 15, 1_000)).collect(),
        };
        let g = gauge_points(&five_minute_history(), &net);
        assert_eq!(g.len(), 4);
        assert_eq!(
            g[0],
            GaugePoint {
                at: 0,
                cpu_pct: 25.0,
                load: 1.5,
                mem_pct: 50.0,
            }
        );
    }

    #[test]
    fn gauge_graphs_ignore_ring_rows_without_gauges() {
        // Rows from before the gauges existed, and everything an older node
        // sends: throughput only, so nothing to draw from them.
        let net = hyperion_types::NetHistory {
            samples: (0..240).map(|i| ring_point(i * 15, 0)).collect(),
        };
        let g = gauge_points(&five_minute_history(), &net);
        assert_eq!(g.iter().map(|p| p.at).collect::<Vec<_>>(), vec![300, 600]);
    }

    #[test]
    fn gauge_graphs_keep_the_history_until_the_ring_says_something() {
        let net = hyperion_types::NetHistory {
            samples: (0..3).map(|i| ring_point(i * 15, 1_000)).collect(),
        };
        let g = gauge_points(&five_minute_history(), &net);
        assert_eq!(g.iter().map(|p| p.at).collect::<Vec<_>>(), vec![300, 600]);
    }

    #[test]
    fn build_sparkline_empty_returns_placeholder() {
        let s = build_sparkline(std::iter::empty::<(i64, f64)>(), "load", |v| format!("{v}"));
        assert!(!s.has_data, "empty input must mark sparkline as no-data");
        assert_eq!(s.latest_label, "—");
        assert_eq!(s.peak_label, "—");
        assert_eq!(s.path_d, "");
    }

    #[test]
    fn build_sparkline_single_sample_returns_placeholder() {
        // 1 sample = no line to draw (need at least 2 endpoints).
        let s = build_sparkline(std::iter::once((1700_000_000_i64, 1.0)), "mem", |v| {
            format!("{v}")
        });
        assert!(!s.has_data);
    }

    #[test]
    fn build_sparkline_two_samples_renders_line() {
        let s = build_sparkline(
            [(1_700_000_000_i64, 1.0), (1_700_000_060, 3.0)],
            "load",
            |v| format!("{v:.1}"),
        );
        assert!(s.has_data);
        // Two points → one M + one L.
        assert!(s.path_d.starts_with('M'), "path must start with Move");
        assert!(s.path_d.contains('L'), "path must contain a Line segment");
        // Y is flipped: smaller value is lower on screen (closer to H=60).
        // First sample (1.0) is the min → y near baseline (large y).
        // Last sample (3.0) is the max → y near top (small y).
        // path_d format: "M0.0,YY.Y L600.0,YY.Y"
        assert!(s.latest_label == "3.0");
        assert!(s.peak_label == "3.0", "peak is the max");
        assert!(s.avg_label == "2.0", "avg of [1,3] is 2");
        // Area path closes back to baseline.
        assert!(s.area_d.contains("L0,60"));
        assert!(s.area_d.ends_with('Z'));
    }

    #[test]
    fn build_sparkline_flat_series_does_not_divide_by_zero() {
        // All samples equal → range collapses to 0; must not produce
        // NaN/Inf in path data.
        let s = build_sparkline(
            [
                (1_700_000_000_i64, 5.0),
                (1_700_000_060, 5.0),
                (1_700_000_120, 5.0),
            ],
            "load",
            |v| format!("{v}"),
        );
        assert!(s.has_data);
        assert!(!s.path_d.contains("NaN"));
        assert!(!s.path_d.contains("inf"));
        assert_eq!(s.peak_label, "5");
        assert_eq!(s.latest_label, "5");
    }

    #[test]
    fn build_sparkline_negative_values_handled() {
        // Load avg shouldn't go negative in practice, but mem % could
        // when total=0 (we coerce to 0.0). Make sure negatives
        // don't break the path.
        let s = build_sparkline(
            [
                (1_700_000_000_i64, -1.0),
                (1_700_000_060, 0.0),
                (1_700_000_120, 1.0),
            ],
            "load",
            |v| format!("{v:.1}"),
        );
        assert!(s.has_data);
        assert_eq!(s.latest_label, "1.0");
        assert_eq!(s.peak_label, "1.0");
        // Avg = (-1 + 0 + 1)/3 = 0
        assert_eq!(s.avg_label, "0.0");
    }

    fn node(label: &str) -> NodeStats {
        let mut n = offline_placeholder(label);
        n.agent_online = true;
        n.mem_total_kib = 1000;
        n.mem_used_kib = 400;
        n.node_disk_total_bytes = 1000;
        n.total_disk_bytes = 300;
        n.cpu_pct_x100 = 1_000;
        n
    }

    #[test]
    fn tone_for_thresholds_are_inclusive() {
        assert_eq!(tone_for(79, 80, 90), "");
        assert_eq!(tone_for(80, 80, 90), "warn");
        assert_eq!(tone_for(90, 80, 90), "err");
    }

    #[test]
    fn calm_node_has_no_tone_and_a_healthy_verdict() {
        let v = NodeView::from_stats(&node("s4"));
        assert_eq!(v.tone(), "");
        assert_eq!(v.mem_pct, 40);
        assert_eq!(v.disk_pct, 30);
        let verdict = build_verdict(&[v]);
        assert_eq!(verdict.tone, "ok");
        assert!(verdict.text.starts_with("Healthy"));
    }

    #[test]
    fn verdict_names_nodes_only_when_there_are_several_and_puts_errors_first() {
        let mut hot = node("web1");
        hot.mem_used_kib = 950; // 95% → err
        hot.oom_kills_24h = 2; // warn
        let single = build_verdict(&[NodeView::from_stats(&hot)]);
        assert_eq!(single.tone, "err");
        assert_eq!(
            single.text,
            "memory 95% used · 2 out-of-memory kills in 24 h"
        );

        let mut warm = node("web2");
        warm.total_disk_bytes = 850; // 85% → warn
        let mut down = node("web3");
        down.agent_online = false;
        let multi = build_verdict(&[NodeView::from_stats(&warm), NodeView::from_stats(&down)]);
        assert_eq!(multi.tone, "err");
        assert_eq!(multi.text, "web3: not answering · web2: disk 85% full");
    }

    #[test]
    fn verdict_caps_at_three_issues() {
        let mut n = node("a");
        n.mem_used_kib = 999;
        n.total_disk_bytes = 999;
        n.cpu_pct_x100 = 9_900;
        n.oom_kills_24h = 1;
        let v = build_verdict(&[NodeView::from_stats(&n)]);
        assert!(v.text.ends_with(" · +1 more"), "{}", v.text);
    }

    #[test]
    fn offline_node_reports_only_that_it_is_down() {
        let v = NodeView::from_stats(&offline_placeholder("x"));
        assert_eq!(v.issues.len(), 1);
        assert_eq!(v.tone(), "err");
    }
}

/// Deleting untracked backup files touches every tenant's backup directory on
/// a node, so it takes what the page itself takes (all-hostings monitoring)
/// plus the right to manage backups.
fn can_clean_backups(ctx: &AuthCtx) -> bool {
    ctx.can(Capability::MonitoringView) && ctx.scope_all() && ctx.can(Capability::BackupRun)
}

#[derive(Deserialize)]
pub struct UntrackedDeleteForm {
    /// The node whose disk holds the files ("local" for the master).
    #[serde(default)]
    node_id: String,
    domain: String,
    /// The stats view to return to.
    #[serde(default)]
    back: String,
}

/// POST /stats/backups/untracked/delete — remove one domain's untracked
/// backup files on one node. The node re-lists them itself; nothing about
/// which files go comes from the form beyond the domain.
pub async fn post_backup_untracked_delete(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    axum::Form(form): axum::Form<UntrackedDeleteForm>,
) -> Result<Response, AppError> {
    use axum::response::Redirect;
    let back = match form.back.trim() {
        "" | "cluster" => "cluster".to_string(),
        n => n.to_string(),
    };
    let page =
        |key: &str, msg: &str| format!("/stats?node={}&{key}={}", urlencode(&back), urlencode(msg));
    if !can_clean_backups(&ctx) {
        return Ok(Redirect::to("/").into_response());
    }
    let domain = form.domain.trim().to_string();
    if domain.is_empty() || domain.contains('/') {
        return Ok(Redirect::to(&page("flash_error", "no such site")).into_response());
    }
    let node = form.node_id.trim();
    let target =
        (!node.is_empty() && node != crate::dispatcher::LOCAL_NODE_SENTINEL).then_some(node);
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        target,
        Request::BackupUntrackedDelete {
            domain: domain.clone(),
        },
    )
    .await;
    let dest = match resp {
        Ok(RpcResponse::BackupUntrackedDelete { files, bytes }) if files > 0 => page(
            "flash",
            &format!(
                "{domain}: removed {files} untracked file{} — {} freed",
                if files == 1 { "" } else { "s" },
                fmt_bytes(&bytes)
            ),
        ),
        Ok(RpcResponse::BackupUntrackedDelete { .. }) => page(
            "flash",
            &format!("{domain}: nothing to remove — no untracked files left"),
        ),
        Ok(RpcResponse::Error(e)) => page("flash_error", &e.to_string()),
        Ok(_) => page("flash_error", "unexpected agent response"),
        // An agent from before this action cannot decode it.
        Err(e) => page(
            "flash_error",
            &format!(
                "the server could not do it ({e}) — update it first if it runs an older agent"
            ),
        ),
    };
    Ok(Redirect::to(&dest).into_response())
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
