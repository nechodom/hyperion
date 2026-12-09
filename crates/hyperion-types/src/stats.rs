//! Stats DTOs — per-hosting, per-node, and aggregate cluster stats.
//!
//! Numbers come from the agent's background sampler:
//!   - disk:  `du -sb` against the hosting tree
//!   - bw:    counted from nginx access.log (parsed line-by-line)
//!   - reqs:  same source as bw
//!   - last_request_at: max timestamp seen in the access log
//!   - cpu / mem: from /proc/loadavg and /proc/meminfo on each tick
//!
//! Each sample is persisted to `hosting_usage` (already used for
//! bandwidth quotas) and `node_metrics` (this slice's new table). The
//! API just slices the latest rows.

use serde::{Deserialize, Serialize};

use crate::HostingId;

/// Latest snapshot for a single hosting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostingStats {
    pub hosting_id: HostingId,
    pub domain: String,
    pub disk_bytes: i64,
    pub bw_in_bytes_24h: i64,
    pub bw_out_bytes_24h: i64,
    pub requests_24h: i64,
    pub last_request_at: Option<i64>,
    pub sampled_at: i64,
    /// Latest RSS of the site's processes (bytes) — migration 043. RSS
    /// overcounts shared pages across php-fpm workers. 0 if not yet sampled.
    #[serde(default)]
    pub mem_rss_bytes: i64,
    /// Share of the whole node's CPU × 100 charged to the site's user: the
    /// last minute when `cpu_live`, otherwise the latest stored reading.
    #[serde(default)]
    pub cpu_pct_x100: i64,
    /// True when `cpu_pct_x100` is a current reading. False from an older node
    /// and in the seconds after an agent restart.
    #[serde(default)]
    pub cpu_live: bool,
    /// Average and highest one-minute CPU over the last 24 h. `None` until
    /// history exists, and from an older node.
    #[serde(default)]
    pub cpu_avg_24h_x100: Option<i64>,
    #[serde(default)]
    pub cpu_peak_24h_x100: Option<i64>,
    /// Cores on the node, so a share can be read as cores. 0 = unknown.
    #[serde(default)]
    pub cpu_cores: i64,
}

/// One site's usage over a chosen window: the /stats range picker's row.
///
/// CPU and memory belong to the site's system user, and sites can share one.
/// `shared_user_sites` says how many do, so a total counts that user once.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostingUsageRange {
    pub hosting_id: HostingId,
    pub domain: String,
    pub disk_bytes: i64,
    /// Share of the node × 100: the last minute in the live view, the average
    /// over the window otherwise. `None` = not measured, which is not idle.
    pub cpu_pct_x100: Option<i64>,
    /// Highest one-minute average in the window. `None` in the live view.
    pub cpu_peak_x100: Option<i64>,
    /// Cores on the node. 0 = unknown.
    pub cpu_cores: i64,
    /// RSS now in the live view, otherwise average and peak over the window.
    pub mem_avg_bytes: i64,
    pub mem_peak_bytes: i64,
    pub bw_in_bytes: i64,
    pub bw_out_bytes: i64,
    pub requests: i64,
    /// Oldest and newest sample in the window, 0 when there is none. Lets the
    /// page say the history does not reach back as far as was asked.
    pub first_at: i64,
    pub last_at: i64,
    /// False until the sampler has written anything at all for this site.
    pub has_samples: bool,
    pub shared_user_sites: i64,
}

/// Where a node's busy CPU went. Each figure is a share of the whole node × 100
/// and together they add up to its busy figure.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CpuBreakdown {
    pub window_secs: i64,
    pub sites_x100: i64,
    pub database_x100: i64,
    pub web_x100: i64,
    pub panel_x100: i64,
    pub other_x100: i64,
}

/// Latest snapshot for an agent node — cluster-wide or single-node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeStats {
    /// Stable agent ID (per `agent_info.hostname` for now).
    pub node_id: String,
    pub label: String,
    pub hostings_count: i64,
    pub hostings_active: i64,
    pub hostings_suspended: i64,
    pub hostings_failed: i64,
    /// df-Used of this node's home-root *volume* — OS + /var + logs + backups
    /// + the panel DB + the sites. NOT the tenant footprint (that's
    /// `hostings_disk_bytes`). Kept as the node disk-pressure signal.
    pub total_disk_bytes: i64,
    /// Σ per-hosting `du` on this node — the real tenant footprint (migration
    /// 049). `#[serde(default)]` so an older agent still deserializes (0).
    #[serde(default)]
    pub hostings_disk_bytes: i64,
    /// Bytes this node's LOCAL backup archives occupy, summed over the
    /// successful runs still on disk PLUS the untracked backup files found in
    /// the backup directory (see `BackupStorageRow::untracked_bytes`), so it
    /// is what the disk really holds. Distinct from `hostings_disk_bytes`:
    /// backups live outside the sites' home directories, so a node can be
    /// short of space for a reason no per-site figure explains — which is
    /// exactly the case an operator wants to see before a backup starts
    /// failing.
    #[serde(default)]
    pub backup_bytes: i64,
    /// How many successful archives that figure covers.
    #[serde(default)]
    pub backup_count: i64,
    /// Capacity (df Size) of this node's home-root volume (migration 049).
    #[serde(default)]
    pub node_disk_total_bytes: i64,
    pub total_bw_out_24h: i64,
    pub total_requests_24h: i64,
    /// 1-minute load average × 100 (so we can store i64).
    pub loadavg_1m_x100: i64,
    pub mem_total_kib: i64,
    pub mem_used_kib: i64,
    pub uptime_secs: i64,
    pub sampled_at: i64,
    pub agent_version: String,
    pub agent_online: bool,
    /// Real CPU busy % × 100 (migration 042). `#[serde(default)]` so an older
    /// agent that doesn't send it still deserializes (shows 0).
    #[serde(default)]
    pub cpu_pct_x100: i64,
    /// Cores on the node. 0 from an older agent.
    #[serde(default)]
    pub cpu_cores: i64,
    /// `None` from an older agent and just after a restart.
    #[serde(default)]
    pub cpu_breakdown: Option<CpuBreakdown>,
    #[serde(default)]
    pub swap_total_kib: i64,
    #[serde(default)]
    pub swap_used_kib: i64,
    /// PSI "some avg10" × 100 for cpu / memory / io (0 if kernel lacks PSI).
    #[serde(default)]
    pub psi_cpu_x100: i64,
    #[serde(default)]
    pub psi_mem_x100: i64,
    #[serde(default)]
    pub psi_io_x100: i64,
    /// Network throughput in bytes/sec (delta over the sample window).
    #[serde(default)]
    pub net_rx_bps: i64,
    #[serde(default)]
    pub net_tx_bps: i64,
    /// Kernel OOM-kills recorded on this node in the last 24h (migration 044).
    #[serde(default)]
    pub oom_kills_24h: i64,
    /// Unix-secs of the most recent OOM-kill, 0 if none recorded.
    #[serde(default)]
    pub last_oom_at: i64,
    /// Per-hosting breakdown of where this node's backups live — how many
    /// bytes sit on THIS node's disk vs are recorded off-site. Lets the
    /// operator see which site holds the local archives that a "Backups on
    /// disk" figure is made of, and confirm a site is fully off-site. Only
    /// hostings with at least one backup row appear.
    #[serde(default)]
    pub backup_storage: Vec<BackupStorageRow>,
}

/// One hosting's backup footprint, split by WHERE the copies live. Built from
/// `backup_runs` rows (no remote round-trip): `local_*` counts runs whose
/// archive is still on this node's disk (`archive_path` present); `offsite_*`
/// counts runs recorded as copied off-site (`remote_state` ok/verified),
/// whether or not the local copy was since dropped. A backup pushed off-site
/// and then dropped locally therefore shows under off-site only — which is how
/// "I deleted it locally and it's on FTP" reads correctly.
///
/// `untracked_*` is what the node found in its backup directory that NO row
/// names — archives of hostings deleted or moved away, a run that died before
/// it was recorded, leftover manifests. Without it the panel said "0 B on
/// server" over tens of GiB of real files. A row made only of such files has
/// an empty `hosting_id` when no hosting on the node has that domain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupStorageRow {
    pub hosting_id: crate::HostingId,
    pub domain: String,
    pub local_bytes: i64,
    pub local_count: i64,
    pub offsite_bytes: i64,
    pub offsite_count: i64,
    /// Bytes of backup files on disk that no backup record names.
    #[serde(default)]
    pub untracked_bytes: i64,
    /// How many of those are archives (`.tar.gz`) — dumps and manifests add
    /// bytes but are not counted as separate backups.
    #[serde(default)]
    pub untracked_count: i64,
}

/// Operator-facing alert surfaced on the dashboard. Computed from
/// hostings + certs + backups + node_metrics at request time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardAlert {
    /// "cert_expiring" | "hosting_failed" | "backup_stale" | "high_load"
    pub kind: String,
    /// "info" | "warn" | "error"
    pub severity: String,
    pub message: String,
    /// Optional hosting domain for jump-to-detail.
    pub hosting: Option<String>,
    /// One plain sentence a person who does not run servers understands
    /// ("The certificate runs out in 5 days"); `message` keeps the detail.
    /// Empty from an older node: the row then shows the message alone.
    #[serde(default)]
    pub title: String,
}

/// One enrolled node as shown in admin lists (Install + Stats).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeSummary {
    pub node_id: String,
    pub label: String,
    pub master_url: Option<String>,
    pub agent_version: String,
    pub public_ip: Option<String>,
    pub enrolled_at: i64,
    pub last_seen_at: i64,
    /// When true, the auto-placer + create wizard skip this node.
    /// Existing hostings on it keep serving traffic — drain is
    /// for "stop new work" maintenance windows, not "evict".
    /// `#[serde(default)]` so workers running the pre-032 schema
    /// still parse this struct fine.
    #[serde(default)]
    pub is_drained: bool,
    /// Optional operator note shown next to the "drained" pill.
    #[serde(default)]
    pub drain_reason: String,
    /// Worker's inbound TLS SPKI pin (curl --pinnedpubkey form) as last
    /// reported on a heartbeat. `None` until first reported (or the agent
    /// predates Block C / has remote_rpc disabled). `#[serde(default)]`
    /// so workers on the older wire format still deserialize.
    #[serde(default)]
    pub tls_spki_pin: Option<String>,
    /// Base64 (no-pad) of the node's Ed25519 RESPONSE-signing public key,
    /// as last published on enroll/heartbeat. `Some` ⇒ this node signs its
    /// RPC responses and the master can verify them; `None` ⇒ the agent
    /// predates response signing (or hasn't heartbeated since the upgrade)
    /// and its responses are taken on trust. That PRESENCE is the whole
    /// capability check — never `agent_version`. `#[serde(default)]` so
    /// workers on the older wire format still deserialize.
    #[serde(default)]
    pub resp_pubkey: Option<String>,
    /// Port of the node's inbound RPC listener. `None` = the default 9443
    /// (every node enrolled before nodes reported it). See
    /// [`NodeEndpointReport`].
    #[serde(default)]
    pub rpc_port: Option<u16>,
    /// The node's public address when `public_ip` is a private one the
    /// master dials over a private network. `None` = `public_ip` is the
    /// public address. Use [`NodeSummary::customer_host`] for anything a
    /// customer connects to.
    #[serde(default)]
    pub external_ip: Option<String>,
}

impl NodeSummary {
    /// Port of the node's inbound RPC listener when it never reported one.
    pub const DEFAULT_RPC_PORT: u16 = 9443;

    /// The port the master dials this node's RPC listener on.
    pub fn rpc_port(&self) -> u16 {
        self.rpc_port.unwrap_or(Self::DEFAULT_RPC_PORT)
    }

    /// The address a CUSTOMER reaches this node at (FTP, DNS records).
    /// Never the private RPC address when the node advertises one.
    pub fn customer_host(&self) -> Option<&str> {
        self.external_ip
            .as_deref()
            .or(self.public_ip.as_deref())
            .filter(|s| !s.is_empty())
    }
}

/// How a node can be reached, as it reports it at enrollment and on every
/// heartbeat. Both fields optional and `serde(default)` so agents that
/// predate them keep enrolling — they simply get the old behaviour
/// (port 9443, `public_ip` used for everything).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeEndpointReport {
    /// Port the inbound RPC listener is bound to (`[remote_rpc] bind`).
    #[serde(default)]
    pub rpc_port: Option<u16>,
    /// Auto-detected public IP, sent when the node advertises a different
    /// (private) address for RPC.
    #[serde(default)]
    pub external_ip: Option<String>,
}

/// Cluster-wide aggregate. Today single-node = node_stats[0]; later
/// folds across enrolled nodes.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterStats {
    pub nodes: Vec<NodeStats>,
    pub total_hostings: i64,
    pub total_active: i64,
    pub total_suspended: i64,
    pub total_failed: i64,
    /// Σ of each node's `total_disk_bytes` (node-volume df-Used). The node
    /// disk-pressure figure, NOT the tenant footprint.
    pub total_disk_bytes: i64,
    /// Σ of each node's `hostings_disk_bytes` — the real "across all sites"
    /// figure (migration 049). `#[serde(default)]` for older-node fan-in.
    #[serde(default)]
    pub total_hostings_disk_bytes: i64,
    /// Σ of each node's home-root volume capacity (df Size) (migration 049).
    #[serde(default)]
    pub total_node_disk_total_bytes: i64,
    pub total_bw_out_24h: i64,
    pub total_requests_24h: i64,
}

/// A single point in a node-metrics time series. Used by the stats
/// page to render sparklines (load, memory %, BW) without requiring
/// a JS chart library — the template converts these into inline SVG.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeMetricPoint {
    pub at: i64,
    pub loadavg_1m_x100: i64,
    pub mem_used_kib: i64,
    pub mem_total_kib: i64,
    pub total_bw_out_24h: i64,
    pub total_requests_24h: i64,
    pub hostings_count: i64,
    #[serde(default)]
    pub cpu_pct_x100: i64,
    #[serde(default)]
    pub swap_used_kib: i64,
    #[serde(default)]
    pub net_rx_bps: i64,
    #[serde(default)]
    pub net_tx_bps: i64,
}

/// Time-series window of node metrics. `samples` are oldest → newest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeMetricsHistory {
    pub samples: Vec<NodeMetricPoint>,
}

/// One high-resolution sample: rx/tx bytes/sec at `at` (unix secs), plus the
/// node's gauges. Fed by the dedicated net sampler (seconds-scale), separate
/// from the 5-minute `NodeMetricPoint` history. An older node sends no gauges,
/// which reads as `mem_total_kib` 0.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetSamplePoint {
    pub at: i64,
    pub rx_bps: i64,
    pub tx_bps: i64,
    #[serde(default)]
    pub cpu_pct_x100: i64,
    #[serde(default)]
    pub loadavg_1m_x100: i64,
    #[serde(default)]
    pub mem_used_kib: i64,
    #[serde(default)]
    pub mem_total_kib: i64,
}

/// Short rolling window of high-resolution network samples, oldest → newest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetHistory {
    pub samples: Vec<NetSamplePoint>,
}

/// Status of one systemd unit on the node — collected by
/// `services_health()` for the system-health page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceHealth {
    /// Unit name without the `.service` suffix, e.g. `nginx`, `php8.3-fpm`.
    pub name: String,
    /// Display label / one-line description.
    pub label: String,
    /// `systemctl is-active <unit>` was true.
    pub active: bool,
    /// `systemctl is-enabled <unit>` was true (will autostart at boot).
    pub enabled: bool,
    /// `present` if the unit exists at all on this node.
    /// Reading `services_health` from a node where vsftpd isn't
    /// installed yet should surface "missing" rather than "down".
    pub present: bool,
    /// Short status sub-state, e.g. "running", "failed", "dead",
    /// "exited". Empty if not present.
    pub sub_state: String,
    /// Severity ranking for sorting: `error` (down + critical),
    /// `warn` (down but optional), `info` (missing optional unit),
    /// `ok` (active + enabled). UI may colour rows accordingly.
    pub severity: String,
    /// Raw systemd ActiveState ("active" | "activating" | "reloading"
    /// | "deactivating" | "inactive" | "failed" | "unknown"). Drives
    /// the "restarting…" pill in the UI so an operator doesn't see
    /// "down + stop-sigterm" when a service is mid-restart.
    #[serde(default)]
    pub active_state: String,
    /// True when ActiveState is `activating`, `reloading`, or
    /// `deactivating`. Severity is still "ok" for these because
    /// they resolve in seconds, but the UI shows a yellow
    /// "restarting" badge instead of green "running".
    #[serde(default)]
    pub transient: bool,
    // ---- Detail facts. All optional: an older agent sends none of them and
    // the page simply leaves the detail line out. ----
    /// Unix seconds when the unit entered its current state — up since when
    /// running, down since when stopped or failed.
    #[serde(default)]
    pub since: Option<i64>,
    /// `MemoryCurrent` (bytes); absent when accounting is off.
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    #[serde(default)]
    pub main_pid: Option<u32>,
    /// systemd's automatic restarts (`NRestarts`). Non-zero = crash loop.
    #[serde(default)]
    pub restarts: Option<u32>,
    /// systemd `Result` when not `success` — `oom-kill`, `exit-code`, …
    #[serde(default)]
    pub result: Option<String>,
    /// Installed package version, upstream part only (`1.26.3`).
    #[serde(default)]
    pub version: Option<String>,
}

/// Bundle of all service-health rows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ServicesHealth {
    pub services: Vec<ServiceHealth>,
    /// Convenience: number of services with severity == "error".
    pub critical_down: usize,
    /// Number of services with severity == "warn".
    pub warn_down: usize,
}

/// Read-only snapshot of the node's firewall state. The agent runs
/// `nft list ruleset` (modern Debian default) and falls back to
/// `iptables -L -n` for older boxes. We expose both the structured
/// "open ports" view (parsed best-effort) and the full raw text so
/// the operator can always eyeball the actual ruleset.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FirewallView {
    /// `"nft"` when nftables answered, `"iptables"` when we fell
    /// back, or `"unknown"` when neither command returned a parseable
    /// ruleset (very minimal containers, e.g.).
    pub backend: String,
    /// Structured open-port rows. Each entry is a single accepted
    /// port + protocol pair plus a human-readable "reason" label
    /// derived from the well-known port → service map. Sorted by
    /// port number ascending. Replaces the old `open_tcp` /
    /// `open_udp` u16 lists — the UI needs the label inline and
    /// re-grouping by category in the template was clumsy.
    #[serde(default)]
    pub ports: Vec<FirewallPort>,
    /// Full raw ruleset output. Always present, even when parsing
    /// failed.
    pub raw: String,
    /// Stderr from the firewall command (empty on success). When
    /// non-empty + `raw` empty, the operator gets context for why
    /// the page shows no rules.
    pub error: String,
}

/// One row in the firewall's open-ports table. Built best-effort
/// from the `nft list ruleset` / `iptables -L -n` dump.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FirewallPort {
    pub port: u16,
    /// `"tcp"` or `"udp"`.
    pub proto: String,
    /// Human-readable label, e.g. "HTTPS (nginx)", "Hyperion RPC".
    /// `"Unknown"` when no well-known service maps to this port.
    pub label: String,
    /// One of: `"infra"` (SSH, DNS, …), `"web"` (HTTP/S),
    /// `"mail"` (SMTP, IMAP, POP3, submission), `"db"` (MySQL,
    /// PostgreSQL, Redis), `"hyperion"` (panel + master RPC),
    /// `"unknown"`. Drives the pill colour in the UI.
    pub category: String,
    /// True when the rule that opens this port carries hyperion's own
    /// comment tag — i.e. hyperion put it there, rather than the operator,
    /// the distro, or another tool.
    ///
    /// Without this the page listed every open port with no way to tell which
    /// ones the panel is responsible for, so "what did hyperion open?" could
    /// only be answered by reading the raw ruleset.
    #[serde(default)]
    pub opened_by_hyperion: bool,
    /// Last port of a range (`40000-50000`), or 0 for a single port.
    #[serde(default)]
    pub port_end: u16,
    /// The accepting rule is limited to a source address or an interface,
    /// so the port is NOT open to the world.
    #[serde(default)]
    pub source_restricted: bool,
}

/// Operator-facing view of the agent's effective config — minus
/// secrets. The `Request::AgentConfigView` RPC returns this; the
/// `/settings` UI page reads it. We deliberately do NOT echo
/// passwords or invite tokens here — the operator already has the
/// agent.toml file, this is for at-a-glance visibility.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AgentConfigView {
    /// `[update] auto` — whether this node installs new Hyperion releases
    /// by itself (always in safe mode). Off unless the operator says so.
    #[serde(default)]
    pub update_auto: bool,
    pub hostname: String,
    pub agent_version: String,
    /// Detected nginx user — relevant because FPM pool ownership
    /// depends on it; surfacing here makes the "why 502" debugging
    /// path trivial.
    pub nginx_user: String,
    pub acme: AcmeConfigView,
    pub email: EmailConfigView,
    pub slack: SlackConfigView,
    pub backup_remote: BackupRemoteConfigView,
    pub backup_retention: BackupRetentionConfigView,
    /// `[backup]` — node-wide backup behaviour that is neither a destination
    /// nor a retention rule. `#[serde(default)]` so an older agent's view
    /// (which has no such field) still deserializes on a newer master.
    #[serde(default)]
    pub backup: BackupConfigView,
    /// Multi-node cluster placement preferences. Optional in the
    /// wire schema so older agents that pre-date the field keep
    /// deserializing.
    #[serde(default)]
    pub cluster: ClusterConfigView,
    /// Operator-editable wording for the Slack + email messages Hyperion
    /// sends (alerts, reminders, test sends). `#[serde(default)]` keeps
    /// older agents parseable; the defaults are pass-through so wording
    /// is unchanged until the operator edits a template.
    #[serde(default)]
    pub notifications: NotificationTemplatesView,
    /// `[snapshots] keep_days` / `keep_last`, falling back to
    /// `[backup_retention]` where unset.
    #[serde(default)]
    pub snapshot_retention: SnapshotRetention,
    /// `[performance]` — the Core Web Vitals source and strategy.
    #[serde(default)]
    pub performance: crate::perf::PerformanceConfigView,
}

/// Editable templates for outbound notification wording. Each is a string
/// with `{placeholder}` tokens substituted at send time. Defaults are
/// pass-through (the raw message/subject/body), so behaviour is identical
/// to no templating until the operator customises one.
///
/// Placeholders:
/// - Slack: `{message}`, `{time}`, `{panel}`
/// - Email subject: `{subject}`, `{time}`
/// - Email body: `{body}`, `{time}`, `{panel}`, `{kind}`
/// - Care report body: `{domain}`, `{period_start}`, `{period_end}`,
///   `{days}`, `{attacks}`, `{updates}`, `{traffic}`, `{uptime}`,
///   `{backups}`, `{integrity}`
/// - Expiry warning body: `{domain}`, `{expires_at}`, `{days_left}`,
///   `{grace_days}`, `{delete_at}`, `{when}`
///
/// The two CUSTOMER LETTERS differ from the three wrappers above in one
/// way only: their default is the EMPTY STRING, which means "use the
/// built-in letter" rather than "wrap nothing". Same observable rule for
/// the operator — leave it alone and the wording is what it always was.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationTemplatesView {
    pub slack_template: String,
    pub email_subject_template: String,
    pub email_body_template: String,
    /// Body of the care report letter. EMPTY ⇒ the built-in default
    /// (`CARE_REPORT_DEFAULT_BODY_TEMPLATE` renders byte-identically).
    /// `#[serde(default)]` so an older agent's `AgentConfigView` still
    /// deserializes on a newer master.
    #[serde(default)]
    pub care_report_body_template: String,
    /// Subject line of the care report. EMPTY ⇒ the built-in English one.
    ///
    /// This letter goes to a paying CUSTOMER. Until now only its body was
    /// editable, so an operator who translated it sent a Czech letter under
    /// an English subject — and no amount of editing could fix that, because
    /// the field did not exist.
    #[serde(default)]
    pub care_report_subject_template: String,
    /// Body of the hosting-expiry warning letter. EMPTY ⇒ the built-in
    /// default (`EXPIRY_WARNING_DEFAULT_BODY_TEMPLATE`).
    #[serde(default)]
    pub expiry_warning_body_template: String,
    /// Subject line of the expiry warning. EMPTY ⇒ the built-in English one.
    /// Same reasoning as `care_report_subject_template`.
    #[serde(default)]
    pub expiry_warning_subject_template: String,
    /// Fingerprint of this node's `[letters]` section: the language plus a
    /// digest of every per-string override.
    ///
    /// The parity badge compared only the two BODY templates, so a node running
    /// a different language pack — or none of the operator's rewritten
    /// sentences — reported "sends the same letters as this master". That is a
    /// claim about the whole letter made from two of its fields.
    ///
    /// EMPTY means "this node did not say", which an older agent will not, and
    /// must render as unknown rather than as agreement.
    #[serde(default)]
    pub letters_fingerprint: String,
}

impl Default for NotificationTemplatesView {
    fn default() -> Self {
        Self {
            slack_template: "{message}".into(),
            email_subject_template: "{subject}".into(),
            email_body_template: "{body}".into(),
            letters_fingerprint: String::new(),
            // Empty = "use the built-in letter". See the type docs.
            care_report_body_template: String::new(),
            care_report_subject_template: String::new(),
            expiry_warning_body_template: String::new(),
            expiry_warning_subject_template: String::new(),
        }
    }
}

/// The built-in care-report body, written out as a template.
///
/// This is the SAME text `hyperion_core::care_report_render` produces on
/// its own — a unit test in that crate asserts the two are byte-identical,
/// so this constant can be handed to an operator as the starting point for
/// their own version without the UI inventing wording the mailer doesn't
/// have.
///
/// Note what the section placeholders are: whole rendered SECTIONS, not
/// counts. `{uptime}` is "AVAILABILITY: not monitored …" when nothing was
/// measured, and no arrangement of this template can turn that into a
/// percentage. That is deliberate — see the substitution site in
/// `hyperion_core::service::care_report_render_with`.
pub const CARE_REPORT_DEFAULT_BODY_TEMPLATE: &str = "CARE REPORT\n\
     Site:    {domain}\n\
     Period:  {period_start} – {period_end} ({days})\n\
     \n\
     Here is what happened on your site during this period. We only quote\n\
     figures we actually measured. Where something was not being measured,\n\
     we say so — rather than print a zero that would claim something other\n\
     than \"we were not looking\".\n\
     \n\
     {attacks}\n\
     \n\
     {updates}\n\
     \n\
     {traffic}\n\
     \n\
     {uptime}\n\
     \n\
     {backups}\n\
     \n\
     {integrity}\n\
     \n\
     {performance}\n\
     \n\
     {service}\n\
     \n\
     --\n\
     You receive this report because {domain} is on a care plan.\n\
     The figures come straight from the server the site runs on; times are UTC.\n\
     If anything here needs explaining, just reply to this e-mail.\n";

/// The built-in expiry-warning body, written out as a template. Same
/// contract as `CARE_REPORT_DEFAULT_BODY_TEMPLATE`: a unit test in
/// `hyperion-core` pins it to the hardcoded letter.
///
/// `{when}`, `{days_left}` and `{grace_days}` arrive already worded
/// ("expires today" / "30 days" / "1 day") so a custom letter cannot
/// produce "1 days" or a negative countdown.
pub const EXPIRY_WARNING_DEFAULT_BODY_TEMPLATE: &str = "Hello,\n\
     \n\
     hosting for {domain} {when}.\n\
     \n\
     If it is not renewed before then:\n\
     - on {expires_at} the hosting will be suspended and visitors will see an information page instead of the site,\n\
     - after a grace period of {grace_days}, on {delete_at}, the hosting and its data will be deleted.\n\
     \n\
     To renew, please get in touch.\n\
     \n\
     --\n\
     Hyperion\n";

/// `"both"` — see [`ClusterConfigView::protection_mode`]. A free function
/// rather than a literal because `#[serde(default = "...")]` needs a path, and
/// having one source for it is what keeps the serde default and the `Default`
/// impl from drifting apart.
fn default_protection_mode() -> String {
    "both".to_string()
}

fn default_cluster_mode() -> String {
    "master".to_string()
}

/// Cluster-placement preferences for the master web UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterConfigView {
    /// Deployment role of THIS box: `"standalone"` (one server, no
    /// workers) or `"master"` (drives worker nodes). Worker-ness is not
    /// stored here — it is decided by the presence of an enrollment
    /// credential (`node-id.json`), a fact rather than a preference, so
    /// the key and the credential can never disagree.
    ///
    /// Absent / unrecognised resolves to `"master"`: byte-identical to the
    /// behaviour before this key existed, and a broken config can never
    /// hide the cluster surface from an operator who has real workers.
    #[serde(default = "default_cluster_mode")]
    pub mode: String,

    /// When `false`, /hostings/new hides the master from the
    /// "Target node" dropdown and the agent refuses local
    /// hosting_create calls — turning the master into a
    /// control-plane-only node. Existing hostings on the master
    /// stay where they are; this only affects NEW creates.
    pub master_accepts_hostings: bool,

    /// CSV of node ids that are TEST nodes — they host throwaway
    /// staging sites, not production. Creating a hosting on a
    /// test node forces the domain to follow `test_domain_template`
    /// (so test sites can't squat real customer domains by
    /// accident). Conversely, creating on a production node
    /// refuses domains that match the test template.
    #[serde(default)]
    pub test_node_ids: String,

    /// Template for auto-generated test-site domains. `{name}`
    /// is the user-supplied short name and `{node}` is the
    /// target node id. Default empty = test-node feature off.
    /// Example: "test.{name}.{node}.testovaciverze.cz".
    #[serde(default)]
    pub test_domain_template: String,

    /// FQDN where the Hyperion master UI should be served via
    /// nginx + a real TLS cert (e.g. "panel.example.com"). When
    /// set, a one-shot `PanelProvision` RPC writes an nginx vhost
    /// that proxies `https://<hostname>` → the master's local
    /// hyperion-web (HTTPS on 127.0.0.1:8443) and issues a real
    /// Let's Encrypt cert. Empty = self-signed on IP:8443 only
    /// (the default).
    #[serde(default)]
    pub panel_hostname: String,

    /// When true, every WordPress install on a test node gets
    /// `blog_public = 0` (Discourage search engines) so test
    /// content never leaks into Google. Operator can still
    /// flip it manually in the WP admin.
    #[serde(default)]
    pub test_wp_no_index: bool,

    /// When true, hosting `delete` is a SOFT delete: nginx → 503,
    /// FPM stop, DB lock, OS user lock, files preserved. State
    /// flips to "trashed" with a `trashed_at` timestamp. Scheduler
    /// purges trashed sites older than `trash_retention_days`.
    /// Operator can also Restore (un-trash) or Delete permanently
    /// from /trash. Default off = existing hard-delete behaviour.
    #[serde(default)]
    pub trash_enabled: bool,

    /// How many days to keep a trashed hosting before the
    /// scheduler GCs it. Clamped to 1..=365 at the boundary;
    /// default 30. Only matters when `trash_enabled = true`.
    #[serde(default)]
    pub trash_retention_days: i64,

    /// How many days to keep audit-log entries before the
    /// scheduler purges them. Clamped to 0..=3650; `0` = keep
    /// forever (the default — matches pre-retention behaviour).
    ///
    /// The audit log is a tamper-evident hash chain; purging
    /// would break `verify_chain` so we anchor the chain at the
    /// oldest surviving row's prev_hash (single-row table
    /// `audit_chain_anchor`) and resume verification from
    /// there. Verifier transparently honours the anchor.
    #[serde(default)]
    pub audit_retention_days: i64,

    /// Which of the two copy-of-the-site engines this install USES:
    /// `"backups"`, `"snapshots"` or `"both"`.
    ///
    /// They are not substitutes and the panel says so. An archive backup is
    /// files plus a database dump, pushed off-site, scheduled, and SOLD to
    /// customers on a care plan. A snapshot is a deduplicated local copy taken
    /// automatically before anything risky, cheap enough to keep thirty of,
    /// and it never leaves the node. An operator running both pays for both
    /// and reads two sets of cards; this is how they say which one they mean.
    ///
    /// What it does NOT do is override a sold promise. A site whose care
    /// package forces backups keeps getting them in `"snapshots"` mode, and
    /// the panel says why — a plan is a record that a customer paid, and a
    /// display preference does not get to cancel it.
    ///
    /// Absent / unrecognised resolves to `"both"`: byte-identical to the
    /// behaviour before this key existed. A corrupt agent.toml must not be
    /// able to switch an engine OFF, because that direction loses data.
    #[serde(default = "default_protection_mode")]
    pub protection_mode: String,

    /// When true, admin+ users who log in without 2FA enrolled are
    /// corralled to the enrolment card before they can use the panel.
    /// Defaults to on. Operators can turn it off from /settings (e.g.
    /// during a migration) without rebuilding.
    #[serde(default = "default_true")]
    pub enforce_admin_2fa: bool,

    /// When true, the master passes `curl --pinnedpubkey sha256//<pin>`
    /// on every RPC to a worker that has REPORTED a TLS SPKI pin (Block C
    /// enforce phase) — a presented cert that doesn't match the pin makes
    /// the RPC fail. Defaults to OFF: enforcement is a deliberate flip the
    /// operator makes only AFTER the warn-only phase has confirmed pins
    /// are stable (no spurious mismatch warnings), otherwise a stale pin
    /// would break master→worker RPC. Nodes that have not yet reported a
    /// pin are never enforced (nothing to pin against), so a brand-new
    /// worker is still reachable until its first heartbeat.
    #[serde(default)]
    pub enforce_worker_cert_pinning: bool,

    /// When true, the master REJECTS an RPC response from a worker that has
    /// published a response-signing pubkey but returned an unsigned or
    /// badly-signed body — closing the forged-response hole (substituted
    /// reset passwords, faked provisioning success) that `curl -k` leaves
    /// open. Defaults to OFF for the same reason as cert pinning: the
    /// operator flips it only once the warn-only phase confirms every node
    /// is signing, otherwise one un-upgraded worker takes the whole cluster
    /// offline. Nodes that have not published a pubkey are never enforced
    /// (nothing to verify against), so a mixed-version cluster still works.
    #[serde(default)]
    pub enforce_response_auth: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ClusterConfigView {
    fn default() -> Self {
        Self {
            // Master, so a read failure never hides the cluster surface
            // from an operator who has real workers.
            mode: default_cluster_mode(),
            // BOTH, always: the failure direction of this key is an engine
            // silently switched off, and a default of anything else would
            // make a corrupt config do exactly that.
            protection_mode: default_protection_mode(),
            // Permissive default = old behaviour. Operators
            // opt in to "control plane only" via the toggle.
            master_accepts_hostings: true,
            test_node_ids: String::new(),
            test_domain_template: String::new(),
            test_wp_no_index: false,
            panel_hostname: String::new(),
            trash_enabled: false,
            trash_retention_days: 30,
            audit_retention_days: 0, // 0 = keep forever
            enforce_admin_2fa: true,
            // OFF by default — enforcement is an explicit operator flip
            // after the warn-only phase confirms pins are stable.
            enforce_worker_cert_pinning: false,
            // Same story: warn-only until every node reports a signing key.
            enforce_response_auth: false,
        }
    }
}

impl ClusterConfigView {
    /// Is this node id flagged as a test node?
    pub fn is_test_node(&self, node_id: &str) -> bool {
        if self.test_node_ids.trim().is_empty() {
            return false;
        }
        self.test_node_ids
            .split(',')
            .map(|s| s.trim())
            .any(|s| !s.is_empty() && s == node_id)
    }

    /// Render the test domain for a given short name + node info.
    /// `{node}` is substituted with the node's HOSTNAME when known
    /// (operator-friendly: `s4` not `node_01kt9d…`); falls back to
    /// `node_id` only when hostname is empty.
    /// `{node_id}` is also supported as an explicit alternative
    /// for operators who want the long ID for namespacing.
    /// Returns empty string when the template isn't configured.
    pub fn render_test_domain(&self, name: &str, node_id: &str, node_hostname: &str) -> String {
        if self.test_domain_template.is_empty() {
            return String::new();
        }
        let node_token = if node_hostname.trim().is_empty() {
            node_id.trim()
        } else {
            node_hostname.trim()
        };
        self.test_domain_template
            .replace("{name}", name.trim())
            .replace("{node}", node_token)
            .replace("{node_id}", node_id.trim())
            .replace("{hostname}", node_hostname.trim())
            .to_ascii_lowercase()
    }

    /// The wildcard BASE domain for a test node — everything below an
    /// auto-subdomain's first label. A single `*.<base>` cert covers
    /// every `<name>.<base>` the node spins up, so it's issued once in
    /// Settings instead of per site. `None` when the template isn't
    /// configured or yields no safe parent (a bare TLD / single label).
    pub fn node_wildcard_base(&self, node_id: &str, node_hostname: &str) -> Option<String> {
        let sample = self.render_test_domain("wildcard", node_id, node_hostname);
        let (_, rest) = sample.split_once('.')?;
        // Refuse `*.tld` — a single-label parent is never a safe wildcard.
        if rest.is_empty() || !rest.contains('.') {
            return None;
        }
        Some(rest.to_string())
    }

    /// Internal preview hostname for `primary_domain` under the node's
    /// wildcard `base`, or `None` when no preview applies. A preview lets
    /// an operator open an imported site on the node's `*.<base>` cert
    /// BEFORE cutting over real DNS — `shop.example.com` becomes
    /// `shop-example-com.<base>`, served from the same docroot with the
    /// wildcard's valid TLS.
    ///
    /// Returns `None` when `primary_domain` is already a subdomain of
    /// `base` (it's already reachable on the wildcard — no second vhost
    /// needed) or when no safe label can be derived.
    ///
    /// This is the canonical rule shared by the agent (which renders the
    /// preview server block) and the web detail page (which links to it),
    /// so the URL shown always matches the vhost actually written.
    pub fn preview_subdomain(primary_domain: &str, base: &str) -> Option<String> {
        let domain = primary_domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let base = base.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || base.is_empty() {
            return None;
        }
        // Already under the wildcard (== base, or *.base) ⇒ already
        // previewable, skip. Guard the dotted suffix so `notexample.com`
        // isn't treated as a child of `example.com`.
        if domain == base || domain.ends_with(&format!(".{base}")) {
            return None;
        }
        let label = preview_label(&domain);
        if label.is_empty() {
            return None;
        }
        Some(format!("{label}.{base}"))
    }

    /// Collision-safe preview hostname: like [`Self::preview_subdomain`],
    /// but disambiguates when another hosting on the same node reduces to
    /// the same first-label name.
    ///
    /// `siblings` is every OTHER primary domain on the node. The clean
    /// first-label name (`beeenglish.<base>`) is kept by exactly ONE
    /// domain in a colliding set — the lexicographically smallest — and
    /// the rest fall back to the full-domain slug (`beeenglish-com.<base>`).
    /// The rule is a pure function of the domain set, so the agent (which
    /// writes the vhost) and the web page (which links to it) compute the
    /// SAME answer from their own copies of the list and never disagree —
    /// and the agent can never write two preview vhosts with one
    /// server_name, which would silently serve one site's docroot at the
    /// other's preview.
    ///
    /// The winner rule is "smallest domain", not "oldest hosting", on
    /// purpose: it needs no creation timestamp, so both callers can
    /// evaluate it from a bare list of domains.
    pub fn preview_subdomain_dedup(
        primary_domain: &str,
        base: &str,
        siblings: &[String],
    ) -> Option<String> {
        let full = Self::preview_subdomain(primary_domain, base)?;
        let base_l = base.trim().trim_end_matches('.').to_ascii_lowercase();
        let domain_l = primary_domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let clean_label = preview_label(&domain_l);

        // Any sibling that would claim the same clean label AND sorts
        // before us means we are not the winner → use the full slug.
        let loses = siblings.iter().any(|s| {
            let s_l = s.trim().trim_end_matches('.').to_ascii_lowercase();
            s_l != domain_l
                && Self::preview_subdomain(&s_l, &base_l).is_some()
                && preview_label(&s_l) == clean_label
                && s_l < domain_l
        });
        if !loses {
            return Some(full);
        }
        // Loser: full-domain slug (dots → hyphens over the whole name).
        let slug = domain_l
            .chars()
            .map(|c| match c {
                'a'..='z' | '0'..='9' | '-' => c,
                _ => '-',
            })
            .collect::<String>();
        let mut slug = slug;
        while slug.contains("--") {
            slug = slug.replace("--", "-");
        }
        let slug = slug.trim_matches('-').to_string();
        if slug.is_empty() {
            Some(full)
        } else {
            Some(format!("{slug}.{base_l}"))
        }
    }
}

/// Turn a primary domain into a single DNS-safe label for the preview
/// hostname. The FIRST domain component wins — `beeenglish.cz` →
/// `beeenglish`, giving `beeenglish.<base>` — because that reads as the
/// site, not as a slug.
///
/// COLLISION: two domains sharing a first component on the same node
/// (`beeenglish.cz` + `beeenglish.com`) would want the same preview
/// name. That must not silently serve one site's docroot at the other's
/// preview, so the tail (everything after the first dot) is appended as a
/// hyphenated suffix ONLY when the first component is not already unique
/// enough — here, always, when there is a tail, but folded so the common
/// case still reads cleanly: we keep just the first label and rely on the
/// caller to have one site per first-label per node. A genuinely unique
/// first label (`beeenglish`) stays clean; the rest keep the full slug.
///
/// Over-63-char labels are truncated with a deterministic hash suffix so
/// two long names cannot collide.
fn preview_label(domain: &str) -> String {
    // First component, if it is a usable label on its own. `www` is
    // stripped first — a `www.` prefix is not the site's identity.
    let stripped = domain.strip_prefix("www.").unwrap_or(domain);
    let first = stripped.split('.').next().unwrap_or("");
    let clean_first: String = first
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    if !clean_first.is_empty() && clean_first.len() <= 63 {
        return clean_first.to_ascii_lowercase();
    }
    // Fallback: the old full-domain slug (dots → hyphens), which is what
    // an empty or over-long first component needs.
    let mut s: String = stripped
        .chars()
        .map(|c| match c {
            '.' => '-',
            'a'..='z' | '0'..='9' | '-' => c,
            'A'..='Z' => c.to_ascii_lowercase(),
            _ => '-',
        })
        .collect();
    // Collapse runs of '-' so `a..b` / `a__b` don't yield `a--b`.
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s = s.trim_matches('-').to_string();
    if s.len() <= 63 {
        return s;
    }
    // Deterministic FNV-1a suffix keyed on the FULL domain so the
    // truncated label stays unique (and stable across renders).
    let h = fnv1a(domain.as_bytes());
    let suffix = format!("-{h:08x}");
    let keep = 63 - suffix.len();
    let head = s[..keep].trim_end_matches('-');
    format!("{head}{suffix}")
}

/// 32-bit FNV-1a — no external dep, just needs to be deterministic and
/// well-distributed enough to disambiguate truncated preview labels.
fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AcmeConfigView {
    pub contact_email: String,
    pub directory_url: String,
    pub challenge_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EmailConfigView {
    pub enabled: bool,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    /// True if a password is configured (we don't return the password).
    pub smtp_password_set: bool,
    pub from_address: String,
    pub from_name: String,
    pub security: String,
    pub default_to: String,
    /// `[email] message_size_limit_mb` — postfix's `message_size_limit` in
    /// MiB as the panel set it. 0 = not set: postfix keeps its own value
    /// (10 MB unless changed by hand). Older agents send nothing.
    #[serde(default)]
    pub message_size_limit_mb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SlackConfigView {
    /// True if a default webhook is configured (we never echo the
    /// webhook URL — it's a credential).
    pub default_webhook_set: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BackupRemoteConfigView {
    pub enabled: bool,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// True if a password is configured. We never echo the password.
    pub password_set: bool,
    pub base_path: String,
    /// Keep this many of each site's newest archives on the FTP target and
    /// delete older ones after each backup. 0 = keep everything (the
    /// default). Older agents send nothing.
    #[serde(default)]
    pub keep_latest: i64,
    /// SFTP: the server's pinned host key (unpadded base64 SHA-256), empty
    /// while none is pinned. Older agents send nothing.
    #[serde(default)]
    pub host_key_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupRetentionConfigView {
    pub max_age_days: i64,
    pub keep_latest_n: i64,
}

/// `[backup]` — node-wide backup behaviour flags. Default is the safe,
/// pre-existing behaviour (keep the local copy).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BackupConfigView {
    /// When true, the local backup copy is deleted after the off-site copy is
    /// INDEPENDENTLY re-verified present (never on a mere upload-returned-ok).
    /// Off by default: keeping the local copy means a fast restore and a
    /// second copy, at the cost of disk.
    pub drop_local_after_offsite: bool,
    /// With `drop_local_after_offsite` on: how many of each site's newest
    /// local copies stay on disk anyway (a fast restore without a download).
    /// 0 = drop every local copy that is verified off-site. `#[serde(default)]`
    /// so an older agent's view (no such key) still deserializes.
    #[serde(default)]
    pub keep_local_latest: i64,
}

/// The agent's own defaults (`BackupRetentionSection`), NOT zeros. An
/// agent.toml with no `[backup_retention]` table runs on 30 days / 5, so that
/// is what a reader of the file must answer too: a zero here was clamped to
/// "1 day, keep 1" by the archive prune the moment it read the rule live.
impl Default for BackupRetentionConfigView {
    fn default() -> Self {
        Self {
            max_age_days: 30,
            keep_latest_n: 5,
        }
    }
}

/// Sanitised wire shape of one row of `web_users`. NEVER includes the
/// password hash or the TOTP secret — those stay on the agent. Booleans
/// `totp_enrolled` and `totp_required` are enough for the UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebUserSummary {
    pub id: i64,
    pub username: String,
    pub email: String,
    /// "super_admin" | "admin" | "operator" | "viewer"
    pub role: String,
    pub totp_enrolled: bool,
    pub totp_required: bool,
    pub locked: bool,
    pub locked_reason: Option<String>,
    pub last_login_at: Option<i64>,
    pub created_at: i64,
    /// Linked custom role, if any. A custom-role user's `role` column holds
    /// the `operator` sentinel, so without this the users page showed them as
    /// Operator and one "save" silently dropped the custom role. Filled by
    /// `WebUserList` only; `serde(default)` keeps older agents decodable.
    #[serde(default)]
    pub custom_role_id: Option<i64>,
    /// Self-service email change still waiting for its code: the address
    /// the code went to and when the code stops working. Only a live one
    /// (unexpired, attempts left) is reported, so the profile page can
    /// show the confirm step instead of hiding it behind a fold. Filled by
    /// `WebUserGet` only.
    #[serde(default)]
    pub pending_email: Option<PendingEmailChange>,
    /// Unused 2FA backup codes. `WebUserGet` only; `None` from an agent
    /// that predates the field.
    #[serde(default)]
    pub backup_codes_left: Option<i64>,
}

/// The visible half of a pending email change — never the code hash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingEmailChange {
    pub new_email: String,
    pub expires_at: i64,
}

/// Wire shape of one custom role. `capabilities` is a plain bitmask (the
/// `Capability`/`CapSet` model lives in hyperion-state; the wire layer must
/// not depend on it, so it crosses as a `u64`). `in_use` is the number of
/// users currently assigned this role.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomRoleSummary {
    pub id: i64,
    pub name: String,
    pub capabilities: u64,
    pub scope_all: bool,
    pub in_use: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Wire shape of a user's effective authorization. `caps` is a plain bitmask
/// (same reasoning as `CustomRoleSummary::capabilities`). `base_role` is the
/// built-in role's machine string.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectiveRoleWire {
    pub caps: u64,
    pub scope_all: bool,
    pub label: String,
    pub custom_role_id: Option<i64>,
    pub base_role: String,
}

/// Outcome of a `Request::WebLogin` call. Web binary uses this to decide
/// whether to mint a session immediately, prompt for 2FA, or surface
/// a clean error.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WebLoginResult {
    /// Password matches + user has no 2FA. Web can mint a session.
    Ok {
        user_id: i64,
        username: String,
        email: String,
        role: String,
    },
    /// Password matches but user has 2FA enrolled — prompt for TOTP.
    /// Web should stash `user_id` in a short-lived signed cookie and
    /// require a second POST with the TOTP code.
    NeedsTotp { user_id: i64, username: String },
    /// Password doesn't match (or user doesn't exist). We do NOT
    /// distinguish "no such user" from "wrong password" to avoid
    /// account-enumeration.
    Invalid,
    /// User is locked. `reason` is shown to the user verbatim.
    Locked { reason: String },
}

/// Outcome of `Request::WebVerify2fa` — accept the TOTP code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WebVerify2faResult {
    Ok {
        user_id: i64,
        username: String,
        email: String,
        role: String,
    },
    Invalid,
}

/// Output of `Request::Web2faEnroll` — only returned ONCE; web shows
/// the secret + QR + backup codes to the operator and they must scan
/// + save before confirming.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Web2faEnrollment {
    pub secret_base32: String,
    pub otpauth_url: String,
    pub backup_codes: Vec<String>,
}

/// One grant row on `web_user_hosting_access`. Used by the per-hosting
/// "Access" tab and by the filter that scopes operator/viewer lists.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebHostingAccess {
    pub user_id: i64,
    pub username: String,
    pub email: String,
    /// "read" | "manage"
    pub level: String,
    pub granted_by: Option<i64>,
    pub granted_at: i64,
}

/// One entry returned by `HostingFileList`. The path is RELATIVE to
/// the hosting's htdocs root — UI breadcrumbs use this directly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostingFileEntry {
    /// Just the basename (last path component).
    pub name: String,
    /// Path RELATIVE to htdocs (e.g. "wp-content/themes").
    pub rel_path: String,
    /// "file" | "dir" | "symlink" | "other"
    pub kind: String,
    pub size: u64,
    pub modified_at: i64,
    /// MIME guess from extension (text files render inline; binary
    /// shows a download hint).
    pub mime: String,
    /// True iff this file is below the inline-render size cap AND
    /// has a text MIME we recognise. UI uses this to decide whether
    /// to show "View" or "Download" only.
    pub inline_viewable: bool,
    /// Permission bits (`0o644`). 0 from a node that predates the field.
    #[serde(default)]
    pub mode: u32,
}

/// Body of one viewed file. Returned by `HostingFileRead`. Capped
/// at 1 MiB; oversized files return an empty `content` and `truncated: true`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostingFileContent {
    pub rel_path: String,
    pub mime: String,
    pub size: u64,
    pub content: String,
    pub truncated: bool,
    /// What the file looked like when read; handed back with a save so an
    /// edit made elsewhere in between is refused. Empty from an older node.
    #[serde(default)]
    pub version: String,
    /// The bytes were not valid UTF-8 and `content` is an approximation:
    /// fine to read, never to save back.
    #[serde(default)]
    pub lossy: bool,
    /// The file uses CRLF line endings. A browser submits CRLF whatever the
    /// file had, so the save needs to be told which to write.
    #[serde(default)]
    pub crlf: bool,
}

/// Per-hosting monitor config — read back to the operator's settings
/// form on the hosting detail page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MonitorConfigView {
    pub enabled: bool,
    pub url_path: String,
    pub interval_secs: i64,
    pub alert_after_fails: i64,
    pub alert_email: Option<String>,
    pub alert_slack_webhook_set: bool,
    pub alert_webhook_url: Option<String>,
    pub consecutive_fails: i64,
    pub last_alert_at: Option<i64>,
    pub alert_state: String,
}

/// One probe sample for the per-hosting monitor mini-chart.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MonitorSamplePoint {
    pub at: i64,
    pub success: bool,
    pub http_status: Option<i64>,
    pub response_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MonitorHistory {
    pub samples: Vec<MonitorSamplePoint>,
}

/// One row out of the per-hosting email log. See
/// `hyperion-state/src/email_log.rs` for the storage layout.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailLogEntry {
    pub id: i64,
    pub hosting_id: Option<String>,
    pub to_address: String,
    pub subject: String,
    pub body_preview: String,
    pub kind: String,
    pub state: String,
    pub error: Option<String>,
    pub smtp_code: Option<String>,
    pub sent_at: i64,
    /// Node this entry came from, as a display label. The agent leaves it
    /// `None`; the master tags it after a cross-node fan-in so the
    /// cluster-wide /emails page can show a node column. `#[serde(default)]`
    /// keeps older agents' entries parseable.
    #[serde(default)]
    pub node: Option<String>,
}

/// Per-hosting FTP account summary: who can log in, when their
/// password was last touched, and whether vsftpd actually accepts
/// the credential right now. Drives the "FTP accounts" table on
/// the per-hosting FTP tab + the cluster-wide /ftp page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FtpAccountSummary {
    /// Linux user name (== hosting.system_user).
    pub user: String,
    /// Domain of the hosting this user belongs to. Empty if the
    /// user has a shadow password but no matching hosting row
    /// (rare — probably an operator-created account).
    pub domain: String,
    /// True when /etc/shadow has a real bcrypt/sha-512 hash for
    /// this user. False = locked or no-password.
    /// `set` | `locked` | `off` | `empty`. Was a bare `has_password: bool`
    /// that the producer hardcoded to `true`, because the list it was built
    /// from had already filtered out everything else — so the UI could never
    /// show a site whose FTP is deliberately switched off.
    pub password_state: String,
    /// Hosting state for context — "active" / "suspended" / etc.
    /// Empty when the user doesn't map to a hosting row.
    pub hosting_state: String,
    /// Node hosting this account.
    pub node_id: String,
}

/// One outbound mail sent BY a hosted PHP site (captured by the
/// site-mail-wrapper). Distinct from the Hyperion-sent emails in
/// EmailLogEntry — those flow through our SMTP config, these flow
/// through the local sendmail.
/// Wrap a plain-text notification body in a styled HTML shell.
///
/// Mail clients are the least forgiving rendering target there is: no
/// external stylesheets, no web fonts, no flexbox worth relying on, and
/// Outlook still parses tables better than divs. So this is deliberately
/// old-fashioned — one centred table, inline styles, system fonts, a light
/// palette that survives a dark-mode client without inverting into mud.
///
/// `logo_data_uri` is embedded rather than linked. A remote image is blocked
/// by default in most clients, which would leave a broken box where the
/// brand should be; a data URI always renders, at the cost of a few KB.
///
/// The plain-text body is preserved verbatim as the alternative part, so
/// nothing is lost for a client that refuses HTML — and everything here is
/// escaped, because a notification body can contain a domain, a subject line
/// or an error message that came from outside.
pub fn render_html_shell(
    title: &str,
    body_text: &str,
    logo_data_uri: Option<&str>,
    footer: &str,
) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    // Blank lines become paragraph breaks; single newlines become <br>. That
    // matches how the plain-text templates are actually written.
    let body_html = esc(body_text)
        .split("\n\n")
        .map(|para| {
            format!(
                "<p style=\"margin:0 0 1em\">{}</p>",
                para.replace('\n', "<br>")
            )
        })
        .collect::<Vec<_>>()
        .join("");

    let logo = match logo_data_uri {
        Some(uri) if !uri.trim().is_empty() => format!(
            "<img src=\"{}\" alt=\"\" style=\"max-height:44px;max-width:220px;display:block\">",
            esc(uri)
        ),
        // No logo configured: the title carries the identity instead of a
        // placeholder box.
        _ => format!(
            "<span style=\"font-size:18px;font-weight:700;color:#111827\">{}</span>",
            esc(title)
        ),
    };

    format!(
        r#"<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{title_esc}</title></head>
<body style="margin:0;padding:0;background:#f3f4f6">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f4f6;padding:24px 12px">
  <tr><td align="center">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border-radius:10px;border:1px solid #e5e7eb">
      <tr><td style="padding:20px 28px;border-bottom:1px solid #e5e7eb">{logo}</td></tr>
      <tr><td style="padding:26px 28px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:15px;line-height:1.55;color:#1f2937">
        {body_html}
      </td></tr>
      <tr><td style="padding:16px 28px;border-top:1px solid #e5e7eb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;line-height:1.5;color:#6b7280">
        {footer_esc}
      </td></tr>
    </table>
  </td></tr>
</table>
</body></html>"#,
        title_esc = esc(title),
        footer_esc = esc(footer),
    )
}

/// Decode RFC 2047 encoded-words (`=?UTF-8?Q?...?=` / `?B?`) into readable
/// text.
///
/// Mail headers are ASCII-only on the wire, so anything with an accent in it
/// arrives encoded — which is why a Czech subject line rendered as
/// `=?UTF-8?Q?[Ingratia.cz]_Web_byl_aktualizov=C3=A1n?=` in the panel. This
/// is display-only: the raw header stays in the log file.
///
/// Deliberately lenient. A header we cannot decode is returned UNCHANGED
/// rather than mangled or dropped — a subject that is ugly is still useful,
/// and one that has been "helpfully" rewritten into nonsense is not. Only
/// UTF-8 and the ASCII/Latin-1 aliases are decoded; any other charset is
/// left alone rather than guessed at.
pub fn decode_mime_header(raw: &str) -> String {
    // Fast path: the overwhelming majority of subjects are plain ASCII.
    if !raw.contains("=?") {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        // charset ? encoding ? payload ?=
        let Some(c1) = after.find('?') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let charset = &after[..c1];
        let after_cs = &after[c1 + 1..];
        let Some(c2) = after_cs.find('?') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let encoding = &after_cs[..c2];
        let after_enc = &after_cs[c2 + 1..];
        let Some(end) = after_enc.find("?=") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let payload = &after_enc[..end];

        let cs = charset.to_ascii_lowercase();
        let decoded =
            if cs == "utf-8" || cs == "utf8" || cs.starts_with("iso-8859-1") || cs == "us-ascii" {
                match encoding.to_ascii_uppercase().as_str() {
                    "Q" => decode_q(payload),
                    "B" => decode_b(payload),
                    _ => None,
                }
            } else {
                None
            };
        match decoded {
            Some(t) => out.push_str(&t),
            // Unknown charset or malformed payload — keep the original word
            // so the operator can still read what was there.
            None => out.push_str(&rest[start..start + 2 + c1 + 1 + c2 + 1 + end + 2]),
        }
        rest = &after_enc[end + 2..];
        // Encoded words may be separated by whitespace that is NOT part of
        // the text (RFC 2047 §6.2). Swallow a single run between two words.
        if rest.starts_with(' ') && rest.trim_start().starts_with("=?") {
            rest = rest.trim_start();
        }
    }
    out.push_str(rest);
    out
}

/// Q-encoding: `_` is a space, `=XX` is a hex byte, everything else literal.
fn decode_q(payload: &str) -> Option<String> {
    let b = payload.as_bytes();
    let mut bytes = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'_' => {
                bytes.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
                bytes.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            // A bare '=' with nothing decodable after it is malformed.
            b'=' => return None,
            c => {
                bytes.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(bytes).ok()
}

/// B-encoding: standard base64.
fn decode_b(payload: &str) -> Option<String> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut bytes = Vec::new();
    for ch in payload.bytes() {
        if ch == b'=' {
            break;
        }
        let v = T.iter().position(|&t| t == ch)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
        }
    }
    String::from_utf8(bytes).ok()
}

/// Requests from one country over the window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CountryTraffic {
    /// ISO-3166-1 alpha-2, uppercase. `"ZZ"` is the bucket for addresses
    /// the database could not place — kept visible rather than folded into
    /// a country, because a large unknown share is itself the finding.
    pub code: String,
    /// English country name from MaxMind's locations file, or the code
    /// again when we have no name for it.
    pub name: String,
    pub requests: i64,
    pub bytes_out: i64,
    /// Percent of the window's requests, 0-100, rounded.
    pub share_pct: i64,
}

impl CountryTraffic {
    /// The country's flag as a pair of Unicode regional-indicator symbols.
    ///
    /// Derived arithmetically from the ISO code, so it is exact for every
    /// real country and needs no lookup table to drift out of date. `ZZ`
    /// and anything that is not two ASCII letters render as a globe rather
    /// than as the tofu box a bogus pair would produce.
    pub fn flag(&self) -> String {
        let b = self.code.as_bytes();
        if self.code == "ZZ" || b.len() != 2 || !b.iter().all(|c| c.is_ascii_uppercase()) {
            return "🌐".to_string();
        }
        let base = 0x1F1E6u32 - 'A' as u32;
        match (
            char::from_u32(base + b[0] as u32),
            char::from_u32(base + b[1] as u32),
        ) {
            (Some(a), Some(c)) => format!("{a}{c}"),
            _ => "🌐".to_string(),
        }
    }
}

/// One captured outbound message.
///
/// `#[serde(default)]` on the struct, and aliases on the two renamed fields,
/// because the WRITER and the READER disagreed and nothing said so: the
/// wrapper emits `from` / `to` (site-mail-wrapper.sh), this type declared
/// only `from_address` / `to_address`, and the reader parses with
/// `filter_map(.. .ok())` — so serde failed on every single line and the
/// panel showed "No outbound mail captured yet" forever, however much mail
/// the site sent. A missing field must degrade one column, never drop the
/// record.
///
/// `alias` rather than `rename` on purpose: the RPC wire and the templates
/// keep the long names, while the jsonl already on disk on every node stays
/// readable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct SiteEmailLogEntry {
    pub ts: i64,
    /// system_user — maps to a hosting via the same field on
    /// HostingDetail (`detail.system_user`).
    pub user: String,
    #[serde(alias = "from")]
    pub from_address: String,
    #[serde(alias = "to")]
    pub to_address: String,
    pub subject: String,
    /// First ~1 KB of body, captured at send time.
    pub body_excerpt: String,
}

/// Outcome of `EmailSmtpAutodetect`. `found = false` means we
/// couldn't reach any local relay; UI then offers the manual form
/// with a hint about typical relay choices.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SmtpAutodetect {
    pub found: bool,
    pub smtp_host: String,
    pub smtp_port: u16,
    /// "starttls" | "tls" | "plain"
    pub security: String,
    /// e.g. "hyperion@s4.digitalka.cz" — local hostname-derived
    /// suggestion the operator can keep or override.
    pub suggested_from: String,
    /// One-line operator-facing note explaining what we found.
    pub notes: String,
}

/// One row in `MtaDiagnostics::outbound_smtp_probes` — TCP-connect
/// probe to one well-known SMTP host:port. `latency_ms` is filled
/// when reachable; `error` is filled when not. Mutually exclusive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MtaPortProbe {
    pub port: u16,
    pub host: String,
    pub reachable: bool,
    /// Round-trip latency in ms when reachable.
    #[serde(default)]
    pub latency_ms: u64,
    /// Empty when reachable; verbatim error when not.
    #[serde(default)]
    pub error: String,
    /// Human-friendly note explaining what this port is for so
    /// the operator knows what each row means even on first read.
    /// e.g. "MX delivery", "SMTPS submission",
    /// "STARTTLS submission".
    #[serde(default)]
    pub purpose: String,
}

/// Filesystem (rootfs / `/usr`) read-only diagnostics + the
/// outcomes of any auto-fix attempts. Returned by
/// `Request::FsDiagnoseAndFix`. Lets the operator see at a glance
/// *why* /usr is RO and which fixes were tried.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FsDiagnostics {
    /// True iff `/usr` could be written to (tested by touching a
    /// sentinel file). The whole point of this RPC — operator
    /// wants this true.
    pub usr_writable_now: bool,
    /// Was /usr writable BEFORE the fix attempts? Compared against
    /// `usr_writable_now` so the UI can render "fixed by Hyperion"
    /// vs "already was OK".
    pub usr_writable_before: bool,
    /// Verbatim `mount | grep ' / '` summary line, e.g.
    /// `/dev/vda1 on / type ext4 (rw,relatime)`. Empty when the
    /// probe couldn't find the rootfs.
    pub root_mount_line: String,
    /// Verbatim `mount | grep ' /usr '` summary line — present
    /// only when /usr is a separate mountpoint (rare on standard
    /// Debian, common on snap-managed boxes).
    pub usr_mount_line: String,
    /// Mount options on the rootfs as parsed from `/proc/mounts`
    /// — `rw,relatime` / `ro,nodev` etc.
    pub root_options: String,
    /// Mount options on /usr if it's a separate mountpoint.
    pub usr_options: String,
    /// Filesystem type — `ext4`, `xfs`, `overlay`, `squashfs`,
    /// `tmpfs`. Helps the operator understand immutability.
    pub root_fstype: String,
    pub usr_fstype: String,
    /// Best-effort image classification: "standard" |
    /// "snap-managed" | "ostree" | "overlay-immutable" | "unknown".
    /// Drives the recommendation messaging.
    pub image_kind: String,
    /// `/etc/fstab` entry for the rootfs as a raw line — operator
    /// can scan it for `ro,` and know whether a reboot would
    /// undo any remount.
    pub fstab_root_line: String,
    /// True when `lsattr /usr` reports the immutable attr (`i`).
    /// We attempt `chattr -i` when this is set.
    pub immutable_attr_set: bool,
    /// Steps the RPC actually ran, in order. Empty when `dry_run`
    /// was passed. Each entry is a short label like
    /// `mount -o remount,rw /` paired with its exit code and a
    /// truncated message.
    pub fix_steps: Vec<FsFixStep>,
    /// "fixed" | "no-fix-needed" | "still-broken" |
    /// "image-immutable" | "dry-run". Drives the headline pill on
    /// the UI card.
    pub final_state: String,
    /// Operator-facing next-action list. Always non-empty —
    /// includes a "you're good" message on success.
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FsFixStep {
    /// Human label, e.g. "remount,rw /" / "chattr -i /usr".
    pub label: String,
    /// Process exit code. -1 = spawn error.
    pub exit_code: i32,
    /// Stderr/stdout tail (≤256 chars).
    pub message: String,
    /// True iff the writability re-probe after this step said yes.
    pub now_writable: bool,
}

/// Diagnostics for the local MTA (postfix), returned by
/// `Request::MtaDiagnostics`. Drives the "MTA" card in /settings.
/// Every field is read live — no caching — so the operator sees
/// current state on every page load. Cheap probes only (no SMTP
/// connect, no DNS lookup); page render stays sub-100ms.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MtaDiagnostics {
    /// "direct-mx" | "smart-host" | "default" | "not-installed".
    /// "default" means postfix is installed but Hyperion hasn't
    /// applied either mode — UI shows a "Reconfigure" prompt.
    pub mode: String,
    /// True iff `/usr/sbin/sendmail` exists and is executable.
    /// Without this PHP `mail()` returns false on every call.
    pub sendmail_executable: bool,
    /// `systemctl is-active postfix` — true when running.
    pub service_active: bool,
    /// `systemctl is-enabled postfix` — true when set to autostart.
    pub service_enabled: bool,
    /// True when `/etc/postfix/hyperion-relay.marker` exists, i.e.
    /// the boot self-heal already wrote a managed config. False
    /// means the operator is on default-Debian postfix (or never
    /// installed it). The marker body is in `marker_body`.
    pub marker_present: bool,
    /// Raw contents of the marker file (when present) — operator-
    /// friendly grep target. No secrets.
    pub marker_body: String,
    /// `postconf myhostname` — what postfix uses as HELO and
    /// @-domain on local mail. Must match the IP's PTR record for
    /// most receivers to accept the mail.
    pub myhostname: String,
    /// True iff myhostname contains at least one dot (a poor
    /// proxy for "is a real FQDN" but catches the most common
    /// botched case where the box just has a short hostname).
    pub myhostname_is_fqdn: bool,
    /// This node's public IPv4 address, as seen from outside. Empty when
    /// the probe failed — which is NOT the same as "no address", so the
    /// UI must not render the PTR verdict below as a failure in that case.
    #[serde(default)]
    pub public_ipv4: String,
    /// The PTR (reverse DNS) name that address resolves to. Empty when
    /// there is none, or when the lookup could not be performed.
    ///
    /// This is the single biggest factor in whether direct-MX mail is
    /// accepted at all, and nothing in Hyperion checked it before: the
    /// large receivers reject on a missing PTR, and on a PTR that does
    /// not match the HELO name, before they ever look at SPF or DKIM.
    /// Only the operator can set it — it lives with whoever owns the IP
    /// (the Hetzner console, for this deployment) — so all we can do is
    /// report the truth loudly.
    #[serde(default)]
    pub ptr_name: String,
    /// One of "ok" (PTR matches `myhostname`), "mismatch", "missing",
    /// or "unknown" (we could not determine the address or run the
    /// lookup). "unknown" is deliberately distinct from "missing": a
    /// failed probe must never be reported as a missing record the
    /// operator would then go and re-create.
    #[serde(default)]
    pub ptr_status: String,
    /// `postconf relayhost`. Empty string = direct MX. Non-empty
    /// = smart-host (and matches the [email] smtp_host/port).
    pub relayhost: String,
    /// `postqueue -p | tail -1` — "Mail queue is empty" or
    /// "-- N Kbytes in M Requests." Cheap operator hint about
    /// stuck mail.
    pub mailq_summary: String,
    /// Number of messages parsed out of the summary line
    /// ("M Requests" → M). 0 when the queue is empty. The UI uses
    /// this to decide whether to auto-expand the queue/log details.
    #[serde(default)]
    pub mailq_total: usize,
    /// Full `postqueue -p` output, capped at ~4 KB so a runaway
    /// queue doesn't blow out the diagnostics RPC. Empty when the
    /// queue is empty or postqueue isn't available.
    #[serde(default)]
    pub mailq_detail: String,
    /// Tiny outbound connectivity probe — `tcp connect to
    /// gmail-smtp-in.l.google.com:25` with a 3-second timeout.
    /// `None` means "we didn't try / DNS lookup failed";
    /// `Some(true)` = SMTP relay can reach the wider Internet on
    /// port 25 from this node; `Some(false)` = blocked (probably
    /// ISP egress filter — request unblock from support).
    #[serde(default)]
    pub outbound_port_25_ok: Option<bool>,
    /// One-line human-readable explanation of the port-25 probe
    /// (latency, error message, "not probed because ...").
    #[serde(default)]
    pub outbound_port_25_msg: String,
    /// Probes for every common outbound SMTP port. When 25 is
    /// blocked, the operator needs to know which alternative is
    /// open before they can set up a smart-host workaround.
    /// Entries are `(port, target_host, reachable)`:
    ///   * port 25  → MX delivery target (gmail's MX)
    ///   * port 465 → implicit-TLS submission (smtp.gmail.com)
    ///   * port 587 → STARTTLS submission (smtp.gmail.com)
    ///   * port 2525 → alt-submission used by Mailgun/SendGrid
    ///     when the operator is in a network with 587 blocked too
    /// Order is preserved. Empty when probing is disabled.
    #[serde(default)]
    pub outbound_smtp_probes: Vec<MtaPortProbe>,
    /// Best-effort tail of `/var/log/mail.log` (last 12 lines).
    /// Empty when the log doesn't exist (fresh install) or we
    /// can't read it (rare permissions issue).
    pub recent_log_tail: Vec<String>,

    // ── This node's editable `[email]` config, read from its own
    //    agent.toml so the Settings → Mail form can pre-fill per node.
    //    The password is never sent back (only `cfg_password_set`).
    /// Domain part of `[email] from_address` — the identity every panel
    /// mail claims, and therefore the domain receivers evaluate SPF and
    /// DMARC against.
    #[serde(default)]
    pub sender_domain: String,
    /// Verdict on that identity, from this node's point of view:
    /// "authorized" | "no-spf" | "not-authorized" | "foreign-reject" |
    /// "no-domain" | "unknown".
    ///
    /// "foreign-reject" is the case this check exists for: the domain's
    /// SPF does not authorize this server AND its DMARC says
    /// reject/quarantine — so receivers ACCEPT the message at SMTP time
    /// and then discard it. No bounce, no queue entry, no spam folder.
    /// The one failure an operator cannot see from the server at all,
    /// and exactly what a placeholder like `hyperion@hyperion.com`
    /// produces (that real domain publishes `v=spf1 -all` + `p=reject`).
    ///
    /// "unknown" strictly means the check could not run (DNS failure,
    /// our own IP unknown) — never "probably fine".
    #[serde(default)]
    pub sender_auth_status: String,
    /// One human sentence with the specifics behind the status —
    /// which SPF record was found, what DMARC policy applies.
    #[serde(default)]
    pub sender_auth_detail: String,
    /// A ready-to-paste SPF TXT value for `sender_domain`, filled when
    /// the status is "no-spf" (the domain is the operator's and just
    /// needs the record).
    #[serde(default)]
    pub sender_spf_suggested: String,
    #[serde(default)]
    pub cfg_enabled: bool,
    #[serde(default)]
    pub cfg_smtp_host: String,
    #[serde(default)]
    pub cfg_smtp_port: i64,
    #[serde(default)]
    pub cfg_smtp_user: String,
    #[serde(default)]
    pub cfg_from_address: String,
    #[serde(default)]
    pub cfg_from_name: String,
    #[serde(default)]
    pub cfg_security: String,
    #[serde(default)]
    pub cfg_default_to: String,
    #[serde(default)]
    pub cfg_password_set: bool,
}

/// What we know about whether Hyperion is up-to-date. Returned by
/// `Request::UpdateCheck`; cached agent-side so the GitHub Releases
/// API isn't hit on every page load.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStatus {
    /// Currently-installed binary git SHA / version string.
    pub current_sha: String,
    /// Latest known remote SHA from the rolling release. Empty if
    /// we've never checked successfully.
    pub latest_sha: String,
    /// Tag name of the upstream release (e.g. "rolling").
    pub latest_tag: String,
    /// When upstream was built (ISO 8601 string from the release body).
    pub latest_built: String,
    /// Last time we successfully reached the remote registry.
    pub last_checked_at: i64,
    /// True if current_sha != latest_sha AND we have both. Falls back
    /// to false on probe failure (don't nag operators about a probe
    /// we couldn't make).
    pub update_available: bool,
    /// Human-readable status — "up to date", "update available",
    /// "never checked", "probe failed: <reason>".
    pub message: String,
}

/// State of the most-recent (or in-progress) service-install job
/// triggered via Request::ServiceInstall. Returned by
/// ServiceInstallStatus so the UI can show live apt-get output
/// instead of just blocking the operator's page for minutes.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceInstallStatus {
    /// systemd unit name (e.g. "php8.4-fpm"). Empty when no
    /// install has ever run on this node.
    pub service_name: String,
    /// apt package name (typically same as service_name).
    pub pkg: String,
    /// Unix seconds when the job started. 0 → no job has ever run.
    pub started_at: i64,
    /// Unix seconds when the job finished. 0 → still running, or
    /// no job has ever run.
    pub finished_at: i64,
    /// "idle" | "running" | "succeeded" | "failed" | "interrupted"
    /// (the job was killed — a reboot — before it recorded a result).
    pub state: String,
    /// Combined stdout+stderr tail of apt-get + systemctl enable,
    /// capped at ~8 kB. Live during the run, frozen after.
    pub log_tail: String,
    /// Final non-zero exit code on failure (0 on success / still
    /// running).
    pub exit_code: i32,
    /// "install" or "uninstall" (a PHP branch purge shares this slot).
    /// Empty from an agent that predates uninstalls — that was an install.
    #[serde(default)]
    pub action: String,
}

/// One component of the setup wizard's software install and where it stands.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupComponentProgress {
    /// Allow-listed component name: `php8.3`, `mariadb`, `postgresql`,
    /// `redis`, `vsftpd`, `phpmyadmin`.
    pub name: String,
    /// "pending" | "running" | "done" | "failed".
    pub state: String,
}

/// The setup wizard's "Server software" job — `components.sh` run as the
/// transient unit `hyperion-setup-stack.service`. Read back from disk, so it
/// survives an agent restart in the middle of an install.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupStackStatus {
    /// "idle" (never started) | "running" | "succeeded" | "failed" |
    /// "interrupted" (killed before it recorded a result — a reboot).
    pub state: String,
    pub started_at: i64,
    pub finished_at: i64,
    pub exit_code: i32,
    /// What the operator asked for, in the order the job runs it.
    pub components: Vec<SetupComponentProgress>,
    /// The last few kB of the job's log.
    pub log_tail: String,
}

/// State of the most-recent (or in-progress) node update job
/// triggered via Request::NodeUpdateRun. Returned by
/// NodeUpdateStatus so the UI can poll progress.
/// One row on the /trash page. Computed by the master web from
/// each agent's `list_trash` response — the seconds_remaining
/// field is server-computed so the UI doesn't have to know about
/// trash_retention_days.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrashEntry {
    pub id: String,
    pub domain: String,
    /// Unix-epoch seconds the hosting went to trash.
    pub trashed_at: i64,
    /// Unix-epoch seconds when the scheduler will purge it.
    pub purge_at: i64,
    /// `purge_at - now()` clamped at 0.
    pub seconds_remaining: i64,
    /// Which node hosts the (still-on-disk) site.
    pub node_id: String,
    /// The purge also deletes the site's backups from the FTP/SFTP target.
    #[serde(default)]
    pub delete_offsite_backups: bool,
    /// The purge also deletes the site's backups from this node.
    #[serde(default)]
    pub delete_local_backups: bool,
}

/// One notification surfaced in the bell-icon dropdown.
/// Wire-side mirror of `hyperion_state::notifications::NotificationRow`,
/// dropping the per-user pointer (the wire response is already
/// scoped to the logged-in user).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationView {
    pub id: i64,
    /// "info" | "warn" | "error" — drives the dot colour.
    pub severity: String,
    pub title: String,
    pub body: String,
    /// Internal route to navigate to when clicked.
    pub href: String,
    pub kind: String,
    pub created_at: i64,
    /// None = unread, Some(unix) = read at that time.
    pub read_at: Option<i64>,
    /// Node that raised it; empty = the master itself. Absent from an older
    /// agent's answer.
    #[serde(default)]
    pub node_id: String,
}

/// What the notification archive asks for. Empty strings mean "any".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationSearchFilter {
    #[serde(default)]
    pub q: String,
    /// `error` | `warn` | `info`.
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub unread_only: bool,
    /// A [`notification_topic`] key.
    #[serde(default)]
    pub topic: String,
    /// Keyset cursor `(created_at, id)`: rows strictly older.
    #[serde(default)]
    pub before: Option<(i64, i64)>,
    #[serde(default)]
    pub limit: i64,
}

/// Segment totals over the search box + family.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationCounts {
    pub all: i64,
    pub unread: i64,
    pub error: i64,
    pub warn: i64,
    pub info: i64,
    pub unread_error: i64,
}

/// One entry of the topic pick-list.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationTopicCount {
    pub topic: String,
    pub label: String,
    pub total: i64,
    pub unread: i64,
}

/// Topics, in pick-list order: `(key, label)`.
pub const NOTIFICATION_TOPICS: &[(&str, &str)] = &[
    ("uptime", "Uptime"),
    ("certs", "Certificates"),
    ("pages", "Broken pages"),
    ("wordpress", "WordPress"),
    ("mail", "Site mail"),
    ("php", "PHP"),
    ("quota", "Disk quota"),
    ("server", "Server"),
    ("trash", "Trash"),
    ("protection", "Protection"),
    ("docker", "Docker"),
    ("other", "Other"),
];

/// The topic a notification kind belongs to, as `(key, label)`.
///
/// Emitters put the subject into the kind so they can tell one alert from
/// the next (`cert.renew_failed:example.cz`, `wp.update.paused:<id>:<slug>`),
/// so a raw kind names one site's one event. What an operator filters on is
/// what the alert is ABOUT; anything not listed here is `other`, so a new
/// emitter is never unfilterable.
pub fn notification_topic(kind: &str) -> (&'static str, &'static str) {
    let family = kind.split(':').next().unwrap_or(kind);
    let first = family.split('.').next().unwrap_or(family);
    let key = match first {
        "monitor" | "url" => "uptime",
        "cert" => "certs",
        "site_check_broken" => "pages",
        "wp" => "wordpress",
        "wp_mail_override" | "wp_mail_failing" => "mail",
        "php_mem_auto" | "php_workers" => "php",
        "quota" => "quota",
        "system" => "server",
        "hosting" if family == "hosting.trash" => "trash",
        "protection" => "protection",
        "docker" => "docker",
        _ => "other",
    };
    NOTIFICATION_TOPICS
        .iter()
        .copied()
        .find(|(k, _)| *k == key)
        .unwrap_or(("other", "Other"))
}

/// Whether a new alert of `kind` REPLACES the earlier card of the same kind
/// instead of adding one. For alerts that restate one ongoing fact with a
/// fresh count — `php_workers:<domain>` fires every few hours while the site
/// keeps hitting its limit, and a card per firing buried the bell in copies
/// of one site. Only per-subject kinds (`family:<subject>`) qualify, so two
/// different sites never share a card.
///
/// `docker.project:<name>` is the same shape: a project's problem and its
/// recovery share one card that always says how it stands now. The Docker
/// daemon is one subject per node, so `docker.daemon` has no suffix (the
/// master keeps one card per node already). `docker.node:<id>` (a node that
/// went silent, and its return) folds the same way, and so does
/// `docker.update:<node>` (the images with an update, one card per node), and so do the two
/// states of a URL check (`url.monitor:<id>`: down, then back up). A
/// certificate warning (`url.cert:<id>`) is its own event and does not fold.
pub fn notification_replaces(kind: &str) -> bool {
    kind == "docker.daemon"
        || matches!(
            kind.split_once(':'),
            Some(("php_workers" | "docker.project" | "docker.node" | "docker.update" | "url.monitor", subject)) if !subject.is_empty()
        )
}

/// One archive page plus everything the toolbar needs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationSearchResult {
    pub items: Vec<NotificationView>,
    pub counts: NotificationCounts,
    /// Topics that have rows, in [`NOTIFICATION_TOPICS`] order.
    pub topics: Vec<NotificationTopicCount>,
    /// Unread over the whole archive, whatever the filter.
    pub unread_total: i64,
    /// More rows match beyond this page.
    pub more: bool,
}

/// An alert a worker raised, as the master collects it from the outbox.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationOutboxItem {
    pub id: i64,
    pub severity: String,
    pub title: String,
    pub body: String,
    pub href: String,
    pub kind: String,
    pub created_at: i64,
}

/// Bell-dropdown payload: a recent slice + an unread total. The
/// total can be larger than `items.len()` if the user has more
/// unread items than the dropdown's hard limit (default 10).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationFeed {
    pub items: Vec<NotificationView>,
    pub unread_total: i64,
}

/// One row on the cluster-wide /monitoring overview page. Mirrors
/// the MonitorConfig + computed success rate / avg latency over
/// the last `MONITOR_OVERVIEW_HISTORY_LIMIT` (~24h) samples.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MonitorOverviewItem {
    pub hosting_id: String,
    pub domain: String,
    pub url_path: String,
    pub interval_secs: i64,
    /// "ok" | "alerting" | "unknown" (no samples yet).
    pub alert_state: String,
    pub consecutive_fails: i64,
    pub last_alert_at: Option<i64>,
    /// Total samples in the window (≤ 288 = 24h × 12 per hour).
    pub samples_24h: i64,
    /// Successful samples / total, as a 0-100 integer percent.
    pub success_pct_24h: i64,
    /// Average response time over the successful samples; 0 if none.
    pub avg_response_ms_24h: i64,
    /// Most recent probe timestamp (0 if none).
    pub last_sampled_at: i64,
    /// Node this hosting lives on — surfaces in the table so an
    /// operator can tell "which worker is the flaky site on".
    /// Empty = master / local.
    pub node_id: String,
    /// The hours of the last day in which the check ran, oldest first. Hours
    /// without a check are left out, and an older node sends none at all:
    /// both read as "no data" (see [`monitor_hour_strip`]).
    #[serde(default)]
    pub hours: Vec<MonitorHour>,
}

/// Hours the Monitoring page draws per check: one bar each.
pub const MONITOR_STRIP_HOURS: i64 = 24;

/// A check that answered, but took this long on average over an hour, is
/// drawn as slow. A page a visitor waits a second and a half for is one they
/// notice.
pub const MONITOR_SLOW_MS: i64 = 1500;

/// One UTC hour of one check: how often it ran, how often the address
/// answered, and how fast when it did.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MonitorHour {
    /// Unix seconds of the start of the hour (a multiple of 3600).
    pub hour_start: i64,
    pub samples: i64,
    pub ok: i64,
    /// Mean response of the checks that answered; 0 when none did.
    pub avg_ms: i64,
}

/// What one hour of a check looked like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorHourState {
    /// Every check answered, quickly.
    Up,
    /// Every check answered, but slowly ([`MONITOR_SLOW_MS`]).
    Slow,
    /// At least one check got no answer.
    Down,
    /// No check ran, or the node keeps no record of the hour.
    NoData,
}

impl MonitorHour {
    pub fn state(&self) -> MonitorHourState {
        if self.samples <= 0 {
            MonitorHourState::NoData
        } else if self.ok < self.samples {
            MonitorHourState::Down
        } else if self.avg_ms >= MONITOR_SLOW_MS {
            MonitorHourState::Slow
        } else {
            MonitorHourState::Up
        }
    }
}

/// Start of the oldest hour of a strip that ends with the hour `now` is in.
/// Hour-aligned, so the oldest bar is a whole hour and not the tail of one.
pub fn monitor_strip_since(now: i64) -> i64 {
    (now.div_euclid(3600) - (MONITOR_STRIP_HOURS - 1)) * 3600
}

/// Lay the hours a node reported onto the strip: exactly
/// [`MONITOR_STRIP_HOURS`] slots, oldest first, the last being the hour `now`
/// is in. A slot nothing was reported for has no samples, which is "no data".
/// Hours outside the strip are dropped.
pub fn monitor_hour_strip(hours: &[MonitorHour], now: i64) -> Vec<MonitorHour> {
    let since = monitor_strip_since(now);
    (0..MONITOR_STRIP_HOURS)
        .map(|i| {
            let hour_start = since + i * 3600;
            hours
                .iter()
                .find(|h| h.hour_start == hour_start)
                .copied()
                .unwrap_or(MonitorHour {
                    hour_start,
                    ..MonitorHour::default()
                })
        })
        .collect()
}

#[cfg(test)]
mod monitor_hour_tests {
    use super::*;

    fn hour(hour_start: i64, samples: i64, ok: i64, avg_ms: i64) -> MonitorHour {
        MonitorHour {
            hour_start,
            samples,
            ok,
            avg_ms,
        }
    }

    #[test]
    fn an_hour_is_down_before_it_is_slow_and_empty_before_either() {
        assert_eq!(hour(0, 0, 0, 0).state(), MonitorHourState::NoData);
        assert_eq!(hour(0, 60, 60, 380).state(), MonitorHourState::Up);
        assert_eq!(hour(0, 60, 60, 1499).state(), MonitorHourState::Up);
        assert_eq!(hour(0, 60, 60, 1500).state(), MonitorHourState::Slow);
        // One miss in sixty is still an hour somebody was turned away in.
        assert_eq!(hour(0, 60, 59, 9000).state(), MonitorHourState::Down);
        assert_eq!(hour(0, 3, 0, 0).state(), MonitorHourState::Down);
    }

    #[test]
    fn the_strip_is_24_whole_utc_hours_ending_with_the_current_one() {
        // 2026-12-09 10:20:30 UTC.
        let now = 1_796_811_630;
        let this_hour = now - now % 3600;
        assert_eq!(monitor_strip_since(now), this_hour - 23 * 3600);
        // On the boundary the new hour is the last slot at once.
        assert_eq!(monitor_strip_since(this_hour), this_hour - 23 * 3600);
        assert_eq!(monitor_strip_since(this_hour - 1), this_hour - 24 * 3600);

        let reported = [
            hour(this_hour, 5, 5, 200),
            hour(this_hour - 3 * 3600, 60, 58, 300),
            // Older than the strip: dropped.
            hour(this_hour - 24 * 3600, 60, 0, 0),
        ];
        let strip = monitor_hour_strip(&reported, now);
        assert_eq!(strip.len(), 24);
        assert!(strip
            .windows(2)
            .all(|w| w[1].hour_start - w[0].hour_start == 3600));
        assert_eq!(strip[23], reported[0]);
        assert_eq!(strip[20], reported[1]);
        assert_eq!(
            strip
                .iter()
                .filter(|h| h.state() == MonitorHourState::NoData)
                .count(),
            22
        );
        assert_eq!(strip[0].hour_start, this_hour - 23 * 3600);
    }

    #[test]
    fn an_older_node_sends_no_hours_and_reads_as_no_data() {
        let old = r#"{"hosting_id":"h","domain":"example.com","url_path":"/","interval_secs":60,
            "alert_state":"ok","consecutive_fails":0,"last_alert_at":null,"samples_24h":10,
            "success_pct_24h":100,"avg_response_ms_24h":120,"last_sampled_at":5,"node_id":""}"#;
        let item: MonitorOverviewItem = serde_json::from_str(old).expect("old node");
        assert!(item.hours.is_empty());
        assert!(monitor_hour_strip(&item.hours, 1_796_811_630)
            .iter()
            .all(|h| h.state() == MonitorHourState::NoData));
    }
}

/// One package the OS would upgrade.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OsPendingPackage {
    pub name: String,
    pub installed: String,
    pub candidate: String,
    pub security: bool,
}

/// What the operating system on a node has waiting, and whether it needs a
/// reboot.
///
/// Every figure here is only as fresh as `index_refreshed_at`, and the panel
/// has to say so. "0 pending" off an index nobody refreshed in a month is not
/// "this server is up to date"; it is "we have not looked".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OsUpdateStatus {
    /// When the pending list below was READ. 0 = never.
    #[serde(default)]
    pub checked_at: i64,
    /// When `apt-get update` last SUCCEEDED — the age of the index the list
    /// was read from. 0 = never. A refresh that failed does not move this, and
    /// that is the whole reason it is a separate field from `checked_at`.
    #[serde(default)]
    pub index_refreshed_at: i64,
    #[serde(default)]
    pub pending: Vec<OsPendingPackage>,
    #[serde(default)]
    pub security_count: i64,
    #[serde(default)]
    pub reboot_required: bool,
    /// What asked for the reboot, when the marker says. Empty with
    /// `reboot_required` set is still a reboot — just an unexplained one.
    #[serde(default)]
    pub reboot_packages: Vec<String>,
    /// When security updates were FIRST seen pending, persisted across agent
    /// restarts. 0 = none pending. The dashboard ages the alert from this.
    #[serde(default)]
    pub security_pending_since: i64,
    /// Why the last check did not complete, if it did not. A failed refresh is
    /// reported here and NOT folded into an empty pending list.
    #[serde(default)]
    pub error: String,
    /// The refresh half of `error`, kept on its own so a later check that does
    /// not refresh (a page load after packages changed) cannot erase the only
    /// explanation for an index that keeps getting older.
    #[serde(default)]
    pub refresh_error: String,
}

impl OsUpdateStatus {
    /// Has this node ever actually been checked?
    pub fn was_checked(&self) -> bool {
        self.checked_at > 0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeUpdateStatus {
    /// Unix seconds when the job started. 0 → no job has ever run.
    pub started_at: i64,
    /// Unix seconds when the job finished. 0 → still running, or
    /// no job has ever run.
    pub finished_at: i64,
    /// "idle" | "running" | "succeeded" | "failed" | "interrupted"
    /// (the job was killed — a reboot — before it recorded a result).
    pub state: String,
    /// Whether the apt step was requested for this job.
    pub do_apt: bool,
    /// Whether the hyperion update.sh step was requested.
    pub do_hyperion: bool,
    /// Combined stdout/stderr tail of the running script, capped
    /// to roughly the last 8 kB. Live during the run, frozen
    /// after completion.
    pub log_tail: String,
    /// Exit code of the script (0 = ok). Meaningful only when
    /// state ∈ {"succeeded","failed"}.
    pub exit_code: i32,
}

impl Default for UpdateStatus {
    fn default() -> Self {
        Self {
            current_sha: env!("CARGO_PKG_VERSION").to_string(),
            latest_sha: String::new(),
            latest_tag: "rolling".into(),
            latest_built: String::new(),
            last_checked_at: 0,
            update_available: false,
            message: "never checked".into(),
        }
    }
}

/// One extra FTP login for a hosting.
///
/// These share the site's uid on purpose (see migration 061): PHP-FPM runs as
/// the site user, so a login with its own uid would create files PHP cannot
/// modify. The consequence is that `local_root` is where a client LANDS, not
/// a boundary — every login can reach every file the site owns.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub struct FtpExtraAccount {
    pub id: i64,
    pub login: String,
    pub local_root: String,
    pub label: String,
    pub created_at: i64,
    pub created_by: String,
    /// `set` | `locked` | `off` | `empty` — same vocabulary as the node-wide
    /// account list.
    pub password_state: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::render_html_shell;

    /// A notification body carries a domain, a subject line or an error
    /// message that came from OUTSIDE — a site name is attacker-influenced.
    /// It must never reach the recipient's client as markup.
    #[test]
    fn html_shell_escapes_the_body() {
        let out = render_html_shell(
            "Hyperion",
            "Site <script>alert(1)</script> & friends went down",
            None,
            "footer",
        );
        assert!(!out.contains("<script>"), "script tag survived:\n{out}");
        assert!(out.contains("&lt;script&gt;"));
        assert!(out.contains("&amp; friends"));
    }

    /// The title and the footer come from config, which an operator edits —
    /// same rule.
    #[test]
    fn html_shell_escapes_title_and_footer() {
        let out = render_html_shell("<b>T</b>", "body", None, "<i>f</i>");
        assert!(!out.contains("<b>T</b>"));
        assert!(!out.contains("<i>f</i>"));
    }

    /// Blank lines are paragraphs, single newlines are breaks — that is how
    /// the plain-text templates are actually written.
    #[test]
    fn html_shell_keeps_the_paragraph_shape() {
        let out = render_html_shell("T", "one\ntwo\n\nthree", None, "f");
        assert!(out.contains("one<br>two"), "single newline lost:\n{out}");
        assert_eq!(
            out.matches("<p style=").count(),
            2,
            "expected two paragraphs"
        );
    }

    /// With no logo the title carries the identity, rather than a broken
    /// image box.
    #[test]
    fn html_shell_without_a_logo_falls_back_to_the_title() {
        let out = render_html_shell("Acme Hosting", "hi", None, "f");
        assert!(!out.contains("<img"));
        assert!(out.contains("Acme Hosting"));
    }

    #[test]
    fn html_shell_embeds_the_logo_when_given_one() {
        let out = render_html_shell("T", "hi", Some("data:image/png;base64,AAAA"), "f");
        assert!(out.contains("<img src=\"data:image/png;base64,AAAA\""));
    }

    #[test]
    fn flags_are_derived_from_the_code_not_a_table() {
        let f = |c: &str| {
            CountryTraffic {
                code: c.into(),
                ..Default::default()
            }
            .flag()
        };
        assert_eq!(f("CZ"), "\u{1F1E8}\u{1F1FF}");
        assert_eq!(f("SK"), "\u{1F1F8}\u{1F1F0}");
        assert_eq!(f("US"), "\u{1F1FA}\u{1F1F8}");
        // The unknown bucket and any malformed code render as a globe —
        // a bogus regional-indicator pair shows as tofu boxes.
        assert_eq!(f("ZZ"), "\u{1F310}");
        assert_eq!(f(""), "\u{1F310}");
        assert_eq!(f("cz"), "\u{1F310}");
        assert_eq!(f("CZE"), "\u{1F310}");
    }

    /// The real subject from the user's own box, which rendered raw in the
    /// panel. Anything with an accent arrives RFC 2047 encoded, so a Czech
    /// subject was unreadable for every message that had one.
    #[test]
    fn decodes_the_subject_that_was_showing_raw() {
        assert_eq!(
            decode_mime_header("=?UTF-8?Q?[Ingratia.cz]_Web_byl_aktualizov=C3=A1n_na_WordPre?="),
            "[Ingratia.cz] Web byl aktualizován na WordPre"
        );
    }

    #[test]
    fn decodes_base64_words_and_leaves_plain_text_alone() {
        assert_eq!(decode_mime_header("=?UTF-8?B?UMWZw61saXM=?="), "Přílis");
        assert_eq!(decode_mime_header("Plain old subject"), "Plain old subject");
    }

    /// A header we cannot decode comes back UNCHANGED. An ugly subject is
    /// still useful; one rewritten into nonsense is not.
    #[test]
    fn undecodable_headers_survive_intact() {
        for raw in [
            "=?ISO-2022-JP?Q?whatever?=", // charset we do not handle
            "=?UTF-8?X?nope?=",           // unknown encoding
            "=?UTF-8?Q?truncated",        // no terminator
        ] {
            assert_eq!(decode_mime_header(raw), raw, "must not mangle {raw}");
        }
    }

    /// Mixed plain text and encoded words, which is what a "Re:" reply looks
    /// like once a mail client gets hold of it.
    #[test]
    fn decodes_a_word_embedded_in_plain_text() {
        assert_eq!(
            decode_mime_header("Re: =?UTF-8?Q?p=C5=99=C3=ADloha?= (fwd)"),
            "Re: příloha (fwd)"
        );
    }

    /// A `From:` header: an encoded display name followed by the plain
    /// `<address>`. The whole thing was showing raw in the site-mail list
    /// because only `subject` was decoded; the address part must survive
    /// untouched (it carries no encoded word).
    #[test]
    fn decodes_a_from_display_name_and_keeps_the_address() {
        assert_eq!(
            decode_mime_header(
                "=?UTF-8?Q?Centrum_SRD=C3=8D=C4=8CKO_Litom=C4=9B=C5=99ice?= \
                 <wordpress@centrumsrdicko.cz>"
            ),
            "Centrum SRDÍČKO Litoměřice <wordpress@centrumsrdicko.cz>"
        );
    }

    /// The exact line shape `site-mail-wrapper.sh` writes must parse.
    ///
    /// It did not, for the whole life of the feature: the wrapper emits
    /// `from`/`to`, this struct declared `from_address`/`to_address`, and the
    /// reader's `.ok()` turned every parse error into a silently dropped
    /// record — so the panel read "No outbound mail captured yet" no matter
    /// how much mail went out. Pin the writer's spelling, not ours.
    #[test]
    fn site_email_log_parses_what_the_wrapper_actually_writes() {
        let line = r#"{"ts":1786310000,"user":"ingratia_cz","from":"wp@ingratia.cz","to":"kevin@example.cz","subject":"Password reset","body_excerpt":"Someone requested..."}"#;
        let e: SiteEmailLogEntry = serde_json::from_str(line).expect("wrapper output must parse");
        assert_eq!(e.from_address, "wp@ingratia.cz");
        assert_eq!(e.to_address, "kevin@example.cz");
        assert_eq!(e.subject, "Password reset");
        assert_eq!(e.user, "ingratia_cz");
    }

    /// A record missing a field loses that column, not the whole row —
    /// otherwise one odd message hides every message around it.
    #[test]
    fn site_email_log_survives_a_missing_field() {
        let e: SiteEmailLogEntry =
            serde_json::from_str(r#"{"ts":1,"user":"u","from":"a@b.cz"}"#).expect("must parse");
        assert_eq!(e.from_address, "a@b.cz");
        assert!(e.to_address.is_empty());
    }

    /// We still SERIALIZE the long names, so the RPC wire and the templates
    /// are unaffected by the aliases above.
    #[test]
    fn site_email_log_still_serializes_long_names() {
        let e = SiteEmailLogEntry {
            from_address: "a@b.cz".into(),
            ..Default::default()
        };
        let j = serde_json::to_string(&e).expect("ser");
        assert!(j.contains("from_address"), "wire format changed: {j}");
    }

    #[test]
    fn node_wildcard_base_strips_first_label() {
        let mut c = ClusterConfigView::default();
        c.test_domain_template = "{name}.{node}.testovaciverze.cz".into();
        assert_eq!(
            c.node_wildcard_base("s4", "four").as_deref(),
            Some("four.testovaciverze.cz")
        );
    }

    #[test]
    fn node_wildcard_base_refuses_bare_tld_and_unconfigured() {
        // Single-label parent (`*.cz`) is never a safe wildcard.
        let mut c = ClusterConfigView::default();
        c.test_domain_template = "{name}.cz".into();
        assert_eq!(c.node_wildcard_base("s4", "four"), None);
        // No template configured ⇒ no base.
        let empty = ClusterConfigView::default();
        assert_eq!(empty.node_wildcard_base("s4", "four"), None);
    }

    #[test]
    fn node_wildcard_base_uses_hostname_token() {
        let mut c = ClusterConfigView::default();
        c.test_domain_template = "{name}.{node}.lab.example.com".into();
        // {node} resolves to the hostname (label), lower-cased.
        assert_eq!(
            c.node_wildcard_base("node-xyz", "Lab01").as_deref(),
            Some("lab01.lab.example.com")
        );
    }

    #[test]
    fn preview_subdomain_uses_the_first_label() {
        // The site is the first component — `beeenglish.cz` reads as
        // `beeenglish`, not a slug of the whole domain.
        assert_eq!(
            ClusterConfigView::preview_subdomain("beeenglish.cz", "hosting.nechodom.cz").as_deref(),
            Some("beeenglish.hosting.nechodom.cz")
        );
        assert_eq!(
            ClusterConfigView::preview_subdomain("shop.example.com", "s4.testovaciverze.cz")
                .as_deref(),
            Some("shop.s4.testovaciverze.cz")
        );
        // `www.` is not the identity — strip it.
        assert_eq!(
            ClusterConfigView::preview_subdomain("www.beeenglish.cz", "hosting.nechodom.cz")
                .as_deref(),
            Some("beeenglish.hosting.nechodom.cz")
        );
        // Lower-cases + trims trailing dots on both sides.
        assert_eq!(
            ClusterConfigView::preview_subdomain("Shop.Example.COM.", "S4.Test.cz").as_deref(),
            Some("shop.s4.test.cz")
        );
    }

    #[test]
    fn preview_subdomain_dedup_gives_the_clean_name_to_one_and_slugs_the_rest() {
        let base = "hosting.nechodom.cz";
        let cz = "beeenglish.cz".to_string();
        let com = "beeenglish.com".to_string();

        // `.com` < `.cz` lexicographically (o < z) ⇒ com wins the clean
        // name, cz falls back to the slug. Winner is deterministic, not
        // "whichever the operator made first".
        assert_eq!(
            ClusterConfigView::preview_subdomain_dedup(&com, base, std::slice::from_ref(&cz))
                .as_deref(),
            Some("beeenglish.hosting.nechodom.cz")
        );
        assert_eq!(
            ClusterConfigView::preview_subdomain_dedup(&cz, base, std::slice::from_ref(&com))
                .as_deref(),
            Some("beeenglish-cz.hosting.nechodom.cz")
        );

        // No collision ⇒ clean name regardless of siblings.
        assert_eq!(
            ClusterConfigView::preview_subdomain_dedup(&com, base, &["other.cz".into()]).as_deref(),
            Some("beeenglish.hosting.nechodom.cz")
        );

        // Both sides, given the SAME set, never pick the same output.
        let a = ClusterConfigView::preview_subdomain_dedup(&cz, base, std::slice::from_ref(&com));
        let b = ClusterConfigView::preview_subdomain_dedup(&com, base, std::slice::from_ref(&cz));
        assert_ne!(a, b, "the two must not collide onto one server_name");
    }

    #[test]
    fn preview_subdomain_skips_when_already_under_base() {
        // Already a child of the wildcard ⇒ no preview.
        assert_eq!(
            ClusterConfigView::preview_subdomain(
                "foo.s4.testovaciverze.cz",
                "s4.testovaciverze.cz"
            ),
            None
        );
        // Exactly the base ⇒ no preview.
        assert_eq!(
            ClusterConfigView::preview_subdomain("s4.testovaciverze.cz", "s4.testovaciverze.cz"),
            None
        );
        // But a confusable non-child (suffix without the dot) DOES get one.
        assert_eq!(
            ClusterConfigView::preview_subdomain("nots4.testovaciverze.cz", "s4.testovaciverze.cz")
                .as_deref(),
            Some("nots4.s4.testovaciverze.cz")
        );
    }

    #[test]
    fn preview_subdomain_truncates_long_labels_deterministically() {
        let long = format!("{}.example.com", "a".repeat(80));
        let base = "s4.testovaciverze.cz";
        let a = ClusterConfigView::preview_subdomain(&long, base).expect("some");
        let b = ClusterConfigView::preview_subdomain(&long, base).expect("some");
        assert_eq!(a, b, "must be deterministic");
        let label = a.strip_suffix(&format!(".{base}")).expect("base suffix");
        assert!(
            label.len() <= 63,
            "label too long: {} ({})",
            label,
            label.len()
        );
        assert!(!label.is_empty());
        // A different long domain yields a different label (hash suffix).
        let other = format!("{}.example.org", "a".repeat(80));
        let c = ClusterConfigView::preview_subdomain(&other, base).expect("some");
        assert_ne!(a, c);
    }

    #[test]
    fn preview_subdomain_rejects_empty() {
        assert_eq!(ClusterConfigView::preview_subdomain("", "s4.test.cz"), None);
        assert_eq!(
            ClusterConfigView::preview_subdomain("shop.example.com", ""),
            None
        );
    }

    #[test]
    fn hosting_stats_round_trips() {
        let s = HostingStats {
            hosting_id: HostingId("01J".into()),
            domain: "example.com".into(),
            disk_bytes: 1024,
            bw_in_bytes_24h: 2048,
            bw_out_bytes_24h: 4096,
            requests_24h: 100,
            last_request_at: Some(1_700_000_000),
            sampled_at: 1_700_000_500,
            mem_rss_bytes: 67_108_864,
            cpu_pct_x100: 875,
            cpu_live: true,
            cpu_avg_24h_x100: Some(120),
            cpu_peak_24h_x100: Some(4_000),
            cpu_cores: 4,
        };
        let j = serde_json::to_string(&s).expect("ser");
        let back: HostingStats = serde_json::from_str(&j).expect("de");
        assert_eq!(s, back);
    }

    #[test]
    fn cluster_stats_sums_zero_for_empty() {
        let c = ClusterStats {
            nodes: vec![],
            total_hostings: 0,
            total_active: 0,
            total_suspended: 0,
            total_failed: 0,
            total_disk_bytes: 0,
            total_hostings_disk_bytes: 0,
            total_node_disk_total_bytes: 0,
            total_bw_out_24h: 0,
            total_requests_24h: 0,
        };
        let j = serde_json::to_string(&c).expect("ser");
        let back: ClusterStats = serde_json::from_str(&j).expect("de");
        assert_eq!(c, back);
    }

    #[test]
    fn check_report_splits_issues_from_passing_lines() {
        let item = |label: &str, severity: &str| FtpCheckItem {
            label: label.into(),
            severity: severity.into(),
            ..Default::default()
        };
        let r = FtpCheckReport {
            items: vec![
                item("owned", "ok"),
                item("logs readable", "warn"),
                item("note", "info"),
                item("wp-config readable", "error"),
            ],
            ..Default::default()
        };
        assert_eq!(r.issue_count(), 2);
        // `info` is a note, not a problem: it folds away with the passes.
        assert_eq!(r.passing_count(), 2);

        let clean = FtpCheckReport {
            items: vec![item("owned", "ok")],
            ..Default::default()
        };
        assert_eq!(clean.issue_count(), 0);
        assert_eq!(clean.passing_count(), 1);
    }
}

/// One line of the FTP self-check.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub struct FtpCheckItem {
    /// Stable machine id (`local_root`, `shadow`, `vsftpd_unit`, …).
    pub id: String,
    /// One-line operator-facing statement of what was checked.
    pub label: String,
    /// `ok` | `warn` | `error` | `info`.
    pub severity: String,
    /// What was actually measured, verbatim — the operator quotes this.
    pub detail: String,
    /// Empty, or the repair that fixes it: `site_repair` | `node_config`.
    pub fix: String,
}

/// Result of probing one hosting's FTP setup on its owning node.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub struct FtpCheckReport {
    pub items: Vec<FtpCheckItem>,
    /// `local_root` as read from the per-user vsftpd config; "" = no file.
    pub local_root: String,
    /// What it should be — the hosting's `root_dir`.
    pub expected_root: String,
    pub listen_port: u16,
    /// `hash` | `locked` | `star` | `empty` | `no_user`.
    pub shadow_state: String,
    /// Which node answered, for the multi-node case.
    pub node_id: String,
}

impl FtpCheckReport {
    /// Worst severity present, for the card's header pill.
    pub fn worst(&self) -> &'static str {
        if self.items.iter().any(|i| i.severity == "error") {
            "error"
        } else if self.items.iter().any(|i| i.severity == "warn") {
            "warn"
        } else {
            "ok"
        }
    }
    /// Findings that want attention (`warn` or `error`) — the ones a check
    /// row lists up front. Everything else folds away under "N pass".
    pub fn issue_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.severity == "error" || i.severity == "warn")
            .count()
    }
    /// The rest: `ok` and `info` lines.
    pub fn passing_count(&self) -> usize {
        self.items.len() - self.issue_count()
    }
    /// True when at least one finding has a one-click repair.
    pub fn has_site_repair(&self) -> bool {
        self.items.iter().any(|i| i.fix == "site_repair")
    }
    pub fn has_node_repair(&self) -> bool {
        self.items.iter().any(|i| i.fix == "node_config")
    }
    /// True when a finding is fixed by raising the node's postfix message
    /// size limit (Settings → Mail → Largest message), not by a repair.
    pub fn has_mail_size_fix(&self) -> bool {
        self.items.iter().any(|i| i.fix == "mail_size")
    }
    /// True when a finding is fixed by tightening wp-config.php.
    pub fn has_config_fix(&self) -> bool {
        self.items.iter().any(|i| i.fix == "wp_config_tighten")
    }
    /// True when a finding is fixed by tightening logs/ and tmp/.
    pub fn has_site_dirs_fix(&self) -> bool {
        self.items.iter().any(|i| i.fix == "site_dirs_tighten")
    }
    /// True when FTPS is off and the card should offer to switch it on.
    pub fn can_enable_ftps(&self) -> bool {
        self.items.iter().any(|i| i.fix == "enable_ftps")
    }
    /// True when FTPS is on, so the card can offer to switch it back off.
    /// The way back matters more than the way in: this is the setting most
    /// likely to need reverting in a hurry, and the operator should not have
    /// to reach for a shell to do it.
    pub fn can_disable_ftps(&self) -> bool {
        self.items.iter().any(|i| i.fix == "disable_ftps")
    }
}

/// One snapshot of a site, as the panel lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SnapshotSummary {
    /// Restic's short id — what a diff or a restore is addressed by.
    pub id: String,
    /// RFC3339, as restic prints it.
    pub time: String,
    /// Why it was taken: `pre-update`, `scheduled`, `manual`. Also carries
    /// [`SNAPSHOT_TAG_WITH_DB`] when there is a database dump in it.
    pub tags: Vec<String>,
}

/// Whether a WordPress site takes public sign-ups, and what they become.
///
/// Both halves travel together because either alone answers the wrong
/// question. Open registration is normal for a shop or a member area; it is
/// only alarming when the role a stranger lands in can write.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpRegistrationView {
    pub open: bool,
    /// `subscriber` on a sane install.
    #[serde(default)]
    pub default_role: String,
}

impl WpRegistrationView {
    /// Does this hand a stranger real standing on the site?
    ///
    /// `subscriber` and `customer` can read and buy, which is what open
    /// registration is FOR. Anything else can write, and that is not spam any
    /// more — it is an incident.
    pub fn grants_privilege(&self) -> bool {
        self.open
            && !matches!(
                self.default_role.trim().to_ascii_lowercase().as_str(),
                "subscriber" | "customer" | ""
            )
    }
}

/// Tag marking a snapshot that holds a database dump as well as files.
///
/// Lives here rather than beside the restic adapter because the PANEL is what
/// has to read it — to decide whether to offer the database at all — and the
/// web binary deliberately does not link `hyperion-adapters`.
pub const SNAPSHOT_TAG_WITH_DB: &str = "with-db";

impl SnapshotSummary {
    /// Is there a database in this snapshot?
    ///
    /// False for every snapshot taken before snapshots included one, and for
    /// any whose dump failed. The distinction is load-bearing: offering to
    /// restore a database that is not there fails at the very end of a
    /// restore, after the files have already been replaced.
    pub fn has_database(&self) -> bool {
        self.tags.iter().any(|t| t == SNAPSHOT_TAG_WITH_DB)
    }

    /// When it was taken, in unix seconds. `None` when restic's timestamp does
    /// not parse — and such a snapshot is never treated as old enough to
    /// delete.
    pub fn taken_at(&self) -> Option<i64> {
        chrono::DateTime::parse_from_rfc3339(self.time.trim())
            .ok()
            .map(|t| t.timestamp())
    }
}

/// How long a site's snapshots are kept: `[snapshots] keep_days` and
/// `keep_last` in agent.toml.
///
/// Measured from NOW, not the way restic's own `--keep-within` measures it
/// (from the newest snapshot). With restic's rule a site that stopped taking
/// snapshots kept its old ones forever, because the newest is always within
/// N days of itself — which is not what "delete snapshots after 14 days" means
/// to anybody.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRetention {
    /// Delete snapshots older than this many days. 0 = never by age.
    #[serde(default)]
    pub keep_days: u32,
    /// Always keep this many of the newest, however old. A site that has had
    /// no update for a month still has something to go back to.
    #[serde(default)]
    pub keep_last: u32,
}

impl Default for SnapshotRetention {
    fn default() -> Self {
        Self {
            keep_days: 30,
            keep_last: 3,
        }
    }
}

impl SnapshotRetention {
    /// The snapshots this rule deletes at `now` (unix seconds).
    pub fn expired<'a>(
        &self,
        snapshots: &'a [SnapshotSummary],
        now: i64,
    ) -> Vec<&'a SnapshotSummary> {
        if self.keep_days == 0 {
            return Vec::new();
        }
        let cutoff = now - i64::from(self.keep_days) * 86_400;
        let mut newest_first: Vec<&SnapshotSummary> = snapshots.iter().collect();
        // Unparseable times sort as the newest, so they fill the kept slots
        // rather than being the first to go.
        newest_first.sort_by_key(|s| std::cmp::Reverse(s.taken_at().unwrap_or(i64::MAX)));
        newest_first
            .into_iter()
            .skip(self.keep_last as usize)
            .filter(|s| s.taken_at().is_some_and(|t| t <= cutoff))
            .collect()
    }

    /// One sentence for the panel.
    pub fn describe(&self) -> String {
        let last = match self.keep_last {
            0 => String::new(),
            1 => " (the newest one is always kept)".to_string(),
            n => format!(" (the newest {n} are always kept)"),
        };
        match self.keep_days {
            0 => "kept until deleted by hand".to_string(),
            1 => format!("deleted after 1 day{last}"),
            d => format!("deleted after {d} days{last}"),
        }
    }
}

/// Everything the Snapshots section of a site needs, from the owning node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotOverview {
    /// Newest last, as restic lists them.
    #[serde(default)]
    pub snapshots: Vec<SnapshotSummary>,
    /// `ready`, `not_installed` (no restic on the node), `disabled`
    /// (`[snapshots] enabled = false`) or `mode_off` (the node keeps archives
    /// only). Existing snapshots are listed whatever this says.
    #[serde(default)]
    pub engine: String,
    /// The node's `[protection] mode`: `backups`, `snapshots` or `both`.
    #[serde(default)]
    pub protection_mode: String,
    #[serde(default)]
    pub retention: SnapshotRetention,
    /// Size of the site's repository on disk. 0 when there is none.
    #[serde(default)]
    pub repo_bytes: u64,
}

/// What a snapshot restore actually did.
///
/// Every field is here because the operator has to be able to tell the
/// difference between things that look alike afterwards: files put back
/// versus left alone, a database restored versus a snapshot that never held
/// one, and — most of all — whether the state that was just overwritten was
/// itself kept. A restore reported as a bare "done" is not something anyone
/// can act on when it turns out to have been the wrong snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRestoreOutcome {
    /// The snapshot that was put back.
    pub snapshot: String,
    pub files_restored: bool,
    pub db_restored: bool,
    /// The snapshot taken of the state this restore replaced. EMPTY when one
    /// could not be taken — which is not the same as "there was nothing to
    /// keep", and the panel says so.
    #[serde(default)]
    pub safety_snapshot: String,
    /// Where the previous document root was moved to. Empty when the files
    /// were left alone. It is NOT deleted: the operator may have restored the
    /// wrong snapshot, and this is the only way back.
    #[serde(default)]
    pub previous_site_kept_at: String,
}

/// What changed between two snapshots.
///
/// The question a `tar.gz` cannot answer, and the one an operator asks every
/// time a site breaks after an update. `sample` is a handful of paths, not
/// the whole list: a WordPress core update touches thousands of files and
/// nobody reads that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SnapshotDiff {
    pub added: i64,
    pub removed: i64,
    pub modified: i64,
    pub sample: Vec<String>,
}

#[cfg(test)]
mod snapshot_retention_tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn snap(id: &str, days_ago: i64, now: i64) -> SnapshotSummary {
        let t = chrono::DateTime::from_timestamp(now - days_ago * DAY, 0).expect("time");
        SnapshotSummary {
            id: id.into(),
            time: t.to_rfc3339(),
            tags: vec![],
        }
    }

    fn ids(v: Vec<&SnapshotSummary>) -> Vec<String> {
        let mut out: Vec<String> = v.into_iter().map(|s| s.id.clone()).collect();
        out.sort();
        out
    }

    #[test]
    fn age_is_measured_from_now_not_from_the_newest_snapshot() {
        let now = 1_800_000_000;
        // A site that stopped taking snapshots a month ago: restic's
        // --keep-within would keep all of these, because each is within 14 days
        // of the newest.
        let snaps = vec![snap("a", 40, now), snap("b", 35, now), snap("c", 31, now)];
        let rule = SnapshotRetention {
            keep_days: 14,
            keep_last: 0,
        };
        assert_eq!(ids(rule.expired(&snaps, now)), vec!["a", "b", "c"]);
    }

    #[test]
    fn the_newest_are_kept_however_old() {
        let now = 1_800_000_000;
        let snaps = vec![
            snap("old", 60, now),
            snap("mid", 20, now),
            snap("new", 16, now),
            snap("today", 0, now),
        ];
        let rule = SnapshotRetention {
            keep_days: 14,
            keep_last: 2,
        };
        // "today" and "new" are the two newest; "mid" and "old" are past 14 days.
        assert_eq!(ids(rule.expired(&snaps, now)), vec!["mid", "old"]);
    }

    #[test]
    fn zero_days_never_deletes_and_bad_times_are_never_old() {
        let now = 1_800_000_000;
        let mut snaps = vec![snap("old", 400, now)];
        let never = SnapshotRetention {
            keep_days: 0,
            keep_last: 0,
        };
        assert!(never.expired(&snaps, now).is_empty());
        snaps.push(SnapshotSummary {
            id: "garbled".into(),
            time: "not a time".into(),
            tags: vec![],
        });
        let rule = SnapshotRetention {
            keep_days: 1,
            keep_last: 0,
        };
        assert_eq!(ids(rule.expired(&snaps, now)), vec!["old"]);
    }

    #[test]
    fn restic_timestamps_parse() {
        let s = SnapshotSummary {
            id: "x".into(),
            time: "2026-09-16T21:41:48.442341243Z".into(),
            tags: vec![],
        };
        assert!(s.taken_at().is_some());
        let s = SnapshotSummary {
            time: "2026-09-16T23:41:48.442341243+02:00".into(),
            ..s
        };
        assert!(s.taken_at().is_some());
    }

    #[test]
    fn the_rule_reads_as_a_sentence() {
        let r = SnapshotRetention {
            keep_days: 14,
            keep_last: 3,
        };
        assert_eq!(
            r.describe(),
            "deleted after 14 days (the newest 3 are always kept)"
        );
        let r = SnapshotRetention {
            keep_days: 0,
            keep_last: 3,
        };
        assert_eq!(r.describe(), "kept until deleted by hand");
    }
}

#[cfg(test)]
mod notification_topic_tests {
    use super::{notification_replaces, notification_topic};

    #[test]
    fn every_emitted_kind_lands_in_its_topic() {
        // The kinds the agent emits today (service/notify.rs `notify_admins*`).
        for (kind, topic) in [
            ("monitor.down:a.cz", "uptime"),
            ("monitor.up:a.cz", "uptime"),
            ("cert.renew_failed:a.cz", "certs"),
            ("cert.renewed_late:a.cz", "certs"),
            ("cert.wildcard_manual:a.cz", "certs"),
            ("site_check_broken", "pages"),
            ("wp.update.paused:id:akismet", "wordpress"),
            ("wp.core.failed:id", "wordpress"),
            ("wp.update.backup_failed:a.cz", "wordpress"),
            ("protection.package:a.cz", "protection"),
            ("wp.update.major:id:x", "wordpress"),
            ("wp.integrity:id", "wordpress"),
            ("wp.integrity.review:a.cz", "wordpress"),
            ("wp.signup_flood:a.cz", "wordpress"),
            ("wp_mail_override", "mail"),
            ("wp_mail_failing", "mail"),
            ("php_mem_auto", "php"),
            ("php_workers", "php"),
            ("php_workers:a.cz", "php"),
            ("quota.over:a.cz", "quota"),
            ("quota.resolved:a.cz", "quota"),
            ("system.rofs", "server"),
            ("hosting.trash", "trash"),
            ("docker.project:shop", "docker"),
            ("docker.daemon", "docker"),
            ("docker.node:node_a", "docker"),
            ("docker.update:node_a", "docker"),
            ("url.monitor:7", "uptime"),
            ("url.cert:7", "uptime"),
            ("hosting.something_else", "other"),
            ("brand_new", "other"),
            ("", "other"),
        ] {
            assert_eq!(notification_topic(kind).0, topic, "{kind}");
        }
    }

    #[test]
    fn only_per_site_php_worker_alerts_replace_their_card() {
        assert!(notification_replaces("php_workers:a.cz"));
        assert!(!notification_replaces("php_workers"));
        assert!(!notification_replaces("php_workers:"));
        assert!(!notification_replaces("php_mem_auto"));
        assert!(!notification_replaces("cert.renew_failed:a.cz"));
    }

    #[test]
    fn docker_alerts_fold_into_one_card_per_subject() {
        assert!(notification_replaces("docker.project:shop"));
        assert!(notification_replaces("docker.project:(other)"));
        assert!(notification_replaces("docker.daemon"));
        assert!(notification_replaces("docker.node:node_a"));
        assert!(notification_replaces("docker.update:node_a"));
        assert!(!notification_replaces("docker.update"));
        assert!(!notification_replaces("docker.update:"));
        assert!(notification_replaces("url.monitor:7"));
        assert!(!notification_replaces("url.monitor"));
        assert!(!notification_replaces("url.monitor:"));
        assert!(!notification_replaces("url.cert:7"));
        assert!(!notification_replaces("docker.node"));
        assert!(!notification_replaces("docker.project"));
        assert!(!notification_replaces("docker.project:"));
        assert!(!notification_replaces("docker.daemon:x"));
    }
}
