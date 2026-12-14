//! JSON length-prefixed framing.
//!
//! Each frame on the wire is `u32be length || JSON bytes`.
//! `MAX_FRAME` is enforced both at write and read.

use crate::{
    error::RpcError,
    wire::{AgentInfo, DeleteOpts, HostingCreateReq, HostingCreated, HostingSelector},
};
use hyperion_types::{
    BackupRunWire, CertInfo, CertIssueRequest, CertRenewResult, ClusterStats, DashboardAlert,
    DnsCheckResult, ExpiringHosting, HostingDetail, HostingExpiry, HostingLimits, HostingProfile,
    HostingStats, HostingSummary, HostingUsageBucket, NodeInviteMint, NodeInviteSummary, NodeStats,
    NodeSummary, ProfileApply, ProfileInput, SuspendReason, WpInstallRequest, WpInstallStatus,
};
use hyperion_validate::Domain;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Hard cap on a single JSON frame (length-prefixed).
///
/// History:
///   v0: 4 MiB. Plugin / theme upload (WpAssetUpload) blew past
///       this on 17 MB ZIPs because Vec<u8> serialised as a JSON
///       byte-array balloons to ~4x the binary size.
///   v1: Switched WpAssetUpload/Replace `bytes` to base64-encoded
///       String (~1.37x wire), and raised the cap to 128 MiB so
///       the 100 MB web body limit + base64 overhead + envelope
///       all fit comfortably with headroom for backup restores.
///
/// The cap is shared by Unix-socket RPC (master ↔ local agent)
/// and signed HTTPS RPC (master ↔ worker on :9443). The latter
/// is bounded by network MTU rather than memory pressure, so the
/// real ceiling is whatever the operator's plumbing tolerates.
pub const MAX_FRAME: usize = 128 * 1024 * 1024;

/// Default `limit` for `Request::JobList` when the caller omits one.
/// 50 is enough for the dashboard "recent jobs" widget without
/// blowing past frame size; the explicit cap is 1000 server-side.
fn default_job_limit() -> i64 {
    50
}

/// A PEM blob carried inside an RPC request. On the wire it is just its
/// inner string (`#[serde(transparent)]`), but its `Debug` deliberately
/// prints nothing — so the `debug!(?req, "received request")` at the
/// socket boundary can't spill an uploaded **private key** (or a wall of
/// cert text) into the agent log. Use [`RedactedPem::into_inner`] to get
/// the bytes; `String` converts in via `Into`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct RedactedPem(pub String);

impl RedactedPem {
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl From<String> for RedactedPem {
    fn from(s: String) -> Self {
        RedactedPem(s)
    }
}

impl std::fmt::Debug for RedactedPem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedactedPem(<redacted>)")
    }
}

/// A single secret carried in an RPC request. Transparent on the wire; its
/// `Debug` prints nothing, so the `debug!(?req)` at the socket boundary
/// cannot spill a MaxMind licence key into the agent log.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(transparent)]
pub struct RedactedString(pub String);

impl RedactedString {
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl From<String> for RedactedString {
    fn from(s: String) -> Self {
        RedactedString(s)
    }
}

impl std::fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedactedString(<redacted>)")
    }
}

/// A `field → value` config map carried in an RPC request. On the wire it is
/// exactly its inner `BTreeMap` (`#[serde(transparent)]`), but its `Debug`
/// masks the VALUE of any secret-looking key (password / secret / token /
/// passphrase / webhook / key) so the `debug!(?req, "received request")` at
/// the socket boundary can't spill an SMTP password, S3 secret key, or Slack
/// webhook into the agent log. Non-secret keys (section names, hosts, ports,
/// booleans) still print, which keeps the log useful for config writes. Use
/// [`RedactedFields::into_inner`] to get the map back; a `BTreeMap` converts
/// in via `Into`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(transparent)]
pub struct RedactedFields(pub std::collections::BTreeMap<String, String>);

impl RedactedFields {
    pub fn into_inner(self) -> std::collections::BTreeMap<String, String> {
        self.0
    }

    /// True when the key names a credential whose value must not be logged.
    /// Deliberately broad (substring match): over-redaction only costs a
    /// little debug visibility, while a missed secret costs a log leak.
    fn is_secret_key(key: &str) -> bool {
        let k = key.to_ascii_lowercase();
        [
            "password",
            "secret",
            "token",
            "passphrase",
            "webhook",
            "key",
        ]
        .iter()
        .any(|needle| k.contains(needle))
    }
}

impl From<std::collections::BTreeMap<String, String>> for RedactedFields {
    fn from(m: std::collections::BTreeMap<String, String>) -> Self {
        RedactedFields(m)
    }
}

impl std::fmt::Debug for RedactedFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut m = f.debug_map();
        for (k, v) in &self.0 {
            if Self::is_secret_key(k) {
                m.entry(k, &"<redacted>");
            } else {
                m.entry(k, v);
            }
        }
        m.finish()
    }
}

// `IntoStaticStr` gives `<&'static str>::from(&req)` = the variant name, so the
// rpc-server can log WHICH request arrived without formatting its params via
// `Debug` (params can carry plaintext secrets — passwords, tokens, S3 keys,
// webhooks — that `debug!(?req)` would otherwise spill into the agent log).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, strum::IntoStaticStr)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Request {
    AgentInfo,
    /// Operator escape hatch (Block B re-pin): clear the pinned
    /// master_rpc_pubkey so the next heartbeat re-adopts the master's
    /// current key after a deliberate master-key rotation.
    AgentRepin,
    HostingCreate(HostingCreateReq),
    HostingList,
    HostingGet(HostingSelector),
    HostingDelete {
        sel: HostingSelector,
        opts: DeleteOpts,
    },
    HostingSetLimits {
        sel: HostingSelector,
        limits: HostingLimits,
    },
    HostingGetLimits(HostingSelector),
    HostingSuspend {
        sel: HostingSelector,
        reason: SuspendReason,
    },
    HostingResume(HostingSelector),
    /// Change a hosting's PHP runtime version. The agent will tear
    /// down the old FPM pool, persist the new version, bring up the
    /// new pool, re-apply per-hosting PHP limits, and rewrite the
    /// nginx vhost so fastcgi_pass points at the new socket. Fails
    /// if the hosting isn't PHP-kind or is suspended/deleting.
    HostingSetPhpVersion {
        sel: HostingSelector,
        version: hyperion_types::PhpVersion,
    },
    /// ⌘K search: every alias, Linux user, database name/user and FTP
    /// login of every live hosting on this node. Read-only. An agent that
    /// predates it answers with an error and the panel searches that node
    /// by domain only.
    HostingSearchIndex,
    TrashList,
    TrashRestore(HostingSelector),
    TrashPurge(HostingSelector),
    /// Apply per-hosting vhost options. See `AgentRpc::hosting_set_vhost_options`.
    HostingSetVhostOptions {
        sel: HostingSelector,
        options: hyperion_types::VhostOptions,
        /// `None` = leave existing hash alone. `Some("")` also
        /// treated as "leave alone" by the agent.
        basic_auth_password: Option<String>,
    },
    /// Change a reverse-proxy hosting's upstream URL (its `proxy_pass` target).
    /// Validates the URL, updates the row, and re-renders the vhost (gated on
    /// `nginx -t`). Rejected for a non-proxy hosting.
    HostingSetProxyUpstream {
        sel: HostingSelector,
        upstream_url: String,
    },
    /// Replace a hosting's alias domains (SANs). Rewrites nginx server_name +
    /// reloads. New aliases are not covered by the existing cert until re-issued.
    HostingSetAliases {
        sel: HostingSelector,
        aliases: Vec<hyperion_validate::Domain>,
    },
    HostingSetWpDebug {
        sel: HostingSelector,
        enabled: bool,
        log: bool,
        display: bool,
    },
    HostingSetRedis {
        sel: HostingSelector,
        enabled: bool,
    },
    /// Read the registration spam guard state for one hosting (owning node).
    RegGuardView {
        sel: HostingSelector,
    },
    /// Turn the registration spam guard on or off for one hosting. On enable,
    /// writes the must-use plugin; on disable, removes it. Owning node.
    RegGuardSet {
        sel: HostingSelector,
        enabled: bool,
    },
    /// Read the contact form guard state for one hosting (owning node).
    FormGuardView {
        sel: HostingSelector,
    },
    /// Turn the contact form guard on or off for one hosting. On enable,
    /// writes its module of the must-use plugin; on disable, removes it.
    /// Owning node.
    FormGuardSet {
        sel: HostingSelector,
        enabled: bool,
        /// Switch the sum the site's forms ask. Absent leaves it as it is; a
        /// node older than the field ignores it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        math: Option<bool>,
    },
    /// Can somebody be signed in to this site's WordPress from the panel?
    /// `admins` also lists the site's administrators, which boots WordPress,
    /// so a caller that only draws a button leaves it off. Owning node.
    WpLoginView {
        sel: HostingSelector,
        #[serde(default)]
        admins: bool,
    },
    /// Make a link that signs its opener in to the site's wp-admin once,
    /// within a minute. `user_id` picks the administrator; absent means the
    /// one with the lowest id. `actor` is the panel user the audit row
    /// names. Owning node.
    WpLoginLink {
        sel: HostingSelector,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_id: Option<u64>,
        #[serde(default)]
        actor: String,
    },
    HostingRotateRedisPassword {
        sel: HostingSelector,
    },
    HostingRotateWpDebugLog {
        sel: HostingSelector,
    },
    HostingUsage {
        sel: HostingSelector,
        limit: i64,
    },
    HostingSetExpiry {
        sel: HostingSelector,
        expiry: HostingExpiry,
    },
    HostingGetExpiry(HostingSelector),
    HostingClearExpiry(HostingSelector),
    /// Generic per-hosting key/value store (notes, tags, …). Keyed by
    /// the hosting's ULID string directly (panel-side metadata, not
    /// node-specific) so no selector resolution is needed.
    HostingKvSet {
        hosting_id: String,
        key: String,
        value: String,
    },
    HostingKvList {
        hosting_id: String,
    },
    /// What the WAF refused on one hosting (totals + recent refusals),
    /// answered by the owning node from its own hit records.
    HostingWafActivity {
        hosting_id: String,
    },
    /// What the cluster Protection page needs from one node: every site's
    /// WAF setup and refusals, the busiest addresses, and the bans of the
    /// last `days` (plus every one still active). An older node cannot
    /// decode it and drops the connection; the page says so.
    WafOverview {
        days: u32,
    },
    /// This node's ModSecurity engine (module + Core Rule Set) and how many
    /// of its sites use it.
    ModsecStatus,
    /// Install ModSecurity + the Core Rule Set on this node (apt; minutes).
    ModsecInstall,
    UpcomingExpiries {
        within_seconds: i64,
    },
    SchedulerTick,
    BackupNow {
        sel: HostingSelector,
        /// Enabled S3 targets resolved on the master (secrets inline) — the
        /// node uploads to these after the local backup. Empty for internal /
        /// transient backups. `#[serde(default)]` so a pre-field master/worker
        /// pair stays compatible.
        #[serde(default)]
        s3_targets: Vec<hyperion_types::S3BackupTarget>,
        /// Master job id to publish per-phase sub-step progress under, readable
        /// via `BackupProgress`. None = don't publish (internal/transient
        /// backups). `#[serde(default)]` for master/worker version skew.
        #[serde(default)]
        progress_job_id: Option<String>,
    },
    BackupList {
        sel: HostingSelector,
        limit: i64,
    },
    InviteCreate {
        label: String,
        ttl_secs: i64,
    },
    InviteList,
    InviteRevoke {
        token_hash: String,
    },
    AuditList {
        limit: i64,
    },
    /// Filtered, paged read of this node's audit log — the filters run in
    /// SQL over the whole table, not over a newest-N window. Nodes older
    /// than this request reject it as an undecodable body; the panel then
    /// falls back to `AuditList`.
    AuditSearch {
        filter: AuditSearchFilter,
    },
    CertIssue {
        domain: Domain,
    },
    CertRenewAll,
    WpInstall {
        sel: HostingSelector,
        req: WpInstallRequest,
    },
    WpStatus {
        sel: HostingSelector,
    },
    DnsCheck {
        domain: Domain,
    },
    DnsSpfCheck {
        domain: Domain,
    },
    CertIssueAcme {
        sel: HostingSelector,
        req: CertIssueRequest,
    },
    /// Drop a hosting's certificate and fall back to the self-signed
    /// bootstrap. Makes replacing a working certificate a deliberate
    /// two-step, instead of something you reach by clicking Issue twice.
    CertDelete {
        sel: HostingSelector,
    },
    /// Probe a site for a WordPress fatal + name the culprit plugin/theme.
    WpFatalCheck {
        sel: HostingSelector,
    },
    /// Park a fataling plugin by renaming its directory (no PHP involved).
    WpEmergencyDisable {
        sel: HostingSelector,
        slug: String,
    },
    /// Rename a parked plugin back; it comes back INACTIVE.
    WpEmergencyRestore {
        sel: HostingSelector,
        slug: String,
    },
    /// Phase 1 of a DNS-01 wildcard issuance.
    /// Always the manual flow: returns the TXT records for the operator
    /// to publish, since the server holds no DNS credentials.
    CertDns01Begin {
        sel: HostingSelector,
        staging: bool,
    },
    /// Phase 2 of a manual DNS-01 issuance — the TXT is live, validate
    /// + install the cert.
    CertDns01Finish {
        sel: HostingSelector,
    },
    /// [`Request::CertDns01Finish`] that fails closed: refuses (leaving the
    /// order pending) unless the DNS pre-flight actually passed. A separate
    /// variant, not a flag, so an older node rejects it instead of silently
    /// running the lenient path.
    CertDns01FinishStrict {
        sel: HostingSelector,
    },
    /// DNS-01 phase 1 for a bare domain NOT tied to a hosting — a test
    /// node's `*.<base>` wildcard, issued once and reused by every
    /// auto-subdomain. `email` falls back to the agent `[acme]` default
    /// when `None`.
    CertDns01BeginDomain {
        domain: Domain,
        #[serde(default)]
        email: Option<String>,
        staging: bool,
    },
    /// DNS-01 phase 2 for a bare (hosting-less) domain.
    CertDns01FinishDomain {
        domain: Domain,
    },
    /// Fail-closed [`Request::CertDns01FinishDomain`].
    CertDns01FinishDomainStrict {
        domain: Domain,
    },
    /// Install an operator-supplied certificate (non-ACME: private CA,
    /// pre-purchased, or self-signed bootstrap). The service validates the
    /// PEM, confirms the key matches the cert and the cert covers the
    /// hosting's domain + aliases, then marks it `renewal_type = "manual"`
    /// so the ACME sweep never overwrites it.
    CertUpload {
        sel: HostingSelector,
        cert_pem: RedactedPem,
        key_pem: RedactedPem,
        #[serde(default)]
        ca_bundle_pem: Option<RedactedPem>,
    },
    HostingStats {
        sel: HostingSelector,
    },
    /// Stats for EVERY active hosting on the node, in one call. The
    /// /stats per-site breakdown needs all of them; asking with N ×
    /// `HostingStats` would be N round-trips per node.
    HostingStatsAll,
    /// Every active hosting's usage over the last `window_secs`, for the
    /// /stats range picker. 0 = live. An older node answers 400, and the page
    /// falls back to `HostingStatsAll` for it.
    HostingUsageRange {
        window_secs: i64,
    },
    NodeStats,
    /// Whether this node could run a PHP-FPM master per site user, and what
    /// that would cost. An older node answers 400; the Nodes page shows "not
    /// reported" for it.
    NodeFpmPreflight,
    ClusterStats,
    NodeMetricsHistory {
        /// Max samples to return (clamped 1..=2000). Typical: 48 for
        /// ~4 hours @ 5min tick.
        limit: i64,
    },
    /// Set or clear the per-hosting ACME contact email override.
    /// `email: None` means "clear → fall back to agent-wide default".
    SetHostingAcmeEmail {
        sel: HostingSelector,
        email: Option<String>,
    },
    /// Get status of all system services Hyperion depends on
    /// (nginx, mariadb, postgresql, php-fpm versions, vsftpd, etc.)
    /// for the /health page + dashboard widget.
    ServicesHealth,
    /// Dump the node's firewall ruleset. Tries `nft list ruleset`
    /// first (modern Debian); falls back to `iptables -L -n -v`
    /// when nftables isn't installed or returns empty. Read-only —
    /// the operator inspects, doesn't mutate, via this RPC.
    FirewallList,
    /// Apply a hardcoded firewall template (one of the `port_templates()`
    /// IDs: "web" | "mail" | "hyperion" | "worker_rpc" | "ssh" | "ftp")
    /// on this node. Rules go into our own `inet hyperion` table —
    /// any pre-existing operator nft rules in other tables/chains
    /// stay untouched. Each rule carries a `hyperion:<template_id>`
    /// comment so the operator can grep them later. Recorded in the
    /// node's firewall state and re-applied by the agent at startup.
    FirewallApplyTemplate {
        template_id: String,
    },
    /// Remove a preset's rules (by their `hyperion:<tag>` comments) from
    /// this node. Answered with `FirewallTemplateApplied` (`applied` =
    /// removed). Refuses the SSH preset while default-drop depends on it.
    FirewallRemoveTemplate {
        template_id: String,
    },
    /// Turn hyperion's input chain into a real firewall: `policy drop`, with
    /// loopback, established/related and every sshd port explicitly allowed
    /// FIRST and verified in the ruleset before the policy flips.
    ///
    /// Arms a deadline: unless `FirewallConfirmDefaultDrop` arrives within
    /// `rollback_after_secs`, the policy goes back to accept — including
    /// after an agent restart, because the deadline is a file.
    /// Announce a newly provisioned hosting on Slack. Idempotent: a second
    /// call for the same hosting is a no-op, so a retry or a re-applied
    /// profile cannot announce the site twice.
    HostingAnnounceCreated {
        sel: HostingSelector,
    },
    /// Empty the hosting's FastCGI page cache on its owning node.
    HostingPageCachePurge {
        sel: HostingSelector,
    },
    /// Turn the per-hosting permission self-repair on or off. Absent key ⇒ on.
    HostingPermAutohealSet {
        sel: HostingSelector,
        enabled: bool,
    },
    FirewallEnableDefaultDrop {
        rollback_after_secs: i64,
    },
    /// The operator got back in. Cancels the pending revert.
    FirewallConfirmDefaultDrop,
    /// Put the chain back to accepting everything.
    FirewallDisableDefaultDrop,
    /// Seconds left to confirm; `None` when nothing is armed.
    FirewallArmStatus,
    /// `systemctl restart <name>` on a whitelisted unit. Restarts
    /// hyperion-agent itself are refused (would terminate this RPC
    /// session); operator must SSH for self-restart.
    ServiceRestart {
        name: String,
    },
    /// `apt-get install -y <pkg>` then `systemctl enable --now <name>`.
    /// `name` must be in the same whitelist as restart. Maps service
    /// name to apt package name (typically identical).
    ///
    /// Returns IMMEDIATELY after spawning the install in the
    /// background. Operator polls `ServiceInstallStatus` to follow
    /// the live log tail.
    ServiceInstall {
        name: String,
    },
    /// Read the state of the most-recent / in-progress
    /// service-install job. Empty when no install has ever run.
    ServiceInstallStatus,
    /// `systemctl <action> <name>` for `action` in start | stop | enable |
    /// disable, on the same whitelist as restart. Stop and disable are
    /// refused for the panel's core units (nginx, hyperion-web,
    /// hyperion-agent): either one cuts the operator off from the panel
    /// with no way back short of SSH.
    ServiceControl {
        name: String,
        action: String,
    },
    /// Last `lines` journal lines of a whitelisted unit (capped at 500).
    /// Read-only, so the agent's own unit is allowed.
    ServiceJournal {
        name: String,
        lines: u32,
    },
    /// Every PHP branch installed on this node: its build, whether FPM is
    /// there, the sites set to it and whether phpMyAdmin runs on it. Raw
    /// facts — the master judges them against its advisory table.
    PhpRuntimes,
    /// `apt-get purge` every `php<branch>*` package. Refused while any site
    /// on the node (trashed ones included) is set to the branch, or while
    /// phpMyAdmin runs on it with nowhere else to go. Runs in the
    /// background on the service-install slot; poll `ServiceInstallStatus`.
    PhpUninstall {
        branch: String,
    },
    /// Setup wizard: install the chosen server software (PHP, databases,
    /// FTP, phpMyAdmin, Redis) as the transient unit
    /// `hyperion-setup-stack.service`. `components` is checked against an
    /// allow-list and needs at least one PHP version. Returns once started;
    /// poll `SetupStackStatus`.
    SetupStackStart {
        components: Vec<String>,
        /// vsftpd control port; 0 = the default 21.
        #[serde(default)]
        ftp_port: u16,
    },
    /// Where the setup wizard's software install stands.
    SetupStackStatus,
    /// Setup wizard: set this server's hostname and time zone and the ACME
    /// contact email, then restart the agent so it reads them. An empty
    /// field leaves that value alone. A hostname change is refused once any
    /// hosting exists — the master's node id is its hostname.
    SetupSystemApply {
        hostname: String,
        timezone: String,
        contact_email: String,
    },
    /// Upload bytes for a new WordPress asset (plugin or theme ZIP).
    /// The kind + filename + bytes already arrived on the web handler;
    /// this RPC asks the agent to write the file under
    /// /var/lib/hyperion/wp-assets/<id>/ + insert the DB row.
    /// Deduplicates on SHA-256 — re-uploading the same bytes returns
    /// the existing row id instead of inserting a second copy.
    WpAssetUpload {
        /// "plugin" or "theme".
        kind: String,
        /// Original filename the operator picked.
        original_name: String,
        /// Raw ZIP bytes, base64-encoded (standard alphabet, padding).
        /// JSON byte-arrays were ~4x the binary size and started
        /// hitting MAX_FRAME on real plugin uploads (17 MB ZIPs
        /// → ~65 MB JSON). Base64 is ~1.37x and survives JSON
        /// without escapes.
        bytes_b64: String,
        /// Web user who triggered the upload.
        uploaded_by: String,
    },
    /// List every uploaded asset. Used by /profiles/wp-assets.
    WpAssetList,
    /// Delete an asset row + the on-disk file. The asset is just a
    /// pointer-target for hosting profiles; deleting it doesn't
    /// touch hostings that previously installed the plugin from
    /// it. Profiles that still reference @asset:<id> will fail at
    /// next apply with a clear error.
    WpAssetDelete {
        id: i64,
    },
    /// Install one uploaded asset (plugin or theme ZIP) onto a
    /// WordPress hosting via wp-cli. Reuses the same `wp_cli`
    /// adapter the profile-apply flow uses, but lets the operator
    /// trigger a one-off install without creating a profile first.
    WpInstallFromAsset {
        sel: HostingSelector,
        asset_id: i64,
        /// Whether to also `wp plugin activate` / `wp theme activate`
        /// after install.
        activate: bool,
    },
    /// Replace an existing asset's on-disk ZIP. Keeps the asset's
    /// id, so profiles + tracking rows that reference `@asset:<id>`
    /// continue to work — they'll just install the NEW bytes next
    /// time around. Operator's intent: "I uploaded a newer version
    /// of this plugin, point the existing entry at it".
    WpAssetReplace {
        id: i64,
        original_name: String,
        /// See WpAssetUpload.bytes_b64.
        bytes_b64: String,
        uploaded_by: String,
    },
    /// Push the current bytes of `asset_id` onto every hosting that
    /// the master previously dispatched a one-off / bulk install
    /// of this asset to (tracked in master-side `wp_asset_installs`).
    /// Each install runs `wp <kind> install --force` so the new
    /// version replaces the old. Returns (installed_ok,
    /// installed_failed, error_messages_tail).
    WpAssetReinstallAll {
        asset_id: i64,
        /// Force activate even if some hostings had activate=false
        /// originally. None = use the per-row activate value
        /// recorded at last install.
        force_activate: Option<bool>,
    },
    /// Read one library asset's ZIP back out — the master's half of
    /// [`Request::WpAssetMirror`]. Local-socket only in practice: the
    /// library is written on the master and copied outwards from there.
    WpAssetRead {
        id: i64,
    },
    /// Store a copy of one master library asset on THIS node under the
    /// master's id, so `@asset:<id>` in a profile and "Install from
    /// library" on a site's WordPress tab mean the same ZIP on every
    /// server. The master is the library's only writer; a node's
    /// `wp_assets` table is a mirror of it. Upsert: an existing row with
    /// the id is replaced (a newer upload), its install history kept.
    WpAssetMirror {
        id: i64,
        /// "plugin" or "theme".
        kind: String,
        original_name: String,
        /// The master's recorded hash of the bytes (the `sha256` column,
        /// BLAKE3 hex). The node refuses bytes that don't hash to it, and
        /// stores it so the next comparison is a string match.
        sha256: String,
        uploaded_at: i64,
        uploaded_by: String,
        /// See WpAssetUpload.bytes_b64.
        bytes_b64: String,
    },
    /// `wp theme list --format=json` against this hosting.
    WpThemeList {
        hosting: HostingSelector,
    },
    /// Whitelisted theme action via wp-cli (activate / delete /
    /// install / update / update-all).
    WpThemeAction {
        sel: HostingSelector,
        slug: String,
        action: hyperion_types::WpThemeAction,
    },
    /// Check a hosting's WordPress core, plugins and themes for pending
    /// updates (wp-cli, keyless — no vulnerability feed) and store the
    /// result in the owning node's hosting_kv `vuln_scan`.
    WpVulnScan {
        hosting: HostingSelector,
    },
    /// Every hosting's last stored vuln scan on this node — drives the
    /// cluster-wide vulnerability dashboard.
    VulnFindingsList,
    /// Verify a hosting's WordPress core + plugins against the checksums
    /// WordPress.org publishes, and read the rest of its files. ClamAV is the
    /// node's weekly pass, not part of this. The "has anything been tampered
    /// with?" sibling of `WpVulnScan`.
    WpIntegrityScan {
        hosting: HostingSelector,
    },
    /// The last stored integrity result for a hosting, without scanning:
    /// answered by `Response::WpIntegrityScan`. What the WordPress tab
    /// reads when it opens — a page view must never start a scan.
    WpIntegrityStored {
        hosting: HostingSelector,
    },
    /// Ask for a scan and return at once, answered by `Response::WpIntegrityScan`
    /// with the stored result and `scan_queued` set. What "Scan now" sends: the
    /// node's next tick runs it ahead of the schedule. The blocking
    /// `WpIntegrityScan` is `hctl`'s.
    WpIntegrityScanRequest {
        hosting: HostingSelector,
    },
    /// Move a file the last scan reported to quarantine, answered by
    /// `Response::WpIntegrityScan`. `rel` and `sha256` must name an item of the
    /// stored result. `actor` is who the audit row names.
    ScanFileQuarantine {
        hosting: HostingSelector,
        rel: String,
        sha256: String,
        #[serde(default)]
        actor: String,
    },
    /// Put a quarantined file back, answered by `Response::WpIntegrityScan`.
    ScanFileRestore {
        hosting: HostingSelector,
        id: String,
        #[serde(default)]
        actor: String,
    },
    /// Vouch for a file the last scan reported, as it stands, answered by
    /// `Response::WpIntegrityScan`. The panel only sends this for `WpScanTrust`.
    ScanFileTrust {
        hosting: HostingSelector,
        rel: String,
        sha256: String,
        #[serde(default)]
        actor: String,
    },
    /// Vouch for every change to review with no rule hit, answered by
    /// `Response::WpIntegrityScan`. The panel only sends this for `WpScanTrust`.
    ScanTrustAllReview {
        hosting: HostingSelector,
        #[serde(default)]
        actor: String,
    },
    /// Delete this node's reference copy of one vendor package version, answered by
    /// `Response::WpIntegrityScan`. The panel only sends this for `WpScanTrust`.
    ScanVendorForget {
        hosting: HostingSelector,
        #[serde(default)]
        theme: bool,
        slug: String,
        version: String,
        #[serde(default)]
        actor: String,
    },
    /// What the content monitor last found in a hosting's database and on its
    /// pages, without scanning: answered by `Response::ContentScan`. `None` when
    /// it has never run.
    ContentScanStored {
        hosting: HostingSelector,
    },
    /// Vouch for one item the content scan reported, answered by
    /// `Response::ContentScan`. `kind` and `key` must name an item of the stored
    /// result. The panel only sends this for `WpScanTrust`.
    ContentTrust {
        hosting: HostingSelector,
        kind: String,
        key: String,
        #[serde(default)]
        actor: String,
    },
    /// Vouch for every content change waiting for review (never a finding),
    /// answered by `Response::ContentScan`. The panel only sends this for
    /// `WpScanTrust`.
    ContentTrustAllReview {
        hosting: HostingSelector,
        #[serde(default)]
        actor: String,
    },
    /// What a hosting holds in quarantine: metadata only.
    ScanQuarantineList {
        hosting: HostingSelector,
    },
    /// Replace a plugin or theme that failed its comparison with wordpress.org's
    /// copy, answered by `Response::WpPluginAction`. Refused unless wordpress.org is
    /// what the stored result compared it with.
    ScanComponentReinstall {
        hosting: HostingSelector,
        slug: String,
        #[serde(default)]
        theme: bool,
    },
    /// Every hosting's last stored integrity scan on this node — drives
    /// the cluster-wide integrity dashboard.
    IntegrityFindingsList,
    /// What the cluster's Antivirus page needs from one node: its ClamAV, the
    /// schedule it reads, its last pass and every site's detections. An older
    /// node cannot decode it and drops the connection; the page says so.
    AntivirusOverview,
    /// Start this node's ClamAV pass now, whatever its schedule says. Returns
    /// at once; the node's tick runs it.
    AntivirusRunNow,
    /// Create a `staging.<domain>` copy of a hosting (files + DB + WP
    /// URL rewrite). Same-node only. `staging_domain` overrides the
    /// default `staging.<domain>` hostname when `Some` + non-empty.
    WpStagingCreate {
        sel: HostingSelector,
        #[serde(default)]
        staging_domain: Option<String>,
    },
    /// Push the `staging.<domain>` site back over production, after a
    /// pre-push safety backup of prod. `staging_domain` selects the
    /// custom staging hostname (must match what create used).
    WpStagingPush {
        sel: HostingSelector,
        #[serde(default)]
        staging_domain: Option<String>,
    },
    /// Run system + hyperion updates on the target node. Both jobs
    /// run in the background; the call returns immediately with a
    /// "started" marker. Operator polls `NodeUpdateStatus` (see
    /// below) to follow the log tail.
    NodeUpdateRun {
        /// Snapshot the running binaries first and restore them
        /// automatically if the post-update health check fails. The
        /// operator is usually clicking Update from the very panel an
        /// update can take down.
        #[serde(default)]
        safe: bool,
        /// Repair any half-installed packages, `apt-get update`, then
        /// `apt-get upgrade --with-new-pkgs` (never removes a package).
        /// Runs as its own systemd unit, outside the agent's sandbox.
        /// Typically 1–10 min depending on what's outdated.
        do_apt: bool,
        /// `/opt/hyperion/packaging/install/update.sh`. Rebuilds
        /// hyperion-agent (+ hyperion-web on master) from
        /// upstream main + restarts the services.
        do_hyperion: bool,
    },
    /// Read the last N kB of the in-progress / most-recent update
    /// log. Empty when no update has ever run on this node.
    NodeUpdateStatus,
    /// What the OS on this node has waiting and whether it needs a reboot, as
    /// of the last check. Cheap: reads the recorded result, runs nothing.
    OsUpdatesStatus,
    /// Run a check now. `refresh` runs `apt-get update` first, which talks to
    /// the mirrors and can take a while.
    OsUpdatesCheck {
        refresh: bool,
    },
    /// Update one section of agent.toml. Validated server-side per
    /// section + field. Operator must `systemctl restart hyperion-agent`
    /// to load the new values (UI tells them).
    AgentConfigUpdate {
        /// "acme" | "email" | "slack" | "backup_remote" | "backup_retention"
        section: String,
        /// Field → string-encoded value. Service knows the expected
        /// types per (section, field) and parses accordingly. Wrapped so
        /// the request `Debug` masks secret values (S3 keys, Slack webhook).
        fields: RedactedFields,
    },
    /// Set THIS node's `[email]` config and apply it (writes agent.toml,
    /// reconfigures postfix live, schedules a self-restart to refresh the
    /// agent's in-memory config). Dispatchable to any node — that's how the
    /// panel edits per-node mail without SSH. `fields` is redacted in `Debug`
    /// so the SMTP password can't leak into the worker's request log.
    EmailConfigSet {
        fields: RedactedFields,
    },
    /// THIS node's agent.toml as it is on disk, secrets masked by the node
    /// itself (they never leave it). Drives the per-node settings page.
    NodeConfigRead,
    /// Write one section of THIS node's agent.toml and restart its own agent
    /// so the value takes effect. Same per-section validation as
    /// `AgentConfigUpdate`; unlike it, the restart is done node-side, which is
    /// what lets the panel change a worker's settings without SSH. `fields`
    /// is redacted in `Debug` (an FTP password can be among them).
    NodeConfigSet {
        section: String,
        fields: RedactedFields,
    },
    /// The master-settings revision THIS node last applied (`None` = it has
    /// never received one). The master's sync loop asks this first and sends
    /// [`Request::ClusterConfigApply`] only to a node that is behind, so the
    /// secrets in the payload cross the wire only when something changed.
    ClusterConfigRevision,
    /// The master's cluster-wide settings: every synced agent.toml section
    /// (see `hyperion_core::cluster_sync::SYNCED_SECTIONS`) and the enabled S3
    /// backup targets, secrets inline. The node REPLACES its synced keys with
    /// these (the master always wins), keeps the targets for its scheduled
    /// backups, and records `revision`. Field values are redacted in `Debug`;
    /// so are the targets' secret keys.
    ClusterConfigApply {
        revision: String,
        sections: Vec<(String, RedactedFields)>,
        s3_targets: Vec<hyperion_types::S3BackupTarget>,
    },
    /// Replace (or, with empty bytes, remove) the logo embedded in
    /// notification e-mails. Per-node, because the agent that SENDS the mail
    /// is the one that has to read the file.
    EmailLogoSet {
        png_or_jpeg: Vec<u8>,
    },
    /// The current logo as a `data:` URI, or `None` when none is set.
    EmailLogoGet,
    /// Store MaxMind credentials and verify them by downloading.
    /// `license_key` is redacted in Debug so it cannot reach a request log.
    GeoipSetCreds {
        account_id: String,
        license_key: RedactedString,
    },
    /// The MaxMind account id on file, if any. Deliberately account-only:
    /// there is no RPC that can read the licence key back out, so a bug in
    /// the panel cannot turn into a way to exfiltrate it.
    GeoipCredsAccount,
    /// Requests per country for one hosting over the last `hours`.
    HostingCountryTraffic {
        sel: HostingSelector,
        hours: i64,
    },
    /// Download / refresh the MaxMind GeoLite2 country database.
    GeoipRefresh,
    /// (installed, last_updated_at) for the Settings card.
    GeoipStatus,
    /// Compare the running binary's git SHA against the upstream
    /// `rolling` release tag's SHA. Cached agent-side for an hour
    /// so the dashboard banner doesn't hammer the GitHub API.
    UpdateCheck {
        /// If true, bypass the cache and re-probe the upstream.
        force_refresh: bool,
    },
    /// Produce a migration bundle (archive + manifest) for `hosting`.
    /// The bundle lives on the source node's disk; the operator
    /// transfers it out-of-band and imports on the target.
    HostingExport {
        hosting: HostingSelector,
    },
    /// Read one file from `/var/lib/hyperion/migration/<bundle_id>/`
    /// and return its raw bytes (base64). Used by the master to pull
    /// a bundle off a WORKER source during worker-to-X migration —
    /// the master then re-serves the bytes on its existing
    /// `/api/migration/bundle/<id>/<filename>` route so the target
    /// node sees one canonical download URL regardless of where
    /// the bundle was produced.
    ///
    /// `filename` is whitelisted: "manifest.json", "archive.tar.gz" or
    /// "archive.sql" (the database dump).
    ///
    /// `len > 0` reads one slice at `offset` (the response carries
    /// `total_size` + `eof`), so an archive of any size crosses in bounded
    /// frames. `len == 0` (an old master) returns the whole file in one
    /// response, which the remote client's response cap limits to ~144 MiB
    /// of archive.
    HostingMigrationFetchBundleFile {
        bundle_id: String,
        filename: String,
        #[serde(default)]
        offset: u64,
        #[serde(default)]
        len: u32,
    },
    /// Import a migration bundle by manifest path. Sibling
    /// `archive.tar.gz` is expected next to the manifest.
    HostingImport {
        manifest_path: String,
    },
    /// Dry-run a third-party panel import (HestiaCP/CloudPanel) on this node.
    HostingImportPanelPlan {
        req: hyperion_import::ImportPanelReq,
    },
    /// Apply a third-party panel import on this node.
    HostingImportPanel {
        req: hyperion_import::ImportPanelReq,
    },
    /// Per-hosting (or cluster-wide) email log.
    EmailLogList {
        /// `None` returns the cluster-wide stream; `Some(hosting_id)`
        /// filters to that hosting only.
        hosting_id: Option<String>,
        limit: i64,
    },
    /// Outbound mail sent BY a hosted PHP site, captured by the
    /// site-mail-wrapper. Reads
    /// /var/lib/hyperion/site-mail/<system_user>.jsonl
    SiteEmailLogList {
        system_user: String,
        limit: i64,
    },
    /// Per-node: list every Linux user with an FTP-usable shadow
    /// password + map back to the matching hosting (if any).
    FtpAccountsList,
    /// Probe vsftpd at localhost with the given credentials.
    /// Returns Ok(true)=login ok, Ok(false)=auth refused, Err=transport.
    FtpVerifyLogin {
        user: String,
        password: String,
    },
    /// Probe localhost for a usable SMTP relay so the UI can
    /// pre-fill the email config form. Cheap — just TCP connect.
    EmailSmtpAutodetect,
    /// Read live MTA (postfix) state: mode, myhostname, relayhost,
    /// mailq depth, recent log tail. Drives the /settings MTA card.
    /// No remote network calls — all probes are local.
    MtaDiagnostics,
    /// Re-apply the boot-time postfix configuration on demand. Picks
    /// the right mode (relay vs direct-MX) based on the current
    /// [email] section. Used by the /settings "Reconfigure" button
    /// when the operator changed agent.toml without restarting
    /// hyperion-agent.
    MtaReconfigure,
    /// Send a one-line test email via `/usr/sbin/sendmail` (which is
    /// postfix once installed). Different from EmailSendTest which
    /// uses the lettre SMTP client directly — this exercises the
    /// PHP `mail()` → wrapper → sendmail → relay/MX chain end-to-end.
    MtaTestSend {
        to: String,
    },
    /// `postqueue -f` — tell postfix to attempt delivery of every
    /// deferred message now (instead of waiting for the next
    /// retry tick). Useful right after fixing the underlying
    /// connectivity issue (port 25 unblock, PTR fix).
    MtaQueueFlush,
    /// `postsuper -d ALL` — discard every queued message. Used
    /// when the operator gave up on stuck mail (deferred forever
    /// because the recipient is wrong / domain gone). Destructive
    /// — UI shows a type-to-confirm modal.
    MtaQueueClear,
    /// Provision the master panel on a public hostname. Writes
    /// `panel.hostname` to agent.toml, generates self-signed cert
    /// so nginx can start, writes the panel vhost
    /// (`/etc/nginx/sites-enabled/hyperion-panel.conf`), reloads
    /// nginx, then triggers a real ACME issuance in the
    /// background. Returns a status describing what landed.
    PanelProvision {
        hostname: String,
        /// When true, skip the DNS preflight (operator knows the
        /// record propagated but our resolver hasn't caught up).
        #[serde(default)]
        skip_dns_check: bool,
    },
    /// Read the current panel-vhost ACME progress for the live
    /// progress card on /settings/panel#panel-domain. Returns None when no
    /// panel hostname is configured yet.
    PanelCertStatus,
    /// `mount -o remount,rw /` — attempt to flip the rootfs to
    /// read-write so apt-get can install packages. Used when the
    /// service-install preflight detects /usr is read-only.
    /// Refused (validation error) if /usr is already writable.
    RemountUsrRw,
    /// Full ROFS diagnose + auto-fix sequence. When `dry_run` is
    /// true we only gather the diagnostic state and return without
    /// running any fixes. When false we walk through:
    ///   1. `mount -o remount,rw /`
    ///   2. `chattr -i /usr` (if immutable attr was set)
    ///   3. `mount -o remount,rw /usr` (when /usr is a separate
    ///      mountpoint)
    /// Each step's outcome lands in the returned `FsDiagnostics`
    /// `fix_steps` so the UI can render a step-by-step report.
    FsDiagnoseAndFix {
        #[serde(default)]
        dry_run: bool,
    },
    /// Look up a single background job by id. Returns `None` if the
    /// id has been rotated out of the table (very rare; rows are
    /// retained for at least 30 days).
    JobGet {
        id: String,
    },
    /// List background jobs, newest first. `kind=None` returns all
    /// kinds; `state=None` returns all states. `limit` is clamped to
    /// 1..=1000 server-side.
    JobList {
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        state: Option<String>,
        #[serde(default = "default_job_limit")]
        limit: i64,
    },
    /// Insert a row in `web_sessions` immediately after a
    /// successful login. The `sid` comes from the signed-cookie
    /// Session token the panel mints. The agent is the source of
    /// truth for which sids are live; the cookie alone is no
    /// longer enough.
    WebSessionInsert {
        sid: String,
        user_id: i64,
        #[serde(default)]
        ip: Option<String>,
        #[serde(default)]
        user_agent: Option<String>,
    },
    /// Per-request liveness probe + last_seen update. Returns
    /// Liveness AND live privilege for one session.
    ///
    /// `user_id` comes from the Ed25519-signed cookie, so it cannot be
    /// forged; it is what the role and capabilities are re-read for. The
    /// cookie's own stamped role is not trusted for authorization — see
    /// [`hyperion_types::SessionStanding`].
    WebSessionTouch {
        sid: String,
        user_id: i64,
    },
    /// Newest-first list of `user_id`'s sessions (used by
    /// /profile).
    WebSessionList {
        user_id: i64,
    },
    /// Flip `revoked_at`. Caller (panel) checks ownership before
    /// dispatching — server only enforces existence.
    WebSessionRevoke {
        sid: String,
        revoked_by: i64,
    },
    /// Sign a user out of every device at once.
    WebSessionRevokeAll {
        user_id: i64,
        revoked_by: i64,
    },
    /// Mint an API key owned by `owner_user_id`. `caps`/`scope_all` are
    /// clamped server-side to the owner's effective caps. The agent is
    /// the source of truth for `api_keys` (master-only table).
    ApiKeyCreate {
        label: String,
        owner_user_id: i64,
        caps: u64,
        #[serde(default)]
        scope_all: bool,
        #[serde(default)]
        expires_at: Option<i64>,
        /// CIDRs the key may connect from; empty = any peer IP.
        #[serde(default)]
        ip_allowlist: Vec<String>,
        /// Requests/min ceiling; 0 = unlimited.
        #[serde(default)]
        rate_limit_per_min: i64,
    },
    /// Newest-first list of every API key (admin Settings card). Never
    /// returns the hash or the raw key.
    ApiKeyList,
    /// Resolve a presented key by its SHA-256 hash → owner + caps, or
    /// `None` (unknown / revoked / expired). Backs the Bearer extractor.
    ApiKeyResolve {
        key_hash: String,
    },
    /// Best-effort `last_used_at` stamp by key hash (fired after a
    /// successful API request).
    ApiKeyTouch {
        key_hash: String,
    },
    /// Flip `revoked_at` for the key with this id.
    ApiKeyRevoke {
        id: i64,
        revoked_by: i64,
    },
    /// List configured off-site backup destinations.
    BackupTargetList,
    /// Create or update a backup target. `id=None` ⇒ insert.
    /// `secret_key` is the plaintext access secret; the agent
    /// writes it to /etc/hyperion/secrets/backup-<id>.key (mode
    /// 0600) and stores only the path back in the row.
    BackupTargetUpsert {
        id: Option<i64>,
        name: String,
        kind: String,
        endpoint: String,
        bucket: String,
        region: String,
        access_key_id: String,
        #[serde(default)]
        secret_key: Option<String>,
        #[serde(default)]
        age_recipient: Option<String>,
        retention_daily: i64,
        retention_weekly: i64,
        retention_monthly: i64,
        enabled: bool,
    },
    /// Delete a backup target. Existing backup_runs rows that
    /// reference it have target_id set to NULL (history is
    /// preserved).
    BackupTargetDelete {
        id: i64,
    },
    /// Probe the configured target with a small PUT + DELETE
    /// round-trip. Returns latency + a human-readable message.
    BackupTargetProbe {
        id: i64,
    },
    /// Connection check for the node's configured FTP/FTPS/SFTP off-site target
    /// (`[backup_remote]`): connect, log in, list the directory. No id — it
    /// probes whatever this node has configured.
    BackupRemoteProbe {},
    /// Read the current quota policy + usage report for one
    /// hosting. Returns zero-everywhere when no row exists.
    QuotaGet {
        hosting: HostingSelector,
    },
    /// Persist the policy + invoke `setquota` against the owner
    /// uid. Returns `Response::QuotaApplied` with the applied row
    /// (success) or `Response::Error` (validation / kernel failure).
    QuotaSet {
        hosting: HostingSelector,
        disk_soft_kib: i64,
        disk_hard_kib: i64,
        mem_limit_mib: i64,
        bw_soft_mib: i64,
        bw_hard_mib: i64,
        /// What to do when this hosting exceeds its disk hard cap:
        /// "notify" (default) or "suspend". Defaulted for back-compat so
        /// an older web binary's QuotaSet still decodes.
        #[serde(default)]
        exceed_action: String,
    },
    /// Automatically enable Linux kernel disk quotas on the filesystem
    /// carrying this hosting's home tree (edits /etc/fstab + remount +
    /// quotacheck + quotaon where possible).
    QuotaEnableKernel {
        hosting: HostingSelector,
    },
    /// Walk the entire audit_log hash chain and verify each row's
    /// `row_hash = BLAKE3(prev_hash || canonical_fields)`. Returns
    /// `Response::AuditVerifyChain { ok, broken_at_id, message }`
    /// where `ok=false` flags the first row that doesn't match —
    /// strong signal of either DB corruption or someone editing
    /// audit_log directly.
    AuditVerifyChain,
    /// Open a new background job row, returning a freshly-minted
    /// `job_id`. Called by the panel (or hctl) when it kicks off a
    /// tokio::spawn for migration / install / backup / clone / cert
    /// renewal / etc. Subsequent `JobProgress` + `JobFinish` calls
    /// reference the same id.
    JobStart {
        kind: String,
        target: Option<String>,
        #[serde(default)]
        payload_json: String,
        actor_label: String,
        #[serde(default)]
        actor_uid: i64,
    },
    /// Append a progress tick. `step_label` is what the UI shows
    /// big; `progress_pct` drives the bar; `log_append` is appended
    /// to the bounded `log_tail`. All three are independently
    /// optional in practice (empty string / 0 / empty are fine).
    JobProgress {
        id: String,
        step_label: String,
        progress_pct: i64,
        #[serde(default)]
        log_append: String,
    },
    /// Flip a job to a terminal state. `ok=false` records the
    /// `error` message for the UI; `ok=true` ignores it.
    JobFinish {
        id: String,
        ok: bool,
        #[serde(default)]
        error: Option<String>,
    },
    /// Replace a job's ordered sub-step list — the named subjobs the progress
    /// page renders. `substeps_json` is a JSON array of `JobSubstep`.
    JobSubsteps {
        id: String,
        substeps_json: String,
    },
    /// Read the live sub-step progress a running operation is publishing under
    /// this job id (kept in the agent's memory, keyed by the master job id the
    /// caller passed into e.g. `BackupNow`). Empty when the operation has not
    /// reported any (or already cleared them).
    BackupProgress {
        job_id: String,
    },
    /// High-resolution network throughput history (seconds-scale) for the
    /// realtime stats sparkline. Fed by the dedicated net sampler, separate
    /// from the 5-minute `NodeMetricsHistory`.
    NetHistory {
        limit: i64,
    },
    /// Import a migration bundle from a source node's signed URL.
    /// `base_url` is e.g. `https://source-master/api/migration/bundle/<id>`
    /// — the agent appends `/manifest.json?t=<token>` and
    /// `/archive.tar.gz?t=<token>`, downloads both, then runs the
    /// regular import.
    HostingImportFromUrl {
        base_url: String,
        token: String,
        /// When Some, the importer creates the new hosting under this
        /// domain instead of the one captured in the manifest. Used
        /// by `hosting clone` so the operator can duplicate
        /// `example.cz` as `staging.example.cz` on a different node
        /// without colliding with the live row. Default = None ⇒
        /// preserves migration semantics (use manifest.domain).
        #[serde(default)]
        override_domain: Option<String>,
        /// Likewise for aliases. Empty vec ⇒ use manifest aliases.
        #[serde(default)]
        override_aliases: Vec<String>,
        /// True ONLY when the master's own copy/move job built `base_url`
        /// to its own bundle endpoint: that address may be internal
        /// (127.0.1.1 for the master's FQDN, a private cluster network),
        /// so the agent skips the internal-address refusal. Never set for
        /// a URL a person typed — the import form and hctl leave it false.
        /// `#[serde(default)]`: an old master sends nothing ⇒ full guard;
        /// an old agent ignores it ⇒ full guard (the pre-fix behaviour).
        #[serde(default)]
        master_minted: bool,
    },
    /// Import a bundle that already sits in this node's own
    /// `/var/lib/hyperion/migration/<bundle_id>/` — the master's Copy and
    /// Move when the target is the master itself. No download, so none of
    /// the import-from-URL address checks apply: the master's own name can
    /// resolve to anything on the master (127.0.1.1, a private address, a
    /// split-horizon answer) and the copy no longer depends on it.
    HostingImportLocalBundle {
        bundle_id: String,
        /// Same meaning as on `HostingImportFromUrl`.
        #[serde(default)]
        override_domain: Option<String>,
        #[serde(default)]
        override_aliases: Vec<String>,
    },
    /// List installed WordPress plugins for `hosting`.
    WpPluginList {
        hosting: HostingSelector,
    },
    /// Apply one plugin action via wp-cli. `slug` is the plugin
    /// folder name (ignored for `UpdateAll`).
    WpPluginAction {
        hosting: HostingSelector,
        slug: String,
        action: hyperion_types::WpPluginAction,
    },
    /// Delete a single backup run + its archive file(s) on disk.
    /// Refuses if the backup is still "running". Audits the action.
    BackupDelete {
        /// The hosting the caller was authorized for. The node re-checks
        /// that `backup_id` belongs to it — the web layer authorizes a
        /// SELECTOR, and without this the id it forwards is unchecked.
        sel: HostingSelector,
        backup_id: i64,
    },
    /// View the agent's effective config — agent.toml minus secrets,
    /// plus a few derived bits (detected nginx user, cluster role).
    /// Operator-facing settings page reads from this.
    AgentConfigView,
    /// Send a test email through the configured SMTP relay to verify
    /// deliverability. Returns ok or a clean error string the
    /// operator can act on.
    EmailSendTest {
        to: String,
    },
    /// Post a test message to the configured Slack webhook. Unlike the
    /// fire-and-forget notification path this REPORTS the outcome —
    /// the whole point of a test button is learning that it failed.
    SlackSendTest,

    // ─── Web users / roles / 2FA ───────────────────────────────
    /// Verify a username + password. Does NOT mint a session — the web
    /// binary keeps its own session signer. Returns enough info for web
    /// to either mint a session or prompt for 2FA / show locked state.
    WebLogin {
        username: String,
        password: String,
        client_ip: Option<String>,
    },
    /// Second step of a 2FA-required login. `user_id` comes from a
    /// prior `WebLogin → NeedsTotp`. `code` is either the 6-digit TOTP
    /// or a backup code (the agent disambiguates by length).
    WebVerify2fa {
        user_id: i64,
        code: String,
    },
    /// List all web users (super_admin only — web enforces).
    WebUserList,
    /// Get one user's sanitised summary by id.
    WebUserGet {
        id: i64,
    },
    /// Create a new user directly (without invite). super_admin only.
    /// Returns the new user id.
    WebUserCreate {
        username: String,
        email: String,
        password: String,
        role: String,
    },
    /// Set a user's password. `current_password` is `Some` for a self-service
    /// change (the service re-verifies it) and `None` for a super_admin reset
    /// (already authorized at the web layer). The value is a secret but the
    /// rpc-server logs only the method name, so it never reaches the log.
    WebUserSetPassword {
        user_id: i64,
        new_password: String,
        #[serde(default)]
        current_password: Option<String>,
    },
    /// Change role. super_admin only.
    WebUserSetRole {
        user_id: i64,
        role: String,
    },
    /// Self-service import wizard token op (mint/resolve/update/list/cancel).
    /// One variant keeps the RPC surface small; the op enum carries the rest.
    ImportToken(hyperion_types::ImportTokenOp),
    /// List all custom roles (granular RBAC). Each summary carries a
    /// capability bitmask, its scope, and a live in-use count.
    RoleList,
    /// Create a custom role. `capabilities` is a plain bitmask. Returns
    /// the new role id.
    RoleCreate {
        name: String,
        capabilities: u64,
        scope_all: bool,
    },
    /// Update a custom role's name / capabilities / scope.
    RoleUpdate {
        id: i64,
        name: String,
        capabilities: u64,
        scope_all: bool,
    },
    /// Delete a custom role. Refuses if any user is still assigned it.
    RoleDelete {
        id: i64,
    },
    /// Assign a custom role to a user (links `custom_role_id`).
    WebUserSetCustomRole {
        user_id: i64,
        custom_role_id: i64,
    },
    /// Resolve a user's effective authorization (capabilities + scope).
    WebUserEffectiveRole {
        user_id: i64,
    },
    /// Lock / unlock a user. super_admin only.
    WebUserSetLocked {
        user_id: i64,
        locked: bool,
        reason: Option<String>,
    },
    /// Delete a user. super_admin only. Refuses to delete the last
    /// super_admin to prevent locking out the cluster.
    WebUserDelete {
        user_id: i64,
    },
    /// Start TOTP 2FA enrollment for `user_id` — returns secret + URL +
    /// fresh backup codes. The secret is stored on the user record but
    /// `totp_enrolled_at` stays NULL until `Web2faConfirmEnroll`.
    Web2faEnrollStart {
        user_id: i64,
    },
    /// Confirm enrollment with the first TOTP code. Flips
    /// `totp_enrolled_at` on success.
    Web2faConfirmEnroll {
        user_id: i64,
        code: String,
    },
    /// Disable 2FA on a user (admin override OR self-disable). Clears
    /// the secret + enrollment marker + backup codes. `current_password` is
    /// `Some` for a self-disable and re-verified so a stolen session alone
    /// cannot strip the second factor; `None` for an admin override.
    Web2faDisable {
        user_id: i64,
        #[serde(default)]
        current_password: Option<String>,
    },
    /// Grant a non-admin user access to one hosting at a specific
    /// level (`"read"` for viewer-style, `"manage"` for operator-style).
    /// super_admin / admin ignore this — they see everything.
    WebGrantHostingAccess {
        user_id: i64,
        hosting_id: String,
        level: String,
        granted_by: Option<i64>,
    },
    /// Revoke a previously granted hosting access.
    WebRevokeHostingAccess {
        user_id: i64,
        hosting_id: String,
    },
    /// List all access grants for a given hosting (used to render the
    /// per-hosting access tab).
    WebListHostingAccess {
        hosting_id: String,
    },

    /// List one directory under a hosting's htdocs root. Path is
    /// RELATIVE to htdocs; empty / "/" mean the root itself.
    /// Read-only — file browser MVP.
    HostingFileList {
        sel: HostingSelector,
        rel_path: String,
    },
    /// Read a single text file (≤ 1 MiB) under a hosting's htdocs root.
    /// Binary files are refused — UI offers a download link instead.
    HostingFileRead {
        sel: HostingSelector,
        rel_path: String,
    },
    /// Download any file (≤ 64 MiB) as raw bytes — used for binary
    /// files the inline reader refuses (images, PDFs, ZIPs).
    HostingFileDownload {
        sel: HostingSelector,
        rel_path: String,
    },
    /// Write or overwrite a file. Caller must have manage rights.
    /// `bytes` is base64-encoded for wire safety.
    HostingFileWrite {
        sel: HostingSelector,
        rel_path: String,
        bytes_b64: String,
        /// Refuse unless the file still has this `HostingFileContent::version`.
        #[serde(default)]
        expect_version: Option<String>,
        /// Refuse when the name is taken. A node that predates the field
        /// ignores it and overwrites, so the caller checks the listing too.
        #[serde(default)]
        create_only: bool,
    },
    /// Delete one file, one symlink, or one directory — empty unless
    /// `recursive`.
    HostingFileDelete {
        sel: HostingSelector,
        rel_path: String,
        #[serde(default)]
        recursive: bool,
    },
    /// Create one new empty directory.
    HostingFileMkdir {
        sel: HostingSelector,
        rel_path: String,
    },
    /// Rename / move a path inside the jail.
    HostingFileRename {
        sel: HostingSelector,
        from: String,
        to: String,
    },
    /// Copy a file, folder or link to a name that is not taken. A link is
    /// copied as a link; the copy belongs to the site user.
    HostingFileCopy {
        sel: HostingSelector,
        from: String,
        to: String,
    },
    /// Pack files and folders (each a path from the web root) into one
    /// .zip, returned whole. Capped like a single download.
    HostingFileZip {
        sel: HostingSelector,
        paths: Vec<String>,
    },
    /// Unpack a .zip, .tar.gz, .tgz or .tar into the folder it sits in.
    HostingFileUnpack {
        sel: HostingSelector,
        rel_path: String,
        /// Replace files whose name is taken; otherwise they are left alone.
        #[serde(default)]
        overwrite: bool,
    },
    /// Set permissions (the nine read/write/run bits only).
    HostingFileChmod {
        sel: HostingSelector,
        rel_path: String,
        /// For a file.
        mode: u32,
        /// For a folder; `mode` when absent.
        #[serde(default)]
        dir_mode: Option<u32>,
        /// A folder's contents too, all the way down.
        #[serde(default)]
        recursive: bool,
    },

    /// Cluster-wide monitor list — every enabled monitor on this
    /// node with computed 24h success rate + avg latency.
    MonitorOverview,
    /// Docker module state of this node (and, on the master, the cluster
    /// flag). Runs `docker version` only when the module is on.
    DockerModuleStatus,
    /// Master: turn the Docker module on for the cluster. Bookkeeping only.
    DockerClusterInstall,
    /// Master: turn the cluster flag off and forget every registered node.
    DockerClusterRemove,
    /// Turn the module on for this node. Refused unless `docker version`
    /// answers.
    DockerNodeInstall,
    /// Turn the module off for this node and drop the data it kept.
    DockerNodeRemove,
    /// Master: record that `node_id` runs (or no longer runs) the module.
    DockerNodeRegister {
        node_id: String,
        installed: bool,
    },
    /// Master: whether the module is on for the cluster, and which nodes
    /// were recorded as running it.
    DockerNodeList,
    /// Master: a node with the module stopped answering (`silent`) or answers
    /// again. Alerts only when the recorded state changes.
    DockerNodeSilent {
        node_id: String,
        silent: bool,
    },
    /// Projects and containers of this node's Docker, as of the last tick.
    DockerOverview,
    /// Forget a Docker project's panel state on this node. Touches no
    /// container.
    DockerForgetProject {
        project: String,
    },
    /// Read the log of one container or of a whole stack on this node.
    DockerLogs(hyperion_types::docker::DockerLogRequest),
    /// Master: the URL checks, with 24 hour figures. Empty while the Docker
    /// module is off for the cluster.
    UrlMonitorList,
    /// Master: add a URL check, or change one.
    UrlMonitorSet(hyperion_types::url_monitor::UrlMonitorInput),
    /// Master: delete a URL check and its samples.
    UrlMonitorDelete {
        id: i64,
        /// Who asked, for the audit entry.
        #[serde(default)]
        actor: String,
    },
    /// Master: sample every URL check that is due, decide what changed, and
    /// return the alerts not yet acknowledged.
    UrlMonitorTick,
    /// Master: send the alert a check owes and acknowledge it.
    UrlMonitorAlert {
        id: i64,
        context: hyperion_types::url_monitor::UrlAlertContext,
    },
    /// Look up the avatar basename for one web_user.
    AvatarFilename {
        user_id: i64,
    },
    /// Request an email change: store the pending new_email +
    /// hashed code + send the code to the new address. Returns
    /// the (masked) email address so the UI can confirm where
    /// the code went without echoing the full address.
    EmailChangeRequest {
        user_id: i64,
        new_email: String,
        current_password: String,
    },
    /// Confirm an email change with the 6-digit code that landed
    /// in the new address's inbox.
    EmailChangeConfirm {
        user_id: i64,
        code: String,
    },
    /// Cancel a pending change.
    EmailChangeCancel {
        user_id: i64,
    },
    /// Set or clear the avatar basename. `None` clears.
    AvatarSet {
        user_id: i64,
        filename: Option<String>,
    },
    /// Read the per-hosting monitor config + sample history.
    MonitorGet {
        sel: HostingSelector,
    },
    /// Write the per-hosting monitor config.
    MonitorSet {
        sel: HostingSelector,
        enabled: bool,
        url_path: Option<String>,
        interval_secs: Option<i64>,
        alert_after_fails: Option<i64>,
        alert_email: Option<String>,
        alert_slack_webhook: Option<String>,
        /// Remove the stored webhook. An empty `alert_slack_webhook` means
        /// "leave it alone": the secret is never shown to the operator, so a
        /// blank field cannot mean "delete it".
        #[serde(default)]
        clear_slack_webhook: bool,
        alert_webhook_url: Option<String>,
    },
    /// Operator-driven manual probe (the "Test now" button). Always
    /// records a sample regardless of `monitor_enabled`.
    MonitorProbeNow {
        sel: HostingSelector,
    },
    /// One tick of the background monitor scheduler. Returns the count
    /// of hostings sampled.
    MonitorTick,

    StatsTick,
    BackupRestore {
        sel: HostingSelector,
        archive_path: String,
        /// Which parts of the snapshot to put back. Defaults to a full
        /// files+DB restore for older callers that omit it.
        #[serde(default)]
        mode: hyperion_types::BackupRestoreMode,
    },
    /// Stream one slice of a backup archive off the owning node for
    /// download. `len == 0` returns metadata only (total_size +
    /// filename) so the web layer can set Content-Length before the
    /// first byte. Chunked so arbitrarily-large archives never hit
    /// MAX_FRAME.
    BackupFetchChunk {
        /// See BackupDelete — the id alone is not an authorization.
        sel: HostingSelector,
        backup_id: i64,
        offset: u64,
        len: u32,
    },
    /// Restore a backup archive into a BRAND-NEW hosting at `new_domain`
    /// (mirroring the source's php/db/kind), running `wp search-replace`
    /// afterwards when the snapshot is a WordPress site. Same-node only.
    BackupRestoreAsNew {
        sel: HostingSelector,
        archive_path: String,
        new_domain: String,
    },
    // ── Bell-icon notification feed ──
    NotificationsFeed {
        user_id: i64,
        limit: i64,
    },
    NotificationsMarkRead {
        user_id: i64,
        notification_id: i64,
    },
    NotificationsMarkAllRead {
        user_id: i64,
    },
    /// The archive page: filtered, cursor-paged, with segment counts.
    NotificationsSearch {
        user_id: i64,
        filter: hyperion_types::NotificationSearchFilter,
    },
    /// One notification, owner-scoped — the "open" redirect reads its href.
    NotificationsGet {
        user_id: i64,
        id: i64,
    },
    /// Mark every unread row matching the filter read ("mark these read").
    NotificationsMarkMatching {
        user_id: i64,
        filter: hyperion_types::NotificationSearchFilter,
    },
    /// Worker side: alerts parked for the master, after `after_id`.
    NotificationsOutbox {
        after_id: i64,
        limit: i64,
    },
    /// Master side: the highest outbox id already collected from a node.
    NotificationsNodeCursor {
        node_id: String,
    },
    /// Master side: fan collected worker alerts out to the admins.
    NotificationsIngest {
        node_id: String,
        items: Vec<hyperion_types::NotificationOutboxItem>,
    },
    HostingLogs {
        sel: HostingSelector,
        log_kind: String,
        lines: i64,
    },
    CronList {
        sel: HostingSelector,
    },
    CronReplace {
        sel: HostingSelector,
        body: String,
    },
    EnrollConsume {
        token: String,
        caller_ip: String,
        node_id: String,
        label: String,
        agent_version: String,
        public_ip: Option<String>,
        /// Block B idempotent re-enrollment: the node_id + per-node secret
        /// the re-enrolling box already had on disk (node-id.json), if
        /// any. The master reuses the id on a matching secret (continuity)
        /// or adopts a free id; otherwise it mints a fresh one. `#[serde(
        /// default)]` so older agents that don't send these still enroll.
        #[serde(default)]
        prior_node_id: Option<String>,
        #[serde(default)]
        prior_secret: Option<String>,
        /// Base64 (no-pad) of this node's Ed25519 RESPONSE-signing public
        /// key (/etc/hyperion/node-rpc.key), published at enrollment so the
        /// master can verify responses from the very first RPC instead of
        /// waiting for a heartbeat. `#[serde(default)]` so older agents
        /// that don't send it still enroll — absent simply means "this
        /// node's responses are unverifiable", which the master records as
        /// a missing pubkey rather than a rejected enrollment.
        #[serde(default)]
        resp_pubkey: Option<String>,
        /// RPC port + public IP as the node reports them. Default (all
        /// `None`) for agents that predate them.
        #[serde(default)]
        endpoint: hyperion_types::NodeEndpointReport,
    },
    NodesList,
    /// Cluster-wide certificate inventory — every cert this agent
    /// has issued or imported. Sorted by `not_after` ASC so the
    /// expiring-soonest sit at the top.
    CertOverview,
    /// Rename an enrolled node's display label. `node_id` is the
    /// immutable enrollment identifier; only `label` changes.
    NodeSetLabel {
        node_id: String,
        label: String,
    },
    /// Toggle a node's drain flag. `drain=true` marks the node as
    /// maintenance — auto-placer + create wizard skip it; existing
    /// hostings keep serving. `drain=false` lifts the flag.
    NodeSetDrain {
        node_id: String,
        drain: bool,
        #[serde(default)]
        reason: String,
    },
    /// Remove an enrolled node from the master's registry. Refuses
    /// unless `force=true` when hostings still reference the node —
    /// the UI surfaces the count and asks the operator to either
    /// migrate them away first or confirm the orphan-them path. The
    /// agent on the removed node keeps running locally; this RPC
    /// only mutates master state.
    NodeRemove {
        node_id: String,
        #[serde(default)]
        force: bool,
    },
    /// Operator recovery: forget BOTH pinned crypto anchors for one
    /// node (`resp_pubkey` + `tls_spki_pin`) so its next heartbeat
    /// re-pins whatever the box now presents.
    ///
    /// The escape hatch for the refuse-on-change rule: reinstalling an
    /// agent regenerates node-rpc.key and the inbound TLS cert while
    /// `node-id.json` survives, so the node keeps its id but presents
    /// new keys — which the master refuses forever as a possible
    /// on-path attack. Master-state only; the remote agent is never
    /// contacted, and nothing is re-pinned here (the node's own next
    /// report supplies the new values).
    NodeResetCrypto {
        node_id: String,
    },
    /// Block B orphan adoption: re-point every hosting routed to
    /// `from_node_id` onto the (enrolled) `to_node_id`. Used after a box
    /// re-enrolled under a new id so its hostings still carry the dead
    /// old id.
    NodeReassignHostings {
        from_node_id: String,
        to_node_id: String,
    },
    NodeHeartbeat {
        node_id: String,
        secret: String,
        agent_version: String,
        /// Worker's inbound-listener TLS SPKI pin (curl --pinnedpubkey
        /// form). `#[serde(default)]` so older agents that don't send it
        /// (and the enroll path) parse fine — the master keeps any
        /// previously-recorded pin via COALESCE. Block C, warn-only.
        #[serde(default)]
        tls_spki_pin: Option<String>,
        /// Base64 (no-pad) of this node's Ed25519 RESPONSE-signing public
        /// key (/etc/hyperion/node-rpc.key). Re-sent on every heartbeat so
        /// an already-enrolled node publishes its key within one tick of
        /// being upgraded, and so a key rotation propagates without a
        /// re-enrollment. `#[serde(default)]` so older agents that don't
        /// send it still heartbeat — and PRESENCE of this key (never
        /// `agent_version`, which is an unorderable git-describe string
        /// that lags a restart by a full heartbeat) is what tells the
        /// master this node's responses can be verified at all.
        #[serde(default)]
        resp_pubkey: Option<String>,
        /// RPC port + public IP as the node reports them, so a port or
        /// address change reaches the master without a re-enrollment.
        #[serde(default)]
        endpoint: hyperion_types::NodeEndpointReport,
    },
    WpResetPassword {
        sel: HostingSelector,
        wp_user: String,
        new_password: String,
    },
    DbResetPassword {
        sel: HostingSelector,
        new_password: String,
    },
    /// One browser request for this hosting's phpMyAdmin, run on the OWNING
    /// node: the agent attaches the database credentials from its own secrets
    /// store and hands the request to nginx's root-only phpMyAdmin socket.
    /// See `hyperion_types::pma`.
    PmaHttp {
        sel: HostingSelector,
        req: hyperion_types::pma::PmaHttpRequest,
    },
    FtpSetPassword {
        sel: HostingSelector,
        new_password: String,
    },
    FtpDisable {
        sel: HostingSelector,
    },
    /// Read-only diagnosis of one hosting's FTP setup, run on the OWNING
    /// node (the vsftpd config, the passwd/shadow entry and the web root
    /// are all node-local — a master-local scan would call every remote
    /// hosting broken).
    /// Walk the site now: fetch the pages its sitemap advertises, then the
    /// links, images and assets they reference. Stores the result.
    SiteCheckRun {
        sel: HostingSelector,
    },
    /// The last stored walk, without running one. `None` when none has run.
    SiteCheckLast {
        sel: HostingSelector,
    },
    /// Everything the Performance card needs: render + speed from the site
    /// check, Core Web Vitals, the node's source and engine state.
    PerformanceView {
        sel: HostingSelector,
    },
    /// Measure Core Web Vitals for this site NOW, with the node's configured
    /// source. Slow (a browser load); a background job on the web side.
    CwvMeasure {
        sel: HostingSelector,
    },
    /// Everything the git-deploy card needs (config, secret-set flags, last run).
    GitSyncView {
        sel: HostingSelector,
    },
    /// Save the git-deploy config. `pat` `Some("")` clears the token, `None`
    /// leaves it untouched.
    GitSyncConfigSet {
        sel: HostingSelector,
        config: hyperion_types::gitsync::GitSyncConfig,
        pat: Option<String>,
    },
    /// Generate a deploy keypair; the public half is returned to show.
    GitSyncGenerateKey {
        sel: HostingSelector,
    },
    /// Deploy the configured repo now. `trigger` is "manual" or "webhook";
    /// `actor` the panel user who asked (empty for a webhook, and from an
    /// older master).
    GitSyncNow {
        sel: HostingSelector,
        trigger: String,
        #[serde(default)]
        actor: String,
    },
    /// Can the node read the configured branch? A `git ls-remote`; touches
    /// neither the checkout nor the webroot.
    GitSyncCheck {
        sel: HostingSelector,
    },
    /// Stop deploying from GitHub: forget settings, key, token, webhook
    /// secret and history; remove the checkout. The webroot is kept.
    GitSyncDisconnect {
        sel: HostingSelector,
    },
    /// Snapshots this site has, newest last. Empty when the node has no
    /// snapshot engine — which is not an error, it is "none".
    SnapshotList {
        sel: HostingSelector,
    },
    /// Snapshots, engine state, retention rule and repository size — the
    /// whole Snapshots section of a site in one round trip.
    SnapshotOverview {
        sel: HostingSelector,
    },
    /// Delete snapshots: the listed ids, or every one when `all`.
    SnapshotDelete {
        sel: HostingSelector,
        #[serde(default)]
        snapshots: Vec<String>,
        #[serde(default)]
        all: bool,
    },
    /// Take one now, tagged `manual`.
    SnapshotNow {
        sel: HostingSelector,
    },
    /// What changed between two snapshots.
    SnapshotDiff {
        sel: HostingSelector,
        from: String,
        to: String,
    },
    /// Put a snapshot back: restore into staging, then SWAP the document root
    /// so the result is the site as it was, not the snapshot merged onto
    /// whatever is there now. The replaced tree is kept beside it.
    ///
    /// Destructive, and slow in proportion to the site. Callers run it as a
    /// background job.
    SnapshotRestore {
        sel: HostingSelector,
        snapshot: String,
        mode: hyperion_types::BackupRestoreMode,
    },
    /// What this site actually has on the off-site store, read from the
    /// REMOTE rather than from our own rows.
    BackupOffsiteList {
        sel: HostingSelector,
    },
    /// Push local backups that never reached the off-site store.
    ///
    /// `s3_targets` are the master-resolved S3 destinations (the table is
    /// master-only, so a worker cannot read them — they ride in the request
    /// exactly like `BackupNow`). Empty keeps the historical FTP-only
    /// behaviour. `drop_local` additionally removes each local copy AFTER an
    /// independent re-verification that it is really off-site.
    BackupOffsiteBackfill {
        limit: i64,
        #[serde(default)]
        drop_local: bool,
        #[serde(default)]
        s3_targets: Vec<hyperion_types::S3BackupTarget>,
    },
    /// Push one or more EXISTING local backups of a single hosting off-site,
    /// then (when `drop_local`) delete the local copy once it is independently
    /// confirmed present off-site. Per-node backup ids, so the owning node
    /// re-checks each belongs to `sel`. `s3_targets` are master-resolved.
    BackupOffsitePushDrop {
        sel: HostingSelector,
        backup_ids: Vec<i64>,
        #[serde(default)]
        s3_targets: Vec<hyperion_types::S3BackupTarget>,
        #[serde(default)]
        drop_local: bool,
    },
    /// Fetch one backup back off the remote store and restore it.
    BackupOffsiteRestore {
        sel: HostingSelector,
        filename: String,
        mode: hyperion_types::BackupRestoreMode,
    },
    /// Delete one backup's archive + dump from the FTP/FTPS/SFTP target,
    /// named by the site's backup row or by the file name on the server.
    BackupOffsiteDelete {
        sel: HostingSelector,
        #[serde(default)]
        backup_id: Option<i64>,
        #[serde(default)]
        filename: Option<String>,
    },
    /// This node's domains and FTP/SFTP target, for the search for backups
    /// left by deleted sites.
    BackupOrphanCensus {},
    /// Every per-system-user folder on this node's FTP/SFTP target, and the
    /// files in each.
    BackupOrphanList {},
    /// Delete one file left by a deleted site from this node's FTP/SFTP
    /// target. `target` is the census's string for it: the node refuses when
    /// its target has changed since.
    BackupOrphanDelete {
        target: String,
        folder: String,
        file: String,
        actor_uid: i64,
        actor_label: String,
    },
    /// Does this WordPress site take public sign-ups, and as what role?
    WpRegistrationGet {
        sel: HostingSelector,
    },
    /// Open or close public sign-ups. Answers with the state read BACK.
    WpRegistrationSet {
        sel: HostingSelector,
        open: bool,
    },
    /// Everything we can say about one site's outgoing WordPress mail.
    /// Read-only; `WpMailRepair` is the acting half.
    WpMailSelfCheck {
        sel: HostingSelector,
    },
    /// Write the mu-plugin, and — only with evidence that mail is failing —
    /// take `wp_mail()` back off an SMTP plugin. Re-checks and returns.
    WpMailRepair {
        sel: HostingSelector,
        /// Also put the node's mail path back (start a stopped postfix,
        /// `postfix set-permissions`). Node-wide acts, so only for a caller
        /// allowed to change the node's settings — never a site's tenant.
        /// `#[serde(default)]`: a pre-field master asks for the site part only.
        #[serde(default)]
        heal_transport: bool,
    },
    /// Per-site switch for the automatic version of the above.
    WpMailAutofixSet {
        sel: HostingSelector,
        enabled: bool,
    },
    /// What Hyperion may change in one site's mail: `on` (rewrite a sender
    /// on another domain — the default), `off` (leave the site's own SMTP
    /// setup alone), `hand_back` (stop sending instead of the SMTP plugin).
    /// Answers with the re-run self-check.
    WpMailOverrideSet {
        sel: HostingSelector,
        mode: String,
    },
    FtpSelfCheck {
        sel: HostingSelector,
    },
    /// Extra FTP logins for one hosting.
    FtpAccountList {
        sel: HostingSelector,
    },
    FtpAccountCreate {
        sel: HostingSelector,
        login: String,
        subdir: String,
        label: String,
        actor: String,
    },
    /// Both of these take the hosting AND the id — the id alone is not an
    /// authorization, the same rule the backup ids now follow.
    FtpAccountReset {
        sel: HostingSelector,
        id: i64,
    },
    FtpAccountDelete {
        sel: HostingSelector,
        id: i64,
    },
    /// Repair the per-hosting half of FTP: point `local_root` at the real
    /// web root, chown it, make the ancestors traversable. Touches no
    /// daemon and no global file.
    FtpRepairSite {
        sel: HostingSelector,
    },
    /// Repair the node-wide vsftpd config. Separate from FtpRepairSite
    /// because it can restart a daemon every hosting on the box shares.
    FtpRepairNodeConfig,
    /// Read-only permission diagnosis for one hosting's document tree. Runs
    /// on the OWNING node — modes, uids and the nginx user are node-local.
    WpPermCheck {
        sel: HostingSelector,
    },
    /// Apply one of the permission repairs. `scope` is `tree`, `wp_config`
    /// or `site_dirs`; they are separate because the tree repair widens
    /// exactly what the other two tighten.
    WpPermRepair {
        sel: HostingSelector,
        scope: String,
    },
    /// Replace WordPress core files, keeping wp-content, wp-config.php and
    /// the database. Non-destructive.
    WpCoreRepair {
        sel: HostingSelector,
    },
    /// Update WordPress core to `version`, which must be a release wp-cli
    /// offers the site right now. Takes a pre-update backup first; no
    /// backup, no update.
    WpCoreUpdate {
        sel: HostingSelector,
        version: String,
    },
    /// Park or restore `wp-content/object-cache.php` directly on disk. The
    /// escape hatch for a site whose Redis drop-in stops WordPress booting,
    /// which also stops every wp-cli remedy.
    WpDropinSet {
        sel: HostingSelector,
        enabled: bool,
    },
    /// DESTRUCTIVE. Wipe the document tree and every table in the site's
    /// database, then install WordPress fresh. `confirm_domain` is verified
    /// again on the node — the browser dialog guards against a misclick, it
    /// is not a control.
    WpReinstall {
        sel: HostingSelector,
        req: hyperion_types::WpInstallRequest,
        confirm_domain: String,
    },
    /// Turn FTPS on or off for the whole node. `require_tls` refuses
    /// plaintext logins — the setting that actually protects the password,
    /// and the one that locks out clients which cannot negotiate TLS.
    FtpSetFtps {
        enabled: bool,
        require_tls: bool,
    },
    /// DKIM signing status for a hosting's domain (key present? in the
    /// signing tables? last DNS verification?).
    DkimStatus {
        sel: HostingSelector,
    },
    /// Generate the key (if absent) + add the domain to OpenDKIM's signing
    /// tables so its outbound mail is signed. Returns the record to publish.
    DkimEnable {
        sel: HostingSelector,
    },
    /// Remove the domain from the signing tables (key material is kept so a
    /// re-enable doesn't invalidate a published TXT record).
    DkimDisable {
        sel: HostingSelector,
    },
    /// Look up `<selector>._domainkey.<domain>` in DNS and compare the
    /// published public key to ours.
    DkimVerify {
        sel: HostingSelector,
    },
    /// Recursively reset ownership + modes on a hosting's tree.
    ///
    /// Runs on the node that OWNS the hosting: the files are there, and
    /// only that node knows the uid behind the system user.
    HostingRepairPermissions {
        sel: HostingSelector,
    },
    /// Current key-only SFTP status for a hosting's system user.
    SftpStatus {
        sel: HostingSelector,
    },
    /// Enable/disable key-only chrooted SFTP + replace the authorized
    /// public keys. `enabled=false` clears keys and drops group access.
    SftpSet {
        sel: HostingSelector,
        enabled: bool,
        public_keys: Vec<String>,
    },
    /// List active IP bans. `hosting_id = Some` filters to that hosting
    /// plus node-wide manual bans.
    BanList {
        hosting_id: Option<String>,
    },
    /// Add an IP ban. `ttl_secs = 0` ⇒ permanent.
    BanAdd {
        ip: String,
        hosting_id: Option<String>,
        reason: String,
        ttl_secs: i64,
        source: String,
    },
    /// Lift an IP ban.
    BanRemove {
        ip: String,
        /// The hosting the caller was authorized for, when the request came
        /// from a per-hosting page. The node refuses to lift a ban that is
        /// node-wide or belongs elsewhere — the nftables set is shared by
        /// every site, so an unban naming only an IP is not scoped by
        /// anything. `None` is an unrestricted removal, admin-only.
        #[serde(default)]
        sel: Option<HostingSelector>,
    },
    DashboardAlerts,
    ProfileList,
    ProfileGet {
        id: i64,
    },
    ProfileCreate(ProfileInput),
    ProfileUpdate {
        id: i64,
        input: ProfileInput,
    },
    ProfileDelete {
        id: i64,
    },
    /// Hosting ids currently on this profile (rows in hosting_profile_apply on
    /// THIS node). Fanned out across nodes + unioned for cluster-wide re-apply.
    ProfileUsage {
        id: i64,
    },
    /// (profile_id, live-hosting count) for every profile with apply rows on
    /// THIS node. Fanned out + summed for the cluster-wide "in use: N" badge.
    ProfileUsageCounts,
    ProfileApply {
        sel: HostingSelector,
        profile_id: i64,
        /// When true, apply limits + expiry + pricing but SKIP the
        /// profile's wp_plugins / wp_themes installs. The caller is
        /// doing item-by-item installs itself (via
        /// `ProfileWpItemInstall`) so it can report per-plugin
        /// progress. `#[serde(default)]` keeps old callers (and
        /// old masters talking to new agents) on the original
        /// everything-in-one behaviour.
        #[serde(default)]
        skip_wp_items: bool,
        /// The resolved profile, supplied by the master. `hosting_profiles`
        /// only lives in the master's DB, so a worker can't look it up by id —
        /// the master passes it inline. `None` (old callers) → the node falls
        /// back to its local DB (correct only when the node IS the master).
        #[serde(default)]
        profile: Option<hyperion_types::HostingProfile>,
    },
    ProfileGetApply {
        sel: HostingSelector,
    },
    /// Set one hosting's price by hand, outside its profile. All three of
    /// `price_*` set, or all three `None` to drop the price. `pinned` = keep
    /// this price when a profile is applied to the site again; otherwise the
    /// next apply overwrites it with the profile's price. Answered with the
    /// updated `ProfileGetApply` row. Runs on the node that owns the site.
    HostingPriceSet {
        sel: HostingSelector,
        price_minor: Option<i64>,
        price_currency: Option<String>,
        price_interval: Option<String>,
        pinned: bool,
    },
    /// Install ONE line of a profile's wp_plugins / wp_themes list
    /// on a hosting. `line` uses the same syntax as the profile
    /// fields: `slug`, `@asset:<id>`, trailing `!` = activate,
    /// `#` comments are rejected (callers filter those). The agent
    /// resolves `@asset:` to the on-disk ZIP and shells to wp-cli.
    /// Exists so the post-create WP install job can report
    /// per-item progress instead of one opaque "applying profile"
    /// step.
    ProfileWpItemInstall {
        sel: HostingSelector,
        /// "plugin" | "theme" — picks the wp-cli subcommand.
        item_kind: String,
        line: String,
    },

    // ── Care packages ("balíček péče") — the paid entitlement layer ──
    // Definitions are CRUD on `service_packages`; the three
    // hosting-scoped calls below go to the OWNING node, because that is
    // where the activation rows and every feature they force live.
    PackageList,
    PackageGet {
        id: i64,
    },
    PackageCreate(hyperion_types::PackageInput),
    PackageUpdate {
        id: i64,
        input: hyperion_types::PackageInput,
    },
    /// Delete a definition. Existing activations SURVIVE with their
    /// `package_id` NULLed — the price a customer agreed to is not the
    /// panel's to erase — but stop being enforced. `enabled = false` is
    /// the retire path; callers should warn on `active_count > 0` first.
    PackageDelete {
        id: i64,
    },
    /// Push a definition's live fields onto the activations THIS node owns.
    ///
    /// Definitions are master-only, but `hosting_packages` is co-located with
    /// its hosting, so a master editing a package can only reach its own
    /// sites. Everything a package sells is either snapshotted (price, name,
    /// bundle — what the customer agreed to) or re-asserted by the node's own
    /// enforcement tick reading that snapshot. These two are neither: they are
    /// presentation defaults the operator expects to apply to the sites
    /// already sold, and nothing on a worker ever re-derives them. Without
    /// this call they are write-once at activation on every node but the
    /// master, and the panel's "sites already holding this package pick the
    /// change up" is false for most of the estate.
    ///
    /// Carries the VALUES rather than the id so the node needs no lookup into
    /// a table it does not have. Idempotent; cancelled activations are left
    /// alone, their settings being history.
    PackageRelist {
        package_id: i64,
        letters_lang: String,
        check_items: String,
        /// Care-report sections the plan leaves out (comma list). Empty = send
        /// them all. `#[serde(default)]`, so a master one release behind that
        /// does not send it reads as "send everything" — which is all such a
        /// master could have meant, since it has no way to leave a section out.
        #[serde(default)]
        report_omit: String,
    },
    /// Re-price the ACTIVE activations of a package on THIS node to the
    /// given price. Only sent when the operator asked for it on save — the
    /// activation's price is otherwise what the customer agreed to and stays.
    /// Carries the values, like `PackageRelist`. An older node cannot decode
    /// it and answers with an error, which the panel reports as a node whose
    /// sites kept the old price.
    PackageReprice {
        package_id: i64,
        price_minor: Option<i64>,
        price_currency: Option<String>,
        price_interval: Option<String>,
    },
    /// Every site on THIS node that holds a care package, with how much of
    /// `period`'s monthly service checklist is done.
    ///
    /// One call per node instead of two per site: the activations and the
    /// checklist both live here, so the panel would otherwise fan out a
    /// `PackageActivations` and a `HostingKvList` for every hosting it
    /// wanted a badge for.
    CareOverview {
        /// `YYYY-MM`. Passed in rather than read from the node's clock so
        /// every node answers about the SAME month — a cluster spanning a
        /// month boundary must not report two different periods.
        period: String,
    },
    /// What every live hosting on this node costs and when it is next due
    /// (its own price plus each care package). Read-only; the panel fans it
    /// out to build the payments calendar and the price list.
    BillingOverview,
    /// Read or change the operator's own calendar entries (master only).
    /// Answers with the full list after the change.
    CalendarEntries {
        op: hyperion_types::CalendarEntriesOp,
        /// Web user behind the change, for the audit row.
        #[serde(default)]
        actor: String,
    },
    /// The packages a hosting holds. `history = true` also returns
    /// cancelled activations (what was bought, and when it stopped).
    PackageActivations {
        sel: HostingSelector,
        #[serde(default)]
        history: bool,
    },
    /// Activate a package: snapshot what each forced feature is set to,
    /// then push the bundle through the real per-feature setters.
    /// Idempotent — re-activating a package the hosting already holds
    /// re-asserts it instead of opening a second row.
    PackageActivate {
        sel: HostingSelector,
        package_id: i64,
        /// The resolved definition, supplied by the master. Same reason as
        /// `ProfileApply::profile`: `service_packages` lives in the
        /// master's DB, so a worker can't look one up by id. `None` (old
        /// callers) → the node falls back to its local DB, which is
        /// correct only when the node IS the master.
        #[serde(default)]
        package: Option<hyperion_types::ServicePackage>,
        /// When the plan's term begins, unix seconds. `None` = now. In the past
        /// it backdates the first report and the billing clock; in the future
        /// the plan is recorded but not enforced until then.
        #[serde(default)]
        valid_from: Option<i64>,
        /// A price of this site's own instead of the plan's: amount and
        /// interval, in the plan's currency. `None` (old callers) = the
        /// plan's price.
        #[serde(default)]
        custom_price: Option<hyperion_types::CustomPrice>,
    },
    /// Change when an activation's term begins. Earlier is always accepted;
    /// later only for a plan that has not started yet.
    PackageSetValidFrom {
        sel: HostingSelector,
        activation_id: i64,
        valid_from: i64,
    },
    /// Give one active activation a price of its own (`custom`), or put it
    /// back on the plan's price (`custom = None`). The plan's price comes in
    /// `plan_price`, resolved by the master: a worker has no definitions to
    /// read it from.
    PackageSetPrice {
        sel: HostingSelector,
        activation_id: i64,
        #[serde(default)]
        custom: Option<hyperion_types::CustomPrice>,
        #[serde(default)]
        plan_price: Option<hyperion_types::PlanPrice>,
    },
    /// Cancel one activation and restore the features it forced — except
    /// any another still-active package also forces.
    PackageCancel {
        sel: HostingSelector,
        activation_id: i64,
    },
    /// Re-assert every active package's features on this node. Normally
    /// driven by the agent's own tick; exposed so an operator can force a
    /// pass without waiting for it.
    PackageEnforceTick,
    /// Render the CURRENT period's care report for one hosting and send
    /// NOTHING. The operator's read-before-it-goes-out: same period, same
    /// recipient and same renderer the scheduled send uses, so what they
    /// read is what the customer receives.
    ///
    /// Hosting-scoped, so it goes to the OWNING node — every metric behind
    /// the report is per-node, and asking the master about a worker's site
    /// would truthfully answer "not measured" for all six sections.
    CareReportPreview {
        sel: HostingSelector,
    },
    /// Send that same report now. A real send: it records the period as
    /// reported, so the scheduled one neither repeats it nor loses the
    /// days before it.
    CareReportSend {
        sel: HostingSelector,
    },
    /// Render a one-off report for the operator's own half-open
    /// `[from, to)` (UNIX seconds) and send NOTHING. Owning node, like
    /// CareReportPreview.
    ///
    /// A separate method rather than optional fields on CareReportSend on
    /// purpose: a node too old to know about ranges must REFUSE this, not
    /// ignore the fields and mail the scheduled period — moving its marker
    /// as it goes.
    CareReportPreviewRange {
        sel: HostingSelector,
        from: i64,
        to: i64,
    },
    /// Send that one-off report. Leaves the schedule's period marker alone.
    CareReportSendRange {
        sel: HostingSelector,
        from: i64,
        to: i64,
    },
    /// The delegated acme-dns zone config, with the responder's runtime
    /// status (`listening`, `last_error`). Master-local.
    AcmeDnsConfigGet,
    /// Save the acme-dns config. `enabled = true` validates the zone,
    /// refuses when something else holds port 53 (saving it disabled) and
    /// opens the `acme-dns` firewall preset; `false` closes it.
    AcmeDnsConfigSet {
        zone: Option<String>,
        ns_host: String,
        public_ipv4: Option<String>,
        public_ipv6: Option<String>,
        enabled: bool,
    },
    /// The delegation label for `base`, minted on first use. `hosting_id`
    /// is `None` for a preview base; a different `Some` re-points an
    /// existing label (label and verification kept). Master-local.
    AcmeDnsLabelEnsure {
        base: Domain,
        hosting_id: Option<String>,
    },
    /// Every delegation label. Master-local.
    AcmeDnsLabels,
    /// Record the outcome of a CNAME check; `ok = false` clears the
    /// verified stamp. Master-local.
    AcmeDnsLabelMark {
        base: Domain,
        ok: bool,
        error: Option<String>,
    },
    /// Forget the label of one base. Master-local.
    AcmeDnsLabelDelete {
        base: Domain,
    },
    /// Forget every label a hosting owns. Master-local.
    AcmeDnsLabelsDeleteForHosting {
        hosting_id: String,
    },
    /// Publish the TXT values the responder serves under `label`. They
    /// expire after a day. Master-local.
    AcmeDnsValuesSet {
        label: String,
        values: Vec<String>,
    },
    /// Stop serving the TXT values of `label`. Master-local.
    AcmeDnsValuesClear {
        label: String,
    },
    /// A node's delegated renewal of `domain` finished. Audited; a failure
    /// raises the operator alert. Master-local.
    AcmeDnsRenewReport {
        domain: String,
        node_id: String,
        ok: bool,
        detail: String,
        days_left: i64,
        /// The cert belongs to a hosting (the alert links to it) rather
        /// than being a node's preview wildcard. Absent from an older
        /// sender: read as a preview.
        #[serde(default)]
        has_hosting: bool,
    },
    /// The delegated zone stopped resolving to the responder. One admin
    /// alert. Master-local.
    AcmeDnsZoneBroken {
        detail: String,
    },
    /// Mark the cert of `domain` as renewed over the delegated acme zone
    /// (or clear it). Sent to the node that owns the cert.
    CertSetDelegated {
        domain: Domain,
        delegated: bool,
    },
    /// Delete the backup files of `domain` that sit in this node's backup
    /// directory with no backup record naming them — the "untracked" bytes
    /// of Statistics → Backups by site. The node takes the list afresh; a
    /// file a record names, or one a run in progress is writing, stays.
    BackupUntrackedDelete {
        domain: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "method", content = "result", rename_all = "snake_case")]
pub enum Response {
    AgentInfo(AgentInfo),
    /// Result of AgentRepin: the master_rpc_pubkey that was cleared
    /// (`None` if nothing was pinned).
    AgentRepin {
        cleared: Option<String>,
    },
    HostingCreate(HostingCreated),
    HostingList(Vec<HostingSummary>),
    HostingGet(HostingDetail),
    HostingDelete,
    HostingSetLimits(HostingLimits),
    HostingGetLimits(HostingLimits),
    HostingSuspend,
    HostingResume,
    /// Echoes the new (or already-current, on no-op) PHP version
    /// so the caller's UI flash can confirm.
    HostingSetPhpVersion(hyperion_types::PhpVersion),
    HostingSearchIndex(Vec<hyperion_types::HostingSearchTerm>),
    TrashList(Vec<hyperion_types::TrashEntry>),
    TrashRestore,
    TrashPurge,
    HostingSetVhostOptions(hyperion_types::VhostOptions),
    HostingSetProxyUpstream(hyperion_types::HostingDetail),
    HostingSetAliases(hyperion_types::HostingDetail),
    HostingSetWpDebug(hyperion_types::WpExtras),
    HostingSetRedis(hyperion_types::WpExtras),
    RegGuardView(hyperion_types::regguard::RegGuardView),
    RegGuardSet(hyperion_types::regguard::RegGuardView),
    FormGuardView(hyperion_types::formguard::FormGuardView),
    FormGuardSet(hyperion_types::formguard::FormGuardView),
    WpLoginView(hyperion_types::wplogin::WpLoginView),
    /// The link is a credential for a minute; the type's `Debug` hides it.
    WpLoginLink(hyperion_types::wplogin::WpLoginLink),
    HostingRotateRedisPassword(hyperion_types::WpExtras),
    HostingRotateWpDebugLog,
    HostingUsage(Vec<HostingUsageBucket>),
    HostingSetExpiry(HostingExpiry),
    HostingGetExpiry(HostingExpiry),
    HostingClearExpiry,
    HostingKvSet,
    HostingKvList(Vec<(String, String)>),
    HostingWafActivity(hyperion_types::waf::WafActivity),
    ModsecStatus(hyperion_types::crs::ModsecStatus),
    ModsecInstall(hyperion_types::crs::ModsecStatus),
    WafOverview(hyperion_types::waf::WafOverview),
    UpcomingExpiries(Vec<ExpiringHosting>),
    SchedulerTick {
        actions_processed: i64,
    },
    BackupNow(BackupRunWire),
    BackupList(Vec<BackupRunWire>),
    InviteCreate(NodeInviteMint),
    InviteList(Vec<NodeInviteSummary>),
    InviteRevoke,
    AuditList(Vec<AuditEntryWire>),
    /// `rows` = newest-first page of matches; `actions` = per-kind counts
    /// over the search box + time window only (they feed the segments and
    /// the action pick-list); `total` = every row on the node.
    AuditSearch {
        rows: Vec<AuditEntryWire>,
        actions: Vec<AuditActionCount>,
        total: i64,
    },
    CertIssue(CertInfo),
    CertRenewAll(Vec<CertRenewResult>),
    WpInstall(WpInstallStatus),
    WpStatus(Option<WpInstallStatus>),
    DnsCheck(DnsCheckResult),
    DnsSpfCheck(hyperion_types::SpfCheckResult),
    CertIssueAcme(CertInfo),
    CertDelete,
    WpFatalCheck(hyperion_types::WpFatalReport),
    WpEmergencyDisable,
    WpEmergencyRestore,
    /// `completed = true` ⇒ the cert was issued;
    /// otherwise `record_name` + `values` must be published as TXT and
    /// the caller follows up with `CertDns01Finish`.
    CertDns01Begin {
        completed: bool,
        /// One (record_name, txt_value) per authorization to publish.
        /// Empty when `completed`.
        records: Vec<(String, String)>,
    },
    CertDns01Finish(CertInfo),
    CertDns01BeginDomain {
        completed: bool,
        records: Vec<(String, String)>,
    },
    CertDns01FinishDomain(CertInfo),
    CertUpload(CertInfo),
    HostingStats(HostingStats),
    HostingStatsAll(Vec<HostingStats>),
    HostingUsageRange(Vec<hyperion_types::HostingUsageRange>),
    NodeStats(NodeStats),
    NodeFpmPreflight(hyperion_types::fpm_own::Preflight),
    ClusterStats(ClusterStats),
    NodeMetricsHistory(hyperion_types::NodeMetricsHistory),
    SetHostingAcmeEmail,
    ServicesHealth(hyperion_types::ServicesHealth),
    FirewallList(hyperion_types::FirewallView),
    /// Result of FirewallApplyTemplate. `applied=true` ⇒ every
    /// nft command in the template ran successfully + the ruleset
    /// got persisted. `applied=false` ⇒ the operator should read
    /// `error` and decide whether to retry / fix manually.
    HostingPermAutohealSet(bool),
    /// Cached pages dropped by HostingPageCachePurge (0 = none cached).
    HostingPageCachePurged(u64),
    /// True when this call sent the announcement; false when it had already
    /// been sent.
    HostingAnnounceCreated(bool),
    /// A default-drop transition, or its status. `message` is operator-facing.
    FirewallDefaultDrop {
        message: String,
        /// Seconds left to confirm access; `None` when nothing is armed.
        armed_seconds_left: Option<i64>,
    },
    FirewallTemplateApplied {
        applied: bool,
        /// Joined stdout from every nft command we ran. Operators
        /// can spot-check what landed by scanning this.
        output: String,
        /// First non-empty stderr line that's NOT "already exists"
        /// (those are benign — re-applying a template is idempotent).
        /// Empty on full success.
        error: String,
    },
    BackupDelete,
    AgentConfigView(hyperion_types::AgentConfigView),
    /// SMTP response code from the relay (e.g. `Code(250)`).
    /// Surfaced in the UI flash so the operator can verify the
    /// relay actually accepted the message.
    EmailSendTest {
        smtp_code: String,
    },
    SlackSendTest,
    ServiceRestart,
    ServiceInstall,
    ServiceControl,
    ServiceJournal {
        text: String,
    },
    /// Current state of the most-recent / in-progress
    /// service-install job + log tail.
    ServiceInstallStatus(hyperion_types::ServiceInstallStatus),
    PhpRuntimes(Vec<hyperion_types::php_security::PhpRuntime>),
    PhpUninstall,
    SetupStackStart {
        started_at: i64,
    },
    SetupStackStatus(hyperion_types::SetupStackStatus),
    /// `restarting`: the agent will restart in a few seconds to pick the
    /// new values up.
    SetupSystemApply {
        restarting: bool,
    },
    /// Upload accepted. `id` is the newly-inserted row id (or the
    /// existing one if dedupe matched on SHA-256).
    WpAssetUpload {
        id: i64,
        deduped: bool,
    },
    /// Library snapshot — never empty unless no uploads have ever
    /// happened on this node.
    WpAssetList(Vec<hyperion_types::WpAssetSummary>),
    WpAssetDelete,
    /// Plugin / theme was installed from the asset library. Carries
    /// the resolved kind ("plugin" / "theme") + the asset's
    /// original filename for the success flash.
    WpInstallFromAsset {
        kind: String,
        original_name: String,
    },
    WpAssetReplace,
    /// One library asset with its bytes. `sha256` is the recorded hash
    /// (the column), not a fresh one — the mirror checks the bytes
    /// against it, so a ZIP that rotted on the master's disk is refused
    /// on the way out instead of installed on a worker.
    WpAssetRead {
        id: i64,
        kind: String,
        original_name: String,
        sha256: String,
        uploaded_at: i64,
        uploaded_by: String,
        bytes_b64: String,
    },
    WpAssetMirror,
    /// Result of a "re-install on all" run.
    WpAssetReinstallAll {
        installed_ok: i64,
        installed_failed: i64,
        /// Up to ~10 lines of per-hosting failure messages so the
        /// UI flash can show something concrete instead of just a
        /// count. Empty when everything succeeded.
        failure_tail: String,
    },
    WpThemeList(hyperion_types::WpThemeListResponse),
    WpThemeAction(hyperion_types::WpThemeActionResult),
    WpVulnScan(hyperion_types::WpVulnScanResult),
    VulnFindingsList(Vec<hyperion_types::HostingVulnSummary>),
    WpIntegrityScan(hyperion_types::WpIntegrityScanResult),
    ScanQuarantineList(hyperion_types::QuarantineList),
    ContentScan(Option<hyperion_types::content::ContentScanResult>),
    IntegrityFindingsList(Vec<hyperion_types::HostingIntegritySummary>),
    AntivirusOverview(hyperion_types::antivirus::AntivirusOverview),
    AntivirusRunNow {
        /// `false`: a pass was already running, so nothing was queued.
        queued: bool,
    },
    WpStagingCreate {
        staging_domain: String,
    },
    WpStagingPush,
    /// Acknowledgement that the background update task spawned.
    /// Failures during the actual update show up in the log tail,
    /// not here.
    NodeUpdateRun {
        started_at: i64,
    },
    /// Current update job state + the last ~8 kB of stdout/stderr.
    NodeUpdateStatus(hyperion_types::NodeUpdateStatus),
    OsUpdates(hyperion_types::OsUpdateStatus),
    AgentConfigUpdate,
    EmailConfigSet,
    NodeConfigRead(String),
    NodeConfigSet,
    ClusterConfigRevision(Option<String>),
    /// `restart_scheduled`: a section the agent reads only at start-up
    /// changed, so it restarts once no job or backup is running. `ignored`:
    /// `section.key`s this agent does not manage (newer than it) — skipped.
    ClusterConfigApply {
        restart_scheduled: bool,
        ignored: Vec<String>,
    },
    EmailLogoSet,
    EmailLogoGet(Option<String>),
    GeoipRefresh(i64),
    GeoipSetCreds(i64),
    GeoipCredsAccount(Option<String>),
    HostingCountryTraffic(Vec<hyperion_types::CountryTraffic>),
    GeoipStatus {
        installed: bool,
        updated_at: i64,
    },
    UpdateCheck(hyperion_types::UpdateStatus),
    HostingExport(hyperion_types::HostingMigrationBundle),
    HostingMigrationFetchBundleFile {
        bytes_b64: String,
        /// Size of the whole file. 0 from an old agent, which always sent
        /// the whole file regardless of `len`.
        #[serde(default)]
        total_size: u64,
        #[serde(default)]
        eof: bool,
    },
    HostingImport(hyperion_types::HostingImportResult),
    HostingImportPanelPlan(hyperion_import::ImportPlan),
    HostingImportPanel(hyperion_import::ImportPanelResult),
    HostingImportFromUrl(hyperion_types::HostingImportResult),
    HostingImportLocalBundle(hyperion_types::HostingImportResult),
    EmailLogList(Vec<hyperion_types::EmailLogEntry>),
    SiteEmailLogList(Vec<hyperion_types::SiteEmailLogEntry>),
    FtpAccountsList(Vec<hyperion_types::FtpAccountSummary>),
    /// True = login accepted, false = refused. Transport failure
    /// surfaces as Response::Error so the UI can distinguish.
    FtpVerifyLogin {
        accepted: bool,
    },
    EmailSmtpAutodetect(hyperion_types::SmtpAutodetect),
    MtaDiagnostics(hyperion_types::MtaDiagnostics),
    /// Echoes the mode that was just applied — `"direct-mx"`,
    /// `"smart-host"`, or `"skipped"` (postfix not installed).
    MtaReconfigure {
        mode: String,
    },
    /// `exit_code` from /usr/sbin/sendmail (0 = queued). `output`
    /// is whatever sendmail printed to stderr (usually empty on
    /// success).
    MtaTestSend {
        exit_code: i32,
        output: String,
    },
    /// Number of deferred messages postfix attempted to retry +
    /// stderr from postqueue. (operator may want to see "Mail
    /// queue is empty" → "0 attempted").
    MtaQueueFlush {
        attempted: usize,
        output: String,
    },
    /// Number of messages discarded by `postsuper -d ALL`.
    MtaQueueClear {
        cleared: usize,
        output: String,
    },
    /// Result of the panel provisioning flow. `status` is one of
    /// "ok" / "ok-cert-pending" / "dns-failed" / "nginx-failed".
    /// `message` is a multi-line human description. `panel_url` is
    /// the final HTTPS URL when status starts with "ok".
    PanelProvision {
        status: String,
        message: String,
        panel_url: String,
    },
    /// Live snapshot of the panel ACME issuance. `None` when no
    /// panel hostname is configured (or the bg task hasn't seeded
    /// the state yet — UI shows "not started" in that case).
    PanelCertStatus(Option<hyperion_types::PanelCertProgress>),
    /// Result of `mount -o remount,rw /`. `success` true → /usr
    /// is now writable; `message` is the mount output (often
    /// empty on success). `success` false + message = failed
    /// remount (e.g. snap-managed rootfs that genuinely cannot
    /// be made RW — operator needs a different base image).
    RemountUsrRw {
        success: bool,
        message: String,
    },
    FsDiagnoseAndFix(hyperion_types::FsDiagnostics),
    BackupTargetList(Vec<hyperion_types::BackupTargetView>),
    BackupTargetUpserted {
        id: i64,
    },
    BackupTargetDeleted,
    BackupTargetProbe(hyperion_types::BackupTargetProbe),
    BackupRemoteProbe(hyperion_types::BackupTargetProbe),
    /// Per-hosting quota report (policy + current usage).
    QuotaGet(hyperion_types::HostingQuotaReport),
    /// Ack for QuotaSet — returns the persisted (and possibly
    /// kernel-applied) row.
    QuotaApplied(hyperion_types::HostingQuotaView),
    /// Outcome of an automatic kernel-quota enablement attempt.
    QuotaEnableKernel(hyperion_types::QuotaEnableSummary),
    /// Plain ack for write operations on web_sessions.
    WebSessionAck,
    /// Liveness plus the owner's CURRENT role and capabilities. Was a bare
    /// `bool`, which is why a revoked privilege kept working for the rest of
    /// the session.
    WebSessionTouch(hyperion_types::SessionStanding),
    /// `/profile` device-list payload.
    WebSessionList(Vec<hyperion_types::WebSessionView>),
    /// How many sessions "sign out everywhere" actually revoked.
    WebSessionRevokeAll(i64),
    /// Newly-minted API key — carries the RAW key (shown once).
    ApiKeyCreated(hyperion_types::ApiKeyCreated),
    /// Admin "API keys" card list payload (never the hash/raw).
    ApiKeyList(Vec<hyperion_types::ApiKeyView>),
    /// Bearer resolve result. `None` ⇒ unknown / revoked / expired.
    ApiKeyResolved(Option<hyperion_types::ApiKeyResolved>),
    /// Plain ack for write ops on api_keys (touch / revoke).
    ApiKeyAck,
    /// Audit chain verification result. `ok=true` means every
    /// row's `row_hash` reproduces from `prev_hash + canonical
    /// fields`; `message` is the empty string on success.
    AuditVerifyChain {
        ok: bool,
        rows_checked: i64,
        message: String,
    },
    /// Look-up response for `JobGet`. `None` = job id unknown.
    JobGet(Option<hyperion_types::JobView>),
    /// Newest-first list of jobs. Empty when no rows match.
    JobList(Vec<hyperion_types::JobView>),
    /// Returns the `job_id` minted by `JobStart` (and reused for
    /// later `JobProgress` / `JobFinish` ticks).
    JobStarted {
        job_id: String,
    },
    /// Plain ack for `JobProgress` / `JobFinish` / `JobSubsteps`. No payload —
    /// the caller already knows the id.
    JobAck,
    /// Live sub-step list a running operation is publishing under a job id,
    /// answer to `BackupProgress`. Empty when nothing (yet) reported.
    BackupProgress(Vec<hyperion_types::JobSubstep>),
    /// High-resolution network history, answer to `NetHistory`.
    NetHistory(hyperion_types::NetHistory),
    WpPluginList(hyperion_types::WpPluginListResponse),
    WpPluginAction(hyperion_types::WpPluginActionResult),
    // Web users / roles / 2FA
    WebLogin(hyperion_types::WebLoginResult),
    WebVerify2fa(hyperion_types::WebVerify2faResult),
    WebUserList(Vec<hyperion_types::WebUserSummary>),
    WebUserGet(Option<hyperion_types::WebUserSummary>),
    WebUserCreate {
        id: i64,
    },
    WebUserSetPassword,
    WebUserSetRole,
    RoleList(Vec<hyperion_types::CustomRoleSummary>),
    RoleCreate {
        id: i64,
    },
    RoleUpdate,
    RoleDelete,
    WebUserSetCustomRole,
    WebUserEffectiveRole(hyperion_types::EffectiveRoleWire),
    ImportToken(hyperion_types::ImportTokenResult),
    WebUserSetLocked,
    WebUserDelete,
    Web2faEnrollStart(hyperion_types::Web2faEnrollment),
    Web2faConfirmEnroll {
        ok: bool,
    },
    Web2faDisable,
    WebGrantHostingAccess,
    WebRevokeHostingAccess,
    WebListHostingAccess(Vec<hyperion_types::WebHostingAccess>),
    HostingFileList {
        rel_path: String,
        entries: Vec<hyperion_types::HostingFileEntry>,
    },
    HostingFileRead(hyperion_types::HostingFileContent),
    HostingFileDownload {
        rel_path: String,
        bytes_b64: String,
        mime: String,
    },
    HostingFileWrite,
    HostingFileDelete,
    HostingFileMkdir,
    HostingFileRename,
    HostingFileCopy {
        #[serde(default)]
        copied: u64,
        #[serde(default)]
        skipped: u64,
    },
    HostingFileZip {
        bytes_b64: String,
    },
    HostingFileUnpack {
        #[serde(default)]
        files: u64,
        #[serde(default)]
        dirs: u64,
        #[serde(default)]
        skipped: u64,
    },
    HostingFileChmod {
        #[serde(default)]
        changed: u64,
        #[serde(default)]
        skipped: u64,
    },
    MonitorOverview(Vec<hyperion_types::MonitorOverviewItem>),
    /// Answer to every Docker module call but `DockerNodeRegister`.
    DockerModule(hyperion_types::docker::DockerModuleState),
    /// Ack for DockerNodeRegister.
    DockerNodeRegistered,
    DockerNodeList(hyperion_types::docker::DockerNodeList),
    /// Answer to DockerNodeSilent: whether the recorded state changed (and
    /// so an alert went out).
    DockerNodeSilent {
        changed: bool,
    },
    DockerOverview(hyperion_types::docker::DockerNodeStatus),
    /// Ack for DockerForgetProject.
    DockerProjectForgotten,
    DockerLogs(hyperion_types::docker::DockerLogChunk),
    UrlMonitorList(hyperion_types::url_monitor::UrlMonitorList),
    /// The id of the check that was added or changed.
    UrlMonitorSet {
        id: i64,
    },
    UrlMonitorDeleted,
    /// Alerts decided and not yet acknowledged.
    UrlMonitorTick(Vec<hyperion_types::url_monitor::UrlMonitorEvent>),
    UrlMonitorAlerted,
    AvatarFilename(Option<String>),
    AvatarSet,
    /// Returns the masked target address (e.g. "k****@example.cz").
    EmailChangeRequest {
        masked_to: String,
    },
    EmailChangeConfirm,
    EmailChangeCancel,
    MonitorGet {
        config: hyperion_types::MonitorConfigView,
        history: hyperion_types::MonitorHistory,
    },
    MonitorSet,
    MonitorProbeNow(hyperion_types::MonitorSamplePoint),
    MonitorTick {
        sampled: i64,
    },
    StatsTick {
        hostings_sampled: i64,
    },
    BackupRestore,
    BackupFetchChunk {
        data_b64: String,
        total_size: u64,
        filename: String,
        eof: bool,
    },
    BackupRestoreAsNew {
        hosting_id: String,
        domain: String,
    },
    NotificationsFeed(hyperion_types::NotificationFeed),
    NotificationsMarkRead,
    NotificationsMarkAllRead {
        marked: i64,
    },
    NotificationsSearch(hyperion_types::NotificationSearchResult),
    NotificationsGet(Option<hyperion_types::NotificationView>),
    NotificationsOutbox(Vec<hyperion_types::NotificationOutboxItem>),
    NotificationsNodeCursor(i64),
    NotificationsIngest {
        written: i64,
    },
    HostingLogs(String),
    CronList(String),
    CronReplace,
    EnrollConsume {
        /// The EFFECTIVE node_id the master assigned. Usually the freshly
        /// minted candidate, but on an idempotent re-enroll it's the
        /// reused/adopted prior id. The node persists THIS, not the id it
        /// presented. `#[serde(default)]` keeps older masters (that don't
        /// echo it) parseable — the node then falls back to the id it
        /// already had / the response's own node_id field.
        #[serde(default)]
        node_id: String,
        secret: String,
        /// Base64 (no-pad) of the master's Ed25519 public key for
        /// the master→node remote-RPC channel. `None` on masters
        /// that haven't been upgraded past the introduction of
        /// signed remote RPC; nodes treat that as "remote RPC not
        /// available from this master" and continue as before.
        #[serde(default)]
        master_rpc_pubkey: Option<String>,
    },
    NodesList(Vec<NodeSummary>),
    CertOverview(Vec<hyperion_types::CertOverviewItem>),
    /// Plain ack for NodeSetLabel.
    NodeLabelUpdated,
    /// Plain ack for NodeSetDrain.
    NodeDrainUpdated,
    /// Result of NodeRemove. `removed=true` ⇒ the row is gone;
    /// `removed=false` + a non-zero `hostings_blocking` ⇒ refusal,
    /// operator must either move hostings off the node first or
    /// resubmit with `force=true`.
    NodeRemoved {
        removed: bool,
        hostings_blocking: i64,
    },
    /// Result of NodeResetCrypto. `cleared=true` ⇒ the node's pinned
    /// crypto anchors were dropped and its next heartbeat re-pins;
    /// `cleared=false` ⇒ no such node_id (already removed?).
    NodeCryptoReset {
        cleared: bool,
    },
    /// Result of NodeReassignHostings: how many hostings were re-pointed.
    NodeHostingsReassigned {
        moved: i64,
    },
    NodeHeartbeat {
        /// Same as EnrollConsume — included on every heartbeat ack
        /// so already-enrolled nodes pick up the master pubkey
        /// within one tick after the master is upgraded, without
        /// needing a re-enrollment.
        #[serde(default)]
        master_rpc_pubkey: Option<String>,
    },
    WpResetPassword,
    DbResetPassword,
    PmaHttp(hyperion_types::pma::PmaHttpResponse),
    FtpSetPassword {
        password: String,
    },
    FtpDisable,
    FtpSelfCheck(hyperion_types::FtpCheckReport),
    WpMailSelfCheck(hyperion_types::FtpCheckReport),
    WpMailRepair(hyperion_types::FtpCheckReport),
    WpMailAutofixSet(bool),
    WpMailOverrideSet(hyperion_types::FtpCheckReport),
    SiteCheck(hyperion_types::SiteCheckReport),
    SiteCheckLast(Option<hyperion_types::SiteCheckReport>),
    PerformanceView(hyperion_types::PerformanceView),
    CwvResult(hyperion_types::CwvResult),
    GitSyncView(hyperion_types::gitsync::GitSyncView),
    GitSyncLast(hyperion_types::gitsync::GitSyncLast),
    GitSyncPubkey(String),
    GitSyncAck,
    GitSyncCheck(hyperion_types::gitsync::GitSyncCheck),
    SnapshotList(Vec<hyperion_types::SnapshotSummary>),
    SnapshotOverview(hyperion_types::SnapshotOverview),
    /// How many snapshots were deleted.
    SnapshotDeleted(u32),
    SnapshotNow(String),
    SnapshotDiff(hyperion_types::SnapshotDiff),
    SnapshotRestore(hyperion_types::SnapshotRestoreOutcome),
    WpRegistration(hyperion_types::WpRegistrationView),
    BackupOffsiteList(hyperion_types::OffsiteListing),
    BackupOffsiteBackfill(hyperion_types::OffsiteBackfillResult),
    /// Per-hosting push-then-maybe-drop summary (same shape as the backfill).
    BackupOffsitePushDrop(hyperion_types::OffsiteBackfillResult),
    BackupOffsiteRestore(String),
    BackupOffsiteDelete(String),
    BackupOrphanCensus(hyperion_types::OffsiteOrphanCensus),
    BackupOrphanList(Vec<hyperion_types::OffsiteFolderListing>),
    BackupOrphanDelete(String),
    FtpAccountList(Vec<hyperion_types::FtpExtraAccount>),
    /// `(login, password)` — the password is shown once, and it is paired
    /// with the login it belongs to because the panel used to show a fresh
    /// password beside the SITE's username, which is not the account it was
    /// for. An operator copied both and got "530 Login incorrect".
    FtpAccountCreate(String, String),
    FtpAccountReset(String, String),
    FtpAccountDelete(String),
    FtpRepairSite(String),
    FtpRepairNodeConfig(String),
    WpPermCheck(hyperion_types::FtpCheckReport),
    WpPermRepair(String),
    WpCoreRepair(String),
    WpCoreUpdate(String),
    WpDropinSet(String),
    WpReinstall(String),
    FtpSetFtps(String),
    DkimStatus(hyperion_types::DkimStatus),
    DkimEnable(hyperion_types::DkimStatus),
    DkimDisable(hyperion_types::DkimStatus),
    DkimVerify(hyperion_types::DkimStatus),
    /// Human summary of what the repair changed.
    HostingRepairPermissions(String),
    SftpStatus(hyperion_types::SftpStatus),
    SftpSet(hyperion_types::SftpStatus),
    BanList(Vec<hyperion_types::IpBanWire>),
    BanAdd,
    BanRemove,
    DashboardAlerts(Vec<DashboardAlert>),
    ProfileList(Vec<HostingProfile>),
    ProfileGet(HostingProfile),
    ProfileCreate(HostingProfile),
    ProfileUpdate(HostingProfile),
    ProfileDelete,
    /// Hosting ids currently on a profile (for ProfileUsage).
    ProfileUsage(Vec<String>),
    /// (profile_id, count) per profile on a node (for ProfileUsageCounts).
    ProfileUsageCounts(Vec<(i64, i64)>),
    ProfileApply(ProfileApply),
    ProfileGetApply(Option<ProfileApply>),
    HostingPriceSet(ProfileApply),
    /// Ack for ProfileWpItemInstall. `label` is the human-readable
    /// name of what got installed (asset original_name for
    /// `@asset:` lines, the slug otherwise); `activated` echoes
    /// whether the trailing-`!` activate ran.
    ProfileWpItemInstalled {
        label: String,
        activated: bool,
    },
    PackageList(Vec<hyperion_types::ServicePackage>),
    PackageGet(hyperion_types::ServicePackage),
    PackageCreate(hyperion_types::ServicePackage),
    PackageUpdate(hyperion_types::ServicePackage),
    PackageDelete,
    /// How many ACTIVE activations on that node the push actually moved.
    PackageRelist {
        relanguaged: u64,
        relisted: u64,
    },
    /// How many ACTIVE activations on that node took the new price.
    PackageReprice {
        repriced: u64,
    },
    PackageActivations(Vec<hyperion_types::HostingPackage>),
    CareOverview(Vec<hyperion_types::care_check::CareOverviewRow>),
    BillingOverview(Vec<hyperion_types::BillingOverviewRow>),
    CalendarEntries(Vec<hyperion_types::CalendarEntry>),
    PackageActivate(hyperion_types::HostingPackage),
    PackageSetValidFrom(hyperion_types::HostingPackage),
    PackageSetPrice(hyperion_types::HostingPackage),
    PackageCancel(hyperion_types::HostingPackage),
    /// How many individual features the pass had to put back. 0 = nothing
    /// had drifted, which is the healthy answer.
    PackageEnforceTick {
        corrected: i64,
    },
    /// The rendered report, sent nowhere.
    CareReportPreview(CareReportMail),
    /// The rendered report, as sent — `to` is who actually received it.
    CareReportSend(CareReportMail),
    /// A one-off, custom-range report, sent nowhere.
    CareReportPreviewRange(CareReportMail),
    /// A one-off, custom-range report, as sent.
    CareReportSendRange(CareReportMail),
    AcmeDnsConfig(hyperion_types::AcmeDnsConfig),
    AcmeDnsLabel(hyperion_types::AcmeDnsLabel),
    AcmeDnsLabels(Vec<hyperion_types::AcmeDnsLabel>),
    AcmeDnsLabelMark,
    AcmeDnsLabelDelete,
    AcmeDnsLabelsDeleteForHosting,
    AcmeDnsValuesSet,
    AcmeDnsValuesClear,
    AcmeDnsRenewReport,
    AcmeDnsZoneBroken,
    CertSetDelegated,
    /// Answer to `BackupUntrackedDelete`: files removed and bytes freed.
    BackupUntrackedDelete {
        files: u64,
        bytes: i64,
    },
    Error(RpcError),
}

/// One care report, rendered and ready to send (or just sent).
///
/// Carries the TEXT rather than the numbers because both consumers want
/// exactly that: the panel shows the operator the mail before it goes out,
/// and the operator must be reading the same bytes the customer will. The
/// structured `CareReport` stays on the node that assembled it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CareReportMail {
    /// Subject line, exactly as sent.
    pub subject: String,
    /// Plain-text body, exactly as sent. Czech — the recipient is the
    /// customer, not the operator.
    pub body: String,
    /// The half-open period the report covers.
    pub period_start: i64,
    pub period_end: i64,
    /// Recipient. EMPTY when the hosting has no owner e-mail: the preview
    /// has to show that before anyone presses send, and the send itself
    /// refuses rather than falling back to the cluster's default address
    /// (which would mail the customer's report to the operator).
    pub to: String,
    /// What the hosting's active packages entitle it to — "weekly" |
    /// "monthly" | "quarterly", or "leave" / "off" when nothing schedules
    /// a report. Lets the preview say whether this would ever be sent on
    /// its own.
    pub cadence: String,
    /// True when not one of the six sections could be measured. The
    /// scheduled send skips such a report (it tells the customer nothing
    /// and usually means it was assembled on the wrong node); the preview
    /// shows it so the operator can see why.
    #[serde(default)]
    pub entirely_unmeasured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntryWire {
    pub id: i64,
    pub ts: i64,
    pub actor_uid: i64,
    pub actor_label: String,
    pub action: String,
    pub target: Option<String>,
    pub payload_json: String,
    pub result: String,
    /// Which node this entry came from, as a display label. The agent
    /// leaves this `None` (it doesn't know its own cluster label); the
    /// master TAGS it after a cross-node fan-in so /audit can show a node
    /// column. `#[serde(default)]` keeps older agents' entries parseable.
    #[serde(default)]
    pub node: Option<String>,
    /// This row's link in the node's hash chain, shown in the entry's
    /// details. Empty from an older agent.
    #[serde(default)]
    pub row_hash: String,
}

/// See `Request::AuditSearch`. Mirrors `hyperion_state::audit::AuditFilter`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSearchFilter {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub q_alt: Vec<String>,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub not_prefixes: Vec<String>,
    #[serde(default)]
    pub failed_only: bool,
    #[serde(default)]
    pub since: Option<i64>,
    #[serde(default)]
    pub before: Option<i64>,
    pub limit: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditActionCount {
    pub action: String,
    pub total: i64,
    pub failed: i64,
}

pub async fn write_frame<W, T>(w: &mut W, value: &T) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("frame {} exceeds MAX_FRAME {}", bytes.len(), MAX_FRAME),
        ));
    }
    let len = bytes.len() as u32;
    w.write_u32(len).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R, T>(r: &mut R) -> std::io::Result<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let len = r.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame {len} exceeds MAX_FRAME"),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// A master on the old release still talks to this node, and this
    /// master to a node on the old one: the file manager's new fields must be
    /// optional in both directions.
    #[test]
    fn file_manager_requests_from_an_older_peer_still_parse() {
        // What an older peer sends: today's request minus the new keys.
        fn without(req: &Request, keys: &[&str]) -> String {
            let mut v = serde_json::to_value(req).expect("ser");
            fn strip(v: &mut serde_json::Value, keys: &[&str]) {
                if let serde_json::Value::Object(m) = v {
                    for k in keys {
                        m.remove(*k);
                    }
                    for (_, child) in m.iter_mut() {
                        strip(child, keys);
                    }
                }
            }
            strip(&mut v, keys);
            v.to_string()
        }
        let sel = HostingSelector::Domain(hyperion_validate::Domain::parse("ex.cz").expect("d"));
        let old_write = without(
            &Request::HostingFileWrite {
                sel: sel.clone(),
                rel_path: "a".into(),
                bytes_b64: String::new(),
                expect_version: Some("1-1".into()),
                create_only: true,
            },
            &["expect_version", "create_only"],
        );
        assert!(!old_write.contains("create_only"));
        let w: Request = serde_json::from_str(&old_write).expect("old write");
        assert!(matches!(
            w,
            Request::HostingFileWrite {
                expect_version: None,
                create_only: false,
                ..
            }
        ));
        let old_delete = without(
            &Request::HostingFileDelete {
                sel,
                rel_path: "a".into(),
                recursive: true,
            },
            &["recursive"],
        );
        let d: Request = serde_json::from_str(&old_delete).expect("old delete");
        assert!(matches!(
            d,
            Request::HostingFileDelete {
                recursive: false,
                ..
            }
        ));
        let e: hyperion_types::HostingFileEntry = serde_json::from_str(
            r#"{"name":"a","rel_path":"a","kind":"file","size":1,"modified_at":0,"mime":"","inline_viewable":true}"#,
        )
        .expect("old entry");
        assert_eq!(e.mode, 0);
        let c: hyperion_types::HostingFileContent = serde_json::from_str(
            r#"{"rel_path":"a","mime":"","size":1,"content":"x","truncated":false}"#,
        )
        .expect("old content");
        assert!(c.version.is_empty() && !c.lossy && !c.crlf);
    }

    /// The file manager's tree actions: optional fields may be left out,
    /// and a node that has never heard of the method refuses it by name
    /// instead of mistaking it for another.
    #[test]
    fn file_tree_rpcs_decode_without_their_optional_fields() {
        let unpack: Request = serde_json::from_str(
            r#"{"method":"hosting_file_unpack","params":{"sel":{"kind":"domain","value":"ex.cz"},"rel_path":"a.zip"}}"#,
        )
        .expect("unpack");
        assert!(matches!(
            unpack,
            Request::HostingFileUnpack {
                overwrite: false,
                ..
            }
        ));
        let chmod: Request = serde_json::from_str(
            r#"{"method":"hosting_file_chmod","params":{"sel":{"kind":"domain","value":"ex.cz"},"rel_path":"a","mode":420}}"#,
        )
        .expect("chmod");
        assert!(matches!(
            chmod,
            Request::HostingFileChmod {
                mode: 0o644,
                dir_mode: None,
                recursive: false,
                ..
            }
        ));
        // An answer survives the trip, counts included.
        let answer = Response::HostingFileUnpack {
            files: 3,
            dirs: 1,
            skipped: 2,
        };
        let wire = serde_json::to_string(&answer).expect("ser");
        assert_eq!(serde_json::from_str::<Response>(&wire).expect("de"), answer);
        let unknown =
            serde_json::from_str::<Request>(r#"{"method":"hosting_file_teleport","params":{}}"#)
                .expect_err("an unknown method");
        assert!(unknown.to_string().contains("unknown variant"), "{unknown}");
    }

    #[test]
    fn acme_dns_config_rpcs_round_trip() {
        let get = Request::AcmeDnsConfigGet;
        let s = serde_json::to_string(&get).expect("ser");
        assert!(s.contains(r#""method":"acme_dns_config_get""#), "{s}");
        assert_eq!(serde_json::from_str::<Request>(&s).expect("de"), get);
        let set = Request::AcmeDnsConfigSet {
            zone: Some("acme.panel.example".into()),
            ns_host: "ns-acme.example".into(),
            public_ipv4: Some("192.0.2.1".into()),
            public_ipv6: None,
            enabled: true,
        };
        let s = serde_json::to_string(&set).expect("ser");
        assert!(s.contains(r#""method":"acme_dns_config_set""#), "{s}");
        assert_eq!(serde_json::from_str::<Request>(&s).expect("de"), set);
        let resp = Response::AcmeDnsConfig(hyperion_types::AcmeDnsConfig {
            zone: None,
            ns_host: String::new(),
            public_ipv4: None,
            public_ipv6: None,
            enabled: false,
            check_token: "t".into(),
            listening: vec!["192.0.2.1:53".into()],
            last_error: None,
        });
        let s = serde_json::to_string(&resp).expect("ser");
        assert_eq!(serde_json::from_str::<Response>(&s).expect("de"), resp);
    }

    #[test]
    fn acme_dns_label_and_value_rpcs_round_trip() {
        let d = || Domain::parse("example.cz").expect("domain");
        let reqs = [
            (
                Request::AcmeDnsLabelEnsure {
                    base: d(),
                    hosting_id: Some("h1".into()),
                },
                "acme_dns_label_ensure",
            ),
            (Request::AcmeDnsLabels, "acme_dns_labels"),
            (
                Request::AcmeDnsLabelMark {
                    base: d(),
                    ok: false,
                    error: Some("no cname".into()),
                },
                "acme_dns_label_mark",
            ),
            (
                Request::AcmeDnsLabelDelete { base: d() },
                "acme_dns_label_delete",
            ),
            (
                Request::AcmeDnsLabelsDeleteForHosting {
                    hosting_id: "h1".into(),
                },
                "acme_dns_labels_delete_for_hosting",
            ),
            (
                Request::BackupUntrackedDelete {
                    domain: "a.cz".into(),
                },
                "backup_untracked_delete",
            ),
            (
                Request::AcmeDnsValuesSet {
                    label: "abcd".into(),
                    values: vec!["v1".into(), "v2".into()],
                },
                "acme_dns_values_set",
            ),
            (
                Request::AcmeDnsValuesClear {
                    label: "abcd".into(),
                },
                "acme_dns_values_clear",
            ),
            (
                Request::AcmeDnsRenewReport {
                    domain: "*.example.cz".into(),
                    node_id: "n1".into(),
                    ok: true,
                    detail: "renewed".into(),
                    days_left: 20,
                    has_hosting: true,
                },
                "acme_dns_renew_report",
            ),
            (
                Request::AcmeDnsZoneBroken {
                    detail: "NS gone".into(),
                },
                "acme_dns_zone_broken",
            ),
            (
                Request::CertSetDelegated {
                    domain: d(),
                    delegated: true,
                },
                "cert_set_delegated",
            ),
        ];
        for (req, method) in reqs {
            let s = serde_json::to_string(&req).expect("ser");
            assert!(s.contains(&format!(r#""method":"{method}""#)), "{s}");
            assert_eq!(serde_json::from_str::<Request>(&s).expect("de"), req);
        }
        let label = hyperion_types::AcmeDnsLabel {
            base: "example.cz".into(),
            label: "abcd1234abcd1234".into(),
            hosting_id: None,
            created_at: 1,
            verified_at: None,
            last_check_error: None,
        };
        for resp in [
            Response::AcmeDnsLabel(label.clone()),
            Response::AcmeDnsLabels(vec![label]),
            Response::AcmeDnsLabelMark,
            Response::AcmeDnsLabelDelete,
            Response::AcmeDnsLabelsDeleteForHosting,
            Response::AcmeDnsValuesSet,
            Response::AcmeDnsValuesClear,
            Response::AcmeDnsRenewReport,
            Response::AcmeDnsZoneBroken,
            Response::CertSetDelegated,
            Response::BackupUntrackedDelete {
                files: 2,
                bytes: 10,
            },
        ] {
            let s = serde_json::to_string(&resp).expect("ser");
            assert_eq!(serde_json::from_str::<Response>(&s).expect("de"), resp);
        }
    }

    /// A report from before `has_hosting` reads as a hosting-less cert.
    #[test]
    fn acme_dns_renew_report_parses_without_has_hosting() {
        let req: Request = serde_json::from_str(
            r#"{"method":"acme_dns_renew_report","params":{"domain":"a.cz",
                "node_id":"","ok":false,"detail":"x","days_left":3}}"#,
        )
        .expect("old json");
        assert!(matches!(
            req,
            Request::AcmeDnsRenewReport {
                has_hosting: false,
                ..
            }
        ));
    }

    #[test]
    fn cert_overview_item_old_json_still_parses() {
        let old = r#"{"domain":"a.cz","issuer":"le","issued_at":1,"not_after":2,
            "days_left":3,"band":"ok","node_id":""}"#;
        let item: hyperion_types::CertOverviewItem = serde_json::from_str(old).expect("old json");
        assert!(!item.wildcard && !item.delegated);
        assert_eq!(item.renewal_type, "");
        assert_eq!(item.hosting_id, None);
    }

    #[test]
    fn cert_dns01_finish_strict_round_trips() {
        let req = Request::CertDns01FinishStrict {
            sel: HostingSelector::Domain(Domain::parse("example.cz").expect("domain")),
        };
        let s = serde_json::to_string(&req).expect("ser");
        assert!(s.contains(r#""method":"cert_dns01_finish_strict""#), "{s}");
        assert_eq!(serde_json::from_str::<Request>(&s).expect("de"), req);
    }

    #[test]
    fn cert_dns01_finish_domain_strict_round_trips() {
        let req = Request::CertDns01FinishDomainStrict {
            domain: Domain::parse("example.cz").expect("domain"),
        };
        let s = serde_json::to_string(&req).expect("ser");
        assert!(
            s.contains(r#""method":"cert_dns01_finish_domain_strict""#),
            "{s}"
        );
        assert_eq!(serde_json::from_str::<Request>(&s).expect("de"), req);
    }

    #[tokio::test]
    async fn request_round_trip_through_duplex() {
        let (mut a, mut b) = duplex(8192);
        let req = Request::HostingList;
        write_frame(&mut a, &req).await.expect("write");
        let got: Request = read_frame(&mut b).await.expect("read");
        assert_eq!(req, got);
    }

    /// The overrides are optional on the wire, as on `HostingImportFromUrl`.
    #[test]
    fn import_local_bundle_parses_without_overrides() {
        let req: Request = serde_json::from_str(
            r#"{"method":"hosting_import_local_bundle","params":{"bundle_id":"mig_X"}}"#,
        )
        .expect("parses");
        assert_eq!(
            req,
            Request::HostingImportLocalBundle {
                bundle_id: "mig_X".into(),
                override_domain: None,
                override_aliases: Vec::new(),
            }
        );
    }

    /// An old master never sends `master_minted`; the agent must read that as
    /// `false` (full SSRF guard), not refuse the request.
    #[test]
    fn import_from_url_without_master_minted_keeps_the_guard() {
        let req: Request = serde_json::from_str(
            r#"{"method":"hosting_import_from_url","params":{"base_url":"https://m/x","token":"t"}}"#,
        )
        .expect("old-shape request parses");
        match req {
            Request::HostingImportFromUrl { master_minted, .. } => assert!(!master_minted),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn response_round_trip() {
        let (mut a, mut b) = duplex(8192);
        let resp = Response::AgentInfo(AgentInfo {
            hostname: "test".into(),
            version: "0".into(),
            schema_version: 1,
            hostings_count: 0,
            node_id: None,
            master_url: None,
            enrolled_at: None,
            public_ipv4: None,
        });
        write_frame(&mut a, &resp).await.expect("write");
        let got: Response = read_frame(&mut b).await.expect("read");
        assert_eq!(resp, got);
    }

    #[tokio::test]
    async fn error_response_round_trip() {
        let (mut a, mut b) = duplex(8192);
        let resp = Response::Error(RpcError::NotFound {
            kind: "hosting".into(),
            id: "x".into(),
        });
        write_frame(&mut a, &resp).await.expect("write");
        let got: Response = read_frame(&mut b).await.expect("read");
        assert_eq!(resp, got);
    }

    #[test]
    fn cert_upload_debug_redacts_key_but_serde_preserves_it() {
        // The socket handler logs `debug!(?req)`, so Debug of an upload
        // request must never contain the private key — while the wire form
        // must still carry the real bytes to the node.
        let secret =
            "-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEYMATERIAL\n-----END PRIVATE KEY-----";
        let req = Request::CertUpload {
            sel: HostingSelector::Domain(Domain::parse("example.com").expect("domain")),
            cert_pem: "-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----"
                .to_string()
                .into(),
            key_pem: secret.to_string().into(),
            ca_bundle_pem: None,
        };
        let dbg = format!("{req:?}");
        assert!(
            !dbg.contains("SUPERSECRETKEYMATERIAL"),
            "private key leaked into Debug: {dbg}"
        );
        assert!(
            dbg.contains("redacted"),
            "Debug should mark the field redacted"
        );

        let json = serde_json::to_string(&req).expect("serialize");
        assert!(
            json.contains("SUPERSECRETKEYMATERIAL"),
            "wire form must preserve the key bytes"
        );
        let back: Request = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(req, back, "CertUpload must round-trip through serde");
    }

    #[test]
    fn email_config_set_debug_redacts_password_but_serde_preserves_it() {
        // EmailConfigSet is dispatched to workers, whose rpc-server logs
        // `debug!(?req)`. The SMTP password rides in `fields` and must be
        // masked in Debug — but the wire form must still carry it so the
        // node can write agent.toml. Non-secret keys (host) stay visible.
        let mut map = std::collections::BTreeMap::new();
        map.insert("smtp_host".to_string(), "smtp.postmarkapp.com".to_string());
        map.insert(
            "smtp_password".to_string(),
            "hunter2-SUPERSECRET".to_string(),
        );
        let req = Request::EmailConfigSet {
            fields: map.clone().into(),
        };

        let dbg = format!("{req:?}");
        assert!(
            !dbg.contains("hunter2-SUPERSECRET"),
            "SMTP password leaked into Debug: {dbg}"
        );
        assert!(
            dbg.contains("<redacted>"),
            "Debug should mark the password redacted: {dbg}"
        );
        assert!(
            dbg.contains("smtp.postmarkapp.com"),
            "non-secret host should stay visible for debugging: {dbg}"
        );

        // Wire form is `#[serde(transparent)]` → identical to the bare map,
        // and carries the real password to the node.
        let json = serde_json::to_string(&req).expect("serialize");
        assert!(
            json.contains("hunter2-SUPERSECRET"),
            "wire form must preserve the password"
        );
        let back: Request = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(req, back, "EmailConfigSet must round-trip through serde");
    }

    #[test]
    fn node_config_set_debug_redacts_ftp_password() {
        // NodeConfigSet reaches workers too and can carry the off-site FTP
        // password; same masking contract as EmailConfigSet.
        let mut map = std::collections::BTreeMap::new();
        map.insert("host".to_string(), "ftp.example.com".to_string());
        map.insert("password".to_string(), "ftp-SUPERSECRET".to_string());
        let req = Request::NodeConfigSet {
            section: "backup_remote".to_string(),
            fields: map.into(),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("ftp-SUPERSECRET"), "password leaked: {dbg}");
        assert!(dbg.contains("ftp.example.com"), "{dbg}");
        let back: Request =
            serde_json::from_str(&serde_json::to_string(&req).expect("ser")).expect("de");
        assert_eq!(req, back);
    }

    #[test]
    fn redacted_fields_is_wire_compatible_with_bare_map() {
        // Transparent encoding means an old/peer serialization of a plain
        // BTreeMap deserializes straight into RedactedFields — so changing
        // the field type can't break a mixed-version master↔worker pair.
        let mut map = std::collections::BTreeMap::new();
        map.insert("section".to_string(), "email".to_string());
        let bare = serde_json::to_string(&map).expect("serialize map");
        let fields: RedactedFields = serde_json::from_str(&bare).expect("into RedactedFields");
        assert_eq!(fields.into_inner(), map);
        // S3 secret + slack webhook keys are masked too (used by AgentConfigUpdate).
        assert!(RedactedFields::is_secret_key("secret_access_key"));
        assert!(RedactedFields::is_secret_key("slack_webhook"));
        assert!(RedactedFields::is_secret_key("api_token"));
        assert!(!RedactedFields::is_secret_key("smtp_host"));
        assert!(!RedactedFields::is_secret_key("from_address"));
    }

    #[tokio::test]
    async fn refuses_overlarge_frame_on_read() {
        let (mut a, mut b) = duplex(8192);
        a.write_u32((MAX_FRAME + 1) as u32)
            .await
            .expect("write len");
        let result: std::io::Result<Request> = read_frame(&mut b).await;
        assert!(result.is_err());
    }

    #[test]
    fn web_user_set_password_current_is_wire_optional() {
        // Self-service: current_password present, round-trips.
        let req = Request::WebUserSetPassword {
            user_id: 7,
            new_password: "newpw1234".into(),
            current_password: Some("oldpw".into()),
        };
        let json = serde_json::to_string(&req).expect("ser");
        let back: Request = serde_json::from_str(&json).expect("de");
        assert_eq!(req, back);
        // Old wire form (no current_password field) must still deserialize to
        // `None` so a mixed-version master/worker pair keeps working.
        let old = r#"{"method":"web_user_set_password","params":{"user_id":7,"new_password":"x"}}"#;
        let parsed: Request = serde_json::from_str(old).expect("old de");
        assert_eq!(
            parsed,
            Request::WebUserSetPassword {
                user_id: 7,
                new_password: "x".into(),
                current_password: None,
            }
        );
        // The logged method name carries no param value.
        assert_eq!(<&'static str>::from(&req), "WebUserSetPassword");
    }

    #[test]
    fn request_method_name_is_safe_to_log() {
        // The rpc-server logs `<&'static str>::from(&req)` instead of `?req`.
        // It must yield the variant name and NEVER any param value — including
        // secrets nested in the params map.
        let mut map = std::collections::BTreeMap::new();
        map.insert("smtp_password".to_string(), "TOPSECRETvalue".to_string());
        let req = Request::AgentConfigUpdate {
            section: "email".into(),
            fields: map.into(),
        };
        let name: &'static str = (&req).into();
        assert_eq!(name, "AgentConfigUpdate");
        assert!(
            !name.contains("TOPSECRET"),
            "method name must not carry param secrets"
        );
        assert_eq!(<&'static str>::from(&Request::HostingList), "HostingList");
    }

    /// A master on the old release sends no custom price; a node on the old
    /// release never sees `package_set_price` at all.
    #[test]
    fn package_activate_without_custom_price_still_decodes() {
        let old: Request = serde_json::from_str(
            r#"{"method":"package_activate","params":{"sel":{"kind":"domain","value":"ex.cz"},"package_id":7}}"#,
        )
        .expect("old shape");
        assert!(matches!(
            old,
            Request::PackageActivate {
                package_id: 7,
                package: None,
                valid_from: None,
                custom_price: None,
                ..
            }
        ));
        let bare: Request = serde_json::from_str(
            r#"{"method":"package_set_price","params":{"sel":{"kind":"domain","value":"ex.cz"},"activation_id":3}}"#,
        )
        .expect("set price without its optional fields");
        assert!(matches!(
            bare,
            Request::PackageSetPrice {
                activation_id: 3,
                custom: None,
                plan_price: None,
                ..
            }
        ));
        let sel = HostingSelector::Domain(hyperion_validate::Domain::parse("ex.cz").expect("d"));
        let req = Request::PackageSetPrice {
            sel,
            activation_id: 3,
            custom: Some(hyperion_types::CustomPrice {
                price_minor: Some(50_000),
                price_interval: Some("quarterly".into()),
            }),
            plan_price: None,
        };
        let s = serde_json::to_string(&req).expect("ser");
        assert_eq!(serde_json::from_str::<Request>(&s).expect("de"), req);
        assert_eq!(<&'static str>::from(&req), "PackageSetPrice");
    }

    #[test]
    fn request_method_tag_in_json() {
        let req = Request::HostingList;
        let s = serde_json::to_string(&req).expect("serialize");
        assert!(s.contains("hosting_list"), "got: {s}");
    }
}
