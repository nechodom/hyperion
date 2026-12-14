//! The single trait every transport speaks to.

use crate::{
    codec::{AuditActionCount, AuditEntryWire, AuditSearchFilter},
    error::RpcError,
    wire::{AgentInfo, DeleteOpts, HostingCreateReq, HostingCreated, HostingSelector},
};
use async_trait::async_trait;
use hyperion_types::{
    BackupRunWire, CertInfo, CertIssueRequest, CertRenewResult, ClusterStats, DashboardAlert,
    DnsCheckResult, ExpiringHosting, HostingDetail, HostingExpiry, HostingLimits, HostingProfile,
    HostingStats, HostingSummary, HostingUsageBucket, NodeInviteMint, NodeInviteSummary, NodeStats,
    NodeSummary, ProfileApply, ProfileInput, SuspendReason, WpInstallRequest, WpInstallStatus,
};
use hyperion_validate::Domain;

#[async_trait]
pub trait AgentApi: Send + Sync + 'static {
    async fn agent_info(&self) -> Result<AgentInfo, RpcError>;

    /// Clear the pinned `master_rpc_pubkey` in node-id.json so the next
    /// heartbeat re-adopts the master's current key (operator escape
    /// hatch after a deliberate master-key rotation). Returns the key
    /// that was cleared, if any. No-op-ish on a master / unenrolled node.
    async fn agent_repin(&self) -> Result<Option<String>, RpcError>;

    async fn hosting_create(&self, req: HostingCreateReq) -> Result<HostingCreated, RpcError>;
    async fn hosting_list(&self) -> Result<Vec<HostingSummary>, RpcError>;
    async fn hosting_get(&self, sel: HostingSelector) -> Result<HostingDetail, RpcError>;
    async fn hosting_delete(&self, sel: HostingSelector, opts: DeleteOpts) -> Result<(), RpcError>;

    async fn hosting_set_limits(
        &self,
        sel: HostingSelector,
        limits: HostingLimits,
    ) -> Result<HostingLimits, RpcError>;
    async fn hosting_get_limits(&self, sel: HostingSelector) -> Result<HostingLimits, RpcError>;
    async fn hosting_suspend(
        &self,
        sel: HostingSelector,
        reason: SuspendReason,
    ) -> Result<(), RpcError>;
    async fn hosting_resume(&self, sel: HostingSelector) -> Result<(), RpcError>;
    /// Change the PHP version of an existing PHP hosting. Tears
    /// down the old FPM pool, brings up the new one, re-applies
    /// persisted limits, and rewrites the nginx vhost to point at
    /// the new socket. Errors when the hosting is not PHP-kind,
    /// suspended, deleting, or when the new version equals the
    /// current (treated as no-op).
    async fn hosting_set_php_version(
        &self,
        sel: HostingSelector,
        version: hyperion_types::PhpVersion,
    ) -> Result<hyperion_types::PhpVersion, RpcError>;

    /// ⌘K search index: secondary names (alias, Linux user, DB name/user,
    /// FTP login) of every live hosting on this node.
    async fn hosting_search_index(
        &self,
    ) -> Result<Vec<hyperion_types::HostingSearchTerm>, RpcError>;

    /// /trash page: list every trashed hosting on this node with
    /// seconds-remaining until GC.
    async fn trash_list(&self) -> Result<Vec<hyperion_types::TrashEntry>, RpcError>;
    /// Un-trash a hosting back to Active.
    async fn trash_restore(&self, sel: HostingSelector) -> Result<(), RpcError>;
    /// Skip the retention window and hard-delete this hosting now.
    async fn trash_purge(&self, sel: HostingSelector) -> Result<(), RpcError>;
    /// Apply the per-hosting vhost options (basic auth, HSTS, custom
    /// snippet, maintenance mode, FastCGI cache, redirect target).
    /// On the worker side this is validated with `nginx -t` before
    /// the new vhost is committed; on failure the previous vhost is
    /// restored and the rpc returns the verbatim nginx error.
    ///
    /// `basic_auth_password` is the plaintext password the operator
    /// typed; the agent bcrypt-hashes it before writing the htpasswd
    /// file. `None` means "leave the existing hash alone" — sent
    /// when the operator only flipped other toggles. Empty string
    /// also means leave alone (UI sends `""` for an untouched field).
    async fn hosting_set_vhost_options(
        &self,
        sel: HostingSelector,
        options: hyperion_types::VhostOptions,
        basic_auth_password: Option<String>,
    ) -> Result<hyperion_types::VhostOptions, RpcError>;

    /// Change a reverse-proxy hosting's upstream URL + re-render its vhost.
    async fn hosting_set_proxy_upstream(
        &self,
        sel: HostingSelector,
        upstream_url: String,
    ) -> Result<hyperion_types::HostingDetail, RpcError>;

    /// Replace a hosting's alias domains (SANs) and rewrite its nginx vhost.
    async fn hosting_set_aliases(
        &self,
        sel: HostingSelector,
        aliases: Vec<hyperion_validate::Domain>,
    ) -> Result<hyperion_types::HostingDetail, RpcError>;

    /// Toggle WordPress debug flags (WP_DEBUG / WP_DEBUG_LOG /
    /// WP_DEBUG_DISPLAY) for this hosting. Requires WP to be installed.
    async fn hosting_set_wp_debug(
        &self,
        sel: HostingSelector,
        enabled: bool,
        log: bool,
        display: bool,
    ) -> Result<hyperion_types::WpExtras, RpcError>;

    /// Enable or disable per-hosting Redis object cache. On enable,
    /// allocates a Redis DB slot + writes WP_REDIS_* constants. On
    /// disable, removes the constants + deletes the Redis ACL user.
    async fn hosting_set_redis(
        &self,
        sel: HostingSelector,
        enabled: bool,
    ) -> Result<hyperion_types::WpExtras, RpcError>;

    /// Read the registration spam guard state for one hosting.
    async fn regguard_view(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::regguard::RegGuardView, RpcError>;

    /// Turn the registration spam guard on or off for one hosting.
    async fn regguard_set(
        &self,
        sel: HostingSelector,
        enabled: bool,
    ) -> Result<hyperion_types::regguard::RegGuardView, RpcError>;

    /// Read the contact form guard state for one hosting.
    async fn formguard_view(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::formguard::FormGuardView, RpcError>;

    /// Turn the contact form guard on or off for one hosting. `math`
    /// switches the sum its forms ask; `None` leaves that as it is.
    async fn formguard_set(
        &self,
        sel: HostingSelector,
        enabled: bool,
        math: Option<bool>,
    ) -> Result<hyperion_types::formguard::FormGuardView, RpcError>;

    /// Whether a one-time WordPress login can be offered for a hosting;
    /// `admins` also lists the site's administrators.
    async fn wp_login_view(
        &self,
        sel: HostingSelector,
        admins: bool,
    ) -> Result<hyperion_types::wplogin::WpLoginView, RpcError>;

    /// Make a one-time link into the site's wp-admin. `actor` is who the
    /// audit row names.
    async fn wp_login_link(
        &self,
        sel: HostingSelector,
        user_id: Option<u64>,
        actor: String,
    ) -> Result<hyperion_types::wplogin::WpLoginLink, RpcError>;

    /// Rotate the Redis password for an already-enabled hosting.
    async fn hosting_rotate_redis_password(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::WpExtras, RpcError>;

    /// Truncate wp-content/debug.log to 0 bytes. Idempotent.
    async fn hosting_rotate_wp_debug_log(&self, sel: HostingSelector) -> Result<(), RpcError>;
    async fn hosting_usage(
        &self,
        sel: HostingSelector,
        limit: i64,
    ) -> Result<Vec<HostingUsageBucket>, RpcError>;

    async fn audit_list(&self, limit: i64) -> Result<Vec<AuditEntryWire>, RpcError>;

    /// Filtered page of the audit log plus per-action counts over the
    /// filter's scope and the node's total row count.
    async fn audit_search(
        &self,
        filter: AuditSearchFilter,
    ) -> Result<(Vec<AuditEntryWire>, Vec<AuditActionCount>, i64), RpcError>;

    /// Walk the audit chain and verify each row_hash. Returns
    /// (ok, rows_checked, message) — message is empty on success,
    /// "row {id} mismatch" or "row {id} prev_hash mismatch" on
    /// failure.
    async fn audit_verify_chain(&self) -> Result<(bool, i64, String), RpcError>;

    async fn backup_target_list(&self) -> Result<Vec<hyperion_types::BackupTargetView>, RpcError>;

    #[allow(clippy::too_many_arguments)]
    async fn backup_target_upsert(
        &self,
        id: Option<i64>,
        name: String,
        kind: String,
        endpoint: String,
        bucket: String,
        region: String,
        access_key_id: String,
        secret_key: Option<String>,
        age_recipient: Option<String>,
        retention_daily: i64,
        retention_weekly: i64,
        retention_monthly: i64,
        enabled: bool,
    ) -> Result<i64, RpcError>;

    async fn backup_target_delete(&self, id: i64) -> Result<(), RpcError>;

    async fn backup_target_probe(
        &self,
        id: i64,
    ) -> Result<hyperion_types::BackupTargetProbe, RpcError>;

    /// Connection check for the node's configured FTP/FTPS/SFTP off-site target.
    async fn backup_remote_probe(&self) -> Result<hyperion_types::BackupTargetProbe, RpcError>;

    /// Read current per-hosting quota policy + usage.
    async fn quota_get(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::HostingQuotaReport, RpcError>;

    /// Persist a new policy + push it into the kernel via setquota.
    /// Returns the saved row (with applied_at / last_error reflecting
    /// the kernel call's outcome).
    async fn quota_set(
        &self,
        sel: HostingSelector,
        disk_soft_kib: i64,
        disk_hard_kib: i64,
        mem_limit_mib: i64,
        bw_soft_mib: i64,
        bw_hard_mib: i64,
        exceed_action: String,
    ) -> Result<hyperion_types::HostingQuotaView, RpcError>;

    /// Automatically enable kernel disk quotas on the hosting's filesystem.
    async fn quota_enable_kernel(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::QuotaEnableSummary, RpcError>;

    /// Track a freshly-minted Session in the `web_sessions` ledger.
    async fn web_session_insert(
        &self,
        sid: String,
        user_id: i64,
        ip: Option<String>,
        user_agent: Option<String>,
    ) -> Result<(), RpcError>;

    /// Per-request liveness probe — true ⇒ live, false ⇒
    /// revoked / unknown.
    async fn web_session_touch(
        &self,
        sid: String,
        user_id: i64,
    ) -> Result<hyperion_types::SessionStanding, RpcError>;

    /// Newest-first list of `user_id`'s sessions.
    async fn web_session_list(
        &self,
        user_id: i64,
    ) -> Result<Vec<hyperion_types::WebSessionView>, RpcError>;

    /// Flip `revoked_at`. Returns true if the row existed and was
    /// still live.
    async fn web_session_revoke(&self, sid: String, revoked_by: i64) -> Result<bool, RpcError>;
    async fn web_session_revoke_all(&self, user_id: i64, revoked_by: i64) -> Result<i64, RpcError>;

    /// Mint an API key owned by `owner_user_id`. The requested `caps` /
    /// `scope_all` are clamped server-side to the owner's effective
    /// caps. Returns the RAW key once (never recoverable after).
    /// `api_keys` is master-only, so this always goes over RPC.
    #[allow(clippy::too_many_arguments)]
    async fn api_key_create(
        &self,
        label: String,
        owner_user_id: i64,
        caps: u64,
        scope_all: bool,
        expires_at: Option<i64>,
        ip_allowlist: Vec<String>,
        rate_limit_per_min: i64,
    ) -> Result<hyperion_types::ApiKeyCreated, RpcError>;

    /// Newest-first list of every API key (for the admin Settings card).
    /// Never returns the hash or the raw key.
    async fn api_key_list(&self) -> Result<Vec<hyperion_types::ApiKeyView>, RpcError>;

    /// Resolve a presented key by its SHA-256 hash. `None` ⇒ unknown /
    /// revoked / expired. Powers the Bearer auth extractor.
    async fn api_key_resolve(
        &self,
        key_hash: String,
    ) -> Result<Option<hyperion_types::ApiKeyResolved>, RpcError>;

    /// Best-effort `last_used_at` stamp by key hash.
    async fn api_key_touch(&self, key_hash: String) -> Result<(), RpcError>;

    /// Flip `revoked_at` by id. Returns true if the row existed and was
    /// still live.
    async fn api_key_revoke(&self, id: i64, revoked_by: i64) -> Result<bool, RpcError>;

    async fn hosting_set_expiry(
        &self,
        sel: HostingSelector,
        expiry: HostingExpiry,
    ) -> Result<HostingExpiry, RpcError>;
    async fn hosting_get_expiry(&self, sel: HostingSelector) -> Result<HostingExpiry, RpcError>;
    async fn hosting_clear_expiry(&self, sel: HostingSelector) -> Result<(), RpcError>;
    /// Generic per-hosting key/value store (notes, tags, …).
    async fn hosting_kv_set(
        &self,
        hosting_id: String,
        key: String,
        value: String,
    ) -> Result<(), RpcError>;
    async fn hosting_kv_list(&self, hosting_id: String) -> Result<Vec<(String, String)>, RpcError>;
    async fn hosting_waf_activity(
        &self,
        hosting_id: String,
    ) -> Result<hyperion_types::waf::WafActivity, RpcError>;
    async fn waf_overview(&self, days: u32) -> Result<hyperion_types::waf::WafOverview, RpcError>;
    async fn modsec_status(&self) -> Result<hyperion_types::crs::ModsecStatus, RpcError>;
    async fn modsec_install(&self) -> Result<hyperion_types::crs::ModsecStatus, RpcError>;
    async fn upcoming_expiries(
        &self,
        within_seconds: i64,
    ) -> Result<Vec<ExpiringHosting>, RpcError>;
    /// Manually drive one tick of the scheduler. The agent also runs this
    /// every `[scheduler] tick_interval` seconds in the background.
    async fn scheduler_tick(&self) -> Result<i64, RpcError>;

    async fn backup_now(
        &self,
        sel: HostingSelector,
        s3_targets: Vec<hyperion_types::S3BackupTarget>,
        progress_job_id: Option<String>,
    ) -> Result<BackupRunWire, RpcError>;
    /// Read the live per-phase sub-step progress published under a job id.
    async fn backup_progress(
        &self,
        job_id: String,
    ) -> Result<Vec<hyperion_types::JobSubstep>, RpcError>;
    /// High-resolution network throughput history for the realtime sparkline.
    async fn net_history(&self, limit: i64) -> Result<hyperion_types::NetHistory, RpcError>;
    async fn backup_list(
        &self,
        sel: HostingSelector,
        limit: i64,
    ) -> Result<Vec<BackupRunWire>, RpcError>;

    async fn invite_create(&self, label: String, ttl_secs: i64)
        -> Result<NodeInviteMint, RpcError>;
    async fn invite_list(&self) -> Result<Vec<NodeInviteSummary>, RpcError>;
    async fn invite_revoke(&self, token_hash: String) -> Result<(), RpcError>;

    async fn cert_issue(&self, domain: Domain) -> Result<CertInfo, RpcError>;
    async fn cert_renew_all(&self) -> Result<Vec<CertRenewResult>, RpcError>;

    /// Resolve `domain`'s A + AAAA records (via `dig`) and report whether
    /// they point at this agent's externally-visible IP.
    async fn dns_check(&self, domain: Domain) -> Result<DnsCheckResult, RpcError>;

    /// Resolve `domain`'s SPF TXT record + suggest one based on this
    /// agent's public IP.
    async fn dns_spf_check(
        &self,
        domain: Domain,
    ) -> Result<hyperion_types::SpfCheckResult, RpcError>;
    /// Issue a real Let's Encrypt cert (HTTP-01) for the hosting at
    /// `sel`. Respects `req.staging` / `req.require_dns_match`.
    async fn cert_issue_acme(
        &self,
        sel: crate::wire::HostingSelector,
        req: CertIssueRequest,
    ) -> Result<CertInfo, RpcError>;
    /// Delete a hosting's certificate; the vhost falls back to a
    /// self-signed bootstrap so the site keeps answering on :443.
    async fn cert_delete(&self, sel: crate::wire::HostingSelector) -> Result<(), RpcError>;
    async fn wp_fatal_check(
        &self,
        sel: crate::wire::HostingSelector,
    ) -> Result<hyperion_types::WpFatalReport, RpcError>;
    async fn wp_emergency_disable(
        &self,
        sel: crate::wire::HostingSelector,
        slug: String,
    ) -> Result<(), RpcError>;
    async fn wp_emergency_restore(
        &self,
        sel: crate::wire::HostingSelector,
        slug: String,
    ) -> Result<(), RpcError>;
    /// DNS-01 phase 1. Returns (completed, record_name, values).
    async fn cert_dns01_begin(
        &self,
        sel: crate::wire::HostingSelector,
        staging: bool,
    ) -> Result<(bool, Vec<(String, String)>), RpcError>;
    /// DNS-01 phase 2 — validate + install after the TXT is live.
    async fn cert_dns01_finish(
        &self,
        sel: crate::wire::HostingSelector,
    ) -> Result<CertInfo, RpcError>;
    /// [`Self::cert_dns01_finish`] that refuses unless the DNS pre-flight passed.
    async fn cert_dns01_finish_strict(
        &self,
        sel: crate::wire::HostingSelector,
    ) -> Result<CertInfo, RpcError>;
    /// DNS-01 phase 1 for a bare domain (test node `*.<base>` wildcard).
    async fn cert_dns01_begin_domain(
        &self,
        domain: Domain,
        email: Option<String>,
        staging: bool,
    ) -> Result<(bool, Vec<(String, String)>), RpcError>;
    /// DNS-01 phase 2 for a bare (hosting-less) domain.
    async fn cert_dns01_finish_domain(&self, domain: Domain) -> Result<CertInfo, RpcError>;
    /// Fail-closed [`Self::cert_dns01_finish_domain`].
    async fn cert_dns01_finish_domain_strict(&self, domain: Domain) -> Result<CertInfo, RpcError>;
    /// Install an operator-supplied certificate (non-ACME). Validates the
    /// PEM, that the key matches the cert, and that the cert covers the
    /// hosting's domain + aliases; marks it `renewal_type = "manual"`.
    async fn cert_upload(
        &self,
        sel: crate::wire::HostingSelector,
        cert_pem: String,
        key_pem: String,
        ca_bundle_pem: Option<String>,
    ) -> Result<CertInfo, RpcError>;

    /// Latest stats snapshot for a hosting (disk, bw, reqs).
    async fn hosting_stats(
        &self,
        sel: crate::wire::HostingSelector,
    ) -> Result<HostingStats, RpcError>;
    /// Same snapshot for every ACTIVE hosting on this node, computed in
    /// one query. Feeds the /stats per-site breakdown, which would
    /// otherwise need one round-trip per site.
    async fn hosting_stats_all(&self) -> Result<Vec<HostingStats>, RpcError>;
    /// Every active hosting's usage over the last `window_secs`; 0 = live.
    async fn hosting_usage_range(
        &self,
        window_secs: i64,
    ) -> Result<Vec<hyperion_types::HostingUsageRange>, RpcError>;
    /// Latest snapshot for this agent (single-node = this box).
    async fn node_stats(&self) -> Result<NodeStats, RpcError>;
    /// Whether this node could run a PHP-FPM master per site user.
    async fn node_fpm_preflight(&self) -> Result<hyperion_types::fpm_own::Preflight, RpcError>;
    /// Cluster-wide aggregate. Single-node today = wraps node_stats.
    async fn cluster_stats(&self) -> Result<ClusterStats, RpcError>;

    /// Recent samples from `node_metrics` for sparklines / mini charts.
    /// Returns oldest → newest. `limit` is clamped agent-side.
    async fn node_metrics_history(
        &self,
        limit: i64,
    ) -> Result<hyperion_types::NodeMetricsHistory, RpcError>;

    /// Set / clear the per-hosting ACME contact email override.
    /// Passing `None` or an empty string clears the override; the
    /// next cert issuance reverts to the agent-wide default from
    /// `[acme] contact_email`. Validates email format when present.
    async fn set_hosting_acme_email(
        &self,
        sel: crate::wire::HostingSelector,
        email: Option<String>,
    ) -> Result<(), RpcError>;

    /// Status of system services Hyperion depends on (nginx, mariadb,
    /// postgresql, php-fpm versions, vsftpd, hyperion-agent,
    /// hyperion-web). Computed live via `systemctl is-active/is-enabled`.
    async fn services_health(&self) -> Result<hyperion_types::ServicesHealth, RpcError>;

    /// Dump the firewall ruleset (nft, with iptables fallback). Read-only.
    async fn firewall_list(&self) -> Result<hyperion_types::FirewallView, RpcError>;

    /// Apply a hardcoded firewall template by id. Returns
    /// `(applied, output, error_first_line)`.
    async fn hosting_announce_created(&self, sel: HostingSelector) -> Result<bool, RpcError>;
    async fn hosting_perm_autoheal_set(
        &self,
        sel: HostingSelector,
        enabled: bool,
    ) -> Result<bool, RpcError>;
    /// Empty the hosting's FastCGI page cache; returns pages dropped.
    async fn hosting_page_cache_purge(&self, sel: HostingSelector) -> Result<u64, RpcError>;
    async fn firewall_enable_default_drop(
        &self,
        rollback_after_secs: i64,
    ) -> Result<String, RpcError>;
    async fn firewall_confirm_default_drop(&self) -> Result<String, RpcError>;
    async fn firewall_disable_default_drop(&self) -> Result<String, RpcError>;
    async fn firewall_arm_remaining(&self) -> Result<Option<i64>, RpcError>;
    async fn firewall_apply_template(
        &self,
        template_id: String,
    ) -> Result<(bool, String, String), RpcError>;
    async fn firewall_remove_template(
        &self,
        template_id: String,
    ) -> Result<(bool, String, String), RpcError>;

    /// What the content monitor last found for a hosting, without scanning.
    async fn content_scan_stored(
        &self,
        hosting: HostingSelector,
    ) -> Result<Option<hyperion_types::content::ContentScanResult>, RpcError>;
    /// Vouch for one item the content scan reported.
    async fn content_trust(
        &self,
        hosting: HostingSelector,
        kind: String,
        key: String,
        actor: String,
    ) -> Result<hyperion_types::content::ContentScanResult, RpcError>;
    /// Vouch for every content change waiting for review.
    async fn content_trust_all_review(
        &self,
        hosting: HostingSelector,
        actor: String,
    ) -> Result<hyperion_types::content::ContentScanResult, RpcError>;

    /// Restart a whitelisted systemd unit.
    async fn service_restart(&self, name: String) -> Result<(), RpcError>;
    /// start / stop / enable / disable a whitelisted unit.
    async fn service_control(&self, name: String, action: String) -> Result<(), RpcError>;
    /// Recent journal lines for a whitelisted unit.
    async fn service_journal(&self, name: String, lines: u32) -> Result<String, RpcError>;
    /// apt-install + enable a whitelisted unit. Returns immediately;
    /// poll `service_install_status` for the log tail.
    async fn service_install(&self, name: String) -> Result<(), RpcError>;
    /// State of the most-recent / in-progress service-install job.
    async fn service_install_status(
        &self,
    ) -> Result<hyperion_types::ServiceInstallStatus, RpcError>;
    /// Installed PHP branches with their sites (see `Request::PhpRuntimes`).
    async fn php_runtimes(&self)
        -> Result<Vec<hyperion_types::php_security::PhpRuntime>, RpcError>;
    /// Purge one PHP branch. Returns once started; poll
    /// `service_install_status`.
    async fn php_uninstall(&self, branch: String) -> Result<(), RpcError>;
    /// Upload a WP plugin / theme ZIP into the master's asset
    /// library. Returns the row id (newly-inserted or existing if
    /// dedupe matched on SHA-256).
    async fn wp_asset_upload(
        &self,
        kind: String,
        original_name: String,
        bytes: Vec<u8>,
        uploaded_by: String,
    ) -> Result<(i64, bool), RpcError>;
    /// List every uploaded WP asset.
    async fn wp_asset_list(&self) -> Result<Vec<hyperion_types::WpAssetSummary>, RpcError>;
    /// Delete an uploaded asset (DB row + on-disk file).
    async fn wp_asset_delete(&self, id: i64) -> Result<(), RpcError>;
    /// Install an uploaded asset onto a hosting via wp-cli. Returns
    /// (kind, original_name) so the UI flash can be specific.
    async fn wp_install_from_asset(
        &self,
        sel: HostingSelector,
        asset_id: i64,
        activate: bool,
    ) -> Result<(String, String), RpcError>;
    /// Replace an existing asset's on-disk file in place.
    async fn wp_asset_replace(
        &self,
        id: i64,
        original_name: String,
        bytes: Vec<u8>,
        uploaded_by: String,
    ) -> Result<(), RpcError>;
    /// One library asset's row + ZIP bytes (the master's side of the mirror).
    async fn wp_asset_read(
        &self,
        id: i64,
    ) -> Result<(hyperion_types::WpAssetSummary, Vec<u8>), RpcError>;
    /// Store a master library asset on this node under the master's id.
    async fn wp_asset_mirror(
        &self,
        asset: hyperion_types::WpAssetSummary,
        bytes: Vec<u8>,
    ) -> Result<(), RpcError>;
    /// Re-install an asset on every hosting tracked in
    /// wp_asset_installs. Returns (ok_count, fail_count, failure_tail).
    async fn wp_asset_reinstall_all(
        &self,
        asset_id: i64,
        force_activate: Option<bool>,
    ) -> Result<(i64, i64, String), RpcError>;
    /// `wp theme list` for a hosting.
    async fn wp_theme_list(
        &self,
        hosting: HostingSelector,
    ) -> Result<hyperion_types::WpThemeListResponse, RpcError>;
    /// Apply a whitelisted theme action via wp-cli.
    async fn wp_theme_action(
        &self,
        sel: HostingSelector,
        slug: String,
        action: hyperion_types::WpThemeAction,
    ) -> Result<hyperion_types::WpThemeActionResult, RpcError>;
    /// Scan installed plugins + themes against the Wordfence feed.
    async fn wp_vuln_scan(
        &self,
        hosting: HostingSelector,
    ) -> Result<hyperion_types::WpVulnScanResult, RpcError>;
    /// Every hosting's last stored vuln scan on this node.
    async fn vuln_findings_list(&self)
        -> Result<Vec<hyperion_types::HostingVulnSummary>, RpcError>;
    /// Verify core + plugin checksums against WordPress.org and read the rest of
    /// the files. ClamAV is the node's weekly pass, not part of this.
    async fn wp_integrity_scan(
        &self,
        hosting: HostingSelector,
    ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError>;
    /// The last stored integrity result, read-only: never scans.
    async fn wp_integrity_stored(
        &self,
        hosting: HostingSelector,
    ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError>;
    /// Ask for a scan and return at once with the stored result, queued.
    async fn wp_integrity_scan_request(
        &self,
        hosting: HostingSelector,
    ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError>;
    /// Move a file the last scan reported to quarantine.
    async fn scan_file_quarantine(
        &self,
        hosting: HostingSelector,
        rel: String,
        sha256: String,
        actor: String,
    ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError>;
    /// Put a quarantined file back.
    async fn scan_file_restore(
        &self,
        hosting: HostingSelector,
        id: String,
        actor: String,
    ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError>;
    /// Vouch for a file the last scan reported, as it stands.
    async fn scan_file_trust(
        &self,
        hosting: HostingSelector,
        rel: String,
        sha256: String,
        actor: String,
    ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError>;
    /// Vouch for every change to review with no rule hit.
    async fn scan_trust_all_review(
        &self,
        hosting: HostingSelector,
        actor: String,
    ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError>;
    /// Delete this node's reference copy of one vendor package version, and any
    /// dispute about it. Operators only, by the web layer.
    async fn scan_vendor_forget(
        &self,
        hosting: HostingSelector,
        theme: bool,
        slug: String,
        version: String,
        actor: String,
    ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError>;
    /// What a hosting holds in quarantine: metadata only.
    async fn scan_quarantine_list(
        &self,
        hosting: HostingSelector,
    ) -> Result<hyperion_types::QuarantineList, RpcError>;
    /// Reinstall a plugin or theme from wordpress.org, if that's its reference.
    async fn scan_component_reinstall(
        &self,
        hosting: HostingSelector,
        slug: String,
        theme: bool,
    ) -> Result<hyperion_types::WpPluginActionResult, RpcError>;
    /// This node's ClamAV: its schedule, its last pass, what it found per site.
    async fn antivirus_overview(
        &self,
    ) -> Result<hyperion_types::antivirus::AntivirusOverview, RpcError>;
    /// Ask for a ClamAV pass now. `false`: one is already running.
    async fn antivirus_run_now(&self) -> Result<bool, RpcError>;
    /// Every hosting's last stored integrity scan on this node.
    async fn integrity_findings_list(
        &self,
    ) -> Result<Vec<hyperion_types::HostingIntegritySummary>, RpcError>;
    /// Create a staging.<domain> copy of a hosting. Returns the domain.
    /// `staging_domain` overrides the default hostname when Some + non-empty.
    async fn wp_staging_create(
        &self,
        sel: HostingSelector,
        staging_domain: Option<String>,
    ) -> Result<String, RpcError>;
    /// Push the staging copy back over production. `staging_domain`
    /// selects the custom staging hostname (matches what create used).
    async fn wp_staging_push(
        &self,
        sel: HostingSelector,
        staging_domain: Option<String>,
    ) -> Result<(), RpcError>;
    /// Start a background node-update job. Returns the unix
    /// timestamp the job started at. `NodeUpdateStatus` polls the
    /// log tail + state.
    async fn node_update_run(
        &self,
        do_apt: bool,
        do_hyperion: bool,
        safe: bool,
    ) -> Result<i64, RpcError>;
    /// Read the state of the most-recent / in-progress update job.
    async fn node_update_status(&self) -> Result<hyperion_types::NodeUpdateStatus, RpcError>;
    /// Setup wizard: start installing server software. Returns the start time.
    async fn setup_stack_start(
        &self,
        components: Vec<String>,
        ftp_port: u16,
    ) -> Result<i64, RpcError>;
    /// Setup wizard: the software install's state.
    async fn setup_stack_status(&self) -> Result<hyperion_types::SetupStackStatus, RpcError>;
    /// Setup wizard: hostname, time zone, ACME contact. Returns whether the
    /// agent is about to restart.
    async fn setup_system_apply(
        &self,
        hostname: String,
        timezone: String,
        contact_email: String,
    ) -> Result<bool, RpcError>;
    /// The last recorded OS update check. Runs nothing.
    async fn os_updates_status(&self) -> Result<hyperion_types::OsUpdateStatus, RpcError>;
    /// Run an OS update check now; `refresh` runs `apt-get update` first.
    async fn os_updates_check(
        &self,
        refresh: bool,
    ) -> Result<hyperion_types::OsUpdateStatus, RpcError>;
    /// Update one section of `/etc/hyperion/agent.toml`.
    async fn agent_config_update(
        &self,
        section: String,
        fields: std::collections::BTreeMap<String, String>,
    ) -> Result<(), RpcError>;

    /// Set + apply THIS node's `[email]` config (write agent.toml, reconfigure
    /// postfix, self-restart). Dispatchable to any node for per-node mail.
    async fn email_logo_set(&self, png_or_jpeg: Vec<u8>) -> Result<(), RpcError>;
    async fn email_logo_get(&self) -> Result<Option<String>, RpcError>;
    async fn geoip_refresh(&self) -> Result<i64, RpcError>;
    async fn geoip_creds_account(&self) -> Result<Option<String>, RpcError>;
    async fn hosting_country_traffic(
        &self,
        sel: crate::wire::HostingSelector,
        hours: i64,
    ) -> Result<Vec<hyperion_types::CountryTraffic>, RpcError>;
    async fn geoip_set_creds(
        &self,
        account_id: String,
        license_key: String,
    ) -> Result<i64, RpcError>;
    async fn geoip_status(&self) -> Result<(bool, i64), RpcError>;
    async fn email_config_set(
        &self,
        fields: std::collections::BTreeMap<String, String>,
    ) -> Result<(), RpcError>;
    /// This node's agent.toml, secrets masked node-side.
    async fn node_config_read(&self) -> Result<String, RpcError>;
    /// Write one agent.toml section on THIS node and restart its agent.
    async fn node_config_set(
        &self,
        section: String,
        fields: std::collections::BTreeMap<String, String>,
    ) -> Result<(), RpcError>;
    /// The master-settings revision this node last applied.
    async fn cluster_config_revision(&self) -> Result<Option<String>, RpcError>;
    /// Apply the master's cluster-wide settings on THIS node. Returns
    /// `(restart_scheduled, ignored_keys)`.
    async fn cluster_config_apply(
        &self,
        revision: String,
        sections: Vec<(String, std::collections::BTreeMap<String, String>)>,
        s3_targets: Vec<hyperion_types::S3BackupTarget>,
    ) -> Result<(bool, Vec<String>), RpcError>;

    /// Compare the running binary's git SHA against the upstream
    /// `rolling` release. Cached agent-side; pass `force_refresh: true`
    /// to bypass the cache.
    async fn update_check(
        &self,
        force_refresh: bool,
    ) -> Result<hyperion_types::UpdateStatus, RpcError>;

    /// Export a hosting as a self-contained migration bundle.
    async fn hosting_export(
        &self,
        hosting: HostingSelector,
    ) -> Result<hyperion_types::HostingMigrationBundle, RpcError>;

    /// Read raw bytes from one of the two files in
    /// `/var/lib/hyperion/migration/<bundle_id>/`: either
    /// `manifest.json`, `archive.tar.gz` or `archive.sql`. Returns
    /// `(base64 bytes, total_size, eof)`; `len == 0` = the whole file.
    /// Used by the master to pull bundles off a worker source.
    async fn hosting_migration_fetch_bundle_file(
        &self,
        bundle_id: String,
        filename: String,
        offset: u64,
        len: u32,
    ) -> Result<(String, u64, bool), RpcError>;

    /// Import a migration bundle on this node.
    async fn hosting_import(
        &self,
        manifest_path: String,
    ) -> Result<hyperion_types::HostingImportResult, RpcError>;

    /// Dry-run a third-party control-panel import on this node: detect + extract
    /// the source (HestiaCP/CloudPanel) and return a per-site plan
    /// (create/skip/conflict/unsupported). Side-effect-free.
    async fn hosting_import_panel_plan(
        &self,
        req: hyperion_import::ImportPanelReq,
    ) -> Result<hyperion_import::ImportPlan, RpcError>;

    /// Apply a third-party control-panel import on this node: provision +
    /// populate every importable site. Runs agent-side (node-local).
    async fn hosting_import_panel(
        &self,
        req: hyperion_import::ImportPanelReq,
    ) -> Result<hyperion_import::ImportPanelResult, RpcError>;

    /// Per-hosting (or cluster-wide) email log.
    async fn email_log_list(
        &self,
        hosting_id: Option<String>,
        limit: i64,
    ) -> Result<Vec<hyperion_types::EmailLogEntry>, RpcError>;

    /// Read the per-user JSONL captured by the site-mail wrapper.
    /// Returns the most recent `limit` lines, newest first.
    async fn site_email_log_list(
        &self,
        system_user: String,
        limit: i64,
    ) -> Result<Vec<hyperion_types::SiteEmailLogEntry>, RpcError>;

    /// List every Linux user on this node with an FTP-usable shadow
    /// password. Joined with the local hosting table so the UI shows
    /// "domain + state + node" alongside the user name.
    async fn ftp_accounts_list(&self) -> Result<Vec<hyperion_types::FtpAccountSummary>, RpcError>;

    /// Probe vsftpd at localhost with the supplied credential.
    async fn ftp_verify_login(&self, user: String, password: String) -> Result<bool, RpcError>;

    /// Probe localhost for a usable SMTP relay.
    async fn email_smtp_autodetect(&self) -> Result<hyperion_types::SmtpAutodetect, RpcError>;

    /// Read live MTA state for the /settings UI card.
    async fn mta_diagnostics(&self) -> Result<hyperion_types::MtaDiagnostics, RpcError>;

    /// Re-apply postfix smart-host or direct-MX config based on
    /// current [email] settings. Returns the mode that was applied.
    async fn mta_reconfigure(&self) -> Result<String, RpcError>;

    /// Send a test email via `/usr/sbin/sendmail`. Returns
    /// (exit_code, output). 0 = sendmail accepted into queue.
    async fn mta_test_send(&self, to: String) -> Result<(i32, String), RpcError>;

    /// `postqueue -f` — retry every deferred message right now.
    /// Returns (attempted, output) where `attempted` is the count
    /// we parsed out of the post-flush mailq summary (best
    /// effort).
    async fn mta_queue_flush(&self) -> Result<(usize, String), RpcError>;

    /// `postsuper -d ALL` — discard every queued message.
    /// Returns (cleared, output). Destructive operation; the UI
    /// must gate it behind a type-to-confirm modal.
    async fn mta_queue_clear(&self) -> Result<(usize, String), RpcError>;

    /// Provision the master panel on a real FQDN with auto-cert
    /// via nginx reverse-proxy. Returns (status, message, url).
    async fn panel_provision(
        &self,
        hostname: String,
        skip_dns_check: bool,
    ) -> Result<(String, String, String), RpcError>;

    /// Live snapshot of the panel ACME issuance — drives the
    /// progress card on /settings/panel#panel-domain.
    async fn panel_cert_status(
        &self,
    ) -> Result<Option<hyperion_types::PanelCertProgress>, RpcError>;

    /// Attempt `mount -o remount,rw /` to flip the rootfs to
    /// read-write. Returns (success, message). Refuses (Validation)
    /// when /usr is already writable.
    async fn remount_usr_rw(&self) -> Result<(bool, String), RpcError>;

    /// Full ROFS diagnose + auto-fix sequence. See
    /// `Request::FsDiagnoseAndFix` doc.
    async fn fs_diagnose_and_fix(
        &self,
        dry_run: bool,
    ) -> Result<hyperion_types::FsDiagnostics, RpcError>;

    /// Look up a single background job. Returns `None` if rotated out
    /// of the table.
    async fn job_get(&self, id: String) -> Result<Option<hyperion_types::JobView>, RpcError>;

    /// List background jobs, newest first.
    async fn job_list(
        &self,
        kind: Option<String>,
        state: Option<String>,
        limit: i64,
    ) -> Result<Vec<hyperion_types::JobView>, RpcError>;

    /// Open a new job row, returning a fresh `job_id`.
    async fn job_start(
        &self,
        kind: String,
        target: Option<String>,
        payload_json: String,
        actor_label: String,
        actor_uid: i64,
    ) -> Result<String, RpcError>;

    /// Tick progress on an in-flight job.
    async fn job_progress(
        &self,
        id: String,
        step_label: String,
        progress_pct: i64,
        log_append: String,
    ) -> Result<(), RpcError>;

    /// Flip a job to a terminal state.
    async fn job_finish(&self, id: String, ok: bool, error: Option<String>)
        -> Result<(), RpcError>;

    /// Replace a job's ordered sub-step list (the named subjobs the UI renders).
    async fn job_substeps(&self, id: String, substeps_json: String) -> Result<(), RpcError>;

    /// Import a migration bundle by URL — downloads from the source
    /// node's signed `/api/migration/bundle/<id>` endpoint then runs
    /// the regular import.
    async fn hosting_import_from_url(
        &self,
        base_url: String,
        token: String,
        override_domain: Option<String>,
        override_aliases: Vec<String>,
        master_minted: bool,
    ) -> Result<hyperion_types::HostingImportResult, RpcError>;

    /// Import a bundle already on this node's disk under
    /// `/var/lib/hyperion/migration/<bundle_id>/` (Copy/Move onto the master).
    async fn hosting_import_local_bundle(
        &self,
        bundle_id: String,
        override_domain: Option<String>,
        override_aliases: Vec<String>,
    ) -> Result<hyperion_types::HostingImportResult, RpcError>;

    /// List installed WordPress plugins for a hosting.
    async fn wp_plugin_list(
        &self,
        hosting: HostingSelector,
    ) -> Result<hyperion_types::WpPluginListResponse, RpcError>;

    /// Apply one whitelisted plugin action via wp-cli.
    async fn wp_plugin_action(
        &self,
        hosting: HostingSelector,
        slug: String,
        action: hyperion_types::WpPluginAction,
    ) -> Result<hyperion_types::WpPluginActionResult, RpcError>;

    /// Delete a single backup run + its archive file from disk.
    /// Refuses to act on a backup that is still `running`.
    async fn backup_delete(&self, sel: HostingSelector, backup_id: i64) -> Result<(), RpcError>;

    /// Sanitised view of the agent's effective config — no secrets.
    /// Powers the operator-facing /settings page.
    async fn agent_config_view(&self) -> Result<hyperion_types::AgentConfigView, RpcError>;

    /// Send a one-off test email through the configured SMTP relay.
    /// Returns Ok on a successful relay handshake + DATA accept.
    async fn email_send_test(&self, to: String) -> Result<String, RpcError>;
    /// Post a test message to the configured Slack webhook, reporting
    /// success or the reason it failed.
    async fn slack_send_test(&self) -> Result<(), RpcError>;
    async fn ftp_account_list(
        &self,
        sel: HostingSelector,
    ) -> Result<Vec<hyperion_types::FtpExtraAccount>, RpcError>;
    async fn ftp_account_create(
        &self,
        sel: HostingSelector,
        login: String,
        subdir: String,
        label: String,
        actor: String,
    ) -> Result<(String, String), RpcError>;
    async fn ftp_account_reset(
        &self,
        sel: HostingSelector,
        id: i64,
    ) -> Result<(String, String), RpcError>;
    async fn ftp_account_delete(&self, sel: HostingSelector, id: i64) -> Result<String, RpcError>;
    async fn ftp_self_check(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::FtpCheckReport, RpcError>;
    /// Walk the site now and store the result.
    async fn site_check_run(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::SiteCheckReport, RpcError>;
    /// The last stored walk, without running one.
    async fn site_check_last(
        &self,
        sel: HostingSelector,
    ) -> Result<Option<hyperion_types::SiteCheckReport>, RpcError>;
    /// Everything the Performance card needs.
    async fn performance_view(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::PerformanceView, RpcError>;
    /// Measure Core Web Vitals now, with the node's configured source.
    async fn cwv_measure(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::CwvResult, RpcError>;
    /// Everything the git-deploy card needs.
    async fn git_sync_view(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::gitsync::GitSyncView, RpcError>;
    /// Save the git-deploy config; `pat` `Some("")` clears the token.
    async fn git_sync_config_set(
        &self,
        sel: HostingSelector,
        config: hyperion_types::gitsync::GitSyncConfig,
        pat: Option<String>,
    ) -> Result<(), RpcError>;
    /// Generate a deploy keypair; returns the public half.
    async fn git_sync_generate_key(&self, sel: HostingSelector) -> Result<String, RpcError>;
    /// Deploy the configured repo now.
    async fn git_sync_now(
        &self,
        sel: HostingSelector,
        trigger: String,
        actor: String,
    ) -> Result<hyperion_types::gitsync::GitSyncLast, RpcError>;
    /// Can the node read the configured branch?
    async fn git_sync_check(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::gitsync::GitSyncCheck, RpcError>;
    /// Stop deploying this site from GitHub.
    async fn git_sync_disconnect(&self, sel: HostingSelector) -> Result<(), RpcError>;
    /// Snapshots this site has, newest last.
    async fn snapshot_list(
        &self,
        sel: HostingSelector,
    ) -> Result<Vec<hyperion_types::SnapshotSummary>, RpcError>;
    /// Snapshots, engine state, retention and repository size.
    async fn snapshot_overview(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::SnapshotOverview, RpcError>;
    /// Delete snapshots: the listed ids, or all. Returns how many.
    async fn snapshot_delete(
        &self,
        sel: HostingSelector,
        snapshots: Vec<String>,
        all: bool,
    ) -> Result<u32, RpcError>;
    /// Take one now. Returns its short id, or empty when the node has no
    /// snapshot engine.
    async fn snapshot_now(&self, sel: HostingSelector) -> Result<String, RpcError>;
    /// What changed between two snapshots.
    async fn snapshot_diff(
        &self,
        sel: HostingSelector,
        from: String,
        to: String,
    ) -> Result<hyperion_types::SnapshotDiff, RpcError>;
    /// What this site has on the off-site store, read from the remote.
    async fn backup_offsite_list(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::OffsiteListing, RpcError>;
    /// Push local backups that never reached the off-site store, optionally
    /// dropping each local copy once independently confirmed off-site.
    async fn backup_offsite_backfill(
        &self,
        limit: i64,
        drop_local: bool,
        s3_targets: Vec<hyperion_types::S3BackupTarget>,
    ) -> Result<hyperion_types::OffsiteBackfillResult, RpcError>;
    /// Push one or more existing local backups of a single hosting off-site,
    /// then (when `drop_local`) delete each local copy once confirmed off-site.
    async fn backup_offsite_push_drop(
        &self,
        sel: HostingSelector,
        backup_ids: Vec<i64>,
        s3_targets: Vec<hyperion_types::S3BackupTarget>,
        drop_local: bool,
    ) -> Result<hyperion_types::OffsiteBackfillResult, RpcError>;
    /// Fetch one backup back off the remote and restore it.
    async fn backup_offsite_restore(
        &self,
        sel: HostingSelector,
        filename: String,
        mode: hyperion_types::BackupRestoreMode,
    ) -> Result<String, RpcError>;
    /// Delete one backup's copy from the FTP/FTPS/SFTP target.
    async fn backup_offsite_delete(
        &self,
        sel: HostingSelector,
        backup_id: Option<i64>,
        filename: Option<String>,
    ) -> Result<String, RpcError>;
    /// This node's domains and FTP/SFTP target, for the search for backups
    /// left by deleted sites.
    async fn backup_orphan_census(&self) -> Result<hyperion_types::OffsiteOrphanCensus, RpcError>;
    /// Every per-system-user folder on this node's FTP/SFTP target, and the
    /// files in each.
    async fn backup_orphan_list(
        &self,
    ) -> Result<Vec<hyperion_types::OffsiteFolderListing>, RpcError>;
    /// Delete one file left by a deleted site from this node's FTP/SFTP
    /// target. The panel has already asked every node that no site uses the
    /// file's domain, which is more than this node alone can know.
    async fn backup_orphan_delete(
        &self,
        target: String,
        folder: String,
        file: String,
        actor_uid: i64,
        actor_label: String,
    ) -> Result<String, RpcError>;
    /// Does this WordPress site take public sign-ups, and as what role?
    async fn wp_registration_get(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::WpRegistrationView, RpcError>;
    /// Open or close public sign-ups. Answers with the state read BACK.
    async fn wp_registration_set(
        &self,
        sel: HostingSelector,
        open: bool,
    ) -> Result<hyperion_types::WpRegistrationView, RpcError>;
    /// Put a snapshot back. Destructive: the current document root is moved
    /// aside, not merged over. See `HostingService::snapshot_restore`.
    async fn snapshot_restore(
        &self,
        sel: HostingSelector,
        snapshot: String,
        mode: hyperion_types::BackupRestoreMode,
    ) -> Result<hyperion_types::SnapshotRestoreOutcome, RpcError>;
    /// Everything we can say about one site's outgoing WordPress mail.
    async fn wp_mail_self_check(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::FtpCheckReport, RpcError>;
    /// Configure it, repair it, then re-check. `heal_transport` also fixes
    /// the node's own mail path (node-wide; settings-level callers only).
    async fn wp_mail_repair(
        &self,
        sel: HostingSelector,
        heal_transport: bool,
    ) -> Result<hyperion_types::FtpCheckReport, RpcError>;
    /// Per-site switch for the automatic repair. Default ON.
    async fn wp_mail_autofix_set(
        &self,
        sel: HostingSelector,
        enabled: bool,
    ) -> Result<bool, RpcError>;
    /// Per-site switch for Hyperion rewriting mail at all. Default ON.
    async fn wp_mail_override_set(
        &self,
        sel: HostingSelector,
        mode: String,
    ) -> Result<hyperion_types::FtpCheckReport, RpcError>;
    async fn ftp_repair_site(&self, sel: HostingSelector) -> Result<String, RpcError>;
    async fn ftp_repair_node_config(&self) -> Result<String, RpcError>;
    async fn ftp_set_ftps(&self, enabled: bool, require_tls: bool) -> Result<String, RpcError>;
    async fn wp_perm_check(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::FtpCheckReport, RpcError>;
    async fn wp_perm_repair(&self, sel: HostingSelector, scope: String)
        -> Result<String, RpcError>;
    async fn wp_core_repair(&self, sel: HostingSelector) -> Result<String, RpcError>;
    async fn wp_core_update(
        &self,
        sel: HostingSelector,
        version: String,
    ) -> Result<String, RpcError>;
    async fn wp_dropin_set(&self, sel: HostingSelector, enabled: bool) -> Result<String, RpcError>;
    async fn wp_reinstall(
        &self,
        sel: HostingSelector,
        req: hyperion_types::WpInstallRequest,
        confirm_domain: String,
    ) -> Result<String, RpcError>;

    // Web users / roles / 2FA — see codec.rs for semantics.
    async fn web_login(
        &self,
        username: String,
        password: String,
        client_ip: Option<String>,
    ) -> Result<hyperion_types::WebLoginResult, RpcError>;
    async fn web_verify_2fa(
        &self,
        user_id: i64,
        code: String,
    ) -> Result<hyperion_types::WebVerify2faResult, RpcError>;
    async fn web_user_list(&self) -> Result<Vec<hyperion_types::WebUserSummary>, RpcError>;
    async fn web_user_get(
        &self,
        id: i64,
    ) -> Result<Option<hyperion_types::WebUserSummary>, RpcError>;
    async fn web_user_create(
        &self,
        username: String,
        email: String,
        password: String,
        role: String,
    ) -> Result<i64, RpcError>;
    async fn web_user_set_password(
        &self,
        user_id: i64,
        new_password: String,
        current_password: Option<String>,
    ) -> Result<(), RpcError>;
    async fn web_user_set_role(&self, user_id: i64, role: String) -> Result<(), RpcError>;
    // Custom roles (granular RBAC) — see codec.rs for semantics.
    async fn role_list(&self) -> Result<Vec<hyperion_types::CustomRoleSummary>, RpcError>;
    async fn role_create(
        &self,
        name: String,
        capabilities: u64,
        scope_all: bool,
    ) -> Result<i64, RpcError>;
    async fn role_update(
        &self,
        id: i64,
        name: String,
        capabilities: u64,
        scope_all: bool,
    ) -> Result<(), RpcError>;
    async fn role_delete(&self, id: i64) -> Result<(), RpcError>;
    async fn web_user_set_custom_role(
        &self,
        user_id: i64,
        custom_role_id: i64,
    ) -> Result<(), RpcError>;
    async fn web_user_effective_role(
        &self,
        user_id: i64,
    ) -> Result<hyperion_types::EffectiveRoleWire, RpcError>;
    /// Self-service import wizard: mint / resolve / update / list / cancel
    /// one-time import tokens (a single op enum keeps the RPC surface small).
    async fn import_token(
        &self,
        op: hyperion_types::ImportTokenOp,
    ) -> Result<hyperion_types::ImportTokenResult, RpcError>;
    async fn web_user_set_locked(
        &self,
        user_id: i64,
        locked: bool,
        reason: Option<String>,
    ) -> Result<(), RpcError>;
    async fn web_user_delete(&self, user_id: i64) -> Result<(), RpcError>;
    async fn web_2fa_enroll_start(
        &self,
        user_id: i64,
    ) -> Result<hyperion_types::Web2faEnrollment, RpcError>;
    async fn web_2fa_confirm_enroll(&self, user_id: i64, code: String) -> Result<bool, RpcError>;
    async fn web_2fa_disable(
        &self,
        user_id: i64,
        current_password: Option<String>,
    ) -> Result<(), RpcError>;

    /// Grant a user access to one hosting. `level` is "read" or "manage".
    /// Idempotent — re-granting upserts the level.
    async fn web_grant_hosting_access(
        &self,
        user_id: i64,
        hosting_id: String,
        level: String,
        granted_by: Option<i64>,
    ) -> Result<(), RpcError>;
    async fn web_revoke_hosting_access(
        &self,
        user_id: i64,
        hosting_id: String,
    ) -> Result<(), RpcError>;
    async fn web_list_hosting_access(
        &self,
        hosting_id: String,
    ) -> Result<Vec<hyperion_types::WebHostingAccess>, RpcError>;

    /// List one directory inside a hosting's htdocs jail.
    async fn hosting_file_list(
        &self,
        sel: crate::wire::HostingSelector,
        rel_path: String,
    ) -> Result<(String, Vec<hyperion_types::HostingFileEntry>), RpcError>;
    /// Read one text file inside a hosting's htdocs jail.
    async fn hosting_file_read(
        &self,
        sel: crate::wire::HostingSelector,
        rel_path: String,
    ) -> Result<hyperion_types::HostingFileContent, RpcError>;
    /// Download any file (≤ 64 MiB) as raw bytes. Returns (rel_path,
    /// base64-encoded bytes, mime). Used for binary files the inline
    /// reader refuses (images, ZIPs, PDFs).
    async fn hosting_file_download(
        &self,
        sel: crate::wire::HostingSelector,
        rel_path: String,
    ) -> Result<(String, String, String), RpcError>;
    /// Write/overwrite a file. bytes_b64 is base64 (no-pad ok).
    async fn hosting_file_write(
        &self,
        sel: crate::wire::HostingSelector,
        rel_path: String,
        bytes_b64: String,
        expect_version: Option<String>,
        create_only: bool,
    ) -> Result<(), RpcError>;
    /// Delete one file, symlink or directory (empty unless `recursive`).
    async fn hosting_file_delete(
        &self,
        sel: crate::wire::HostingSelector,
        rel_path: String,
        recursive: bool,
    ) -> Result<(), RpcError>;
    /// Create one new empty directory.
    async fn hosting_file_mkdir(
        &self,
        sel: crate::wire::HostingSelector,
        rel_path: String,
    ) -> Result<(), RpcError>;
    /// Rename or move a path inside the jail.
    async fn hosting_file_rename(
        &self,
        sel: crate::wire::HostingSelector,
        from: String,
        to: String,
    ) -> Result<(), RpcError>;
    /// Copy a file, folder or link inside the jail. Returns (copied, skipped).
    async fn hosting_file_copy(
        &self,
        sel: crate::wire::HostingSelector,
        from: String,
        to: String,
    ) -> Result<(u64, u64), RpcError>;
    /// Pack paths into one .zip; returns it base64-encoded.
    async fn hosting_file_zip(
        &self,
        sel: crate::wire::HostingSelector,
        paths: Vec<String>,
    ) -> Result<String, RpcError>;
    /// Unpack an archive into its own folder. Returns (files, dirs, skipped).
    async fn hosting_file_unpack(
        &self,
        sel: crate::wire::HostingSelector,
        rel_path: String,
        overwrite: bool,
    ) -> Result<(u64, u64, u64), RpcError>;
    /// Set permissions. Returns (changed, skipped).
    async fn hosting_file_chmod(
        &self,
        sel: crate::wire::HostingSelector,
        rel_path: String,
        mode: u32,
        dir_mode: Option<u32>,
        recursive: bool,
    ) -> Result<(u64, u64), RpcError>;

    /// Cluster-wide monitor overview: every hosting on THIS node
    /// with monitor enabled, plus computed 24h success rate +
    /// avg latency. Web fan-outs this to every enrolled worker
    /// and concatenates the rows.
    async fn monitor_overview(&self) -> Result<Vec<hyperion_types::MonitorOverviewItem>, RpcError>;

    /// Docker module state of this node. Runs `docker version` only when
    /// the module is on.
    async fn docker_module_status(
        &self,
    ) -> Result<hyperion_types::docker::DockerModuleState, RpcError>;
    /// Master: turn the module on for the cluster (bookkeeping only).
    async fn docker_cluster_install(
        &self,
    ) -> Result<hyperion_types::docker::DockerModuleState, RpcError>;
    /// Master: turn the cluster flag off and clear `docker_nodes`.
    async fn docker_cluster_remove(
        &self,
    ) -> Result<hyperion_types::docker::DockerModuleState, RpcError>;
    /// Turn the module on for this node; refused when docker is absent or
    /// its daemon is silent.
    async fn docker_node_install(
        &self,
    ) -> Result<hyperion_types::docker::DockerModuleState, RpcError>;
    /// Turn the module off for this node and clear the data it kept.
    async fn docker_node_remove(
        &self,
    ) -> Result<hyperion_types::docker::DockerModuleState, RpcError>;
    /// Master: record whether `node_id` runs the module.
    async fn docker_node_register(&self, node_id: String, installed: bool) -> Result<(), RpcError>;
    /// Master: whether the module is on for the cluster and the nodes that
    /// were recorded as running it.
    async fn docker_node_list(&self) -> Result<hyperion_types::docker::DockerNodeList, RpcError>;
    /// Master: record that a node stopped answering or is back; true when
    /// that changed the record (and alerted).
    async fn docker_node_silent(&self, node_id: String, silent: bool) -> Result<bool, RpcError>;
    /// What this node's Docker looked like at the last tick: projects,
    /// containers, verdicts. Refused while the module is off.
    async fn docker_overview(&self) -> Result<hyperion_types::docker::DockerNodeStatus, RpcError>;
    /// Forget a Docker project on this node: Hyperion's record of it and
    /// its alert, not a container.
    async fn docker_forget_project(&self, project: String) -> Result<(), RpcError>;
    /// Read a container's or a stack's log lines from this node's Docker.
    async fn docker_logs(
        &self,
        req: hyperion_types::docker::DockerLogRequest,
    ) -> Result<hyperion_types::docker::DockerLogChunk, RpcError>;

    /// Master: the URL checks (empty while the Docker module is off).
    async fn url_monitor_list(
        &self,
    ) -> Result<hyperion_types::url_monitor::UrlMonitorList, RpcError>;
    /// Master: add or change a URL check; returns its id.
    async fn url_monitor_set(
        &self,
        input: hyperion_types::url_monitor::UrlMonitorInput,
    ) -> Result<i64, RpcError>;
    /// Master: delete a URL check and its samples.
    async fn url_monitor_delete(&self, id: i64, actor: String) -> Result<(), RpcError>;
    /// Master: sample what is due; returns alerts still unacknowledged.
    async fn url_monitor_tick(
        &self,
    ) -> Result<Vec<hyperion_types::url_monitor::UrlMonitorEvent>, RpcError>;
    /// Master: send a check's pending alert and acknowledge it.
    async fn url_monitor_alert(
        &self,
        id: i64,
        context: hyperion_types::url_monitor::UrlAlertContext,
    ) -> Result<(), RpcError>;

    /// Read the avatar filename column for one user.
    async fn avatar_filename(&self, user_id: i64) -> Result<Option<String>, RpcError>;
    /// Set / clear the avatar filename column.
    async fn avatar_set(&self, user_id: i64, filename: Option<String>) -> Result<(), RpcError>;

    /// Verify current_password + store the new_email pending +
    /// send a 6-digit code to it. Returns the masked target.
    async fn email_change_request(
        &self,
        user_id: i64,
        new_email: String,
        current_password: String,
    ) -> Result<String, RpcError>;
    /// Validate the 6-digit code; on success, swap email → pending.
    async fn email_change_confirm(&self, user_id: i64, code: String) -> Result<(), RpcError>;
    async fn email_change_cancel(&self, user_id: i64) -> Result<(), RpcError>;

    /// Per-hosting monitor: get config + recent samples.
    async fn monitor_get(
        &self,
        sel: crate::wire::HostingSelector,
    ) -> Result<
        (
            hyperion_types::MonitorConfigView,
            hyperion_types::MonitorHistory,
        ),
        RpcError,
    >;
    #[allow(clippy::too_many_arguments)]
    async fn monitor_set(
        &self,
        sel: crate::wire::HostingSelector,
        enabled: bool,
        url_path: Option<String>,
        interval_secs: Option<i64>,
        alert_after_fails: Option<i64>,
        alert_email: Option<String>,
        alert_slack_webhook: Option<String>,
        clear_slack_webhook: bool,
        alert_webhook_url: Option<String>,
    ) -> Result<(), RpcError>;
    async fn monitor_probe_now(
        &self,
        sel: crate::wire::HostingSelector,
    ) -> Result<hyperion_types::MonitorSamplePoint, RpcError>;
    async fn monitor_tick(&self) -> Result<i64, RpcError>;

    /// Install WordPress into a hosting (downloads core, writes wp-config.php
    /// against the hosting's DB credentials, runs `wp core install`, records
    /// the result in `wp_installs`).
    async fn wp_install(
        &self,
        sel: HostingSelector,
        req: WpInstallRequest,
    ) -> Result<WpInstallStatus, RpcError>;
    /// Return the recorded WP install for a hosting, or `None` if no
    /// install has been recorded.
    async fn wp_status(&self, sel: HostingSelector) -> Result<Option<WpInstallStatus>, RpcError>;

    /// Run a single background-sampler tick now (disk + bw counters per
    /// hosting, node metrics row). Returns the count of hostings sampled.
    async fn stats_tick(&self) -> Result<i64, RpcError>;

    /// Tail the last N lines of access / error logs for a hosting.
    async fn hosting_logs(
        &self,
        sel: HostingSelector,
        log_kind: String,
        lines: i64,
    ) -> Result<String, RpcError>;

    /// Read the hosting's crontab (lines belonging to the hosting's system
    /// user). Returns the entire crontab as a string.
    async fn cron_list(&self, sel: HostingSelector) -> Result<String, RpcError>;
    /// Replace the hosting's crontab atomically (writes to a temp file,
    /// `crontab -u <user> <file>`).
    async fn cron_replace(&self, sel: HostingSelector, body: String) -> Result<(), RpcError>;

    /// Master-side node enrollment: consume an invite token, record the
    /// node in the `nodes` table, mint a per-node secret. Returns
    /// `(secret_plaintext, master_rpc_pubkey_b64)` — the latter is
    /// `Some` when the master has a master-RPC signing key
    /// configured, `None` on dev / not-yet-upgraded setups (node
    /// treats `None` as "remote RPC unavailable from this master").
    /// Returns `(effective_node_id, secret, master_rpc_pubkey)`. The
    /// effective id is normally the minted candidate, but on an
    /// idempotent re-enroll it's the reused/adopted prior id.
    ///
    /// `resp_pubkey` is the node's base64 Ed25519 RESPONSE-signing
    /// public key. Pinning it here rather than at the first heartbeat
    /// makes the node verifiable from its very first RPC. It is
    /// `Option` because older agents don't publish one, and its
    /// PRESENCE on the master — never `agent_version` — is what gates
    /// verification of that node's responses.
    #[allow(clippy::too_many_arguments)]
    async fn enroll_consume(
        &self,
        token: String,
        caller_ip: String,
        node_id: String,
        label: String,
        agent_version: String,
        public_ip: Option<String>,
        prior_node_id: Option<String>,
        prior_secret: Option<String>,
        resp_pubkey: Option<String>,
        endpoint: hyperion_types::NodeEndpointReport,
    ) -> Result<(String, String, Option<String>), RpcError>;

    /// Master-side heartbeat: verifies (node_id, secret) and bumps
    /// the node's last_seen_at + agent_version. Returns the master's
    /// remote-RPC pubkey (base64, `None` when remote RPC isn't set
    /// up on this master) so existing enrolled nodes can pick it up
    /// without re-enrolling.
    ///
    /// `resp_pubkey` is the node's base64 Ed25519 RESPONSE-signing
    /// public key, re-sent on every tick so an upgraded (or rotated)
    /// node publishes it without a re-enrollment. `None` for older
    /// agents that don't send one; its PRESENCE on the master is the
    /// capability gate for verifying that node's responses, since
    /// `agent_version` is an unorderable git-describe string that lags
    /// a restart by a full heartbeat.
    async fn node_heartbeat(
        &self,
        node_id: String,
        secret: String,
        agent_version: String,
        tls_spki_pin: Option<String>,
        resp_pubkey: Option<String>,
        endpoint: hyperion_types::NodeEndpointReport,
    ) -> Result<Option<String>, RpcError>;

    /// List enrolled nodes (master-side `nodes` table).
    async fn nodes_list(&self) -> Result<Vec<NodeSummary>, RpcError>;

    /// Cluster-wide certificate inventory.
    async fn cert_overview(&self) -> Result<Vec<hyperion_types::CertOverviewItem>, RpcError>;

    /// Rename an enrolled node's display label. `node_id` is the
    /// immutable enrollment identifier; only the label changes.
    /// Returns Ok(()) on success even when the node_id is unknown
    /// (no-op) so the master's "rename" form is forgiving on a
    /// race with deletion.
    async fn node_set_label(&self, node_id: String, label: String) -> Result<(), RpcError>;

    /// Toggle a node's drain flag.
    async fn node_set_drain(
        &self,
        node_id: String,
        drain: bool,
        reason: String,
        actor_uid: i64,
    ) -> Result<(), RpcError>;

    /// Delete an enrolled node row. Returns `(removed, blocking)`:
    /// `removed=true` iff the row was deleted; `blocking>0` ⇒ hostings
    /// still reference it and the request was refused (caller must
    /// pass `force=true` to override + orphan the rows).
    async fn node_remove(
        &self,
        node_id: String,
        force: bool,
        actor_uid: i64,
    ) -> Result<(bool, i64), RpcError>;

    /// Operator recovery: clear a node's pinned crypto anchors
    /// (`resp_pubkey` + `tls_spki_pin`) so its next heartbeat re-pins
    /// whatever it now presents. This is the ONLY in-product way out of
    /// the refuse-on-change rule after a legitimate agent reinstall —
    /// without it the node is permanently unverifiable (and, with pin
    /// enforcement on, unreachable) short of editing the master's DB.
    /// Returns `true` iff a row was cleared; unknown node_id ⇒
    /// `Ok(false)`, matching `node_remove`'s forgiving no-op.
    async fn node_reset_crypto(&self, node_id: String, actor_uid: i64) -> Result<bool, RpcError>;

    /// Re-point hostings from a dead `from_node_id` onto the enrolled
    /// `to_node_id` (Block B orphan adoption). Returns rows moved.
    async fn node_reassign_hostings(
        &self,
        from_node_id: String,
        to_node_id: String,
    ) -> Result<i64, RpcError>;

    /// Compute operator alerts (cert expiring, failed hostings, stale
    /// backups, high load) at request time.
    async fn dashboard_alerts(&self) -> Result<Vec<DashboardAlert>, RpcError>;

    /// List operator-defined hosting profiles (templates).
    async fn profile_list(&self) -> Result<Vec<HostingProfile>, RpcError>;
    async fn profile_get(&self, id: i64) -> Result<HostingProfile, RpcError>;
    async fn profile_create(&self, input: ProfileInput) -> Result<HostingProfile, RpcError>;
    async fn profile_update(
        &self,
        id: i64,
        input: ProfileInput,
    ) -> Result<HostingProfile, RpcError>;
    async fn profile_delete(&self, id: i64) -> Result<(), RpcError>;
    /// Hosting ids currently on a profile (this node) — drives re-apply-all.
    async fn profile_usage(&self, id: i64) -> Result<Vec<String>, RpcError>;
    /// (profile_id, live count) per profile on this node — fanned out for the
    /// cluster-wide "in use: N" badge.
    async fn profile_usage_counts(&self) -> Result<Vec<(i64, i64)>, RpcError>;
    /// Apply a profile to a hosting — copies limits + expiry policy +
    /// pricing onto the hosting and links it. `skip_wp_items=true`
    /// leaves the profile's wp_plugins / wp_themes for the caller to
    /// install item-by-item via `profile_wp_item_install` (per-plugin
    /// progress reporting).
    async fn profile_apply(
        &self,
        sel: HostingSelector,
        profile_id: i64,
        skip_wp_items: bool,
        profile: Option<hyperion_types::HostingProfile>,
    ) -> Result<ProfileApply, RpcError>;
    /// Return the profile-apply row for a hosting, if any.
    async fn profile_get_apply(
        &self,
        sel: HostingSelector,
    ) -> Result<Option<ProfileApply>, RpcError>;
    /// Set one hosting's price by hand (see `Request::HostingPriceSet`).
    async fn hosting_price_set(
        &self,
        sel: HostingSelector,
        price_minor: Option<i64>,
        price_currency: Option<String>,
        price_interval: Option<String>,
        pinned: bool,
    ) -> Result<ProfileApply, RpcError>;
    /// Install ONE profile wp_plugins / wp_themes line on a hosting.
    /// Returns (human label, activated). See codec.rs for the line
    /// syntax.
    async fn profile_wp_item_install(
        &self,
        sel: HostingSelector,
        item_kind: String,
        line: String,
    ) -> Result<(String, bool), RpcError>;

    // ── Care packages ("balíček péče") — the paid entitlement layer ──
    /// List package definitions, each with the count of hostings holding it.
    async fn package_list(&self) -> Result<Vec<hyperion_types::ServicePackage>, RpcError>;
    async fn package_get(&self, id: i64) -> Result<hyperion_types::ServicePackage, RpcError>;
    async fn package_create(
        &self,
        input: hyperion_types::PackageInput,
    ) -> Result<hyperion_types::ServicePackage, RpcError>;
    async fn package_update(
        &self,
        id: i64,
        input: hyperion_types::PackageInput,
    ) -> Result<hyperion_types::ServicePackage, RpcError>;
    /// Delete a definition. Activations survive with `package_id` NULLed —
    /// they keep the price the customer agreed to, and stop being enforced.
    async fn package_delete(&self, id: i64) -> Result<(), RpcError>;
    /// Push a definition's live fields onto the activations THIS node owns.
    ///
    /// Called on every node by the master after a package edit, because
    /// `hosting_packages` is co-located with its hosting: the master's own
    /// UPDATE reaches only the sites it owns. Returns how many ACTIVE
    /// activations moved.
    async fn package_relist(
        &self,
        package_id: i64,
        letters_lang: String,
        check_items: String,
        report_omit: String,
    ) -> Result<(u64, u64), RpcError>;
    /// Re-price a package's ACTIVE activations on THIS node (opt-in, on
    /// save). Returns how many moved.
    async fn package_reprice(
        &self,
        package_id: i64,
        price_minor: Option<i64>,
        price_currency: Option<String>,
        price_interval: Option<String>,
    ) -> Result<u64, RpcError>;
    /// Activations a hosting holds; `history` also returns cancelled ones.
    async fn package_activations(
        &self,
        sel: HostingSelector,
        history: bool,
    ) -> Result<Vec<hyperion_types::HostingPackage>, RpcError>;
    /// Care standing for every site on this node, for one `YYYY-MM`.
    async fn care_overview(
        &self,
        period: String,
    ) -> Result<Vec<hyperion_types::care_check::CareOverviewRow>, RpcError>;
    /// Price and billing clock of every live hosting on this node.
    async fn billing_overview(&self) -> Result<Vec<hyperion_types::BillingOverviewRow>, RpcError>;
    /// The operator's own calendar entries: list, save, delete, import.
    async fn calendar_entries(
        &self,
        op: hyperion_types::CalendarEntriesOp,
        actor: String,
    ) -> Result<Vec<hyperion_types::CalendarEntry>, RpcError>;
    /// Activate a package on a hosting: snapshot the features it forces,
    /// then apply them through their existing setters. Idempotent.
    /// `package` is the definition resolved by the master (see
    /// `profile_apply`); `None` falls back to a local lookup.
    async fn package_activate(
        &self,
        sel: HostingSelector,
        package_id: i64,
        package: Option<hyperion_types::ServicePackage>,
        valid_from: Option<i64>,
        custom_price: Option<hyperion_types::CustomPrice>,
    ) -> Result<hyperion_types::HostingPackage, RpcError>;
    /// Change when an activation's term begins (unix seconds). Earlier is
    /// always accepted; later only for a plan that has not started yet.
    async fn package_set_valid_from(
        &self,
        sel: HostingSelector,
        activation_id: i64,
        valid_from: i64,
    ) -> Result<hyperion_types::HostingPackage, RpcError>;
    /// Give one active activation a price of its own, or (`custom = None`)
    /// put it back on the plan's price, taken from `plan_price`.
    async fn package_set_price(
        &self,
        sel: HostingSelector,
        activation_id: i64,
        custom: Option<hyperion_types::CustomPrice>,
        plan_price: Option<hyperion_types::PlanPrice>,
    ) -> Result<hyperion_types::HostingPackage, RpcError>;
    /// Cancel an activation, restoring the features it forced except those
    /// another still-active package also forces.
    async fn package_cancel(
        &self,
        sel: HostingSelector,
        activation_id: i64,
    ) -> Result<hyperion_types::HostingPackage, RpcError>;
    /// Re-assert every active package's features on this node. Returns the
    /// number of feature corrections made.
    async fn package_enforce_tick(&self) -> Result<i64, RpcError>;
    /// Render the current period's care report for one hosting WITHOUT
    /// sending it — what the operator reads before it reaches a customer.
    async fn care_report_preview(
        &self,
        sel: HostingSelector,
    ) -> Result<crate::codec::CareReportMail, RpcError>;
    /// Send that report now, and record the period as reported so the
    /// scheduled send neither repeats it nor loses the days before it.
    async fn care_report_send(
        &self,
        sel: HostingSelector,
    ) -> Result<crate::codec::CareReportMail, RpcError>;
    /// Render a one-off care report for the operator's own `[from, to)`
    /// (UNIX seconds, end clamped to now) and send nothing.
    async fn care_report_preview_range(
        &self,
        sel: HostingSelector,
        from: i64,
        to: i64,
    ) -> Result<crate::codec::CareReportMail, RpcError>;
    /// Send that one-off report. OUTSIDE the schedule: the period marker is
    /// left alone, so the next scheduled report covers what it always would.
    async fn care_report_send_range(
        &self,
        sel: HostingSelector,
        from: i64,
        to: i64,
    ) -> Result<crate::codec::CareReportMail, RpcError>;
    /// The acme-dns zone config plus the responder's runtime status.
    async fn acme_dns_config_get(&self) -> Result<hyperion_types::AcmeDnsConfig, RpcError>;
    /// Save the acme-dns config; see [`crate::codec::Request::AcmeDnsConfigSet`].
    async fn acme_dns_config_set(
        &self,
        zone: Option<String>,
        ns_host: String,
        public_ipv4: Option<String>,
        public_ipv6: Option<String>,
        enabled: bool,
    ) -> Result<hyperion_types::AcmeDnsConfig, RpcError>;
    /// The delegation label of `base`, minted on first use.
    async fn acme_dns_label_ensure(
        &self,
        base: Domain,
        hosting_id: Option<String>,
    ) -> Result<hyperion_types::AcmeDnsLabel, RpcError>;
    /// Every delegation label.
    async fn acme_dns_labels(&self) -> Result<Vec<hyperion_types::AcmeDnsLabel>, RpcError>;
    /// Record a CNAME check result for `base`.
    async fn acme_dns_label_mark(
        &self,
        base: Domain,
        ok: bool,
        error: Option<String>,
    ) -> Result<(), RpcError>;
    async fn acme_dns_label_delete(&self, base: Domain) -> Result<(), RpcError>;
    async fn acme_dns_labels_delete_for_hosting(&self, hosting_id: String) -> Result<(), RpcError>;
    /// Delete `domain`'s untracked backup files; `(files, bytes)` removed.
    async fn backup_untracked_delete(&self, domain: String) -> Result<(u64, i64), RpcError>;
    /// Publish TXT values under `label` (they expire after a day).
    async fn acme_dns_values_set(&self, label: String, values: Vec<String>)
        -> Result<(), RpcError>;
    async fn acme_dns_values_clear(&self, label: String) -> Result<(), RpcError>;
    /// A node's delegated renewal finished; audit it, alert on failure.
    async fn acme_dns_renew_report(
        &self,
        domain: String,
        node_id: String,
        ok: bool,
        detail: String,
        days_left: i64,
        has_hosting: bool,
    ) -> Result<(), RpcError>;
    /// The delegated zone stopped resolving; raise the admin alert.
    async fn acme_dns_zone_broken(&self, detail: String) -> Result<(), RpcError>;
    /// Flag (or clear) a cert as renewed over the delegated acme zone.
    async fn cert_set_delegated(&self, domain: Domain, delegated: bool) -> Result<(), RpcError>;

    /// Reset the WordPress admin password (wp user update --user_pass).
    /// Returns the new password (the caller usually shows it to the
    /// operator exactly once).
    async fn wp_reset_password(
        &self,
        sel: HostingSelector,
        wp_user: String,
        new_password: String,
    ) -> Result<(), RpcError>;

    /// Reset the hosting's DB password (ALTER USER on mariadb /
    /// ALTER ROLE on postgres) and rewrite the stored secret.
    /// Returns the new password.
    async fn db_reset_password(
        &self,
        sel: HostingSelector,
        new_password: String,
    ) -> Result<(), RpcError>;

    /// Relay one browser request to this hosting's phpMyAdmin, with the
    /// hosting's database credentials attached on this node.
    async fn pma_http(
        &self,
        sel: HostingSelector,
        req: hyperion_types::pma::PmaHttpRequest,
    ) -> Result<hyperion_types::pma::PmaHttpResponse, RpcError>;

    /// Set / generate the FTP password for the hosting's system user.
    /// Empty `new_password` → server generates one. Returns the
    /// password that was set (caller shows it once).
    async fn ftp_set_password(
        &self,
        sel: HostingSelector,
        new_password: String,
    ) -> Result<String, RpcError>;
    /// Disable FTP (passwd -d <user>).
    async fn ftp_disable(&self, sel: HostingSelector) -> Result<(), RpcError>;
    /// DKIM signing status for a hosting's domain.
    async fn dkim_status(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::DkimStatus, RpcError>;
    /// Enable DKIM signing for a hosting: generate the key (if absent) and
    /// add the domain to OpenDKIM's signing tables. Returns the record to
    /// publish so the operator can add it to DNS.
    async fn dkim_enable(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::DkimStatus, RpcError>;
    /// Disable DKIM signing for a hosting (removes it from the signing
    /// tables; key material is retained).
    async fn dkim_disable(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::DkimStatus, RpcError>;
    /// Verify the domain's published DKIM TXT record against our key.
    async fn hosting_repair_permissions(&self, sel: HostingSelector) -> Result<String, RpcError>;

    async fn dkim_verify(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::DkimStatus, RpcError>;
    /// Read current key-only SFTP status for a hosting.
    async fn sftp_status(
        &self,
        sel: HostingSelector,
    ) -> Result<hyperion_types::SftpStatus, RpcError>;
    /// Enable/disable key-only chrooted SFTP and replace the keys.
    async fn sftp_set(
        &self,
        sel: HostingSelector,
        enabled: bool,
        public_keys: Vec<String>,
    ) -> Result<hyperion_types::SftpStatus, RpcError>;
    /// List active IP bans, optionally scoped to a hosting.
    async fn ban_list(
        &self,
        hosting_id: Option<String>,
    ) -> Result<Vec<hyperion_types::IpBanWire>, RpcError>;
    /// Add an IP ban.
    async fn ban_add(
        &self,
        ip: String,
        hosting_id: Option<String>,
        reason: String,
        ttl_secs: i64,
        source: String,
    ) -> Result<(), RpcError>;
    /// Lift an IP ban.
    async fn ban_remove(&self, ip: String, sel: Option<HostingSelector>) -> Result<(), RpcError>;

    /// Restore a hosting from a previously-taken backup archive. The path
    /// must point at one of OUR archives (under /var/lib/hyperion/backups
    /// or an operator-uploaded copy in /var/lib/hyperion/backups/incoming).
    async fn backup_restore(
        &self,
        sel: HostingSelector,
        archive_path: String,
        mode: hyperion_types::BackupRestoreMode,
    ) -> Result<(), RpcError>;
    /// Stream one slice of a backup archive for download. Returns
    /// (base64 data, total size, filename, eof). `len == 0` ⇒ metadata
    /// only (empty data).
    async fn backup_fetch_chunk(
        &self,
        sel: HostingSelector,
        backup_id: i64,
        offset: u64,
        len: u32,
    ) -> Result<(String, u64, String, bool), RpcError>;
    /// Restore an archive into a new hosting at `new_domain`. Returns
    /// (hosting_id, domain) of the created hosting.
    async fn backup_restore_as_new(
        &self,
        sel: HostingSelector,
        archive_path: String,
        new_domain: String,
    ) -> Result<(String, String), RpcError>;

    // ── Bell-icon notification feed (in-app) ──────────────────────
    /// Recent N notifications + unread total for the given user.
    /// Web caller passes the session's user_id.
    async fn notifications_feed(
        &self,
        user_id: i64,
        limit: i64,
    ) -> Result<hyperion_types::NotificationFeed, RpcError>;
    /// Mark one notification as read for the given user.
    async fn notifications_mark_read(
        &self,
        user_id: i64,
        notification_id: i64,
    ) -> Result<(), RpcError>;
    /// Mark every unread notification for the user as read.
    /// Returns the count of rows marked.
    async fn notifications_mark_all_read(&self, user_id: i64) -> Result<i64, RpcError>;
    /// One archive page for the user, filtered server-side.
    async fn notifications_search(
        &self,
        user_id: i64,
        filter: hyperion_types::NotificationSearchFilter,
    ) -> Result<hyperion_types::NotificationSearchResult, RpcError>;
    /// One notification, `None` unless it belongs to `user_id`.
    async fn notifications_get(
        &self,
        user_id: i64,
        id: i64,
    ) -> Result<Option<hyperion_types::NotificationView>, RpcError>;
    /// Mark the unread rows matching `filter` read; returns how many.
    async fn notifications_mark_matching(
        &self,
        user_id: i64,
        filter: hyperion_types::NotificationSearchFilter,
    ) -> Result<i64, RpcError>;
    /// Alerts this (worker) node parked for the master, after `after_id`.
    async fn notifications_outbox(
        &self,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<hyperion_types::NotificationOutboxItem>, RpcError>;
    /// Highest outbox id already collected from `node_id`.
    async fn notifications_node_cursor(&self, node_id: String) -> Result<i64, RpcError>;
    /// Fan a node's collected alerts out to this box's admins.
    async fn notifications_ingest(
        &self,
        node_id: String,
        items: Vec<hyperion_types::NotificationOutboxItem>,
    ) -> Result<i64, RpcError>;
}
