//! Unix-socket RPC server.
//!
//! Listens on a path, dispatches each frame through an `Arc<dyn AgentApi>`.
//! One request/response per connection. The socket is set to mode 0660 on
//! bind; deployment is expected to place it in a group (e.g. `hyperion-admin`)
//! whose members are authorized callers.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![forbid(unsafe_code)]

use hyperion_rpc::codec::{read_frame, write_frame, Request, Response};
use hyperion_rpc::{AgentApi, RpcError};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, error, info, warn, Level};

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub struct Server {
    listener: UnixListener,
    api: Arc<dyn AgentApi>,
    socket_path: PathBuf,
}

impl Server {
    /// Bind a server. Removes any stale socket file at `path`. Sets
    /// permissions to 0660 (root + admin group access).
    pub async fn bind(path: &Path, api: Arc<dyn AgentApi>) -> Result<Self, ServerError> {
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(path)?;
        let perms = std::fs::Permissions::from_mode(0o660);
        std::fs::set_permissions(path, perms)?;
        Ok(Self {
            listener,
            api,
            socket_path: path.to_owned(),
        })
    }

    /// Run forever, accepting and handling connections concurrently.
    pub async fn run(self) -> Result<(), ServerError> {
        loop {
            let (stream, _addr) = self.listener.accept().await?;
            let api = self.api.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_conn(stream, api).await {
                    error!(error=%e, "conn handler failed");
                }
            });
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

async fn handle_conn(mut stream: UnixStream, api: Arc<dyn AgentApi>) -> std::io::Result<()> {
    let req: Request = read_frame(&mut stream).await?;
    // Log the method name ONLY — never `?req`, whose Debug would format params
    // that can carry plaintext secrets (passwords, tokens, S3 keys, webhooks,
    // incl. ones nested in request structs).
    debug!(method = <&'static str>::from(&req), "received request");
    let resp = dispatch(api, req).await;
    write_frame(&mut stream, &resp).await?;
    Ok(())
}

/// Public dispatcher. The Unix-socket handler uses it; the
/// remote-RPC HTTPS handler on the agent reuses it so behavior is
/// identical whether a request came in over the local socket or
/// over the master→node signed channel.
pub async fn dispatch(api: Arc<dyn AgentApi>, req: Request) -> Response {
    let method = <&'static str>::from(&req);
    let resp = dispatch_request(api, req).await;
    if let Response::Error(e) = &resp {
        log_rpc_error(method, e);
    }
    resp
}

/// How loud a failed RPC is on the node. Without this line the reason reached
/// only the caller, and the node's journal held no trace of what went wrong.
fn rpc_error_level(e: &RpcError) -> Level {
    match e {
        // Pollers ask after things that are gone, routinely.
        RpcError::NotFound { .. } => Level::DEBUG,
        // The node refusing a request, which is it doing its job.
        RpcError::Validation { .. }
        | RpcError::AlreadyExists { .. }
        | RpcError::Conflict { .. } => Level::INFO,
        RpcError::ProvisioningFailed { .. }
        | RpcError::SystemCommand { .. }
        | RpcError::Internal { .. } => Level::WARN,
    }
}

fn log_rpc_error(method: &'static str, e: &RpcError) {
    // The method name and the error only — never the params, see handle_conn.
    match rpc_error_level(e) {
        Level::DEBUG => debug!(method, error = %e, "request failed"),
        Level::INFO => info!(method, error = %e, "request failed"),
        _ => warn!(method, error = %e, "request failed"),
    }
}

async fn dispatch_request(api: Arc<dyn AgentApi>, req: Request) -> Response {
    match req {
        Request::AgentInfo => match api.agent_info().await {
            Ok(v) => Response::AgentInfo(v),
            Err(e) => Response::Error(e),
        },
        Request::AgentRepin => match api.agent_repin().await {
            Ok(cleared) => Response::AgentRepin { cleared },
            Err(e) => Response::Error(e),
        },
        Request::HostingCreate(r) => match api.hosting_create(r).await {
            Ok(v) => Response::HostingCreate(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingList => match api.hosting_list().await {
            Ok(v) => Response::HostingList(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingGet(s) => match api.hosting_get(s).await {
            Ok(v) => Response::HostingGet(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingDelete { sel, opts } => match api.hosting_delete(sel, opts).await {
            Ok(_) => Response::HostingDelete,
            Err(e) => Response::Error(e),
        },
        Request::HostingSetLimits { sel, limits } => {
            match api.hosting_set_limits(sel, limits).await {
                Ok(l) => Response::HostingSetLimits(l),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingGetLimits(sel) => match api.hosting_get_limits(sel).await {
            Ok(l) => Response::HostingGetLimits(l),
            Err(e) => Response::Error(e),
        },
        Request::HostingSuspend { sel, reason } => match api.hosting_suspend(sel, reason).await {
            Ok(_) => Response::HostingSuspend,
            Err(e) => Response::Error(e),
        },
        Request::HostingResume(sel) => match api.hosting_resume(sel).await {
            Ok(_) => Response::HostingResume,
            Err(e) => Response::Error(e),
        },
        Request::HostingSetPhpVersion { sel, version } => {
            match api.hosting_set_php_version(sel, version).await {
                Ok(v) => Response::HostingSetPhpVersion(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingSearchIndex => match api.hosting_search_index().await {
            Ok(v) => Response::HostingSearchIndex(v),
            Err(e) => Response::Error(e),
        },
        Request::TrashList => match api.trash_list().await {
            Ok(v) => Response::TrashList(v),
            Err(e) => Response::Error(e),
        },
        Request::TrashRestore(sel) => match api.trash_restore(sel).await {
            Ok(()) => Response::TrashRestore,
            Err(e) => Response::Error(e),
        },
        Request::TrashPurge(sel) => match api.trash_purge(sel).await {
            Ok(()) => Response::TrashPurge,
            Err(e) => Response::Error(e),
        },
        Request::HostingSetVhostOptions {
            sel,
            options,
            basic_auth_password,
        } => match api
            .hosting_set_vhost_options(sel, options, basic_auth_password)
            .await
        {
            Ok(v) => Response::HostingSetVhostOptions(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingSetProxyUpstream { sel, upstream_url } => {
            match api.hosting_set_proxy_upstream(sel, upstream_url).await {
                Ok(v) => Response::HostingSetProxyUpstream(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingSetAliases { sel, aliases } => {
            match api.hosting_set_aliases(sel, aliases).await {
                Ok(v) => Response::HostingSetAliases(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingSetWpDebug {
            sel,
            enabled,
            log,
            display,
        } => match api.hosting_set_wp_debug(sel, enabled, log, display).await {
            Ok(v) => Response::HostingSetWpDebug(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingSetRedis { sel, enabled } => {
            match api.hosting_set_redis(sel, enabled).await {
                Ok(v) => Response::HostingSetRedis(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::RegGuardView { sel } => match api.regguard_view(sel).await {
            Ok(v) => Response::RegGuardView(v),
            Err(e) => Response::Error(e),
        },
        Request::RegGuardSet { sel, enabled } => match api.regguard_set(sel, enabled).await {
            Ok(v) => Response::RegGuardSet(v),
            Err(e) => Response::Error(e),
        },
        Request::FormGuardView { sel } => match api.formguard_view(sel).await {
            Ok(v) => Response::FormGuardView(v),
            Err(e) => Response::Error(e),
        },
        Request::FormGuardSet { sel, enabled, math } => {
            match api.formguard_set(sel, enabled, math).await {
                Ok(v) => Response::FormGuardSet(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::WpLoginView { sel, admins } => match api.wp_login_view(sel, admins).await {
            Ok(v) => Response::WpLoginView(v),
            Err(e) => Response::Error(e),
        },
        Request::WpLoginLink {
            sel,
            user_id,
            actor,
        } => match api.wp_login_link(sel, user_id, actor).await {
            Ok(v) => Response::WpLoginLink(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingRotateRedisPassword { sel } => {
            match api.hosting_rotate_redis_password(sel).await {
                Ok(v) => Response::HostingRotateRedisPassword(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingRotateWpDebugLog { sel } => {
            match api.hosting_rotate_wp_debug_log(sel).await {
                Ok(()) => Response::HostingRotateWpDebugLog,
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingUsage { sel, limit } => match api.hosting_usage(sel, limit).await {
            Ok(v) => Response::HostingUsage(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingSetExpiry { sel, expiry } => {
            match api.hosting_set_expiry(sel, expiry).await {
                Ok(v) => Response::HostingSetExpiry(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingGetExpiry(sel) => match api.hosting_get_expiry(sel).await {
            Ok(v) => Response::HostingGetExpiry(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingClearExpiry(sel) => match api.hosting_clear_expiry(sel).await {
            Ok(_) => Response::HostingClearExpiry,
            Err(e) => Response::Error(e),
        },
        Request::HostingKvSet {
            hosting_id,
            key,
            value,
        } => match api.hosting_kv_set(hosting_id, key, value).await {
            Ok(_) => Response::HostingKvSet,
            Err(e) => Response::Error(e),
        },
        Request::HostingWafActivity { hosting_id } => {
            match api.hosting_waf_activity(hosting_id).await {
                Ok(v) => Response::HostingWafActivity(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::WafOverview { days } => match api.waf_overview(days).await {
            Ok(v) => Response::WafOverview(v),
            Err(e) => Response::Error(e),
        },
        Request::ModsecStatus => match api.modsec_status().await {
            Ok(v) => Response::ModsecStatus(v),
            Err(e) => Response::Error(e),
        },
        Request::ModsecInstall => match api.modsec_install().await {
            Ok(v) => Response::ModsecInstall(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingKvList { hosting_id } => match api.hosting_kv_list(hosting_id).await {
            Ok(v) => Response::HostingKvList(v),
            Err(e) => Response::Error(e),
        },
        Request::UpcomingExpiries { within_seconds } => {
            match api.upcoming_expiries(within_seconds).await {
                Ok(v) => Response::UpcomingExpiries(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::SchedulerTick => match api.scheduler_tick().await {
            Ok(n) => Response::SchedulerTick {
                actions_processed: n,
            },
            Err(e) => Response::Error(e),
        },
        Request::BackupNow {
            sel,
            s3_targets,
            progress_job_id,
        } => match api.backup_now(sel, s3_targets, progress_job_id).await {
            Ok(v) => Response::BackupNow(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupProgress { job_id } => match api.backup_progress(job_id).await {
            Ok(v) => Response::BackupProgress(v),
            Err(e) => Response::Error(e),
        },
        Request::NetHistory { limit } => match api.net_history(limit).await {
            Ok(v) => Response::NetHistory(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupList { sel, limit } => match api.backup_list(sel, limit).await {
            Ok(v) => Response::BackupList(v),
            Err(e) => Response::Error(e),
        },
        Request::InviteCreate { label, ttl_secs } => {
            match api.invite_create(label, ttl_secs).await {
                Ok(v) => Response::InviteCreate(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::InviteList => match api.invite_list().await {
            Ok(v) => Response::InviteList(v),
            Err(e) => Response::Error(e),
        },
        Request::InviteRevoke { token_hash } => match api.invite_revoke(token_hash).await {
            Ok(_) => Response::InviteRevoke,
            Err(e) => Response::Error(e),
        },
        Request::AuditList { limit } => match api.audit_list(limit).await {
            Ok(v) => Response::AuditList(v),
            Err(e) => Response::Error(e),
        },
        Request::AuditSearch { filter } => match api.audit_search(filter).await {
            Ok((rows, actions, total)) => Response::AuditSearch {
                rows,
                actions,
                total,
            },
            Err(e) => Response::Error(e),
        },
        Request::WebSessionInsert {
            sid,
            user_id,
            ip,
            user_agent,
        } => match api.web_session_insert(sid, user_id, ip, user_agent).await {
            Ok(()) => Response::WebSessionAck,
            Err(e) => Response::Error(e),
        },
        Request::WebSessionTouch { sid, user_id } => {
            match api.web_session_touch(sid, user_id).await {
                Ok(v) => Response::WebSessionTouch(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::WebSessionList { user_id } => match api.web_session_list(user_id).await {
            Ok(v) => Response::WebSessionList(v),
            Err(e) => Response::Error(e),
        },
        Request::WebSessionRevokeAll {
            user_id,
            revoked_by,
        } => match api.web_session_revoke_all(user_id, revoked_by).await {
            Ok(n) => Response::WebSessionRevokeAll(n),
            Err(e) => Response::Error(e),
        },
        Request::WebSessionRevoke { sid, revoked_by } => {
            match api.web_session_revoke(sid, revoked_by).await {
                Ok(_) => Response::WebSessionAck,
                Err(e) => Response::Error(e),
            }
        }
        Request::ApiKeyCreate {
            label,
            owner_user_id,
            caps,
            scope_all,
            expires_at,
            ip_allowlist,
            rate_limit_per_min,
        } => match api
            .api_key_create(
                label,
                owner_user_id,
                caps,
                scope_all,
                expires_at,
                ip_allowlist,
                rate_limit_per_min,
            )
            .await
        {
            Ok(v) => Response::ApiKeyCreated(v),
            Err(e) => Response::Error(e),
        },
        Request::ApiKeyList => match api.api_key_list().await {
            Ok(v) => Response::ApiKeyList(v),
            Err(e) => Response::Error(e),
        },
        Request::ApiKeyResolve { key_hash } => match api.api_key_resolve(key_hash).await {
            Ok(v) => Response::ApiKeyResolved(v),
            Err(e) => Response::Error(e),
        },
        Request::ApiKeyTouch { key_hash } => match api.api_key_touch(key_hash).await {
            Ok(()) => Response::ApiKeyAck,
            Err(e) => Response::Error(e),
        },
        Request::ApiKeyRevoke { id, revoked_by } => {
            match api.api_key_revoke(id, revoked_by).await {
                Ok(_) => Response::ApiKeyAck,
                Err(e) => Response::Error(e),
            }
        }
        Request::BackupTargetList => match api.backup_target_list().await {
            Ok(v) => Response::BackupTargetList(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupTargetUpsert {
            id,
            name,
            kind,
            endpoint,
            bucket,
            region,
            access_key_id,
            secret_key,
            age_recipient,
            retention_daily,
            retention_weekly,
            retention_monthly,
            enabled,
        } => match api
            .backup_target_upsert(
                id,
                name,
                kind,
                endpoint,
                bucket,
                region,
                access_key_id,
                secret_key,
                age_recipient,
                retention_daily,
                retention_weekly,
                retention_monthly,
                enabled,
            )
            .await
        {
            Ok(id) => Response::BackupTargetUpserted { id },
            Err(e) => Response::Error(e),
        },
        Request::BackupTargetDelete { id } => match api.backup_target_delete(id).await {
            Ok(()) => Response::BackupTargetDeleted,
            Err(e) => Response::Error(e),
        },
        Request::BackupRemoteProbe {} => match api.backup_remote_probe().await {
            Ok(v) => Response::BackupRemoteProbe(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupTargetProbe { id } => match api.backup_target_probe(id).await {
            Ok(v) => Response::BackupTargetProbe(v),
            Err(e) => Response::Error(e),
        },
        Request::QuotaGet { hosting } => match api.quota_get(hosting).await {
            Ok(v) => Response::QuotaGet(v),
            Err(e) => Response::Error(e),
        },
        Request::QuotaEnableKernel { hosting } => match api.quota_enable_kernel(hosting).await {
            Ok(v) => Response::QuotaEnableKernel(v),
            Err(e) => Response::Error(e),
        },
        Request::QuotaSet {
            hosting,
            disk_soft_kib,
            disk_hard_kib,
            mem_limit_mib,
            bw_soft_mib,
            bw_hard_mib,
            exceed_action,
        } => match api
            .quota_set(
                hosting,
                disk_soft_kib,
                disk_hard_kib,
                mem_limit_mib,
                bw_soft_mib,
                bw_hard_mib,
                exceed_action,
            )
            .await
        {
            Ok(v) => Response::QuotaApplied(v),
            Err(e) => Response::Error(e),
        },
        Request::AuditVerifyChain => match api.audit_verify_chain().await {
            Ok((ok, rows_checked, message)) => Response::AuditVerifyChain {
                ok,
                rows_checked,
                message,
            },
            Err(e) => Response::Error(e),
        },
        Request::CertIssue { domain } => match api.cert_issue(domain).await {
            Ok(v) => Response::CertIssue(v),
            Err(e) => Response::Error(e),
        },
        Request::CertRenewAll => match api.cert_renew_all().await {
            Ok(v) => Response::CertRenewAll(v),
            Err(e) => Response::Error(e),
        },
        Request::WpInstall { sel, req } => match api.wp_install(sel, req).await {
            Ok(v) => Response::WpInstall(v),
            Err(e) => Response::Error(e),
        },
        Request::WpStatus { sel } => match api.wp_status(sel).await {
            Ok(v) => Response::WpStatus(v),
            Err(e) => Response::Error(e),
        },
        Request::DnsCheck { domain } => match api.dns_check(domain).await {
            Ok(v) => Response::DnsCheck(v),
            Err(e) => Response::Error(e),
        },
        Request::DnsSpfCheck { domain } => match api.dns_spf_check(domain).await {
            Ok(v) => Response::DnsSpfCheck(v),
            Err(e) => Response::Error(e),
        },
        Request::WpFatalCheck { sel } => match api.wp_fatal_check(sel).await {
            Ok(v) => Response::WpFatalCheck(v),
            Err(e) => Response::Error(e),
        },
        Request::WpEmergencyDisable { sel, slug } => {
            match api.wp_emergency_disable(sel, slug).await {
                Ok(()) => Response::WpEmergencyDisable,
                Err(e) => Response::Error(e),
            }
        }
        Request::WpEmergencyRestore { sel, slug } => {
            match api.wp_emergency_restore(sel, slug).await {
                Ok(()) => Response::WpEmergencyRestore,
                Err(e) => Response::Error(e),
            }
        }
        Request::CertDelete { sel } => match api.cert_delete(sel).await {
            Ok(()) => Response::CertDelete,
            Err(e) => Response::Error(e),
        },
        Request::CertIssueAcme { sel, req } => match api.cert_issue_acme(sel, req).await {
            Ok(v) => Response::CertIssueAcme(v),
            Err(e) => Response::Error(e),
        },
        Request::CertDns01Begin { sel, staging } => {
            match api.cert_dns01_begin(sel, staging).await {
                Ok((completed, records)) => Response::CertDns01Begin { completed, records },
                Err(e) => Response::Error(e),
            }
        }
        Request::CertDns01Finish { sel } => match api.cert_dns01_finish(sel).await {
            Ok(v) => Response::CertDns01Finish(v),
            Err(e) => Response::Error(e),
        },
        Request::CertDns01FinishStrict { sel } => match api.cert_dns01_finish_strict(sel).await {
            Ok(v) => Response::CertDns01Finish(v),
            Err(e) => Response::Error(e),
        },
        Request::CertDns01BeginDomain {
            domain,
            email,
            staging,
        } => match api.cert_dns01_begin_domain(domain, email, staging).await {
            Ok((completed, records)) => Response::CertDns01BeginDomain { completed, records },
            Err(e) => Response::Error(e),
        },
        Request::CertDns01FinishDomain { domain } => {
            match api.cert_dns01_finish_domain(domain).await {
                Ok(v) => Response::CertDns01FinishDomain(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::CertDns01FinishDomainStrict { domain } => {
            match api.cert_dns01_finish_domain_strict(domain).await {
                Ok(v) => Response::CertDns01FinishDomain(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::CertUpload {
            sel,
            cert_pem,
            key_pem,
            ca_bundle_pem,
        } => match api
            .cert_upload(
                sel,
                cert_pem.into_inner(),
                key_pem.into_inner(),
                ca_bundle_pem.map(|p| p.into_inner()),
            )
            .await
        {
            Ok(v) => Response::CertUpload(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingStats { sel } => match api.hosting_stats(sel).await {
            Ok(v) => Response::HostingStats(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingStatsAll => match api.hosting_stats_all().await {
            Ok(v) => Response::HostingStatsAll(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingUsageRange { window_secs } => {
            match api.hosting_usage_range(window_secs).await {
                Ok(v) => Response::HostingUsageRange(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::NodeStats => match api.node_stats().await {
            Ok(v) => Response::NodeStats(v),
            Err(e) => Response::Error(e),
        },
        Request::NodeFpmPreflight => match api.node_fpm_preflight().await {
            Ok(v) => Response::NodeFpmPreflight(v),
            Err(e) => Response::Error(e),
        },
        Request::ClusterStats => match api.cluster_stats().await {
            Ok(v) => Response::ClusterStats(v),
            Err(e) => Response::Error(e),
        },
        Request::NodeMetricsHistory { limit } => match api.node_metrics_history(limit).await {
            Ok(v) => Response::NodeMetricsHistory(v),
            Err(e) => Response::Error(e),
        },
        Request::SetHostingAcmeEmail { sel, email } => {
            match api.set_hosting_acme_email(sel, email).await {
                Ok(()) => Response::SetHostingAcmeEmail,
                Err(e) => Response::Error(e),
            }
        }
        Request::ServicesHealth => match api.services_health().await {
            Ok(v) => Response::ServicesHealth(v),
            Err(e) => Response::Error(e),
        },
        Request::FirewallList => match api.firewall_list().await {
            Ok(v) => Response::FirewallList(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingAnnounceCreated { sel } => match api.hosting_announce_created(sel).await {
            Ok(v) => Response::HostingAnnounceCreated(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingPageCachePurge { sel } => match api.hosting_page_cache_purge(sel).await {
            Ok(n) => Response::HostingPageCachePurged(n),
            Err(e) => Response::Error(e),
        },
        Request::HostingPermAutohealSet { sel, enabled } => {
            match api.hosting_perm_autoheal_set(sel, enabled).await {
                Ok(v) => Response::HostingPermAutohealSet(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::FirewallEnableDefaultDrop {
            rollback_after_secs,
        } => match api.firewall_enable_default_drop(rollback_after_secs).await {
            Ok(message) => {
                let armed_seconds_left = api.firewall_arm_remaining().await.ok().flatten();
                Response::FirewallDefaultDrop {
                    message,
                    armed_seconds_left,
                }
            }
            Err(e) => Response::Error(e),
        },
        Request::FirewallConfirmDefaultDrop => match api.firewall_confirm_default_drop().await {
            Ok(message) => Response::FirewallDefaultDrop {
                message,
                armed_seconds_left: None,
            },
            Err(e) => Response::Error(e),
        },
        Request::FirewallDisableDefaultDrop => match api.firewall_disable_default_drop().await {
            Ok(message) => Response::FirewallDefaultDrop {
                message,
                armed_seconds_left: None,
            },
            Err(e) => Response::Error(e),
        },
        Request::FirewallArmStatus => match api.firewall_arm_remaining().await {
            Ok(armed_seconds_left) => Response::FirewallDefaultDrop {
                message: String::new(),
                armed_seconds_left,
            },
            Err(e) => Response::Error(e),
        },
        Request::FirewallApplyTemplate { template_id } => {
            match api.firewall_apply_template(template_id).await {
                Ok((applied, output, error)) => Response::FirewallTemplateApplied {
                    applied,
                    output,
                    error,
                },
                Err(e) => Response::Error(e),
            }
        }
        Request::FirewallRemoveTemplate { template_id } => {
            match api.firewall_remove_template(template_id).await {
                Ok((applied, output, error)) => Response::FirewallTemplateApplied {
                    applied,
                    output,
                    error,
                },
                Err(e) => Response::Error(e),
            }
        }
        Request::ServiceRestart { name } => match api.service_restart(name).await {
            Ok(()) => Response::ServiceRestart,
            Err(e) => Response::Error(e),
        },
        Request::ServiceControl { name, action } => match api.service_control(name, action).await {
            Ok(()) => Response::ServiceControl,
            Err(e) => Response::Error(e),
        },
        Request::ServiceJournal { name, lines } => match api.service_journal(name, lines).await {
            Ok(text) => Response::ServiceJournal { text },
            Err(e) => Response::Error(e),
        },
        Request::ServiceInstall { name } => match api.service_install(name).await {
            Ok(()) => Response::ServiceInstall,
            Err(e) => Response::Error(e),
        },
        Request::ServiceInstallStatus => match api.service_install_status().await {
            Ok(s) => Response::ServiceInstallStatus(s),
            Err(e) => Response::Error(e),
        },
        Request::PhpRuntimes => match api.php_runtimes().await {
            Ok(v) => Response::PhpRuntimes(v),
            Err(e) => Response::Error(e),
        },
        Request::PhpUninstall { branch } => match api.php_uninstall(branch).await {
            Ok(()) => Response::PhpUninstall,
            Err(e) => Response::Error(e),
        },
        Request::WpAssetUpload {
            kind,
            original_name,
            bytes_b64,
            uploaded_by,
        } => {
            use base64::Engine;
            match base64::engine::general_purpose::STANDARD.decode(bytes_b64.as_bytes()) {
                Ok(bytes) => match api
                    .wp_asset_upload(kind, original_name, bytes, uploaded_by)
                    .await
                {
                    Ok((id, deduped)) => Response::WpAssetUpload { id, deduped },
                    Err(e) => Response::Error(e),
                },
                Err(e) => Response::Error(hyperion_rpc::RpcError::Validation {
                    message: format!("bytes_b64 decode: {e}"),
                }),
            }
        }
        Request::WpAssetList => match api.wp_asset_list().await {
            Ok(v) => Response::WpAssetList(v),
            Err(e) => Response::Error(e),
        },
        Request::WpAssetDelete { id } => match api.wp_asset_delete(id).await {
            Ok(()) => Response::WpAssetDelete,
            Err(e) => Response::Error(e),
        },
        Request::WpInstallFromAsset {
            sel,
            asset_id,
            activate,
        } => match api.wp_install_from_asset(sel, asset_id, activate).await {
            Ok((kind, original_name)) => Response::WpInstallFromAsset {
                kind,
                original_name,
            },
            Err(e) => Response::Error(e),
        },
        Request::WpAssetReplace {
            id,
            original_name,
            bytes_b64,
            uploaded_by,
        } => {
            use base64::Engine;
            match base64::engine::general_purpose::STANDARD.decode(bytes_b64.as_bytes()) {
                Ok(bytes) => match api
                    .wp_asset_replace(id, original_name, bytes, uploaded_by)
                    .await
                {
                    Ok(()) => Response::WpAssetReplace,
                    Err(e) => Response::Error(e),
                },
                Err(e) => Response::Error(hyperion_rpc::RpcError::Validation {
                    message: format!("bytes_b64 decode: {e}"),
                }),
            }
        }
        Request::WpAssetRead { id } => match api.wp_asset_read(id).await {
            Ok((a, bytes)) => {
                use base64::Engine;
                Response::WpAssetRead {
                    id: a.id,
                    kind: a.kind,
                    original_name: a.original_name,
                    sha256: a.sha256,
                    uploaded_at: a.uploaded_at,
                    uploaded_by: a.uploaded_by,
                    bytes_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
                }
            }
            Err(e) => Response::Error(e),
        },
        Request::WpAssetMirror {
            id,
            kind,
            original_name,
            sha256,
            uploaded_at,
            uploaded_by,
            bytes_b64,
        } => {
            use base64::Engine;
            match base64::engine::general_purpose::STANDARD.decode(bytes_b64.as_bytes()) {
                Ok(bytes) => {
                    let asset = hyperion_types::WpAssetSummary {
                        id,
                        kind,
                        original_name,
                        size_bytes: bytes.len() as i64,
                        sha256,
                        uploaded_at,
                        uploaded_by,
                        profile_refs: 0,
                        install_count: 0,
                    };
                    match api.wp_asset_mirror(asset, bytes).await {
                        Ok(()) => Response::WpAssetMirror,
                        Err(e) => Response::Error(e),
                    }
                }
                Err(e) => Response::Error(hyperion_rpc::RpcError::Validation {
                    message: format!("bytes_b64 decode: {e}"),
                }),
            }
        }
        Request::WpAssetReinstallAll {
            asset_id,
            force_activate,
        } => match api.wp_asset_reinstall_all(asset_id, force_activate).await {
            Ok((installed_ok, installed_failed, failure_tail)) => Response::WpAssetReinstallAll {
                installed_ok,
                installed_failed,
                failure_tail,
            },
            Err(e) => Response::Error(e),
        },
        Request::WpThemeList { hosting } => match api.wp_theme_list(hosting).await {
            Ok(t) => Response::WpThemeList(t),
            Err(e) => Response::Error(e),
        },
        Request::WpThemeAction { sel, slug, action } => {
            match api.wp_theme_action(sel, slug, action).await {
                Ok(r) => Response::WpThemeAction(r),
                Err(e) => Response::Error(e),
            }
        }
        Request::WpVulnScan { hosting } => match api.wp_vuln_scan(hosting).await {
            Ok(r) => Response::WpVulnScan(r),
            Err(e) => Response::Error(e),
        },
        Request::VulnFindingsList => match api.vuln_findings_list().await {
            Ok(v) => Response::VulnFindingsList(v),
            Err(e) => Response::Error(e),
        },
        Request::WpIntegrityScan { hosting } => match api.wp_integrity_scan(hosting).await {
            Ok(r) => Response::WpIntegrityScan(r),
            Err(e) => Response::Error(e),
        },
        Request::WpIntegrityStored { hosting } => match api.wp_integrity_stored(hosting).await {
            Ok(r) => Response::WpIntegrityScan(r),
            Err(e) => Response::Error(e),
        },
        Request::WpIntegrityScanRequest { hosting } => {
            match api.wp_integrity_scan_request(hosting).await {
                Ok(r) => Response::WpIntegrityScan(r),
                Err(e) => Response::Error(e),
            }
        }
        Request::ScanFileQuarantine {
            hosting,
            rel,
            sha256,
            actor,
        } => match api.scan_file_quarantine(hosting, rel, sha256, actor).await {
            Ok(r) => Response::WpIntegrityScan(r),
            Err(e) => Response::Error(e),
        },
        Request::ScanFileRestore { hosting, id, actor } => {
            match api.scan_file_restore(hosting, id, actor).await {
                Ok(r) => Response::WpIntegrityScan(r),
                Err(e) => Response::Error(e),
            }
        }
        Request::ScanFileTrust {
            hosting,
            rel,
            sha256,
            actor,
        } => match api.scan_file_trust(hosting, rel, sha256, actor).await {
            Ok(r) => Response::WpIntegrityScan(r),
            Err(e) => Response::Error(e),
        },
        Request::ScanTrustAllReview { hosting, actor } => {
            match api.scan_trust_all_review(hosting, actor).await {
                Ok(r) => Response::WpIntegrityScan(r),
                Err(e) => Response::Error(e),
            }
        }
        Request::ScanVendorForget {
            hosting,
            theme,
            slug,
            version,
            actor,
        } => match api
            .scan_vendor_forget(hosting, theme, slug, version, actor)
            .await
        {
            Ok(r) => Response::WpIntegrityScan(r),
            Err(e) => Response::Error(e),
        },
        Request::ContentScanStored { hosting } => match api.content_scan_stored(hosting).await {
            Ok(r) => Response::ContentScan(r),
            Err(e) => Response::Error(e),
        },
        Request::ContentTrust {
            hosting,
            kind,
            key,
            actor,
        } => match api.content_trust(hosting, kind, key, actor).await {
            Ok(r) => Response::ContentScan(Some(r)),
            Err(e) => Response::Error(e),
        },
        Request::ContentTrustAllReview { hosting, actor } => {
            match api.content_trust_all_review(hosting, actor).await {
                Ok(r) => Response::ContentScan(Some(r)),
                Err(e) => Response::Error(e),
            }
        }
        Request::ScanQuarantineList { hosting } => match api.scan_quarantine_list(hosting).await {
            Ok(r) => Response::ScanQuarantineList(r),
            Err(e) => Response::Error(e),
        },
        Request::ScanComponentReinstall {
            hosting,
            slug,
            theme,
        } => match api.scan_component_reinstall(hosting, slug, theme).await {
            Ok(r) => Response::WpPluginAction(r),
            Err(e) => Response::Error(e),
        },
        Request::AntivirusOverview => match api.antivirus_overview().await {
            Ok(v) => Response::AntivirusOverview(v),
            Err(e) => Response::Error(e),
        },
        Request::AntivirusRunNow => match api.antivirus_run_now().await {
            Ok(queued) => Response::AntivirusRunNow { queued },
            Err(e) => Response::Error(e),
        },
        Request::IntegrityFindingsList => match api.integrity_findings_list().await {
            Ok(v) => Response::IntegrityFindingsList(v),
            Err(e) => Response::Error(e),
        },
        Request::WpStagingCreate {
            sel,
            staging_domain,
        } => match api.wp_staging_create(sel, staging_domain).await {
            Ok(staging_domain) => Response::WpStagingCreate { staging_domain },
            Err(e) => Response::Error(e),
        },
        Request::WpStagingPush {
            sel,
            staging_domain,
        } => match api.wp_staging_push(sel, staging_domain).await {
            Ok(_) => Response::WpStagingPush,
            Err(e) => Response::Error(e),
        },
        Request::NodeUpdateRun {
            do_apt,
            do_hyperion,
            safe,
        } => match api.node_update_run(do_apt, do_hyperion, safe).await {
            Ok(started_at) => Response::NodeUpdateRun { started_at },
            Err(e) => Response::Error(e),
        },
        Request::NodeUpdateStatus => match api.node_update_status().await {
            Ok(s) => Response::NodeUpdateStatus(s),
            Err(e) => Response::Error(e),
        },
        Request::SetupStackStart {
            components,
            ftp_port,
        } => match api.setup_stack_start(components, ftp_port).await {
            Ok(started_at) => Response::SetupStackStart { started_at },
            Err(e) => Response::Error(e),
        },
        Request::SetupStackStatus => match api.setup_stack_status().await {
            Ok(s) => Response::SetupStackStatus(s),
            Err(e) => Response::Error(e),
        },
        Request::SetupSystemApply {
            hostname,
            timezone,
            contact_email,
        } => match api
            .setup_system_apply(hostname, timezone, contact_email)
            .await
        {
            Ok(restarting) => Response::SetupSystemApply { restarting },
            Err(e) => Response::Error(e),
        },
        Request::OsUpdatesStatus => match api.os_updates_status().await {
            Ok(s) => Response::OsUpdates(s),
            Err(e) => Response::Error(e),
        },
        Request::OsUpdatesCheck { refresh } => match api.os_updates_check(refresh).await {
            Ok(s) => Response::OsUpdates(s),
            Err(e) => Response::Error(e),
        },
        Request::AgentConfigUpdate { section, fields } => {
            match api.agent_config_update(section, fields.into_inner()).await {
                Ok(()) => Response::AgentConfigUpdate,
                Err(e) => Response::Error(e),
            }
        }
        Request::EmailLogoSet { png_or_jpeg } => match api.email_logo_set(png_or_jpeg).await {
            Ok(()) => Response::EmailLogoSet,
            Err(e) => Response::Error(e),
        },
        Request::GeoipSetCreds {
            account_id,
            license_key,
        } => match api
            .geoip_set_creds(account_id, license_key.into_inner())
            .await
        {
            Ok(n) => Response::GeoipSetCreds(n),
            Err(e) => Response::Error(e),
        },
        Request::GeoipCredsAccount => match api.geoip_creds_account().await {
            Ok(v) => Response::GeoipCredsAccount(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingCountryTraffic { sel, hours } => {
            match api.hosting_country_traffic(sel, hours).await {
                Ok(v) => Response::HostingCountryTraffic(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::GeoipRefresh => match api.geoip_refresh().await {
            Ok(n) => Response::GeoipRefresh(n),
            Err(e) => Response::Error(e),
        },
        Request::GeoipStatus => match api.geoip_status().await {
            Ok((installed, updated_at)) => Response::GeoipStatus {
                installed,
                updated_at,
            },
            Err(e) => Response::Error(e),
        },
        Request::EmailLogoGet => match api.email_logo_get().await {
            Ok(v) => Response::EmailLogoGet(v),
            Err(e) => Response::Error(e),
        },
        Request::EmailConfigSet { fields } => match api.email_config_set(fields.into_inner()).await
        {
            Ok(()) => Response::EmailConfigSet,
            Err(e) => Response::Error(e),
        },
        Request::NodeConfigRead => match api.node_config_read().await {
            Ok(s) => Response::NodeConfigRead(s),
            Err(e) => Response::Error(e),
        },
        Request::NodeConfigSet { section, fields } => {
            match api.node_config_set(section, fields.into_inner()).await {
                Ok(()) => Response::NodeConfigSet,
                Err(e) => Response::Error(e),
            }
        }
        Request::ClusterConfigRevision => match api.cluster_config_revision().await {
            Ok(r) => Response::ClusterConfigRevision(r),
            Err(e) => Response::Error(e),
        },
        Request::ClusterConfigApply {
            revision,
            sections,
            s3_targets,
        } => {
            let sections = sections
                .into_iter()
                .map(|(s, f)| (s, f.into_inner()))
                .collect();
            match api
                .cluster_config_apply(revision, sections, s3_targets)
                .await
            {
                Ok((restart_scheduled, ignored)) => Response::ClusterConfigApply {
                    restart_scheduled,
                    ignored,
                },
                Err(e) => Response::Error(e),
            }
        }
        Request::UpdateCheck { force_refresh } => match api.update_check(force_refresh).await {
            Ok(v) => Response::UpdateCheck(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingExport { hosting } => match api.hosting_export(hosting).await {
            Ok(v) => Response::HostingExport(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingMigrationFetchBundleFile {
            bundle_id,
            filename,
            offset,
            len,
        } => {
            match api
                .hosting_migration_fetch_bundle_file(bundle_id, filename, offset, len)
                .await
            {
                Ok((bytes_b64, total_size, eof)) => Response::HostingMigrationFetchBundleFile {
                    bytes_b64,
                    total_size,
                    eof,
                },
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingImport { manifest_path } => match api.hosting_import(manifest_path).await {
            Ok(v) => Response::HostingImport(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingImportPanelPlan { req } => match api.hosting_import_panel_plan(req).await {
            Ok(v) => Response::HostingImportPanelPlan(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingImportPanel { req } => match api.hosting_import_panel(req).await {
            Ok(v) => Response::HostingImportPanel(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingImportFromUrl {
            base_url,
            token,
            override_domain,
            override_aliases,
            master_minted,
        } => {
            match api
                .hosting_import_from_url(
                    base_url,
                    token,
                    override_domain,
                    override_aliases,
                    master_minted,
                )
                .await
            {
                Ok(v) => Response::HostingImportFromUrl(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingImportLocalBundle {
            bundle_id,
            override_domain,
            override_aliases,
        } => match api
            .hosting_import_local_bundle(bundle_id, override_domain, override_aliases)
            .await
        {
            Ok(v) => Response::HostingImportLocalBundle(v),
            Err(e) => Response::Error(e),
        },
        Request::EmailLogList { hosting_id, limit } => {
            match api.email_log_list(hosting_id, limit).await {
                Ok(v) => Response::EmailLogList(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::SiteEmailLogList { system_user, limit } => {
            match api.site_email_log_list(system_user, limit).await {
                Ok(v) => Response::SiteEmailLogList(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::FtpAccountsList => match api.ftp_accounts_list().await {
            Ok(v) => Response::FtpAccountsList(v),
            Err(e) => Response::Error(e),
        },
        Request::FtpVerifyLogin { user, password } => {
            match api.ftp_verify_login(user, password).await {
                Ok(accepted) => Response::FtpVerifyLogin { accepted },
                Err(e) => Response::Error(e),
            }
        }
        Request::EmailSmtpAutodetect => match api.email_smtp_autodetect().await {
            Ok(v) => Response::EmailSmtpAutodetect(v),
            Err(e) => Response::Error(e),
        },
        Request::MtaDiagnostics => match api.mta_diagnostics().await {
            Ok(v) => Response::MtaDiagnostics(v),
            Err(e) => Response::Error(e),
        },
        Request::MtaReconfigure => match api.mta_reconfigure().await {
            Ok(mode) => Response::MtaReconfigure { mode },
            Err(e) => Response::Error(e),
        },
        Request::MtaTestSend { to } => match api.mta_test_send(to).await {
            Ok((exit_code, output)) => Response::MtaTestSend { exit_code, output },
            Err(e) => Response::Error(e),
        },
        Request::MtaQueueFlush => match api.mta_queue_flush().await {
            Ok((attempted, output)) => Response::MtaQueueFlush { attempted, output },
            Err(e) => Response::Error(e),
        },
        Request::MtaQueueClear => match api.mta_queue_clear().await {
            Ok((cleared, output)) => Response::MtaQueueClear { cleared, output },
            Err(e) => Response::Error(e),
        },
        Request::PanelProvision {
            hostname,
            skip_dns_check,
        } => match api.panel_provision(hostname, skip_dns_check).await {
            Ok((status, message, panel_url)) => Response::PanelProvision {
                status,
                message,
                panel_url,
            },
            Err(e) => Response::Error(e),
        },
        Request::PanelCertStatus => match api.panel_cert_status().await {
            Ok(v) => Response::PanelCertStatus(v),
            Err(e) => Response::Error(e),
        },
        Request::RemountUsrRw => match api.remount_usr_rw().await {
            Ok((success, message)) => Response::RemountUsrRw { success, message },
            Err(e) => Response::Error(e),
        },
        Request::FsDiagnoseAndFix { dry_run } => match api.fs_diagnose_and_fix(dry_run).await {
            Ok(d) => Response::FsDiagnoseAndFix(d),
            Err(e) => Response::Error(e),
        },
        Request::JobGet { id } => match api.job_get(id).await {
            Ok(v) => Response::JobGet(v),
            Err(e) => Response::Error(e),
        },
        Request::JobList { kind, state, limit } => match api.job_list(kind, state, limit).await {
            Ok(v) => Response::JobList(v),
            Err(e) => Response::Error(e),
        },
        Request::JobStart {
            kind,
            target,
            payload_json,
            actor_label,
            actor_uid,
        } => match api
            .job_start(kind, target, payload_json, actor_label, actor_uid)
            .await
        {
            Ok(job_id) => Response::JobStarted { job_id },
            Err(e) => Response::Error(e),
        },
        Request::JobProgress {
            id,
            step_label,
            progress_pct,
            log_append,
        } => match api
            .job_progress(id, step_label, progress_pct, log_append)
            .await
        {
            Ok(()) => Response::JobAck,
            Err(e) => Response::Error(e),
        },
        Request::JobFinish { id, ok, error } => match api.job_finish(id, ok, error).await {
            Ok(()) => Response::JobAck,
            Err(e) => Response::Error(e),
        },
        Request::JobSubsteps { id, substeps_json } => {
            match api.job_substeps(id, substeps_json).await {
                Ok(()) => Response::JobAck,
                Err(e) => Response::Error(e),
            }
        }
        Request::WpPluginList { hosting } => match api.wp_plugin_list(hosting).await {
            Ok(v) => Response::WpPluginList(v),
            Err(e) => Response::Error(e),
        },
        Request::WpPluginAction {
            hosting,
            slug,
            action,
        } => match api.wp_plugin_action(hosting, slug, action).await {
            Ok(v) => Response::WpPluginAction(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupDelete { sel, backup_id } => match api.backup_delete(sel, backup_id).await {
            Ok(()) => Response::BackupDelete,
            Err(e) => Response::Error(e),
        },
        Request::AgentConfigView => match api.agent_config_view().await {
            Ok(v) => Response::AgentConfigView(v),
            Err(e) => Response::Error(e),
        },
        Request::EmailSendTest { to } => match api.email_send_test(to).await {
            Ok(code) => Response::EmailSendTest { smtp_code: code },
            Err(e) => Response::Error(e),
        },
        Request::SlackSendTest => match api.slack_send_test().await {
            Ok(()) => Response::SlackSendTest,
            Err(e) => Response::Error(e),
        },
        Request::WebLogin {
            username,
            password,
            client_ip,
        } => match api.web_login(username, password, client_ip).await {
            Ok(v) => Response::WebLogin(v),
            Err(e) => Response::Error(e),
        },
        Request::WebVerify2fa { user_id, code } => match api.web_verify_2fa(user_id, code).await {
            Ok(v) => Response::WebVerify2fa(v),
            Err(e) => Response::Error(e),
        },
        Request::WebUserList => match api.web_user_list().await {
            Ok(v) => Response::WebUserList(v),
            Err(e) => Response::Error(e),
        },
        Request::WebUserGet { id } => match api.web_user_get(id).await {
            Ok(v) => Response::WebUserGet(v),
            Err(e) => Response::Error(e),
        },
        Request::WebUserCreate {
            username,
            email,
            password,
            role,
        } => match api.web_user_create(username, email, password, role).await {
            Ok(id) => Response::WebUserCreate { id },
            Err(e) => Response::Error(e),
        },
        Request::WebUserSetPassword {
            user_id,
            new_password,
            current_password,
        } => match api
            .web_user_set_password(user_id, new_password, current_password)
            .await
        {
            Ok(()) => Response::WebUserSetPassword,
            Err(e) => Response::Error(e),
        },
        Request::WebUserSetRole { user_id, role } => {
            match api.web_user_set_role(user_id, role).await {
                Ok(()) => Response::WebUserSetRole,
                Err(e) => Response::Error(e),
            }
        }
        Request::RoleList => match api.role_list().await {
            Ok(v) => Response::RoleList(v),
            Err(e) => Response::Error(e),
        },
        Request::ImportToken(op) => match api.import_token(op).await {
            Ok(r) => Response::ImportToken(r),
            Err(e) => Response::Error(e),
        },
        Request::RoleCreate {
            name,
            capabilities,
            scope_all,
        } => match api.role_create(name, capabilities, scope_all).await {
            Ok(id) => Response::RoleCreate { id },
            Err(e) => Response::Error(e),
        },
        Request::RoleUpdate {
            id,
            name,
            capabilities,
            scope_all,
        } => match api.role_update(id, name, capabilities, scope_all).await {
            Ok(()) => Response::RoleUpdate,
            Err(e) => Response::Error(e),
        },
        Request::RoleDelete { id } => match api.role_delete(id).await {
            Ok(()) => Response::RoleDelete,
            Err(e) => Response::Error(e),
        },
        Request::WebUserSetCustomRole {
            user_id,
            custom_role_id,
        } => match api.web_user_set_custom_role(user_id, custom_role_id).await {
            Ok(()) => Response::WebUserSetCustomRole,
            Err(e) => Response::Error(e),
        },
        Request::WebUserEffectiveRole { user_id } => {
            match api.web_user_effective_role(user_id).await {
                Ok(v) => Response::WebUserEffectiveRole(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::WebUserSetLocked {
            user_id,
            locked,
            reason,
        } => match api.web_user_set_locked(user_id, locked, reason).await {
            Ok(()) => Response::WebUserSetLocked,
            Err(e) => Response::Error(e),
        },
        Request::WebUserDelete { user_id } => match api.web_user_delete(user_id).await {
            Ok(()) => Response::WebUserDelete,
            Err(e) => Response::Error(e),
        },
        Request::Web2faEnrollStart { user_id } => match api.web_2fa_enroll_start(user_id).await {
            Ok(v) => Response::Web2faEnrollStart(v),
            Err(e) => Response::Error(e),
        },
        Request::Web2faConfirmEnroll { user_id, code } => {
            match api.web_2fa_confirm_enroll(user_id, code).await {
                Ok(ok) => Response::Web2faConfirmEnroll { ok },
                Err(e) => Response::Error(e),
            }
        }
        Request::Web2faDisable {
            user_id,
            current_password,
        } => match api.web_2fa_disable(user_id, current_password).await {
            Ok(()) => Response::Web2faDisable,
            Err(e) => Response::Error(e),
        },
        Request::WebGrantHostingAccess {
            user_id,
            hosting_id,
            level,
            granted_by,
        } => {
            match api
                .web_grant_hosting_access(user_id, hosting_id, level, granted_by)
                .await
            {
                Ok(()) => Response::WebGrantHostingAccess,
                Err(e) => Response::Error(e),
            }
        }
        Request::WebRevokeHostingAccess {
            user_id,
            hosting_id,
        } => match api.web_revoke_hosting_access(user_id, hosting_id).await {
            Ok(()) => Response::WebRevokeHostingAccess,
            Err(e) => Response::Error(e),
        },
        Request::WebListHostingAccess { hosting_id } => {
            match api.web_list_hosting_access(hosting_id).await {
                Ok(v) => Response::WebListHostingAccess(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingFileList { sel, rel_path } => {
            match api.hosting_file_list(sel, rel_path).await {
                Ok((rel_path, entries)) => Response::HostingFileList { rel_path, entries },
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingFileRead { sel, rel_path } => {
            match api.hosting_file_read(sel, rel_path).await {
                Ok(v) => Response::HostingFileRead(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingFileDownload { sel, rel_path } => {
            match api.hosting_file_download(sel, rel_path).await {
                Ok((rel_path, bytes_b64, mime)) => Response::HostingFileDownload {
                    rel_path,
                    bytes_b64,
                    mime,
                },
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingFileWrite {
            sel,
            rel_path,
            bytes_b64,
            expect_version,
            create_only,
        } => match api
            .hosting_file_write(sel, rel_path, bytes_b64, expect_version, create_only)
            .await
        {
            Ok(()) => Response::HostingFileWrite,
            Err(e) => Response::Error(e),
        },
        Request::HostingFileDelete {
            sel,
            rel_path,
            recursive,
        } => match api.hosting_file_delete(sel, rel_path, recursive).await {
            Ok(()) => Response::HostingFileDelete,
            Err(e) => Response::Error(e),
        },
        Request::HostingFileMkdir { sel, rel_path } => {
            match api.hosting_file_mkdir(sel, rel_path).await {
                Ok(()) => Response::HostingFileMkdir,
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingFileRename { sel, from, to } => {
            match api.hosting_file_rename(sel, from, to).await {
                Ok(()) => Response::HostingFileRename,
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingFileCopy { sel, from, to } => {
            match api.hosting_file_copy(sel, from, to).await {
                Ok((copied, skipped)) => Response::HostingFileCopy { copied, skipped },
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingFileZip { sel, paths } => match api.hosting_file_zip(sel, paths).await {
            Ok(bytes_b64) => Response::HostingFileZip { bytes_b64 },
            Err(e) => Response::Error(e),
        },
        Request::HostingFileUnpack {
            sel,
            rel_path,
            overwrite,
        } => match api.hosting_file_unpack(sel, rel_path, overwrite).await {
            Ok((files, dirs, skipped)) => Response::HostingFileUnpack {
                files,
                dirs,
                skipped,
            },
            Err(e) => Response::Error(e),
        },
        Request::HostingFileChmod {
            sel,
            rel_path,
            mode,
            dir_mode,
            recursive,
        } => match api
            .hosting_file_chmod(sel, rel_path, mode, dir_mode, recursive)
            .await
        {
            Ok((changed, skipped)) => Response::HostingFileChmod { changed, skipped },
            Err(e) => Response::Error(e),
        },
        Request::MonitorOverview => match api.monitor_overview().await {
            Ok(items) => Response::MonitorOverview(items),
            Err(e) => Response::Error(e),
        },
        Request::DockerModuleStatus => match api.docker_module_status().await {
            Ok(st) => Response::DockerModule(st),
            Err(e) => Response::Error(e),
        },
        Request::DockerClusterInstall => match api.docker_cluster_install().await {
            Ok(st) => Response::DockerModule(st),
            Err(e) => Response::Error(e),
        },
        Request::DockerClusterRemove => match api.docker_cluster_remove().await {
            Ok(st) => Response::DockerModule(st),
            Err(e) => Response::Error(e),
        },
        Request::DockerNodeInstall => match api.docker_node_install().await {
            Ok(st) => Response::DockerModule(st),
            Err(e) => Response::Error(e),
        },
        Request::DockerNodeRemove => match api.docker_node_remove().await {
            Ok(st) => Response::DockerModule(st),
            Err(e) => Response::Error(e),
        },
        Request::DockerNodeRegister { node_id, installed } => {
            match api.docker_node_register(node_id, installed).await {
                Ok(()) => Response::DockerNodeRegistered,
                Err(e) => Response::Error(e),
            }
        }
        Request::DockerNodeList => match api.docker_node_list().await {
            Ok(l) => Response::DockerNodeList(l),
            Err(e) => Response::Error(e),
        },
        Request::DockerNodeSilent { node_id, silent } => {
            match api.docker_node_silent(node_id, silent).await {
                Ok(changed) => Response::DockerNodeSilent { changed },
                Err(e) => Response::Error(e),
            }
        }
        Request::UrlMonitorList => match api.url_monitor_list().await {
            Ok(l) => Response::UrlMonitorList(l),
            Err(e) => Response::Error(e),
        },
        Request::UrlMonitorSet(input) => match api.url_monitor_set(input).await {
            Ok(id) => Response::UrlMonitorSet { id },
            Err(e) => Response::Error(e),
        },
        Request::UrlMonitorDelete { id, actor } => match api.url_monitor_delete(id, actor).await {
            Ok(()) => Response::UrlMonitorDeleted,
            Err(e) => Response::Error(e),
        },
        Request::UrlMonitorTick => match api.url_monitor_tick().await {
            Ok(events) => Response::UrlMonitorTick(events),
            Err(e) => Response::Error(e),
        },
        Request::UrlMonitorAlert { id, context } => {
            match api.url_monitor_alert(id, context).await {
                Ok(()) => Response::UrlMonitorAlerted,
                Err(e) => Response::Error(e),
            }
        }
        Request::DockerOverview => match api.docker_overview().await {
            Ok(st) => Response::DockerOverview(st),
            Err(e) => Response::Error(e),
        },
        Request::DockerForgetProject { project } => {
            match api.docker_forget_project(project).await {
                Ok(()) => Response::DockerProjectForgotten,
                Err(e) => Response::Error(e),
            }
        }
        Request::DockerLogs(req) => match api.docker_logs(req).await {
            Ok(chunk) => Response::DockerLogs(chunk),
            Err(e) => Response::Error(e),
        },
        Request::AvatarFilename { user_id } => match api.avatar_filename(user_id).await {
            Ok(f) => Response::AvatarFilename(f),
            Err(e) => Response::Error(e),
        },
        Request::AvatarSet { user_id, filename } => match api.avatar_set(user_id, filename).await {
            Ok(()) => Response::AvatarSet,
            Err(e) => Response::Error(e),
        },
        Request::EmailChangeRequest {
            user_id,
            new_email,
            current_password,
        } => {
            match api
                .email_change_request(user_id, new_email, current_password)
                .await
            {
                Ok(masked_to) => Response::EmailChangeRequest { masked_to },
                Err(e) => Response::Error(e),
            }
        }
        Request::EmailChangeConfirm { user_id, code } => {
            match api.email_change_confirm(user_id, code).await {
                Ok(()) => Response::EmailChangeConfirm,
                Err(e) => Response::Error(e),
            }
        }
        Request::EmailChangeCancel { user_id } => match api.email_change_cancel(user_id).await {
            Ok(()) => Response::EmailChangeCancel,
            Err(e) => Response::Error(e),
        },
        Request::MonitorGet { sel } => match api.monitor_get(sel).await {
            Ok((config, history)) => Response::MonitorGet { config, history },
            Err(e) => Response::Error(e),
        },
        Request::MonitorSet {
            sel,
            enabled,
            url_path,
            interval_secs,
            alert_after_fails,
            alert_email,
            alert_slack_webhook,
            clear_slack_webhook,
            alert_webhook_url,
        } => match api
            .monitor_set(
                sel,
                enabled,
                url_path,
                interval_secs,
                alert_after_fails,
                alert_email,
                alert_slack_webhook,
                clear_slack_webhook,
                alert_webhook_url,
            )
            .await
        {
            Ok(()) => Response::MonitorSet,
            Err(e) => Response::Error(e),
        },
        Request::MonitorProbeNow { sel } => match api.monitor_probe_now(sel).await {
            Ok(s) => Response::MonitorProbeNow(s),
            Err(e) => Response::Error(e),
        },
        Request::MonitorTick => match api.monitor_tick().await {
            Ok(n) => Response::MonitorTick { sampled: n },
            Err(e) => Response::Error(e),
        },
        Request::StatsTick => match api.stats_tick().await {
            Ok(n) => Response::StatsTick {
                hostings_sampled: n,
            },
            Err(e) => Response::Error(e),
        },
        Request::BackupRestore {
            sel,
            archive_path,
            mode,
        } => match api.backup_restore(sel, archive_path, mode).await {
            Ok(_) => Response::BackupRestore,
            Err(e) => Response::Error(e),
        },
        Request::BackupFetchChunk {
            sel,
            backup_id,
            offset,
            len,
        } => match api.backup_fetch_chunk(sel, backup_id, offset, len).await {
            Ok((data_b64, total_size, filename, eof)) => Response::BackupFetchChunk {
                data_b64,
                total_size,
                filename,
                eof,
            },
            Err(e) => Response::Error(e),
        },
        Request::BackupRestoreAsNew {
            sel,
            archive_path,
            new_domain,
        } => {
            match api
                .backup_restore_as_new(sel, archive_path, new_domain)
                .await
            {
                Ok((hosting_id, domain)) => Response::BackupRestoreAsNew { hosting_id, domain },
                Err(e) => Response::Error(e),
            }
        }
        Request::NotificationsFeed { user_id, limit } => {
            match api.notifications_feed(user_id, limit).await {
                Ok(f) => Response::NotificationsFeed(f),
                Err(e) => Response::Error(e),
            }
        }
        Request::NotificationsMarkRead {
            user_id,
            notification_id,
        } => match api.notifications_mark_read(user_id, notification_id).await {
            Ok(()) => Response::NotificationsMarkRead,
            Err(e) => Response::Error(e),
        },
        Request::NotificationsMarkAllRead { user_id } => {
            match api.notifications_mark_all_read(user_id).await {
                Ok(n) => Response::NotificationsMarkAllRead { marked: n },
                Err(e) => Response::Error(e),
            }
        }
        Request::NotificationsSearch { user_id, filter } => {
            match api.notifications_search(user_id, filter).await {
                Ok(r) => Response::NotificationsSearch(r),
                Err(e) => Response::Error(e),
            }
        }
        Request::NotificationsGet { user_id, id } => match api.notifications_get(user_id, id).await
        {
            Ok(r) => Response::NotificationsGet(r),
            Err(e) => Response::Error(e),
        },
        Request::NotificationsMarkMatching { user_id, filter } => {
            match api.notifications_mark_matching(user_id, filter).await {
                Ok(n) => Response::NotificationsMarkAllRead { marked: n },
                Err(e) => Response::Error(e),
            }
        }
        Request::NotificationsOutbox { after_id, limit } => {
            match api.notifications_outbox(after_id, limit).await {
                Ok(r) => Response::NotificationsOutbox(r),
                Err(e) => Response::Error(e),
            }
        }
        Request::NotificationsNodeCursor { node_id } => {
            match api.notifications_node_cursor(node_id).await {
                Ok(n) => Response::NotificationsNodeCursor(n),
                Err(e) => Response::Error(e),
            }
        }
        Request::NotificationsIngest { node_id, items } => {
            match api.notifications_ingest(node_id, items).await {
                Ok(n) => Response::NotificationsIngest { written: n },
                Err(e) => Response::Error(e),
            }
        }
        Request::HostingLogs {
            sel,
            log_kind,
            lines,
        } => match api.hosting_logs(sel, log_kind, lines).await {
            Ok(s) => Response::HostingLogs(s),
            Err(e) => Response::Error(e),
        },
        Request::CronList { sel } => match api.cron_list(sel).await {
            Ok(s) => Response::CronList(s),
            Err(e) => Response::Error(e),
        },
        Request::CronReplace { sel, body } => match api.cron_replace(sel, body).await {
            Ok(_) => Response::CronReplace,
            Err(e) => Response::Error(e),
        },
        Request::EnrollConsume {
            token,
            caller_ip,
            node_id,
            label,
            agent_version,
            public_ip,
            prior_node_id,
            prior_secret,
            resp_pubkey,
            endpoint,
        } => match api
            .enroll_consume(
                token,
                caller_ip,
                node_id,
                label,
                agent_version,
                public_ip,
                prior_node_id,
                prior_secret,
                resp_pubkey,
                endpoint,
            )
            .await
        {
            Ok((node_id, secret, master_rpc_pubkey)) => Response::EnrollConsume {
                node_id,
                secret,
                master_rpc_pubkey,
            },
            Err(e) => Response::Error(e),
        },
        Request::NodeHeartbeat {
            node_id,
            secret,
            agent_version,
            tls_spki_pin,
            resp_pubkey,
            endpoint,
        } => match api
            .node_heartbeat(
                node_id,
                secret,
                agent_version,
                tls_spki_pin,
                resp_pubkey,
                endpoint,
            )
            .await
        {
            Ok(master_rpc_pubkey) => Response::NodeHeartbeat { master_rpc_pubkey },
            Err(e) => Response::Error(e),
        },
        Request::NodesList => match api.nodes_list().await {
            Ok(v) => Response::NodesList(v),
            Err(e) => Response::Error(e),
        },
        Request::CertOverview => match api.cert_overview().await {
            Ok(v) => Response::CertOverview(v),
            Err(e) => Response::Error(e),
        },
        Request::NodeSetLabel { node_id, label } => {
            match api.node_set_label(node_id, label).await {
                Ok(()) => Response::NodeLabelUpdated,
                Err(e) => Response::Error(e),
            }
        }
        Request::NodeSetDrain {
            node_id,
            drain,
            reason,
        } => {
            // actor_uid is captured at the RPC boundary via the
            // master_rpc envelope's signing identity; for local
            // panel calls we pass 0 and the audit row will show
            // "system" — operator identity is captured separately
            // in the web layer's audit append.
            match api.node_set_drain(node_id, drain, reason, 0).await {
                Ok(()) => Response::NodeDrainUpdated,
                Err(e) => Response::Error(e),
            }
        }
        Request::NodeRemove { node_id, force } => match api.node_remove(node_id, force, 0).await {
            Ok((removed, hostings_blocking)) => Response::NodeRemoved {
                removed,
                hostings_blocking,
            },
            Err(e) => Response::Error(e),
        },
        // actor_uid 0 for the same reason as NodeSetDrain above — the
        // panel records the operator identity in its own audit append.
        Request::NodeResetCrypto { node_id } => match api.node_reset_crypto(node_id, 0).await {
            Ok(cleared) => Response::NodeCryptoReset { cleared },
            Err(e) => Response::Error(e),
        },
        Request::NodeReassignHostings {
            from_node_id,
            to_node_id,
        } => match api.node_reassign_hostings(from_node_id, to_node_id).await {
            Ok(moved) => Response::NodeHostingsReassigned { moved },
            Err(e) => Response::Error(e),
        },
        Request::WpResetPassword {
            sel,
            wp_user,
            new_password,
        } => match api.wp_reset_password(sel, wp_user, new_password).await {
            Ok(_) => Response::WpResetPassword,
            Err(e) => Response::Error(e),
        },
        Request::DbResetPassword { sel, new_password } => {
            match api.db_reset_password(sel, new_password).await {
                Ok(_) => Response::DbResetPassword,
                Err(e) => Response::Error(e),
            }
        }
        Request::PmaHttp { sel, req } => match api.pma_http(sel, req).await {
            Ok(r) => Response::PmaHttp(r),
            Err(e) => Response::Error(e),
        },
        Request::FtpSetPassword { sel, new_password } => {
            match api.ftp_set_password(sel, new_password).await {
                Ok(password) => Response::FtpSetPassword { password },
                Err(e) => Response::Error(e),
            }
        }
        Request::FtpDisable { sel } => match api.ftp_disable(sel).await {
            Ok(_) => Response::FtpDisable,
            Err(e) => Response::Error(e),
        },
        Request::FtpAccountList { sel } => match api.ftp_account_list(sel).await {
            Ok(v) => Response::FtpAccountList(v),
            Err(e) => Response::Error(e),
        },
        Request::FtpAccountCreate {
            sel,
            login,
            subdir,
            label,
            actor,
        } => match api
            .ftp_account_create(sel, login, subdir, label, actor)
            .await
        {
            Ok((l, p)) => Response::FtpAccountCreate(l, p),
            Err(e) => Response::Error(e),
        },
        Request::FtpAccountReset { sel, id } => match api.ftp_account_reset(sel, id).await {
            Ok((l, p)) => Response::FtpAccountReset(l, p),
            Err(e) => Response::Error(e),
        },
        Request::FtpAccountDelete { sel, id } => match api.ftp_account_delete(sel, id).await {
            Ok(m) => Response::FtpAccountDelete(m),
            Err(e) => Response::Error(e),
        },
        Request::SiteCheckRun { sel } => match api.site_check_run(sel).await {
            Ok(v) => Response::SiteCheck(v),
            Err(e) => Response::Error(e),
        },
        Request::PerformanceView { sel } => match api.performance_view(sel).await {
            Ok(v) => Response::PerformanceView(v),
            Err(e) => Response::Error(e),
        },
        Request::CwvMeasure { sel } => match api.cwv_measure(sel).await {
            Ok(v) => Response::CwvResult(v),
            Err(e) => Response::Error(e),
        },
        Request::GitSyncView { sel } => match api.git_sync_view(sel).await {
            Ok(v) => Response::GitSyncView(v),
            Err(e) => Response::Error(e),
        },
        Request::GitSyncConfigSet { sel, config, pat } => {
            match api.git_sync_config_set(sel, config, pat).await {
                Ok(()) => Response::GitSyncAck,
                Err(e) => Response::Error(e),
            }
        }
        Request::GitSyncGenerateKey { sel } => match api.git_sync_generate_key(sel).await {
            Ok(k) => Response::GitSyncPubkey(k),
            Err(e) => Response::Error(e),
        },
        Request::GitSyncNow {
            sel,
            trigger,
            actor,
        } => match api.git_sync_now(sel, trigger, actor).await {
            Ok(v) => Response::GitSyncLast(v),
            Err(e) => Response::Error(e),
        },
        Request::GitSyncCheck { sel } => match api.git_sync_check(sel).await {
            Ok(v) => Response::GitSyncCheck(v),
            Err(e) => Response::Error(e),
        },
        Request::GitSyncDisconnect { sel } => match api.git_sync_disconnect(sel).await {
            Ok(()) => Response::GitSyncAck,
            Err(e) => Response::Error(e),
        },
        Request::SiteCheckLast { sel } => match api.site_check_last(sel).await {
            Ok(v) => Response::SiteCheckLast(v),
            Err(e) => Response::Error(e),
        },
        Request::SnapshotList { sel } => match api.snapshot_list(sel).await {
            Ok(v) => Response::SnapshotList(v),
            Err(e) => Response::Error(e),
        },
        Request::SnapshotOverview { sel } => match api.snapshot_overview(sel).await {
            Ok(v) => Response::SnapshotOverview(v),
            Err(e) => Response::Error(e),
        },
        Request::SnapshotDelete {
            sel,
            snapshots,
            all,
        } => match api.snapshot_delete(sel, snapshots, all).await {
            Ok(v) => Response::SnapshotDeleted(v),
            Err(e) => Response::Error(e),
        },
        Request::SnapshotNow { sel } => match api.snapshot_now(sel).await {
            Ok(v) => Response::SnapshotNow(v),
            Err(e) => Response::Error(e),
        },
        Request::SnapshotDiff { sel, from, to } => match api.snapshot_diff(sel, from, to).await {
            Ok(v) => Response::SnapshotDiff(v),
            Err(e) => Response::Error(e),
        },
        Request::SnapshotRestore {
            sel,
            snapshot,
            mode,
        } => match api.snapshot_restore(sel, snapshot, mode).await {
            Ok(v) => Response::SnapshotRestore(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupOffsiteList { sel } => match api.backup_offsite_list(sel).await {
            Ok(v) => Response::BackupOffsiteList(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupOffsiteBackfill {
            limit,
            drop_local,
            s3_targets,
        } => match api
            .backup_offsite_backfill(limit, drop_local, s3_targets)
            .await
        {
            Ok(v) => Response::BackupOffsiteBackfill(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupOffsitePushDrop {
            sel,
            backup_ids,
            s3_targets,
            drop_local,
        } => match api
            .backup_offsite_push_drop(sel, backup_ids, s3_targets, drop_local)
            .await
        {
            Ok(v) => Response::BackupOffsitePushDrop(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupOffsiteRestore {
            sel,
            filename,
            mode,
        } => match api.backup_offsite_restore(sel, filename, mode).await {
            Ok(v) => Response::BackupOffsiteRestore(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupOffsiteDelete {
            sel,
            backup_id,
            filename,
        } => match api.backup_offsite_delete(sel, backup_id, filename).await {
            Ok(v) => Response::BackupOffsiteDelete(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupOrphanCensus {} => match api.backup_orphan_census().await {
            Ok(v) => Response::BackupOrphanCensus(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupOrphanList {} => match api.backup_orphan_list().await {
            Ok(v) => Response::BackupOrphanList(v),
            Err(e) => Response::Error(e),
        },
        Request::BackupOrphanDelete {
            target,
            folder,
            file,
            actor_uid,
            actor_label,
        } => match api
            .backup_orphan_delete(target, folder, file, actor_uid, actor_label)
            .await
        {
            Ok(v) => Response::BackupOrphanDelete(v),
            Err(e) => Response::Error(e),
        },
        Request::WpRegistrationGet { sel } => match api.wp_registration_get(sel).await {
            Ok(v) => Response::WpRegistration(v),
            Err(e) => Response::Error(e),
        },
        Request::WpRegistrationSet { sel, open } => {
            match api.wp_registration_set(sel, open).await {
                Ok(v) => Response::WpRegistration(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::WpMailSelfCheck { sel } => match api.wp_mail_self_check(sel).await {
            Ok(r) => Response::WpMailSelfCheck(r),
            Err(e) => Response::Error(e),
        },
        Request::WpMailRepair {
            sel,
            heal_transport,
        } => match api.wp_mail_repair(sel, heal_transport).await {
            Ok(r) => Response::WpMailRepair(r),
            Err(e) => Response::Error(e),
        },
        Request::WpMailAutofixSet { sel, enabled } => {
            match api.wp_mail_autofix_set(sel, enabled).await {
                Ok(v) => Response::WpMailAutofixSet(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::WpMailOverrideSet { sel, mode } => {
            match api.wp_mail_override_set(sel, mode).await {
                Ok(r) => Response::WpMailOverrideSet(r),
                Err(e) => Response::Error(e),
            }
        }
        Request::FtpSelfCheck { sel } => match api.ftp_self_check(sel).await {
            Ok(r) => Response::FtpSelfCheck(r),
            Err(e) => Response::Error(e),
        },
        Request::FtpRepairSite { sel } => match api.ftp_repair_site(sel).await {
            Ok(m) => Response::FtpRepairSite(m),
            Err(e) => Response::Error(e),
        },
        Request::FtpRepairNodeConfig => match api.ftp_repair_node_config().await {
            Ok(m) => Response::FtpRepairNodeConfig(m),
            Err(e) => Response::Error(e),
        },
        Request::FtpSetFtps {
            enabled,
            require_tls,
        } => match api.ftp_set_ftps(enabled, require_tls).await {
            Ok(m) => Response::FtpSetFtps(m),
            Err(e) => Response::Error(e),
        },
        Request::WpPermCheck { sel } => match api.wp_perm_check(sel).await {
            Ok(r) => Response::WpPermCheck(r),
            Err(e) => Response::Error(e),
        },
        Request::WpPermRepair { sel, scope } => match api.wp_perm_repair(sel, scope).await {
            Ok(m) => Response::WpPermRepair(m),
            Err(e) => Response::Error(e),
        },
        Request::WpCoreRepair { sel } => match api.wp_core_repair(sel).await {
            Ok(m) => Response::WpCoreRepair(m),
            Err(e) => Response::Error(e),
        },
        Request::WpCoreUpdate { sel, version } => match api.wp_core_update(sel, version).await {
            Ok(m) => Response::WpCoreUpdate(m),
            Err(e) => Response::Error(e),
        },
        Request::WpDropinSet { sel, enabled } => match api.wp_dropin_set(sel, enabled).await {
            Ok(m) => Response::WpDropinSet(m),
            Err(e) => Response::Error(e),
        },
        Request::WpReinstall {
            sel,
            req,
            confirm_domain,
        } => match api.wp_reinstall(sel, req, confirm_domain).await {
            Ok(m) => Response::WpReinstall(m),
            Err(e) => Response::Error(e),
        },
        Request::DkimStatus { sel } => match api.dkim_status(sel).await {
            Ok(s) => Response::DkimStatus(s),
            Err(e) => Response::Error(e),
        },
        Request::DkimEnable { sel } => match api.dkim_enable(sel).await {
            Ok(s) => Response::DkimEnable(s),
            Err(e) => Response::Error(e),
        },
        Request::DkimDisable { sel } => match api.dkim_disable(sel).await {
            Ok(s) => Response::DkimDisable(s),
            Err(e) => Response::Error(e),
        },
        Request::HostingRepairPermissions { sel } => {
            match api.hosting_repair_permissions(sel).await {
                Ok(msg) => Response::HostingRepairPermissions(msg),
                Err(e) => Response::Error(e),
            }
        }
        Request::DkimVerify { sel } => match api.dkim_verify(sel).await {
            Ok(s) => Response::DkimVerify(s),
            Err(e) => Response::Error(e),
        },
        Request::SftpStatus { sel } => match api.sftp_status(sel).await {
            Ok(s) => Response::SftpStatus(s),
            Err(e) => Response::Error(e),
        },
        Request::SftpSet {
            sel,
            enabled,
            public_keys,
        } => match api.sftp_set(sel, enabled, public_keys).await {
            Ok(s) => Response::SftpSet(s),
            Err(e) => Response::Error(e),
        },
        Request::BanList { hosting_id } => match api.ban_list(hosting_id).await {
            Ok(v) => Response::BanList(v),
            Err(e) => Response::Error(e),
        },
        Request::BanAdd {
            ip,
            hosting_id,
            reason,
            ttl_secs,
            source,
        } => match api.ban_add(ip, hosting_id, reason, ttl_secs, source).await {
            Ok(_) => Response::BanAdd,
            Err(e) => Response::Error(e),
        },
        Request::BanRemove { ip, sel } => match api.ban_remove(ip, sel).await {
            Ok(_) => Response::BanRemove,
            Err(e) => Response::Error(e),
        },
        Request::DashboardAlerts => match api.dashboard_alerts().await {
            Ok(v) => Response::DashboardAlerts(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileList => match api.profile_list().await {
            Ok(v) => Response::ProfileList(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileGet { id } => match api.profile_get(id).await {
            Ok(v) => Response::ProfileGet(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileCreate(input) => match api.profile_create(input).await {
            Ok(v) => Response::ProfileCreate(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileUpdate { id, input } => match api.profile_update(id, input).await {
            Ok(v) => Response::ProfileUpdate(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileDelete { id } => match api.profile_delete(id).await {
            Ok(_) => Response::ProfileDelete,
            Err(e) => Response::Error(e),
        },
        Request::ProfileUsage { id } => match api.profile_usage(id).await {
            Ok(v) => Response::ProfileUsage(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileUsageCounts => match api.profile_usage_counts().await {
            Ok(v) => Response::ProfileUsageCounts(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileApply {
            sel,
            profile_id,
            skip_wp_items,
            profile,
        } => match api
            .profile_apply(sel, profile_id, skip_wp_items, profile)
            .await
        {
            Ok(v) => Response::ProfileApply(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileGetApply { sel } => match api.profile_get_apply(sel).await {
            Ok(v) => Response::ProfileGetApply(v),
            Err(e) => Response::Error(e),
        },
        Request::HostingPriceSet {
            sel,
            price_minor,
            price_currency,
            price_interval,
            pinned,
        } => match api
            .hosting_price_set(sel, price_minor, price_currency, price_interval, pinned)
            .await
        {
            Ok(v) => Response::HostingPriceSet(v),
            Err(e) => Response::Error(e),
        },
        Request::ProfileWpItemInstall {
            sel,
            item_kind,
            line,
        } => match api.profile_wp_item_install(sel, item_kind, line).await {
            Ok((label, activated)) => Response::ProfileWpItemInstalled { label, activated },
            Err(e) => Response::Error(e),
        },
        Request::PackageList => match api.package_list().await {
            Ok(v) => Response::PackageList(v),
            Err(e) => Response::Error(e),
        },
        Request::PackageGet { id } => match api.package_get(id).await {
            Ok(v) => Response::PackageGet(v),
            Err(e) => Response::Error(e),
        },
        Request::PackageCreate(input) => match api.package_create(input).await {
            Ok(v) => Response::PackageCreate(v),
            Err(e) => Response::Error(e),
        },
        Request::PackageUpdate { id, input } => match api.package_update(id, input).await {
            Ok(v) => Response::PackageUpdate(v),
            Err(e) => Response::Error(e),
        },
        Request::PackageDelete { id } => match api.package_delete(id).await {
            Ok(_) => Response::PackageDelete,
            Err(e) => Response::Error(e),
        },
        Request::PackageRelist {
            package_id,
            letters_lang,
            check_items,
            report_omit,
        } => match api
            .package_relist(package_id, letters_lang, check_items, report_omit)
            .await
        {
            Ok((relanguaged, relisted)) => Response::PackageRelist {
                relanguaged,
                relisted,
            },
            Err(e) => Response::Error(e),
        },
        Request::PackageReprice {
            package_id,
            price_minor,
            price_currency,
            price_interval,
        } => match api
            .package_reprice(package_id, price_minor, price_currency, price_interval)
            .await
        {
            Ok(repriced) => Response::PackageReprice { repriced },
            Err(e) => Response::Error(e),
        },
        Request::BillingOverview => match api.billing_overview().await {
            Ok(v) => Response::BillingOverview(v),
            Err(e) => Response::Error(e),
        },
        Request::CalendarEntries { op, actor } => match api.calendar_entries(op, actor).await {
            Ok(v) => Response::CalendarEntries(v),
            Err(e) => Response::Error(e),
        },
        Request::CareOverview { period } => match api.care_overview(period).await {
            Ok(v) => Response::CareOverview(v),
            Err(e) => Response::Error(e),
        },
        Request::PackageActivations { sel, history } => {
            match api.package_activations(sel, history).await {
                Ok(v) => Response::PackageActivations(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::PackageActivate {
            sel,
            package_id,
            package,
            valid_from,
            custom_price,
        } => match api
            .package_activate(sel, package_id, package, valid_from, custom_price)
            .await
        {
            Ok(v) => Response::PackageActivate(v),
            Err(e) => Response::Error(e),
        },
        Request::PackageSetValidFrom {
            sel,
            activation_id,
            valid_from,
        } => match api
            .package_set_valid_from(sel, activation_id, valid_from)
            .await
        {
            Ok(v) => Response::PackageSetValidFrom(v),
            Err(e) => Response::Error(e),
        },
        Request::PackageSetPrice {
            sel,
            activation_id,
            custom,
            plan_price,
        } => match api
            .package_set_price(sel, activation_id, custom, plan_price)
            .await
        {
            Ok(v) => Response::PackageSetPrice(v),
            Err(e) => Response::Error(e),
        },
        Request::PackageCancel { sel, activation_id } => {
            match api.package_cancel(sel, activation_id).await {
                Ok(v) => Response::PackageCancel(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::PackageEnforceTick => match api.package_enforce_tick().await {
            Ok(corrected) => Response::PackageEnforceTick { corrected },
            Err(e) => Response::Error(e),
        },
        Request::CareReportPreview { sel } => match api.care_report_preview(sel).await {
            Ok(v) => Response::CareReportPreview(v),
            Err(e) => Response::Error(e),
        },
        Request::CareReportSend { sel } => match api.care_report_send(sel).await {
            Ok(v) => Response::CareReportSend(v),
            Err(e) => Response::Error(e),
        },
        Request::CareReportPreviewRange { sel, from, to } => {
            match api.care_report_preview_range(sel, from, to).await {
                Ok(v) => Response::CareReportPreviewRange(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::CareReportSendRange { sel, from, to } => {
            match api.care_report_send_range(sel, from, to).await {
                Ok(v) => Response::CareReportSendRange(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::AcmeDnsConfigGet => match api.acme_dns_config_get().await {
            Ok(v) => Response::AcmeDnsConfig(v),
            Err(e) => Response::Error(e),
        },
        Request::AcmeDnsConfigSet {
            zone,
            ns_host,
            public_ipv4,
            public_ipv6,
            enabled,
        } => match api
            .acme_dns_config_set(zone, ns_host, public_ipv4, public_ipv6, enabled)
            .await
        {
            Ok(v) => Response::AcmeDnsConfig(v),
            Err(e) => Response::Error(e),
        },
        Request::AcmeDnsLabelEnsure { base, hosting_id } => {
            match api.acme_dns_label_ensure(base, hosting_id).await {
                Ok(v) => Response::AcmeDnsLabel(v),
                Err(e) => Response::Error(e),
            }
        }
        Request::AcmeDnsLabels => match api.acme_dns_labels().await {
            Ok(v) => Response::AcmeDnsLabels(v),
            Err(e) => Response::Error(e),
        },
        Request::AcmeDnsLabelMark { base, ok, error } => {
            match api.acme_dns_label_mark(base, ok, error).await {
                Ok(()) => Response::AcmeDnsLabelMark,
                Err(e) => Response::Error(e),
            }
        }
        Request::AcmeDnsLabelDelete { base } => match api.acme_dns_label_delete(base).await {
            Ok(()) => Response::AcmeDnsLabelDelete,
            Err(e) => Response::Error(e),
        },
        Request::AcmeDnsLabelsDeleteForHosting { hosting_id } => {
            match api.acme_dns_labels_delete_for_hosting(hosting_id).await {
                Ok(()) => Response::AcmeDnsLabelsDeleteForHosting,
                Err(e) => Response::Error(e),
            }
        }
        Request::BackupUntrackedDelete { domain } => {
            match api.backup_untracked_delete(domain).await {
                Ok((files, bytes)) => Response::BackupUntrackedDelete { files, bytes },
                Err(e) => Response::Error(e),
            }
        }
        Request::AcmeDnsValuesSet { label, values } => {
            match api.acme_dns_values_set(label, values).await {
                Ok(()) => Response::AcmeDnsValuesSet,
                Err(e) => Response::Error(e),
            }
        }
        Request::AcmeDnsValuesClear { label } => match api.acme_dns_values_clear(label).await {
            Ok(()) => Response::AcmeDnsValuesClear,
            Err(e) => Response::Error(e),
        },
        Request::AcmeDnsRenewReport {
            domain,
            node_id,
            ok,
            detail,
            days_left,
            has_hosting,
        } => match api
            .acme_dns_renew_report(domain, node_id, ok, detail, days_left, has_hosting)
            .await
        {
            Ok(()) => Response::AcmeDnsRenewReport,
            Err(e) => Response::Error(e),
        },
        Request::AcmeDnsZoneBroken { detail } => match api.acme_dns_zone_broken(detail).await {
            Ok(()) => Response::AcmeDnsZoneBroken,
            Err(e) => Response::Error(e),
        },
        Request::CertSetDelegated { domain, delegated } => {
            match api.cert_set_delegated(domain, delegated).await {
                Ok(()) => Response::CertSetDelegated,
                Err(e) => Response::Error(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use hyperion_rpc::wire::{
        AgentInfo, DeleteOpts, HostingCreateReq, HostingCreated, HostingSelector,
    };
    use hyperion_rpc::AuditEntryWire;
    use hyperion_types::{
        BackupRunWire, CertInfo, CertIssueRequest, CertRenewResult, ClusterStats, DashboardAlert,
        DnsCheckResult, ExpiringHosting, HostingDetail, HostingExpiry, HostingLimits,
        HostingProfile, HostingStats, HostingSummary, HostingUsageBucket, NodeInviteMint,
        NodeInviteSummary, NodeStats, NodeSummary, ProfileApply, ProfileInput, SuspendReason,
        WpInstallRequest, WpInstallStatus,
    };
    use hyperion_validate::Domain;

    struct EchoApi;

    #[async_trait]
    impl AgentApi for EchoApi {
        async fn agent_info(&self) -> Result<AgentInfo, RpcError> {
            Ok(AgentInfo {
                hostname: "test".into(),
                version: "0".into(),
                schema_version: 1,
                hostings_count: 0,
                node_id: None,
                master_url: None,
                enrolled_at: None,
                public_ipv4: None,
            })
        }
        async fn agent_repin(&self) -> Result<Option<String>, RpcError> {
            Ok(None)
        }
        async fn hosting_import_panel_plan(
            &self,
            _: hyperion_import::ImportPanelReq,
        ) -> Result<hyperion_import::ImportPlan, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn hosting_import_panel(
            &self,
            _: hyperion_import::ImportPanelReq,
        ) -> Result<hyperion_import::ImportPanelResult, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn hosting_create(&self, _: HostingCreateReq) -> Result<HostingCreated, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn hosting_list(&self) -> Result<Vec<HostingSummary>, RpcError> {
            Ok(vec![])
        }
        async fn hosting_get(&self, _: HostingSelector) -> Result<HostingDetail, RpcError> {
            Err(RpcError::NotFound {
                kind: "hosting".into(),
                id: "x".into(),
            })
        }
        async fn hosting_delete(&self, _: HostingSelector, _: DeleteOpts) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_set_limits(
            &self,
            _: HostingSelector,
            l: HostingLimits,
        ) -> Result<HostingLimits, RpcError> {
            Ok(l)
        }
        async fn hosting_get_limits(&self, _: HostingSelector) -> Result<HostingLimits, RpcError> {
            Ok(HostingLimits::defaults())
        }
        async fn hosting_suspend(
            &self,
            _: HostingSelector,
            _: SuspendReason,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_resume(&self, _: HostingSelector) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_set_php_version(
            &self,
            _: HostingSelector,
            v: hyperion_types::PhpVersion,
        ) -> Result<hyperion_types::PhpVersion, RpcError> {
            Ok(v)
        }
        async fn hosting_search_index(
            &self,
        ) -> Result<Vec<hyperion_types::HostingSearchTerm>, RpcError> {
            Ok(vec![])
        }
        async fn trash_list(&self) -> Result<Vec<hyperion_types::TrashEntry>, RpcError> {
            Ok(vec![])
        }
        async fn trash_restore(&self, _: HostingSelector) -> Result<(), RpcError> {
            Ok(())
        }
        async fn trash_purge(&self, _: HostingSelector) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_set_vhost_options(
            &self,
            _: HostingSelector,
            options: hyperion_types::VhostOptions,
            _: Option<String>,
        ) -> Result<hyperion_types::VhostOptions, RpcError> {
            Ok(options)
        }
        async fn hosting_set_proxy_upstream(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<hyperion_types::HostingDetail, RpcError> {
            Err(RpcError::NotFound {
                kind: "hosting".into(),
                id: "x".into(),
            })
        }
        async fn hosting_set_aliases(
            &self,
            _: HostingSelector,
            _: Vec<hyperion_validate::Domain>,
        ) -> Result<hyperion_types::HostingDetail, RpcError> {
            Err(RpcError::NotFound {
                kind: "hosting".into(),
                id: "x".into(),
            })
        }
        async fn hosting_set_wp_debug(
            &self,
            _: HostingSelector,
            _: bool,
            _: bool,
            _: bool,
        ) -> Result<hyperion_types::WpExtras, RpcError> {
            Ok(hyperion_types::WpExtras::default())
        }
        async fn hosting_set_redis(
            &self,
            _: HostingSelector,
            _: bool,
        ) -> Result<hyperion_types::WpExtras, RpcError> {
            Ok(hyperion_types::WpExtras::default())
        }
        async fn regguard_view(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::regguard::RegGuardView, RpcError> {
            Ok(hyperion_types::regguard::RegGuardView::default())
        }
        async fn regguard_set(
            &self,
            _: HostingSelector,
            _: bool,
        ) -> Result<hyperion_types::regguard::RegGuardView, RpcError> {
            Ok(hyperion_types::regguard::RegGuardView::default())
        }
        async fn formguard_view(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::formguard::FormGuardView, RpcError> {
            Ok(hyperion_types::formguard::FormGuardView::default())
        }
        async fn wp_login_view(
            &self,
            _sel: HostingSelector,
            _admins: bool,
        ) -> Result<hyperion_types::wplogin::WpLoginView, RpcError> {
            Ok(hyperion_types::wplogin::WpLoginView::default())
        }
        async fn wp_login_link(
            &self,
            _sel: HostingSelector,
            _user_id: Option<u64>,
            _actor: String,
        ) -> Result<hyperion_types::wplogin::WpLoginLink, RpcError> {
            Ok(hyperion_types::wplogin::WpLoginLink::default())
        }
        async fn formguard_set(
            &self,
            _: HostingSelector,
            _: bool,
            _: Option<bool>,
        ) -> Result<hyperion_types::formguard::FormGuardView, RpcError> {
            Ok(hyperion_types::formguard::FormGuardView::default())
        }
        async fn hosting_rotate_redis_password(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::WpExtras, RpcError> {
            Ok(hyperion_types::WpExtras::default())
        }
        async fn hosting_rotate_wp_debug_log(&self, _: HostingSelector) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_usage(
            &self,
            _: HostingSelector,
            _: i64,
        ) -> Result<Vec<HostingUsageBucket>, RpcError> {
            Ok(vec![])
        }
        async fn audit_verify_chain(&self) -> Result<(bool, i64, String), RpcError> {
            Ok((true, 0, String::new()))
        }
        async fn backup_target_list(
            &self,
        ) -> Result<Vec<hyperion_types::BackupTargetView>, RpcError> {
            Ok(Vec::new())
        }
        async fn backup_target_upsert(
            &self,
            _: Option<i64>,
            _: String,
            _: String,
            _: String,
            _: String,
            _: String,
            _: String,
            _: Option<String>,
            _: Option<String>,
            _: i64,
            _: i64,
            _: i64,
            _: bool,
        ) -> Result<i64, RpcError> {
            Ok(1)
        }
        async fn backup_target_delete(&self, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn backup_target_probe(
            &self,
            _: i64,
        ) -> Result<hyperion_types::BackupTargetProbe, RpcError> {
            Ok(hyperion_types::BackupTargetProbe::default())
        }
        async fn backup_remote_probe(&self) -> Result<hyperion_types::BackupTargetProbe, RpcError> {
            Ok(hyperion_types::BackupTargetProbe::default())
        }
        async fn quota_get(
            &self,
            _: hyperion_rpc::HostingSelector,
        ) -> Result<hyperion_types::HostingQuotaReport, RpcError> {
            Ok(hyperion_types::HostingQuotaReport::default())
        }
        async fn quota_set(
            &self,
            _: hyperion_rpc::HostingSelector,
            _: i64,
            _: i64,
            _: i64,
            _: i64,
            _: i64,
            _: String,
        ) -> Result<hyperion_types::HostingQuotaView, RpcError> {
            Ok(hyperion_types::HostingQuotaView::default())
        }
        async fn quota_enable_kernel(
            &self,
            _: hyperion_rpc::HostingSelector,
        ) -> Result<hyperion_types::QuotaEnableSummary, RpcError> {
            Ok(hyperion_types::QuotaEnableSummary::default())
        }
        async fn web_session_insert(
            &self,
            _: String,
            _: i64,
            _: Option<String>,
            _: Option<String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_session_touch(
            &self,
            _: String,
            _: i64,
        ) -> Result<hyperion_types::SessionStanding, RpcError> {
            Ok(hyperion_types::SessionStanding {
                live: true,
                known_user: true,
                locked: false,
                role: "super_admin".into(),
                caps: u64::MAX,
                scope_all: true,
            })
        }
        async fn web_session_list(
            &self,
            _: i64,
        ) -> Result<Vec<hyperion_types::WebSessionView>, RpcError> {
            Ok(Vec::new())
        }
        async fn web_session_revoke_all(&self, _: i64, _: i64) -> Result<i64, RpcError> {
            Ok(0)
        }

        async fn web_session_revoke(&self, _: String, _: i64) -> Result<bool, RpcError> {
            Ok(true)
        }
        async fn api_key_create(
            &self,
            _: String,
            _: i64,
            _: u64,
            _: bool,
            _: Option<i64>,
            _: Vec<String>,
            _: i64,
        ) -> Result<hyperion_types::ApiKeyCreated, RpcError> {
            Ok(hyperion_types::ApiKeyCreated::default())
        }
        async fn api_key_list(&self) -> Result<Vec<hyperion_types::ApiKeyView>, RpcError> {
            Ok(Vec::new())
        }
        async fn api_key_resolve(
            &self,
            _: String,
        ) -> Result<Option<hyperion_types::ApiKeyResolved>, RpcError> {
            Ok(None)
        }
        async fn api_key_touch(&self, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn api_key_revoke(&self, _: i64, _: i64) -> Result<bool, RpcError> {
            Ok(true)
        }
        async fn audit_list(&self, _: i64) -> Result<Vec<AuditEntryWire>, RpcError> {
            Ok(vec![])
        }
        async fn audit_search(
            &self,
            _: hyperion_rpc::AuditSearchFilter,
        ) -> Result<
            (
                Vec<AuditEntryWire>,
                Vec<hyperion_rpc::AuditActionCount>,
                i64,
            ),
            RpcError,
        > {
            Ok((vec![], vec![], 0))
        }
        async fn hosting_set_expiry(
            &self,
            _: HostingSelector,
            e: HostingExpiry,
        ) -> Result<HostingExpiry, RpcError> {
            Ok(e)
        }
        async fn hosting_get_expiry(&self, _: HostingSelector) -> Result<HostingExpiry, RpcError> {
            Ok(HostingExpiry::defaults())
        }
        async fn hosting_kv_set(&self, _: String, _: String, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_waf_activity(
            &self,
            _: String,
        ) -> Result<hyperion_types::waf::WafActivity, RpcError> {
            Ok(hyperion_types::waf::WafActivity::default())
        }
        async fn waf_overview(&self, _: u32) -> Result<hyperion_types::waf::WafOverview, RpcError> {
            Ok(hyperion_types::waf::WafOverview::default())
        }
        async fn modsec_status(&self) -> Result<hyperion_types::crs::ModsecStatus, RpcError> {
            Ok(hyperion_types::crs::ModsecStatus::default())
        }
        async fn modsec_install(&self) -> Result<hyperion_types::crs::ModsecStatus, RpcError> {
            Ok(hyperion_types::crs::ModsecStatus::default())
        }
        async fn hosting_kv_list(&self, _: String) -> Result<Vec<(String, String)>, RpcError> {
            Ok(vec![])
        }
        async fn hosting_clear_expiry(&self, _: HostingSelector) -> Result<(), RpcError> {
            Ok(())
        }
        async fn upcoming_expiries(&self, _: i64) -> Result<Vec<ExpiringHosting>, RpcError> {
            Ok(vec![])
        }
        async fn scheduler_tick(&self) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn backup_now(
            &self,
            _: HostingSelector,
            _: Vec<hyperion_types::S3BackupTarget>,
            _: Option<String>,
        ) -> Result<BackupRunWire, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn backup_progress(
            &self,
            _: String,
        ) -> Result<Vec<hyperion_types::JobSubstep>, RpcError> {
            Ok(Vec::new())
        }
        async fn net_history(&self, _: i64) -> Result<hyperion_types::NetHistory, RpcError> {
            Ok(hyperion_types::NetHistory::default())
        }
        async fn backup_list(
            &self,
            _: HostingSelector,
            _: i64,
        ) -> Result<Vec<BackupRunWire>, RpcError> {
            Ok(vec![])
        }
        async fn invite_create(&self, _: String, _: i64) -> Result<NodeInviteMint, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn invite_list(&self) -> Result<Vec<NodeInviteSummary>, RpcError> {
            Ok(vec![])
        }
        async fn invite_revoke(&self, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn cert_issue(&self, _: Domain) -> Result<CertInfo, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_renew_all(&self) -> Result<Vec<CertRenewResult>, RpcError> {
            Ok(vec![])
        }
        async fn wp_install(
            &self,
            _: HostingSelector,
            _: WpInstallRequest,
        ) -> Result<WpInstallStatus, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn wp_status(&self, _: HostingSelector) -> Result<Option<WpInstallStatus>, RpcError> {
            Ok(None)
        }
        async fn dns_check(&self, _: Domain) -> Result<DnsCheckResult, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn dns_spf_check(
            &self,
            _: Domain,
        ) -> Result<hyperion_types::SpfCheckResult, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn wp_fatal_check(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::WpFatalReport, RpcError> {
            Ok(Default::default())
        }

        async fn wp_emergency_disable(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }

        async fn wp_emergency_restore(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }

        async fn cert_delete(&self, _: HostingSelector) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }

        async fn cert_issue_acme(
            &self,
            _: HostingSelector,
            _: CertIssueRequest,
        ) -> Result<CertInfo, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_dns01_begin(
            &self,
            _: HostingSelector,
            _: bool,
        ) -> Result<(bool, Vec<(String, String)>), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_dns01_finish(&self, _: HostingSelector) -> Result<CertInfo, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_dns01_finish_strict(&self, _: HostingSelector) -> Result<CertInfo, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_dns01_finish_domain_strict(&self, _: Domain) -> Result<CertInfo, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_dns01_begin_domain(
            &self,
            _: Domain,
            _: Option<String>,
            _: bool,
        ) -> Result<(bool, Vec<(String, String)>), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_dns01_finish_domain(&self, _: Domain) -> Result<CertInfo, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_upload(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
            _: Option<String>,
        ) -> Result<CertInfo, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn hosting_stats(&self, _: HostingSelector) -> Result<HostingStats, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn hosting_stats_all(&self) -> Result<Vec<HostingStats>, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn hosting_usage_range(
            &self,
            _: i64,
        ) -> Result<Vec<hyperion_types::HostingUsageRange>, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn node_stats(&self) -> Result<NodeStats, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn node_fpm_preflight(&self) -> Result<hyperion_types::fpm_own::Preflight, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cluster_stats(&self) -> Result<ClusterStats, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn node_metrics_history(
            &self,
            _: i64,
        ) -> Result<hyperion_types::NodeMetricsHistory, RpcError> {
            Ok(hyperion_types::NodeMetricsHistory::default())
        }
        async fn set_hosting_acme_email(
            &self,
            _: HostingSelector,
            _: Option<String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn services_health(&self) -> Result<hyperion_types::ServicesHealth, RpcError> {
            Ok(hyperion_types::ServicesHealth::default())
        }
        async fn firewall_list(&self) -> Result<hyperion_types::FirewallView, RpcError> {
            Ok(hyperion_types::FirewallView::default())
        }
        async fn hosting_announce_created(&self, _: HostingSelector) -> Result<bool, RpcError> {
            Ok(true)
        }
        async fn hosting_perm_autoheal_set(
            &self,
            _: HostingSelector,
            enabled: bool,
        ) -> Result<bool, RpcError> {
            Ok(enabled)
        }
        async fn hosting_page_cache_purge(&self, _: HostingSelector) -> Result<u64, RpcError> {
            Ok(0)
        }
        async fn firewall_enable_default_drop(&self, _: i64) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn firewall_confirm_default_drop(&self) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn firewall_disable_default_drop(&self) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn firewall_arm_remaining(&self) -> Result<Option<i64>, RpcError> {
            Ok(None)
        }
        async fn firewall_apply_template(
            &self,
            _: String,
        ) -> Result<(bool, String, String), RpcError> {
            Ok((true, String::new(), String::new()))
        }
        async fn firewall_remove_template(
            &self,
            _: String,
        ) -> Result<(bool, String, String), RpcError> {
            Ok((true, String::new(), String::new()))
        }
        async fn service_restart(&self, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn service_control(&self, _: String, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn service_journal(&self, _: String, _: u32) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn node_update_run(&self, _: bool, _: bool, _: bool) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn node_update_status(&self) -> Result<hyperion_types::NodeUpdateStatus, RpcError> {
            Ok(hyperion_types::NodeUpdateStatus::default())
        }
        async fn setup_stack_start(&self, _: Vec<String>, _: u16) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn setup_stack_status(&self) -> Result<hyperion_types::SetupStackStatus, RpcError> {
            Ok(Default::default())
        }
        async fn setup_system_apply(
            &self,
            _: String,
            _: String,
            _: String,
        ) -> Result<bool, RpcError> {
            Ok(false)
        }
        async fn os_updates_status(&self) -> Result<hyperion_types::OsUpdateStatus, RpcError> {
            Ok(Default::default())
        }
        async fn os_updates_check(
            &self,
            _: bool,
        ) -> Result<hyperion_types::OsUpdateStatus, RpcError> {
            Ok(Default::default())
        }
        async fn service_install_status(
            &self,
        ) -> Result<hyperion_types::ServiceInstallStatus, RpcError> {
            Ok(hyperion_types::ServiceInstallStatus::default())
        }
        async fn php_runtimes(
            &self,
        ) -> Result<Vec<hyperion_types::php_security::PhpRuntime>, RpcError> {
            Ok(Vec::new())
        }
        async fn php_uninstall(&self, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn wp_asset_upload(
            &self,
            _: String,
            _: String,
            _: Vec<u8>,
            _: String,
        ) -> Result<(i64, bool), RpcError> {
            Ok((0, false))
        }
        async fn wp_asset_list(&self) -> Result<Vec<hyperion_types::WpAssetSummary>, RpcError> {
            Ok(vec![])
        }
        async fn wp_asset_delete(&self, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn wp_install_from_asset(
            &self,
            _: HostingSelector,
            _: i64,
            _: bool,
        ) -> Result<(String, String), RpcError> {
            Ok(("plugin".into(), "stub.zip".into()))
        }
        async fn wp_asset_replace(
            &self,
            _: i64,
            _: String,
            _: Vec<u8>,
            _: String,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn wp_asset_read(
            &self,
            _: i64,
        ) -> Result<(hyperion_types::WpAssetSummary, Vec<u8>), RpcError> {
            Err(RpcError::NotFound {
                kind: "wp_asset".into(),
                id: "0".into(),
            })
        }
        async fn wp_asset_mirror(
            &self,
            _: hyperion_types::WpAssetSummary,
            _: Vec<u8>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn wp_asset_reinstall_all(
            &self,
            _: i64,
            _: Option<bool>,
        ) -> Result<(i64, i64, String), RpcError> {
            Ok((0, 0, String::new()))
        }
        async fn wp_theme_list(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::WpThemeListResponse, RpcError> {
            Ok(hyperion_types::WpThemeListResponse::default())
        }
        async fn wp_theme_action(
            &self,
            _: HostingSelector,
            _: String,
            _: hyperion_types::WpThemeAction,
        ) -> Result<hyperion_types::WpThemeActionResult, RpcError> {
            Ok(hyperion_types::WpThemeActionResult {
                state: "ok".into(),
                message: "stub".into(),
                output_tail: String::new(),
            })
        }
        async fn wp_vuln_scan(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::WpVulnScanResult, RpcError> {
            Ok(hyperion_types::WpVulnScanResult::default())
        }
        async fn vuln_findings_list(
            &self,
        ) -> Result<Vec<hyperion_types::HostingVulnSummary>, RpcError> {
            Ok(vec![])
        }
        async fn wp_integrity_scan(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError> {
            Ok(hyperion_types::WpIntegrityScanResult::default())
        }
        async fn wp_integrity_stored(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError> {
            Ok(hyperion_types::WpIntegrityScanResult::default())
        }
        async fn wp_integrity_scan_request(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError> {
            Ok(hyperion_types::WpIntegrityScanResult::default())
        }
        async fn scan_file_quarantine(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
            _: String,
        ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError> {
            Ok(hyperion_types::WpIntegrityScanResult::default())
        }
        async fn scan_file_restore(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
        ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError> {
            Ok(hyperion_types::WpIntegrityScanResult::default())
        }
        async fn scan_file_trust(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
            _: String,
        ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError> {
            Ok(hyperion_types::WpIntegrityScanResult::default())
        }
        async fn scan_trust_all_review(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError> {
            Ok(hyperion_types::WpIntegrityScanResult::default())
        }
        async fn scan_vendor_forget(
            &self,
            _: HostingSelector,
            _: bool,
            _: String,
            _: String,
            _: String,
        ) -> Result<hyperion_types::WpIntegrityScanResult, RpcError> {
            Ok(hyperion_types::WpIntegrityScanResult::default())
        }
        async fn content_scan_stored(
            &self,
            _: HostingSelector,
        ) -> Result<Option<hyperion_types::content::ContentScanResult>, RpcError> {
            Ok(None)
        }
        async fn content_trust(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
            _: String,
        ) -> Result<hyperion_types::content::ContentScanResult, RpcError> {
            Ok(Default::default())
        }
        async fn content_trust_all_review(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<hyperion_types::content::ContentScanResult, RpcError> {
            Ok(Default::default())
        }
        async fn scan_quarantine_list(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::QuarantineList, RpcError> {
            Ok(hyperion_types::QuarantineList::default())
        }
        async fn scan_component_reinstall(
            &self,
            _: HostingSelector,
            _: String,
            _: bool,
        ) -> Result<hyperion_types::WpPluginActionResult, RpcError> {
            Ok(hyperion_types::WpPluginActionResult {
                state: "ok".into(),
                message: String::new(),
                output_tail: String::new(),
            })
        }
        async fn integrity_findings_list(
            &self,
        ) -> Result<Vec<hyperion_types::HostingIntegritySummary>, RpcError> {
            Ok(vec![])
        }
        async fn antivirus_overview(
            &self,
        ) -> Result<hyperion_types::antivirus::AntivirusOverview, RpcError> {
            Ok(Default::default())
        }
        async fn antivirus_run_now(&self) -> Result<bool, RpcError> {
            Ok(true)
        }
        async fn wp_staging_create(
            &self,
            _: HostingSelector,
            _: Option<String>,
        ) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn wp_staging_push(
            &self,
            _: HostingSelector,
            _: Option<String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn service_install(&self, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn agent_config_update(
            &self,
            _: String,
            _: std::collections::BTreeMap<String, String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn email_logo_set(&self, _: Vec<u8>) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }

        async fn email_logo_get(&self) -> Result<Option<String>, RpcError> {
            Ok(None)
        }

        async fn geoip_set_creds(&self, _: String, _: String) -> Result<i64, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }

        async fn geoip_creds_account(&self) -> Result<Option<String>, RpcError> {
            Ok(None)
        }

        async fn hosting_country_traffic(
            &self,
            _: HostingSelector,
            _: i64,
        ) -> Result<Vec<hyperion_types::CountryTraffic>, RpcError> {
            Ok(Vec::new())
        }

        async fn geoip_refresh(&self) -> Result<i64, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }

        async fn geoip_status(&self) -> Result<(bool, i64), RpcError> {
            Ok((false, 0))
        }

        async fn email_config_set(
            &self,
            _: std::collections::BTreeMap<String, String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn node_config_read(&self) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn node_config_set(
            &self,
            _: String,
            _: std::collections::BTreeMap<String, String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn cluster_config_revision(&self) -> Result<Option<String>, RpcError> {
            Ok(None)
        }
        async fn cluster_config_apply(
            &self,
            _: String,
            _: Vec<(String, std::collections::BTreeMap<String, String>)>,
            _: Vec<hyperion_types::S3BackupTarget>,
        ) -> Result<(bool, Vec<String>), RpcError> {
            Ok((false, Vec::new()))
        }
        async fn update_check(&self, _: bool) -> Result<hyperion_types::UpdateStatus, RpcError> {
            Ok(hyperion_types::UpdateStatus::default())
        }
        async fn hosting_export(
            &self,
            _: hyperion_rpc::HostingSelector,
        ) -> Result<hyperion_types::HostingMigrationBundle, RpcError> {
            Ok(hyperion_types::HostingMigrationBundle {
                bundle_id: "mock".into(),
                archive_path: "/tmp/a".into(),
                manifest_path: "/tmp/m.json".into(),
                archive_sha256: "00".into(),
                archive_bytes: 0,
                created_at: 0,
                source_hosting_id: hyperion_types::HostingId("01J".into()),
                source_node_id: "mock".into(),
                source_hyperion_version: "mock".into(),
                download_base_url: String::new(),
                bundle_token: String::new(),
                token_expires_at: 0,
            })
        }
        async fn hosting_migration_fetch_bundle_file(
            &self,
            _: String,
            _: String,
            _: u64,
            _: u32,
        ) -> Result<(String, u64, bool), RpcError> {
            Ok((String::new(), 0, true))
        }
        async fn hosting_import(
            &self,
            _: String,
        ) -> Result<hyperion_types::HostingImportResult, RpcError> {
            Ok(hyperion_types::HostingImportResult {
                new_hosting_id: hyperion_types::HostingId("01J".into()),
                domain: "mock".into(),
                restored_bytes: 0,
                state: "ok".into(),
                message: "mock".into(),
                carry_report: Vec::new(),
            })
        }
        async fn hosting_import_from_url(
            &self,
            _: String,
            _: String,
            _: Option<String>,
            _: Vec<String>,
            _: bool,
        ) -> Result<hyperion_types::HostingImportResult, RpcError> {
            Ok(hyperion_types::HostingImportResult {
                new_hosting_id: hyperion_types::HostingId("01J".into()),
                domain: "mock".into(),
                restored_bytes: 0,
                state: "ok".into(),
                message: "mock".into(),
                carry_report: Vec::new(),
            })
        }
        async fn hosting_import_local_bundle(
            &self,
            _: String,
            _: Option<String>,
            _: Vec<String>,
        ) -> Result<hyperion_types::HostingImportResult, RpcError> {
            Ok(hyperion_types::HostingImportResult {
                new_hosting_id: hyperion_types::HostingId("01J".into()),
                domain: "mock".into(),
                restored_bytes: 0,
                state: "ok".into(),
                message: "mock".into(),
                carry_report: Vec::new(),
            })
        }
        async fn email_log_list(
            &self,
            _: Option<String>,
            _: i64,
        ) -> Result<Vec<hyperion_types::EmailLogEntry>, RpcError> {
            Ok(vec![])
        }
        async fn site_email_log_list(
            &self,
            _: String,
            _: i64,
        ) -> Result<Vec<hyperion_types::SiteEmailLogEntry>, RpcError> {
            Ok(vec![])
        }
        async fn ftp_accounts_list(
            &self,
        ) -> Result<Vec<hyperion_types::FtpAccountSummary>, RpcError> {
            Ok(vec![])
        }
        async fn ftp_verify_login(&self, _: String, _: String) -> Result<bool, RpcError> {
            Ok(true)
        }
        async fn email_smtp_autodetect(&self) -> Result<hyperion_types::SmtpAutodetect, RpcError> {
            Ok(hyperion_types::SmtpAutodetect::default())
        }
        async fn mta_diagnostics(&self) -> Result<hyperion_types::MtaDiagnostics, RpcError> {
            Ok(hyperion_types::MtaDiagnostics::default())
        }
        async fn mta_reconfigure(&self) -> Result<String, RpcError> {
            Ok("skipped".to_string())
        }
        async fn mta_test_send(&self, _: String) -> Result<(i32, String), RpcError> {
            Ok((0, String::new()))
        }
        async fn mta_queue_flush(&self) -> Result<(usize, String), RpcError> {
            Ok((0, String::new()))
        }
        async fn mta_queue_clear(&self) -> Result<(usize, String), RpcError> {
            Ok((0, String::new()))
        }
        async fn panel_provision(
            &self,
            _: String,
            _: bool,
        ) -> Result<(String, String, String), RpcError> {
            Ok(("ok-cert-pending".into(), "test".into(), String::new()))
        }
        async fn panel_cert_status(
            &self,
        ) -> Result<Option<hyperion_types::PanelCertProgress>, RpcError> {
            Ok(None)
        }
        async fn remount_usr_rw(&self) -> Result<(bool, String), RpcError> {
            Ok((true, String::new()))
        }
        async fn fs_diagnose_and_fix(
            &self,
            _: bool,
        ) -> Result<hyperion_types::FsDiagnostics, RpcError> {
            Ok(hyperion_types::FsDiagnostics::default())
        }
        async fn job_get(&self, _: String) -> Result<Option<hyperion_types::JobView>, RpcError> {
            Ok(None)
        }
        async fn job_list(
            &self,
            _: Option<String>,
            _: Option<String>,
            _: i64,
        ) -> Result<Vec<hyperion_types::JobView>, RpcError> {
            Ok(Vec::new())
        }
        async fn job_start(
            &self,
            _: String,
            _: Option<String>,
            _: String,
            _: String,
            _: i64,
        ) -> Result<String, RpcError> {
            Ok("mock-job-id".into())
        }
        async fn job_progress(
            &self,
            _: String,
            _: String,
            _: i64,
            _: String,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn job_finish(&self, _: String, _: bool, _: Option<String>) -> Result<(), RpcError> {
            Ok(())
        }
        async fn job_substeps(&self, _: String, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn wp_plugin_list(
            &self,
            _: hyperion_rpc::HostingSelector,
        ) -> Result<hyperion_types::WpPluginListResponse, RpcError> {
            Ok(hyperion_types::WpPluginListResponse::default())
        }
        async fn wp_plugin_action(
            &self,
            _: hyperion_rpc::HostingSelector,
            _: String,
            _: hyperion_types::WpPluginAction,
        ) -> Result<hyperion_types::WpPluginActionResult, RpcError> {
            Ok(hyperion_types::WpPluginActionResult {
                state: "ok".into(),
                message: "mock".into(),
                output_tail: String::new(),
            })
        }
        async fn backup_delete(&self, _: HostingSelector, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn agent_config_view(&self) -> Result<hyperion_types::AgentConfigView, RpcError> {
            Ok(hyperion_types::AgentConfigView::default())
        }
        async fn slack_send_test(&self) -> Result<(), RpcError> {
            Ok(())
        }
        async fn email_send_test(&self, _: String) -> Result<String, RpcError> {
            Ok("Code(250)".into())
        }
        async fn web_login(
            &self,
            _: String,
            _: String,
            _: Option<String>,
        ) -> Result<hyperion_types::WebLoginResult, RpcError> {
            Ok(hyperion_types::WebLoginResult::Invalid)
        }
        async fn web_verify_2fa(
            &self,
            _: i64,
            _: String,
        ) -> Result<hyperion_types::WebVerify2faResult, RpcError> {
            Ok(hyperion_types::WebVerify2faResult::Invalid)
        }
        async fn web_user_list(&self) -> Result<Vec<hyperion_types::WebUserSummary>, RpcError> {
            Ok(vec![])
        }
        async fn web_user_get(
            &self,
            _: i64,
        ) -> Result<Option<hyperion_types::WebUserSummary>, RpcError> {
            Ok(None)
        }
        async fn web_user_create(
            &self,
            _: String,
            _: String,
            _: String,
            _: String,
        ) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn web_user_set_password(
            &self,
            _: i64,
            _: String,
            _: Option<String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_user_set_role(&self, _: i64, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn role_list(&self) -> Result<Vec<hyperion_types::CustomRoleSummary>, RpcError> {
            Ok(vec![])
        }
        async fn import_token(
            &self,
            _: hyperion_types::ImportTokenOp,
        ) -> Result<hyperion_types::ImportTokenResult, RpcError> {
            Ok(hyperion_types::ImportTokenResult::Ack)
        }
        async fn role_create(&self, _: String, _: u64, _: bool) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn role_update(&self, _: i64, _: String, _: u64, _: bool) -> Result<(), RpcError> {
            Ok(())
        }
        async fn role_delete(&self, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_user_set_custom_role(&self, _: i64, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_user_effective_role(
            &self,
            _: i64,
        ) -> Result<hyperion_types::EffectiveRoleWire, RpcError> {
            Ok(hyperion_types::EffectiveRoleWire {
                caps: 0,
                scope_all: false,
                label: String::new(),
                custom_role_id: None,
                base_role: String::new(),
            })
        }
        async fn web_user_set_locked(
            &self,
            _: i64,
            _: bool,
            _: Option<String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_user_delete(&self, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_2fa_enroll_start(
            &self,
            _: i64,
        ) -> Result<hyperion_types::Web2faEnrollment, RpcError> {
            Ok(hyperion_types::Web2faEnrollment {
                secret_base32: String::new(),
                otpauth_url: String::new(),
                backup_codes: vec![],
            })
        }
        async fn web_2fa_confirm_enroll(&self, _: i64, _: String) -> Result<bool, RpcError> {
            Ok(false)
        }
        async fn web_2fa_disable(&self, _: i64, _: Option<String>) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_grant_hosting_access(
            &self,
            _: i64,
            _: String,
            _: String,
            _: Option<i64>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_revoke_hosting_access(&self, _: i64, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn web_list_hosting_access(
            &self,
            _: String,
        ) -> Result<Vec<hyperion_types::WebHostingAccess>, RpcError> {
            Ok(vec![])
        }
        async fn hosting_file_list(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<(String, Vec<hyperion_types::HostingFileEntry>), RpcError> {
            Ok((String::new(), vec![]))
        }
        async fn hosting_file_read(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<hyperion_types::HostingFileContent, RpcError> {
            Ok(hyperion_types::HostingFileContent {
                rel_path: String::new(),
                mime: String::new(),
                size: 0,
                content: String::new(),
                truncated: false,
                version: String::new(),
                lossy: false,
                crlf: false,
            })
        }
        async fn hosting_file_download(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<(String, String, String), RpcError> {
            Ok((String::new(), String::new(), String::new()))
        }
        async fn hosting_file_write(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
            _: Option<String>,
            _: bool,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_file_delete(
            &self,
            _: HostingSelector,
            _: String,
            _: bool,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_file_mkdir(&self, _: HostingSelector, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_file_rename(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn hosting_file_copy(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
        ) -> Result<(u64, u64), RpcError> {
            Ok((0, 0))
        }
        async fn hosting_file_zip(
            &self,
            _: HostingSelector,
            _: Vec<String>,
        ) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn hosting_file_unpack(
            &self,
            _: HostingSelector,
            _: String,
            _: bool,
        ) -> Result<(u64, u64, u64), RpcError> {
            Ok((0, 0, 0))
        }
        async fn hosting_file_chmod(
            &self,
            _: HostingSelector,
            _: String,
            _: u32,
            _: Option<u32>,
            _: bool,
        ) -> Result<(u64, u64), RpcError> {
            Ok((0, 0))
        }
        async fn monitor_overview(
            &self,
        ) -> Result<Vec<hyperion_types::MonitorOverviewItem>, RpcError> {
            Ok(vec![])
        }
        async fn docker_module_status(
            &self,
        ) -> Result<hyperion_types::docker::DockerModuleState, RpcError> {
            Ok(Default::default())
        }
        async fn docker_cluster_install(
            &self,
        ) -> Result<hyperion_types::docker::DockerModuleState, RpcError> {
            Ok(Default::default())
        }
        async fn docker_cluster_remove(
            &self,
        ) -> Result<hyperion_types::docker::DockerModuleState, RpcError> {
            Ok(Default::default())
        }
        async fn docker_node_install(
            &self,
        ) -> Result<hyperion_types::docker::DockerModuleState, RpcError> {
            Ok(Default::default())
        }
        async fn docker_node_remove(
            &self,
        ) -> Result<hyperion_types::docker::DockerModuleState, RpcError> {
            Ok(Default::default())
        }
        async fn docker_node_register(&self, _: String, _: bool) -> Result<(), RpcError> {
            Ok(())
        }
        async fn docker_node_list(
            &self,
        ) -> Result<hyperion_types::docker::DockerNodeList, RpcError> {
            Ok(Default::default())
        }
        async fn docker_node_silent(&self, _: String, _: bool) -> Result<bool, RpcError> {
            Ok(false)
        }
        async fn url_monitor_list(
            &self,
        ) -> Result<hyperion_types::url_monitor::UrlMonitorList, RpcError> {
            Ok(Default::default())
        }
        async fn url_monitor_set(
            &self,
            _: hyperion_types::url_monitor::UrlMonitorInput,
        ) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn url_monitor_delete(&self, _: i64, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn url_monitor_tick(
            &self,
        ) -> Result<Vec<hyperion_types::url_monitor::UrlMonitorEvent>, RpcError> {
            Ok(Vec::new())
        }
        async fn url_monitor_alert(
            &self,
            _: i64,
            _: hyperion_types::url_monitor::UrlAlertContext,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn docker_overview(
            &self,
        ) -> Result<hyperion_types::docker::DockerNodeStatus, RpcError> {
            Ok(Default::default())
        }
        async fn docker_forget_project(&self, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn docker_logs(
            &self,
            _: hyperion_types::docker::DockerLogRequest,
        ) -> Result<hyperion_types::docker::DockerLogChunk, RpcError> {
            Ok(Default::default())
        }
        async fn avatar_filename(&self, _: i64) -> Result<Option<String>, RpcError> {
            Ok(None)
        }
        async fn avatar_set(&self, _: i64, _: Option<String>) -> Result<(), RpcError> {
            Ok(())
        }
        async fn email_change_request(
            &self,
            _: i64,
            _: String,
            _: String,
        ) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn email_change_confirm(&self, _: i64, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn email_change_cancel(&self, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn monitor_get(
            &self,
            _: HostingSelector,
        ) -> Result<
            (
                hyperion_types::MonitorConfigView,
                hyperion_types::MonitorHistory,
            ),
            RpcError,
        > {
            Ok((
                hyperion_types::MonitorConfigView::default(),
                hyperion_types::MonitorHistory::default(),
            ))
        }
        async fn monitor_set(
            &self,
            _: HostingSelector,
            _: bool,
            _: Option<String>,
            _: Option<i64>,
            _: Option<i64>,
            _: Option<String>,
            _: Option<String>,
            _: bool,
            _: Option<String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn monitor_probe_now(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::MonitorSamplePoint, RpcError> {
            Ok(hyperion_types::MonitorSamplePoint {
                at: 0,
                success: false,
                http_status: None,
                response_ms: 0,
            })
        }
        async fn monitor_tick(&self) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn stats_tick(&self) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn backup_restore(
            &self,
            _: HostingSelector,
            _: String,
            _: hyperion_types::BackupRestoreMode,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn backup_fetch_chunk(
            &self,
            _: HostingSelector,
            _: i64,
            _: u64,
            _: u32,
        ) -> Result<(String, u64, String, bool), RpcError> {
            Ok((String::new(), 0, String::new(), true))
        }
        async fn backup_restore_as_new(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
        ) -> Result<(String, String), RpcError> {
            Ok((String::new(), String::new()))
        }
        async fn notifications_feed(
            &self,
            _: i64,
            _: i64,
        ) -> Result<hyperion_types::NotificationFeed, RpcError> {
            Ok(hyperion_types::NotificationFeed::default())
        }
        async fn notifications_mark_read(&self, _: i64, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn notifications_mark_all_read(&self, _: i64) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn notifications_search(
            &self,
            _: i64,
            _: hyperion_types::NotificationSearchFilter,
        ) -> Result<hyperion_types::NotificationSearchResult, RpcError> {
            Ok(Default::default())
        }
        async fn notifications_get(
            &self,
            _: i64,
            _: i64,
        ) -> Result<Option<hyperion_types::NotificationView>, RpcError> {
            Ok(None)
        }
        async fn notifications_mark_matching(
            &self,
            _: i64,
            _: hyperion_types::NotificationSearchFilter,
        ) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn notifications_outbox(
            &self,
            _: i64,
            _: i64,
        ) -> Result<Vec<hyperion_types::NotificationOutboxItem>, RpcError> {
            Ok(Vec::new())
        }
        async fn notifications_node_cursor(&self, _: String) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn notifications_ingest(
            &self,
            _: String,
            _: Vec<hyperion_types::NotificationOutboxItem>,
        ) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn hosting_logs(
            &self,
            _: HostingSelector,
            _: String,
            _: i64,
        ) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn cron_list(&self, _: HostingSelector) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn cron_replace(&self, _: HostingSelector, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn enroll_consume(
            &self,
            _: String,
            _: String,
            _: String,
            _: String,
            _: String,
            _: Option<String>,
            _: Option<String>,
            _: Option<String>,
            _: Option<String>,
            _: hyperion_types::NodeEndpointReport,
        ) -> Result<(String, String, Option<String>), RpcError> {
            Ok(("test-node".into(), "test-secret".into(), None))
        }
        async fn node_heartbeat(
            &self,
            _: String,
            _: String,
            _: String,
            _: Option<String>,
            _: Option<String>,
            _: hyperion_types::NodeEndpointReport,
        ) -> Result<Option<String>, RpcError> {
            Ok(None)
        }
        async fn node_set_label(&self, _: String, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn node_set_drain(
            &self,
            _: String,
            _: bool,
            _: String,
            _: i64,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn node_remove(&self, _: String, _: bool, _: i64) -> Result<(bool, i64), RpcError> {
            Ok((true, 0))
        }
        async fn node_reset_crypto(&self, _: String, _: i64) -> Result<bool, RpcError> {
            Ok(true)
        }
        async fn node_reassign_hostings(&self, _: String, _: String) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn cert_overview(&self) -> Result<Vec<hyperion_types::CertOverviewItem>, RpcError> {
            Ok(Vec::new())
        }
        async fn nodes_list(&self) -> Result<Vec<NodeSummary>, RpcError> {
            Ok(vec![])
        }
        async fn wp_reset_password(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn db_reset_password(&self, _: HostingSelector, _: String) -> Result<(), RpcError> {
            Ok(())
        }
        async fn pma_http(
            &self,
            _: HostingSelector,
            _: hyperion_types::pma::PmaHttpRequest,
        ) -> Result<hyperion_types::pma::PmaHttpResponse, RpcError> {
            Err(RpcError::Internal {
                message: "not in stub".into(),
            })
        }
        async fn ftp_set_password(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<String, RpcError> {
            Ok("test-ftp-pw".into())
        }
        async fn ftp_disable(&self, _: HostingSelector) -> Result<(), RpcError> {
            Ok(())
        }
        async fn ftp_account_list(
            &self,
            _: HostingSelector,
        ) -> Result<Vec<hyperion_types::FtpExtraAccount>, RpcError> {
            Ok(Vec::new())
        }
        async fn ftp_account_create(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
            _: String,
            _: String,
        ) -> Result<(String, String), RpcError> {
            Ok((String::new(), String::new()))
        }
        async fn ftp_account_reset(
            &self,
            _: HostingSelector,
            _: i64,
        ) -> Result<(String, String), RpcError> {
            Ok((String::new(), String::new()))
        }
        async fn ftp_account_delete(&self, _: HostingSelector, _: i64) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn ftp_self_check(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::FtpCheckReport, RpcError> {
            Ok(Default::default())
        }
        async fn ftp_repair_site(&self, _: HostingSelector) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn ftp_repair_node_config(&self) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn ftp_set_ftps(&self, _: bool, _: bool) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn wp_perm_check(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::FtpCheckReport, RpcError> {
            Ok(Default::default())
        }
        async fn wp_perm_repair(&self, _: HostingSelector, _: String) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn wp_core_repair(&self, _: HostingSelector) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn wp_core_update(&self, _: HostingSelector, _: String) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn wp_dropin_set(&self, _: HostingSelector, _: bool) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn wp_reinstall(
            &self,
            _: HostingSelector,
            _: hyperion_types::WpInstallRequest,
            _: String,
        ) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn dkim_status(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::DkimStatus, RpcError> {
            Ok(hyperion_types::DkimStatus::default())
        }
        async fn dkim_enable(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::DkimStatus, RpcError> {
            Ok(hyperion_types::DkimStatus::default())
        }
        async fn dkim_disable(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::DkimStatus, RpcError> {
            Ok(hyperion_types::DkimStatus::default())
        }
        async fn dkim_verify(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::DkimStatus, RpcError> {
            Ok(hyperion_types::DkimStatus::default())
        }
        async fn hosting_repair_permissions(&self, _: HostingSelector) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn sftp_status(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::SftpStatus, RpcError> {
            Ok(hyperion_types::SftpStatus::default())
        }
        async fn sftp_set(
            &self,
            _: HostingSelector,
            _: bool,
            _: Vec<String>,
        ) -> Result<hyperion_types::SftpStatus, RpcError> {
            Ok(hyperion_types::SftpStatus::default())
        }
        async fn ban_list(
            &self,
            _: Option<String>,
        ) -> Result<Vec<hyperion_types::IpBanWire>, RpcError> {
            Ok(vec![])
        }
        async fn ban_add(
            &self,
            _: String,
            _: Option<String>,
            _: String,
            _: i64,
            _: String,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn ban_remove(&self, _: String, _: Option<HostingSelector>) -> Result<(), RpcError> {
            Ok(())
        }
        async fn dashboard_alerts(&self) -> Result<Vec<DashboardAlert>, RpcError> {
            Ok(vec![])
        }
        async fn profile_list(&self) -> Result<Vec<HostingProfile>, RpcError> {
            Ok(vec![])
        }
        async fn profile_get(&self, _: i64) -> Result<HostingProfile, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn profile_create(&self, _: ProfileInput) -> Result<HostingProfile, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn profile_update(
            &self,
            _: i64,
            _: ProfileInput,
        ) -> Result<HostingProfile, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn profile_delete(&self, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn profile_usage(&self, _: i64) -> Result<Vec<String>, RpcError> {
            Ok(vec![])
        }
        async fn profile_usage_counts(&self) -> Result<Vec<(i64, i64)>, RpcError> {
            Ok(vec![])
        }
        async fn profile_apply(
            &self,
            _: HostingSelector,
            _: i64,
            _: bool,
            _: Option<hyperion_types::HostingProfile>,
        ) -> Result<ProfileApply, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn profile_get_apply(
            &self,
            _: HostingSelector,
        ) -> Result<Option<ProfileApply>, RpcError> {
            Ok(None)
        }
        async fn hosting_price_set(
            &self,
            _: HostingSelector,
            _: Option<i64>,
            _: Option<String>,
            _: Option<String>,
            _: bool,
        ) -> Result<ProfileApply, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn profile_wp_item_install(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
        ) -> Result<(String, bool), RpcError> {
            Ok(("test".into(), false))
        }
        async fn package_list(&self) -> Result<Vec<hyperion_types::ServicePackage>, RpcError> {
            Ok(vec![])
        }
        async fn package_get(&self, _: i64) -> Result<hyperion_types::ServicePackage, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn package_create(
            &self,
            _: hyperion_types::PackageInput,
        ) -> Result<hyperion_types::ServicePackage, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn package_update(
            &self,
            _: i64,
            _: hyperion_types::PackageInput,
        ) -> Result<hyperion_types::ServicePackage, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn package_delete(&self, _: i64) -> Result<(), RpcError> {
            Ok(())
        }
        async fn package_relist(
            &self,
            _: i64,
            _: String,
            _: String,
            _: String,
        ) -> Result<(u64, u64), RpcError> {
            Ok((0, 0))
        }
        async fn package_reprice(
            &self,
            _: i64,
            _: Option<i64>,
            _: Option<String>,
            _: Option<String>,
        ) -> Result<u64, RpcError> {
            Ok(0)
        }
        async fn backup_offsite_list(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::OffsiteListing, RpcError> {
            Ok(Default::default())
        }
        async fn backup_offsite_backfill(
            &self,
            _: i64,
            _: bool,
            _: Vec<hyperion_types::S3BackupTarget>,
        ) -> Result<hyperion_types::OffsiteBackfillResult, RpcError> {
            Ok(Default::default())
        }
        async fn backup_offsite_push_drop(
            &self,
            _: HostingSelector,
            _: Vec<i64>,
            _: Vec<hyperion_types::S3BackupTarget>,
            _: bool,
        ) -> Result<hyperion_types::OffsiteBackfillResult, RpcError> {
            Ok(Default::default())
        }
        async fn backup_offsite_restore(
            &self,
            _: HostingSelector,
            _: String,
            _: hyperion_types::BackupRestoreMode,
        ) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn backup_offsite_delete(
            &self,
            _: HostingSelector,
            _: Option<i64>,
            _: Option<String>,
        ) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn backup_orphan_census(
            &self,
        ) -> Result<hyperion_types::OffsiteOrphanCensus, RpcError> {
            Ok(Default::default())
        }
        async fn backup_orphan_list(
            &self,
        ) -> Result<Vec<hyperion_types::OffsiteFolderListing>, RpcError> {
            Ok(Vec::new())
        }
        async fn backup_orphan_delete(
            &self,
            _: String,
            _: String,
            _: String,
            _: i64,
            _: String,
        ) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn wp_registration_get(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::WpRegistrationView, RpcError> {
            Ok(Default::default())
        }
        async fn wp_registration_set(
            &self,
            _: HostingSelector,
            _: bool,
        ) -> Result<hyperion_types::WpRegistrationView, RpcError> {
            Ok(Default::default())
        }
        async fn snapshot_restore(
            &self,
            _: HostingSelector,
            _: String,
            _: hyperion_types::BackupRestoreMode,
        ) -> Result<hyperion_types::SnapshotRestoreOutcome, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn package_activations(
            &self,
            _: HostingSelector,
            _: bool,
        ) -> Result<Vec<hyperion_types::HostingPackage>, RpcError> {
            Ok(vec![])
        }
        async fn care_overview(
            &self,
            _: String,
        ) -> Result<Vec<hyperion_types::care_check::CareOverviewRow>, RpcError> {
            Ok(vec![])
        }
        async fn billing_overview(
            &self,
        ) -> Result<Vec<hyperion_types::BillingOverviewRow>, RpcError> {
            Ok(vec![])
        }
        async fn calendar_entries(
            &self,
            _: hyperion_types::CalendarEntriesOp,
            _: String,
        ) -> Result<Vec<hyperion_types::CalendarEntry>, RpcError> {
            Ok(vec![])
        }
        async fn site_check_run(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::SiteCheckReport, RpcError> {
            Ok(Default::default())
        }
        async fn site_check_last(
            &self,
            _: HostingSelector,
        ) -> Result<Option<hyperion_types::SiteCheckReport>, RpcError> {
            Ok(None)
        }
        async fn performance_view(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::PerformanceView, RpcError> {
            Ok(Default::default())
        }
        async fn cwv_measure(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::CwvResult, RpcError> {
            Ok(Default::default())
        }
        async fn git_sync_view(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::gitsync::GitSyncView, RpcError> {
            Ok(Default::default())
        }
        async fn git_sync_config_set(
            &self,
            _: HostingSelector,
            _: hyperion_types::gitsync::GitSyncConfig,
            _: Option<String>,
        ) -> Result<(), RpcError> {
            Ok(())
        }
        async fn git_sync_generate_key(&self, _: HostingSelector) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn git_sync_now(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
        ) -> Result<hyperion_types::gitsync::GitSyncLast, RpcError> {
            Ok(Default::default())
        }
        async fn git_sync_check(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::gitsync::GitSyncCheck, RpcError> {
            Ok(Default::default())
        }
        async fn git_sync_disconnect(&self, _: HostingSelector) -> Result<(), RpcError> {
            Ok(())
        }
        async fn snapshot_list(
            &self,
            _: HostingSelector,
        ) -> Result<Vec<hyperion_types::SnapshotSummary>, RpcError> {
            Ok(vec![])
        }
        async fn snapshot_now(&self, _: HostingSelector) -> Result<String, RpcError> {
            Ok(String::new())
        }
        async fn snapshot_overview(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::SnapshotOverview, RpcError> {
            Ok(Default::default())
        }
        async fn snapshot_delete(
            &self,
            _: HostingSelector,
            _: Vec<String>,
            _: bool,
        ) -> Result<u32, RpcError> {
            Ok(0)
        }
        async fn snapshot_diff(
            &self,
            _: HostingSelector,
            _: String,
            _: String,
        ) -> Result<hyperion_types::SnapshotDiff, RpcError> {
            Ok(Default::default())
        }
        async fn wp_mail_self_check(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_types::FtpCheckReport, RpcError> {
            Ok(Default::default())
        }
        async fn wp_mail_repair(
            &self,
            _: HostingSelector,
            _: bool,
        ) -> Result<hyperion_types::FtpCheckReport, RpcError> {
            Ok(Default::default())
        }
        async fn wp_mail_autofix_set(&self, _: HostingSelector, _: bool) -> Result<bool, RpcError> {
            Ok(true)
        }
        async fn wp_mail_override_set(
            &self,
            _: HostingSelector,
            _: String,
        ) -> Result<hyperion_types::FtpCheckReport, RpcError> {
            Ok(Default::default())
        }
        async fn package_activate(
            &self,
            _: HostingSelector,
            _: i64,
            _: Option<hyperion_types::ServicePackage>,
            _: Option<i64>,
            _: Option<hyperion_types::CustomPrice>,
        ) -> Result<hyperion_types::HostingPackage, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn package_set_valid_from(
            &self,
            _: HostingSelector,
            _: i64,
            _: i64,
        ) -> Result<hyperion_types::HostingPackage, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn package_set_price(
            &self,
            _: HostingSelector,
            _: i64,
            _: Option<hyperion_types::CustomPrice>,
            _: Option<hyperion_types::PlanPrice>,
        ) -> Result<hyperion_types::HostingPackage, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn package_cancel(
            &self,
            _: HostingSelector,
            _: i64,
        ) -> Result<hyperion_types::HostingPackage, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn package_enforce_tick(&self) -> Result<i64, RpcError> {
            Ok(0)
        }
        async fn care_report_preview(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_rpc::codec::CareReportMail, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn care_report_send(
            &self,
            _: HostingSelector,
        ) -> Result<hyperion_rpc::codec::CareReportMail, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn care_report_preview_range(
            &self,
            _: HostingSelector,
            _: i64,
            _: i64,
        ) -> Result<hyperion_rpc::codec::CareReportMail, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn care_report_send_range(
            &self,
            _: HostingSelector,
            _: i64,
            _: i64,
        ) -> Result<hyperion_rpc::codec::CareReportMail, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_config_get(&self) -> Result<hyperion_types::AcmeDnsConfig, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_config_set(
            &self,
            _: Option<String>,
            _: String,
            _: Option<String>,
            _: Option<String>,
            _: bool,
        ) -> Result<hyperion_types::AcmeDnsConfig, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_label_ensure(
            &self,
            _: Domain,
            _: Option<String>,
        ) -> Result<hyperion_types::AcmeDnsLabel, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_labels(&self) -> Result<Vec<hyperion_types::AcmeDnsLabel>, RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_label_mark(
            &self,
            _: Domain,
            _: bool,
            _: Option<String>,
        ) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_label_delete(&self, _: Domain) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_labels_delete_for_hosting(&self, _: String) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn backup_untracked_delete(&self, _: String) -> Result<(u64, i64), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_values_set(&self, _: String, _: Vec<String>) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_values_clear(&self, _: String) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_renew_report(
            &self,
            _: String,
            _: String,
            _: bool,
            _: String,
            _: i64,
            _: bool,
        ) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn acme_dns_zone_broken(&self, _: String) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
        async fn cert_set_delegated(&self, _: Domain, _: bool) -> Result<(), RpcError> {
            Err(RpcError::Internal {
                message: "not supported by this agent".into(),
            })
        }
    }

    async fn spawn(api: Arc<dyn AgentApi>) -> (PathBuf, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("s.sock");
        let srv = Server::bind(&path, api).await.expect("bind");
        tokio::spawn(srv.run());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        (path, dir)
    }

    /// What `tracing` wrote while `f` ran, at INFO and above.
    async fn logged_during<F: std::future::Future>(f: F) -> String {
        use std::sync::{Arc, Mutex};
        #[derive(Clone)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Arc::new(Mutex::new(Vec::new()));
        let sink = Sink(buf.clone());
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(sub);
        f.await;
        let out = buf.lock().unwrap().clone();
        String::from_utf8(out).unwrap()
    }

    /// A failing RPC used to leave no trace on the node: the error went back
    /// to the caller and only the panel's error page ever showed it.
    #[tokio::test]
    async fn dispatch_logs_a_failed_request_with_its_reason() {
        let log = logged_during(async {
            let req = Request::HostingCreate(HostingCreateReq {
                domain: Domain::parse("example.cz").expect("parse"),
                aliases: vec![],
                php_version: None,
                database: None,
                system_user: None,
                kind: "php".into(),
                proxy_upstream_url: None,
            });
            dispatch(Arc::new(EchoApi), req).await;
        })
        .await;
        assert!(log.contains("WARN"), "got: {log}");
        assert!(log.contains("HostingCreate"), "got: {log}");
        assert!(log.contains("not supported by this agent"), "got: {log}");
    }

    /// A refusal is logged too, as it answers "why did that click fail", but
    /// below WARN: it is the node doing its job.
    #[test]
    fn expected_refusals_log_below_warn() {
        let conflict = RpcError::Conflict {
            message: "suspended".into(),
        };
        assert_eq!(rpc_error_level(&conflict), tracing::Level::INFO);
        let missing = RpcError::NotFound {
            kind: "hosting".into(),
            id: "x".into(),
        };
        assert_eq!(rpc_error_level(&missing), tracing::Level::DEBUG);
    }

    #[tokio::test]
    async fn dispatch_stays_quiet_on_success() {
        let log = logged_during(async {
            dispatch(Arc::new(EchoApi), Request::HostingList).await;
        })
        .await;
        assert_eq!(log, "");
    }

    #[tokio::test]
    async fn agent_info_round_trip() {
        let (path, _d) = spawn(Arc::new(EchoApi)).await;
        let resp = hyperion_rpc_client::call(&path, Request::AgentInfo)
            .await
            .expect("call");
        match resp {
            Response::AgentInfo(info) => assert_eq!(info.hostname, "test"),
            other => panic!("bad resp: {other:?}"),
        }
    }

    #[tokio::test]
    async fn hosting_list_round_trip() {
        let (path, _d) = spawn(Arc::new(EchoApi)).await;
        let resp = hyperion_rpc_client::call(&path, Request::HostingList)
            .await
            .expect("call");
        match resp {
            Response::HostingList(v) => assert!(v.is_empty()),
            other => panic!("bad resp: {other:?}"),
        }
    }

    #[tokio::test]
    async fn error_response_round_trip() {
        let (path, _d) = spawn(Arc::new(EchoApi)).await;
        let resp = hyperion_rpc_client::call(
            &path,
            Request::HostingGet(HostingSelector::Domain(
                Domain::parse("example.cz").expect("parse"),
            )),
        )
        .await
        .expect("call");
        match resp {
            Response::Error(RpcError::NotFound { kind, id }) => {
                assert_eq!(kind, "hosting");
                assert_eq!(id, "x");
            }
            other => panic!("bad resp: {other:?}"),
        }
    }

    #[tokio::test]
    async fn socket_perms_are_0660() {
        let (path, _d) = spawn(Arc::new(EchoApi)).await;
        let m = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m, 0o660);
    }

    #[tokio::test]
    async fn many_concurrent_clients() {
        let (path, _d) = spawn(Arc::new(EchoApi)).await;
        let mut tasks = vec![];
        for _ in 0..32 {
            let p = path.clone();
            tasks.push(tokio::spawn(async move {
                hyperion_rpc_client::call(&p, Request::AgentInfo)
                    .await
                    .expect("call")
            }));
        }
        for t in tasks {
            let resp = t.await.expect("join");
            matches!(resp, Response::AgentInfo(_));
        }
    }
}
