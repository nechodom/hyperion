//! Shared test scaffolding: a permissive `AdapterPort` stub + a builder that
//! assembles a real `HostingService` / `AgentImpl` over an in-memory SQLite DB.
//! Used by the node-connection integration test so it drives the REAL dispatch
//! path (AgentImpl → HostingService → SQLite) behind the signed-RPC channel.

use async_trait::async_trait;
use hyperion_adapters::AdapterError;
use hyperion_core::{AgentImpl, HostingService, SecretsStore};
use hyperion_rpc::wire::DbCredentials;
use hyperion_rpc::AgentApi;
use hyperion_state::db::open_memory;
use hyperion_types::{CertInfo, DbProvision, HostingDetail, HostingId, PhpVersion};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

/// Permissive stub: all calls succeed, db_create returns plausible creds.
pub struct StubAdapters {
    uid_seq: AtomicU32,
}

impl StubAdapters {
    pub fn new() -> Self {
        Self {
            uid_seq: AtomicU32::new(2000),
        }
    }
}

impl Default for StubAdapters {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl hyperion_core::AdapterPort for StubAdapters {
    async fn ensure_user(&self, _: &str, _: &str) -> Result<u32, AdapterError> {
        Ok(self.uid_seq.fetch_add(1, Ordering::SeqCst))
    }
    async fn delete_user(&self, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn ensure_dirs(&self, _: &str, _: &str, _: &str, _: u32) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn remove_hosting_tree(&self, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn fpm_ensure(&self, _: &str, _: &str, _: PhpVersion) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn fpm_delete(&self, _: &str, _: PhpVersion) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn db_create(
        &self,
        engine: DbProvision,
        hosting_id: &HostingId,
        _domain: &str,
    ) -> Result<DbCredentials, AdapterError> {
        let h: String = hosting_id.as_str().chars().take(6).collect();
        Ok(DbCredentials {
            engine,
            db_name: format!("lm_{}_db", h),
            db_user: format!("lm_{}_u", h),
            password: "test-password-not-real".into(),
        })
    }
    async fn db_drop(&self, _: DbProvision, _: &str, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn acme_issue(&self, domain: &str, sans: &[String]) -> Result<CertInfo, AdapterError> {
        Ok(CertInfo {
            domain: domain.to_string(),
            sans: sans.to_vec(),
            issuer: "stub".into(),
            not_after: 1_900_000_000,
            fingerprint_sha256: "deadbeef".into(),
        })
    }
    async fn acme_delete(&self, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn nginx_write_vhost(&self, _: &HostingDetail) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn nginx_delete_vhost(&self, _: &str, _: Option<String>) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn nginx_write_htpasswd(&self, _: &str, _: &str, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn nginx_delete_htpasswd(&self, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn nginx_apply_suspended(
        &self,
        _: &str,
        _: Vec<String>,
        _: Option<String>,
    ) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn apply_php_limits(
        &self,
        _: &str,
        _: &str,
        _: Option<PhpVersion>,
        _: i64,
        _: i64,
        _: i64,
        _: i64,
    ) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn db_lock(&self, _: DbProvision, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn db_unlock(&self, _: DbProvision, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn linux_lock_login(&self, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn linux_unlock_login(&self, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn linux_login_expiry(&self, _: &str) -> Result<Option<String>, AdapterError> {
        Ok(Some(String::new()))
    }
    async fn linux_set_login_expiry(&self, _: &str, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn kill_user_procs(&self, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn wp_install_run(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &hyperion_types::WpInstallRequest,
    ) -> Result<String, AdapterError> {
        Ok("6.5.3".into())
    }
    async fn wp_plugin_list(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(Vec<hyperion_types::WpPlugin>, String), AdapterError> {
        Ok((vec![], "6.5.3".into()))
    }
    async fn wp_plugin_action(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &hyperion_types::WpPluginAction,
    ) -> Result<hyperion_types::WpPluginActionResult, AdapterError> {
        Ok(hyperion_types::WpPluginActionResult {
            state: "ok".into(),
            message: "stub".into(),
            output_tail: String::new(),
        })
    }
    async fn wp_cli(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: bool,
    ) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn wp_registration_get(
        &self,
        _: &str,
        _: &str,
    ) -> Result<hyperion_types::WpRegistrationView, AdapterError> {
        Ok(Default::default())
    }
    async fn wp_registration_set(&self, _: &str, _: &str, _: bool) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn wp_admin_users(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Vec<hyperion_types::wplogin::WpAdmin>, AdapterError> {
        Ok(vec![
            hyperion_types::wplogin::WpAdmin {
                id: 1,
                login: "admin".into(),
            },
            hyperion_types::wplogin::WpAdmin {
                id: 5,
                login: "second-admin".into(),
            },
        ])
    }
    async fn wp_login_store(
        &self,
        root_dir: &str,
        _: &str,
        ticket: hyperion_adapters::wplogin::Ticket,
    ) -> Result<(), AdapterError> {
        hyperion_adapters::wplogin::store(root_dir, None, &ticket).await
    }
    async fn wp_theme_list(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(Vec<hyperion_types::WpTheme>, String), AdapterError> {
        Ok((vec![], "6.5.3".into()))
    }
    async fn wp_install_base_theme(&self, _: &str, _: &str) -> Result<String, AdapterError> {
        Ok("twentytwentyfive".into())
    }
    async fn wp_cron_run(
        &self,
        _system_user: &str,
        _htdocs: &str,
    ) -> Result<(), hyperion_adapters::AdapterError> {
        Ok(())
    }
    async fn wp_core_check_update(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Vec<hyperion_types::WpCoreUpdate>, AdapterError> {
        Ok(vec![])
    }
    async fn wp_theme_action(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &hyperion_types::WpThemeAction,
    ) -> Result<hyperion_types::WpThemeActionResult, AdapterError> {
        Ok(hyperion_types::WpThemeActionResult {
            state: "ok".into(),
            message: "stub".into(),
            output_tail: String::new(),
        })
    }
    async fn wp_set_debug(
        &self,
        _: &str,
        _: &str,
        _: bool,
        _: bool,
        _: bool,
    ) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn wp_set_redis(
        &self,
        _: &str,
        _: &str,
        _: Option<hyperion_types::WpRedisConfig>,
    ) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn wp_debug_log_size(&self, _: &str) -> Result<i64, AdapterError> {
        Ok(0)
    }
    async fn redis_ensure_acl(&self, _: &str, _: &str, _: i64) -> Result<(), AdapterError> {
        Ok(())
    }
    async fn redis_delete_acl(&self, _: &str) -> Result<(), AdapterError> {
        Ok(())
    }
}

/// Assemble a real `AgentImpl` (HostingService over in-memory SQLite + stub
/// adapters) as `Arc<dyn AgentApi>`. The `TempDir` must be kept alive by the
/// caller for the lifetime of the agent (it backs the secrets store).
pub async fn build_agent() -> (Arc<dyn AgentApi>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = open_memory().await.expect("memory db");
    let secrets = Arc::new(SecretsStore::new(dir.path().join("secrets")));
    let svc = Arc::new(HostingService::<StubAdapters> {
        pool,
        adapters: Arc::new(StubAdapters::new()),
        secrets,
        paths: hyperion_core::HostingPaths::default(),
        permissions_autoheal: true,
        snapshots_enabled: false,
        fpm_own_masters: false,
        cpu_tracker: Default::default(),
        protection_mode: hyperion_types::ProtectionMode::Both,
        remote_backup: None,
        retention: hyperion_core::BackupRetention::default(),
        slack_default_webhook: None,
        acme_contact_email: "test@example.invalid".into(),
        email_config: None,
        email_default_to: None,
        fail2ban: hyperion_core::Fail2banConfig::default(),
        agent_config_path: None,
        update_cache: Arc::new(tokio::sync::RwLock::new(None)),
        current_git_sha: "dev-unknown".into(),
        cert_issue_locks: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        panel_progress: Arc::new(tokio::sync::RwLock::new(None)),
        master_rpc_signer: None,
        node_state_file: None,
        service_install_progress: Arc::new(tokio::sync::Mutex::new(
            hyperion_types::ServiceInstallStatus::default(),
        )),
        backup_progress: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        site_scan: Default::default(),
        docker_snapshot: Arc::new(tokio::sync::RwLock::new(None)),
        docker_log_gate: hyperion_core::service::new_docker_log_gate(),
    });
    let agent: Arc<dyn AgentApi> = Arc::new(AgentImpl::new(svc));
    (agent, dir)
}
