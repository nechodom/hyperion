//! A local panel for LOOKING at the UI, not a test.
//!
//! Reuses the same stub agent + real router the e2e tests use, but binds a
//! TCP port and sits there so the pages can be opened in a browser. Stub
//! adapters mean every action "succeeds" without touching the machine; the
//! in-memory database starts empty and is gone when this stops.
//!
//!     cargo test -p hyperion-web --test devserver -- --ignored --nocapture
//!
//! Login: kevin / secret-pw-1. `#[ignore]` so `cargo test` never blocks on it.
//!
//! The fixture below is a copy of the one in `web_e2e.rs`; a shared module
//! would be tidier, but this file is a tool, not a test, and pulling the e2e
//! harness apart to share it is not worth risking those tests for.
#![allow(dead_code)]

use async_trait::async_trait;
use hyperion_adapters::AdapterError;
use hyperion_auth::SessionSigner;
use hyperion_core::{AgentImpl, HostingService, SecretsStore};
use hyperion_rpc::AgentApi;
use hyperion_state::db::open_memory;
use hyperion_types::{CertInfo, DbProvision, HostingDetail, HostingId, PhpVersion};
use hyperion_web::admin_user::{self, AdminUser};
use hyperion_web::config::Config;
use hyperion_web::state::AppState;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

struct StubAdapters {
    uid_seq: AtomicU32,
    /// `DEVSERVER_SETUP=1`: the setup wizard's software install, faked on a
    /// clock — each component "takes" three seconds — so its progress page
    /// can be watched without touching the machine.
    stack: std::sync::Mutex<Option<(std::time::Instant, hyperion_adapters::setup_stack::JobSpec)>>,
    /// A pretend ModSecurity engine, so the Core Rule Set screens can be
    /// walked: absent until "Install" runs.
    modsec_installed: std::sync::atomic::AtomicBool,
}
impl StubAdapters {
    fn new() -> Self {
        Self {
            uid_seq: AtomicU32::new(3000),
            stack: std::sync::Mutex::new(None),
            // Present from the start: the real install's /usr-writable
            // preflight cannot pass on a dev machine.
            modsec_installed: std::sync::atomic::AtomicBool::new(true),
        }
    }
}

#[async_trait]
impl hyperion_core::AdapterPort for StubAdapters {
    /// A pretend ClamAV with its signatures and 5 GiB to spare, so the
    /// Antivirus page has a node that could run a pass. Nothing ever runs:
    /// "Run now" asks, and the stub's pass fails to list.
    async fn clamav_facts(&self) -> hyperion_adapters::integrity::ClamFacts {
        hyperion_adapters::integrity::ClamFacts {
            installed: true,
            db_present: true,
            mem_available: 5 << 30,
        }
    }
    async fn modsec_status(&self) -> hyperion_types::crs::ModsecStatus {
        let on = self.modsec_installed.load(Ordering::SeqCst);
        hyperion_types::crs::ModsecStatus {
            module: on,
            crs: on,
            crs_version: if on { "3.3.4".into() } else { String::new() },
            ..Default::default()
        }
    }
    async fn modsec_install(&self) -> Result<(), AdapterError> {
        self.modsec_installed.store(true, Ordering::SeqCst);
        Ok(())
    }
    async fn modsec_sync_http(&self, _need: bool) -> Result<bool, AdapterError> {
        Ok(true)
    }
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
        _: &str,
    ) -> Result<hyperion_rpc::wire::DbCredentials, AdapterError> {
        // The tail, not the head: ids are time-ordered, so sites created in
        // the same instant (the demo seed) share a prefix.
        let id = hosting_id.as_str();
        let h = &id[id.len().saturating_sub(6)..];
        Ok(hyperion_rpc::wire::DbCredentials {
            engine,
            db_name: format!("lm_{h}_db"),
            db_user: format!("lm_{h}_u"),
            password: "TEST-PASSWORD-DONT-USE".into(),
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
        if std::env::var_os("DEVSERVER_DEMO").is_none() {
            return Ok((vec![], "6.5.3".into()));
        }
        // (slug, name, version, status, latest — "" = up to date, auto-update)
        let demo = [
            (
                "akismet",
                "Akismet Anti-spam",
                "5.3.1",
                "active",
                "5.3.3",
                true,
            ),
            ("wordpress-seo", "Yoast SEO", "22.4", "active", "", true),
            (
                "woocommerce",
                "WooCommerce",
                "8.7.0",
                "active",
                "9.0.1",
                false,
            ),
            ("hello-dolly", "Hello Dolly", "1.7.2", "inactive", "", false),
            (
                "hyperion-mail",
                "Hyperion mail pin",
                "1.0",
                "must-use",
                "",
                false,
            ),
        ];
        let plugins = demo
            .iter()
            .map(
                |(slug, name, v, status, latest, auto)| hyperion_types::WpPlugin {
                    slug: (*slug).into(),
                    name: (*name).into(),
                    version: (*v).into(),
                    status: (*status).into(),
                    update_available: !latest.is_empty(),
                    latest_version: (*latest).into(),
                    auto_update: *auto,
                    auto_update_blocked: false,
                    auto_update_block_reason: None,
                },
            )
            .collect();
        Ok((plugins, "6.5.3".into()))
    }
    // Note: migration export/import don't go through AdapterPort — they
    // are higher-level service methods. No stub needed here.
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
    async fn wp_install_base_theme(&self, _: &str, _: &str) -> Result<String, AdapterError> {
        Ok("twentytwentyfive".into())
    }
    async fn wp_theme_list(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(Vec<hyperion_types::WpTheme>, String), AdapterError> {
        if std::env::var_os("DEVSERVER_DEMO").is_none() {
            return Ok((vec![], "6.5.3".into()));
        }
        let demo = [
            ("astra", "Astra", "4.6.8", "active", "4.7.0"),
            (
                "twentytwentyfour",
                "Twenty Twenty-Four",
                "1.1",
                "inactive",
                "",
            ),
        ];
        let themes = demo
            .iter()
            .map(|(slug, name, v, status, latest)| hyperion_types::WpTheme {
                slug: (*slug).into(),
                name: (*name).into(),
                version: (*v).into(),
                status: (*status).into(),
                update_available: !latest.is_empty(),
                latest_version: (*latest).into(),
            })
            .collect();
        Ok((themes, "6.5.3".into()))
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
        if std::env::var_os("DEVSERVER_DEMO").is_none() {
            return Ok(vec![]);
        }
        Ok(vec![hyperion_types::WpCoreUpdate {
            version: "6.6.2".into(),
            update_type: "major".into(),
        }])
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
    async fn setup_stack_start(
        &self,
        spec: &hyperion_adapters::setup_stack::JobSpec,
    ) -> Result<(), AdapterError> {
        *self.stack.lock().unwrap() = Some((std::time::Instant::now(), spec.clone()));
        Ok(())
    }
    async fn setup_stack_status(&self) -> hyperion_adapters::setup_stack::JobStatus {
        use hyperion_adapters::setup_stack::{JobState, JobStatus};
        let Some((t0, spec)) = self.stack.lock().unwrap().clone() else {
            return JobStatus {
                spec: None,
                state: JobState::Never,
                progress: Vec::new(),
                log_tail: String::new(),
            };
        };
        let step = (t0.elapsed().as_secs() / 3) as usize;
        let n = spec.components.len();
        let progress: Vec<(String, String)> = spec
            .components
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let st = if i < step {
                    "done"
                } else if i == step {
                    "running"
                } else {
                    "pending"
                };
                (c.clone(), st.to_string())
            })
            .collect();
        let log_tail = spec.components[..step.min(n)]
            .iter()
            .map(|c| format!("==> {c}: installed (devserver stub)\n"))
            .collect();
        let state = if step >= n {
            JobState::Finished {
                exit_code: 0,
                finished_at: spec.started_at + (n as i64) * 3,
            }
        } else {
            JobState::Running
        };
        JobStatus {
            spec: Some(spec),
            state,
            progress,
            log_tail,
        }
    }
    /// `DEVSERVER_DOCKER=1` pretends Docker 27 is installed, so turning the
    /// module on from `/docker` succeeds; otherwise this machine has none.
    async fn docker_read(
        &self,
        cmd: hyperion_adapters::docker::DockerCmd,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, hyperion_adapters::docker::DockerError> {
        use hyperion_adapters::docker::{DockerCmd, DockerError};
        if std::env::var_os("DEVSERVER_DOCKER").is_none() {
            return Err(DockerError::NotInstalled);
        }
        match cmd {
            DockerCmd::Version => {
                Ok(br#"{"Client":{"Version":"27.3.1"},"Server":{"Version":"27.3.1"}}"#.to_vec())
            }
            DockerCmd::BuildxVersion => Ok(b"github.com/docker/buildx v0.17.1 abc\n".to_vec()),
            _ => Err(DockerError::NotResponding),
        }
    }
    async fn current_hostname(&self) -> String {
        "vps-3f91a2".into()
    }
    async fn current_timezone(&self) -> String {
        "UTC".into()
    }
}

/// Start a stub hyperion-agent on a temp Unix socket. Returns the socket path
/// and the temp dir guard (drop it last).
async fn start_agent() -> (PathBuf, tempfile::TempDir) {
    let (path, dir, _svc) = start_agent_with_service().await;
    (path, dir)
}

type StubService = HostingService<StubAdapters>;

async fn start_agent_with_service() -> (PathBuf, tempfile::TempDir, Arc<StubService>) {
    let dir = tempfile::tempdir().expect("dir");
    // Setup mode saves the ACME contact into agent.toml; give it a scratch one.
    // The demo-nodes walk gets one too, so a node's Settings page can be read
    // and saved on the master row. `DEVSERVER_TEST_SITES=1` also marks this
    // server as a test server with a preview template, so the Test website
    // form has somewhere to put sites.
    let test_sites = std::env::var_os("DEVSERVER_TEST_SITES").is_some();
    let wants_toml = std::env::var_os("DEVSERVER_SETUP").is_some()
        || std::env::var_os("DEVSERVER_DEMO_NODES").is_some()
        || test_sites;
    let agent_toml = wants_toml.then(|| {
        let p = dir.path().join("agent.toml");
        let mut toml = String::from("[acme]\ncontact_email = \"\"\n");
        if test_sites {
            toml.push_str(
                "[cluster]\ntest_node_ids = \"local\"\ntest_domain_template = \"{name}.test.example.com\"\n",
            );
        }
        std::fs::write(&p, toml).expect("agent.toml");
        p
    });
    let pool = open_memory().await.expect("memory db");
    // A few library rows for the test form's picker. Rows only: the ZIPs
    // would live under /var/lib/hyperion, so an install reports them missing.
    if test_sites {
        for (kind, name) in [
            ("plugin", "seo-pack.zip"),
            ("plugin", "contact-forms.zip"),
            ("theme", "astra.zip"),
        ] {
            hyperion_state::wp_assets::insert(&pool, kind, name, name, 1024, name, 0, "kevin")
                .await
                .expect("seed wp asset");
        }
    }
    let secrets = Arc::new(SecretsStore::new(dir.path().join("secrets")));
    let svc = Arc::new(HostingService::<StubAdapters> {
        pool,
        adapters: Arc::new(StubAdapters::new()),
        secrets,
        // `DEVSERVER_FILES=1`: sites live under the scratch dir, so the file
        // manager has a real tree to list, edit and delete in. The demo
        // (`DEVSERVER_DEMO=1`) too: its "Log in to WordPress" looks for the
        // Hyperion plugin in a site's web root.
        paths: if std::env::var_os("DEVSERVER_FILES").is_some()
            || std::env::var_os("DEVSERVER_DEMO").is_some()
        {
            hyperion_core::HostingPaths {
                home_root: dir.path().join("home").display().to_string(),
                ..Default::default()
            }
        } else {
            hyperion_core::HostingPaths::default()
        },
        permissions_autoheal: true,
        snapshots_enabled: false,
        fpm_own_masters: false,
        cpu_tracker: Default::default(),
        protection_mode: hyperion_types::ProtectionMode::Both,
        remote_backup: devserver_ftp(),
        retention: hyperion_core::BackupRetention::default(),
        slack_default_webhook: None,
        acme_contact_email: "test@example.invalid".into(),
        email_config: None,
        email_default_to: None,
        fail2ban: hyperion_core::Fail2banConfig::default(),
        agent_config_path: agent_toml,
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
    let agent: Arc<dyn AgentApi> = Arc::new(AgentImpl::new(svc.clone()));
    let path = dir.path().join("agent.sock");
    let srv = hyperion_rpc_server::Server::bind(&path, agent)
        .await
        .expect("bind");
    tokio::spawn(srv.run());
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    (path, dir, svc)
}

fn build_app(agent_socket: PathBuf, admin: AdminUser) -> axum::Router {
    build_app_with_signer(
        agent_socket,
        admin,
        Arc::new(SessionSigner::new_random()),
        inactive_setup(),
    )
    .0
}

fn inactive_setup() -> Arc<hyperion_web::setup::SetupCtl> {
    Arc::new(hyperion_web::setup::SetupCtl::inactive(PathBuf::from(
        "/nonexistent/setup.json",
    )))
}

/// Same as [`build_app`] but lets the test keep a handle on the signer
/// so it can mint tokens that the app will accept as valid signatures.
/// Returned tuple is `(router, signer)`.
fn build_app_with_signer(
    agent_socket: PathBuf,
    admin: AdminUser,
    signer: Arc<SessionSigner>,
    setup: Arc<hyperion_web::setup::SetupCtl>,
) -> (axum::Router, Arc<SessionSigner>) {
    // The wizard's two-factor step is mandatory for real; show it that way.
    let enforce_2fa = setup.is_active();
    let cfg = Config::default();
    let csrf_key: [u8; 32] = {
        let mut k = [0u8; 32];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut k);
        k
    };
    let state = Arc::new(AppState {
        cfg: Config {
            web: hyperion_web::config::WebSection {
                secure_cookies: false, // test over plain HTTP
                ..cfg.web
            },
        },
        agent_socket,
        session: signer.clone(),
        csrf_key: Arc::new(csrf_key),
        admin_user: Arc::new(admin),
        ratelimit: Arc::new(hyperion_web::ratelimit::RateLimiter::new()),
        // Tests don't exercise remote dispatch — leave the signer
        // unset so any handler that wires it in later gets a clean
        // "remote disabled" error rather than a stub signature.
        master_rpc_signer: None,
        // Empty hostname ⇒ the enforce_panel_hostname middleware is
        // a no-op, so tests reach handlers regardless of Host header.
        panel_hostname: Arc::new(tokio::sync::RwLock::new(String::new())),
        // Fixtures log in as admins without enrolling 2FA — keep the
        // enforcement gate off so the existing flows render as before.
        enforce_admin_2fa: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(enforce_2fa)),
        // "master" = draw everything, matching how these fixtures were
        // written. Standalone only ever HIDES chrome, so this keeps the
        // existing assertions honest.
        deployment_mode: Arc::new(tokio::sync::RwLock::new("master".to_string())),
        ftp_password_handoff: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        error_handoff: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        wp_lists: Default::default(),
        caches: Default::default(),
        setup,
        cluster_sync: Default::default(),
        dns_probe: Default::default(),
    });
    // The login/2FA + enroll handlers extract `ConnectInfo<SocketAddr>` (real
    // peer IP for the rate-limit bucket). `.oneshot()` doesn't go through
    // `into_make_service_with_connect_info`, so inject a mock peer addr the same
    // way axum's own tests do — otherwise those handlers 500 on extraction.
    // No MockConnectInfo here: a real listener supplies the peer address.
    let router = hyperion_web::build_router(state);
    (router, signer)
}

/// `DEVSERVER_DEMO=1 DEVSERVER_FILES=1`: give the first demo site a web root
/// worth browsing — the awkward cases on purpose: names a URL has to encode,
/// dotfiles, a CRLF file, text that is not UTF-8, a private mode, a binary,
/// a symlink, a file over the inline cap and a folder with contents.
async fn seed_demo_files(svc: &Arc<StubService>) {
    use hyperion_rpc::wire::HostingSelector;
    use hyperion_validate::Domain;
    use std::os::unix::fs::PermissionsExt;

    let sel = HostingSelector::Domain(Domain::parse("studio-lumen.cz").expect("domain"));
    let root = std::path::PathBuf::from(svc.get(sel).await.expect("demo site").root_dir);
    let put = |rel: &str, body: &[u8]| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(&p, body).expect("write");
        p
    };
    std::fs::create_dir_all(&root).expect("htdocs");
    put(".htaccess", b"# BEGIN WordPress\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\n# END WordPress\n");
    put(
        ".user.ini",
        b"memory_limit = 256M\nupload_max_filesize = 64M\n",
    );
    put(".env", b"APP_ENV=production\n");
    put("index.php", b"<?php\n/**\n * Front to the WordPress application.\n */\ndefine( 'WP_USE_THEMES', true );\n\nrequire __DIR__ . '/wp-blog-header.php';\n");
    let cfg = put("wp-config.php", b"<?php\ndefine( 'DB_NAME', 'lumen' );\ndefine( 'WP_DEBUG', false );\n\t$table_prefix = 'wp_';\n");
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    put("README", b"Deployed by hand.\n");
    put("windows-notes.txt", b"line one\r\nline two\r\n");
    // "příloha" in Windows-1250.
    put(
        "stary-web.txt",
        &[0x70, 0xF8, 0xED, 0x6C, 0x6F, 0x68, 0x61, b'\n'],
    );
    put("a&b #1 +50%.txt", b"a name every link has to encode\n");
    put("p\u{159}\u{ed}loha.pdf", b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    put("favicon.ico", &[0, 0, 1, 0, 1, 0, 16, 16]);
    put("blob", &[1, 2, 0, 3]);
    put(
        "big.log",
        "one line of a long log\n".repeat(60_000).as_bytes(),
    );
    put("starts-blank.txt", b"\nthe first line is blank\n");
    put(
        "wp-content/themes/lumen/style.css",
        b"/* Theme Name: Lumen */\nbody { margin: 0; }\n",
    );
    put("wp-content/themes/lumen/functions.php", b"<?php\n");
    put(
        "wp-content/uploads/2026/11/logo.png",
        &[0x89, b'P', b'N', b'G', 0, 0],
    );
    put("wp-content/cache/page/index.html", b"<!doctype html>\n");
    std::fs::create_dir_all(root.join("Assets")).expect("mkdir");
    std::fs::create_dir_all(root.join("empty-folder")).expect("mkdir");
    let _ = std::os::unix::fs::symlink(root.join("index.php"), root.join("current"));
}

/// `DEVSERVER_DEMO=1`: "Log in to WordPress" in both of its states. The
/// WordPress demo sites get a `wp-content`, and `studio-lumen.cz` also the
/// Hyperion plugin's loader, so its WordPress tab offers the login and the
/// stub's two administrators to pick from. The others answer that the plugin
/// is not on the website.
async fn seed_demo_wp_login(svc: &Arc<StubService>) {
    use hyperion_rpc::wire::HostingSelector;
    use hyperion_validate::Domain;
    for domain in [
        "studio-lumen.cz",
        "pekarna-u-mostu.cz",
        "kavarna-sever.cz",
        "atelier-hora.com",
        "fit-centrum-brno.cz",
        "shop.zahrada-plus.cz",
    ] {
        let sel = HostingSelector::Domain(Domain::parse(domain).expect("domain"));
        let root = std::path::PathBuf::from(svc.get(sel).await.expect("demo site").root_dir);
        std::fs::create_dir_all(root.join("wp-content/mu-plugins")).expect("wp-content");
        if domain == "studio-lumen.cz" {
            std::fs::write(
                root.join("wp-content/mu-plugins")
                    .join(hyperion_adapters::wpplugin::LOADER_FILE),
                "<?php\n// Hyperion loader (devserver demo)\n",
            )
            .expect("plugin loader");
        }
    }
}

/// `DEVSERVER_DEMO=1`: fill the empty database with a handful of sites and a
/// few hours of plausible metrics, so the Dashboard and Stats pages have
/// something to draw (README screenshots). Pure inserts; nothing is sampled.
async fn seed_demo(svc: &Arc<StubService>) {
    use hyperion_rpc::wire::HostingCreateReq;
    use hyperion_validate::Domain;

    let sites = [
        ("studio-lumen.cz", Some(DbProvision::MariaDB)),
        ("pekarna-u-mostu.cz", Some(DbProvision::MariaDB)),
        ("kavarna-sever.cz", Some(DbProvision::MariaDB)),
        ("atelier-hora.com", Some(DbProvision::MariaDB)),
        ("fit-centrum-brno.cz", Some(DbProvision::MariaDB)),
        ("docs.example.org", None),
        ("shop.zahrada-plus.cz", Some(DbProvision::MariaDB)),
    ];
    let mut ids = Vec::new();
    for (domain, db) in sites {
        let created = svc
            .create(HostingCreateReq {
                domain: Domain::parse(domain).expect("domain"),
                aliases: vec![],
                php_version: Some(PhpVersion::V8_3),
                database: db,
                system_user: None,
                kind: "php".into(),
                proxy_upstream_url: None,
            })
            .await
            .expect("demo create");
        ids.push(created.id.as_str().to_string());
    }
    let pool = &svc.pool;
    // One suspended site, so the state dots are not all green.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // A reverse proxy and a redirect, so their shorter detail pages can be
    // walked. Neither joins `ids`: the rest of the seed counts on the seven
    // above.
    svc.create(HostingCreateReq {
        domain: Domain::parse("app.example.net").expect("domain"),
        aliases: vec![],
        php_version: None,
        database: None,
        system_user: None,
        kind: "reverse_proxy".into(),
        proxy_upstream_url: Some("http://127.0.0.1:9000".into()),
    })
    .await
    .expect("demo proxy");
    let old = svc
        .create(HostingCreateReq {
            domain: Domain::parse("old.example.net").expect("domain"),
            aliases: vec![],
            php_version: None,
            database: None,
            system_user: None,
            kind: "redirect".into(),
            proxy_upstream_url: None,
        })
        .await
        .expect("demo redirect");
    let to = hyperion_types::VhostOptions {
        redirect_url: "https://www.example.org/".into(),
        redirect_code: 301,
        redirect_preserve_path: true,
        ..Default::default()
    };
    hyperion_state::hostings::set_vhost_options(pool, &old.id, &to, None, now)
        .await
        .expect("demo redirect address");
    // One WordPress site the automatic max_children has raised, whose full
    // pool reached visitors; another whose pool filled up unnoticed.
    {
        use hyperion_types::{phpworkers, wpcron};
        let raised = hyperion_types::HostingId(ids[0].clone());
        let mut limits = hyperion_types::HostingLimits::defaults();
        limits.php_max_children = 9;
        svc.set_limits(
            hyperion_rpc::wire::HostingSelector::Id(raised.clone()),
            limits,
        )
        .await
        .expect("limits");
        let auto = phpworkers::AutoState {
            base: 5,
            last_full_at: now - 3_600,
            last_change_at: now - 3_600,
            ..Default::default()
        };
        let mut hurt = phpworkers::State::default();
        hurt.record(now - 3_600, 6);
        hurt.record_impact(now - 3_600, 4, 11);
        let mut quiet = phpworkers::State::default();
        quiet.record(now - 2 * 3_600, 5);
        let cron = wpcron::State {
            last_ok_at: now - 120,
            ..Default::default()
        };
        for (id, key, value) in [
            (&ids[0], phpworkers::KV_AUTO_STATE, auto.to_json()),
            (&ids[0], phpworkers::KV_STATE, hurt.to_json()),
            (&ids[0], wpcron::KV_STATE, cron.to_json()),
            (&ids[1], phpworkers::KV_STATE, quiet.to_json()),
        ] {
            hyperion_state::hosting_kv::set(pool, id, key, &value, now)
                .await
                .expect("kv");
        }
    }
    sqlx::query("UPDATE hostings SET state = 'suspended' WHERE id = ?")
        .bind(&ids[5])
        .execute(pool)
        .await
        .expect("suspend");
    sqlx::query(
        "INSERT INTO hosting_suspension (hosting_id, suspended_at, suspended_by) VALUES (?, ?, 'manual')",
    )
    .bind(&ids[5])
    .bind(now - 3 * 86_400)
    .execute(pool)
    .await
    .expect("suspension");

    // Profiles & limits: three plan tiers, most sites on one of them.
    {
        use hyperion_state::profiles::{insert, upsert_apply, NewProfile};
        let tiers = [
            NewProfile {
                name: "Basic".into(),
                description: "Small business sites".into(),
                php_memory_mb: 256,
                php_max_exec_secs: 60,
                php_max_children: 5,
                php_max_requests: 500,
                db_max_connections: 20,
                disk_hard_mb: Some(2048),
                disk_soft_mb: Some(1536),
                expiry_grace_days: 30,
                expiry_warning_offsets: "30,7,1".into(),
                price_minor: Some(19_900),
                price_currency: Some("CZK".into()),
                price_interval: Some("monthly".into()),
                quota_exceed_action: "notify".into(),
                backup_cadence: "weekly".into(),
                backup_keep_days: 30,
                default_php_version: Some("8.3".into()),
                ..NewProfile::default()
            },
            NewProfile {
                name: "WordPress Pro".into(),
                description: "WooCommerce and busier WordPress".into(),
                php_memory_mb: 512,
                php_max_exec_secs: 120,
                php_max_children: 20,
                php_max_requests: 1000,
                db_max_connections: 60,
                disk_hard_mb: Some(10_240),
                disk_soft_mb: Some(8192),
                expiry_grace_days: 30,
                expiry_warning_offsets: "30,7,1".into(),
                price_minor: Some(59_900),
                price_currency: Some("CZK".into()),
                price_interval: Some("monthly".into()),
                quota_exceed_action: "suspend".into(),
                backup_cadence: "daily".into(),
                backup_keep_days: 14,
                backup_keep_last: 3,
                default_php_version: Some("8.3".into()),
                default_db_engine: Some("mariadb".into()),
                wp_plugins: "akismet!\nwordpress-seo!\nwp-mail-smtp".into(),
                wp_themes: "astra!".into(),
                ..NewProfile::default()
            },
            NewProfile {
                name: "Static".into(),
                php_memory_mb: 128,
                php_max_exec_secs: 30,
                php_max_children: 2,
                php_max_requests: 500,
                db_max_connections: 5,
                expiry_grace_days: 14,
                expiry_warning_offsets: "14,3".into(),
                quota_exceed_action: "notify".into(),
                backup_cadence: "off".into(),
                default_db_engine: Some("none".into()),
                ..NewProfile::default()
            },
        ];
        let mut pids = Vec::new();
        for t in &tiers {
            pids.push(insert(pool, t, now - 90 * 86_400).await.expect("profile"));
        }
        for (n, id) in ids.iter().enumerate() {
            let pid = match n {
                0 | 1 | 5 => pids[0],
                2 | 3 | 4 | 6 => pids[1],
                _ => continue,
            };
            // The price snapshot and a billing clock, spread over the month
            // so the payments calendar has something on several days.
            let price = if pid == pids[0] { 19_900 } else { 59_900 };
            upsert_apply(
                pool,
                &HostingId(id.clone()),
                Some(pid),
                Some(price),
                Some("CZK"),
                Some("monthly"),
                Some(now + (n as i64 * 4 + 2) * 86_400),
                None,
                None,
                now - 30 * 86_400,
            )
            .await
            .expect("profile apply");
        }
        // Own calendar entries: a website hosted elsewhere, a licence, a date.
        let entry = |name: &str, kind: &str, date: &str, repeat: &str, amount: Option<i64>| {
            hyperion_types::CalendarEntryInput {
                name: name.into(),
                kind: kind.into(),
                date: date.into(),
                repeat: repeat.into(),
                amount_minor: amount,
                currency: amount.map(|_| "CZK".into()),
                note: String::new(),
            }
        };
        hyperion_state::calendar_entries::insert_all(
            pool,
            &[
                entry(
                    "stary-web.cz — other provider",
                    "hosting",
                    "2026-01-18",
                    "yearly",
                    Some(149_000),
                ),
                entry(
                    "Elementor Pro licence",
                    "event",
                    "2026-03-07",
                    "yearly",
                    Some(499_000),
                ),
                entry("Quarterly review", "event", "2026-01-12", "quarterly", None),
            ],
            now,
        )
        .await
        .expect("calendar entries");
    }

    // Hostings-list facts: WordPress on most sites, certificates at a mix
    // of ages (one expiring, one self-signed), backups with one failure,
    // one site in maintenance.
    for (n, id) in ids.iter().enumerate() {
        if n != 5 {
            sqlx::query(
                "INSERT INTO wp_installs (hosting_id, site_url, wp_version, installed_at, last_pack_hash) \
                 VALUES (?, 'https://x', ?, ?, 'demo')",
            )
            .bind(id)
            .bind(if n == 3 { "6.5.5" } else { "6.6.2" })
            .bind(now - 40 * 86_400)
            .execute(pool)
            .await
            .expect("wp");
        }
    }
    // WordPress updates page: one site in every state the page sorts by.
    {
        use hyperion_core::wp_updates::{outdated_finding, AutoUpdateSkip, SkipMap};
        use hyperion_types::{WpCoreUpdate, WpVulnScanResult};
        let core = |v: &str, t: &str| WpCoreUpdate {
            version: v.into(),
            update_type: t.into(),
        };
        let scan =
            |findings, checked, core_version: &str, core_updates, auto_updated| WpVulnScanResult {
                findings,
                checked,
                core_version: core_version.into(),
                core_checked: true,
                core_updates,
                auto_updated,
                ..Default::default()
            };
        let kv = |id: &str, key: &str, value: String| {
            let id = id.to_string();
            let key = key.to_string();
            async move {
                hyperion_state::hosting_kv::set(pool, &id, &key, &value, now)
                    .await
                    .expect("demo kv");
            }
        };
        let stored = |scanned_at: i64, result: WpVulnScanResult, failed_at: i64, error: &str| {
            serde_json::json!({
                "scanned_at": scanned_at,
                "result": result,
                "failed_at": failed_at,
                "error": error,
            })
            .to_string()
        };
        // studio-lumen.cz — up to date.
        kv(
            &ids[0],
            "vuln_scan",
            stored(now - 5 * 3600, scan(vec![], 14, "6.6.2", vec![], 1), 0, ""),
        )
        .await;
        // kavarna-sever.cz — a minor held back: auto-update is off. (A site
        // on the Backup-only plan: the Care plan forces auto-update on, and
        // its drift tick would put the switch straight back.)
        kv(
            &ids[2],
            "vuln_scan",
            stored(
                now - 5 * 3600,
                scan(
                    vec![outdated_finding(
                        "wordpress-seo",
                        "Yoast SEO",
                        "plugin",
                        "22.4",
                        "22.6",
                    )],
                    9,
                    "6.6.2",
                    vec![],
                    0,
                ),
                0,
                "",
            ),
        )
        .await;
        kv(&ids[2], "wp_auto_update", "off".into()).await;
        // pekarna-u-mostu.cz — applies itself; one plugin failed once.
        kv(
            &ids[1],
            "vuln_scan",
            stored(
                now - 5 * 3600,
                scan(
                    vec![
                        outdated_finding("astra", "Astra", "theme", "4.6.8", "4.7.0"),
                        outdated_finding(
                            "wpforms-lite",
                            "WPForms Lite",
                            "plugin",
                            "1.8.7",
                            "1.8.8",
                        ),
                    ],
                    11,
                    "6.6.2",
                    vec![],
                    3,
                ),
                0,
                "",
            ),
        )
        .await;
        let mut skips = SkipMap::new();
        skips.insert(
            "wpforms-lite".into(),
            AutoUpdateSkip {
                fail_count: 1,
                first_failed_at: now - 5 * 3600,
                last_failed_at: now - 5 * 3600,
                paused_until: 0,
                last_error: "Download failed. cURL error 28: Operation timed out".into(),
            },
        );
        kv(
            &ids[1],
            "wp_update_skips",
            serde_json::to_string(&skips).unwrap(),
        )
        .await;
        // atelier-hora.com — a paused commercial plugin + core behind.
        kv(
            &ids[3],
            "vuln_scan",
            stored(
                now - 6 * 3600,
                scan(
                    vec![outdated_finding(
                        "advanced-custom-fields-pro",
                        "ACF Pro",
                        "plugin",
                        "6.2.0",
                        "6.3.1",
                    )],
                    17,
                    "6.5.5",
                    vec![core("6.6.2", "major"), core("6.5.6", "minor")],
                    0,
                ),
                0,
                "",
            ),
        )
        .await;
        let mut skips = SkipMap::new();
        skips.insert(
            "advanced-custom-fields-pro".into(),
            AutoUpdateSkip {
                fail_count: 2,
                first_failed_at: now - 2 * 86_400,
                last_failed_at: now - 86_400,
                paused_until: now + 29 * 86_400,
                last_error: "Download failed. Unauthorized".into(),
            },
        );
        kv(
            &ids[3],
            "wp_update_skips",
            serde_json::to_string(&skips).unwrap(),
        )
        .await;
        // fit-centrum-brno.cz — the last check could not read the site.
        kv(
            &ids[4],
            "vuln_scan",
            stored(
                now - 29 * 3600,
                scan(vec![], 8, "6.6.2", vec![], 0),
                now - 5 * 3600,
                "plugins: Error establishing a database connection",
            ),
        )
        .await;
        // shop.zahrada-plus.cz — majors waiting, a minor for tonight.
        kv(
            &ids[6],
            "vuln_scan",
            stored(
                now - 5 * 3600,
                scan(
                    vec![
                        outdated_finding("woocommerce", "WooCommerce", "plugin", "8.7.0", "9.0.1"),
                        outdated_finding("elementor", "Elementor", "plugin", "3.24.7", "4.0.2"),
                        outdated_finding(
                            "akismet",
                            "Akismet Anti-spam",
                            "plugin",
                            "5.3.1",
                            "5.3.3",
                        ),
                    ],
                    23,
                    "6.6.2",
                    vec![],
                    2,
                ),
                0,
                "",
            ),
        )
        .await;
    }
    let cert_days = [71_i64, 54, 9, 63, 80, 30, 44];
    for (n, (domain, _)) in sites.iter().enumerate() {
        sqlx::query(
            "INSERT INTO certificates (domain, issued_at, not_after, cert_path, key_path, issuer) \
             VALUES (?, ?, ?, '/c', '/k', ?) \
             ON CONFLICT(domain) DO UPDATE SET not_after = excluded.not_after, issuer = excluded.issuer",
        )
        .bind(domain)
        .bind(now - 20 * 86_400)
        .bind(now + cert_days[n] * 86_400)
        .bind(if n == 6 { "self-signed" } else { "letsencrypt" })
        .execute(pool)
        .await
        .expect("cert");
    }
    for (n, id) in ids.iter().enumerate() {
        let started = now - (n as i64 + 1) * 5 * 3600;
        let state = if n == 4 { "failed" } else { "ok" };
        sqlx::query(
            "INSERT INTO backup_runs (hosting_id, started_at, finished_at, state) VALUES (?, ?, ?, ?)",
        )
        .bind(id)
        .bind(started)
        .bind(started + 300)
        .bind(state)
        .execute(pool)
        .await
        .expect("backup");
    }
    // Backups taken before automatic updates: one whose batch went in
    // cleanly (deleted 24h after the updates), one held (it did not).
    sqlx::query(
        "UPDATE backup_runs SET purpose = 'pre-update', held = 0, delete_at = ? WHERE hosting_id = ?",
    )
    .bind(now + 18 * 3600 + 600)
    .bind(&ids[0])
    .execute(pool)
    .await
    .expect("pre-update released");
    sqlx::query("UPDATE backup_runs SET purpose = 'pre-update', held = 1 WHERE hosting_id = ?")
        .bind(&ids[1])
        .execute(pool)
        .await
        .expect("pre-update held");
    sqlx::query("UPDATE hostings SET maintenance_mode = 1 WHERE id = ?")
        .bind(&ids[2])
        .execute(pool)
        .await
        .expect("maintenance");

    // Smooth-ish noise: a couple of sines plus a deterministic jitter.
    let wave = |i: f64, a: f64, b: f64| {
        (i / a).sin() * 0.5 + (i / b).sin() * 0.3 + ((i * 12.9898).sin() * 43_758.545).fract() * 0.4
    };

    // Per-hosting hourly usage for the last 24 h.
    let weights = [9.0, 4.0, 2.5, 6.0, 3.0, 0.4, 7.5];
    let disk_gib = [3.4, 1.2, 0.8, 5.1, 1.9, 0.3, 4.6];
    for (n, id) in ids.iter().enumerate() {
        for h in 0..24 {
            let t = now - h * 3600;
            let period = chrono::DateTime::from_timestamp(t, 0)
                .unwrap()
                .format("%Y-%m-%d-%H")
                .to_string();
            let day = 0.6 + 0.4 * ((h as f64 - 6.0) / 24.0 * std::f64::consts::TAU).cos();
            let w = weights[n] * day * (1.0 + 0.2 * wave(h as f64 + n as f64 * 7.0, 2.0, 5.0));
            sqlx::query(
                "INSERT INTO hosting_usage (hosting_id, period, disk_used_bytes, inodes_used, \
                 bw_out_bytes, php_requests, mem_rss_bytes, cpu_pct_x100) VALUES (?,?,?,?,?,?,?,?)",
            )
            .bind(id)
            .bind(&period)
            .bind((disk_gib[n] * 1_073_741_824.0) as i64)
            .bind((disk_gib[n] * 9_000.0) as i64)
            .bind((w * 38_000_000.0) as i64)
            .bind((w * 410.0) as i64)
            .bind(((80.0 + w * 30.0) * 1_048_576.0) as i64)
            .bind((w * 60.0) as i64)
            .execute(pool)
            .await
            .expect("usage");
        }
    }

    // Thirteen more days of hourly requests, so a website's Activity tab
    // draws its 14-day chart. Traffic columns only, as the sampler's own
    // backfill writes them. The last site is left with one day, so the
    // "counting started recently" state can be seen too.
    for (n, id) in ids.iter().enumerate().take(6) {
        for h in 24..(14 * 24) {
            let t = now - h * 3600;
            let period = chrono::DateTime::from_timestamp(t, 0)
                .unwrap()
                .format("%Y-%m-%d-%H")
                .to_string();
            let day = 0.6 + 0.4 * ((h as f64 - 6.0) / 24.0 * std::f64::consts::TAU).cos();
            // A slow week-long swell, so the days differ.
            let week = 1.0 + 0.35 * ((h as f64) / 168.0 * std::f64::consts::TAU).sin();
            let w =
                weights[n] * day * week * (1.0 + 0.2 * wave(h as f64 + n as f64 * 7.0, 2.0, 5.0));
            hyperion_state::limits::upsert_usage_traffic(
                pool,
                &hyperion_types::HostingId(id.clone()),
                &period,
                0,
                (w * 38_000_000.0) as i64,
                (w * 410.0) as i64,
            )
            .await
            .expect("usage history");
        }
    }

    // A day of uptime checks, one every five minutes, so Monitoring draws
    // its hour bars: mostly answered, one slow hour, one site that stopped
    // answering half an hour ago, and one whose checks began six hours ago
    // (the hours before that are "no check").
    for (n, id) in ids.iter().enumerate().take(6) {
        let hid = hyperion_types::HostingId(id.clone());
        let first = if n == 5 { 6 * 12 } else { 24 * 12 };
        for k in 0..first {
            let at = now - k * 300;
            let hours_ago = k / 12;
            let down = (n == 4 && k < 6) || (n == 2 && hours_ago == 9 && k % 12 < 2);
            let slow = n == 3 && hours_ago == 4;
            let ms = if slow {
                1900 + (k % 5) * 40
            } else {
                180 + (n as i64) * 60 + (k % 7) * 11
            };
            hyperion_state::monitors::insert_sample(
                pool,
                &hid,
                at,
                !down,
                Some(if down { 502 } else { 200 }),
                if down { 0 } else { ms },
                down.then_some("HTTP 502"),
            )
            .await
            .expect("monitor sample");
        }
    }

    // Two finished jobs on the first site, for its "What happened" list.
    for (jid, kind, ago, ok) in [
        ("01JDEMOJOBBACKUP0000000001", "backup", 7 * 3600, true),
        ("01JDEMOJOBBACKUP0000000002", "backup", 31 * 3600, false),
    ] {
        hyperion_state::jobs::start(
            pool,
            hyperion_state::jobs::StartReq {
                id: jid,
                kind,
                target: Some("studio-lumen.cz"),
                payload_json: "{}",
                actor_uid: 0,
                actor_label: "scheduler",
                started_at: now - ago,
            },
        )
        .await
        .expect("demo job");
        hyperion_state::jobs::finish(
            pool,
            jid,
            ok,
            (!ok).then_some("the backup disk was full"),
            now - ago + 130,
        )
        .await
        .expect("demo job end");
    }

    // Five-minute per-site history behind the /stats range picker.
    let users = hyperion_state::hostings::system_users_by_hosting(pool)
        .await
        .expect("users");
    for (n, id) in ids.iter().enumerate() {
        for k in 1..=576i64 {
            let at = now - k * 300;
            let w = weights[n] * (1.0 + 0.6 * wave(k as f64 + n as f64 * 13.0, 3.0, 17.0));
            hyperion_state::usage_samples::insert(
                pool,
                &hyperion_state::usage_samples::UsageSample {
                    hosting_id: hyperion_types::HostingId(id.clone()),
                    at,
                    cpu_busy_jiffies: (w * 600.0) as i64,
                    cpu_total_jiffies: 120_000,
                    cpu_peak_x100: (w * 200.0) as i64,
                    mem_rss_bytes: ((80.0 + w * 60.0) * 1_048_576.0) as i64,
                    bw_in_bytes: (w * 400_000.0) as i64,
                    bw_out_bytes: (w * 3_200_000.0) as i64,
                    requests: (w * 35.0) as i64,
                },
            )
            .await
            .expect("sample");
        }
    }
    seed_demo_cpu(
        svc,
        users.into_iter().map(|(id, (_, uid))| (id, uid)).collect(),
        &ids,
        &weights,
    );

    // Node samples every 5 minutes for the last 8 hours.
    let mem_total: i64 = 8 * 1024 * 1024;
    let disk_total: i64 = 160 * 1_073_741_824;
    let hostings_disk: i64 = (disk_gib.iter().sum::<f64>() * 1_073_741_824.0) as i64;
    for k in 0..96i64 {
        let i = (96 - k) as f64;
        let t = now - k * 300;
        let load = (0.45 + 0.35 * wave(i, 3.0, 11.0)).max(0.05);
        let mem = 0.52 + 0.06 * wave(i, 5.0, 17.0);
        let cpu = (load * 22.0).min(100.0);
        let tx = (180_000.0 + 120_000.0 * wave(i, 2.5, 9.0)).max(20_000.0);
        sqlx::query(
            "INSERT INTO node_metrics (sampled_at, hostings_count, hostings_active, \
             hostings_suspended, hostings_failed, total_disk_bytes, total_bw_out_24h, \
             total_requests_24h, loadavg_1m_x100, mem_total_kib, mem_used_kib, uptime_secs, \
             cpu_pct_x100, swap_total_kib, swap_used_kib, psi_cpu_x100, psi_mem_x100, \
             psi_io_x100, net_rx_bps, net_tx_bps, hostings_disk_bytes, node_disk_total_bytes) \
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(t)
        .bind(7)
        .bind(6)
        .bind(1)
        .bind(0)
        .bind(hostings_disk + 21 * 1_073_741_824)
        .bind((tx * 86_400.0 * 0.35) as i64)
        .bind(86_000 + (wave(i, 4.0, 13.0) * 9_000.0) as i64)
        .bind((load * 100.0) as i64)
        .bind(mem_total)
        .bind((mem * mem_total as f64) as i64)
        .bind(41 * 86_400 + 3 * 3600 - k * 300)
        .bind((cpu * 100.0) as i64)
        .bind(2 * 1024 * 1024)
        .bind(96 * 1024)
        .bind((load * 30.0) as i64)
        .bind(0)
        .bind((load * 12.0) as i64)
        .bind((tx * 0.3) as i64)
        .bind(tx as i64)
        .bind(hostings_disk)
        .bind(disk_total)
        .execute(pool)
        .await
        .expect("node_metrics");
    }

    // Background jobs: two running, a fresh failure, and a few days of history.
    // (id, kind, target, state, step, pct, error, started N secs ago, took N secs)
    type DemoJob<'a> = (
        &'a str,
        &'a str,
        Option<&'a str>,
        &'a str,
        &'a str,
        i64,
        Option<&'a str>,
        i64,
        i64,
    );
    let jobs: [DemoJob; 9] = [
        ("j-run-1", "hosting_backup", Some("studio-lumen.cz"), "running", "Packing files", 42, None, 95, 0),
        ("j-run-2", "acme_issue", Some("kavarna-sever.cz"), "running", "Waiting for HTTP-01 validation", 70, None, 20, 0),
        ("j-fail-1", "migration", Some("atelier-hora.com"), "failed", "Copying database", 55, Some("rsync: connection unexpectedly closed (0 bytes received so far) [sender]\nrsync error: error in rsync protocol data stream (code 12)"), 3 * 3600, 240),
        ("j-done-1", "wp_install", Some("pekarna-u-mostu.cz"), "done", "Done", 100, None, 5 * 3600, 48),
        ("j-done-2", "post_create_setup", Some("pekarna-u-mostu.cz"), "done", "Done", 100, None, 5 * 3600 + 120, 12),
        ("j-done-3", "cert_renew_all", Some("7 certificates"), "done", "Renewed 7, skipped 0", 100, None, 30 * 3600, 95),
        ("j-done-4", "hosting_clone", Some("shop.zahrada-plus.cz"), "done", "Done", 100, None, 31 * 3600, 410),
        ("j-canc-1", "panel_import", Some("CloudPanel @ 10.0.0.4"), "cancelled", "Cancelled by operator", 30, None, 50 * 3600, 60),
        ("j-done-5", "profile_apply", Some("fit-centrum-brno.cz"), "done", "Applied", 100, None, 4 * 86_400, 7),
    ];
    for (id, kind, target, state, step, pct, err, ago, took) in jobs {
        let started = now - ago;
        let finished = (state != "running").then_some(started + took);
        sqlx::query(
            "INSERT INTO jobs (id, kind, target, state, step_label, progress_pct, substeps_json, \
             log_tail, error, payload_json, actor_uid, actor_label, started_at, updated_at, finished_at) \
             VALUES (?,?,?,?,?,?,'[]',?,?,'{}',1,'kevin',?,?,?)",
        )
        .bind(id)
        .bind(kind)
        .bind(target)
        .bind(state)
        .bind(step)
        .bind(pct)
        .bind(format!("[{kind}] started\n[{kind}] {step}\n"))
        .bind(err)
        .bind(started)
        .bind(finished.unwrap_or(now))
        .bind(finished)
        .execute(pool)
        .await
        .expect("jobs");
    }

    // Care packages: two plans on sale, one retired, held by most sites;
    // part of this month's checks ticked so the roster has both states.
    {
        use hyperion_types::package::{
            BackupCadence, FeatureToggle, PackageFeatures, ReportCadence,
        };
        use hyperion_types::PackageInput;
        let care = svc
            .package_create(PackageInput {
                name: "Care plan".into(),
                description:
                    "WordPress updates, daily backups, uptime monitoring and a monthly report."
                        .into(),
                price_minor: Some(49_000),
                price_currency: Some("Kč".into()),
                price_interval: Some("monthly".into()),
                letters_lang: "cs".into(),
                features: PackageFeatures {
                    wp_auto_update: FeatureToggle::On,
                    monitoring: FeatureToggle::On,
                    integrity_scan: FeatureToggle::On,
                    backup_cadence: BackupCadence::Daily,
                    backup_keep_days: 30,
                    report_cadence: ReportCadence::Monthly,
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .expect("care plan");
        let basic = svc
            .package_create(PackageInput {
                name: "Backup only".into(),
                description: "Weekly off-site backups.".into(),
                price_minor: Some(150_000),
                price_currency: Some("Kč".into()),
                price_interval: Some("yearly".into()),
                report_omit: "attacks,traffic,performance,uptime".into(),
                features: PackageFeatures {
                    backup_cadence: BackupCadence::Weekly,
                    report_cadence: ReportCadence::Quarterly,
                    hardening: FeatureToggle::Off,
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .expect("backup plan");
        svc.package_create(PackageInput {
            name: "Legacy support".into(),
            enabled: false,
            features: PackageFeatures {
                monitoring: FeatureToggle::On,
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .expect("legacy plan");
        let holders = [
            (0, &care),
            (1, &care),
            (2, &basic),
            (3, &care),
            (4, &care),
            (6, &basic),
        ];
        for (n, pkg) in holders {
            let sel = hyperion_rpc::wire::HostingSelector::Id(HostingId(ids[n].clone()));
            // One site (atelier-hora.com) pays a price of its own, so the
            // card's "custom price" mark and the roster's can be looked at.
            let custom_price = (n == 3).then(|| hyperion_types::CustomPrice {
                price_minor: Some(39_000),
                price_interval: Some("monthly".into()),
            });
            let _ = svc
                .package_activate(
                    sel,
                    pkg.id,
                    Some(pkg.clone()),
                    Some(now - (n as i64 + 2) * 40 * 86_400),
                    custom_price,
                )
                .await;
        }
        let period = hyperion_types::care_check::period_key(now);
        let live = hyperion_types::care_check::builtin_check_items();
        for (n, ticks) in [(0usize, 4usize), (1, 4), (3, 2)] {
            let mut checks = hyperion_types::care_check::CareServiceChecks::parse("");
            for item in live.iter().take(ticks) {
                checks.record(&period, &item.id, true, "kevin", "", now, &live);
            }
            sqlx::query("INSERT INTO hosting_kv (hosting_id, key, value, updated_at) VALUES (?, 'care_service_checks', ?, ?)")
                .bind(&ids[n])
                .bind(checks.to_json())
                .bind(now)
                .execute(pool)
                .await
                .expect("care checks");
        }
    }

    // Email log: alerts, customer letters and a test send, with one relay
    // outage and one row in the old `Debug` SMTP-code format.
    // (hosting index, kind, state, to, subject, error, reply, secs ago)
    type DemoMail<'a> = (
        Option<usize>,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        Option<&'a str>,
        Option<&'a str>,
        i64,
    );
    let mails: [DemoMail; 9] = [
        (Some(4), "monitor", "failed", "ops@digitalka.cz", "DOWN: fit-centrum-brno.cz is not responding", Some("smtp send: Connection error: Connection refused (os error 111)"), None, 25 * 60),
        (Some(4), "monitor", "ok", "ops@digitalka.cz", "UP: fit-centrum-brno.cz is back", None, Some("250 2.0.0 Ok: queued as 4ZQ1xK3mPz"), 15 * 60),
        (None, "test", "ok", "kevin@digitalka.cz", "Hyperion test email", None, Some("250 2.0.0 Ok: queued as 4ZQ0aB9cDe"), 2 * 3600),
        (Some(0), "care_report", "ok", "majitel@studio-lumen.cz", "Měsíční report péče o web — studio-lumen.cz", None, Some("250 2.0.0 Ok: queued as 4ZPz7Yt1Qa"), 26 * 3600),
        (Some(1), "care_report", "ok", "info@pekarna-u-mostu.cz", "Měsíční report péče o web — pekarna-u-mostu.cz", None, Some("250 2.0.0 Ok: queued as 4ZPz7Yt2Rb"), 26 * 3600 + 40),
        (Some(6), "billing", "failed", "objednavky@zahrada-plus.cz", "Faktura za hosting — shop.zahrada-plus.cz", Some("smtp send: permanent error (550): 5.1.1 <objednavky@zahrada-plus.cz>: Recipient address rejected: User unknown in virtual mailbox table"), None, 30 * 3600),
        (Some(3), "quota", "ok", "ops@digitalka.cz", "atelier-hora.com is over its disk quota", None, Some("250 2.0.0 Ok: queued as 4ZPy2Hn8Lw"), 3 * 86_400),
        (Some(2), "expiry", "ok", "kavarna@kavarna-sever.cz", "Váš hosting kavarna-sever.cz brzy vyprší", None, Some("Code { severity: PositiveCompletion, category: MailSystem, detail: Zero }"), 5 * 86_400),
        (None, "test", "failed", "kevin@digitalka.cz", "Hyperion test email", Some("smtp send: Connection error: invalid peer certificate: UnknownIssuer"), None, 6 * 86_400),
    ];
    for (site, kind, state, to, subject, err, reply, ago) in mails {
        hyperion_state::email_log::append(
            pool,
            site.map(|n| ids[n].as_str()),
            to,
            subject,
            "Dobrý den,\n\nposíláme přehled za uplynulý měsíc: zálohy proběhly, certifikát je platný, aktualizace jsou nainstalované.",
            kind,
            state,
            err,
            reply,
            now - ago,
        )
        .await
        .expect("email_log");
    }

    // The 15 s sampler, last hour, and it keeps ticking so the graphs move.
    let ring_row = move |pool: sqlx::SqlitePool, at: i64, i: f64| async move {
        let tx = (210_000.0 + 140_000.0 * wave(i, 4.0, 15.0)).max(15_000.0);
        let load = (0.45 + 0.35 * wave(i, 3.0, 11.0)).max(0.05);
        let mem = 0.52 + 0.06 * wave(i, 5.0, 17.0);
        sqlx::query(
            "INSERT INTO net_samples (at, rx_bps, tx_bps, cpu_pct_x100, loadavg_1m_x100, \
             mem_used_kib, mem_total_kib) VALUES (?,?,?,?,?,?,?)",
        )
        .bind(at)
        .bind((tx * 0.28) as i64)
        .bind(tx as i64)
        .bind(((load * 22.0).min(100.0) * 100.0) as i64)
        .bind((load * 100.0) as i64)
        .bind((mem * mem_total as f64) as i64)
        .bind(mem_total)
        .execute(&pool)
        .await
        .expect("net_samples");
    };
    for k in 0..240i64 {
        ring_row(pool.clone(), now - k * 15, (240 - k) as f64).await;
    }
    let ring_pool = pool.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.tick().await;
        let mut i = 240.0;
        loop {
            interval.tick().await;
            i += 1.0;
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            ring_row(ring_pool.clone(), at, i).await;
            let _ = hyperion_state::net_samples::prune_older_than(&ring_pool, at - 3600).await;
        }
    });

    // Audit log: sign-ins (one failed), settings and cert changes, a node
    // event, spread over a few days. Appended through the real chain so
    // "Verify chain" passes.
    type DemoAudit<'a> = (i64, &'a str, &'a str, Option<&'a str>, &'a str, &'a str);
    let entries: [DemoAudit; 10] = [
        (
            4 * 86_400,
            "kevin",
            "node.enroll",
            Some("worker-2"),
            r#"{"label":"worker-2","addr":"10.0.0.12"}"#,
            "ok",
        ),
        (
            3 * 86_400 + 600,
            "kevin",
            "web.user.create",
            Some("petra"),
            r#"{"role":"operator"}"#,
            "ok",
        ),
        (
            2 * 86_400 + 4000,
            "agent",
            "cert.renew",
            Some("atelier-hora.com"),
            r#"{"error":"DNS problem: NXDOMAIN looking up A for atelier-hora.com"}"#,
            "failed",
        ),
        (
            2 * 86_400,
            "agent",
            "cert.renew",
            Some("studio-lumen.cz"),
            r#"{"expires_in_days":29}"#,
            "ok",
        ),
        (
            86_400 + 900,
            "petra",
            "hosting.set_limits",
            Some("kavarna-sever.cz"),
            r#"{"domain":"kavarna-sever.cz","php_memory_mb":384,"max_children":12}"#,
            "ok",
        ),
        (
            86_400,
            "agent",
            "php.mem_auto.raise",
            Some("shop.zahrada-plus.cz"),
            r#"{"from_mb":256,"to_mb":384}"#,
            "ok",
        ),
        (
            5400,
            "unknown",
            "web.login.failed",
            Some("admin"),
            r#"{"ip":"203.0.113.7","reason":"bad password"}"#,
            "failed",
        ),
        (
            3000,
            "kevin",
            "web.login.2fa_ok",
            None,
            r#"{"ip":"198.51.100.20"}"#,
            "ok",
        ),
        (
            2400,
            "kevin",
            "firewall.apply_template",
            None,
            r#"{"template":"web","node":"master"}"#,
            "ok",
        ),
        (
            600,
            "kevin",
            "hosting.set_redis",
            Some("pekarna-u-mostu.cz"),
            r#"{"enabled":true}"#,
            "ok",
        ),
    ];
    for (ago, actor, action, target, payload, result) in entries {
        hyperion_state::audit::append(
            pool,
            hyperion_state::audit::AppendReq {
                ts: now - ago,
                actor_uid: if actor == "agent" || actor == "unknown" {
                    0
                } else {
                    1
                },
                actor_label: actor,
                action,
                target,
                payload_json: payload,
                result,
            },
        )
        .await
        .expect("audit");
    }
    seed_demo_waf(svc, &ids, now).await;
    seed_demo_antivirus(svc, &ids, now).await;
}

/// WAF levels, a week of refusals and a few bans, so /protection has a
/// chart, a false-positive suspect, busy addresses and a ban history.
/// macOS has no /proc to sample, so feed the tracker what a four-core box with
/// these sites on it would read.
fn seed_demo_cpu(
    svc: &Arc<StubService>,
    uids: std::collections::HashMap<String, i64>,
    ids: &[String],
    weights: &[f64],
) {
    use hyperion_core::{CpuClass, ProcSample, ProcSnapshot};
    let tracker = svc.cpu_tracker.clone();
    let sites: Vec<(i64, f64)> = ids
        .iter()
        .zip(weights)
        .filter_map(|(id, w)| uids.get(id).map(|uid| (*uid, *w)))
        .collect();
    tokio::spawn(async move {
        let proc = |uid, class, j: f64, rss: i64| ProcSample {
            ppid: 1,
            uid,
            class,
            start_ticks: 1,
            self_jiffies: j as i64,
            child_jiffies: 0,
            rss_bytes: rss * 1_048_576,
        };
        let mut i = 0.0_f64;
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            interval.tick().await;
            i += 1.0;
            let mut procs = std::collections::HashMap::new();
            for (n, (uid, w)) in sites.iter().enumerate() {
                procs.insert(
                    1000 + n as i64,
                    proc(
                        *uid,
                        CpuClass::Other,
                        i * w * 12.0,
                        (70.0 + w * 80.0) as i64,
                    ),
                );
            }
            procs.insert(1, proc(106, CpuClass::Database, i * 140.0, 900));
            procs.insert(2, proc(33, CpuClass::Web, i * 30.0, 120));
            procs.insert(3, proc(0, CpuClass::Panel, i * 12.0, 80));
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            tracker.observe(
                at,
                ProcSnapshot {
                    busy_jiffies: (i * 620.0) as i64,
                    total_jiffies: (i * 2_000.0) as i64,
                    cores: 4,
                    procs,
                },
            );
        }
    });
}

/// A finished ClamAV pass from last night: most sites covered and clean, one
/// with two detections, one whose listing was cut short, one never covered.
/// Written as the stored records and node stamps the agent itself leaves.
async fn seed_demo_antivirus(svc: &StubService, ids: &[String], now: i64) {
    use hyperion_types::{WpIntegrityScanResult, WpMalwareHit};
    let pool = &svc.pool;
    let pass = now - 9 * 3600;
    for (i, id) in ids.iter().enumerate() {
        // The last site joined after the pass.
        let covered = i + 1 < ids.len();
        let malware = if i == 3 {
            vec![
                WpMalwareHit {
                    path: "/home/atelier-hora/htdocs/wp-content/uploads/2026/10/cache.php".into(),
                    signature: "Php.Trojan.Webshell-1".into(),
                },
                WpMalwareHit {
                    path: "/home/atelier-hora/htdocs/wp-includes/class-wp-locale-x.php".into(),
                    signature: "Php.Malware.Agent-7604492-0".into(),
                },
            ]
        } else {
            vec![]
        };
        let note = (i == 1).then_some("ClamAV looked at the first 200000 files of this site only");
        let record = serde_json::json!({
            "scanned_at": now - 1800,
            "clamav_at": if covered { pass } else { 0 },
            "clamav_error": note,
            "full_at": now - 86_400,
            "result": WpIntegrityScanResult {
                core_ok: true,
                wp_cli_ok: true,
                clamav_available: covered,
                clamav_installed: true,
                clamav_at: if covered { pass } else { 0 },
                scanned_at: now - 1800,
                malware,
                ..Default::default()
            },
        });
        hyperion_state::hosting_kv::set(pool, id, "integrity_scan", &record.to_string(), now)
            .await
            .expect("integrity record");
    }
    let last = serde_json::json!({
        "started": pass, "finished": pass + 2520, "end": "partial",
        "sites": ids.len() - 1, "files": 184_302, "hits": 2,
    });
    for (key, value) in [
        ("site_scan_clamav_at", pass.to_string()),
        ("clamav_sweep_state", format!("finished {}", pass + 2520)),
        ("site_scan_clamav_last_pass", last.to_string()),
        ("site_scan_clamav_facts", "ready".to_string()),
    ] {
        hyperion_state::node_kv::set(pool, key, &value, now)
            .await
            .expect("node kv");
    }
}

async fn seed_demo_waf(svc: &StubService, ids: &[String], now: i64) {
    use hyperion_types::waf::{WafBatch, WafHit};
    let pool = &svc.pool;
    for (i, level) in [
        (0, "strict"),
        (1, "standard"),
        (2, "standard"),
        (6, "standard"),
    ] {
        sqlx::query("UPDATE hostings SET waf_level = ?, waf_enabled = 1 WHERE id = ?")
            .bind(level)
            .bind(&ids[i])
            .execute(pool)
            .await
            .expect("waf level");
    }
    let hit = |ts: i64, ip: &str, rule: &str, uri: &str, browser: bool| WafHit {
        ts,
        ip: ip.into(),
        rule: rule.into(),
        method: "GET".into(),
        uri: uri.into(),
        ua: if browser {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15"
                .into()
        } else {
            "python-requests/2.31".into()
        },
        browser,
        ..Default::default()
    };
    // (site, rule, address, request, browser, hits per busy hour)
    let streams: [(usize, &str, &str, &str, bool, i64); 7] = [
        (
            0,
            "probe_args",
            "185.220.101.34",
            "/?id=1%27%20OR%201=1--",
            false,
            7,
        ),
        (
            0,
            "scanner_ua",
            "45.148.10.92",
            "/wp-content/plugins/",
            false,
            3,
        ),
        (0, "author_enum", "89.24.17.150", "/?author=2", true, 2),
        (1, "sensitive_files", "194.26.192.77", "/.env", false, 4),
        (1, "dotfiles", "194.26.192.77", "/.git/config", false, 2),
        (
            2,
            "probe_args",
            "185.220.101.34",
            "/index.php?page=../../etc/passwd",
            false,
            3,
        ),
        (6, "xmlrpc", "103.152.220.11", "/xmlrpc.php", false, 5),
    ];
    for (si, (site, rule, ip, uri, browser, per_hour)) in streams.iter().enumerate() {
        let mut hits = Vec::new();
        for h in 0..(7 * 24) {
            // Bursty, not flat: a few busy stretches a day.
            let wave = (h as i64 * 7 + si as i64 * 13) % 24;
            if wave > 9 {
                continue;
            }
            let n = per_hour * (1 + (wave % 3));
            let base = now - (7 * 24 - h as i64) * 3600;
            for k in 0..n {
                // Real browsers come from many addresses, scanners from one.
                let ip = if *browser {
                    format!("89.24.{}.{}", 17 + k % 5, 100 + (h as i64 % 50))
                } else {
                    ip.to_string()
                };
                hits.push(hit(base + k * 37 % 3600, &ip, rule, uri, *browser));
            }
        }
        hyperion_state::waf::record(pool, &ids[*site], &WafBatch::from_hits(hits))
            .await
            .expect("waf hits");
    }
    use hyperion_state::bans;
    let ban = |ip: &'static str, site: Option<usize>, reason: &'static str, ago: i64, ttl: i64| {
        let hosting = site.map(|i| ids[i].clone());
        async move {
            bans::add_or_refresh(
                pool,
                ip,
                hosting.as_deref(),
                reason,
                if reason.starts_with("auto") {
                    "auto"
                } else {
                    "manual"
                },
                now - ago,
                if ttl == 0 { 0 } else { now - ago + ttl },
            )
            .await
            .expect("ban");
        }
    };
    ban(
        "185.220.101.34",
        Some(0),
        "auto: WAF refusals",
        3 * 86_400,
        3600,
    )
    .await;
    ban(
        "194.26.192.77",
        Some(1),
        "auto: WAF refusals",
        2 * 86_400,
        3600,
    )
    .await;
    ban(
        "61.177.172.140",
        None,
        "auto: ssh brute force",
        86_400,
        3600,
    )
    .await;
    ban(
        "103.152.220.11",
        Some(6),
        "auto: wp-login / xmlrpc brute force",
        20 * 3600,
        3600,
    )
    .await;
    ban(
        "80.94.95.15",
        None,
        "manual: spam relay attempts",
        5 * 86_400,
        0,
    )
    .await;
    bans::deactivate(pool, "80.94.95.15", now - 4 * 86_400)
        .await
        .expect("lift");
    bans::reap_expired(pool, now).await.expect("reap");
    // In force right now.
    ban(
        "185.220.101.34",
        Some(0),
        "auto: WAF refusals",
        900,
        24 * 3600,
    )
    .await;
    ban("61.177.172.140", None, "auto: ssh brute force", 300, 3600).await;
    ban(
        "5.188.62.214",
        None,
        "manual: credential stuffing",
        2 * 86_400,
        0,
    )
    .await;
}

/// `DEVSERVER_FTP=host:port:user:password:base_path`: a real FTP server as the
/// off-site target (a throwaway vsftpd in Docker does), so the Off-site
/// copies card, off-site restore and delete can be walked against the real
/// thing.
fn devserver_ftp() -> Option<hyperion_core::RemoteBackupConfig> {
    let spec = std::env::var("DEVSERVER_FTP").ok()?;
    let p: Vec<&str> = spec.splitn(5, ':').collect();
    Some(hyperion_core::RemoteBackupConfig {
        scheme: "ftp".into(),
        host: p.first()?.to_string(),
        port: p.get(1)?.parse().ok()?,
        user: p.get(2)?.to_string(),
        password: p.get(3)?.to_string(),
        base_path: p.get(4)?.to_string(),
    })
}

/// With `DEVSERVER_DEMO` and `DEVSERVER_FTP`: the first demo site gets a
/// backup in every off-site state, and the FTP server gets the files to
/// match — plus one the rows do not know about.
async fn seed_demo_offsite(svc: &StubService) {
    use hyperion_state::backups;
    let detail = svc
        .get(hyperion_rpc::wire::HostingSelector::Domain(
            hyperion_validate::Domain::parse("studio-lumen.cz").expect("domain"),
        ))
        .await
        .expect("demo site");
    let remote = svc.remote_backup.as_ref().expect("ftp");
    let dir = format!(
        "{}/{}",
        remote.base_path.trim_end_matches('/'),
        detail.system_user
    );
    let up = hyperion_adapters::backup::RemoteUpload {
        scheme: &remote.scheme,
        host: &remote.host,
        port: remote.port,
        user: &remote.user,
        password: &remote.password,
        remote_dir: &dir,
        host_key_sha256: String::new(),
    };
    let now = hyperion_types::now_secs();
    let local = std::env::temp_dir().join("devserver-offsite");
    std::fs::create_dir_all(&local).expect("dir");
    let url = |n: &str| format!("ftp://{}:{}{}/{n}", remote.host, remote.port, dir);
    // (age in hours, local copy, on FTP, dump on FTP, remote_state, note)
    let rows: [(i64, bool, bool, bool, &str, &str); 5] = [
        (1, true, true, true, "verified", ""),
        (26, false, true, true, "verified", ""),
        (50, true, false, false, "", ""),
        (
            74,
            true,
            true,
            false,
            "failed",
            "archive pushed, database dump failed: curl (55)",
        ),
        (
            98,
            true,
            false,
            false,
            "removed",
            "deleted from the off-site target",
        ),
    ];
    for (age, has_local, on_ftp, dump_on_ftp, state, note) in rows {
        let at = now - age * 3600;
        let name = format!("{}-{at}.tar.gz", detail.domain);
        let dump = format!("{}-{at}.sql", detail.domain);
        let a = local.join(&name);
        let d = local.join(&dump);
        std::fs::write(&a, vec![b'x'; 40_000 + age as usize * 1000]).expect("archive");
        std::fs::write(&d, vec![b'y'; 9_000]).expect("dump");
        if on_ftp {
            hyperion_adapters::backup::upload_remote(&a, &up)
                .await
                .expect("upload archive");
        }
        if dump_on_ftp {
            hyperion_adapters::backup::upload_remote(&d, &up)
                .await
                .expect("upload dump");
        }
        let r = backups::start(&svc.pool, &detail.id, "local", at)
            .await
            .expect("start");
        backups::mark_ok(
            &svc.pool,
            r,
            &a.display().to_string(),
            Some(&d.display().to_string()),
            49_000 + age * 1000,
            at + 60,
        )
        .await
        .expect("ok");
        if !state.is_empty() {
            let key = if on_ftp { url(&name) } else { String::new() };
            backups::set_remote(&svc.pool, r, &key, state, note)
                .await
                .expect("remote");
        }
        if !has_local {
            backups::clear_local_paths(&svc.pool, r)
                .await
                .expect("clear");
        }
    }
    // On the server, unknown to every row: what is left after losing a node.
    let at = now - 240 * 3600;
    let orphan = local.join(format!("{}-{at}.tar.gz", detail.domain));
    std::fs::write(&orphan, vec![b'z'; 33_000]).expect("orphan");
    hyperion_adapters::backup::upload_remote(&orphan, &up)
        .await
        .expect("upload orphan");
    // Left by sites that no longer exist, for Settings -> Backups -> Leftover
    // backups, beside a file no backup run would have named.
    for (folder, name, bytes) in [
        ("old_shop", format!("old-shop.cz-{at}.tar.gz"), 48_000_000),
        ("old_shop", format!("old-shop.cz-{at}.sql"), 2_400_000),
        ("old_shop", "notes-from-2023.txt".to_string(), 900),
        ("old_shop", format!("a.cz-shop.cz-{at}.tgz"), 310_000),
        (
            detail.system_user.as_str(),
            format!("sibling.cz-{at}.tar.gz"),
            1_200_000,
        ),
    ] {
        let dir = format!("{}/{folder}", remote.base_path.trim_end_matches('/'));
        let file = local.join(&name);
        std::fs::write(&file, vec![b'o'; bytes]).expect("leftover");
        let up = hyperion_adapters::backup::RemoteUpload {
            remote_dir: &dir,
            ..up.clone()
        };
        hyperion_adapters::backup::upload_remote(&file, &up)
            .await
            .expect("upload leftover");
    }
}

/// `DEVSERVER_DEMO_NODES=1`: enroll three fake worker nodes so the Nodes
/// page renders every row state — healthy, drained + test, and one that
/// stopped checking in without pins. Kept apart from `DEVSERVER_DEMO`:
/// nothing answers on their addresses, so every cluster fan-out (hostings
/// list, stats) would show them as offline in the README screenshots.
async fn seed_demo_nodes(svc: &StubService) {
    let pool = &svc.pool;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let nodes: [(&str, &str, &str, i64, Option<&str>); 3] = [
        (
            "web-2",
            "web-2.example.net",
            "203.0.113.12",
            now - 20,
            Some("pin"),
        ),
        (
            "web-3",
            "web-3.example.net",
            "203.0.113.13",
            now - 40,
            Some("pin"),
        ),
        (
            "stage-1",
            "stage-1.example.net",
            "203.0.113.40",
            now - 2 * 3600,
            None,
        ),
    ];
    for (id, label, ip, seen, pin) in nodes {
        sqlx::query(
            "INSERT INTO nodes (node_id, label, enrolled_at, last_seen_at, agent_version, \
             public_ip, enrolled_via, tls_spki_pin, resp_pubkey) VALUES (?, ?, ?, ?, ?, ?, 'demo', ?, ?)",
        )
        .bind(id)
        .bind(label)
        .bind(now - 40 * 86_400)
        .bind(seen)
        .bind(env!("CARGO_PKG_VERSION"))
        .bind(ip)
        .bind(pin)
        .bind(pin)
        .execute(pool)
        .await
        .expect("demo node");
    }
    sqlx::query(
        "INSERT INTO node_drain (node_id, drained_at, reason) VALUES ('web-3', ?, 'Disk swap')",
    )
    .bind(now - 3600)
    .execute(pool)
    .await
    .expect("drain");
}

/// `DEVSERVER_DOCKER=1`: what the master's Docker module would have read, so
/// `/docker` has stacks to draw once the module is turned on (Settings →
/// Panel → Docker monitoring, then "Turn on" for the master). One stack is
/// fine, one has a dead database, one has a 2 GiB log nobody rotates, and a
/// stray container belongs to no stack. With `DEVSERVER_DEMO_NODES=1` the
/// demo workers have no reachable address, so turning the module on for one
/// shows the "did not answer" warning.
async fn seed_demo_docker(svc: &StubService) {
    use hyperion_types::docker::{
        DockerContainer, DockerDisk, DockerNodeStatus, DockerPort, DockerProject,
    };
    // A reverse proxy forwarding elsewhere, which the shop stack's page
    // offers to point at its port.
    svc.create(hyperion_rpc::wire::HostingCreateReq {
        domain: hyperion_validate::Domain::parse("app.zahrada-plus.cz").expect("domain"),
        aliases: vec![],
        php_version: None,
        database: None,
        system_user: None,
        kind: "reverse_proxy".into(),
        proxy_upstream_url: Some("http://127.0.0.1:9000".into()),
    })
    .await
    .expect("demo proxy");
    let now = hyperion_types::now_secs();
    let c =
        |project: &str, service: &str, state: &str, mem_mib: u64, cpu_x100: i64| DockerContainer {
            id: format!("{project}-{service}-id"),
            name: if project.is_empty() {
                service.to_string()
            } else {
                format!("{project}-{service}-1")
            },
            project: project.into(),
            service: if project.is_empty() {
                String::new()
            } else {
                service.into()
            },
            image: match service {
                "db" => "mariadb:11.4".into(),
                "cache" => "redis:7.4-alpine".into(),
                "proxy" => "traefik:v3.1".into(),
                _ => format!("registry.example.net/{project}/{service}:2024.11"),
            },
            state: state.into(),
            restart_policy: "unless-stopped".into(),
            started_at: now - 3 * 86_400,
            cpu_pct_x100: (state == "running").then_some(cpu_x100),
            mem_bytes: (state == "running").then_some(mem_mib * 1024 * 1024),
            log_size_bytes: 12 * 1024 * 1024,
            log_max_size: Some("10m".into()),
            ..Default::default()
        };
    let mut web = c("shop", "web", "running", 310, 420);
    web.ports = vec![DockerPort {
        host_ip: "127.0.0.1".into(),
        host_port: 8080,
        container_port: 80,
        proto: "tcp".into(),
    }];
    // 2 GiB of log and no rotation: how Docker fills a disk.
    let mut worker = c("shop", "worker", "running", 180, 95);
    worker.log_size_bytes = 2 * 1024 * 1024 * 1024;
    worker.log_max_size = None;
    // The daily image check: one update, one pulled-not-recreated, one that
    // cannot be checked, one current.
    web.update = Some(hyperion_types::docker::ImageUpdateState::UpdateAvailable);
    web.update_checked_at = now - 5 * 3600;
    worker.update = Some(hyperion_types::docker::ImageUpdateState::NotRecreated);
    worker.update_checked_at = now - 5 * 3600;
    let mut cache = c("shop", "cache", "running", 24, 8);
    cache.update = Some(hyperion_types::docker::ImageUpdateState::CannotVerify {
        reason: "unauthorized: the registry wants a login that Docker on this node does not have"
            .into(),
    });
    cache.update_checked_at = now - 5 * 3600;
    let mut wordpress = c("blog", "wordpress", "running", 140, 30);
    wordpress.update = Some(hyperion_types::docker::ImageUpdateState::UpToDate);
    wordpress.update_checked_at = now - 5 * 3600;
    let mut db = c("blog", "db", "exited", 0, 0);
    db.exit_code = 137;
    db.oom_killed = true;
    db.restart_count = 4;
    db.finished_at = now - 25 * 60;
    let mut proxy = c("", "proxy", "running", 64, 12);
    proxy.ports = vec![DockerPort {
        host_ip: "0.0.0.0".into(),
        host_port: 443,
        container_port: 443,
        proto: "tcp".into(),
    }];
    let status = DockerNodeStatus {
        read_at: now - 20,
        stats_at: now - 40,
        daemon_ok: true,
        daemon_error: None,
        projects: vec![
            DockerProject {
                name: "shop".into(),
                containers: vec![web, worker, cache],
                verdict: "ok".into(),
                ..Default::default()
            },
            DockerProject {
                name: "blog".into(),
                containers: vec![db, wordpress],
                verdict: "problem".into(),
                summary: "db: exit 137, out of memory".into(),
                ..Default::default()
            },
            DockerProject {
                name: "old-forum".into(),
                verdict: "gone".into(),
                gone_since: Some(now - 5 * 3600),
                ..Default::default()
            },
            DockerProject {
                name: String::new(),
                containers: vec![proxy],
                verdict: "ok".into(),
                ..Default::default()
            },
        ],
        disk: Some(DockerDisk {
            images_bytes: 4_200_000_000,
            volumes_bytes: 1_100_000_000,
            build_cache_bytes: 800_000_000,
            containers_bytes: 90_000_000,
            read_at: now - 1500,
        }),
    };
    *svc.docker_snapshot.write().await = Some(status);
}

/// `DEVSERVER_DEMO=1`: a bell's worth of notifications. They belong to a web
/// user, and the first login is what creates that row — so this waits for an
/// admin to exist, then writes the set once (two of them as if collected from
/// a worker).
fn seed_demo_notifications(pool: sqlx::SqlitePool) {
    tokio::spawn(async move {
        let uid = loop {
            let row: Option<(i64,)> = sqlx::query_as(
                "SELECT id FROM web_users WHERE role IN ('super_admin','admin') ORDER BY id LIMIT 1",
            )
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();
            if let Some((id,)) = row {
                break id;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        };
        let now = hyperion_types::now_secs();
        // (severity, title, body, href, kind, seconds ago, read)
        let demo: [(&str, &str, &str, &str, &str, i64, bool); 11] = [
            ("error", "The website stopped answering", "fit-centrum-brno.cz failed its uptime checks — last error: connection refused", "/hostings/fit-centrum-brno.cz", "monitor.down:fit-centrum-brno.cz", 25 * 60, false),
            ("warn", "Automatic updates of one plugin were paused", "studio-lumen.cz — woocommerce 9.4 broke the home page in the test run and was rolled back.", "/hostings/studio-lumen.cz#wordpress", "wp.update.paused:studio-lumen.cz:woocommerce", 2 * 3600, false),
            ("info", "The website was given more memory", "pekarna-u-mostu.cz ran out of PHP memory; the limit went from 256 MB to 384 MB (ceiling 512 MB).", "/hostings/pekarna-u-mostu.cz", "php_mem_auto", 5 * 3600, true),
            ("warn", "The website has used up its disk space", "atelier-hora.com uses 10420 MiB of 10240 MiB — over its disk quota.", "/hostings/atelier-hora.com", "quota.over:atelier-hora.com", 26 * 3600, false),
            ("error", "The website's certificate could not be renewed", "kavarna-sever.cz — the certificate expires in 6 days and renewal failed: DNS problem: NXDOMAIN looking up A for www.kavarna-sever.cz", "/hostings/kavarna-sever.cz#ssl", "cert.renew_failed:kavarna-sever.cz", 30 * 3600, true),
            ("info", "The website is answering again", "fit-centrum-brno.cz passes its uptime checks again.", "/hostings/fit-centrum-brno.cz", "monitor.up:fit-centrum-brno.cz", 50 * 3600, true),
            ("warn", "A website was moved to the trash", "old-promo.cz will be deleted for good after the trash retention window.", "/trash", "hosting.trash", 3 * 86_400, true),
            ("warn", "Unusually many new sign-ups on the website", "pekarna-u-mostu.cz — 212 WordPress sign-ups in the last scan window from 87 address(es).", "/hostings/pekarna-u-mostu.cz#wordpress", "wp.signup_flood:pekarna-u-mostu.cz", 4 * 86_400, true),
            ("error", "Some pages of the website do not work", "shop.zahrada-plus.cz — the automatic page check found 3 page(s) that do not work: /kosik, /pokladna, /ucet", "/hostings/shop.zahrada-plus.cz", "site_check_broken", 6 * 86_400, true),
            ("info", "The certificate was renewed at the last moment", "atelier-hora.com renewed 3 days before expiry after earlier failures.", "/hostings/atelier-hora.com#ssl", "cert.renewed_late:atelier-hora.com", 8 * 86_400, true),
            ("warn", "The website's e-mail is still not being delivered", "studio-lumen.cz — 4 contact-form emails failed to send in the last hour.", "/hostings/studio-lumen.cz", "wp_mail_failing", 9 * 86_400, true),
        ];
        for (sev, title, body, href, kind, ago, read) in demo {
            let id = hyperion_state::notifications::insert(
                &pool,
                uid,
                sev,
                title,
                body,
                href,
                kind,
                now - ago,
            )
            .await
            .expect("notification");
            if read {
                hyperion_state::notifications::mark_read(&pool, uid, id, now)
                    .await
                    .expect("read");
            }
        }
        // As if collected from a worker's outbox.
        for (id, sev, title, body, kind, ago) in [
            (1, "error", "Root filesystem is read-only", "web-2: the root filesystem went read-only. Writes fail until it is repaired — see Services → Read-only rootfs.", "system.rofs", 40 * 60),
            (2, "warn", "PHP workers are all busy", "eshop-velo.cz hit pm.max_children (12) 9 times in the last hour.", "php_workers", 7 * 3600),
        ] {
            let row = hyperion_state::notifications::OutboxRow {
                id,
                severity: sev.into(),
                title: title.into(),
                body: body.into(),
                href: "/services".into(),
                kind: kind.into(),
                created_at: now - ago,
            };
            hyperion_state::notifications::insert_from_node(&pool, uid, "web-2", &row)
                .await
                .expect("node notification");
        }
    });
}

#[tokio::test]
#[ignore]
async fn devserver() {
    // `DEVSERVER_SETUP=1`: a fresh install — no admin, setup pending — so the
    // first-run wizard can be walked. The setup link is printed below.
    let setup_mode = std::env::var_os("DEVSERVER_SETUP").is_some();
    let setup_dir = tempfile::tempdir().expect("setup dir");
    let (admin, setup, setup_code) = if setup_mode {
        let path = setup_dir.path().join("setup.json");
        let code = hyperion_web::setup::issue_code(&path, hyperion_types::now_secs())
            .expect("write setup state")
            .expect("issue code");
        (
            AdminUser::disabled(),
            Arc::new(hyperion_web::setup::SetupCtl::load(path)),
            Some(code),
        )
    } else {
        (
            admin_user::create("kevin", "secret-pw-1").expect("create"),
            inactive_setup(),
            None,
        )
    };
    let (sock, _dir, svc) = start_agent_with_service().await;
    if std::env::var_os("DEVSERVER_DEMO").is_some() {
        seed_demo(&svc).await;
        seed_demo_wp_login(&svc).await;
    }
    if std::env::var_os("DEVSERVER_DEMO").is_some() && std::env::var_os("DEVSERVER_FILES").is_some()
    {
        seed_demo_files(&svc).await;
    }
    if std::env::var_os("DEVSERVER_DEMO_NODES").is_some() {
        seed_demo_nodes(&svc).await;
    }
    if std::env::var_os("DEVSERVER_DOCKER").is_some() {
        seed_demo_docker(&svc).await;
    }
    if std::env::var_os("DEVSERVER_DEMO").is_some() {
        seed_demo_notifications(svc.pool.clone());
    }
    if std::env::var_os("DEVSERVER_DEMO").is_some() && svc.remote_backup.is_some() {
        seed_demo_offsite(&svc).await;
    }
    let (router, _signer) =
        build_app_with_signer(sock, admin, Arc::new(SessionSigner::new_random()), setup);
    // PORT too: the desktop preview hands an auto-assigned port that way.
    let port = std::env::var("DEVSERVER_PORT")
        .or_else(|_| std::env::var("PORT"))
        .unwrap_or_else(|_| "8190".into());
    let addr = format!("127.0.0.1:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("bind {addr}: {e}"));
    match &setup_code {
        Some(code) => eprintln!("devserver: setup wizard at http://{addr}/setup?t={code}"),
        None => eprintln!("devserver: http://{addr}  (kevin / secret-pw-1)"),
    }
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .expect("serve");
}
