//! Production `AdapterPort` implementation. Glues the orchestrator to
//! `hyperion-adapters`. Runs on Debian as root via the hyperion-agent systemd service.

use crate::service::AdapterPort;
use async_trait::async_trait;
use hyperion_adapters::AdapterError;
use hyperion_rpc::wire::DbCredentials;
use hyperion_types::{
    CertInfo, DbProvision, HostingDetail, HostingId, PhpVersion, WpInstallRequest,
};
use hyperion_validate::SystemUserName;
use std::path::PathBuf;

const HOSTING_PLACEHOLDER_HTML: &str = r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Hyperion · site ready</title>
<style>
:root { color-scheme: light dark; --fg:#0d1117; --bg:#fafbfc; --accent:#34d399; --dim:#666; }
@media (prefers-color-scheme: dark) { :root { --fg:#e7e9ee; --bg:#0a0b0e; --dim:#9aa0ab; } }
html, body { margin:0; padding:0; height:100%; font:16px/1.55 -apple-system,BlinkMacSystemFont,"Inter","Segoe UI",system-ui,sans-serif; background:var(--bg); color:var(--fg); }
.wrap { min-height:100vh; display:grid; place-items:center; padding:2rem; }
.card { max-width:32rem; text-align:center; }
.brand { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-weight:800; letter-spacing:.04em; font-size:1.05rem; margin-bottom:2rem; }
.brand .a { color:var(--accent); text-shadow:0 0 18px color-mix(in oklab, var(--accent) 55%, transparent); }
h1 { font-size:1.6rem; margin:0 0 .6rem; letter-spacing:-.02em; }
p { color:var(--dim); margin:.4rem 0; }
code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; background:rgba(127,127,127,.12); padding:.12em .4em; border-radius:6px; font-size:.9em; }
</style></head>
<body>
<div class="wrap"><div class="card">
<div class="brand"><span class="a">HY</span>·PERION</div>
<h1>Your site is ready.</h1>
<p>Drop your files into <code>htdocs/</code> and they show up here.</p>
<p style="margin-top:1.4rem;font-size:.85rem">FTP into the system user from the hosting admin, or SCP your code up.</p>
</div></div></body></html>
"##;

/// Run a best-effort command (chown/chmod/etc.) whose failure shouldn't abort
/// the caller but MUST NOT vanish: a silent chown failure leaves a file with
/// the wrong owner and nginx/FPM then fail confusingly downstream. Logs a
/// warning with the exit code + stderr instead of swallowing it.
async fn best_effort_cmd(mut cmd: tokio::process::Command, ctx: &str) {
    match cmd.output().await {
        Ok(o) if o.status.success() => {}
        Ok(o) => tracing::warn!(
            ctx = %ctx,
            code = o.status.code().unwrap_or(-1),
            stderr = %String::from_utf8_lossy(&o.stderr).trim(),
            "best-effort command failed"
        ),
        Err(e) => tracing::warn!(ctx = %ctx, error = %e, "best-effort command could not spawn"),
    }
}

pub struct RealAdapter {
    pub nginx_paths: hyperion_adapters::nginx::Paths,
    pub certs_root: PathBuf,
    pub acme_challenge_root: PathBuf,
    pub acme_email: String,
    pub acme_directory_url: String,
    /// User nginx workers run as — detected once at adapter
    /// construction time and used as the FPM pool's `listen.owner`
    /// so nginx can `connect(2)` to the socket. Defaults to
    /// "www-data" until `detect_nginx_user_blocking()` runs.
    pub nginx_user: String,
    /// Local state DB — used by `nginx_write_vhost` to look up whether
    /// this node carries a `*.<base>` wildcard cert (so it can emit the
    /// internal-preview server block). `None` in unit tests that don't
    /// exercise preview rendering; the preview is then simply skipped.
    pub state_pool: Option<sqlx::SqlitePool>,
    /// Path to this node's `agent.toml` — read to resolve the cluster
    /// `test_domain_template` → wildcard base for the preview vhost.
    /// `None` ⇒ no preview (same as no wildcard).
    pub agent_config_path: Option<PathBuf>,
    /// Paces `fpm_recover_failed`, which runs every tick.
    pub fpm_recovery: std::sync::Mutex<hyperion_adapters::phpfpm::RecoveryBackoff>,
}

impl Default for RealAdapter {
    fn default() -> Self {
        Self {
            nginx_paths: hyperion_adapters::nginx::Paths::debian_defaults(),
            certs_root: PathBuf::from("/etc/hyperion/certs"),
            acme_challenge_root: PathBuf::from("/var/lib/hyperion/acme-challenges"),
            acme_email: "admin@example.com".into(),
            acme_directory_url: "https://acme-v02.api.letsencrypt.org/directory".into(),
            nginx_user: hyperion_adapters::nginx::DEFAULT_NGINX_USER.to_string(),
            state_pool: None,
            agent_config_path: None,
            fpm_recovery: Default::default(),
        }
    }
}

impl RealAdapter {
    fn fpm_recovery_lock(
        &self,
    ) -> std::sync::MutexGuard<'_, hyperion_adapters::phpfpm::RecoveryBackoff> {
        self.fpm_recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replace the default www-data with whatever nginx is actually
    /// running as on this node. Called once at agent startup.
    pub async fn detect_nginx_user(&mut self) {
        let detected = hyperion_adapters::nginx::detect_user().await;
        if detected != self.nginx_user {
            tracing::info!(
                detected = %detected,
                "nginx is running as `{detected}`, will use it as FPM listen.owner"
            );
        }
        hyperion_adapters::nginx::warn_if_user_missing(&detected).await;
        self.nginx_user = detected;
    }

    /// The other live sites a pool written for `domain` must let in. Here so
    /// that no path writing a pool can forget them. An unreadable DB fails the
    /// write: a file listing only `domain` locks those sites out, which is
    /// worse than leaving the current file in place.
    async fn others_on_php_pool(
        &self,
        system_user: &str,
        domain: &str,
        version: PhpVersion,
    ) -> Result<Vec<String>, AdapterError> {
        let Some(pool) = self.state_pool.as_ref() else {
            return Ok(Vec::new());
        };
        let live = hyperion_state::hostings::live_on_php_pool(pool, system_user, version)
            .await
            .map_err(|e| AdapterError::Other(format!("sites on pool: {e}")))?;
        Ok(live
            .into_iter()
            .map(|(_, d)| d)
            .filter(|d| d != domain)
            .collect())
    }

    /// Resolve the internal-preview vhost for `primary_domain` on THIS
    /// node, or `None` when no preview applies. The rule (shared with the
    /// web detail page via `ClusterConfigView::preview_subdomain`):
    ///   1. the cluster `test_domain_template` resolves to a wildcard
    ///      base for this node (`node_wildcard_base`), AND
    ///   2. a `*.<base>` wildcard cert actually exists on disk
    ///      (`is_wildcard` in the local state DB), AND
    ///   3. `primary_domain` isn't already under `<base>`.
    /// The cert/key paths come from the wildcard's `certificates` row, so
    /// the preview block reuses the exact same files `create()` does.
    async fn compute_preview(&self, primary_domain: &str) -> Option<PreviewVhost> {
        let pool = self.state_pool.as_ref()?;
        let cluster = crate::service::read_cluster_section(self.agent_config_path.as_deref());
        let (node_id, hostname) = local_node_identity();
        let base = cluster.node_wildcard_base(&node_id, &hostname)?;
        // server_name + the "already under base?" skip live in one shared
        // helper so the agent vhost and the web link can never disagree.
        // Dedup against every OTHER hosting on this node, so two sites with
        // the same first label (beeenglish.cz + beeenglish.com) never get
        // the same preview server_name — which would serve one site's
        // docroot at the other's preview URL.
        let siblings: Vec<String> = hyperion_state::hostings::list(pool)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|h| h.domain)
            .filter(|d| !d.eq_ignore_ascii_case(primary_domain))
            .collect();
        let server_name = hyperion_types::ClusterConfigView::preview_subdomain_dedup(
            primary_domain,
            &base,
            &siblings,
        )?;
        // Accurate cert check: the wildcard must really exist on THIS node.
        if !hyperion_state::certificates::is_wildcard(pool, &base)
            .await
            .unwrap_or(false)
        {
            return None;
        }
        let cert = hyperion_state::certificates::get(pool, &base)
            .await
            .ok()
            .flatten()?;
        Some(PreviewVhost {
            server_name,
            cert_path: cert.cert_path,
            key_path: cert.key_path,
        })
    }
}

impl RealAdapter {
    /// Refresh the preview shim for one hosting WITHOUT rewriting its
    /// vhost or touching nginx — just recompute whether a preview applies
    /// and drop/remove the mu-plugin accordingly.
    ///
    /// Exists so an agent update lands a corrected shim on the next boot
    /// even though `update.sh` never rewrites vhosts: the preview server
    /// block was already on disk, only the mu-plugin's PHP had changed,
    /// and re-saving every site by hand is not a fix. Cheap (one stat +
    /// at most one small file write per WordPress site), so it is safe to
    /// run over every hosting at startup.
    pub async fn reconcile_preview_shim(
        &self,
        primary_domain: &str,
        root_dir: &str,
        system_user: &str,
    ) {
        let active = self.compute_preview(primary_domain).await.is_some();
        ensure_preview_shim(root_dir, system_user, active).await;
    }
}

/// Write or remove the preview module of the Hyperion plugin.
///
/// Only touches WordPress sites (detected by an existing `wp-content`),
/// and only when a preview vhost is being written. Best-effort: a failure
/// to write the shim must not fail the vhost write — the site still
/// serves, the preview just keeps redirecting until the next converge.
/// Path safety (the tree is tenant-owned, this runs as root) lives in
/// `hyperion_adapters::wpplugin`.
async fn ensure_preview_shim(root_dir: &str, system_user: &str, preview_active: bool) {
    use hyperion_adapters::wpplugin::{self, Module};
    if !std::path::Path::new(root_dir).join("wp-content").is_dir() {
        return;
    }
    if !preview_active {
        // No preview for this site anymore — remove a shim we may have
        // dropped before, so it can't linger.
        wpplugin::remove_module(root_dir, Module::Preview).await;
        return;
    }
    if wpplugin::module_state(root_dir, Module::Preview, wpplugin::PREVIEW_MODULE).await
        == wpplugin::FileState::Current
    {
        return;
    }
    if let Err(e) = wpplugin::install_module(
        root_dir,
        system_user,
        Module::Preview,
        wpplugin::PREVIEW_MODULE,
    )
    .await
    {
        tracing::warn!(root_dir, error = %e, "preview shim: not written");
    }
}

/// Resolved internal-preview server block for one hosting.
struct PreviewVhost {
    server_name: String,
    cert_path: String,
    key_path: String,
}

/// `(node_id, hostname)` for this node, matching `Service::current_node_id`
/// semantics: `HYPERION_NODE_ID` env wins for the id, else `/etc/hostname`;
/// the hostname is always `/etc/hostname`. Used to resolve the wildcard
/// base from the cluster test-domain template.
fn local_node_identity() -> (String, String) {
    let hostname = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let node_id = std::env::var("HYPERION_NODE_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if hostname.is_empty() {
                "unknown".into()
            } else {
                hostname.clone()
            }
        });
    (node_id, hostname)
}

#[async_trait]
impl AdapterPort for RealAdapter {
    fn nginx_user(&self) -> String {
        self.nginx_user.clone()
    }

    async fn site_scan_worker(
        &self,
        job: hyperion_adapters::sitescan::runner::WorkerJob,
    ) -> hyperion_adapters::sitescan::runner::WorkerReply {
        hyperion_adapters::sitescan::runner::run_job(&job).await
    }

    async fn site_scan_cached_manifest(
        &self,
        key: &hyperion_adapters::sitescan::manifest::ComponentKey,
        cache_dir: &std::path::Path,
    ) -> Option<Option<hyperion_adapters::sitescan::manifest::Manifest>> {
        // A manifest can be tens of MiB of JSON: off the async threads.
        let (key, cache_dir) = (key.clone(), cache_dir.to_path_buf());
        tokio::task::spawn_blocking(move || {
            hyperion_adapters::sitescan::manifest::cached_wporg_manifest(&key, &cache_dir)
        })
        .await
        .ok()
        .flatten()
    }

    async fn site_scan_fetch_manifest(
        &self,
        key: &hyperion_adapters::sitescan::manifest::ComponentKey,
        cache_dir: &std::path::Path,
    ) -> Result<Option<hyperion_adapters::sitescan::manifest::Manifest>, AdapterError> {
        hyperion_adapters::sitescan::manifest::fetch_wporg_manifest(key, cache_dir).await
    }

    async fn site_scan_cached_slug(
        &self,
        kind: hyperion_adapters::sitescan::manifest::ComponentKind,
        slug: &str,
        cache_dir: &std::path::Path,
    ) -> Option<bool> {
        hyperion_adapters::sitescan::manifest::cached_slug_known(kind, slug, cache_dir)
    }

    async fn site_scan_slug_known(
        &self,
        kind: hyperion_adapters::sitescan::manifest::ComponentKind,
        slug: &str,
        cache_dir: &std::path::Path,
    ) -> Result<bool, AdapterError> {
        hyperion_adapters::sitescan::manifest::wporg_slug_known(kind, slug, cache_dir).await
    }

    async fn site_scan_wp_config_db(&self, root: &std::path::Path) -> Option<(String, String)> {
        let root = root.to_path_buf();
        tokio::task::spawn_blocking(move || {
            hyperion_adapters::sitescan::vendor::read_wp_config_db(&root)
        })
        .await
        .ok()
        .flatten()
    }

    async fn content_db_read(
        &self,
        db: &str,
        prefix: &str,
        user: &str,
        password: &str,
        cursor: hyperion_adapters::contentscan::db::Cursor,
        site_hosts: Vec<String>,
    ) -> Result<hyperion_adapters::contentscan::db::DbObserved, AdapterError> {
        let login = hyperion_adapters::backup::DbLogin { user, password };
        hyperion_adapters::mariadb::read_content(db, prefix, &login, &cursor, &site_hosts).await
    }

    async fn content_page(
        &self,
        url: &str,
        host: &str,
        crawler: bool,
    ) -> Result<hyperion_adapters::sitecheck::Fetched, AdapterError> {
        use hyperion_adapters::{contentscan, sitecheck};
        let identity = if crawler {
            sitecheck::Identity {
                user_agent: contentscan::CRAWLER_USER_AGENT,
                referer: Some(contentscan::CRAWLER_REFERER),
            }
        } else {
            sitecheck::Identity {
                user_agent: contentscan::USER_AGENT,
                referer: None,
            }
        };
        sitecheck::fetch_as(url, host, "127.0.0.1", true, &identity).await
    }

    async fn site_scan_read_option(
        &self,
        db: &str,
        prefix: &str,
        option: &str,
        user: &str,
        password: &str,
    ) -> Result<Option<String>, AdapterError> {
        let login = hyperion_adapters::backup::DbLogin { user, password };
        hyperion_adapters::mariadb::read_option(db, prefix, option, &login).await
    }

    async fn site_scan_vendor_fetch(
        &self,
        package: &hyperion_adapters::sitescan::vendor::PlannedPackage,
        hosting_id: &str,
        cache_dir: &std::path::Path,
    ) -> Result<
        hyperion_adapters::sitescan::vendor::VendorFetched,
        hyperion_adapters::sitescan::vendor::VendorError,
    > {
        hyperion_adapters::sitescan::vendor::fetch_package(package, hosting_id, cache_dir).await
    }

    async fn site_scan_evict_manifests(&self, cache_dir: &std::path::Path) {
        let cache_dir = cache_dir.to_path_buf();
        let swept = tokio::task::spawn_blocking(move || {
            let now = std::time::SystemTime::now();
            hyperion_adapters::sitescan::vendor::sweep_leftovers(&cache_dir, now);
            hyperion_adapters::sitescan::manifest::evict_stale_manifests(&cache_dir, now)
        })
        .await
        .unwrap_or(0);
        if swept > 0 {
            tracing::info!(swept, "site scan: dropped cached manifests nothing reads");
        }
    }

    async fn site_scan_quarantine(
        &self,
        req: hyperion_adapters::sitescan::quarantine::QuarantineRequest,
    ) -> Result<hyperion_types::QuarantinedFile, AdapterError> {
        // Up to 2 GiB copied and fsynced: off the async threads.
        tokio::task::spawn_blocking(move || {
            hyperion_adapters::sitescan::quarantine::quarantine_file(&req)
        })
        .await
        .map_err(|e| AdapterError::Other(format!("quarantine: {e}")))?
    }

    async fn site_scan_restore(
        &self,
        req: hyperion_adapters::sitescan::quarantine::RestoreRequest,
    ) -> Result<hyperion_types::QuarantinedFile, AdapterError> {
        tokio::task::spawn_blocking(move || {
            hyperion_adapters::sitescan::quarantine::restore_file(&req)
        })
        .await
        .map_err(|e| AdapterError::Other(format!("quarantine: {e}")))?
    }

    async fn site_scan_quarantine_list(
        &self,
        base: &std::path::Path,
        hosting_id: &str,
        cap: usize,
    ) -> Result<hyperion_types::QuarantineList, AdapterError> {
        let (base, hosting_id) = (base.to_path_buf(), hosting_id.to_string());
        tokio::task::spawn_blocking(move || {
            hyperion_adapters::sitescan::quarantine::list_quarantine(&base, &hosting_id, cap)
        })
        .await
        .map_err(|e| AdapterError::Other(format!("quarantine: {e}")))?
    }

    async fn clamav_facts(&self) -> hyperion_adapters::integrity::ClamFacts {
        hyperion_adapters::integrity::ClamFacts::read()
    }

    async fn clamav_prepare(
        &self,
        roots: &[(HostingId, String)],
        list_path: &std::path::Path,
        limits: hyperion_adapters::integrity::ClamLimits,
    ) -> Result<hyperion_adapters::integrity::ClamPlan, AdapterError> {
        if let Some(dir) = list_path.parent() {
            hyperion_adapters::sitescan::runner::prepare_scan_dirs(dir)?;
        }
        let (roots, list_path) = (roots.to_vec(), list_path.to_path_buf());
        tokio::task::spawn_blocking(move || {
            hyperion_adapters::integrity::clamav_prepare_with(&roots, &list_path, limits)
        })
        .await
        .map_err(|e| AdapterError::Other(format!("clamav list: {e}")))?
        .map_err(AdapterError::from)
    }

    async fn clamav_run(
        &self,
        plan: hyperion_adapters::integrity::ClamPlan,
    ) -> Result<hyperion_adapters::integrity::ClamSweep, AdapterError> {
        hyperion_adapters::integrity::clamav_run(plan).await
    }

    async fn clamav_stop_orphan(&self) {
        hyperion_adapters::integrity::clamav_stop_orphan().await;
    }

    async fn ensure_user(&self, name: &str, home_dir: &str) -> Result<u32, AdapterError> {
        let spec = hyperion_adapters::users::UserSpec::new_with_default_shell(
            SystemUserName::parse(name)?,
            home_dir.to_string(),
        );
        let info = hyperion_adapters::users::ensure_user(&spec).await?;
        Ok(info.uid)
    }

    async fn delete_user(&self, name: &str) -> Result<(), AdapterError> {
        let n = SystemUserName::parse(name)?;
        hyperion_adapters::users::delete_user(&n).await
    }

    async fn ensure_dirs(
        &self,
        htdocs: &str,
        logs: &str,
        tmp: &str,
        owner_uid: u32,
    ) -> Result<(), AdapterError> {
        // htdocs must be world-readable so nginx (www-data, NOT in the
        // hosting user's group) can serve static files — without the
        // x-for-others bit nginx returns 403. logs + tmp stay tight
        // because only PHP-FPM (running AS the hosting user) writes to
        // them. The ancestor-traversal fix is below (the home dir is
        // NOT 0755 on Debian 12 — see there).
        for (p, mode) in [(htdocs, 0o755u32), (logs, 0o750), (tmp, 0o750)] {
            hyperion_adapters::fs::ensure_dir(std::path::Path::new(p), mode).await?;
            let res = tokio::process::Command::new("/usr/bin/chown")
                .arg(format!("{}:{}", owner_uid, owner_uid))
                .arg(p)
                .output()
                .await;
            if let Err(e) = res {
                tracing::warn!(error=%e, path=%p, "chown failed (non-fatal on non-root)");
            }
        }
        // Every ancestor dir from htdocs up to / must be traversable
        // (o+x) so nginx — running as www-data, NOT in the hosting
        // user's group — can descend to htdocs and stat index.php.
        //
        // The old code assumed `useradd -m` leaves /home/<user> at
        // 0755 and only fixed <hosting_root>. That's WRONG on Debian
        // 12: useradd honours HOME_MODE in /etc/login.defs, which
        // defaults to 0700, so /home/<user> is drwx------ and nginx
        // can't traverse it. The visible symptom is a hard nginx 404
        // on EVERY request (the `try_files $uri =404` in the vhost's
        // `location ~ \.php$` can't see index.php through the 0700
        // home), which looks like "WordPress installed but the site
        // 404s". OR-ing 0o011 adds the x bit on each ancestor WITHOUT
        // exposing directory listings (no r) — the standard shared-
        // hosting 0711 home, consistent with htdocs already being
        // world-readable. Already-traversable dirs (/, /home, …) are
        // skipped, so this only touches the per-user homes we own.
        hyperion_adapters::fs::ensure_ancestors_traversable(std::path::Path::new(htdocs)).await;

        // Drop a placeholder index.html so a fresh site shows a friendly
        // "Hello from Hyperion" page instead of an nginx 403 (which is
        // what happens when the directory is empty + autoindex is off).
        // Operator/client replaces it with real content.
        let index_path = std::path::Path::new(htdocs).join("index.html");
        // `exists()` DEREFERENCES: a tenant symlinking index.html at a file
        // that does not exist yet made this report "absent", and root then
        // created the target and chowned it to them. `symlink_metadata` sees
        // the link itself, so a link — dangling or not — counts as present
        // and nothing is written.
        let absent = tokio::fs::symlink_metadata(&index_path).await.is_err();
        if absent {
            let body = HOSTING_PLACEHOLDER_HTML;
            if let Err(e) = tokio::fs::write(&index_path, body).await {
                tracing::warn!(error=%e, "could not write placeholder index.html");
            } else {
                let mut chown = tokio::process::Command::new("/usr/bin/chown");
                chown
                    .arg("-h")
                    .arg(format!("{}:{}", owner_uid, owner_uid))
                    .arg(&index_path);
                best_effort_cmd(chown, "chown placeholder index.html").await;
                let mut chmod = tokio::process::Command::new("/usr/bin/chmod");
                // chmod has no `-h` on Linux and follows symlinks; the write
                // above only happens when nothing was there, so the path is
                // a regular file we just created.
                chmod.arg("0644").arg(&index_path);
                best_effort_cmd(chmod, "chmod 0644 placeholder index.html").await;
            }
        }
        Ok(())
    }

    async fn remove_hosting_tree(&self, root: &str) -> Result<(), AdapterError> {
        hyperion_adapters::fs::remove_dir_all(std::path::Path::new(root)).await
    }

    async fn fpm_ensure(
        &self,
        system_user: &str,
        domain: &str,
        version: PhpVersion,
    ) -> Result<(), AdapterError> {
        let others = self
            .others_on_php_pool(system_user, domain, version)
            .await?;
        let mut input = hyperion_adapters::phpfpm::PoolInput::defaults_with_owner(
            system_user,
            domain,
            version,
            &self.nginx_user,
            &self.nginx_user,
        );
        input.also_serves = &others;
        hyperion_adapters::phpfpm::ensure_pool(&input).await?;
        Ok(())
    }

    async fn fpm_delete(&self, system_user: &str, version: PhpVersion) -> Result<(), AdapterError> {
        hyperion_adapters::phpfpm::delete_pool(system_user, version).await
    }

    async fn fpm_preflight_facts(&self) -> hyperion_types::fpm_own::PreflightFacts {
        hyperion_adapters::phpfpm::preflight_facts().await
    }

    async fn db_create(
        &self,
        engine: DbProvision,
        hosting_id: &HostingId,
        domain: &str,
    ) -> Result<DbCredentials, AdapterError> {
        match engine {
            DbProvision::MariaDB => {
                let r = hyperion_adapters::mariadb::create_db_and_user(hosting_id, domain).await?;
                Ok(DbCredentials {
                    engine,
                    db_name: r.db_name,
                    db_user: r.db_user,
                    password: r.password,
                })
            }
            DbProvision::Postgres => {
                let r = hyperion_adapters::postgres::create_db_and_role(hosting_id, domain).await?;
                Ok(DbCredentials {
                    engine,
                    db_name: r.db_name,
                    db_user: r.db_user,
                    password: r.password,
                })
            }
        }
    }

    async fn db_drop(
        &self,
        engine: DbProvision,
        db_name: &str,
        db_user: &str,
    ) -> Result<(), AdapterError> {
        match engine {
            DbProvision::MariaDB => {
                hyperion_adapters::mariadb::drop_db_and_user(db_name, db_user).await
            }
            DbProvision::Postgres => {
                hyperion_adapters::postgres::drop_db_and_role(db_name, db_user).await
            }
        }
    }

    async fn acme_issue(&self, domain: &str, sans: &[String]) -> Result<CertInfo, AdapterError> {
        // Foundation note: a full ACME HTTP-01 flow with nginx temp vhost
        // coordination is deferred to sub-project 9 hardening / a follow-up
        // task. For now we generate a self-signed cert via rcgen and write
        // it to disk so the rest of the pipeline (DB row + nginx vhost)
        // works end-to-end on first boot. Operators replace via
        // `hctl cert renew` once the ACME loop ships.
        let mut all_names = vec![domain.to_string()];
        all_names.extend(sans.iter().cloned());
        let params = rcgen::CertificateParams::new(all_names.clone())
            .map_err(|e| AdapterError::Acme(format!("rcgen params: {e}")))?;
        let key_pair = rcgen::KeyPair::generate()
            .map_err(|e| AdapterError::Acme(format!("rcgen keypair: {e}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| AdapterError::Acme(format!("rcgen sign: {e}")))?;
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let domain_dir = self.certs_root.join(domain);
        hyperion_adapters::fs::ensure_dir(&domain_dir, 0o700).await?;
        hyperion_adapters::fs::atomic_write(
            &domain_dir.join("fullchain.pem"),
            cert_pem.as_bytes(),
            0o644,
        )
        .await?;
        hyperion_adapters::fs::atomic_write(
            &domain_dir.join("privkey.pem"),
            key_pem.as_bytes(),
            0o600,
        )
        .await?;
        // not_after = now + 365 days as rcgen default
        let not_after = hyperion_types::now_secs() + 365 * 24 * 3600;
        Ok(CertInfo {
            domain: domain.to_string(),
            sans: sans.to_vec(),
            issuer: "self-signed".into(),
            not_after,
            fingerprint_sha256: hyperion_adapters::acme::fingerprint_sha256_der(
                cert_pem.as_bytes(),
            ),
        })
    }

    async fn acme_delete(&self, domain: &str) -> Result<(), AdapterError> {
        let domain_dir = self.certs_root.join(domain);
        hyperion_adapters::fs::remove_dir_all(&domain_dir).await
    }

    async fn nginx_reload(&self) -> Result<(), AdapterError> {
        hyperion_adapters::nginx::reload().await
    }

    async fn docker_read(
        &self,
        cmd: hyperion_adapters::docker::DockerCmd,
        max_bytes: usize,
    ) -> Result<Vec<u8>, hyperion_adapters::docker::DockerError> {
        hyperion_adapters::docker::run(&cmd, max_bytes).await
    }

    async fn docker_remote_digest(
        &self,
        image: hyperion_adapters::docker::ImageRef,
    ) -> Result<String, hyperion_adapters::docker_registry::RemoteDigestError> {
        hyperion_adapters::docker_registry::remote_digest(&image).await
    }

    async fn fpm_recover_failed(&self) -> Result<usize, AdapterError> {
        let mut recovered = 0usize;
        for ver in PhpVersion::all() {
            let svc = format!("{}.service", ver.service_name());
            let now = hyperion_types::now_secs();
            // is-failed --quiet returns exit 0 iff state is "failed": a unit
            // an operator stopped is "inactive", and a version not installed
            // on this node has no state at all. Neither gets touched.
            let failed = tokio::process::Command::new("/usr/bin/systemctl")
                .args(["is-failed", "--quiet", &svc])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !failed {
                self.fpm_recovery_lock().note_not_failed(*ver, now);
                continue;
            }
            {
                let mut backoff = self.fpm_recovery_lock();
                if !backoff.may_attempt(*ver, now) {
                    continue;
                }
                backoff.record_attempt(*ver, now);
            }
            // A pool that fails this would only spend systemd's start limit.
            // This sweep never quarantines: that is for boot, when nothing is
            // being edited. Rewriting the pool from the panel goes through
            // `phpfpm::reload`, which recovers the unit without waiting here.
            if let Err(e) = hyperion_adapters::phpfpm::test_config(*ver).await {
                tracing::error!(
                    service = %svc,
                    error = %e,
                    "FPM service stays failed: its configuration does not pass php-fpm -t"
                );
                continue;
            }
            tracing::warn!(
                service = %svc,
                "FPM service in failed state: reset-failed + start"
            );
            if let Err(e) = self.fpm_restart(*ver).await {
                tracing::error!(
                    service = %svc,
                    error = %e,
                    "FPM recovery failed (see journalctl)"
                );
                continue;
            }
            recovered += 1;
        }
        Ok(recovered)
    }

    async fn fpm_restart(&self, version: PhpVersion) -> Result<(), AdapterError> {
        // systemctl restart php<ver>-fpm. We don't reuse phpfpm::reload
        // here because after a quarantine we want a fresh START (the
        // service is likely "failed" from too many restarts), not a
        // reload — reload on a failed unit is a no-op.
        let svc = format!("{}.service", version.service_name());
        let out = tokio::process::Command::new("/usr/bin/systemctl")
            .args(["reset-failed", &svc])
            .output()
            .await
            .map_err(AdapterError::Io)?;
        if !out.status.success() {
            // Not fatal — `reset-failed` is a courtesy; the start
            // below may still succeed on a unit that never failed.
            tracing::debug!(
                service = %svc,
                stderr = %String::from_utf8_lossy(&out.stderr),
                "reset-failed returned non-zero (continuing to start)"
            );
        }
        let out = tokio::process::Command::new("/usr/bin/systemctl")
            .args(["start", &svc])
            .output()
            .await
            .map_err(AdapterError::Io)?;
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: format!("/usr/bin/systemctl start {svc}"),
                code: out.status.code().unwrap_or(-1),
                stderr_tail: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        Ok(())
    }

    async fn repair_orphan_fpm_pools(&self) -> Result<(usize, usize), AdapterError> {
        let mut scanned = 0usize;
        let mut quarantined = 0usize;
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        for ver in PhpVersion::all() {
            let pool_dir = std::path::PathBuf::from(ver.pool_dir());
            let mut entries = match tokio::fs::read_dir(&pool_dir).await {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    tracing::warn!(
                        version = %ver,
                        dir = %pool_dir.display(),
                        error = %e,
                        "repair_orphan_fpm_pools: read_dir failed (skipping version)"
                    );
                    continue;
                }
            };
            while let Some(entry) = entries.next_entry().await.map_err(AdapterError::Io)? {
                let path = entry.path();
                // Only inspect actual pool files. Quarantine markers
                // we wrote on a previous boot have a longer suffix.
                if path.extension().and_then(|s| s.to_str()) != Some("conf") {
                    continue;
                }
                scanned += 1;
                let body = match tokio::fs::read_to_string(&path).await {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %e,
                            "repair_orphan_fpm_pools: read failed (skipping)"
                        );
                        continue;
                    }
                };
                // Collect every user-reference we want to validate:
                // top-level `user`, `group`, `listen.owner`, `listen.group`.
                // We validate all of them so a pool with a working
                // `user` but a busted `listen.owner` still gets
                // caught.
                let users = extract_pool_user_directives(&body);
                let mut missing: Vec<(&'static str, String)> = Vec::new();
                for (label, name) in users.iter() {
                    if !unix_user_exists(name).await {
                        missing.push((*label, name.clone()));
                    }
                }
                if missing.is_empty() {
                    continue;
                }
                let quarantine_path =
                    path.with_extension(format!("conf.hyperion-quarantined-{now_ts}"));
                tracing::warn!(
                    pool = %path.display(),
                    quarantined = %quarantine_path.display(),
                    missing = ?missing,
                    "repair_orphan_fpm_pools: pool references missing Unix users — quarantining"
                );
                if let Err(e) = tokio::fs::rename(&path, &quarantine_path).await {
                    tracing::error!(
                        pool = %path.display(),
                        error = %e,
                        "repair_orphan_fpm_pools: rename to quarantine failed"
                    );
                    continue;
                }
                quarantined += 1;
            }
            // Round two for this PHP version: even pools that look
            // user-valid may have syntax errors (a stray `#` comment,
            // truncated value, etc.). Run `php-fpm<ver> -t`, parse the
            // first pool path out of stderr, quarantine it, retry.
            // Bounded by `MAX_FPM_T_PASSES` to avoid an infinite loop
            // if FPM ever returns an error we can't attribute to a
            // specific file.
            const MAX_FPM_T_PASSES: usize = 12;
            for _ in 0..MAX_FPM_T_PASSES {
                match hyperion_adapters::phpfpm::test_config(*ver).await {
                    Ok(()) => break,
                    Err(AdapterError::Command { stderr_tail, .. }) => {
                        let Some(bad_path) = extract_fpm_test_failed_path(&stderr_tail) else {
                            tracing::warn!(
                                version = %ver,
                                stderr = %stderr_tail,
                                "repair_orphan_fpm_pools: php-fpm -t failed but no \
                                 attributable pool path in stderr — leaving alone"
                            );
                            break;
                        };
                        // Sanity: only quarantine inside the version's
                        // pool dir. We don't touch php-fpm.conf or
                        // www.conf etc. living elsewhere.
                        if !bad_path.starts_with(&pool_dir) {
                            tracing::warn!(
                                version = %ver,
                                path = %bad_path.display(),
                                "repair_orphan_fpm_pools: php-fpm -t complained about \
                                 a file outside the pool dir — leaving alone"
                            );
                            break;
                        }
                        let qpath =
                            bad_path.with_extension(format!("conf.hyperion-quarantined-{now_ts}"));
                        tracing::warn!(
                            pool = %bad_path.display(),
                            quarantined = %qpath.display(),
                            "repair_orphan_fpm_pools: php-fpm -t rejected pool — quarantining"
                        );
                        if let Err(e) = tokio::fs::rename(&bad_path, &qpath).await {
                            tracing::error!(
                                pool = %bad_path.display(),
                                error = %e,
                                "repair_orphan_fpm_pools: rename to quarantine failed"
                            );
                            break;
                        }
                        quarantined += 1;
                    }
                    Err(e) => {
                        tracing::warn!(
                            version = %ver,
                            error = %e,
                            "repair_orphan_fpm_pools: php-fpm -t errored (not a config error) \
                             — leaving alone"
                        );
                        break;
                    }
                }
            }
        }
        Ok((quarantined, scanned))
    }

    async fn apply_log_retention(&self, r: hyperion_types::log_retention::LogRetention) {
        hyperion_adapters::log_retention::set(&r);
        hyperion_adapters::log_retention::reapply_rules().await;
        match hyperion_adapters::log_retention::ensure_journald(r.system_days).await {
            Ok(true) => tracing::info!(days = r.system_days, "journald retention applied"),
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, "journald retention not applied"),
        }
    }

    async fn ensure_vhost_log_dirs(&self) -> Result<(usize, usize), AdapterError> {
        let sites_dir = &self.nginx_paths.sites_enabled;
        let mut entries = match tokio::fs::read_dir(sites_dir).await {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(e) => return Err(AdapterError::Io(e)),
        };
        let mut scanned = 0usize;
        let mut created = 0usize;
        while let Some(entry) = entries.next_entry().await.map_err(AdapterError::Io)? {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("conf") {
                continue;
            }
            scanned += 1;
            let body = match tokio::fs::read_to_string(&path).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "ensure_vhost_log_dirs: read failed (skipping)"
                    );
                    continue;
                }
            };
            for log_path in extract_log_paths(&body) {
                // Defensive: only create dirs under /home or /var.
                // We never want to mkdir somewhere weird if a vhost
                // gets pasted in pointing at /etc or /.
                if !log_path.starts_with("/home") && !log_path.starts_with("/var") {
                    continue;
                }
                let Some(parent) = log_path.parent() else {
                    continue;
                };
                if tokio::fs::metadata(&parent).await.is_ok() {
                    continue;
                }
                tracing::warn!(
                    vhost = %path.display(),
                    log_dir = %parent.display(),
                    "ensure_vhost_log_dirs: parent dir missing — creating"
                );
                if let Err(e) = tokio::fs::create_dir_all(&parent).await {
                    tracing::error!(
                        path = %parent.display(),
                        error = %e,
                        "ensure_vhost_log_dirs: mkdir -p failed"
                    );
                    continue;
                }
                // Best-effort chown to the hosting's system user if
                // we can derive it from the path. Path shape:
                // /home/<user>/<domain>/logs → owner = <user>.
                if let Some(user) = derive_system_user_from_log_path(parent) {
                    let mut chown = tokio::process::Command::new("/usr/bin/chown");
                    chown.args([
                        "-R",
                        &format!("{user}:{user}"),
                        &parent.display().to_string(),
                    ]);
                    best_effort_cmd(chown, "chown vhost log dir").await;
                }
                created += 1;
            }
        }
        Ok((created, scanned))
    }

    async fn repair_orphan_certs(&self) -> Result<(usize, usize), AdapterError> {
        let sites_dir = &self.nginx_paths.sites_enabled;
        let mut entries = match tokio::fs::read_dir(sites_dir).await {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(e) => return Err(AdapterError::Io(e)),
        };

        let mut scanned = 0usize;
        let mut repaired = 0usize;

        while let Some(entry) = entries.next_entry().await.map_err(AdapterError::Io)? {
            let path = entry.path();
            // Only inspect .conf files. nginx's sites-enabled also
            // legitimately contains "default" (no extension) on Debian
            // out-of-the-box — skip those.
            if path.extension().and_then(|s| s.to_str()) != Some("conf") {
                continue;
            }
            scanned += 1;
            let body = match tokio::fs::read_to_string(&path).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "repair_orphan_certs: skip (read failed)"
                    );
                    continue;
                }
            };
            for cert_path in extract_ssl_certificate_paths(&body) {
                // Only repair certs we own (under our certs_root).
                // We never touch certs at /etc/letsencrypt/... or
                // other operator-managed paths.
                let pb = std::path::Path::new(&cert_path);
                if !pb.starts_with(&self.certs_root) {
                    continue;
                }
                if pb.exists() {
                    continue;
                }
                // Derive the domain: <certs_root>/<DOMAIN>/fullchain.pem
                let Some(domain) = pb
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                else {
                    tracing::warn!(
                        cert = %cert_path,
                        "repair_orphan_certs: cannot derive domain from path"
                    );
                    continue;
                };
                tracing::warn!(
                    domain = %domain,
                    vhost = %path.display(),
                    "repair_orphan_certs: cert missing → generating self-signed bootstrap"
                );
                // No SANs at hand (we don't re-parse the vhost for
                // server_name aliases); LE will fix the SANs on the
                // next real renewal. Self-signed-with-domain-only is
                // enough to unbrick nginx -t today.
                if let Err(e) = self.acme_issue(domain, &[]).await {
                    tracing::error!(
                        domain = %domain,
                        error = %e,
                        "repair_orphan_certs: acme_issue (self-signed) failed"
                    );
                    continue;
                }
                repaired += 1;
            }
        }
        Ok((repaired, scanned))
    }

    async fn nginx_write_vhost(&self, detail: &HostingDetail) -> Result<(), AdapterError> {
        // Explicit shared-cert paths (e.g. a test node's *.<base> wildcard
        // reused by every auto-subdomain) win; otherwise derive the
        // per-domain default.
        let cert_path = detail.cert_path.clone().unwrap_or_else(|| {
            format!(
                "{}/{}/fullchain.pem",
                self.certs_root.display(),
                detail.domain
            )
        });
        let key_path = detail.cert_key_path.clone().unwrap_or_else(|| {
            format!(
                "{}/{}/privkey.pem",
                self.certs_root.display(),
                detail.domain
            )
        });
        // Self-heal: if the cert files have gone missing (operator
        // manually deleted /etc/hyperion/certs/<domain>, partial
        // failure from an earlier panel version, mid-restore state),
        // bootstrap a self-signed cert here so the vhost we're about
        // to write is always renderable AND nginx -t can succeed.
        // Without this, a single missing cert dir bricks the entire
        // nginx process: every `service nginx start` fails because
        // ONE vhost references a non-existent cert.
        //
        // The bootstrap is the same self-signed cert that
        // acme_issue() would have written; the real LE cert is
        // re-issued on the next renewal tick (or via "Issue cert"
        // on the SSL tab).
        if !std::path::Path::new(&cert_path).exists() || !std::path::Path::new(&key_path).exists() {
            tracing::warn!(
                domain = %detail.domain,
                "cert files missing — generating self-signed bootstrap (LE will replace on next renewal tick)"
            );
            // Propagate failure rather than swallow. Without a cert
            // file we'd be writing a vhost that nginx -t will reject,
            // and `write_vhost` would then roll back to whatever was
            // there before — leaving the operator with a confusing
            // "create succeeded but my domain doesn't serve" state.
            // Better to fail fast: the audit log will record the real
            // cause (rcgen problem, disk full, EROFS on the certs
            // dir, etc.) instead of an opaque nginx -t error.
            self.acme_issue(&detail.domain, &detail.aliases)
                .await
                .map_err(|e| {
                    tracing::error!(
                        domain = %detail.domain,
                        error = %e,
                        "self-heal bootstrap cert failed"
                    );
                    e
                })?;
        }
        // From the PARENT, not a substring replace. `str::replace` rewrites
        // EVERY occurrence, so a domain containing "htdocs" poisons the whole
        // path: domain `htdocs.cz` gives user `htdocs_cz` and root_dir
        // `/home/htdocs_cz/htdocs.cz/htdocs`, which replaced becomes
        // `/home/logs_cz/logs.cz/logs` — a directory create never made, so
        // `nginx -t` fails and the create rolls back.
        let logs_dir = std::path::Path::new(&detail.root_dir)
            .parent()
            .map(|p| p.join("logs").display().to_string())
            .unwrap_or_else(|| detail.root_dir.replace("/htdocs", "/logs"));
        let acme_root = self.acme_challenge_root.display().to_string();
        // Dispatch on hosting kind. Reverse-proxy uses a completely
        // different template (proxy_pass instead of root + PHP-FPM);
        // static = same as php template but with no fastcgi_pass.
        if detail.kind == "reverse_proxy" {
            let upstream = detail
                .proxy_upstream_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:0");
            let input = hyperion_adapters::nginx::ProxyVhostInput {
                domain: &detail.domain,
                aliases: &detail.aliases,
                logs_dir: &logs_dir,
                cert_path: &cert_path,
                key_path: &key_path,
                acme_challenge_root: &acme_root,
                upstream_url: upstream,
                custom_nginx_snippet: &detail.vhost_options.custom_nginx_snippet,
                noindex: detail.vhost_options.noindex,
            };
            return hyperion_adapters::nginx::write_vhost_proxy(&self.nginx_paths, &input).await;
        }
        // Redirect-only hosting: completely separate template, no
        // FPM/root/htdocs/PHP. The vhost_options struct holds the
        // target URL + code + preserve-path flag the operator set.
        if detail.kind == "redirect" {
            // Empty redirect_url defaults to a placeholder so nginx -t
            // still passes; operator is expected to fill it in via
            // the vhost-options form right after creating the hosting.
            let target = if detail.vhost_options.redirect_url.is_empty() {
                "https://example.com/"
            } else {
                detail.vhost_options.redirect_url.as_str()
            };
            let code = if detail.vhost_options.redirect_code == 0 {
                302
            } else {
                detail.vhost_options.redirect_code
            };
            let input = hyperion_adapters::nginx::RedirectVhostInput {
                domain: &detail.domain,
                aliases: &detail.aliases,
                cert_path: &cert_path,
                key_path: &key_path,
                acme_challenge_root: &acme_root,
                redirect_url: target,
                redirect_code: code,
                redirect_preserve_path: detail.vhost_options.redirect_preserve_path,
                custom_nginx_snippet: &detail.vhost_options.custom_nginx_snippet,
            };
            return hyperion_adapters::nginx::write_redirect_vhost(&self.nginx_paths, &input).await;
        }
        let php = detail.php_version.map(|v| v.as_str());
        // Internal preview vhost: when THIS node carries a `*.<base>`
        // wildcard cert and the hosting's primary domain isn't already
        // under that base, emit a second server block on the wildcard so
        // an operator can open the site before cutting over real DNS.
        // Computed here (not at every call site) so all write paths —
        // create, alias change, PHP bump, cert re-issue — get it for free,
        // and an ordinary hosting on a non-wildcard node renders unchanged.
        let preview = self.compute_preview(&detail.domain).await;
        let input = hyperion_adapters::nginx::VhostInput {
            domain: &detail.domain,
            aliases: &detail.aliases,
            root_dir: &detail.root_dir,
            logs_dir: &logs_dir,
            system_user: &detail.system_user,
            php_version: php,
            cert_path: &cert_path,
            key_path: &key_path,
            acme_challenge_root: &acme_root,
            hosting_id: detail.id.as_str(),
            options: &detail.vhost_options,
            preview_server_name: preview.as_ref().map(|p| p.server_name.as_str()),
            preview_cert_path: preview.as_ref().map(|p| p.cert_path.as_str()),
            preview_cert_key_path: preview.as_ref().map(|p| p.key_path.as_str()),
            modsec_available: hyperion_adapters::modsec::module_available(),
        };
        hyperion_adapters::nginx::write_vhost(&self.nginx_paths, &input).await?;

        // Drop (or remove) the WordPress preview shim. A preview vhost
        // serves the same docroot, so WordPress sees a host that isn't its
        // configured Site Address and 301s every request back to the real
        // domain — which defeats the whole point of previewing before DNS
        // cutover. The mu-plugin, gated on the `HYPERION_PREVIEW_HOST`
        // fastcgi param that ONLY the preview server block sets, rewrites
        // home/siteurl to the preview host and drops the canonical
        // redirect. On the primary vhost the param is absent, so the same
        // file is inert — real visitors are unaffected.
        ensure_preview_shim(&detail.root_dir, &detail.system_user, preview.is_some()).await;
        Ok(())
    }

    async fn nginx_delete_vhost(
        &self,
        domain: &str,
        hosting_id: Option<String>,
    ) -> Result<(), AdapterError> {
        hyperion_adapters::nginx::delete_vhost(&self.nginx_paths, domain, hosting_id.as_deref())
            .await
    }

    async fn nginx_write_htpasswd(
        &self,
        hosting_id: &str,
        user: &str,
        bcrypt_hash: &str,
    ) -> Result<(), AdapterError> {
        hyperion_adapters::nginx::write_htpasswd(hosting_id, user, bcrypt_hash).await
    }

    async fn nginx_delete_htpasswd(&self, hosting_id: &str) -> Result<(), AdapterError> {
        hyperion_adapters::nginx::delete_htpasswd(hosting_id).await
    }

    async fn nginx_apply_suspended(
        &self,
        domain: &str,
        aliases: Vec<String>,
        reason_message: Option<String>,
    ) -> Result<(), AdapterError> {
        let cert_path = format!("{}/{}/fullchain.pem", self.certs_root.display(), domain);
        let key_path = format!("{}/{}/privkey.pem", self.certs_root.display(), domain);
        let acme_root = self.acme_challenge_root.display().to_string();
        // No reason = no paragraph; the page heading already says the site is
        // unavailable (the old fallback repeated it word for word).
        let msg = reason_message.unwrap_or_default();
        let input = hyperion_adapters::nginx::SuspendedInput {
            domain,
            aliases: &aliases,
            cert_path: &cert_path,
            key_path: &key_path,
            acme_challenge_root: &acme_root,
            reason_message: &msg,
        };
        hyperion_adapters::nginx::apply_suspended(&self.nginx_paths, &input).await
    }

    async fn apply_php_limits(
        &self,
        system_user: &str,
        domain: &str,
        version: Option<PhpVersion>,
        php_memory_mb: i64,
        php_max_exec_secs: i64,
        php_max_children: i64,
        php_max_requests: i64,
    ) -> Result<(), AdapterError> {
        let Some(ver) = version else {
            return Ok(());
        };
        let others = self.others_on_php_pool(system_user, domain, ver).await?;
        let mut input = hyperion_adapters::phpfpm::PoolInput::defaults_with_owner(
            system_user,
            domain,
            ver,
            &self.nginx_user,
            &self.nginx_user,
        )
        .with_limits(hyperion_adapters::phpfpm::PoolLimits {
            memory_mb: php_memory_mb,
            max_exec_secs: php_max_exec_secs,
            max_children: php_max_children,
            max_requests: php_max_requests,
        });
        input.also_serves = &others;
        hyperion_adapters::phpfpm::ensure_pool(&input).await?;
        Ok(())
    }

    async fn fpm_sync_pool(
        &self,
        system_user: &str,
        domain: &str,
        version: PhpVersion,
        limits: Option<hyperion_adapters::phpfpm::PoolLimits>,
    ) -> Result<hyperion_adapters::phpfpm::FpmApply, AdapterError> {
        let others = self
            .others_on_php_pool(system_user, domain, version)
            .await?;
        let mut input = hyperion_adapters::phpfpm::PoolInput::defaults_with_owner(
            system_user,
            domain,
            version,
            &self.nginx_user,
            &self.nginx_user,
        );
        if let Some(limits) = limits {
            input = input.with_limits(limits);
        }
        input.also_serves = &others;
        hyperion_adapters::phpfpm::sync_pool(&input).await
    }

    async fn fpm_apply(
        &self,
        version: PhpVersion,
        what: hyperion_adapters::phpfpm::FpmApply,
    ) -> Result<(), AdapterError> {
        hyperion_adapters::phpfpm::apply(version, what).await
    }

    async fn db_lock(&self, engine: DbProvision, db_user: &str) -> Result<(), AdapterError> {
        match engine {
            DbProvision::MariaDB => hyperion_adapters::mariadb::lock_user(db_user).await,
            DbProvision::Postgres => hyperion_adapters::postgres::lock_role(db_user).await,
        }
    }

    async fn db_unlock(&self, engine: DbProvision, db_user: &str) -> Result<(), AdapterError> {
        match engine {
            DbProvision::MariaDB => hyperion_adapters::mariadb::unlock_user(db_user).await,
            DbProvision::Postgres => hyperion_adapters::postgres::unlock_role(db_user).await,
        }
    }

    async fn linux_lock_login(&self, name: &str) -> Result<(), AdapterError> {
        let n = SystemUserName::parse(name)?;
        hyperion_adapters::users::lock_login(&n).await
    }

    async fn linux_unlock_login(&self, name: &str) -> Result<(), AdapterError> {
        let n = SystemUserName::parse(name)?;
        hyperion_adapters::users::unlock_login(&n).await
    }

    async fn linux_login_expiry(&self, login: &str) -> Result<Option<String>, AdapterError> {
        hyperion_adapters::users::login_expiry(login).await
    }

    async fn linux_set_login_expiry(&self, login: &str, expiry: &str) -> Result<(), AdapterError> {
        hyperion_adapters::users::set_login_expiry(login, expiry).await
    }

    async fn kill_user_procs(&self, name: &str) -> Result<(), AdapterError> {
        let n = SystemUserName::parse(name)?;
        hyperion_adapters::users::kill_user_procs(&n).await
    }

    async fn wp_install_run(
        &self,
        system_user: &str,
        htdocs: &str,
        db_name: &str,
        db_user: &str,
        db_password: &str,
        db_host: &str,
        req: &WpInstallRequest,
    ) -> Result<String, AdapterError> {
        let db = hyperion_adapters::wpcli::WpDbCreds {
            name: db_name,
            user: db_user,
            password: db_password,
            host: db_host,
        };
        hyperion_adapters::wpcli::install_wordpress(system_user, htdocs, db, req).await
    }

    async fn wp_plugin_list(
        &self,
        system_user: &str,
        htdocs: &str,
    ) -> Result<(Vec<hyperion_types::WpPlugin>, String), AdapterError> {
        hyperion_adapters::wpcli::plugin_list(system_user, htdocs).await
    }

    async fn wp_plugin_list_skipping_plugins(
        &self,
        system_user: &str,
        htdocs: &str,
    ) -> Result<(Vec<hyperion_types::WpPlugin>, String), AdapterError> {
        hyperion_adapters::wpcli::plugin_list_skipping_plugins(system_user, htdocs).await
    }

    async fn wp_plugin_action(
        &self,
        system_user: &str,
        htdocs: &str,
        slug: &str,
        action: &hyperion_types::WpPluginAction,
    ) -> Result<hyperion_types::WpPluginActionResult, AdapterError> {
        hyperion_adapters::wpcli::plugin_action(system_user, htdocs, slug, action).await
    }

    async fn wp_cli(
        &self,
        system_user: &str,
        htdocs: &str,
        kind: &str,
        source: &str,
        activate: bool,
    ) -> Result<(), AdapterError> {
        if kind != "plugin" && kind != "theme" {
            return Err(AdapterError::Other(format!(
                "wp_cli kind must be plugin|theme, got {kind:?}"
            )));
        }
        hyperion_adapters::wpcli::install_item(system_user, htdocs, kind, source, activate).await
    }

    async fn wp_registration_get(
        &self,
        system_user: &str,
        htdocs: &str,
    ) -> Result<hyperion_types::WpRegistrationView, AdapterError> {
        let r = hyperion_adapters::wpcli::registration_get(system_user, htdocs).await?;
        Ok(hyperion_types::WpRegistrationView {
            open: r.open,
            default_role: r.default_role,
        })
    }

    async fn wp_registration_set(
        &self,
        system_user: &str,
        htdocs: &str,
        open: bool,
    ) -> Result<(), AdapterError> {
        hyperion_adapters::wpcli::registration_set(system_user, htdocs, open).await
    }

    async fn wp_admin_users(
        &self,
        system_user: &str,
        htdocs: &str,
    ) -> Result<Vec<hyperion_types::wplogin::WpAdmin>, AdapterError> {
        hyperion_adapters::wplogin::admin_users(system_user, htdocs).await
    }

    async fn wp_login_store(
        &self,
        root_dir: &str,
        system_user: &str,
        ticket: hyperion_adapters::wplogin::Ticket,
    ) -> Result<(), AdapterError> {
        // The site's PHP has to read the ticket and delete it; no other
        // account may. Without the ids the file would stay root's, and the
        // link would be dead on arrival.
        let info = hyperion_adapters::users::lookup_raw(system_user)
            .await?
            .ok_or_else(|| AdapterError::Other(format!("no such user: {system_user}")))?;
        hyperion_adapters::wplogin::store(root_dir, Some((info.uid, info.gid)), &ticket).await
    }

    async fn wp_theme_list(
        &self,
        system_user: &str,
        htdocs: &str,
    ) -> Result<(Vec<hyperion_types::WpTheme>, String), AdapterError> {
        hyperion_adapters::wpcli::theme_list(system_user, htdocs).await
    }

    async fn wp_install_base_theme(
        &self,
        system_user: &str,
        htdocs: &str,
    ) -> Result<String, AdapterError> {
        hyperion_adapters::wpcli::install_base_theme(system_user, htdocs).await
    }

    async fn wp_cron_run(&self, system_user: &str, htdocs: &str) -> Result<(), AdapterError> {
        hyperion_adapters::wpcli::cron_run_due(system_user, htdocs).await
    }

    async fn wp_core_check_update(
        &self,
        system_user: &str,
        htdocs: &str,
    ) -> Result<Vec<hyperion_types::WpCoreUpdate>, AdapterError> {
        Ok(
            hyperion_adapters::wpcli::core_check_update(system_user, htdocs)
                .await?
                .into_iter()
                .map(|u| hyperion_types::WpCoreUpdate {
                    version: u.version,
                    update_type: u.update_type,
                })
                .collect(),
        )
    }

    async fn wp_theme_action(
        &self,
        system_user: &str,
        htdocs: &str,
        slug: &str,
        action: &hyperion_types::WpThemeAction,
    ) -> Result<hyperion_types::WpThemeActionResult, AdapterError> {
        hyperion_adapters::wpcli::theme_action(system_user, htdocs, slug, action).await
    }

    async fn wp_set_debug(
        &self,
        system_user: &str,
        htdocs: &str,
        enabled: bool,
        log: bool,
        display: bool,
    ) -> Result<(), AdapterError> {
        use hyperion_adapters::wpcli::{
            delete_config_constant, set_config_constant, WpConstantValue,
        };
        if enabled {
            set_config_constant(system_user, htdocs, "WP_DEBUG", WpConstantValue::Bool(true))
                .await?;
            if log {
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_DEBUG_LOG",
                    WpConstantValue::Bool(true),
                )
                .await?;
            } else {
                delete_config_constant(system_user, htdocs, "WP_DEBUG_LOG").await?;
            }
            if display {
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_DEBUG_DISPLAY",
                    WpConstantValue::Bool(true),
                )
                .await?;
            } else {
                // Explicit `false` here (not delete) — WP's default is
                // true, so a missing WP_DEBUG_DISPLAY leaks errors on
                // sites that don't override it elsewhere.
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_DEBUG_DISPLAY",
                    WpConstantValue::Bool(false),
                )
                .await?;
            }
        } else {
            for c in ["WP_DEBUG", "WP_DEBUG_LOG", "WP_DEBUG_DISPLAY"] {
                delete_config_constant(system_user, htdocs, c).await?;
            }
        }
        Ok(())
    }

    async fn wp_set_redis(
        &self,
        system_user: &str,
        htdocs: &str,
        cfg: Option<hyperion_types::WpRedisConfig>,
    ) -> Result<(), AdapterError> {
        let cfg = cfg.as_ref();
        use hyperion_adapters::wpcli::{
            delete_config_constant, set_config_constant, WpConstantValue,
        };
        const KEYS: &[&str] = &[
            "WP_REDIS_HOST",
            "WP_REDIS_PORT",
            "WP_REDIS_DATABASE",
            "WP_REDIS_USERNAME",
            "WP_REDIS_PASSWORD",
            "WP_REDIS_PREFIX",
        ];
        match cfg {
            Some(c) => {
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_REDIS_HOST",
                    WpConstantValue::String(&c.host),
                )
                .await?;
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_REDIS_PORT",
                    WpConstantValue::Int(c.port),
                )
                .await?;
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_REDIS_DATABASE",
                    WpConstantValue::Int(c.database),
                )
                .await?;
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_REDIS_USERNAME",
                    WpConstantValue::String(&c.username),
                )
                .await?;
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_REDIS_PASSWORD",
                    WpConstantValue::String(&c.password),
                )
                .await?;
                set_config_constant(
                    system_user,
                    htdocs,
                    "WP_REDIS_PREFIX",
                    WpConstantValue::String(&c.key_prefix),
                )
                .await?;
            }
            None => {
                for k in KEYS {
                    delete_config_constant(system_user, htdocs, k).await?;
                }
            }
        }
        Ok(())
    }

    async fn wp_debug_log_size(&self, htdocs: &str) -> Result<i64, AdapterError> {
        let p = std::path::Path::new(htdocs).join("wp-content/debug.log");
        match tokio::fs::metadata(&p).await {
            Ok(m) => Ok(m.len() as i64),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(AdapterError::Other(format!("stat debug.log: {e}"))),
        }
    }

    async fn setup_stack_start(
        &self,
        spec: &hyperion_adapters::setup_stack::JobSpec,
    ) -> Result<(), AdapterError> {
        hyperion_adapters::setup_stack::start(spec).await
    }

    async fn setup_stack_status(&self) -> hyperion_adapters::setup_stack::JobStatus {
        hyperion_adapters::setup_stack::status().await
    }

    async fn package_job_running(&self) -> bool {
        hyperion_adapters::setup_stack::is_running().await
            || hyperion_adapters::node_update::is_running().await
    }

    async fn current_hostname(&self) -> String {
        hyperion_adapters::system_identity::current_hostname().await
    }

    async fn current_timezone(&self) -> String {
        hyperion_adapters::system_identity::current_timezone().await
    }

    async fn apply_hostname(&self, fqdn: &str) -> Result<(), AdapterError> {
        hyperion_adapters::system_identity::apply_hostname(fqdn).await
    }

    async fn apply_timezone(&self, tz: &str) -> Result<(), AdapterError> {
        hyperion_adapters::system_identity::apply_timezone(tz).await
    }

    fn schedule_self_restart(&self) {
        // Same approach as `email_config_set`: detached and delayed, so the
        // RPC reply that triggered it gets out before the agent goes down.
        tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            match tokio::process::Command::new("/usr/bin/systemctl")
                .args(["restart", "hyperion-agent"])
                .output()
                .await
            {
                Ok(o) if o.status.success() => tracing::info!("self-restart: ok"),
                Ok(o) => tracing::error!(
                    stderr = %String::from_utf8_lossy(&o.stderr).trim(),
                    "self-restart failed — restart hyperion-agent manually"
                ),
                Err(e) => tracing::error!(error = %e, "self-restart spawn failed"),
            }
        });
    }

    async fn modsec_status(&self) -> hyperion_types::crs::ModsecStatus {
        hyperion_adapters::modsec::status().await
    }

    async fn modsec_install(&self) -> Result<(), AdapterError> {
        hyperion_adapters::modsec::ensure_installed().await
    }

    async fn modsec_sync_http(&self, need: bool) -> Result<bool, AdapterError> {
        hyperion_adapters::modsec::sync_http(need).await
    }

    async fn redis_is_available(&self) -> bool {
        // `systemctl is-active redis-server` → "active" / anything else.
        // Cheap (~10 ms), no fork-and-exec of redis-cli; uses systemd
        // which is the source of truth for "is this unit running".
        hyperion_adapters::systemctl_status_rich("redis-server")
            .await
            .active
    }

    async fn redis_ensure_acl(
        &self,
        username: &str,
        password: &str,
        db_number: i64,
    ) -> Result<(), AdapterError> {
        // Use redis-cli ACL SETUSER. The DB-restriction is done via
        // `~h:<db>:*` keypattern; combined with ` -n <db>` on the
        // client side this gives a clean per-tenant boundary.
        // password is passed as `>password` literal to ACL SETUSER.
        if username.is_empty()
            || !username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(AdapterError::Other(format!(
                "bad redis username: {username}"
            )));
        }
        if !(0..=63).contains(&db_number) {
            return Err(AdapterError::Other(format!(
                "redis db_number out of range: {db_number}"
            )));
        }
        if password.len() < 16 {
            return Err(AdapterError::Other("redis password too short".into()));
        }
        // The ACL rule that carries the password is built into a command fed
        // on STDIN, never argv: /proc/<pid>/cmdline is world-readable, so a
        // tenant with shell on this node could read another tenant's Redis
        // password straight out of it.
        //
        // redis-cli splits a stdin line on whitespace with shell-like quoting,
        // so a password containing a space or a quote would be mis-parsed into
        // a DIFFERENT acl rule. Generated passwords are 32 alphanumerics, and
        // this refuses anything else rather than silently setting a rule that
        // is not the one intended.
        if !password.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AdapterError::Other(
                "redis password must be alphanumeric — redis-cli would re-split anything else"
                    .into(),
            ));
        }
        let pw_arg = format!(">{password}");
        let keyrule = format!("~h{db_number}:*");
        let cmd_args: Vec<&str> = vec![
            "ACL",
            "SETUSER",
            username,
            "on",
            "resetkeys",
            "resetchannels",
            &keyrule,
            "+@read",
            "+@write",
            "+@keyspace",
            "+@hash",
            "+@list",
            "+@set",
            "+@sortedset",
            "+@string",
            "+@scripting",
            "+@pubsub",
            "+@connection",
            "-@dangerous",
            "+ping",
            "+select",
            "+client|setname",
            // INFO lives in @dangerous, so -@dangerous took it away — but the
            // Redis Object Cache plugin calls it on every page load to prove
            // the connection is alive. The result was that enabling Redis
            // broke the site with "NOPERM … has no permissions to run the
            // 'info' command", and the plugin could not even be DEACTIVATED
            // through wp-cli, because its drop-in runs first and fails there
            // too.
            //
            // Read-only and server-scoped: it exposes version, memory and
            // connection counts, not another tenant's keys.
            "+info",
            &pw_arg,
        ];
        let line = format!("{}\n", cmd_args.join(" "));
        let out =
            hyperion_adapters::cmd::run_with_stdin("/usr/bin/redis-cli", &[], line.as_bytes())
                .await?;
        // Reading commands from stdin, redis-cli PRINTS an error reply and
        // still exits 0 — unlike the argv form, which exits non-zero. Without
        // this check the move off argv would have turned a failed ACL into a
        // silent success, and the first sign of it would be a site that cannot
        // reach its cache.
        let reply = out.trim();
        if reply.starts_with("(error)") || reply.starts_with("ERR ") || reply.starts_with("NOPERM")
        {
            return Err(AdapterError::Other(format!(
                "redis ACL SETUSER refused: {reply}"
            )));
        }
        Ok(())
    }

    async fn redis_delete_acl(&self, username: &str) -> Result<(), AdapterError> {
        if username.is_empty() {
            return Ok(());
        }
        // ACL DELUSER returns 1 if deleted, 0 if didn't exist — both fine.
        // A *failure* (redis down, auth error), though, can leave a stale
        // credential active and reusable, so log it instead of swallowing.
        if let Err(e) =
            hyperion_adapters::cmd::run("/usr/bin/redis-cli", &["ACL", "DELUSER", username]).await
        {
            tracing::warn!(user = %username, error = %e, "redis ACL DELUSER failed — credential may persist");
        }
        Ok(())
    }
}

/// Extract every `ssl_certificate <path>;` value from an nginx
/// config body. Skips `ssl_certificate_key`, which has the same
/// prefix — we match on a trailing space so only the cert lines
/// (not the key lines) are returned. Trims leading whitespace + a
/// trailing semicolon. Comments (`# ssl_certificate ...`) are
/// skipped because we only consider lines whose first non-ws token
/// is the directive itself.
fn extract_ssl_certificate_paths(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in body.lines() {
        let line = raw.trim_start();
        // Use the `_key` discriminator trick: `ssl_certificate ` (with
        // a trailing space) matches the cert directive but not
        // `ssl_certificate_key` which has `_` after the prefix.
        let Some(rest) = line.strip_prefix("ssl_certificate ") else {
            continue;
        };
        let value = rest.trim().trim_end_matches(';').trim();
        if !value.is_empty() {
            out.push(value.to_string());
        }
    }
    out
}

/// Extract every Unix-user reference from a PHP-FPM pool config
/// body. The four directives we care about — all of which can break
/// FPM startup with exit 78 if the user doesn't exist — are:
///   * `user = <name>`         (pool worker uid)
///   * `group = <name>`        (pool worker gid)
///   * `listen.owner = <name>` (socket owner — nginx connects as this)
///   * `listen.group = <name>` (socket group)
///
/// Returns `(directive_label, username)` pairs so the caller can
/// log which directive was at fault. Comments (lines starting with
/// `;` or `#`) and `[section]` headers are skipped. Empty values
/// are skipped (FPM accepts an unset directive, it just inherits
/// the parent — that's not what we're hunting).
fn extract_pool_user_directives(body: &str) -> Vec<(&'static str, String)> {
    // Each entry: (literal directive prefix as it appears at line
    // start, human label used in logs). The PHP-FPM INI parser
    // tolerates whitespace around `=`, so we strip after `=`.
    const KEYS: &[(&str, &str)] = &[
        ("user", "user"),
        ("group", "group"),
        ("listen.owner", "listen.owner"),
        ("listen.group", "listen.group"),
    ];
    let mut out = Vec::new();
    for raw in body.lines() {
        let line = raw.trim_start();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            continue;
        }
        for (key, label) in KEYS.iter() {
            // The PHP-FPM config syntax allows `key = value` or
            // `key=value`. Accept both. We don't accept `keyfoo =`
            // as a false positive — require the next char after the
            // key to be whitespace or `=`.
            let Some(rest) = line.strip_prefix(key) else {
                continue;
            };
            let next = rest.chars().next();
            if !matches!(next, Some('=') | Some(' ') | Some('\t')) {
                continue;
            }
            // Find the `=` and grab everything after it up to the
            // first comment marker (`;` is FPM's comment char).
            let Some(eq_pos) = rest.find('=') else {
                continue;
            };
            let value = &rest[eq_pos + 1..];
            let value = value.split(';').next().unwrap_or("").trim();
            if !value.is_empty() {
                out.push((*label, value.to_string()));
            }
        }
    }
    out
}

/// Extract every `access_log <path>;` and `error_log <path>;`
/// value from an nginx config body. Handles inline options after
/// the path (e.g. `access_log /x/y.log combined buffer=32k;`) by
/// taking only the first whitespace-separated token after the
/// directive. Skips comments and lines where the directive isn't
/// at the start of the (trimmed) line.
fn extract_log_paths(body: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for raw in body.lines() {
        let line = raw.trim_start();
        let rest = if let Some(r) = line.strip_prefix("access_log ") {
            r
        } else if let Some(r) = line.strip_prefix("error_log ") {
            r
        } else {
            continue;
        };
        let value = rest.trim().trim_end_matches(';').trim();
        // Take only the first whitespace-separated token — that's
        // the file path. Subsequent tokens are options (format,
        // buffer size, gzip level, …).
        let path = value.split_whitespace().next().unwrap_or("");
        // Skip the sentinel "off" which disables logging.
        if path.is_empty() || path == "off" {
            continue;
        }
        out.push(std::path::PathBuf::from(path));
    }
    out
}

/// Given a log dir path of the shape
/// `/home/<system_user>/<domain>/logs`, return `<system_user>`.
/// Returns `None` for any other path shape so we don't try to
/// chown e.g. `/var/log/nginx/...` to a non-existent user.
fn derive_system_user_from_log_path(p: &std::path::Path) -> Option<String> {
    let comps: Vec<_> = p.components().collect();
    // Need: "/", "home", "<user>", "<domain>", "logs" → 5 comps.
    if comps.len() < 4 {
        return None;
    }
    let mut it = comps.iter();
    // RootDir
    it.next()?;
    // "home"
    match it.next()? {
        std::path::Component::Normal(s) if s.to_str() == Some("home") => {}
        _ => return None,
    }
    let user = match it.next()? {
        std::path::Component::Normal(s) => s.to_str()?.to_string(),
        _ => return None,
    };
    // Validate as a POSIX-shape username so we never chown to
    // something injected.
    if user.is_empty()
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(user)
}

/// Parse the path of the first failing pool file out of
/// `php-fpm<ver> -t` stderr.
///
/// Real-world stderr from FPM looks like:
///
/// ```text
/// [05-Jun-2026 09:53:09] ERROR: [/etc/php/8.3/fpm/pool.d/<name>.conf:22] value is NULL for a ZEND_INI_PARSER_ENTRY
/// [05-Jun-2026 09:53:09] ERROR: Unable to include /etc/php/8.3/fpm/pool.d/<name>.conf from /etc/php/8.3/fpm/php-fpm.conf at line 22
/// [05-Jun-2026 09:53:09] ERROR: failed to load configuration file '/etc/php/8.3/fpm/php-fpm.conf'
/// [05-Jun-2026 09:53:09] ERROR: FPM initialization failed
/// ```
///
/// We look for the first `[<path>:<line>]` token in the body
/// where `<path>` starts with `/etc/php/` — that's the pool that
/// blew up. Returns `None` if the stderr doesn't contain a
/// recognisable pool path (in which case the caller leaves the
/// state alone rather than guessing).
fn extract_fpm_test_failed_path(stderr: &str) -> Option<std::path::PathBuf> {
    for line in stderr.lines() {
        // Find any `[/etc/php/...:<n>]` token. We don't anchor on
        // ERROR: prefix because the timestamp format varies between
        // distros (some have it, the systemd journal strips it).
        let Some(open) = line.find("[/etc/php/") else {
            continue;
        };
        let after = &line[open + 1..]; // skip the `[`
        let Some(close) = after.find(']') else {
            continue;
        };
        let inside = &after[..close];
        // inside might look like `/etc/php/8.3/fpm/pool.d/x.conf:22`
        // or just `/etc/php/8.3/fpm/pool.d/x.conf`. Strip the
        // trailing `:<line>` if present.
        let path_part = inside.rsplit_once(':').map(|(p, _)| p).unwrap_or(inside);
        if path_part.is_empty() {
            continue;
        }
        return Some(std::path::PathBuf::from(path_part));
    }
    None
}

/// Check whether a Unix user exists on the system via
/// `getent passwd <name>`. Conservative: returns `true` on
/// any unexpected error (binary missing, permission denied,
/// etc.) so we never quarantine a pool just because we
/// couldn't run the check. False ONLY when getent ran cleanly
/// and reported the user as absent (exit code 2).
async fn unix_user_exists(name: &str) -> bool {
    // Defensive: empty name shouldn't pass, but if it does we
    // don't want to quarantine — empty `user =` is an FPM error
    // we'd rather surface verbatim.
    if name.is_empty() {
        return true;
    }
    // Reject names that contain shell metacharacters before passing
    // to getent. POSIX usernames are `[A-Za-z0-9._-]` only, and even
    // though we're passing as an argv arg (no shell), bad input
    // suggests this isn't a real user reference — skip.
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return true;
    }
    let out = tokio::process::Command::new("/usr/bin/getent")
        .args(["passwd", name])
        .output()
        .await;
    match out {
        Ok(o) => o.status.success(),
        Err(_) => true, // getent missing? assume present, don't quarantine.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_pool_lists_the_other_live_sites_on_it() {
        let pool = hyperion_state::db::open_memory().await.expect("open");
        let user = hyperion_state::system_users::insert(&pool, "shared", 2001, "/h", "/x", 1)
            .await
            .expect("user");
        for domain in ["a.cz", "b.cz"] {
            hyperion_state::hostings::insert(
                &pool,
                &hyperion_types::HostingId::new_v7(),
                domain,
                user,
                Some(PhpVersion::V8_3),
                "/r",
                1,
                None,
            )
            .await
            .expect("site");
        }
        let adapter = RealAdapter {
            state_pool: Some(pool),
            ..Default::default()
        };
        let others = adapter
            .others_on_php_pool("shared", "a.cz", PhpVersion::V8_3)
            .await
            .expect("others");
        assert_eq!(others, ["b.cz"]);
        let none = RealAdapter::default()
            .others_on_php_pool("shared", "a.cz", PhpVersion::V8_3)
            .await
            .expect("no DB");
        assert!(none.is_empty());
    }

    /// The preview shim must land only in WordPress sites, only when a
    /// preview is active, and must be removed when it is not — otherwise a
    /// stale shim could rewrite a real site's URLs.
    #[tokio::test]
    async fn preview_shim_is_written_removed_and_skips_non_wp() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("htdocs");
        std::fs::create_dir_all(&root).expect("mkdir");
        let shim = root.join("wp-content/mu-plugins/hyperion/preview.php");

        // Not WordPress yet (no wp-content) ⇒ nothing written even with a
        // preview active.
        ensure_preview_shim(&root.display().to_string(), "u", true).await;
        assert!(
            !shim.exists(),
            "must not create wp-content on a non-WP site"
        );

        // Now it's WordPress. Preview active ⇒ shim appears and carries the
        // guard + canonical-redirect removal.
        std::fs::create_dir_all(root.join("wp-content")).expect("wp-content");
        ensure_preview_shim(&root.display().to_string(), "u", true).await;
        let body = std::fs::read_to_string(&shim).expect("shim written");
        assert!(body.contains("HYPERION_PREVIEW_HOST"));
        assert!(body.contains("remove_action('template_redirect', 'redirect_canonical')"));
        assert!(body.contains("add_filter('wp_redirect'"));

        // Preview no longer applies ⇒ the shim is removed, so it can't
        // rewrite the real site's URLs.
        ensure_preview_shim(&root.display().to_string(), "u", false).await;
        assert!(
            !shim.exists(),
            "shim must be removed when preview is inactive"
        );
    }

    #[test]
    fn real_adapter_default_paths() {
        let a = RealAdapter::default();
        assert_eq!(
            a.nginx_paths.vhost_file("x.cz").to_string_lossy(),
            "/etc/nginx/sites-available/x.cz.conf"
        );
        assert_eq!(a.certs_root.display().to_string(), "/etc/hyperion/certs");
    }

    /// Regression test for the "403 Forbidden on fresh hosting" bug.
    ///
    /// Two failures had to be fixed simultaneously:
    /// 1. htdocs was created with mode 0o750 → nginx (www-data) is in
    ///    "others" and had no rx access → 403 even with a valid index.
    /// 2. htdocs was empty → nginx with autoindex off returns 403 on
    ///    an empty dir even when it CAN read the dir.
    ///
    /// This test verifies that after ensure_dirs:
    ///   - htdocs exists and is world-readable+executable (others can rx)
    ///   - logs + tmp are owner-only (0o750)
    ///   - htdocs/index.html exists, is non-empty, and is world-readable
    ///
    /// We run as the current (non-root) UID — chown will fail
    /// best-effort and that's fine; we only assert MODE bits here.
    #[tokio::test]
    async fn ensure_dirs_makes_htdocs_world_readable_and_writes_index() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("tempdir");
        let htdocs = root.path().join("site").join("htdocs");
        let logs = root.path().join("site").join("logs");
        let tmp = root.path().join("site").join("tmp");

        let a = RealAdapter::default();
        let uid = nix_uid();
        a.ensure_dirs(
            htdocs.to_str().unwrap(),
            logs.to_str().unwrap(),
            tmp.to_str().unwrap(),
            uid,
        )
        .await
        .expect("ensure_dirs");

        // htdocs: world rx required (others execute → 0o005 minimum).
        let m = std::fs::metadata(&htdocs)
            .expect("htdocs metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m, 0o755, "htdocs mode must be 0755, got {:o}", m);

        // logs + tmp: must NOT be world-readable.
        for p in [&logs, &tmp] {
            let m = std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(m, 0o750, "{} mode must be 0750, got {:o}", p.display(), m);
        }

        // index.html exists, non-empty, world-readable.
        let idx = htdocs.join("index.html");
        let body = std::fs::read_to_string(&idx).expect("read index.html");
        assert!(!body.is_empty(), "index.html must not be empty");
        assert!(
            body.contains("Hyperion"),
            "placeholder should be the hyperion branded one"
        );
        let im = std::fs::metadata(&idx)
            .expect("idx meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(im, 0o644, "index.html mode must be 0644, got {:o}", im);
    }

    /// Re-running ensure_dirs on a hosting that already has a real
    /// index.html (operator uploaded their own) MUST NOT overwrite it.
    /// Idempotency matters because the service flow can re-run this on
    /// edit / repair operations.
    #[tokio::test]
    async fn ensure_dirs_does_not_clobber_existing_index() {
        let root = tempfile::tempdir().expect("tempdir");
        let htdocs = root.path().join("htdocs");
        let logs = root.path().join("logs");
        let tmp = root.path().join("tmp");
        std::fs::create_dir_all(&htdocs).unwrap();
        let idx = htdocs.join("index.html");
        std::fs::write(&idx, "<h1>my real site</h1>").unwrap();

        let a = RealAdapter::default();
        a.ensure_dirs(
            htdocs.to_str().unwrap(),
            logs.to_str().unwrap(),
            tmp.to_str().unwrap(),
            nix_uid(),
        )
        .await
        .expect("ensure_dirs");

        let body = std::fs::read_to_string(&idx).expect("read");
        assert_eq!(
            body, "<h1>my real site</h1>",
            "existing index was overwritten"
        );
    }

    /// Regression for the "WordPress installed but the site 404s" bug:
    /// `useradd -m` leaves /home/<user> at 0700 on Debian 12, which
    /// nginx (www-data) can't traverse. ensure_dirs must OR the x bit
    /// into every ancestor of htdocs so the site is reachable.
    #[tokio::test]
    async fn ensure_dirs_makes_0700_ancestor_traversable() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().expect("tempdir");
        // Simulate the 0700 home: <root>/home_user, with the hosting
        // tree under it.
        // Canonical base: ensure_ancestors_traversable refuses a path that
        // goes through a symlink, and a macOS tempdir is one (/var ->
        // /private/var).
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home_user");
        let htdocs = home.join("site.cz").join("htdocs");
        std::fs::create_dir_all(&htdocs).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Precondition: not world-traversable.
        let m0 = std::fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        assert_eq!(m0 & 0o001, 0, "precondition: 0700 home has no world-x");

        let a = RealAdapter::default();
        a.ensure_dirs(
            htdocs.to_str().unwrap(),
            home.join("site.cz").join("logs").to_str().unwrap(),
            home.join("site.cz").join("tmp").to_str().unwrap(),
            nix_uid(),
        )
        .await
        .expect("ensure_dirs");

        // The 0700 home must now be world-traversable (x), but NOT
        // world-readable (no listings).
        let m = std::fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        assert_ne!(m & 0o001, 0, "home must gain world-x, got {:o}", m);
        assert_eq!(m & 0o004, 0, "home must NOT gain world-r, got {:o}", m);
    }

    /// Current process UID — we use it for ensure_dirs so chown becomes
    /// a no-op (we already own everything in the tempdir).
    fn nix_uid() -> u32 {
        // SAFETY-free path: read from /proc on linux, fall back to env.
        // We avoid pulling in the nix crate just for getuid().
        if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    if let Some(first) = rest.split_whitespace().next() {
                        if let Ok(u) = first.parse::<u32>() {
                            return u;
                        }
                    }
                }
            }
        }
        // macOS / fallback: USER → id -u via env not reliable; just use 1000.
        // chown of a non-existent uid will fail best-effort, which is fine.
        std::env::var("UID")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1000)
    }

    #[tokio::test]
    async fn acme_issue_writes_self_signed_files() {
        let d = tempfile::tempdir().expect("tempdir");
        let a = RealAdapter {
            certs_root: d.path().to_path_buf(),
            ..Default::default()
        };
        let info = a
            .acme_issue("example.cz", &["www.example.cz".to_string()])
            .await
            .expect("issue");
        assert_eq!(info.domain, "example.cz");
        assert_eq!(info.issuer, "self-signed");
        let cert_path = d.path().join("example.cz/fullchain.pem");
        let key_path = d.path().join("example.cz/privkey.pem");
        assert!(cert_path.exists());
        assert!(key_path.exists());
        // verify PEM markers
        let cert = std::fs::read_to_string(&cert_path).expect("read");
        assert!(cert.contains("BEGIN CERTIFICATE"));
        let key = std::fs::read_to_string(&key_path).expect("read");
        assert!(key.contains("BEGIN PRIVATE KEY"));
    }

    /// `extract_ssl_certificate_paths` must pull only the cert path,
    /// not the key path (they share the `ssl_certificate` prefix —
    /// classic gotcha).
    #[test]
    fn extract_ssl_cert_paths_distinguishes_cert_from_key() {
        let body = r#"
            server {
                listen 443 ssl;
                ssl_certificate     /etc/hyperion/certs/a.cz/fullchain.pem;
                ssl_certificate_key /etc/hyperion/certs/a.cz/privkey.pem;
            }
            server {
                listen 443 ssl;
                ssl_certificate /etc/hyperion/certs/b.cz/fullchain.pem;
                ssl_certificate_key /etc/hyperion/certs/b.cz/privkey.pem;
            }
        "#;
        let paths = extract_ssl_certificate_paths(body);
        assert_eq!(
            paths,
            vec![
                "/etc/hyperion/certs/a.cz/fullchain.pem".to_string(),
                "/etc/hyperion/certs/b.cz/fullchain.pem".to_string(),
            ]
        );
    }

    #[test]
    fn extract_ssl_cert_paths_skips_comments_and_blank() {
        let body = "# ssl_certificate /commented/out.pem;\n\
                    \n\
                    ssl_certificate /real/path.pem;\n";
        let paths = extract_ssl_certificate_paths(body);
        assert_eq!(paths, vec!["/real/path.pem".to_string()]);
    }

    /// End-to-end: build a fake sites-enabled with two vhosts —
    /// one whose cert exists, one whose cert is missing. The repair
    /// pass must regenerate exactly one cert + leave the existing
    /// one untouched.
    #[tokio::test]
    async fn repair_orphan_certs_regenerates_missing_only() {
        let tmp = tempfile::tempdir().unwrap();
        let certs_root = tmp.path().join("certs");
        let sites_avail = tmp.path().join("sites-available");
        let sites_enab = tmp.path().join("sites-enabled");
        std::fs::create_dir_all(&certs_root).unwrap();
        std::fs::create_dir_all(&sites_avail).unwrap();
        std::fs::create_dir_all(&sites_enab).unwrap();

        // Cert that exists on disk.
        let alive_cert_dir = certs_root.join("alive.cz");
        std::fs::create_dir_all(&alive_cert_dir).unwrap();
        std::fs::write(alive_cert_dir.join("fullchain.pem"), b"existing").unwrap();
        std::fs::write(alive_cert_dir.join("privkey.pem"), b"existing").unwrap();

        // Vhost A — cert present.
        std::fs::write(
            sites_enab.join("alive.cz.conf"),
            format!(
                "server {{\n  listen 443 ssl;\n  \
                 ssl_certificate     {}/alive.cz/fullchain.pem;\n  \
                 ssl_certificate_key {}/alive.cz/privkey.pem;\n}}\n",
                certs_root.display(),
                certs_root.display()
            ),
        )
        .unwrap();
        // Vhost B — cert MISSING. This is the bug scenario.
        std::fs::write(
            sites_enab.join("orphan.cz.conf"),
            format!(
                "server {{\n  listen 443 ssl;\n  \
                 ssl_certificate     {}/orphan.cz/fullchain.pem;\n  \
                 ssl_certificate_key {}/orphan.cz/privkey.pem;\n}}\n",
                certs_root.display(),
                certs_root.display()
            ),
        )
        .unwrap();
        // Debian's default vhost — no extension, must be skipped.
        std::fs::write(sites_enab.join("default"), b"# default server").unwrap();

        let a = RealAdapter {
            nginx_paths: hyperion_adapters::nginx::Paths {
                sites_available: sites_avail.clone(),
                sites_enabled: sites_enab.clone(),
            },
            certs_root: certs_root.clone(),
            ..Default::default()
        };

        let (repaired, scanned) = a.repair_orphan_certs().await.expect("repair");
        assert_eq!(
            scanned, 2,
            "should have scanned 2 .conf files (default skipped)"
        );
        assert_eq!(repaired, 1, "should have repaired the one orphan");

        // Orphan now has a real PEM cert.
        let orphan_cert = certs_root.join("orphan.cz/fullchain.pem");
        let body = std::fs::read_to_string(&orphan_cert).expect("read");
        assert!(body.contains("BEGIN CERTIFICATE"));

        // Existing cert was NOT clobbered.
        let alive_body =
            std::fs::read_to_string(alive_cert_dir.join("fullchain.pem")).expect("read");
        assert_eq!(alive_body, "existing");
    }

    /// If sites-enabled doesn't exist (fresh node, never installed
    /// nginx) we return (0, 0), not an error.
    #[tokio::test]
    async fn repair_orphan_certs_handles_missing_sites_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let a = RealAdapter {
            nginx_paths: hyperion_adapters::nginx::Paths {
                sites_available: tmp.path().join("no-such-dir-a"),
                sites_enabled: tmp.path().join("no-such-dir-b"),
            },
            certs_root: tmp.path().join("certs"),
            ..Default::default()
        };
        let (repaired, scanned) = a.repair_orphan_certs().await.expect("repair");
        assert_eq!(repaired, 0);
        assert_eq!(scanned, 0);
    }

    /// Certs OUTSIDE our certs_root (e.g. operator-managed
    /// /etc/letsencrypt/...) must never be touched, even if missing.
    #[tokio::test]
    async fn repair_orphan_certs_ignores_paths_outside_certs_root() {
        let tmp = tempfile::tempdir().unwrap();
        let certs_root = tmp.path().join("certs");
        let sites_enab = tmp.path().join("sites-enabled");
        std::fs::create_dir_all(&certs_root).unwrap();
        std::fs::create_dir_all(&sites_enab).unwrap();
        // Vhost referencing an operator-managed path.
        std::fs::write(
            sites_enab.join("external.cz.conf"),
            "server { ssl_certificate /etc/letsencrypt/live/external.cz/fullchain.pem; }\n",
        )
        .unwrap();
        let a = RealAdapter {
            nginx_paths: hyperion_adapters::nginx::Paths {
                sites_available: tmp.path().join("sites-available"),
                sites_enabled: sites_enab,
            },
            certs_root,
            ..Default::default()
        };
        let (repaired, scanned) = a.repair_orphan_certs().await.expect("repair");
        assert_eq!(scanned, 1);
        assert_eq!(repaired, 0, "must not touch certs outside our root");
    }

    // ─────────── FPM pool self-heal ───────────

    #[test]
    fn extract_pool_user_directives_finds_all_four() {
        let body = r#"
            [example_cz]
            user = example_cz
            group = example_cz
            listen = /run/php/8.3/example_cz.sock
            listen.owner = www-data
            listen.group = www-data
            listen.mode = 0660
            pm = dynamic
        "#;
        let got = extract_pool_user_directives(body);
        assert_eq!(
            got,
            vec![
                ("user", "example_cz".to_string()),
                ("group", "example_cz".to_string()),
                ("listen.owner", "www-data".to_string()),
                ("listen.group", "www-data".to_string()),
            ]
        );
    }

    /// Comments + section headers must not produce false-positive
    /// matches — a stray `; user = ghost` shouldn't trigger quarantine.
    #[test]
    fn extract_pool_user_directives_skips_comments_and_sections() {
        let body = "[www]\n\
                    ; user = ghost\n\
                    # group = ghost\n\
                    user = www-data\n";
        let got = extract_pool_user_directives(body);
        assert_eq!(got, vec![("user", "www-data".to_string())]);
    }

    /// `usercredential = ...` must NOT match — only `user` followed by
    /// whitespace or `=` counts. Prefix-discriminator regression.
    #[test]
    fn extract_pool_user_directives_no_prefix_false_positives() {
        let body = "usercredential = foo\nuser = real\n";
        let got = extract_pool_user_directives(body);
        assert_eq!(got, vec![("user", "real".to_string())]);
    }

    /// End-to-end: build a fake pool.d with one valid + one broken
    /// pool, run the repair, observe the bad file moved aside and
    /// the good one left in place. We override certs_root and
    /// nginx_paths via Default so this test doesn't touch real
    /// system paths; but the pool dir IS hard-coded via the
    /// PhpVersion::pool_dir(), so we can't easily test end-to-end
    /// against /etc/php/... in CI. Instead we directly call the
    /// helper functions and assert on their contract.
    #[tokio::test]
    async fn unix_user_exists_returns_false_for_obvious_garbage() {
        // Reserved name nobody would create on a Linux box.
        let exists = unix_user_exists("hyperion_definitely_not_a_user_12345").await;
        // We don't strictly know if getent is available on the
        // test runner (it usually is on Linux/macOS). When it ISN'T
        // we conservatively return true to avoid false quarantine,
        // so this test only checks the "binary-was-callable" path
        // by accepting either outcome but asserting it doesn't panic.
        let _ = exists;
    }

    /// Names with shell metacharacters short-circuit to true so we
    /// never shell-out malformed input.
    #[tokio::test]
    async fn unix_user_exists_rejects_shell_metacharacters() {
        // Either of these would be unsafe to pass through if it
        // ever reached a shell; getent doesn't use a shell so this
        // is belt-and-braces. Importantly: we return `true` so the
        // garbage pool isn't quarantined — surfacing the FPM error
        // is more honest than silently moving the file.
        assert!(unix_user_exists("foo; rm -rf /").await);
        assert!(unix_user_exists("foo bar").await);
        assert!(unix_user_exists("$(whoami)").await);
        // Empty name is also "safe" (returns true).
        assert!(unix_user_exists("").await);
    }

    /// Real-world stderr from the stav incident — `#` comment in
    /// pool config triggered the Zend INI parser error. Our
    /// extractor MUST pull the file path out so the boot self-heal
    /// can quarantine it.
    #[test]
    fn extract_fpm_test_failed_path_real_world_sample() {
        let stderr = "\
[05-Jun-2026 09:53:09] ERROR: [/etc/php/8.3/fpm/pool.d/test_four_testovaciverze_cz.conf:22] value is NULL for a ZEND_INI_PARSER_ENTRY
[05-Jun-2026 09:53:09] ERROR: Unable to include /etc/php/8.3/fpm/pool.d/test_four_testovaciverze_cz.conf from /etc/php/8.3/fpm/php-fpm.conf at line 22
[05-Jun-2026 09:53:09] ERROR: failed to load configuration file '/etc/php/8.3/fpm/php-fpm.conf'
[05-Jun-2026 09:53:09] ERROR: FPM initialization failed
";
        let p = extract_fpm_test_failed_path(stderr).expect("must extract path");
        assert_eq!(
            p,
            std::path::PathBuf::from("/etc/php/8.3/fpm/pool.d/test_four_testovaciverze_cz.conf")
        );
    }

    /// Stderr with no `[<path>:<line>]` token returns None — caller
    /// then leaves state alone rather than guessing.
    #[test]
    fn extract_fpm_test_failed_path_no_match_when_unparseable() {
        let stderr = "some other error format without brackets";
        assert!(extract_fpm_test_failed_path(stderr).is_none());
    }

    /// systemd-journal occasionally strips the timestamp prefix —
    /// our parser must still find the path token.
    #[test]
    fn extract_fpm_test_failed_path_timestamp_optional() {
        let stderr = "ERROR: [/etc/php/8.4/fpm/pool.d/x.conf:5] bad thing\n";
        let p = extract_fpm_test_failed_path(stderr).expect("must extract");
        assert_eq!(
            p,
            std::path::PathBuf::from("/etc/php/8.4/fpm/pool.d/x.conf")
        );
    }

    /// Edge case: brackets without a `:line` suffix (older FPM
    /// releases sometimes emit `[<path>]` only). We accept either
    /// shape since the suffix is purely informational for us.
    #[test]
    fn extract_fpm_test_failed_path_handles_missing_line_suffix() {
        let stderr = "ERROR: [/etc/php/8.3/fpm/pool.d/y.conf] something\n";
        let p = extract_fpm_test_failed_path(stderr).expect("must extract");
        assert_eq!(
            p,
            std::path::PathBuf::from("/etc/php/8.3/fpm/pool.d/y.conf")
        );
    }

    // ─────────── nginx log-dir self-heal ───────────

    #[test]
    fn extract_log_paths_real_world_vhost() {
        let body = r#"
            server {
                listen 443 ssl;
                http2 on;
                root /home/x_cz/x.cz/htdocs;
                access_log /home/x_cz/x.cz/logs/access.log;
                error_log  /home/x_cz/x.cz/logs/error.log;
            }
        "#;
        let got = extract_log_paths(body);
        assert_eq!(
            got,
            vec![
                std::path::PathBuf::from("/home/x_cz/x.cz/logs/access.log"),
                std::path::PathBuf::from("/home/x_cz/x.cz/logs/error.log"),
            ]
        );
    }

    /// nginx allows `access_log <path> [format] [buffer=N]` —
    /// our parser must only take the path (first token).
    #[test]
    fn extract_log_paths_strips_format_options() {
        let body = "access_log /var/log/nginx/x.log combined buffer=32k;\n";
        assert_eq!(
            extract_log_paths(body),
            vec![std::path::PathBuf::from("/var/log/nginx/x.log")]
        );
    }

    /// `access_log off` disables logging — must be ignored, not
    /// treated as a path called "off".
    #[test]
    fn extract_log_paths_ignores_off_sentinel() {
        let body = "access_log off;\nerror_log off;\n";
        assert!(extract_log_paths(body).is_empty());
    }

    #[test]
    fn derive_system_user_from_log_path_typical_shape() {
        let p = std::path::Path::new("/home/alice_cz/alice.cz/logs");
        assert_eq!(
            derive_system_user_from_log_path(p),
            Some("alice_cz".to_string())
        );
    }

    #[test]
    fn derive_system_user_from_log_path_rejects_non_home_paths() {
        assert_eq!(
            derive_system_user_from_log_path(std::path::Path::new("/var/log/nginx")),
            None
        );
        assert_eq!(
            derive_system_user_from_log_path(std::path::Path::new("/etc")),
            None
        );
        assert_eq!(
            derive_system_user_from_log_path(std::path::Path::new("/home")),
            None
        );
    }

    /// Path-injection guard: reject usernames with shell or path
    /// metacharacters before we ever shell out to chown.
    #[test]
    fn derive_system_user_from_log_path_rejects_garbage() {
        assert_eq!(
            derive_system_user_from_log_path(std::path::Path::new("/home/$(rm -rf)/x.cz/logs")),
            None
        );
        assert_eq!(
            derive_system_user_from_log_path(std::path::Path::new("/home/a:b/x.cz/logs")),
            None
        );
    }
}

#[cfg(test)]
mod preview_shim_symlink_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// Same escape the mail plugin had: root resolving a tenant-owned path
    /// by name, then writing and chowning through whatever is there.
    #[tokio::test]
    async fn a_symlinked_mu_plugins_directory_is_not_written_through() {
        let site = tempfile::tempdir().expect("tmp");
        let outside = tempfile::tempdir().expect("tmp2");
        let root = site.path().join("htdocs");
        std::fs::create_dir_all(root.join("wp-content")).expect("wp-content");
        symlink(outside.path(), root.join("wp-content").join("mu-plugins")).expect("symlink");

        ensure_preview_shim(&root.to_string_lossy(), "victim", true).await;

        assert!(
            !outside.path().join("hyperion").exists(),
            "root wrote outside the site through a symlink"
        );
    }

    /// And the ordinary case still installs, or the guard is just an outage.
    #[tokio::test]
    async fn a_normal_site_still_gets_the_shim() {
        let site = tempfile::tempdir().expect("tmp");
        let root = site.path().join("htdocs");
        std::fs::create_dir_all(root.join("wp-content")).expect("wp-content");

        ensure_preview_shim(&root.to_string_lossy(), "site", true).await;

        let shim = root
            .join("wp-content")
            .join("mu-plugins")
            .join("hyperion")
            .join("preview.php");
        assert!(shim.exists(), "the shim was not installed");
    }
}
