//! hyperion-web library — the axum-based admin UI, factored so the binary
//! can drive it and tests can call `build_router` directly.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
// Style lints we deliberately accept across this crate's handlers (kept out of
// per-site noise). Correctness-flavored lints are fixed/allowed at their sites.
#![allow(clippy::type_complexity)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::doc_lazy_continuation)]
#![allow(clippy::doc_overindented_list_items)]
#![allow(clippy::empty_line_after_doc_comments)]
#![allow(clippy::nonminimal_bool)]
#![allow(clippy::inconsistent_digit_grouping)]
#![allow(clippy::unnecessary_sort_by)]
#![allow(clippy::cmp_owned)]
#![forbid(unsafe_code)]

pub mod acme_dns_renew;
pub mod admin_user;
pub mod auth;
pub mod cluster_sync;
pub mod config;
pub mod dispatcher;
pub mod docker_watch;
pub mod error;
pub mod filters;
pub mod handlers;
pub mod notify_collector;
pub mod pma_tls;
pub mod ratelimit;
pub mod setup;
pub mod state;
pub mod ttl_cache;
pub mod url_watch;
pub mod whatsnew;
pub mod wp_library;
pub mod wp_list_cache;

use crate::state::SharedState;
use axum::extract::State;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, patch, post};
use axum::Router;

pub fn build_router(state: SharedState) -> Router {
    let protected = Router::new()
        .route("/", get(handlers::dashboard::get_dashboard))
        .route("/hostings", get(handlers::hostings::get_list))
        .route("/hostings/new", get(handlers::hostings::get_new))
        .route(
            "/hostings/new/server-facts",
            get(handlers::hostings::get_server_facts),
        )
        .route("/hostings", post(handlers::hostings::post_create))
        .route("/hostings/delete", post(handlers::hostings::post_delete))
        .route("/hostings/suspend", post(handlers::hostings::post_suspend))
        .route("/hostings/resume", post(handlers::hostings::post_resume))
        .route(
            "/hostings/vhost-options",
            post(handlers::hostings::post_vhost_options),
        )
        .route(
            "/hostings/normalize-www",
            post(handlers::hostings::post_normalize_www),
        )
        .route(
            "/hostings/aliases",
            post(handlers::hostings::post_set_aliases),
        )
        .route(
            "/hostings/proxy-upstream",
            post(handlers::hostings::post_proxy_upstream),
        )
        .route(
            "/hostings/wp/debug",
            post(handlers::hostings::post_wp_debug),
        )
        .route(
            "/hostings/wp/debug-log/rotate",
            post(handlers::hostings::post_wp_debug_log_rotate),
        )
        .route(
            "/hostings/wp/redis",
            post(handlers::hostings::post_wp_redis),
        )
        .route(
            "/hostings/wp/redis/rotate",
            post(handlers::hostings::post_wp_redis_rotate),
        )
        .route(
            "/hostings/set-limits",
            post(handlers::hostings::post_set_limits),
        )
        .route(
            "/hostings/set-php-version",
            post(handlers::hostings::post_set_php_version),
        )
        .route(
            "/hostings/acme-email",
            post(handlers::hostings::post_set_acme_email),
        )
        .route("/hostings/notes", post(handlers::hostings::post_set_notes))
        .route(
            "/hostings/php-ini",
            post(handlers::hostings::post_set_php_ini),
        )
        .route(
            "/hostings/wp/install",
            post(handlers::hostings::post_wp_install),
        )
        .route(
            "/hostings/wp/plugin-action",
            post(handlers::hostings::post_wp_plugin_action),
        )
        .route(
            "/hostings/migration/export",
            post(handlers::hostings::post_migration_export),
        )
        .route(
            "/hostings/migration/move",
            post(handlers::hostings::post_migration_move),
        )
        .route(
            "/hostings/clone",
            post(handlers::hostings::post_hosting_clone),
        )
        .route(
            "/hostings/quota/set",
            post(handlers::hostings::post_quota_set),
        )
        .route(
            "/hostings/quota/enable-kernel",
            post(handlers::hostings::post_quota_enable_kernel),
        )
        // Old address of the node-to-node import; it is now a tab of /import.
        .route(
            "/hostings/import",
            get(handlers::migration::get_import_legacy),
        )
        .route(
            "/hostings/transfer/:selector",
            get(handlers::hostings::get_transfer),
        )
        .route(
            "/hostings/migration/import-from-url",
            post(handlers::migration::post_import_from_url),
        )
        .route(
            "/hostings/backup-now",
            post(handlers::hostings::post_backup_now),
        )
        .route(
            "/hostings/backup-cadence",
            post(handlers::hostings::post_set_backup_cadence),
        )
        .route(
            "/hostings/backup-target",
            post(handlers::hostings::post_set_backup_target),
        )
        .route(
            "/hostings/expiry/set",
            post(handlers::hostings::post_set_expiry),
        )
        .route(
            "/hostings/expiry/clear",
            post(handlers::hostings::post_clear_expiry),
        )
        .route(
            "/hostings/price/set",
            post(handlers::hostings::post_set_price),
        )
        .route(
            "/hostings/dns-check",
            post(handlers::hostings::post_dns_check),
        )
        .route(
            "/hostings/cert/issue",
            post(handlers::hostings::post_cert_issue),
        )
        .route(
            "/hostings/cert/delete",
            post(handlers::hostings::post_cert_delete),
        )
        .route(
            "/hostings/cert/dns01/begin",
            post(handlers::hostings::post_cert_dns01_begin),
        )
        .route(
            "/hostings/cert/dns01/finish",
            post(handlers::hostings::post_cert_dns01_finish),
        )
        // Automatic wildcard renewal over the delegated acme zone.
        .route(
            "/hostings/:selector/cert/acme-dns/setup",
            post(handlers::acme_dns_ssl::post_hosting_setup),
        )
        .route(
            "/hostings/:selector/cert/acme-dns/check",
            post(handlers::acme_dns_ssl::post_hosting_check),
        )
        .route(
            "/hostings/:selector/cert/dns01/auto",
            post(handlers::acme_dns_ssl::post_hosting_auto),
        )
        .route(
            // multipart/form-data upload of a custom PEM cert; 1 MiB is
            // ample for a leaf + chain + key.
            "/hostings/cert/upload",
            post(handlers::hostings::post_cert_upload)
                .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024)),
        )
        .route("/hostings/restore", post(handlers::hostings::post_restore))
        .route(
            "/hostings/restore-as-new",
            post(handlers::hostings::post_restore_as_new),
        )
        .route(
            "/hostings/:selector/backup-download/:backup_id",
            get(handlers::hostings::get_backup_download),
        )
        .route("/hostings/logs", post(handlers::hostings::post_logs))
        .route("/hostings/cron", post(handlers::hostings::post_cron_save))
        .route(
            "/hostings/wp/reset-password",
            post(handlers::hostings::post_wp_reset),
        )
        .route(
            "/hostings/wp/login",
            post(handlers::hostings::post_wp_login),
        )
        .route(
            "/hostings/:selector/wp-login-panel",
            get(handlers::hostings::get_wp_login_panel),
        )
        .route(
            "/hostings/db/reset-password",
            post(handlers::hostings::post_db_reset),
        )
        .route("/hostings/ftp/set", post(handlers::hostings::post_ftp_set))
        .route(
            "/hostings/ftp/disable",
            post(handlers::hostings::post_ftp_disable),
        )
        .route(
            "/hostings/:selector/dkim-panel",
            get(handlers::hostings::get_dkim_panel),
        )
        .route(
            "/hostings/:selector/bruteforce-panel",
            get(handlers::hostings::get_bruteforce_panel),
        )
        .route(
            "/hostings/bruteforce-scan",
            post(handlers::hostings::post_bruteforce_scan),
        )
        .route(
            // Per-site letter language. Written on the OWNING node, because
            // that is where the customer's letters are rendered.
            "/hostings/letter-language",
            post(handlers::hostings::post_letter_language),
        )
        .route(
            "/hostings/perm-autoheal",
            post(handlers::hostings::post_perm_autoheal),
        )
        .route(
            "/hostings/page-cache/purge",
            post(handlers::hostings::post_page_cache_purge),
        )
        .route(
            "/hostings/dkim/enable",
            post(handlers::hostings::post_dkim_enable),
        )
        .route(
            "/hostings/dkim/disable",
            post(handlers::hostings::post_dkim_disable),
        )
        .route(
            "/hostings/repair-permissions",
            post(handlers::hostings::post_repair_permissions),
        )
        .route(
            "/hostings/dkim/verify",
            post(handlers::hostings::post_dkim_verify),
        )
        .route("/hostings/sftp", post(handlers::hostings::post_sftp))
        .route(
            "/hostings/:selector/sftp-panel",
            get(handlers::hostings::get_sftp_panel),
        )
        .route(
            "/hostings/wp/staging/create",
            post(handlers::hostings::post_wp_staging_create),
        )
        .route(
            "/hostings/wp/staging/push",
            post(handlers::hostings::post_wp_staging_push),
        )
        .route(
            "/hostings/wp/auto-update",
            post(handlers::hostings::post_wp_auto_update),
        )
        .route(
            "/hostings/integrity/scan",
            post(handlers::hostings::post_integrity_scan),
        )
        .route(
            "/hostings/integrity/repair-core",
            post(handlers::hostings::post_integrity_repair_core),
        )
        .route(
            "/hostings/integrity/reinstall-plugin",
            post(handlers::hostings::post_integrity_reinstall_plugin),
        )
        .route(
            "/hostings/integrity/reinstall-theme",
            post(handlers::hostings::post_integrity_reinstall_theme),
        )
        .route(
            "/hostings/integrity/quarantine",
            post(handlers::hostings::post_integrity_quarantine),
        )
        .route(
            "/hostings/integrity/restore",
            post(handlers::hostings::post_integrity_restore),
        )
        .route(
            "/hostings/integrity/trust",
            post(handlers::hostings::post_integrity_trust),
        )
        .route(
            "/hostings/integrity/trust-all",
            post(handlers::hostings::post_integrity_trust_all),
        )
        .route(
            "/hostings/integrity/content-trust",
            post(handlers::hostings::post_integrity_content_trust),
        )
        .route(
            "/hostings/integrity/content-trust-all",
            post(handlers::hostings::post_integrity_content_trust_all),
        )
        .route(
            "/hostings/integrity/vendor-forget",
            post(handlers::hostings::post_integrity_vendor_forget),
        )
        .route("/hostings/ban", post(handlers::hostings::post_ban))
        .route(
            "/hostings/:selector/bans-panel",
            get(handlers::hostings::get_bans_panel),
        )
        .route(
            "/hostings/:selector/waf-panel",
            get(handlers::hostings::get_waf_panel),
        )
        .route(
            "/hostings/waf-autoban",
            post(handlers::hostings::post_waf_autoban),
        )
        .route(
            "/hostings/waf-rule",
            post(handlers::hostings::post_waf_rule),
        )
        .route(
            "/hostings/crs-exclusion",
            post(handlers::hostings::post_crs_exclusion),
        )
        .route(
            "/hostings/modsec-install",
            post(handlers::hostings::post_modsec_install),
        )
        .route(
            "/hostings/restore-upload",
            post(handlers::hostings::post_restore_upload)
                .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024 * 1024)),
        )
        .route("/hostings/bulk", post(handlers::hostings::post_bulk))
        .route("/stats", get(handlers::stats::get_stats))
        .route(
            "/stats/backups/untracked/delete",
            post(handlers::stats::post_backup_untracked_delete),
        )
        .route("/monitoring", get(handlers::monitoring::get_monitoring))
        .route(
            "/monitoring/urls",
            post(handlers::monitoring::post_url_save),
        )
        .route(
            "/monitoring/urls/:id/delete",
            post(handlers::monitoring::post_url_delete),
        )
        .route("/docker", get(handlers::docker::get_docker))
        .route(
            "/docker/install-cluster",
            post(handlers::docker::post_install_cluster),
        )
        .route(
            "/docker/remove-cluster",
            post(handlers::docker::post_remove_cluster),
        )
        .route(
            "/docker/nodes/:node/install",
            post(handlers::docker::post_node_install),
        )
        .route(
            "/docker/nodes/:node/remove",
            post(handlers::docker::post_node_remove),
        )
        .route(
            "/docker/hosting-chip",
            get(handlers::docker::get_hosting_chip),
        )
        .route(
            "/docker/hosting-panel",
            get(handlers::docker::get_hosting_panel),
        )
        .route(
            "/docker/:node/:project",
            get(handlers::docker::get_docker_stack),
        )
        .route(
            "/docker/:node/:project/logs",
            get(handlers::docker::get_docker_logs),
        )
        .route(
            "/docker/:node/:project/forget",
            post(handlers::docker::post_forget),
        )
        .route(
            "/docker/:node/:project/link-proxy",
            post(handlers::docker::post_link_proxy),
        )
        .route("/trash", get(handlers::trash::get_trash))
        .route("/trash/restore", post(handlers::trash::post_trash_restore))
        .route("/trash/purge", post(handlers::trash::post_trash_purge))
        .route("/api/trash-count", get(handlers::trash::get_trash_count))
        .route(
            "/api/check-domain",
            get(handlers::hostings::get_check_domain),
        )
        .route(
            "/services",
            get(handlers::services_health::get_services_health),
        )
        .route(
            "/services/restart",
            post(handlers::services_health::post_service_restart),
        )
        .route(
            "/services/install",
            post(handlers::services_health::post_service_install),
        )
        .route(
            "/services/control",
            post(handlers::services_health::post_service_control),
        )
        .route(
            "/services/unit",
            get(handlers::services_health::get_service_unit),
        )
        .route(
            "/services/remount-usr-rw",
            post(handlers::services_health::post_remount_usr_rw),
        )
        .route(
            "/services/fs-diagnose",
            post(handlers::services_health::post_fs_diagnose),
        )
        .route(
            "/services/install-status",
            get(handlers::services_health::get_service_install_status),
        )
        .route(
            "/services/php",
            get(handlers::php_versions::get_php_versions),
        )
        .route(
            "/services/php-uninstall",
            post(handlers::php_versions::post_php_uninstall),
        )
        // Mail delivery on Service health: a node's postfix and its fixes.
        .route(
            "/services/mail-diagnostics",
            get(handlers::mail_health::get_mail_diagnostics),
        )
        .route(
            "/services/mail/queue-flush",
            post(handlers::mail_health::post_mta_queue_flush),
        )
        .route(
            "/services/mail/queue-clear",
            post(handlers::mail_health::post_mta_queue_clear),
        )
        .route(
            "/services/mail/reconfigure",
            post(handlers::mail_health::post_mta_reconfigure),
        )
        .route(
            "/services/mail/test",
            post(handlers::mail_health::post_mta_test),
        )
        // Settings: an overview plus one page per section (handlers/settings/).
        .route("/settings", get(handlers::settings::get_overview))
        .route("/settings/panel", get(handlers::settings::get_panel))
        .route("/settings/https", get(handlers::settings::get_https))
        .route(
            "/settings/https/acme-dns",
            post(handlers::settings::post_acme_dns),
        )
        .route(
            "/settings/https/acme-dns/check",
            get(handlers::settings::get_acme_dns_check),
        )
        .route(
            "/settings/https/preview/:node/acme-dns/setup",
            post(handlers::acme_dns_ssl::post_preview_setup),
        )
        .route(
            "/settings/https/preview/:node/acme-dns/check",
            post(handlers::acme_dns_ssl::post_preview_check),
        )
        .route(
            "/settings/https/preview/:node/acme-dns/auto",
            post(handlers::acme_dns_ssl::post_preview_auto),
        )
        .route(
            "/settings/https/preview-dns",
            get(handlers::settings::get_preview_dns),
        )
        .route("/settings/mail", get(handlers::settings::get_mail))
        .route(
            "/settings/mail/health",
            get(handlers::settings::get_mail_health),
        )
        .route("/settings/alerts", get(handlers::settings::get_alerts))
        .route(
            "/settings/alerts/recipients",
            get(handlers::settings::get_alert_recipients),
        )
        .route("/settings/letters", get(handlers::settings::get_letters))
        .route("/settings/access", get(handlers::settings::get_access))
        .route("/settings/logs", get(handlers::settings::get_logs))
        .route("/settings/bans", get(handlers::settings::get_bans))
        .route(
            "/settings/antivirus",
            get(handlers::settings::get_antivirus),
        )
        .route("/settings/cluster", get(handlers::settings::get_cluster))
        .route(
            "/settings/cluster/sync",
            post(handlers::settings::post_cluster_sync),
        )
        .route(
            "/settings/email-test",
            post(handlers::settings::post_email_test),
        )
        .route(
            "/settings/slack-test",
            post(handlers::settings::post_slack_test),
        )
        // The postfix actions' pre-split addresses: kept one release for
        // pages still open from before the update, then to be removed.
        .route(
            "/settings/mta-reconfigure",
            post(handlers::mail_health::post_mta_reconfigure),
        )
        .route(
            "/settings/mta-test",
            post(handlers::mail_health::post_mta_test),
        )
        .route(
            "/settings/mta-queue-flush",
            post(handlers::mail_health::post_mta_queue_flush),
        )
        .route(
            "/settings/mta-queue-clear",
            post(handlers::mail_health::post_mta_queue_clear),
        )
        .route(
            "/api/email-autodetect",
            post(handlers::settings::post_email_autodetect),
        )
        .route(
            "/admin/api-keys",
            get(handlers::api_keys::get_api_keys).post(handlers::api_keys::post_api_key_create),
        )
        .route(
            "/admin/api-keys/revoke",
            post(handlers::api_keys::post_api_key_revoke),
        )
        // Where the two forms posted while API keys lived on Settings; kept so
        // a page rendered before the upgrade still works. Remove after one
        // release.
        .route(
            "/settings/api-keys",
            post(handlers::api_keys::post_api_key_create),
        )
        .route(
            "/settings/api-keys/revoke",
            post(handlers::api_keys::post_api_key_revoke),
        )
        // Bulk letter wording. The export is a plain TOML download — the same
        // shape the overrides are stored in, so it doubles as a backup and can
        // be pasted into agent.toml directly. The per-string editor beside it
        // stays for changing one sentence.
        .route(
            "/settings/letters.toml",
            get(handlers::settings::get_letters_export),
        )
        .route(
            "/settings/letters/import",
            post(handlers::settings::post_letters_import),
        )
        // Retire the older whole-letter templates in [notifications]: move
        // them into the letter editor, or discard them.
        .route(
            "/settings/letters/adopt-legacy",
            post(handlers::settings::post_adopt_legacy),
        )
        .route("/settings/config", post(handlers::settings::post_config))
        .route(
            "/settings/node-wildcard/begin",
            post(handlers::settings::post_node_wildcard_begin),
        )
        .route(
            "/settings/node-wildcard/finish",
            post(handlers::settings::post_node_wildcard_finish),
        )
        .route(
            "/settings/panel-provision",
            post(handlers::settings::post_panel_provision),
        )
        .route(
            "/settings/panel-cert-status",
            get(handlers::settings::get_panel_cert_status),
        )
        .route("/admin/users", get(handlers::users::get_users))
        .route("/admin/users", post(handlers::users::post_create))
        .route("/admin/users/role", post(handlers::users::post_set_role))
        .route("/admin/users/lock", post(handlers::users::post_lock))
        .route("/admin/users/delete", post(handlers::users::post_delete))
        .route(
            "/admin/users/password",
            post(handlers::users::post_reset_password),
        )
        .route("/roles", get(handlers::roles::get_roles))
        .route("/roles", post(handlers::roles::post_create))
        .route("/roles/new", get(handlers::roles::get_new))
        .route("/roles/:id/edit", get(handlers::roles::get_edit))
        .route("/roles/:id/update", post(handlers::roles::post_update))
        .route("/roles/:id/delete", post(handlers::roles::post_delete))
        .route(
            "/hostings/access/grant",
            post(handlers::hostings::post_access_grant),
        )
        .route(
            "/hostings/access/revoke",
            post(handlers::hostings::post_access_revoke),
        )
        .route("/hostings/:selector/files", get(handlers::files::get_files))
        .route(
            "/hostings/:selector/files/upload",
            post(handlers::files::post_upload)
                // Several files in one request, each capped at 64 MiB by
                // the handler. Default 2 MB would 400 every real upload.
                .layer(axum::extract::DefaultBodyLimit::max(
                    handlers::files::UPLOAD_BODY_LIMIT,
                )),
        )
        .route(
            "/hostings/:selector/files/download",
            get(handlers::files::get_download),
        )
        .route("/hostings/files/delete", post(handlers::files::post_delete))
        .route("/hostings/files/bulk", post(handlers::files::post_bulk))
        .route("/hostings/files/unpack", post(handlers::files::post_unpack))
        .route("/hostings/files/chmod", post(handlers::files::post_chmod))
        .route(
            "/hostings/:selector/files/zip",
            get(handlers::files::get_zip).post(handlers::files::post_zip),
        )
        .route("/hostings/files/mkdir", post(handlers::files::post_mkdir))
        .route(
            "/hostings/files/new-file",
            post(handlers::files::post_new_file),
        )
        .route("/hostings/files/rename", post(handlers::files::post_rename))
        .route(
            "/hostings/files/edit-save",
            post(handlers::files::post_edit_save)
                // Edited content can be > 2 MB (operator edits a big
                // wp-config.php or .htaccess); same body cap as the
                // upload route would be overkill, 5 MB is plenty.
                .layer(axum::extract::DefaultBodyLimit::max(5 * 1024 * 1024)),
        )
        .route(
            "/hostings/monitor/set",
            post(handlers::hostings::post_monitor_set),
        )
        .route(
            "/hostings/monitor/from-profile",
            post(handlers::hostings::post_monitor_from_profile),
        )
        .route(
            "/hostings/monitor/probe",
            post(handlers::hostings::post_monitor_probe),
        )
        .route("/api/search", get(handlers::search::get_search))
        .route("/profile", get(handlers::profile::get_profile))
        .route(
            "/profile/2fa/start",
            post(handlers::profile::post_2fa_start),
        )
        .route(
            "/profile/2fa/confirm",
            post(handlers::profile::post_2fa_confirm),
        )
        .route(
            "/profile/2fa/disable",
            post(handlers::profile::post_2fa_disable),
        )
        .route(
            "/profile/password",
            post(handlers::profile::post_change_password),
        )
        .route(
            "/profile/email/request",
            post(handlers::profile::post_email_change_request),
        )
        .route(
            "/profile/email/confirm",
            post(handlers::profile::post_email_change_confirm),
        )
        .route(
            "/profile/email/cancel",
            post(handlers::profile::post_email_change_cancel),
        )
        .route(
            "/hostings/dns-check-domain",
            post(handlers::hostings::post_dns_check_domain),
        )
        .route(
            "/hostings/backups/delete",
            post(handlers::hostings::post_backup_delete),
        )
        .route(
            "/hostings/backups/delete-bulk",
            post(handlers::hostings::post_backup_delete_bulk),
        )
        .route(
            "/hostings/backups/offsite-drop",
            post(handlers::hostings::post_backup_offsite_drop),
        )
        .route("/calendar", get(handlers::calendar::get_calendar))
        .route("/calendar/export", get(handlers::calendar::get_export))
        .route(
            "/calendar/entries/save",
            post(handlers::calendar::post_entry_save),
        )
        .route(
            "/calendar/entries/delete",
            post(handlers::calendar::post_entry_delete),
        )
        .route(
            "/calendar/entries/import",
            post(handlers::calendar::post_entries_import),
        )
        .route("/profiles", get(handlers::profiles::get_profiles))
        .route("/profiles/new", get(handlers::profiles::get_new))
        .route("/profiles/create", post(handlers::profiles::post_create))
        .route(
            "/profiles/wp-assets",
            get(handlers::profiles::get_wp_assets),
        )
        .route(
            "/profiles/wp-assets/upload",
            post(handlers::profiles::post_wp_asset_upload)
                // 100 MB cap — plugin / theme ZIPs are often 20-50 MB.
                // Default 2 MB silently 400'd legitimate uploads.
                .layer(axum::extract::DefaultBodyLimit::max(100 * 1024 * 1024)),
        )
        .route(
            "/profiles/wp-assets/delete",
            post(handlers::profiles::post_wp_asset_delete),
        )
        .route(
            "/profiles/wp-assets/replace",
            post(handlers::profiles::post_wp_asset_replace)
                .layer(axum::extract::DefaultBodyLimit::max(100 * 1024 * 1024)),
        )
        .route(
            "/profiles/wp-assets/reinstall-all",
            post(handlers::profiles::post_wp_asset_reinstall_all),
        )
        .route(
            "/hostings/wp/install-from-asset",
            post(handlers::profiles::post_wp_install_from_asset),
        )
        .route(
            "/hostings/wp/theme-action",
            post(handlers::hostings::post_wp_theme_action),
        )
        .route("/profiles/:id/edit", get(handlers::profiles::get_edit))
        .route(
            "/profiles/:id/update",
            post(handlers::profiles::post_update),
        )
        .route("/profiles/delete", post(handlers::profiles::post_delete))
        .route("/profiles/clone", post(handlers::profiles::post_clone))
        .route("/profiles/apply", post(handlers::profiles::post_apply))
        .route(
            "/profiles/reapply",
            post(handlers::profiles::post_reapply_all),
        )
        // Care packages — the paid entitlement layer. Definitions are
        // master-only (`service_packages`), so these four all talk to the
        // local socket; the per-hosting actions further down dispatch to
        // the owning node instead.
        .route("/packages", get(handlers::packages::get_packages))
        .route(
            "/packages/sites-panel",
            get(handlers::packages::get_sites_panel),
        )
        .route("/packages/create", post(handlers::packages::post_create))
        .route(
            "/packages/:id/update",
            post(handlers::packages::post_update),
        )
        .route("/packages/delete", post(handlers::packages::post_delete))
        .route(
            "/hostings/packages/activate",
            post(handlers::packages::post_activate),
        )
        .route(
            "/hostings/packages/cancel",
            post(handlers::packages::post_cancel),
        )
        // "Switch on now" — the owning node's drift pass, run immediately.
        .route(
            "/hostings/packages/enforce",
            post(handlers::packages::post_enforce),
        )
        // When an activation's term begins — see `post_valid_from`.
        .route(
            "/hostings/packages/valid-from",
            post(handlers::packages::post_valid_from),
        )
        // A price of one site's own, or back to the plan's — `post_set_price`.
        .route(
            "/hostings/packages/price",
            post(handlers::packages::post_set_price),
        )
        // The care report. Preview sends nothing and exists so the operator
        // reads exactly what their customer will get; send-now really mails
        // it. Both are gated in the handler on the same capability as
        // activate / cancel.
        .route(
            "/hostings/packages/report-preview",
            post(handlers::packages::post_report_preview),
        )
        .route(
            "/hostings/packages/report-send",
            post(handlers::packages::post_report_send),
        )
        // A one-off report for a range the operator picks. Outside the
        // schedule: the period marker is left alone.
        .route(
            "/hostings/packages/report-range-preview",
            post(handlers::packages::post_report_range_preview),
        )
        .route(
            "/hostings/packages/report-range-send",
            post(handlers::packages::post_report_range_send),
        )
        .route(
            "/hostings/packages/report-recipients",
            post(handlers::packages::post_report_recipients),
        )
        .route("/security", get(handlers::security::get_security))
        .route("/certs", get(handlers::certs::get_certs))
        .route("/vulns", get(handlers::vulns::get_vulns))
        .route("/protection", get(handlers::protection::get_protection))
        .route("/bans", get(handlers::bans::get_bans))
        .route("/bans/unban", post(handlers::bans::post_unban))
        .route("/antivirus", get(handlers::antivirus::get_antivirus))
        .route("/antivirus/run", post(handlers::antivirus::post_run))
        .route("/certs/renew-all", post(handlers::certs::post_renew_all))
        .route("/certs/issue-all", post(handlers::certs::post_issue_all))
        .route("/firewall", get(handlers::firewall::get_firewall))
        .route("/firewall/apply", post(handlers::firewall::post_apply))
        .route(
            "/firewall/default-drop",
            post(handlers::firewall::post_default_drop),
        )
        .route("/audit", get(handlers::audit::get_audit))
        .route("/audit/recent", get(handlers::audit::get_recent))
        .route("/settings/backups", get(handlers::settings::get_backups))
        .route(
            "/settings/backups/backfill",
            post(handlers::settings::post_offsite_backfill),
        )
        .route(
            "/settings/backups/orphans",
            get(handlers::settings::page_orphans::get_orphans),
        )
        .route(
            "/settings/backups/orphans/scan",
            post(handlers::settings::page_orphans::post_scan),
        )
        .route(
            "/settings/backups/orphans/delete",
            post(handlers::settings::page_orphans::post_delete),
        )
        .route(
            "/settings/backups/upsert",
            post(handlers::backups::post_upsert),
        )
        .route(
            "/settings/backups/:id/delete",
            post(handlers::backups::post_delete),
        )
        .route(
            "/settings/backups/:id/probe",
            post(handlers::backups::post_probe),
        )
        .route(
            "/settings/backup-remote/probe",
            post(handlers::settings::post_backup_remote_probe),
        )
        .route("/audit/verify", post(handlers::audit::post_verify_chain))
        .route("/settings/sessions", get(handlers::sessions::get_sessions))
        .route("/jobs", get(handlers::jobs::get_jobs))
        .route("/jobs/:id", get(handlers::jobs::get_job_detail))
        .route("/jobs/:id/progress", get(handlers::jobs::get_job_progress))
        .route("/jobs/:id/retry", post(handlers::jobs::post_job_retry))
        .route(
            "/api/jobs-running-count",
            get(handlers::jobs::get_running_count),
        )
        .route("/api/jobs-active", get(handlers::jobs::get_active_jobs))
        .route("/api/nav-status", get(handlers::jobs::get_nav_status))
        .route(
            "/profile/sessions/revoke",
            post(handlers::profile::post_revoke_session),
        )
        .route(
            "/profile/sessions/revoke-all",
            post(handlers::profile::post_revoke_all_sessions),
        )
        .route(
            "/settings/email-logo",
            post(handlers::settings::post_email_logo)
                .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024)),
        )
        .route(
            "/settings/email-logo.img",
            get(handlers::settings::get_email_logo_img),
        )
        .route(
            "/settings/geoip-creds",
            post(handlers::settings::post_geoip_creds),
        )
        .route(
            "/settings/geoip-refresh",
            post(handlers::settings::post_geoip_refresh),
        )
        .route(
            "/settings/email-preview",
            get(handlers::settings::get_email_preview),
        )
        .route("/emails", get(handlers::emails::get_emails))
        .route("/install", get(handlers::install::get_install))
        .route("/install/invite", post(handlers::install::post_invite))
        // /import is the single Import page. Its default tab is the self-service
        // one-command wizard (the common case: no SSH key); /import/ssh (SSH or
        // in-place) and /import/hyperion (transfer file from another Hyperion
        // node) are the other two tabs of the same page.
        .route("/import", get(handlers::import_wizard::get_wizard))
        .route("/import/ssh", get(handlers::import_panel::get_import))
        .route(
            "/import/wordpress",
            get(handlers::import_wordpress::get_page),
        )
        .route(
            "/import/wordpress/mint",
            post(handlers::import_wordpress::post_mint),
        )
        .route(
            "/import/wordpress/hyperion-migrate.zip",
            get(handlers::import_wordpress::get_plugin_zip),
        )
        .route("/import/hyperion", get(handlers::migration::get_import))
        .route("/import/plan", post(handlers::import_panel::post_plan))
        .route("/import/apply", post(handlers::import_panel::post_apply))
        .route("/import/wizard", get(handlers::import_wizard::get_wizard))
        .route(
            "/import/wizard/mint",
            post(handlers::import_wizard::post_mint),
        )
        .route(
            "/import/wizard/transfers",
            get(handlers::import_wizard::get_transfers),
        )
        .route(
            "/import/select/:id",
            get(handlers::import_wizard::get_select),
        )
        .route("/import/select", post(handlers::import_wizard::post_select))
        .route("/import/cancel", post(handlers::import_wizard::post_cancel))
        .route(
            "/install/invite/revoke",
            post(handlers::install::post_revoke),
        )
        .route(
            "/install/test-node",
            post(handlers::install::post_test_node),
        )
        .route(
            "/install/toggle-test-node",
            post(handlers::install::post_toggle_test_node),
        )
        .route(
            "/install/update-node",
            post(handlers::install::post_update_node),
        )
        .route(
            "/install/rename-node",
            post(handlers::install::post_rename_node),
        )
        .route(
            "/install/drain-node",
            post(handlers::install::post_drain_node),
        )
        .route(
            "/install/remove-node",
            post(handlers::install::post_remove_node),
        )
        .route(
            "/install/reset-node-crypto",
            post(handlers::install::post_reset_node_crypto),
        )
        .route(
            "/install/update-node-status",
            get(handlers::install::get_update_node_status),
        )
        .route(
            "/install/os-updates-panel",
            get(handlers::install::get_os_updates),
        )
        .route(
            "/install/node-facts",
            get(handlers::install::get_node_facts),
        )
        .route(
            "/install/node-php-masters",
            get(handlers::install::get_node_php_masters),
        )
        .route(
            "/install/os-updates-check",
            post(handlers::install::post_os_updates_check),
        )
        // One node's own agent.toml settings, edited from the master.
        .route(
            "/install/node-settings",
            get(handlers::node_settings::get_node_settings)
                .post(handlers::node_settings::post_node_settings),
        )
        .route(
            "/install/node-settings/probe",
            post(handlers::node_settings::post_node_backup_probe),
        )
        .route("/hostings/:selector", get(handlers::hostings::get_detail))
        // Lazy HTMX fragments for the detail page — both shell out
        // to dig/curl on the agent and would otherwise gate the
        // whole page render behind DNS-resolver latency.
        .route(
            "/hostings/:selector/dns-panel",
            get(handlers::hostings::get_dns_panel),
        )
        .route(
            "/hostings/:selector/jobs-panel",
            get(handlers::hostings::get_hosting_jobs_panel),
        )
        .route(
            "/hostings/wp/emergency-disable",
            post(handlers::hostings::post_wp_emergency_disable),
        )
        .route(
            "/hostings/wp/emergency-restore",
            post(handlers::hostings::post_wp_emergency_restore),
        )
        .route(
            "/hostings/:selector/health-panel",
            get(handlers::hostings::get_health_panel),
        )
        .route(
            "/hostings/:selector/ftp-panel",
            get(handlers::hostings::get_ftp_panel),
        )
        .route(
            "/hostings/ftp/repair",
            post(handlers::hostings::post_ftp_repair),
        )
        .route(
            "/hostings/ftp/repair-node",
            post(handlers::hostings::post_ftp_repair_node),
        )
        .route(
            "/hostings/ftp/ftps",
            post(handlers::hostings::post_ftp_ftps),
        )
        .route(
            "/hostings/ftp/account",
            post(handlers::hostings::post_ftp_account_create),
        )
        .route(
            "/hostings/ftp/account/reset",
            post(handlers::hostings::post_ftp_account_reset),
        )
        .route(
            "/hostings/ftp/account/delete",
            post(handlers::hostings::post_ftp_account_delete),
        )
        .route(
            "/hostings/:selector/sitecheck-panel",
            get(handlers::hostings::get_sitecheck_panel),
        )
        .route(
            "/hostings/:selector/performance-panel",
            get(handlers::hostings::get_performance_panel),
        )
        .route(
            "/hostings/performance/measure",
            post(handlers::hostings::post_cwv_measure),
        )
        .route(
            "/hostings/:selector/gitsync-panel",
            get(handlers::hostings::get_gitsync_panel),
        )
        .route(
            "/hostings/:selector/regguard-panel",
            get(handlers::hostings::get_regguard_panel),
        )
        .route(
            "/hostings/regguard",
            post(handlers::hostings::post_regguard),
        )
        .route(
            "/hostings/:selector/formguard-panel",
            get(handlers::hostings::get_formguard_panel),
        )
        .route(
            "/hostings/formguard",
            post(handlers::hostings::post_formguard),
        )
        .route(
            "/hostings/gitsync/config",
            post(handlers::hostings::post_gitsync_config),
        )
        .route(
            "/hostings/gitsync/genkey",
            post(handlers::hostings::post_gitsync_genkey),
        )
        .route(
            "/hostings/gitsync/sync",
            post(handlers::hostings::post_gitsync_now),
        )
        .route(
            "/hostings/gitsync/check",
            post(handlers::hostings::post_gitsync_check),
        )
        .route(
            "/hostings/gitsync/disconnect",
            post(handlers::hostings::post_gitsync_disconnect),
        )
        .route(
            "/hostings/site-check",
            post(handlers::hostings::post_site_check),
        )
        .route(
            "/hostings/:selector/snapshots-panel",
            get(handlers::hostings::get_snapshots_panel),
        )
        .route(
            "/hostings/snapshots/now",
            post(handlers::hostings::post_snapshot_now),
        )
        .route(
            "/hostings/snapshots/diff",
            post(handlers::hostings::post_snapshot_diff),
        )
        .route(
            "/hostings/snapshots/delete",
            post(handlers::hostings::post_snapshot_delete),
        )
        .route(
            "/hostings/:selector/signup-panel",
            get(handlers::hostings::get_signup_panel),
        )
        .route("/hostings/signups", post(handlers::hostings::post_signups))
        .route(
            "/hostings/:selector/offsite-panel",
            get(handlers::hostings::get_offsite_panel),
        )
        .route(
            "/hostings/offsite-restore",
            post(handlers::hostings::post_offsite_restore),
        )
        .route(
            "/hostings/offsite-delete",
            post(handlers::hostings::post_offsite_delete),
        )
        .route(
            "/hostings/snapshots/restore",
            post(handlers::hostings::post_snapshot_restore),
        )
        .route(
            "/hostings/:selector/wpmail-panel",
            get(handlers::hostings::get_wpmail_panel),
        )
        .route(
            "/hostings/wp/mail-repair",
            post(handlers::hostings::post_wpmail_repair),
        )
        .route(
            "/hostings/wp/mail-autofix",
            post(handlers::hostings::post_wpmail_autofix),
        )
        .route(
            "/hostings/wp/mail-override",
            post(handlers::hostings::post_wpmail_override),
        )
        .route(
            "/hostings/:selector/perm-panel",
            get(handlers::hostings::get_perm_panel),
        )
        .route(
            "/hostings/wp/perm-repair",
            post(handlers::hostings::post_perm_repair),
        )
        .route(
            "/hostings/wp/dropin",
            post(handlers::hostings::post_wp_dropin),
        )
        .route(
            "/hostings/wp/core-repair",
            post(handlers::hostings::post_wp_core_repair),
        )
        .route(
            "/hostings/wp/core-update",
            post(handlers::hostings::post_wp_core_update),
        )
        .route(
            "/hostings/wp/reinstall",
            post(handlers::hostings::post_wp_reinstall),
        )
        .route(
            "/hostings/:selector/daily-panel",
            get(handlers::hostings::get_daily_panel),
        )
        .route(
            "/hostings/:selector/activity-feed",
            get(handlers::hostings::get_activity_feed),
        )
        .route(
            "/hostings/:selector/traffic-panel",
            get(handlers::hostings::get_traffic_panel),
        )
        .route(
            // Resolved letter language for one site, read from the OWNING node.
            "/hostings/:selector/letter-lang-panel",
            get(handlers::hostings::get_letter_lang_panel),
        )
        .route(
            // Next page of the hosting detail sent-by-Hyperion mail table.
            "/hostings/:selector/sent-mail",
            get(handlers::hostings::get_sent_mail_rows),
        )
        .route(
            "/hostings/:selector/spf-panel",
            get(handlers::hostings::get_spf_panel),
        )
        .route(
            "/hostings/:selector/vuln-panel",
            get(handlers::hostings::get_vuln_panel),
        )
        // File-integrity + malware card. Lazy for the same reason as the
        // vuln panel and then some: it hashes every core and plugin file
        // against wordpress.org before it can render anything.
        .route(
            "/hostings/:selector/integrity-panel",
            get(handlers::hostings::get_integrity_panel),
        )
        // Care-package card. Lazy for the same reason: it reads the owning
        // node twice (the activations, then the live state of the five
        // features they promise) and must not hold the detail page behind
        // that. Renders nothing at all when no package was ever defined.
        .route(
            "/hostings/:selector/care-band",
            get(handlers::care::get_care_band),
        )
        .route(
            "/hostings/:selector/packages-panel",
            get(handlers::packages::get_packages_panel),
        )
        // The monthly service checklist — the part of a care plan a machine
        // cannot do, and therefore the part that needs a person's tick.
        // Re-renders the same card, so it lives beside the panel route.
        .route(
            "/hostings/packages/service-check",
            post(handlers::packages::post_service_check),
        )
        // Care overview. Lazy because it asks EVERY node — the activations
        // and the checklist are both co-located with the hosting — and must
        // not hold the dashboard behind the slowest one.
        .route("/dashboard/care-panel", get(handlers::care::get_care_panel))
        .route(
            "/dashboard/upcoming-panel",
            get(handlers::upcoming::get_upcoming_panel),
        )
        .route("/logout", post(handlers::login::post_logout))
        // Tiny role echo for the nav-hiding shim in base.html.
        // Returns "super_admin" | "admin" | "operator" | "viewer".
        .route("/api/me/role", get(handlers::me::get_role))
        // Feed behind the "What's new" icon next to the bell.
        .route("/api/whatsnew", get(handlers::whatsnew::feed))
        // Avatar serve + upload. Upload uses a 2 MB body cap —
        // double the 1 MB asset cap to leave room for multipart
        // envelope overhead.
        .route("/avatar/me", get(handlers::avatar::get_my_avatar))
        .route("/avatar/:user_id", get(handlers::avatar::get_user_avatar))
        .route(
            "/profile/avatar/upload",
            post(handlers::avatar::post_avatar_upload)
                .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route(
            "/profile/avatar/clear",
            post(handlers::avatar::post_avatar_clear),
        )
        // Bell-icon notification feed. mark-read + mark-all-read are
        // CSRF-exempt at the middleware (see check_csrf comment).
        .route("/notifications", get(handlers::notifications::get_archive))
        .route(
            "/notifications/read",
            post(handlers::notifications::post_read_matching),
        )
        .route(
            "/notifications/:id/read",
            post(handlers::notifications::post_read_one),
        )
        .route(
            "/notifications/:id/open",
            get(handlers::notifications::get_open),
        )
        .route(
            "/api/notifications/feed",
            get(handlers::notifications::get_feed),
        )
        .route(
            "/api/notifications/mark-read",
            post(handlers::notifications::post_mark_read),
        )
        .route(
            "/api/notifications/mark-all-read",
            post(handlers::notifications::post_mark_all_read),
        )
        .layer(from_fn_with_state(state.clone(), auth::check_csrf))
        .layer(from_fn_with_state(state.clone(), auth::require_auth));

    // The Bearer-authenticated remote management API. A SEPARATE branch
    // with NO session `require_auth` and NO `check_csrf` — API keys are
    // not cookies, so there's no CSRF and no ambient authority. Each
    // handler authenticates via the `ApiAuth` extractor (401 JSON on a
    // missing/invalid key) and gates on `ctx.can(cap)` (403 JSON). The
    // shared `security_headers` layer below applies; HTTPS is the
    // server's job. Read + lifecycle (suspend/resume/delete) — see
    // handlers::api_v1.
    let api_v1 = Router::new()
        .route("/api/v1/me", get(handlers::api_v1::get_me))
        .route(
            "/api/v1/hostings",
            get(handlers::api_v1::get_hostings).post(handlers::api_v1::post_create),
        )
        .route(
            "/api/v1/hostings/:id",
            get(handlers::api_v1::get_hosting).delete(handlers::api_v1::delete_hosting),
        )
        .route(
            "/api/v1/hostings/:id/suspend",
            post(handlers::api_v1::post_suspend),
        )
        .route(
            "/api/v1/hostings/:id/resume",
            post(handlers::api_v1::post_resume),
        )
        .route(
            "/api/v1/hostings/:id/limits",
            patch(handlers::api_v1::patch_limits),
        )
        .route(
            "/api/v1/hostings/:id/php",
            patch(handlers::api_v1::patch_php),
        )
        .route(
            "/api/v1/hostings/:id/vhost",
            patch(handlers::api_v1::patch_vhost),
        )
        .route(
            "/api/v1/hostings/:id/backup",
            post(handlers::api_v1::post_backup),
        )
        .route(
            "/api/v1/hostings/:id/backups",
            get(handlers::api_v1::get_backups),
        )
        .route(
            "/api/v1/hostings/:id/cert",
            post(handlers::api_v1::post_cert),
        )
        .route(
            "/api/v1/hostings/:id/expiry",
            patch(handlers::api_v1::patch_expiry),
        )
        .route(
            "/api/v1/hostings/:id/quota",
            patch(handlers::api_v1::patch_quota),
        )
        .route(
            "/api/v1/hostings/:id/wp/install",
            post(handlers::api_v1::post_wp_install),
        )
        .route(
            "/api/v1/hostings/:id/wp/core-update",
            post(handlers::api_v1::post_wp_core_update),
        )
        .route(
            "/api/v1/hostings/:id/restore",
            post(handlers::api_v1::post_restore),
        )
        .route(
            "/api/v1/certs/renew-all",
            post(handlers::api_v1::post_certs_renew_all),
        )
        .route("/api/v1/nodes", get(handlers::api_v1::get_nodes))
        .route("/api/v1/jobs/:id", get(handlers::api_v1::get_job))
        // Public contract — no ApiAuth (a spec leaks no data, just shapes).
        .route(
            "/api/v1/openapi.json",
            get(handlers::api_docs::get_openapi_json),
        )
        .route("/api/v1/docs", get(handlers::api_docs::get_docs));

    Router::new()
        .merge(protected)
        .merge(api_v1)
        .route("/login", get(handlers::login::get_login))
        .route("/login", post(handlers::login::post_login))
        // PUBLIC, no session and no CSRF: authenticated by the per-hosting
        // webhook HMAC only. GitHub push → auto-deploy.
        .route(
            "/webhooks/git/:id",
            post(handlers::hostings::post_git_webhook),
        )
        .route("/login/2fa", get(handlers::login::get_login_2fa))
        .route("/login/2fa", post(handlers::login::post_login_2fa))
        // First-run setup wizard. Outside require_auth/check_csrf on purpose:
        // the first two steps run before any account exists. Each handler
        // checks who is asking and verifies its own CSRF token; everything
        // 404s once setup is finished. See handlers/setup.rs.
        .route("/setup", get(handlers::setup::get_root))
        .route("/setup/access", get(handlers::setup::get_access))
        .route("/setup/access", post(handlers::setup::post_access))
        .route("/setup/admin", get(handlers::setup::get_admin))
        .route("/setup/admin", post(handlers::setup::post_admin))
        .route("/setup/2fa", get(handlers::setup::get_2fa))
        .route("/setup/2fa", post(handlers::setup::post_2fa))
        .route("/setup/skip/:step", post(handlers::setup::post_skip))
        .route("/setup/stack", get(handlers::setup::get_stack))
        .route("/setup/stack", post(handlers::setup::post_stack))
        .route(
            "/setup/stack/status",
            get(handlers::setup::get_stack_status),
        )
        .route("/setup/stack/done", post(handlers::setup::post_stack_done))
        .route("/setup/system", get(handlers::setup::get_system))
        .route("/setup/system", post(handlers::setup::post_system))
        .route("/setup/domain", get(handlers::setup::get_domain))
        .route("/setup/domain", post(handlers::setup::post_domain))
        .route(
            "/setup/domain/status",
            get(handlers::setup::get_domain_status),
        )
        .route(
            "/setup/domain/continue",
            post(handlers::setup::post_domain_continue),
        )
        .route("/setup/handoff", get(handlers::setup::get_handoff))
        .route("/setup/mail", get(handlers::setup::get_mail))
        .route("/setup/mail", post(handlers::setup::post_mail))
        .route("/setup/mail/test", post(handlers::setup::post_mail_test))
        .route("/setup/mail/done", post(handlers::setup::post_mail_done))
        .route("/setup/backups", get(handlers::setup::get_backups))
        .route("/setup/backups", post(handlers::setup::post_backups))
        .route(
            "/setup/backups/done",
            post(handlers::setup::post_backups_done),
        )
        .route("/setup/review", get(handlers::setup::get_review))
        .route("/setup/finish", post(handlers::setup::post_finish))
        .route("/static/app.css", get(handlers::statics::app_css))
        .route("/static/htmx.min.js", get(handlers::statics::htmx_js))
        .route("/static/app.js", get(handlers::statics::app_js_handler))
        // Node enrollment — no session auth (the token IS the credential).
        .route("/api/enroll", post(handlers::enroll::post_enroll))
        .route("/api/heartbeat", post(handlers::enroll::post_heartbeat))
        // Probes — no auth (LB / monitoring scrapes).
        .route("/healthz", get(handlers::health::get_healthz))
        .route("/readyz", get(handlers::health::get_readyz))
        // Migration bundle downloads — public-by-design, signature-gated.
        // Target nodes pull the bundle without a session cookie.
        .route(
            "/api/migration/bundle/:bundle_id/:filename",
            get(handlers::migration::get_bundle_file),
        )
        // Self-service import — public, one-time-token-gated (the source box has
        // no Hyperion session; the token IS the credential: single-use, scoped,
        // expiring). Ingest streams a (possibly huge) bundle → body limit off.
        .route(
            "/import/agent/:token",
            get(handlers::import_wizard::get_agent_script),
        )
        .route(
            "/import/agent-bin/:token",
            get(handlers::import_wizard::get_agent_bin),
        )
        // Interactive flow: the source reports its site list, then long-polls for
        // the operator's pick. Both are token-gated and do NOT consume the token.
        .route(
            "/import/manifest/:token",
            post(handlers::import_wizard::post_manifest),
        )
        .route(
            "/import/selection/:token",
            get(handlers::import_wizard::get_selection),
        )
        // Same reply, token in `Authorization: Bearer`. The runner polls this
        // hundreds of times; a token in the path would be a live credential in
        // as many nginx access-log lines.
        .route(
            "/import/selection",
            get(handlers::import_wizard::get_selection_bearer),
        )
        .route(
            "/import/ingest/:token",
            post(handlers::import_wizard::post_ingest)
                .layer(axum::extract::DefaultBodyLimit::disable()),
        )
        // Resumable chunked upload. The token is in `Authorization: Bearer`, NOT
        // in the path, because this loop runs once per chunk — hundreds of times
        // for a large bundle — and every URL lands in the panel's nginx access
        // log. A live credential written to that log hundreds of times is the
        // same mistake as putting one on argv.
        //
        // nginx no longer caps `/import/` (see nginx-panel.conf.j2), so these
        // limits are the real ceiling — which is the point: the application can
        // answer an oversized body with a sentence, where nginx could only close
        // the socket, and a closed socket is what reached the operator as
        // "curl: (55) Send failure: Broken pipe".
        .route(
            "/import/upload/begin",
            post(handlers::import_wizard::post_upload_begin)
                .layer(axum::extract::DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/import/upload/chunk",
            axum::routing::put(handlers::import_wizard::put_upload_chunk)
                .layer(axum::extract::DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .route(
            "/import/upload/commit",
            post(handlers::import_wizard::post_upload_commit)
                .layer(axum::extract::DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/import/upload/status",
            get(handlers::import_wizard::get_upload_status),
        )
        // The WordPress plugin's upload. Same token rules, two streams instead
        // of one bundle: see handlers/import_wordpress.rs.
        .route(
            "/import/upload/wp/begin",
            post(handlers::import_wordpress::post_begin)
                .layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/import/upload/wp/chunk",
            axum::routing::put(handlers::import_wordpress::put_chunk)
                .layer(axum::extract::DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .route(
            "/import/upload/wp/commit",
            post(handlers::import_wordpress::post_commit)
                .layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/import/upload/wp/abort",
            post(handlers::import_wordpress::post_abort)
                .layer(axum::extract::DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/import/progress",
            post(handlers::import_wizard::post_source_progress)
                .layer(axum::extract::DefaultBodyLimit::max(8 * 1024)),
        )
        // Unmatched URLs get the themed 404 page (axum's default is a bare empty
        // body). Still flows through the layers below (security headers etc.).
        .fallback(crate::error::not_found_fallback)
        .layer(from_fn_with_state(state.clone(), setup::setup_gate))
        .layer(axum::middleware::from_fn(security_headers))
        .layer(from_fn_with_state(state.clone(), drop_caches_on_write))
        .layer(from_fn_with_state(state.clone(), enforce_panel_hostname))
        .with_state(state)
}

/// Drops cached answers around any request that can change them. Both
/// sides of the handler: before, so a render racing the action cannot be
/// served the old answer; after, so a render that STARTED while the action
/// ran (and loaded the half-way state) is not kept either.
///
/// * WordPress plugin/theme lists — per [`wp_list_cache::invalidates`]
///   (an allowlist of writes known not to touch them).
/// * The cluster caches in [`state::PanelCaches`] — on every write but
///   machine traffic ([`state::PanelCaches::invalidated_by`]). They are a
///   local RPC each to reload, so precision is not worth a finer list.
async fn drop_caches_on_write(
    axum::extract::State(state): axum::extract::State<SharedState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let write = state::PanelCaches::invalidated_by(req.method(), req.uri().path());
    let wp = wp_list_cache::invalidates(req.method(), req.uri().path());
    let drop = |state: &SharedState| {
        if write {
            state.caches.invalidate_on_write();
        }
        if wp {
            state.wp_lists.invalidate_all();
        }
    };
    drop(&state);
    let resp = next.run(req).await;
    drop(&state);
    resp
}

/// Once the operator's set up `cluster.panel_hostname` (via Panel
/// domain provisioning in /settings/panel#panel-domain), refuse requests
/// whose Host header is a raw IP address — they get a 308 redirect
/// to `https://<panel_hostname>:<port><path>` instead. Three reasons:
///
///   1. The Let's Encrypt cert is bound to the hostname, NOT the IP,
///      so IP-based connections always carry the bootstrap self-
///      signed cert + the browser warning.
///   2. Bookmarks accumulating on the raw IP rot the moment the
///      operator changes hosting providers (IP changes, hostname
///      stays via DNS).
///   3. Some browsers strip cookies / loosen security headers on
///      raw-IP origins; sticking to the hostname keeps every
///      defence-in-depth header working.
///
/// Always-allowed hosts (never redirected) — these are the paths
/// used by local probes, internal health checks, and the
/// debugging-from-SSH workflow:
///   - empty Host (legacy HTTP/1.0 / curl without -H Host)
///   - localhost / 127.0.0.1 / [::1] (with or without port)
///
/// When `panel_hostname` cache is empty (operator hasn't set one
/// up yet) the middleware passes through unconditionally — no
/// chicken-and-egg lockout.
async fn enforce_panel_hostname(
    State(state): State<crate::state::SharedState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    // Snapshot the cached hostname WITHOUT holding the read lock
    // across the await boundary inside next.run() — tokio RwLock's
    // read guard isn't Send across awaits in axum's middleware
    // signature anyway.
    let panel = state.panel_hostname.read().await.clone();
    if panel.trim().is_empty() {
        return next.run(req).await;
    }
    // Never canonicalise machine-to-machine endpoints. They are reached
    // by Host: <raw-ip> (load-balancer health probes; worker
    // heartbeat/enroll POSTs whose master_url is an IP). A 308 to the
    // panel hostname makes an LB probe see a redirect instead of
    // 200/503 (marks the replica unhealthy), and the agent's heartbeat
    // curl has no -L, so it silently drops the POST and the node never
    // re-registers. Only browser admin routes get canonicalised.
    {
        let path = req.uri().path();
        if path.starts_with("/healthz") || path.starts_with("/readyz") || path.starts_with("/api/")
        {
            return next.run(req).await;
        }
        // The setup wizard sets the panel domain half-way through and then
        // hands the session over to it itself. Until it is finished, its own
        // pages — including the progress polls on the old address — must
        // not be bounced to an origin that holds no session yet.
        if state.setup.is_active() && (path == "/setup" || path.starts_with("/setup/")) {
            return next.run(req).await;
        }
    }
    // Read the Host header. Some HTTP clients send :authority
    // instead (HTTP/2); axum normalises both into the host header
    // when the request reaches us, so a single lookup is enough.
    let host_header = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // Strip the port for comparison — "1.2.3.4:8443" → "1.2.3.4".
    let host_only = host_header
        .rsplit_once(':')
        // Don't strip if the host LOOKS like IPv6 ("[::1]:8443").
        // Bracket survives in `host_only` for the parse step below.
        .filter(|(prefix, _)| !prefix.contains(']') && !prefix.contains('['))
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| host_header.clone());
    let host_lc = host_only.to_ascii_lowercase();
    // Always-allowed: localhost variants + empty.
    if host_lc.is_empty()
        || host_lc == "localhost"
        || host_lc == "127.0.0.1"
        || host_lc == "::1"
        || host_lc == "[::1]"
    {
        return next.run(req).await;
    }
    // Matches the configured hostname (case-insensitive)?
    if host_lc == panel.to_ascii_lowercase() {
        return next.run(req).await;
    }
    // Anything else — RAW IP, alternate hostname, etc. — redirect.
    // Parse the host as an IP to confirm. Non-IP hostnames that
    // don't match panel are ALSO redirected (operator may have
    // multiple A records pointing here; canonicalise on the panel
    // hostname). The port comes from the original request's Host
    // header so we don't hardcode 8443.
    let port_suffix = host_header
        .rsplit_once(':')
        .filter(|(prefix, _)| !prefix.contains(']') && !prefix.contains('['))
        .map(|(_, port)| format!(":{port}"))
        .unwrap_or_default();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target = format!("https://{panel}{port_suffix}{path_and_query}");
    // Response::new is infallible (vs. builder().body().expect()).
    let mut redirect = axum::response::Response::new(axum::body::Body::empty());
    *redirect.status_mut() = axum::http::StatusCode::PERMANENT_REDIRECT;
    if let Ok(loc) = axum::http::HeaderValue::from_str(&target) {
        redirect
            .headers_mut()
            .insert(axum::http::header::LOCATION, loc);
    }
    redirect
}

/// Defence-in-depth headers applied to every response:
///   * **Content-Security-Policy** — blocks injection of external
///     `<script src=…>` and forces same-origin for fetch/img/form
///     submits. Currently allows `'unsafe-inline'` for script and
///     style because the legacy templates rely on ~11 inline
///     `onclick`/`onchange` handlers and many `style="…"` attributes.
///     Tightening to nonce-only would require refactoring those to
///     delegated listeners + classes — tracked as future work.
///     Even without nonce, blocking remote `<script>` defangs
///     stored-XSS that injects a `<script src=evil.example.com>`
///     tag (the most common payload).
///   * **X-Frame-Options DENY** — paranoia in addition to
///     `frame-ancestors 'none'` for ancient browsers.
///   * **X-Content-Type-Options nosniff** — stops MIME sniffing
///     turning a benign `.txt` upload into a script.
///   * **Referrer-Policy strict-origin** — leaks only the panel
///     hostname (not URL path) when the operator clicks an external
///     link from a hosting-detail page.
///   * **Permissions-Policy** — locks down browser sensors the
///     panel never needs (camera, mic, geolocation, …) so a
///     compromised iframe can't request them.
///   * **HSTS** — once we've served HTTPS, refuse plain HTTP for
///     2 years. `includeSubDomains` because every hosting under
///     the same parent zone should also be HTTPS-only.
async fn security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    // CSP. Order matters only for readability; semicolons are the
    // separator. NB: `frame-ancestors 'none'` is what actually
    // prevents click-jacking — XFO is the belt-and-braces.
    h.insert(
        "content-security-policy",
        axum::http::HeaderValue::from_static(
            "default-src 'self'; \
             script-src 'self' 'unsafe-inline'; \
             style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; \
             font-src 'self' data:; \
             connect-src 'self'; \
             form-action 'self'; \
             base-uri 'self'; \
             object-src 'none'; \
             frame-ancestors 'none'; \
             frame-src 'none'",
        ),
    );
    h.insert(
        "x-frame-options",
        axum::http::HeaderValue::from_static("DENY"),
    );
    h.insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        "referrer-policy",
        axum::http::HeaderValue::from_static("strict-origin"),
    );
    h.insert(
        "permissions-policy",
        axum::http::HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), accelerometer=(), gyroscope=()",
        ),
    );
    h.insert(
        "strict-transport-security",
        axum::http::HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    resp
}
