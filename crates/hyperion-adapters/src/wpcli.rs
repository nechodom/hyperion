//! `wp-cli` wrappers. wp-cli is invoked under `sudo -u <hosting_user>` so
//! that file ownership inside `htdocs/` stays correct.
//!
//! Functions accept already-validated typed arguments — every external value
//! that ends up on the command line goes through a regex check in
//! `hyperion-validate` higher up.

use crate::{cmd, AdapterError};
use hyperion_types::WpInstallRequest;
use once_cell::sync::Lazy;
use regex::Regex;

static SAFE_ARG: Lazy<Regex> = Lazy::new(|| {
    // Conservative whitelist for wp-cli arguments. Used to refuse anything
    // that could plausibly be shell or argument-injection (e.g. spaces are
    // allowed, but only via the per-arg Command::arg, never concatenated).
    Regex::new(r"^[a-zA-Z0-9 _.\-/:%@=,]+$")
        .unwrap_or_else(|_| panic!("BUG: SAFE_ARG regex failed to compile"))
});

/// Refuse to run a wp-cli command whose arguments contain shell metacharacters.
pub fn validate_args(args: &[&str]) -> Result<(), AdapterError> {
    for a in args {
        if !SAFE_ARG.is_match(a) {
            return Err(AdapterError::Other(format!(
                "wp-cli arg refused (not in whitelist): {a}"
            )));
        }
    }
    Ok(())
}

/// Build the full command line for `sudo -u <user> /usr/local/bin/wp --path=<path> <args>`.
///
/// wp-cli is strict: `--path <path>` is rejected ("parameter cannot be
/// empty when provided"). It only accepts the joined `--path=<path>`
/// form. We materialize the joined arg as a String here so caller
/// converts via `.iter().map(String::as_str).collect()` before invoking
/// the command.
pub fn build_argv(user: &str, htdocs: &str, extra: &[&str]) -> Vec<String> {
    let php = site_php_binary_in(std::path::Path::new("/"), user);
    argv_with_php(user, htdocs, php.as_deref(), extra)
}

/// The PHP binary of the branch serving this site, found by its FPM pool.
///
/// The wp-cli phar's shebang takes the machine's default PHP, which need not
/// be the site's: code the site runs fine can then be a parse error for every
/// wp-cli call. `None` (no pool yet, or the branch has no CLI) keeps that
/// default. A pool is removed before a version switch creates the next one,
/// so two only coexist after a failed switch; the newest wins.
fn site_php_binary_in(root: &std::path::Path, user: &str) -> Option<String> {
    hyperion_types::PhpVersion::all()
        .iter()
        .rev()
        .find_map(|v| {
            let pool = root
                .join(v.pool_dir().trim_start_matches('/'))
                .join(format!("{user}.conf"));
            let binary = root.join(format!("usr/bin/php{}", v.as_str()));
            (pool.exists() && binary.exists()).then(|| binary.display().to_string())
        })
}

fn argv_with_php(user: &str, htdocs: &str, php: Option<&str>, extra: &[&str]) -> Vec<String> {
    // wp-cli needs a writable HOME. `sudo -u` does NOT give it one: Debian's
    // sudoers resets the environment but leaves HOME pointing at the CALLING
    // user's home, which for the agent is /root. wp-cli then tries to write
    // its cache under /root/.wp-cli and the site user is denied — which
    // surfaces as a plugin/theme install that fails while every file
    // permission on the site is perfectly correct.
    //
    // `-H` fixes HOME, and the explicit `env` fixes the rest without
    // depending on what a particular sudoers policy passes through. The
    // cache and temp directories point at the site's own `tmp/` — created at
    // provision time, owned by this user, 0750, and on the same filesystem,
    // so a large plugin download is not copied across devices.
    let site_tmp = std::path::Path::new(htdocs)
        .parent()
        .map(|p| p.join("tmp").display().to_string())
        .unwrap_or_else(|| "/tmp".to_string());
    let mut v: Vec<String> = vec![
        "-H".into(),
        "-u".into(),
        user.to_string(),
        "/usr/bin/env".into(),
        format!("WP_CLI_CACHE_DIR={site_tmp}/wp-cli-cache"),
        format!("TMPDIR={site_tmp}"),
    ];
    v.extend(php.map(str::to_string));
    v.extend([
        "/usr/local/bin/wp".to_string(),
        "--allow-root=false".to_string(),
        format!("--path={}", htdocs),
    ]);
    v.extend(extra.iter().map(|s| s.to_string()));
    v
}

/// Convenience wrapper — convert the owned Vec<String> from build_argv
/// into the &[&str] shape that cmd::run expects, scoped to the borrow.
fn argv_as_refs(argv: &[String]) -> Vec<&str> {
    argv.iter().map(String::as_str).collect()
}

/// Run an arbitrary wp-cli subcommand. Refuses inputs that fail
/// `validate_args` so we never pass user-controlled metacharacters.
pub async fn run(user: &str, htdocs: &str, args: &[&str]) -> Result<String, AdapterError> {
    validate_args(args)?;
    let argv = build_argv(user, htdocs, args);
    cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await
}

static LOCALE_RX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-z]{2,3}(_[A-Z]{2})?$")
        .unwrap_or_else(|_| panic!("BUG: LOCALE_RX failed to compile"))
});
static VERSION_RX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(latest|[0-9]+(\.[0-9]+){0,3})$")
        .unwrap_or_else(|_| panic!("BUG: VERSION_RX failed to compile"))
});

/// MariaDB DB credentials for a WordPress install. Lives here (not in a
/// shared crate) because the only place we shove these into wp-cli is
/// from this adapter — keeping the struct co-located makes the adapter
/// boundary obvious.
#[derive(Debug, Clone)]
pub struct WpDbCreds<'a> {
    pub name: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    /// Typically `localhost` (Debian MariaDB unix socket).
    pub host: &'a str,
}

/// URL of the wp-cli phar release we self-install if `/usr/local/bin/wp`
/// is missing. Pinned to the wp-cli "stable" builds branch on GitHub
/// (signed releases). Override at compile time with the
/// `HYPERION_WPCLI_URL` env var if you mirror it internally.
pub const WPCLI_PHAR_URL: &str =
    "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar";

/// Where the wp-cli phar lives on disk. Has to match `build_argv`.
pub const WPCLI_PATH: &str = "/usr/local/bin/wp";

/// Make sure `/usr/local/bin/wp` exists and is executable. If it doesn't,
/// download the phar from upstream over HTTPS (curl verifies TLS by
/// default) and `chmod 0755` it. No-op if already present.
///
/// This lets the WordPress install pipeline self-heal on hosts where
/// `install-master.sh` predated the wp-cli step. Operators can prevent
/// auto-download in air-gapped environments by pre-installing wp-cli
/// themselves; the existence check makes this trivially a no-op.
pub async fn ensure_wp_cli_present() -> Result<(), AdapterError> {
    // Existence is not enough. A phar truncated by a half-finished download
    // or a full disk sits there looking installed and fails every call with
    // a PHP parse error, which reads like a broken SITE rather than a broken
    // tool. Ask it to identify itself; re-download when it cannot.
    if std::path::Path::new(WPCLI_PATH).exists() {
        if cmd::run(WPCLI_PATH, &["--allow-root", "--version"])
            .await
            .is_ok()
        {
            return Ok(());
        }
        tracing::warn!(
            path = WPCLI_PATH,
            "wp-cli is present but does not run — re-downloading"
        );
        let _ = tokio::fs::remove_file(WPCLI_PATH).await;
    }
    tracing::info!(url = WPCLI_PHAR_URL, "wp-cli missing — downloading");
    cmd::run(
        "/usr/bin/curl",
        &["-fsSL", WPCLI_PHAR_URL, "-o", WPCLI_PATH],
    )
    .await
    .map_err(|e| {
        AdapterError::Other(format!(
            "could not download wp-cli from {WPCLI_PHAR_URL}: {e}.\n\
             Fix by hand:\n  \
               curl -fsSL {WPCLI_PHAR_URL} -o {WPCLI_PATH} && chmod 0755 {WPCLI_PATH}"
        ))
    })?;
    cmd::run("/bin/chmod", &["0755", WPCLI_PATH]).await?;
    Ok(())
}

/// Theme to install when `wp option get template` gives no usable answer.
const BASE_THEME_FALLBACK: &str = "twentytwentyfive";

/// Pick the base theme from `wp option get template` output. `wp core install`
/// stores the default theme of the core version it installed there, even with
/// no theme on disk, so an older pinned version gets a theme that runs on it.
/// The value is the last line because wp-cli prints PHP warnings on stdout.
fn base_theme_slug(option_output: &str) -> &str {
    option_output
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .filter(|l| SLUG_RX.is_match(l))
        .unwrap_or(BASE_THEME_FALLBACK)
}

/// Install and activate the theme the site is configured for. A site whose
/// option names a theme wordpress.org does not have (a deleted premium one)
/// gets the fallback instead. Returns the slug that was installed.
pub async fn install_base_theme(user: &str, htdocs: &str) -> Result<String, AdapterError> {
    let configured = run(user, htdocs, &["option", "get", "template"])
        .await
        .unwrap_or_default();
    let theme = base_theme_slug(&configured);
    match install_item(user, htdocs, "theme", theme, true).await {
        Ok(()) => Ok(theme.to_string()),
        Err(e) if theme == BASE_THEME_FALLBACK => Err(e),
        Err(e) => {
            tracing::warn!(theme, error = %e, "configured theme failed, trying the fallback");
            install_item(user, htdocs, "theme", BASE_THEME_FALLBACK, true).await?;
            Ok(BASE_THEME_FALLBACK.to_string())
        }
    }
}

/// wp-cli's answer when a site has no scheduled events at all, which is
/// nothing having gone wrong.
fn cron_had_nothing_to_run(output: &str) -> bool {
    output.contains("no scheduled cron events")
        || output.contains("No events")
        || output.contains("no_events")
}

/// Run the site's due cron events from the command line. In its own process
/// group with a timeout: an event stuck on a dead HTTP call must not hold
/// the node's slot, or leave a PHP process behind when it is given up on.
pub async fn cron_run_due(user: &str, htdocs: &str) -> Result<(), AdapterError> {
    let argv = build_argv(
        user,
        htdocs,
        &["cron", "event", "run", "--due-now", "--quiet"],
    );
    match cmd::run_group_timeout(
        "/usr/bin/sudo",
        &argv_as_refs(&argv),
        std::time::Duration::from_secs(hyperion_types::wpcron::RUN_TIMEOUT_SECS),
        "wp cron",
    )
    .await
    {
        Err(AdapterError::Command { stderr_tail, .. }) if cron_had_nothing_to_run(&stderr_tail) => {
            Ok(())
        }
        other => other.map(|_| ()),
    }
}

/// Install WordPress into `htdocs` running as `user`.
///
/// Pipeline:
///   0. `ensure_wp_cli_present` — fetches wp-cli phar if missing
///   1. `wp core download --locale --version --skip-content`
///   2. `wp config create --dbname --dbuser --dbpass-from-stdin --dbhost --force`
///   3. `wp core install --url --title --admin_user --admin_email
///                       --prompt=admin_password`  (admin_password via stdin)
///   4. `wp theme install <core's default theme> --activate`
///
/// Both DB password and admin password go through stdin via wp-cli's
/// `--prompt` mechanism so they never appear on argv (and thus never in
/// `ps` output). Structural args (`locale`, `version`) are checked
/// against tight regexes; the rest go through `Command::new().arg()`,
/// which uses an argv array (no shell parsing), so shell metacharacters
/// in titles/passwords are not a vector.
///
/// Returns the installed core version (`wp core version` output, trimmed).
pub async fn install_wordpress(
    user: &str,
    htdocs: &str,
    db: WpDbCreds<'_>,
    req: &WpInstallRequest,
) -> Result<String, AdapterError> {
    ensure_wp_cli_present().await?;
    if !LOCALE_RX.is_match(&req.locale) {
        return Err(AdapterError::Other(format!(
            "wp locale refused (not en_US-style): {}",
            req.locale
        )));
    }
    if !VERSION_RX.is_match(&req.version) {
        return Err(AdapterError::Other(format!(
            "wp version refused (not 'latest' / X.Y[.Z]): {}",
            req.version
        )));
    }

    // Self-heal the doc-root's ancestor traversability before we drop
    // a working site there. Hostings created before the ensure_dirs
    // fix have a 0700 home (useradd HOME_MODE on Debian 12), which
    // makes nginx 404 the freshly-installed site. Re-running WP install
    // is the most common operator reaction to that 404, so fixing it
    // here means the existing-hosting case heals itself on retry.
    crate::fs::ensure_ancestors_traversable(std::path::Path::new(htdocs)).await;

    // 1. wp core download
    let locale_arg = format!("--locale={}", req.locale);
    let version_arg = format!("--version={}", req.version);
    let core_args: [&str; 6] = [
        "core",
        "download",
        &locale_arg,
        &version_arg,
        "--skip-content",
        "--force",
    ];
    let core_argv = build_argv(user, htdocs, &core_args);
    cmd::run("/usr/bin/sudo", &argv_as_refs(&core_argv)).await?;

    // 2. wp config create — pipe DB password via stdin (--prompt=dbpass).
    let dbname_arg = format!("--dbname={}", db.name);
    let dbuser_arg = format!("--dbuser={}", db.user);
    let dbhost_arg = format!("--dbhost={}", db.host);
    let config_args: [&str; 7] = [
        "config",
        "create",
        &dbname_arg,
        &dbuser_arg,
        &dbhost_arg,
        "--prompt=dbpass",
        "--force",
    ];
    let config_argv = build_argv(user, htdocs, &config_args);
    let config_argv_refs = argv_as_refs(&config_argv);
    // wp-cli's --prompt reads "field: <value>\n" from stdin per missing arg.
    // We provide a single line for dbpass.
    let stdin = format!("{}\n", db.password);
    cmd::run_with_stdin("/usr/bin/sudo", &config_argv_refs, stdin.as_bytes()).await?;

    // 3. wp core install — pipe admin password via stdin.
    let url_arg = format!("--url={}", req.site_url);
    let title_arg = format!("--title={}", req.title);
    let admin_user_arg = format!("--admin_user={}", req.admin_user);
    let admin_email_arg = format!("--admin_email={}", req.admin_email);
    let install_args: [&str; 8] = [
        "core",
        "install",
        &url_arg,
        &title_arg,
        &admin_user_arg,
        &admin_email_arg,
        "--prompt=admin_password",
        "--skip-email",
    ];
    let install_argv = build_argv(user, htdocs, &install_args);
    let install_argv_refs = argv_as_refs(&install_argv);
    let stdin = format!("{}\n", req.admin_password);
    cmd::run_with_stdin("/usr/bin/sudo", &install_argv_refs, stdin.as_bytes()).await?;

    // 3b. Tighten wp-config.php. `wp config create` writes it with the
    // process umask — 0644 — and it holds DB_PASSWORD, the auth salts and
    // (when Redis is on) WP_REDIS_PASSWORD. Every hosting on the box has a
    // real local account and open_basedir does not stop a shell_exec from
    // reading another site's file, so 0644 hands over a working database
    // credential for a @localhost grant. 0640 is enough: PHP runs as the
    // owner.
    //
    // Through a no-follow descriptor, and only for a regular file with one
    // link: htdocs belongs to the site user, so a chmod by name would follow
    // a link (or hit a hard link) they put at wp-config.php.
    {
        let cfg = format!("{htdocs}/wp-config.php");
        if tokio::fs::symlink_metadata(&cfg).await.is_ok() {
            if let Err(e) = chmod_sole_regular_file(std::path::Path::new(&cfg), 0o640) {
                tracing::warn!(error = %e, path = %cfg, "could not tighten wp-config.php");
            }
        }
    }

    // 4. Base theme. `--skip-content` above leaves wp-content/themes empty,
    // and WordPress with no theme answers every page with HTTP 200 and an
    // empty body. Not best-effort: reporting success here would hand over a
    // blank site.
    install_base_theme(user, htdocs).await.map_err(|e| {
        AdapterError::Other(format!(
            "WordPress is installed, but its base theme is not, so the site shows \
             a blank page until a theme is added: {e}"
        ))
    })?;

    // 5. Optional: flip blog_public off when the caller asked for
    // a no-index install (test-node WP preset). Best-effort —
    // failure here doesn't roll back the install (the operator
    // can flip it manually in WP admin → Reading).
    if req.no_index {
        let no_idx_args: [&str; 4] = ["option", "update", "blog_public", "0"];
        let no_idx_argv = build_argv(user, htdocs, &no_idx_args);
        if let Err(e) = cmd::run("/usr/bin/sudo", &argv_as_refs(&no_idx_argv)).await {
            tracing::warn!(error = %e, "no_index post-install setting failed");
        }
    }

    // 6. What core version did we end up with?
    let v_args: [&str; 2] = ["core", "version"];
    let v_argv = build_argv(user, htdocs, &v_args);
    let v = cmd::run("/usr/bin/sudo", &argv_as_refs(&v_argv)).await?;
    Ok(v.trim().to_string())
}

// =====================================================================
//  Plugin management
// =====================================================================

/// wp-cli plugin slug pattern. Plugin folder names on wordpress.org are
/// `[a-z0-9-]+` (no underscores, no caps). We accept underscores too
/// because a handful of older premium plugins use them.
///
/// `.expect_used` lint is denied crate-wide; for a hardcoded regex
/// the only way it can fail is a compile-time bug in the literal
/// itself — which would surface in the locale_regex_* tests below.
/// `unwrap_or_else(|_| unreachable!(...))` documents that intent.
static SLUG_RX: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
    // Not starting with `-`: the slug is a positional wp-cli argument, and
    // one like `--skip-plugins` would be read as a flag.
    regex::Regex::new(r"^[a-zA-Z0-9_][a-zA-Z0-9_\-]{0,79}$")
        .unwrap_or_else(|e| panic!("BUG: SLUG_RX failed to compile: {e}"))
});

/// HTTP URL pattern for `wp plugin install <url>`. Bounded length; no
/// embedded credentials; scheme http/https only.
static URL_RX: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
    regex::Regex::new(r"^https?://[A-Za-z0-9_\-./%~=&?+:]{1,512}$")
        .unwrap_or_else(|e| panic!("BUG: URL_RX failed to compile: {e}"))
});

/// Validate a plugin slug. Used at the boundary before `wp` argv build.
/// What a site's open-registration setting is, as WordPress holds it.
///
/// `users_can_register` is the door spam bots walk through, and the role a
/// new account gets decides whether an unwanted signup is an annoyance or an
/// incident. They are read together because reading one without the other
/// answers the wrong question: registration being ON is normal for a shop or
/// a member area, and only alarming when the default role is not
/// `subscriber`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WpRegistration {
    pub open: bool,
    /// `subscriber` on a sane install. Anything above it means a stranger can
    /// give themselves standing on the site by filling in a form.
    pub default_role: String,
}

impl WpRegistration {
    /// Is this the combination that hands a stranger real standing?
    ///
    /// `subscriber` and `customer` (WooCommerce) can read and buy, which is
    /// what open registration is FOR. Anything else can write.
    pub fn grants_privilege(&self) -> bool {
        self.open
            && !matches!(
                self.default_role.trim().to_ascii_lowercase().as_str(),
                "subscriber" | "customer" | ""
            )
    }
}

/// Read whether a site accepts public sign-ups, and what they become.
pub async fn registration_get(user: &str, htdocs: &str) -> Result<WpRegistration, AdapterError> {
    // `get` on an option WordPress has never written exits non-zero rather
    // than printing an empty line, and for `users_can_register` that means
    // "closed" — the WordPress default. Treating the error as unknown would
    // put every untouched site into the panel's warning list.
    let open = match run(user, htdocs, &["option", "get", "users_can_register"]).await {
        Ok(v) => v.trim() == "1",
        Err(_) => false,
    };
    let default_role = run(user, htdocs, &["option", "get", "default_role"])
        .await
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    Ok(WpRegistration { open, default_role })
}

/// Open or close public sign-ups.
pub async fn registration_set(user: &str, htdocs: &str, open: bool) -> Result<(), AdapterError> {
    let v = if open { "1" } else { "0" };
    run(user, htdocs, &["option", "update", "users_can_register", v]).await?;
    Ok(())
}

pub fn validate_plugin_slug(s: &str) -> Result<(), AdapterError> {
    if !SLUG_RX.is_match(s) {
        return Err(AdapterError::Other(format!(
            "plugin slug refused: {s} (must match {})",
            SLUG_RX.as_str()
        )));
    }
    Ok(())
}

/// Validate an install URL. Requires HTTPS (plugin/theme code must not arrive
/// over plaintext, where it could be MITM-replaced) and blocks loopback /
/// link-local / private-range hosts so this privileged action can't be turned
/// into an SSRF probe of internal services or cloud-metadata endpoints.
pub fn validate_plugin_url(s: &str) -> Result<(), AdapterError> {
    if !URL_RX.is_match(s) {
        return Err(AdapterError::Other(format!(
            "plugin install URL refused: {s}"
        )));
    }
    let refused = |why: &str| {
        Err(AdapterError::Other(format!(
            "plugin install URL refused ({why}): {s}"
        )))
    };
    // HTTPS only.
    let Some(rest) = s.strip_prefix("https://") else {
        return refused("must be https://");
    };
    // Host = everything up to the first '/', ':' or '?'.
    let host = rest
        .split(['/', ':', '?'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host.is_empty() {
        return refused("empty host");
    }
    // 172.16.0.0/12 → second octet 16..=31.
    let is_172_private = host
        .strip_prefix("172.")
        .and_then(|r| r.split('.').next())
        .and_then(|o| o.parse::<u8>().ok())
        .map(|second| (16..=31).contains(&second))
        .unwrap_or(false);
    let blocked = host == "localhost"
        || host.ends_with(".localhost")
        || host == "metadata"
        || host == "metadata.google.internal"
        || host.ends_with(".internal")
        || host == "0.0.0.0"
        || host == "::1"
        || host == "[::1]"
        || host.starts_with("127.")
        || host.starts_with("169.254.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || is_172_private;
    if blocked {
        return refused("internal/loopback/link-local host not allowed");
    }
    Ok(())
}

/// List installed WP themes — `wp theme list --format=json`.
/// Same plumbing as plugin_list, parses into a Vec<WpTheme>.
pub async fn theme_list(
    user: &str,
    htdocs: &str,
) -> Result<(Vec<hyperion_types::WpTheme>, String), AdapterError> {
    ensure_wp_cli_present().await?;
    let argv = build_argv(
        user,
        htdocs,
        &[
            "theme",
            "list",
            "--format=json",
            "--fields=name,status,update,version,update_version",
        ],
    );
    let out = cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await?;
    // wp-cli emits each row with `name` (= slug); a separate human title
    // isn't always returned, so map the slug into both slug + name for the
    // UI below. parse_wp_json tolerates PHP warnings prepended to stdout
    // (same wp-cli noise that breaks plugin_list).
    let rows: Vec<RawThemeRow> = parse_wp_json(&out, "wp theme list")?;
    let themes = rows
        .into_iter()
        .map(|r| {
            let slug = r.name.unwrap_or_default();
            hyperion_types::WpTheme {
                name: r.title.unwrap_or_else(|| slug.clone()),
                slug,
                version: r.version.unwrap_or_default(),
                status: r.status.unwrap_or_default(),
                update_available: r.update.as_deref() == Some("available"),
                latest_version: r.update_version.unwrap_or_default(),
            }
        })
        .collect::<Vec<_>>();
    // wp core version is cheap to reuse — same as plugin_list.
    let core_argv = build_argv(user, htdocs, &["core", "version"]);
    let core_out = cmd::run("/usr/bin/sudo", &argv_as_refs(&core_argv))
        .await
        .unwrap_or_default();
    Ok((themes, core_out.trim().to_string()))
}

/// `wp theme install` for the release a site already runs. The version was read
/// from a tenant's `style.css`, so it is checked like wp-cli's own answer is for a
/// plugin. `--force` clears the destination, so a file an attacker added goes too;
/// `--skip-plugins --skip-themes` because the theme being repaired may be what now
/// fatals on load.
fn theme_reinstall_args(slug: &str, version: &str) -> Result<Vec<String>, AdapterError> {
    validate_plugin_slug(slug)?;
    let version = parse_plugin_version(version)
        .filter(|v| v == version)
        .ok_or_else(|| {
            AdapterError::Other(format!(
                "the version recorded for {slug} doesn't look like one, so it was not reinstalled"
            ))
        })?;
    Ok(vec![
        "theme".into(),
        "install".into(),
        slug.into(),
        format!("--version={version}"),
        "--force".into(),
        "--skip-plugins".into(),
        "--skip-themes".into(),
    ])
}

/// Apply one whitelisted theme action via wp-cli. Slug is empty
/// for UpdateAll. Same shape as plugin_action.
pub async fn theme_action(
    user: &str,
    htdocs: &str,
    slug: &str,
    action: &hyperion_types::WpThemeAction,
) -> Result<hyperion_types::WpThemeActionResult, AdapterError> {
    ensure_wp_cli_present().await?;
    if !matches!(action, hyperion_types::WpThemeAction::UpdateAll) {
        validate_plugin_slug(slug)?;
    }
    let args_owned: Vec<String> = match action {
        hyperion_types::WpThemeAction::Install { source } => {
            let is_url = source.starts_with("http://") || source.starts_with("https://");
            if is_url {
                validate_plugin_url(source)?;
            } else {
                validate_plugin_slug(source)?;
            }
            vec![
                "theme".into(),
                "install".into(),
                source.clone(),
                "--activate".into(),
            ]
        }
        hyperion_types::WpThemeAction::Activate => {
            vec!["theme".into(), "activate".into(), slug.into()]
        }
        hyperion_types::WpThemeAction::Update => {
            vec!["theme".into(), "update".into(), slug.into()]
        }
        hyperion_types::WpThemeAction::UpdateAll => {
            vec!["theme".into(), "update".into(), "--all".into()]
        }
        hyperion_types::WpThemeAction::Delete => {
            vec!["theme".into(), "delete".into(), slug.into()]
        }
        hyperion_types::WpThemeAction::Reinstall { version } => {
            theme_reinstall_args(slug, version)?
        }
    };
    let args_refs: Vec<&str> = args_owned.iter().map(|s| s.as_str()).collect();
    let argv = build_argv(user, htdocs, &args_refs);
    let result = cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await;
    let (state, message, tail) = match result {
        Ok(out) => {
            let tail = tail_4k(&out);
            let noop = out.contains("already activated")
                || out.contains("already at the latest version")
                || out.contains("Warning: ");
            let state = if noop { "noop" } else { "ok" };
            (state.to_string(), short_summary(&out), tail)
        }
        Err(e) => {
            let msg = e.to_string();
            ("failed".into(), msg.clone(), tail_4k(&msg))
        }
    };
    Ok(hyperion_types::WpThemeActionResult {
        state,
        message,
        output_tail: tail,
    })
}

/// Install a plugin or theme by `source`. `source` is one of:
///   - a wordpress.org slug (validated against SLUG_RX)
///   - an https URL (validated against URL_RX)
///   - a local absolute path to a ZIP under `/var/lib/hyperion/wp-assets/`
///     (validated by prefix to avoid wp-cli being pointed at anything else)
///
/// `kind` is `"plugin"` or `"theme"` — caller has already
/// vetted. Passes `--force` for local-path installs so re-uploads
/// of the same asset over an existing install replace it
/// cleanly. Optionally activates after install.
pub async fn install_item(
    user: &str,
    htdocs: &str,
    kind: &str,
    source: &str,
    activate: bool,
) -> Result<(), AdapterError> {
    ensure_wp_cli_present().await?;
    if source.is_empty() {
        return Err(AdapterError::Other("source must not be empty".into()));
    }
    // Decide what to pass to wp-cli + validate.
    let is_local_path = source.starts_with('/');
    let is_url = source.starts_with("http://") || source.starts_with("https://");
    if is_local_path {
        // Anti-traversal — only paths inside our managed asset dir.
        if !source.starts_with("/var/lib/hyperion/wp-assets/") {
            return Err(AdapterError::Other(format!(
                "local ZIP path must be under /var/lib/hyperion/wp-assets/, got {source}"
            )));
        }
        if !std::path::Path::new(source).exists() {
            return Err(AdapterError::Other(format!(
                "uploaded ZIP missing on disk: {source}"
            )));
        }
    } else if is_url {
        validate_plugin_url(source)?;
    } else {
        validate_plugin_slug(source)?;
    }
    // Build argv. `kind` is one of "plugin" / "theme" — caller has
    // already validated, so we can use it directly as the subcommand.
    let mut extra: Vec<String> = vec![kind.into(), "install".into(), source.into()];
    if is_local_path {
        // --force makes wp-cli replace an existing install — needed
        // when an operator re-uploads a newer ZIP under the same
        // slug.
        extra.push("--force".into());
    }
    if activate {
        extra.push("--activate".into());
    }
    let extra_refs: Vec<&str> = extra.iter().map(|s| s.as_str()).collect();
    let argv = build_argv(user, htdocs, &extra_refs);
    let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    cmd::run("/usr/bin/sudo", &argv_refs).await.map_err(|e| {
        AdapterError::Other(format!(
            "wp {kind} install {source}{}: {e}",
            if activate { " --activate" } else { "" }
        ))
    })?;
    Ok(())
}

/// A core release wp-cli says is available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreUpdate {
    pub version: String,
    /// wp-cli's own classification: `minor` for a security/point release,
    /// `major` for the ones that move the number before the dot.
    pub update_type: String,
}

impl CoreUpdate {
    /// Safe to apply unattended.
    ///
    /// wp-cli calls a 6.5.3 → 6.5.5 hop `minor`, which is the security
    /// release WordPress itself auto-installs by default. A `major` is where
    /// themes and plugins break, and it stays a decision a person makes
    /// while they are around to look at the result.
    pub fn is_minor(&self) -> bool {
        self.update_type.eq_ignore_ascii_case("minor")
    }
}

/// What `wp core check-update --format=json` offers, newest first.
///
/// An empty list is the ordinary answer for an up-to-date site. Anything
/// unparseable yields an empty list too: the failure direction that skips an
/// update is safe, and the one that invents a release to install is not.
pub fn parse_core_updates(stdout: &str) -> Vec<CoreUpdate> {
    #[derive(serde::Deserialize)]
    struct Raw {
        #[serde(default)]
        version: String,
        #[serde(default)]
        update_type: String,
    }
    let rows: Vec<Raw> = match parse_wp_json(stdout, "wp core check-update") {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    rows.into_iter()
        .filter(|r| !r.version.trim().is_empty())
        .map(|r| CoreUpdate {
            version: r.version.trim().to_string(),
            update_type: r.update_type.trim().to_string(),
        })
        .collect()
}

/// Core releases available for this site.
pub async fn core_check_update(user: &str, htdocs: &str) -> Result<Vec<CoreUpdate>, AdapterError> {
    ensure_wp_cli_present().await?;
    let args: [&str; 3] = ["core", "check-update", "--format=json"];
    let argv = build_argv(user, htdocs, &args);
    // A site with no update prints an empty table and can exit non-zero on
    // some wp-cli builds; an error here means "we do not know", which the
    // caller treats as "do not update".
    let stdout = cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await?;
    Ok(parse_core_updates(&stdout))
}

/// Apply the latest MINOR core release, then bring the database with it.
///
/// `--minor` is wp-cli's own ceiling, so this cannot walk a site onto the
/// next major even if one is out. `core update-db` is not optional: a core
/// upgrade that skips it leaves the site serving from a schema the new code
/// does not expect, which is the "white screen after the update" every
/// support queue knows.
pub async fn core_update_minor(user: &str, htdocs: &str) -> Result<String, AdapterError> {
    ensure_wp_cli_present().await?;
    let args: [&str; 3] = ["core", "update", "--minor"];
    let argv = build_argv(user, htdocs, &args);
    let out = cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await?;
    let db_out = core_update_db(user, htdocs).await?;
    Ok(format!("{}\n{}", out.trim(), db_out.trim()))
}

/// Starts the error of a core update whose FILES went in but whose
/// `wp core update-db` failed: the site now runs the new release on the old
/// schema, which is not the same as "did not install" and must not be
/// reported as such.
pub const CORE_DB_UPDATE_FAILED: &str = "the new files went in, but `wp core update-db` failed: ";

/// `wp core update-db`, its failure marked [`CORE_DB_UPDATE_FAILED`].
async fn core_update_db(user: &str, htdocs: &str) -> Result<String, AdapterError> {
    let db_args: [&str; 2] = ["core", "update-db"];
    let db_argv = build_argv(user, htdocs, &db_args);
    cmd::run("/usr/bin/sudo", &argv_as_refs(&db_argv))
        .await
        .map_err(|e| AdapterError::Other(format!("{CORE_DB_UPDATE_FAILED}{e}")))
}

/// A WordPress release number as wp-cli offers one: `6.7` or `6.6.2`.
/// Nothing else reaches `--version=` — not `latest`, not `nightly`, not a
/// URL — so an operator's update can only land on a release the site was
/// offered.
pub fn is_core_release(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    (2..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Update core to exactly `version` — minor or major, the operator's call —
/// then bring the database with it, for the same reason
/// [`core_update_minor`] does.
pub async fn core_update_to(
    user: &str,
    htdocs: &str,
    version: &str,
) -> Result<String, AdapterError> {
    if !is_core_release(version) {
        return Err(AdapterError::Other(format!(
            "not a WordPress release number: {version:?}"
        )));
    }
    ensure_wp_cli_present().await?;
    let version_arg = format!("--version={version}");
    let args: [&str; 3] = ["core", "update", &version_arg];
    let argv = build_argv(user, htdocs, &args);
    let out = cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await?;
    let db_out = core_update_db(user, htdocs).await?;
    Ok(format!("{}\n{}", out.trim(), db_out.trim()))
}

/// List installed WP plugins via `wp plugin list --format=json` and
/// `wp core version`. Both calls run under `system_user` against
/// `htdocs`. Returns the parsed plugin table + wp version string.
/// Pull the offending plugin/theme slug out of a PHP fatal.
///
/// When a plugin fatals during bootstrap, EVERY wp-cli invocation dies with
/// the same stack trace — which names the file:
/// `.../wp-content/plugins/<slug>/...`. That makes the trace, which reads
/// as noise, actually the most actionable line on the page: it says exactly
/// which plugin to deactivate. Themes are recognised the same way.
///
/// First match wins: PHP reports the frame that threw first, and in a
/// bootstrap fatal that is the culprit, not a bystander.
pub fn culprit_from_output(output: &str) -> Option<(String, String)> {
    for (marker, kind) in [
        ("/wp-content/plugins/", "plugin"),
        ("/wp-content/themes/", "theme"),
    ] {
        if let Some(i) = output.find(marker) {
            let rest = &output[i + marker.len()..];
            let slug: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if !slug.is_empty() {
                return Some((slug, kind.to_string()));
            }
        }
    }
    None
}

/// The line of wp-cli's output saying why WordPress could not load, from
/// PHP's own label onward — whatever came before it on the line is a prefix
/// ("PHP ", a caller's "plugins: "), not part of the reason.
///
/// A parse error counts as much as a fatal: PHP compiles a plugin as it loads
/// it, so code it cannot parse stops the load just the same. That is what a
/// plugin written for an older PHP does, and it never says "Fatal error".
pub fn boot_error_line(output: &str) -> Option<&str> {
    output.lines().find_map(|line| {
        ["Fatal error", "Parse error"]
            .iter()
            .filter_map(|label| line.find(label))
            .min()
            .map(|i| line[i..].trim_end())
    })
}

/// One sentence for "WordPress could not load", naming the plugin or theme
/// when the output does. `None` when the output is some other failure.
pub fn boot_failure_summary(output: &str) -> Option<String> {
    let line = boot_error_line(output)?;
    Some(match culprit_from_output(output) {
        Some((slug, kind)) => format!("the {kind} {slug} stops WordPress loading: {line}"),
        None => line.to_string(),
    })
}

/// Emergency-disable a plugin by renaming its directory — the one lever
/// that works when WordPress itself cannot boot.
///
/// `wp plugin deactivate` needs WordPress to START: wp-cli loads the whole
/// site, so a plugin that fatals during bootstrap kills the very command
/// meant to remove it. Renaming `wp-content/plugins/<slug>` to
/// `<slug>-old` needs nothing from PHP at all — WordPress treats a missing
/// plugin directory as "plugin gone" and boots without it.
///
/// `disable=false` reverses the rename. It REFUSES when the original name
/// exists again (the plugin was reinstalled meanwhile) — a silent
/// overwrite would destroy the fresh copy to restore the broken one.
/// Resolve `<root_dir>/wp-content/plugins`, refusing to follow a symlink at
/// any step, and prove the result is still inside the hosting root.
///
/// Everything below the hosting root is writable by the SITE USER — over
/// FTP, SSH, or a compromised WordPress. The emergency-plugin actions run
/// as ROOT, so a plain `Path::join` here hands that site user a root file
/// operation aimed anywhere on the box: replace `wp-content/plugins` with a
/// symlink to `/etc`, make the site fatal with a stack trace naming a slug
/// that exists there, and the operator's "Disable" click renames `/etc/ssh`
/// out from under sshd. Pointing the link at another customer's webroot is
/// the cross-tenant version of the same trick.
///
/// The slug in that stack trace is attacker-chosen too — the site's own PHP
/// decides what the trace says — so neither end of this can be trusted.
///
/// Canonicalising each component and rejecting symlinks defeats the planted
/// link, which is the actual exploit: the attacker cannot leave a trap and
/// wait. A residual race remains in theory (swapping a component between
/// this resolve and the rename), but that needs the attacker to win a
/// microsecond window with no signal that an operator is about to click.
/// Closing it fully needs `openat2(RESOLVE_BENEATH)`, which would mean a
/// new unsafe dependency for a much smaller risk than the one fixed here.
async fn resolve_plugins_dir(root_dir: &str) -> Result<std::path::PathBuf, AdapterError> {
    let root = tokio::fs::canonicalize(root_dir)
        .await
        .map_err(|e| AdapterError::Other(format!("hosting root {root_dir} is unreadable: {e}")))?;
    let mut cur = root.clone();
    for seg in ["wp-content", "plugins"] {
        cur = cur.join(seg);
        let md = tokio::fs::symlink_metadata(&cur)
            .await
            .map_err(|e| AdapterError::Other(format!("{} is unreadable: {e}", cur.display())))?;
        if md.file_type().is_symlink() {
            return Err(AdapterError::Other(format!(
                "{} is a symlink — refusing to operate through it as root",
                cur.display()
            )));
        }
        if !md.is_dir() {
            return Err(AdapterError::Other(format!(
                "{} is not a directory",
                cur.display()
            )));
        }
    }
    // No component was a link, so this cannot leave the root — assert it
    // anyway, because the whole point here is not to trust the filesystem.
    if !cur.starts_with(&root) {
        return Err(AdapterError::Other(format!(
            "{} escaped the hosting root {}",
            cur.display(),
            root.display()
        )));
    }
    Ok(cur)
}

pub async fn emergency_rename_plugin(
    root_dir: &str,
    slug: &str,
    disable: bool,
) -> Result<(), AdapterError> {
    // The slug becomes a path segment. Reject anything that could step out
    // of the plugins directory — this runs as root.
    if slug.is_empty()
        || slug.len() > 64
        || !slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AdapterError::Other(format!("invalid plugin slug {slug:?}")));
    }
    let plugins = resolve_plugins_dir(root_dir).await?;
    let live = plugins.join(slug);
    let parked = plugins.join(format!("{slug}-old"));
    let (src, dst, verb) = if disable {
        (&live, &parked, "disable")
    } else {
        (&parked, &live, "restore")
    };
    // symlink_metadata, NOT is_dir(): a symlink pointing at a directory
    // passes is_dir(), and while rename() would move the link rather than
    // its target, accepting one here would mean reporting a plugin as
    // "disabled" when nothing about the live code changed.
    match tokio::fs::symlink_metadata(src).await {
        Ok(md) if md.file_type().is_symlink() => {
            return Err(AdapterError::Other(format!(
                "{verb}: {} is a symlink, not a plugin directory",
                src.display()
            )))
        }
        Ok(md) if md.is_dir() => {}
        _ => {
            return Err(AdapterError::Other(format!(
                "{verb}: {} is not a directory — nothing to {verb}",
                src.display()
            )))
        }
    }
    if dst.exists() {
        return Err(AdapterError::Other(format!(
            "{verb}: {} already exists — refusing to overwrite it",
            dst.display()
        )));
    }
    tokio::fs::rename(src, dst)
        .await
        .map_err(|e| AdapterError::Other(format!("{verb} rename: {e}")))
}

/// Plugin directories currently parked with the `-old` suffix — the ones
/// [`emergency_rename_plugin`] can restore. Only names whose LIVE
/// counterpart is absent count: if `foo` exists again, `foo-old` is a
/// leftover to clean up by hand, not something we may rename onto it.
pub async fn parked_plugins(root_dir: &str) -> Vec<String> {
    // Same resolver as the rename: listing through a planted symlink would
    // leak directory names from wherever it points, and would offer the
    // operator a "Restore" button aimed outside the hosting.
    let Ok(plugins) = resolve_plugins_dir(root_dir).await else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Ok(mut rd) = tokio::fs::read_dir(&plugins).await else {
        return out;
    };
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(base) = name.strip_suffix("-old") {
            // Charset-filtered at the source. These names come from a
            // directory the SITE USER owns, and they travel two ways that
            // both matter: into the panel's HTML, and back into a root-side
            // rename. A plugin slug is [A-Za-z0-9._-] by WordPress
            // convention, so anything else is not a plugin — it is someone
            // testing what this field accepts.
            let sane = !base.is_empty()
                && base.len() <= 64
                && base
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
                && !base.starts_with('.');
            if sane && e.path().is_dir() && !plugins.join(base).exists() {
                out.push(base.to_string());
            }
        }
    }
    out.sort();
    out
}

pub async fn plugin_list(
    user: &str,
    htdocs: &str,
) -> Result<(Vec<hyperion_types::WpPlugin>, String), AdapterError> {
    plugin_list_with(user, htdocs, false).await
}

/// `wp plugin list` with every plugin and theme switched off, for a site where
/// one of them stops WordPress loading. A plugin that fatals during bootstrap
/// kills EVERY wp-cli command that loads WordPress, so the plain list has no
/// answer at all for exactly the site that most needs one.
///
/// What it reads is the same: the plugin folders on disk and the
/// `active_plugins` option. `--skip-update-check` keeps the update columns to
/// what WordPress last stored: a fresh check from here would run without the
/// commercial plugins' own update hooks and overwrite that store with an
/// answer that leaves them out.
pub async fn plugin_list_skipping_plugins(
    user: &str,
    htdocs: &str,
) -> Result<(Vec<hyperion_types::WpPlugin>, String), AdapterError> {
    plugin_list_with(user, htdocs, true).await
}

/// The arguments of `wp plugin list`. `--format=json` gives a stable schema
/// across wp-cli versions; `--fields` selects the columns we care about and
/// elides everything else (which is occasionally not present, e.g. on older
/// wp-cli builds).
fn plugin_list_args(skip_plugins: bool) -> Vec<&'static str> {
    let mut v = vec![
        "plugin",
        "list",
        "--format=json",
        "--fields=name,status,update,version,update_version,auto_update",
    ];
    if skip_plugins {
        v.extend(["--skip-plugins", "--skip-themes", "--skip-update-check"]);
    }
    v
}

async fn plugin_list_with(
    user: &str,
    htdocs: &str,
    skip_plugins: bool,
) -> Result<(Vec<hyperion_types::WpPlugin>, String), AdapterError> {
    ensure_wp_cli_present().await?;
    let args = plugin_list_args(skip_plugins);
    let argv = build_argv(user, htdocs, &args);
    let stdout = cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await?;
    // Tolerate PHP warnings/notices wp-cli prints to stdout before the JSON
    // (e.g. the "Undefined property: stdClass::$requires" noise wp-cli emits
    // for premium plugins). See parse_wp_json.
    let rows: Vec<RawPluginRow> = parse_wp_json(&stdout, "wp plugin list")?;
    let plugins: Vec<hyperion_types::WpPlugin> = rows
        .into_iter()
        .map(|r| hyperion_types::WpPlugin {
            slug: r.name.unwrap_or_default(),
            // wp-cli's `name` column is actually the folder slug. We
            // don't have a separate "display name" available without
            // `wp plugin get`, which would mean one RPC per plugin.
            // Reuse the slug; the UI titlecases it.
            name: String::new(),
            version: r.version.unwrap_or_default(),
            status: r.status.unwrap_or_default(),
            update_available: r.update.as_deref() == Some("available"),
            latest_version: r.update_version.unwrap_or_default(),
            // Accept the bool form ("true") too — some wp-cli builds emit
            // auto_update as a JSON bool instead of "on"/"off".
            auto_update: matches!(r.auto_update.as_deref(), Some("on") | Some("true")),
            // The agent has no skip-list; the master overlays these in
            // wp_plugin_list from hosting_kv.
            auto_update_blocked: false,
            auto_update_block_reason: None,
        })
        .map(|mut p| {
            if p.name.is_empty() {
                p.name = humanize_slug(&p.slug);
            }
            p
        })
        .collect();

    // wp core version — separate one-line call. Cheap.
    let v_args: [&str; 2] = ["core", "version"];
    let v_argv = build_argv(user, htdocs, &v_args);
    let wp_version = cmd::run("/usr/bin/sudo", &argv_as_refs(&v_argv))
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| String::new());
    Ok((plugins, wp_version))
}

/// Apply one whitelisted plugin action via wp-cli under `system_user`.
pub async fn plugin_action(
    user: &str,
    htdocs: &str,
    slug: &str,
    action: &hyperion_types::WpPluginAction,
) -> Result<hyperion_types::WpPluginActionResult, AdapterError> {
    ensure_wp_cli_present().await?;
    // UpdateAll is the only branch that doesn't need a slug.
    if !matches!(action, hyperion_types::WpPluginAction::UpdateAll) {
        validate_plugin_slug(slug)?;
    }
    let args_owned: Vec<String> = match action {
        hyperion_types::WpPluginAction::Install { source, activate } => {
            // `source` is either a wordpress.org slug or an https URL.
            let is_url = source.starts_with("http://") || source.starts_with("https://");
            if is_url {
                validate_plugin_url(source)?;
            } else {
                validate_plugin_slug(source)?;
            }
            // `--activate` is deliberate (the UI button says "install &
            // activate"), but it means an ACTIVATION fatal — a plugin that
            // installs fine and then dies on load — is reported as an
            // install failure, sending the operator to look at downloads and
            // permissions instead of at the plugin's own error. The message
            // is disambiguated by the caller from wp-cli's output; keeping
            // the tail is what makes that possible.
            let mut v = vec!["plugin".into(), "install".into(), source.clone()];
            if *activate {
                v.push("--activate".into());
            }
            v
        }
        hyperion_types::WpPluginAction::Activate => {
            vec!["plugin".into(), "activate".into(), slug.into()]
        }
        hyperion_types::WpPluginAction::Deactivate => {
            vec!["plugin".into(), "deactivate".into(), slug.into()]
        }
        hyperion_types::WpPluginAction::Update => {
            vec!["plugin".into(), "update".into(), slug.into()]
        }
        hyperion_types::WpPluginAction::UpdateAll => {
            vec!["plugin".into(), "update".into(), "--all".into()]
        }
        hyperion_types::WpPluginAction::Delete => {
            vec!["plugin".into(), "delete".into(), slug.into()]
        }
        hyperion_types::WpPluginAction::SetAutoUpdate { enabled } => {
            let sub = if *enabled { "enable" } else { "disable" };
            vec![
                "plugin".into(),
                "auto-updates".into(),
                sub.into(),
                slug.into(),
            ]
        }
        // Not a wp-cli action — the service layer (which owns the skip-list)
        // intercepts ResumeAutoUpdate before ever reaching the adapter. Refuse
        // loudly if it somehow gets here so the contract stays explicit.
        hyperion_types::WpPluginAction::ResumeAutoUpdate => {
            return Err(AdapterError::Other(
                "ResumeAutoUpdate is service-handled, not a wp-cli action".into(),
            ));
        }
        // `--force` makes wp-cli clear the destination first, so a file an
        // attacker ADDED to the plugin goes too — not only the ones they
        // changed. Pinned to the installed version: without `--version`,
        // install fetches the latest and the "repair" becomes an upgrade.
        //
        // `--skip-plugins --skip-themes` on both: the plugin being repaired
        // is exactly the code that may now fatal on load (a botched
        // backdoor), and without them wp-cli boots it and dies before it can
        // read the version or put the folder back.
        hyperion_types::WpPluginAction::Reinstall => {
            let raw = run(
                user,
                htdocs,
                &[
                    "plugin",
                    "get",
                    slug,
                    "--field=version",
                    "--skip-plugins",
                    "--skip-themes",
                ],
            )
            .await?;
            let version = parse_plugin_version(&raw).ok_or_else(|| {
                AdapterError::Other(format!(
                    "couldn't read the installed version of {slug}, so it was not reinstalled"
                ))
            })?;
            vec![
                "plugin".into(),
                "install".into(),
                slug.into(),
                format!("--version={version}"),
                "--force".into(),
                "--skip-plugins".into(),
                "--skip-themes".into(),
            ]
        }
    };
    let args_refs: Vec<&str> = args_owned.iter().map(|s| s.as_str()).collect();
    let argv = build_argv(user, htdocs, &args_refs);
    let result = cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await;
    let (state, message, tail) = match result {
        Ok(out) => {
            let tail = tail_4k(&out);
            // wp-cli prints "Success:" on happy path and "Warning:" on
            // noop ("Plugin already activated").
            let noop = out.contains("already active")
                || out.contains("already deactivated")
                || out.contains("Warning: ");
            let state = if noop { "noop" } else { "ok" };
            (state.to_string(), short_summary(&out), tail)
        }
        Err(e) => {
            let msg = e.to_string();
            // Say WHICH half failed. `plugin install --activate` is two
            // operations, and wp-cli reports both under one exit code — so
            // "install failed" sent operators looking at downloads and
            // permissions for a plugin that had installed perfectly and then
            // fataled on load.
            let labelled = if msg.contains("Plugin installed successfully")
                || msg.contains("Downloading installation package") && msg.contains("Activating")
            {
                format!("the plugin installed but FAILED TO ACTIVATE: {msg}")
            } else if msg.contains("No such file or directory") && msg.contains("sudo") {
                "sudo is not installed on this node — every wp-cli call runs through it. \
                 Re-run update.sh, which installs it."
                    .to_string()
            } else {
                msg.clone()
            };
            ("failed".into(), labelled, tail_4k(&msg))
        }
    };
    Ok(hyperion_types::WpPluginActionResult {
        state,
        message,
        output_tail: tail,
    })
}

/// The object-cache drop-in's path for a site.
fn object_cache_dropin(root_dir: &str) -> String {
    format!("{root_dir}/wp-content/object-cache.php")
}

/// Park or restore `wp-content/object-cache.php`.
///
/// This file is the reason a broken Redis setup is so hard to escape. The
/// Redis Object Cache PLUGIN installs it as a WordPress DROP-IN, and a
/// drop-in is loaded before plugins and independently of whether its plugin
/// is active — or even still on disk. So when Redis stops answering (an ACL
/// that denies a command the drop-in calls, a stopped server, deleted
/// credentials) the site fatals on every request INCLUDING wp-cli's own
/// bootstrap. `wp plugin deactivate` fails. `wp plugin delete` fails.
/// Deleting the plugin directory by hand does not help either, because the
/// drop-in is a separate file and stays behind.
///
/// Renamed rather than deleted: it is a real file the operator may want
/// back, and the reverse direction is one click.
pub async fn set_object_cache_dropin(
    user: &str,
    root_dir: &str,
    enabled: bool,
) -> Result<bool, AdapterError> {
    let live = object_cache_dropin(root_dir);
    let parked = format!("{live}.hyperion-disabled");
    let (src, dst) = if enabled {
        (&parked, &live)
    } else {
        (&live, &parked)
    };
    // symlink_metadata: a symlink here would make a root-side rename follow
    // it out of the tree, and the site user owns this directory.
    match tokio::fs::symlink_metadata(src).await {
        Ok(md) if md.file_type().is_symlink() => {
            return Err(AdapterError::Other(format!(
                "{src} is a symlink — refusing to move it"
            )))
        }
        Ok(_) => {}
        // Nothing to do is a normal outcome, not a failure: most sites have
        // no drop-in at all.
        Err(_) => return Ok(false),
    }
    if tokio::fs::metadata(dst).await.is_ok() {
        return Err(AdapterError::Other(format!(
            "{dst} already exists — refusing to overwrite it"
        )));
    }
    // As the site user, like every other write into their tree.
    cmd::run("/usr/bin/sudo", &["-u", user, "/bin/mv", "--", src, dst]).await?;
    Ok(true)
}

/// Is a Redis object-cache drop-in currently active for this site?
pub async fn object_cache_dropin_present(root_dir: &str) -> bool {
    tokio::fs::metadata(object_cache_dropin(root_dir))
        .await
        .is_ok()
}

/// Replace WordPress core files in place, keeping wp-content, wp-config.php
/// and the database.
///
/// This is the repair most broken sites actually need: a core file deleted
/// by a bad update, corrupted by a half-finished upload, or modified by an
/// intrusion. `--skip-content` is what makes it non-destructive — without
/// it, `--force` also replaces the bundled themes, and a site whose theme
/// happens to be a customised twentytwentyX would silently lose that work.
/// Point a WordPress URL option at `new_host`, keeping everything else.
///
/// `siteurl` and `home` are full URLs and often carry a scheme the operator
/// chose and a subdirectory the site lives in (`https://x.cz/blog`). Only the
/// host may change here — rewriting the whole value would silently move a
/// site out of its subdirectory, and forcing a scheme would break a site
/// deliberately served over http.
///
/// `None` when the value is not a URL this can safely edit, in which case the
/// caller must leave it alone rather than guess.
pub fn rewrite_url_host(current: &str, new_host: &str) -> Option<String> {
    let mut u = url::Url::parse(current.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.set_host(Some(new_host)).ok()?;
    // WordPress stores these WITHOUT a trailing slash; url::Url adds one for
    // an empty path, and the difference is not cosmetic — WP compares the
    // stored value against the request and a mismatch is its own redirect.
    let out = u.to_string();
    Some(out.strip_suffix('/').unwrap_or(&out).to_string())
}

#[cfg(test)]
mod theme_reinstall_tests {
    use super::theme_reinstall_args;

    #[test]
    fn pins_the_version_and_clears_the_folder() {
        let args = theme_reinstall_args("twentytwenty", "2.5").expect("args");
        assert_eq!(
            args,
            [
                "theme",
                "install",
                "twentytwenty",
                "--version=2.5",
                "--force",
                "--skip-plugins",
                "--skip-themes"
            ]
        );
    }

    /// Both come from a tenant's tree by way of the scan.
    #[test]
    fn slug_and_version_are_checked() {
        for (slug, version) in [
            ("../evil", "1.0"),
            ("--require=/tmp/x", "1.0"),
            ("ok", "--path=/etc"),
            ("ok", "1.0 --require=x"),
            ("ok", ""),
            ("ok", "1.0\n2.0"),
        ] {
            assert!(
                theme_reinstall_args(slug, version).is_err(),
                "{slug} {version}"
            );
        }
    }
}

#[cfg(test)]
mod rewrite_url_host_tests {
    use super::rewrite_url_host;

    /// The ordinary case, both directions.
    #[test]
    fn only_the_host_changes() {
        assert_eq!(
            rewrite_url_host("https://example.cz", "www.example.cz").as_deref(),
            Some("https://www.example.cz")
        );
        assert_eq!(
            rewrite_url_host("https://www.example.cz", "example.cz").as_deref(),
            Some("https://example.cz")
        );
    }

    /// A site in a subdirectory must stay in it — rewriting the whole value
    /// would move the site, and WordPress would 404 every page.
    #[test]
    fn a_subdirectory_survives() {
        assert_eq!(
            rewrite_url_host("https://example.cz/blog", "www.example.cz").as_deref(),
            Some("https://www.example.cz/blog")
        );
    }

    /// The scheme is the operator's, not ours: a site deliberately on http
    /// must not be switched to https by a redirect setting.
    #[test]
    fn the_scheme_is_left_alone() {
        assert_eq!(
            rewrite_url_host("http://example.cz", "www.example.cz").as_deref(),
            Some("http://www.example.cz")
        );
    }

    /// WordPress stores these without a trailing slash and compares the
    /// stored value against the request; adding one is its own redirect.
    #[test]
    fn no_trailing_slash_is_introduced() {
        let out = rewrite_url_host("https://example.cz", "www.example.cz").expect("rewrite");
        assert!(!out.ends_with('/'), "{out}");
    }

    /// Anything this cannot safely edit is left to the operator.
    #[test]
    fn a_value_that_is_not_an_http_url_is_refused() {
        for raw in [
            "",
            "   ",
            "example.cz",
            "ftp://example.cz",
            "javascript:alert(1)",
        ] {
            assert!(rewrite_url_host(raw, "www.example.cz").is_none(), "{raw:?}");
        }
    }
}

pub async fn core_repair(user: &str, htdocs: &str, version: &str) -> Result<String, AdapterError> {
    let v = if version.trim().is_empty() {
        "latest".to_string()
    } else {
        version.trim().to_string()
    };
    validate_args(&[&v])?;
    let version_arg = format!("--version={v}");
    let args: Vec<&str> = vec![
        "core",
        "download",
        "--force",
        "--skip-content",
        &version_arg,
    ];
    let argv = build_argv(user, htdocs, &args);
    cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await
}

/// Drop every table in the site's database and recreate an empty schema.
///
/// Needs a working wp-config.php — that is where the credentials live. A
/// site broken badly enough to have lost it cannot be reset this way, and
/// the caller must say so rather than proceeding into an install that will
/// refuse because the tables are still there.
pub async fn db_reset(user: &str, htdocs: &str) -> Result<String, AdapterError> {
    let argv = build_argv(user, htdocs, &["db", "reset", "--yes"]);
    cmd::run("/usr/bin/sudo", &argv_as_refs(&argv)).await
}

/// Delete everything inside `htdocs`, leaving the directory itself.
///
/// Runs AS THE SITE USER, not as root. Two reasons, both load-bearing:
/// the tree is writable by that user, so anything they cannot delete is
/// something a reinstall has no business deleting either; and it bounds a
/// symlink pointing out of the tree to what that unprivileged user could
/// have reached anyway. `find -delete` removes a symlink itself rather than
/// following it, which is the behaviour we want here.
pub async fn wipe_site_tree(user: &str, htdocs: &str) -> Result<(), AdapterError> {
    if htdocs.is_empty() || htdocs.contains(['\n', '\r', '\0']) {
        return Err(AdapterError::Other("illegal htdocs path".into()));
    }
    // Refuse anything that is not plausibly a site root. A reinstall that
    // ran with an empty or truncated path would delete the wrong tree, and
    // this runs unattended inside a job.
    if !htdocs.starts_with('/') || htdocs.matches('/').count() < 3 {
        return Err(AdapterError::Other(format!(
            "refusing to wipe {htdocs}: not a hosting document root"
        )));
    }
    let argv = vec![
        "-u",
        user,
        "/usr/bin/find",
        htdocs,
        "-mindepth",
        "1",
        "-delete",
    ];
    cmd::run("/usr/bin/sudo", &argv).await.map(|_| ())
}

/// Set or delete a constant in wp-config.php via `wp config set/delete`.
/// `value` is wrapped as the constant's literal (numbers/booleans pass
/// through; strings get quoted). When `value` is None, the constant is
/// deleted. Idempotent — deleting a missing constant returns Ok.
///
/// Type hint maps to wp-cli `--raw` flag for non-string literals.
/// Booleans/integers MUST be raw or they get quoted as strings, which
/// breaks `if ( true === WP_DEBUG )` checks elsewhere.
pub enum WpConstantValue<'a> {
    String(&'a str),
    Bool(bool),
    Int(i64),
}

pub async fn set_config_constant(
    user: &str,
    htdocs: &str,
    name: &str,
    value: WpConstantValue<'_>,
) -> Result<(), AdapterError> {
    if !name
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(AdapterError::Other(format!(
            "wp-config constant name must be UPPERCASE_SNAKE: {name}"
        )));
    }
    let (raw_flag, literal): (&str, String) = match value {
        WpConstantValue::String(s) => ("", s.to_string()),
        WpConstantValue::Bool(b) => ("--raw", if b { "true".into() } else { "false".into() }),
        WpConstantValue::Int(n) => ("--raw", n.to_string()),
    };
    let mut args: Vec<&str> = vec!["config", "set", name, &literal, "--type=constant"];
    if !raw_flag.is_empty() {
        args.push(raw_flag);
    }
    run(user, htdocs, &args).await?;
    Ok(())
}

pub async fn delete_config_constant(
    user: &str,
    htdocs: &str,
    name: &str,
) -> Result<(), AdapterError> {
    if !name
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(AdapterError::Other(format!(
            "wp-config constant name must be UPPERCASE_SNAKE: {name}"
        )));
    }
    // `wp config delete` returns nonzero if the constant is missing.
    // We swallow that since the caller's intent is "ensure absent".
    let _ = run(user, htdocs, &["config", "delete", name, "--type=constant"]).await;
    Ok(())
}

/// Last ~4 KiB of a long output buffer, char-boundary safe.
fn tail_4k(s: &str) -> String {
    const N: usize = 4096;
    if s.len() <= N {
        return s.to_string();
    }
    // Walk back from the end until we hit a char boundary.
    let mut start = s.len() - N;
    while !s.is_char_boundary(start) && start > 0 {
        start -= 1;
    }
    s[start..].to_string()
}

/// Pull a one-liner from wp-cli's output for the toast / flash message.
fn short_summary(out: &str) -> String {
    out.lines()
        .find(|l| l.contains("Success:") || l.contains("Warning:") || l.contains("Error:"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| out.lines().next().unwrap_or("").trim().to_string())
}

/// The version out of `wp plugin get <slug> --field=version`.
///
/// wp-cli prints PHP notices to STDOUT, so the answer is the LAST non-empty
/// line, and it must look like a version — a stray warning on its own must
/// never end up as `--version=Warning:` (or worse, as a version wp-cli then
/// happily resolves to something else).
fn parse_plugin_version(stdout: &str) -> Option<String> {
    let line = stdout.lines().map(str::trim).rfind(|l| !l.is_empty())?;
    let ok = line.len() <= 64
        && line.starts_with(|c: char| c.is_ascii_digit())
        && line
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    ok.then(|| line.to_string())
}

/// Convert "akismet-anti-spam" → "Akismet Anti Spam" for the UI when
/// we don't have the plugin's display name (wp-cli's `plugin list`
/// doesn't return it without an extra `plugin get` call per row).
fn humanize_slug(slug: &str) -> String {
    let mut out = String::with_capacity(slug.len() + 4);
    let mut at_word = true;
    for c in slug.chars() {
        if c == '-' || c == '_' {
            out.push(' ');
            at_word = true;
        } else if at_word {
            out.extend(c.to_uppercase());
            at_word = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// Coerce ANY wp-cli JSON scalar into `Option<String>`. wp-cli is loosely
/// typed: a column we expect as a string can come back as a bool, a number,
/// or null depending on the component. The one that bit us: must-use plugins
/// and drop-ins report `"update": false` (a BOOL, since they can't be updated)
/// — and a single `false` where serde expected a string made the WHOLE
/// `wp plugin list` array fail to deserialize, surfacing as the misleading
/// "returned non-JSON". Mapping every scalar through here means no future
/// wp-cli type quirk in any field can break the entire list again.
fn de_flexible_string<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    Ok(match serde_json::Value::deserialize(de)? {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        // Arrays/objects shouldn't appear for these scalar columns; stringify
        // defensively rather than fail the whole list.
        other => Some(other.to_string()),
    })
}

/// One row of `wp plugin list --format=json`. EVERY field is flexible (see
/// de_flexible_string) so a bool/number/null in any column can't sink the
/// whole list. `name`/`status`/`version` are unwrapped to "" when absent.
#[derive(Debug, serde::Deserialize)]
struct RawPluginRow {
    #[serde(default, deserialize_with = "de_flexible_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "de_flexible_string")]
    status: Option<String>,
    /// "available" | "none" | "" (normal) | false (must-use / drop-in)
    #[serde(default, deserialize_with = "de_flexible_string")]
    update: Option<String>,
    #[serde(default, deserialize_with = "de_flexible_string")]
    version: Option<String>,
    #[serde(default, deserialize_with = "de_flexible_string")]
    update_version: Option<String>,
    /// "on" | "off" | true | false | None (very old wp-cli)
    #[serde(default, deserialize_with = "de_flexible_string")]
    auto_update: Option<String>,
}

/// One row of `wp theme list --format=json`. Lifted to module scope (next
/// to RawPluginRow) so `theme_list` can route through `parse_wp_json`. Same
/// flexible-scalar treatment as RawPluginRow.
#[derive(Debug, serde::Deserialize)]
struct RawThemeRow {
    #[serde(default, deserialize_with = "de_flexible_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "de_flexible_string")]
    title: Option<String>,
    #[serde(default, deserialize_with = "de_flexible_string")]
    status: Option<String>,
    #[serde(default, deserialize_with = "de_flexible_string")]
    update: Option<String>,
    #[serde(default, deserialize_with = "de_flexible_string")]
    version: Option<String>,
    #[serde(default, deserialize_with = "de_flexible_string")]
    update_version: Option<String>,
}

/// Parse the JSON value embedded in wp-cli stdout, tolerating PHP noise
/// printed before *or* after the JSON.
///
/// wp-cli boots WordPress to run, and a buggy plugin — or wp-cli itself —
/// can print PHP warnings/notices/deprecations to *stdout* (not just stderr)
/// while the command still exits 0. With `--format=json` those lines get
/// prepended to the JSON, e.g. real production output:
///
/// ```text
/// Warning: Undefined property: stdClass::$requires in .../Plugin_Command.php on line 875
/// [{"name":"akismet","status":"active",...}]
/// ```
///
/// A naive `serde_json::from_str` on that whole blob fails and the caller
/// renders an empty list ("No plugins installed yet") on a site that clearly
/// has plugins. This locates the actual JSON value by scanning for the first
/// `[`/`{` from which the *remainder parses to the end* — which is exactly
/// the trailing JSON wp-cli emits as the final thing on stdout, never a stray
/// bracket inside a preceding warning line. A genuine failure (no JSON at all,
/// e.g. "Error: This does not seem to be a WordPress installation.") still
/// surfaces as an error rather than a silent empty list. `cmd_label` is used
/// only for that error message.
///
/// The noise can land *before* the JSON (the `$requires` warning fires while
/// wp-cli builds each row, ahead of the final flush) OR *after* it (shutdown-
/// time deprecations from an object cache / a plugin's shutdown hook fire
/// once the JSON is already on the wire — observed in production with the JSON
/// arriving clean at the front and warnings trailing it). So we don't assume a
/// position: we read exactly one JSON value at each candidate `[`/`{` start
/// (ignoring whatever surrounds it) and keep the value that consumed the most
/// bytes. The real payload dwarfs any stray `[]`/`{}` that might appear inside
/// a warning line, so longest-consumed reliably picks it regardless of side.
pub(crate) fn parse_wp_json<T: serde::de::DeserializeOwned>(
    raw: &str,
    cmd_label: &str,
) -> Result<T, AdapterError> {
    let trimmed = raw.trim();
    // Fast path: clean JSON, nothing around it — the overwhelmingly common case.
    if let Ok(v) = serde_json::from_str::<T>(trimmed) {
        return Ok(v);
    }
    // Otherwise scan candidate start positions. A streaming Deserializer reads
    // one value and stops, so trailing noise after the value is ignored; the
    // max-bytes-consumed tie-break drops a bare "[]"/"{}" decoy inside a
    // leading warning in favour of the real (much longer) payload.
    // `char_indices` keeps `i` on a UTF-8 boundary so slicing a multi-byte
    // notice can never panic.
    let mut best: Option<T> = None;
    let mut best_len = 0usize;
    for (i, c) in trimmed.char_indices() {
        if c != '[' && c != '{' {
            continue;
        }
        let mut stream = serde_json::Deserializer::from_str(&trimmed[i..]).into_iter::<T>();
        if let Some(Ok(v)) = stream.next() {
            let consumed = stream.byte_offset();
            if best.is_none() || consumed > best_len {
                best = Some(v);
                best_len = consumed;
            }
        }
    }
    if let Some(v) = best {
        return Ok(v);
    }
    // `chars().take(200)`, NOT byte-slicing `[..200]`: a PHP notice can
    // contain multi-byte UTF-8 and slicing on a non-char boundary panics
    // (the crate denies unwrap/expect but slicing bypasses that).
    let preview: String = trimmed.chars().take(200).collect();
    Err(AdapterError::Other(format!(
        "{cmd_label} returned non-JSON: body: {preview}"
    )))
}

#[cfg(test)]
mod tests {
    #[test]
    fn plugin_list_without_plugins_keeps_the_stored_update_answer() {
        let plain = super::plugin_list_args(false);
        assert!(!plain.iter().any(|a| a.starts_with("--skip")));
        let safe = super::plugin_list_args(true);
        for flag in ["--skip-plugins", "--skip-themes", "--skip-update-check"] {
            assert!(safe.contains(&flag), "{flag} missing from {safe:?}");
        }
        assert_eq!(&safe[..4], &plain[..]);
    }

    /// The reinstall repair pins `--version=` to this, so anything that
    /// isn't a version must come back as None rather than reach wp-cli.
    #[test]
    fn plugin_version_is_last_line_and_must_look_like_one() {
        use super::parse_plugin_version as p;
        assert_eq!(p("6.4.2\n").as_deref(), Some("6.4.2"));
        assert_eq!(p("2.0.0-beta1").as_deref(), Some("2.0.0-beta1"));
        assert_eq!(
            p("PHP Notice: something in foo.php on line 3\n3.5.1\n\n").as_deref(),
            Some("3.5.1")
        );
        for bad in [
            "",
            "\n\n",
            "Warning: nope",
            "1.0 --activate",
            "v1.0",
            "1.0;rm",
        ] {
            assert_eq!(p(bad), None, "{bad:?}");
        }
    }

    fn mk_site(dir: &std::path::Path, plugins: &[&str]) -> String {
        let root = dir.join("htdocs");
        for p in plugins {
            std::fs::create_dir_all(root.join("wp-content/plugins").join(p)).unwrap();
        }
        root.to_str().unwrap().to_string()
    }

    /// Disable parks the folder; restore brings it back. Neither needs PHP,
    /// which is the entire point — wp-cli dies with the site it loads.
    #[tokio::test]
    async fn emergency_rename_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let root = mk_site(dir.path(), &["wp-rocket"]);
        super::emergency_rename_plugin(&root, "wp-rocket", true)
            .await
            .expect("disable");
        let plugins = std::path::Path::new(&root).join("wp-content/plugins");
        assert!(!plugins.join("wp-rocket").exists());
        assert!(plugins.join("wp-rocket-old").is_dir());
        assert_eq!(
            super::parked_plugins(&root).await,
            vec!["wp-rocket".to_string()]
        );
        super::emergency_rename_plugin(&root, "wp-rocket", false)
            .await
            .expect("restore");
        assert!(plugins.join("wp-rocket").is_dir());
        assert!(!plugins.join("wp-rocket-old").exists());
        assert!(super::parked_plugins(&root).await.is_empty());
    }

    /// A reinstalled plugin must never be overwritten by the parked copy —
    /// restoring would replace a fresh fixed version with the broken one.
    #[tokio::test]
    async fn restore_refuses_when_the_live_name_returned() {
        let dir = tempfile::tempdir().unwrap();
        let root = mk_site(dir.path(), &["wp-rocket"]);
        super::emergency_rename_plugin(&root, "wp-rocket", true)
            .await
            .expect("disable");
        std::fs::create_dir_all(std::path::Path::new(&root).join("wp-content/plugins/wp-rocket"))
            .unwrap();
        assert!(super::emergency_rename_plugin(&root, "wp-rocket", false)
            .await
            .is_err());
        // And it is no longer offered as restorable either.
        assert!(super::parked_plugins(&root).await.is_empty());
    }

    /// The slug becomes a path segment under a root-owned rename — anything
    /// that could step out of the plugins directory is refused outright.
    /// The attack this defends against, end to end: the site user replaces
    /// wp-content/plugins with a link to a directory they do not own, and
    /// makes the site fatal with a trace naming something inside it. If the
    /// rename followed that link, root would move `<outside>/victim` away.
    #[tokio::test]
    async fn refuses_to_rename_through_a_symlinked_plugins_dir() {
        let d = tempfile::tempdir().expect("tmp");
        let root = d.path().join("htdocs");
        let outside = d.path().join("etc");
        std::fs::create_dir_all(root.join("wp-content")).expect("mk root");
        std::fs::create_dir_all(outside.join("victim")).expect("mk outside");
        std::os::unix::fs::symlink(&outside, root.join("wp-content").join("plugins"))
            .expect("plant link");

        let err = emergency_rename_plugin(root.to_str().expect("utf8"), "victim", true)
            .await
            .expect_err("must refuse to follow the planted symlink");
        assert!(
            format!("{err}").contains("symlink"),
            "wrong refusal reason: {err}"
        );
        assert!(
            outside.join("victim").is_dir() && !outside.join("victim-old").exists(),
            "the target outside the hosting root was touched"
        );
    }

    /// The same trap one level up — linking wp-content itself.
    #[tokio::test]
    async fn refuses_to_rename_through_a_symlinked_wp_content() {
        let d = tempfile::tempdir().expect("tmp");
        let root = d.path().join("htdocs");
        let outside = d.path().join("elsewhere");
        std::fs::create_dir_all(&root).expect("mk root");
        std::fs::create_dir_all(outside.join("plugins").join("victim")).expect("mk outside");
        std::os::unix::fs::symlink(&outside, root.join("wp-content")).expect("plant link");

        let err = emergency_rename_plugin(root.to_str().expect("utf8"), "victim", true)
            .await
            .expect_err("must refuse to follow the planted symlink");
        assert!(
            format!("{err}").contains("symlink"),
            "wrong refusal reason: {err}"
        );
        assert!(
            !outside.join("plugins").join("victim-old").exists(),
            "the target outside the hosting root was renamed"
        );
    }

    /// A symlinked plugin entry is refused too: rename() would move the link
    /// and leave the real code running, so reporting it disabled would be a
    /// lie the operator acts on.
    #[tokio::test]
    async fn refuses_a_symlinked_plugin_entry() {
        let d = tempfile::tempdir().expect("tmp");
        let root = d.path().join("htdocs");
        let plugins = root.join("wp-content").join("plugins");
        let real = d.path().join("real-code");
        std::fs::create_dir_all(&plugins).expect("mk plugins");
        std::fs::create_dir_all(&real).expect("mk real");
        std::os::unix::fs::symlink(&real, plugins.join("linked")).expect("plant link");

        let err = emergency_rename_plugin(root.to_str().expect("utf8"), "linked", true)
            .await
            .expect_err("must refuse a symlinked plugin");
        assert!(
            format!("{err}").contains("symlink"),
            "wrong refusal reason: {err}"
        );
    }

    /// Listing must not walk through a planted link either — it would leak
    /// directory names from outside and offer Restore buttons aimed there.
    #[tokio::test]
    async fn parked_plugins_refuses_a_symlinked_plugins_dir() {
        let d = tempfile::tempdir().expect("tmp");
        let root = d.path().join("htdocs");
        let outside = d.path().join("secret");
        std::fs::create_dir_all(root.join("wp-content")).expect("mk root");
        std::fs::create_dir_all(outside.join("private-old")).expect("mk outside");
        std::os::unix::fs::symlink(&outside, root.join("wp-content").join("plugins"))
            .expect("plant link");

        assert!(
            parked_plugins(root.to_str().expect("utf8"))
                .await
                .is_empty(),
            "leaked directory names from outside the hosting root"
        );
    }

    #[tokio::test]
    async fn emergency_rename_rejects_hostile_slugs() {
        let dir = tempfile::tempdir().unwrap();
        let root = mk_site(dir.path(), &[]);
        for bad in ["../../../etc", "a/b", ".", "", "x".repeat(65).as_str()] {
            assert!(
                super::emergency_rename_plugin(&root, bad, true)
                    .await
                    .is_err(),
                "slug {bad:?} must be refused"
            );
        }
    }

    /// The exact failure from a live site: WP Rocket fatals in its
    /// Cloudflare integration and takes every wp-cli call down with it.
    #[test]
    fn culprit_is_read_from_a_real_stack_trace() {
        let trace = "PHP Fatal error: Uncaught TypeError: substr(): Argument #1 (%string) must be of type string, int given in /home/soptik_hosting_nechodom_cz/soptik.hosting.nechodom.cz/htdocs/wp-content/plugins/wp-rocket/inc/ThirdParty/Plugins/CDN/Cloudflare.php:496";
        assert_eq!(
            super::culprit_from_output(trace),
            Some(("wp-rocket".to_string(), "plugin".to_string()))
        );
    }

    #[test]
    fn culprit_handles_themes_and_absence() {
        assert_eq!(
            super::culprit_from_output("boom in /x/wp-content/themes/astra/functions.php"),
            Some(("astra".to_string(), "theme".to_string()))
        );
        assert_eq!(super::culprit_from_output("connection refused"), None);
    }

    /// What wp-cli printed for a plugin written for PHP 7: PHP says it twice,
    /// and a parse error is not a "Fatal error" though it stops the load
    /// just the same.
    const PARSE_ERROR: &str = "PHP Parse error:  syntax error, unexpected token \"{\", expecting \")\" in /home/stpl/stpl.cz/htdocs/wp-content/plugins/wp-cloudy/wpcloudy.php on line 1620\nParse error: syntax error, unexpected token \"{\", expecting \")\" in /home/stpl/stpl.cz/htdocs/wp-content/plugins/wp-cloudy/wpcloudy.php on line 1620";

    #[test]
    fn a_parse_error_is_a_boot_error_too() {
        let line = super::boot_error_line(PARSE_ERROR).expect("a parse error");
        assert!(line.starts_with("Parse error:"), "{line}");
        assert!(line.ends_with("on line 1620"), "{line}");
        assert!(!line.contains('\n'), "one line only: {line}");
    }

    #[test]
    fn a_fatal_error_is_a_boot_error_and_anything_else_is_not() {
        assert_eq!(
            super::boot_error_line("noise\nplugins: PHP Fatal error: Uncaught Boom in /x.php:1"),
            Some("Fatal error: Uncaught Boom in /x.php:1")
        );
        assert_eq!(
            super::boot_error_line("Error establishing a database connection"),
            None
        );
    }

    #[test]
    fn a_boot_failure_names_what_stopped_the_load_once() {
        let s = super::boot_failure_summary(PARSE_ERROR).expect("a summary");
        assert!(
            s.starts_with("the plugin wp-cloudy stops WordPress loading: Parse error:"),
            "{s}"
        );
        assert_eq!(s.matches("Parse error").count(), 1, "{s}");
    }

    #[test]
    fn a_boot_failure_without_a_culprit_still_says_what_failed() {
        assert_eq!(
            super::boot_failure_summary("PHP Fatal error: Boom in /x/wp-config.php:3").as_deref(),
            Some("Fatal error: Boom in /x/wp-config.php:3")
        );
        assert_eq!(super::boot_failure_summary("connection refused"), None);
    }

    use super::*;

    #[test]
    fn base_theme_is_the_one_core_just_configured() {
        assert_eq!(base_theme_slug("twentytwentyfive\n"), "twentytwentyfive");
    }

    #[test]
    fn base_theme_ignores_php_noise_before_the_value() {
        // wp-cli prints PHP warnings on stdout, above the real answer.
        let out = "PHP Warning:  Undefined array key in /x/wp-config.php\ntwentytwentysix\n";
        assert_eq!(base_theme_slug(out), "twentytwentysix");
    }

    #[test]
    fn base_theme_falls_back_when_the_answer_is_unusable() {
        for out in ["", "\n", "--skip-plugins", "not a slug", "../../evil"] {
            assert_eq!(base_theme_slug(out), BASE_THEME_FALLBACK, "output: {out:?}");
        }
    }

    #[test]
    fn validate_args_accepts_typical_wp_inputs() {
        assert!(
            validate_args(&["core", "download", "--locale=cs_CZ", "--version=latest",]).is_ok()
        );
        assert!(validate_args(&[
            "core",
            "install",
            "--url=https://example.cz",
            "--title=My Blog",
            "--admin_user=admin",
            "--admin_email=k@x.cz",
        ])
        .is_ok());
        assert!(validate_args(&["rewrite", "structure", "/%postname%/"]).is_ok());
    }

    #[test]
    fn validate_args_refuses_shell_meta() {
        for bad in [
            ";rm -rf /",
            "$(touch /tmp/lol)",
            "`whoami`",
            "x && y",
            "x|y",
            "x>y",
            "héčko",
        ] {
            assert!(
                validate_args(&["plugin", "install", bad]).is_err(),
                "should refuse: {bad}"
            );
        }
    }

    #[test]
    fn build_argv_uses_joined_path_form() {
        let v = build_argv(
            "alice_cz",
            "/home/alice_cz/alice.cz/htdocs",
            &["core", "download"],
        );
        assert_eq!(
            v,
            vec![
                "-H".to_string(),
                "-u".into(),
                "alice_cz".into(),
                "/usr/bin/env".into(),
                "WP_CLI_CACHE_DIR=/home/alice_cz/alice.cz/tmp/wp-cli-cache".into(),
                "TMPDIR=/home/alice_cz/alice.cz/tmp".into(),
                "/usr/local/bin/wp".into(),
                "--allow-root=false".into(),
                "--path=/home/alice_cz/alice.cz/htdocs".into(),
                "core".into(),
                "download".into(),
            ]
        );
    }

    /// wp-cli needs a HOME it can write. `sudo -u` alone leaves HOME pointing
    /// at the CALLING user's home — /root for the agent — so wp-cli tries to
    /// write its cache there, is denied, and the operator sees a plugin
    /// install fail while every file permission on the site is correct.
    #[test]
    fn no_events_is_not_a_cron_failure() {
        assert!(cron_had_nothing_to_run(
            "Error: You currently have no scheduled cron events."
        ));
        assert!(!cron_had_nothing_to_run("PHP Fatal error: Uncaught Error"));
    }

    #[test]
    fn wp_cli_gets_a_writable_home_and_cache() {
        let v = build_argv(
            "alice_cz",
            "/home/alice_cz/alice.cz/htdocs",
            &["plugin", "list"],
        );
        assert_eq!(
            v.first().map(String::as_str),
            Some("-H"),
            "sudo must set HOME"
        );
        let cache = v
            .iter()
            .find(|a| a.starts_with("WP_CLI_CACHE_DIR="))
            .expect("cache dir must be set explicitly, not inherited");
        assert!(
            cache.contains("/home/alice_cz/alice.cz/tmp/"),
            "cache must live in the SITE's tmp — owned by this user, on the same \
             filesystem, so a large download is not copied across devices: {cache}"
        );
        assert!(v.iter().any(|a| a.starts_with("TMPDIR=/home/alice_cz/")));
    }

    /// Fake filesystem root holding the given pools and php binaries.
    fn php_root(pools: &[(&str, &str)], binaries: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("tempdir");
        for (branch, user) in pools {
            let dir = root.path().join(format!("etc/php/{branch}/fpm/pool.d"));
            std::fs::create_dir_all(&dir).expect("pool dir");
            std::fs::write(dir.join(format!("{user}.conf")), "").expect("pool");
        }
        std::fs::create_dir_all(root.path().join("usr/bin")).expect("bin dir");
        for branch in binaries {
            std::fs::write(root.path().join(format!("usr/bin/php{branch}")), "").expect("bin");
        }
        root
    }

    /// wp-cli's shebang picks the machine's default PHP. A site on 8.3 on a
    /// box defaulting to 8.4 then fails every wp-cli call on code the site
    /// itself runs without trouble (wp-cloudy's `$x{0}`).
    #[test]
    fn wp_cli_runs_on_the_php_of_the_site_pool() {
        let root = php_root(&[("8.3", "alice_cz"), ("8.4", "bob_cz")], &["8.3", "8.4"]);
        assert_eq!(
            site_php_binary_in(root.path(), "alice_cz"),
            Some(root.path().join("usr/bin/php8.3").display().to_string())
        );
        assert_eq!(
            site_php_binary_in(root.path(), "bob_cz"),
            Some(root.path().join("usr/bin/php8.4").display().to_string())
        );
    }

    /// No pool yet, or a branch without its CLI: keep the machine's default
    /// rather than make wp-cli fail outright.
    #[test]
    fn wp_cli_keeps_the_default_php_when_the_site_has_no_usable_one() {
        let root = php_root(&[("8.3", "alice_cz")], &["8.4"]);
        assert_eq!(site_php_binary_in(root.path(), "alice_cz"), None);
        assert_eq!(site_php_binary_in(root.path(), "nobody_cz"), None);
    }

    #[test]
    fn the_site_php_runs_the_wp_cli_phar() {
        let v = argv_with_php(
            "alice_cz",
            "/home/alice_cz/alice.cz/htdocs",
            Some("/usr/bin/php8.3"),
            &["plugin", "list"],
        );
        let php = v.iter().position(|a| a == "/usr/bin/php8.3").expect("php");
        assert_eq!(v[php + 1], "/usr/local/bin/wp", "{v:?}");
        assert!(
            php > v.iter().position(|a| a == "/usr/bin/env").expect("env"),
            "{v:?}"
        );
    }

    /// A path with no parent must not send the cache somewhere surprising.
    #[test]
    fn a_degenerate_path_falls_back_to_tmp() {
        let v = build_argv("alice_cz", "/", &["plugin", "list"]);
        assert!(v.iter().any(|a| a == "TMPDIR=/tmp"), "{v:?}");
    }

    #[test]
    fn locale_regex_accepts_standard_codes() {
        for ok in ["en", "en_US", "cs_CZ", "sk_SK", "de", "pt_BR"] {
            assert!(LOCALE_RX.is_match(ok), "should accept {ok}");
        }
    }

    #[test]
    fn locale_regex_refuses_garbage() {
        for bad in ["", "EN_US", "en-US", "english", "cs_cz", "../etc/passwd"] {
            assert!(!LOCALE_RX.is_match(bad), "should refuse {bad}");
        }
    }

    #[test]
    fn version_regex_accepts_latest_and_semver() {
        for ok in ["latest", "6", "6.5", "6.5.3", "6.5.3.1"] {
            assert!(VERSION_RX.is_match(ok), "should accept {ok}");
        }
    }

    #[test]
    fn version_regex_refuses_garbage() {
        for bad in ["", "6.5;rm", "v6.5", "6.5-rc1", "$VERSION"] {
            assert!(!VERSION_RX.is_match(bad), "should refuse {bad}");
        }
    }

    #[test]
    fn plugin_url_accepts_public_https() {
        for ok in [
            "https://downloads.wordpress.org/plugin/akismet.zip",
            "https://example.com/my-plugin.zip",
            "https://cdn.vendor.io/builds/x.zip?v=2",
        ] {
            assert!(validate_plugin_url(ok).is_ok(), "should accept {ok}");
        }
    }

    #[test]
    fn plugin_url_refuses_plaintext_and_ssrf_targets() {
        for bad in [
            "http://example.com/p.zip",            // not https
            "https://localhost/p.zip",             // loopback
            "https://127.0.0.1/p.zip",             // loopback
            "https://169.254.169.254/latest/meta", // cloud metadata
            "https://10.0.0.5/p.zip",              // private
            "https://192.168.1.10/p.zip",          // private
            "https://172.16.0.1/p.zip",            // private /12
            "https://172.31.255.1/p.zip",          // private /12 upper
            "https://metadata.google.internal/x",  // metadata host
        ] {
            assert!(validate_plugin_url(bad).is_err(), "should refuse {bad}");
        }
    }

    #[test]
    fn plugin_url_allows_public_172_outside_private_range() {
        // 172.32+ and 172.15 are public, must not be caught by the /12 rule.
        assert!(validate_plugin_url("https://172.32.0.1/p.zip").is_ok());
        assert!(validate_plugin_url("https://172.15.0.1/p.zip").is_ok());
    }

    // ---- parse_wp_json: tolerate PHP noise on stdout before the JSON ----

    const PLUGIN_ROW: &str = r#"{"name":"akismet","status":"active","update":"none","version":"5.3","update_version":null,"auto_update":"off"}"#;

    #[test]
    fn parse_wp_json_warning_prefixed_array_still_parses() {
        // The literal production reproduction: a wp-cli `$requires` warning
        // printed to stdout ahead of the JSON array (see the bug report).
        let raw = format!(
            "PHP Warning:  Undefined property: stdClass::$requires in \
             phar:///usr/local/bin/wp/vendor/wp-cli/extension-command/src/Plugin_Command.php on line 875\n[{PLUGIN_ROW}]"
        );
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name.as_deref(), Some("akismet"));
    }

    #[test]
    fn parse_wp_json_multiple_leading_noise_lines() {
        let raw = format!(
            "PHP Warning:  something\nWarning:  something\nDeprecated: old thing\nNotice: heads up\n[{PLUGIN_ROW},{PLUGIN_ROW}]"
        );
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn parse_wp_json_clean_array_unchanged() {
        // Happy path: no prefix, identical result to a plain from_str.
        let raw = format!("[{PLUGIN_ROW}]");
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status.as_deref(), Some("active"));
    }

    #[test]
    fn parse_wp_json_multibyte_prefix_does_not_panic() {
        // A Czech (multi-byte UTF-8) notice ahead of the JSON must not panic
        // on a non-char-boundary slice, and must still parse.
        let raw = format!("PHP Warning:  chyba v šabloně — žluťoučký kůň …\n[{PLUGIN_ROW}]");
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn parse_wp_json_empty_array_is_ok_not_error() {
        // A site with no plugins is valid — both clean and warning-prefixed.
        let clean: Vec<RawPluginRow> = parse_wp_json("[]", "wp plugin list").expect("clean []");
        assert!(clean.is_empty());
        let prefixed: Vec<RawPluginRow> =
            parse_wp_json("Warning: noise\n[]", "wp plugin list").expect("prefixed []");
        assert!(prefixed.is_empty());
    }

    #[test]
    fn parse_wp_json_non_json_surfaces_error() {
        // A genuine failure (no JSON at all) must still error, NOT silently
        // return an empty list — otherwise the defender's "all clear" lies.
        let err = parse_wp_json::<Vec<RawPluginRow>>(
            "Error: This does not seem to be a WordPress installation.",
            "wp plugin list",
        )
        .unwrap_err();
        match err {
            AdapterError::Other(msg) => {
                assert!(
                    msg.contains("wp plugin list returned non-JSON"),
                    "msg: {msg}"
                );
                assert!(
                    msg.contains("does not seem to be"),
                    "preview missing: {msg}"
                );
            }
            other => panic!("expected AdapterError::Other, got {other:?}"),
        }
    }

    #[test]
    fn parse_wp_json_bracket_in_warning_is_not_mistaken_for_json() {
        // A warning line containing a stray '[' must not be taken as the JSON
        // start: the helper anchors on the first delimiter from which the
        // FULL value deserializes, skipping the decoy.
        let raw = format!("PHP Notice: array offset [0] on null in foo.php\n[{PLUGIN_ROW}]");
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name.as_deref(), Some("akismet"));
    }

    #[test]
    fn parse_wp_json_trailing_noise_after_array_still_parses() {
        // The second production shape: clean JSON at the front, PHP warnings
        // trailing it (shutdown-time noise, e.g. from an object cache). The
        // whole-blob from_str fails on the trailing text; the helper must
        // still recover the leading array.
        let raw = format!(
            "[{PLUGIN_ROW}]\nPHP Warning:  Undefined property: stdClass::$requires in \
             phar:///usr/local/bin/wp/vendor/wp-cli/extension-command/src/Plugin_Command.php on line 875"
        );
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name.as_deref(), Some("akismet"));
    }

    #[test]
    fn parse_wp_json_noise_on_both_sides_still_parses() {
        // Leading "[]" decoy AND trailing "{}" decoy around the real array —
        // longest-consumed must pick the real two-row payload.
        let raw = format!(
            "Warning: cache had [] entries\n[{PLUGIN_ROW},{PLUGIN_ROW}]\nDeprecated: foo {{}} bar"
        );
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn parse_wp_json_bare_empty_array_in_warning_is_not_the_payload() {
        // A warning containing a bare "[]" must NOT be mistaken for an empty
        // result — that would silently hide a site's real plugins. The real
        // array (the tail) is what must be returned.
        let raw = format!("Warning: found [] stale entries in cache\n[{PLUGIN_ROW}]");
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(
            rows.len(),
            1,
            "must return the real array, not the [] decoy"
        );
        assert_eq!(rows[0].name.as_deref(), Some("akismet"));
    }

    #[test]
    fn parse_wp_json_theme_row_also_tolerates_prefix() {
        // theme_list shares the helper via RawThemeRow.
        let raw = "Warning: noise\n[{\"name\":\"twentytwentyfour\",\"status\":\"active\",\"version\":\"1.2\"}]";
        let rows: Vec<RawThemeRow> = parse_wp_json(raw, "wp theme list").expect("should parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name.as_deref(), Some("twentytwentyfour"));
    }

    // The exact production payload (test.four.testovaciverze.cz): a real
    // `wp plugin list --format=json` whose stdout has the six `$requires`
    // warning pairs AND empty-version / must-use / dropin rows. We assert it
    // parses with the warnings on EITHER side, so neither shape can regress.
    const PROD_WARN: &str = "PHP Warning:  Undefined property: stdClass::$requires in phar:///usr/local/bin/wp/vendor/wp-cli/extension-command/src/Plugin_Command.php on line 875\nWarning: Undefined property: stdClass::$requires in phar:///usr/local/bin/wp/vendor/wp-cli/extension-command/src/Plugin_Command.php on line 875";
    // Verbatim shape from test.four.testovaciverze.cz: note `"update":false`
    // (a BOOL) on the must-use + drop-in rows — the type quirk that sank the
    // whole list and produced the misleading "returned non-JSON".
    const PROD_ARRAY: &str = r#"[{"name":"acfml","status":"active","update":"unavailable","version":"1.10.1","update_version":"2.2.4","auto_update":"off"},{"name":"advanced-custom-fields-pro","status":"active","update":"available","version":"5.11.4","update_version":"6.8.4","auto_update":"off"},{"name":"apartmany-plugin","status":"active","update":"none","version":"","update_version":"","auto_update":"off"},{"name":"wphosting-fail401login","status":"must-use","update":false,"version":"1.0","update_version":"","auto_update":"off"},{"name":"advanced-cache.php","status":"dropin","update":false,"version":"","update_version":"","auto_update":"off"}]"#;

    #[test]
    fn parse_wp_json_real_production_payload_leading_noise() {
        let raw = format!("{PROD_WARN}\n{PROD_ARRAY}");
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].name.as_deref(), Some("acfml"));
        assert_eq!(rows[4].name.as_deref(), Some("advanced-cache.php"));
    }

    #[test]
    fn parse_wp_json_real_production_payload_trailing_noise() {
        // The shape the panel actually captured: JSON first, warnings after.
        let raw = format!("{PROD_ARRAY}\n{PROD_WARN}");
        let rows: Vec<RawPluginRow> = parse_wp_json(&raw, "wp plugin list").expect("should parse");
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[1].name.as_deref(), Some("advanced-custom-fields-pro"));
    }

    #[test]
    fn raw_plugin_row_tolerates_bool_update_field() {
        // The ACTUAL production failure: must-use / drop-in plugins report
        // `"update": false` (a bool). A single bool where serde expected a
        // string used to fail the WHOLE array. Each scalar must now coerce.
        let json = r#"[
            {"name":"akismet","status":"active","update":"available","version":"5.3","update_version":"5.4","auto_update":"off"},
            {"name":"mu-x","status":"must-use","update":false,"version":"1.0","update_version":"","auto_update":"off"},
            {"name":"advanced-cache.php","status":"dropin","update":false,"version":"","update_version":"","auto_update":"off"}
        ]"#;
        let rows: Vec<RawPluginRow> =
            parse_wp_json(json, "wp plugin list").expect("bool update must parse");
        assert_eq!(rows.len(), 3);
        // The bool false becomes the string "false" → NOT "available".
        assert_eq!(rows[1].update.as_deref(), Some("false"));
        assert_eq!(rows[2].status.as_deref(), Some("dropin"));
        // A normal plugin's update string is untouched.
        assert_eq!(rows[0].update.as_deref(), Some("available"));
    }

    #[test]
    fn de_flexible_string_coerces_every_scalar() {
        #[derive(serde::Deserialize)]
        struct Row {
            #[serde(default, deserialize_with = "de_flexible_string")]
            v: Option<String>,
        }
        let got = |s: &str| serde_json::from_str::<Row>(s).unwrap().v;
        assert_eq!(got(r#"{"v":"hi"}"#), Some("hi".to_string()));
        assert_eq!(got(r#"{"v":false}"#), Some("false".to_string()));
        assert_eq!(got(r#"{"v":true}"#), Some("true".to_string()));
        assert_eq!(got(r#"{"v":42}"#), Some("42".to_string()));
        assert_eq!(got(r#"{"v":null}"#), None);
        assert_eq!(got(r#"{}"#), None); // missing key
    }
}

#[cfg(test)]
mod core_update_tests {
    use super::*;

    #[test]
    fn an_up_to_date_site_offers_nothing() {
        assert!(parse_core_updates("[]").is_empty());
    }

    /// wp-cli prints PHP notices to stdout before its JSON, and an
    /// unparseable answer must skip the update rather than invent one.
    #[test]
    fn noise_and_garbage_yield_no_update() {
        assert!(parse_core_updates("").is_empty());
        assert!(parse_core_updates("PHP Warning: something\n").is_empty());
        assert!(parse_core_updates("not json at all").is_empty());
    }

    #[test]
    fn a_minor_release_is_recognised_and_a_major_is_not() {
        let out = r#"[{"version":"6.5.5","update_type":"minor","package_url":"x"}]"#;
        let v = parse_core_updates(out);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].version, "6.5.5");
        assert!(v[0].is_minor());

        let major = parse_core_updates(r#"[{"version":"6.6","update_type":"major"}]"#);
        assert!(!major[0].is_minor(), "a major must never apply unattended");
    }

    /// A row with no version is not a release, however wp-cli got there.
    #[test]
    fn a_versionless_row_is_dropped() {
        assert!(parse_core_updates(r#"[{"update_type":"minor"}]"#).is_empty());
    }

    #[test]
    fn only_a_release_number_is_a_core_release() {
        for ok in ["6.7", "6.6.2", "10.0.11"] {
            assert!(is_core_release(ok), "{ok}");
        }
        for bad in [
            "",
            "6",
            "latest",
            "nightly",
            "6.7-RC1",
            "6..2",
            "6.6.2.1",
            "6.6.2 --allow-root",
            "--version=6.6",
            "https://wordpress.org/wordpress-6.6.zip",
        ] {
            assert!(!is_core_release(bad), "{bad:?}");
        }
    }
}

/// fchmod `path` if it is a regular file with exactly one link, never
/// following a symlink at the name.
fn chmod_sole_regular_file(path: &std::path::Path, mode: u32) -> Result<(), AdapterError> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    let f = crate::fs::open_path_no_follow(path)?;
    let md = f.metadata()?;
    if !md.is_file() || md.nlink() != 1 {
        return Err(AdapterError::Other(format!(
            "{} is not a single-link regular file",
            path.display()
        )));
    }
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    Ok(())
}
