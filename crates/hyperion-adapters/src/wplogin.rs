//! "Log in to WordPress": a link from the panel that signs its opener in to a
//! site's wp-admin once, without anybody knowing a WordPress password.
//!
//! # How it works
//!
//! The node draws 32 bytes from the OS, and writes a *ticket* — the SHA-256
//! of the token, the WordPress user id and an expiry one minute ahead — to
//! `<site dir>/tmp/hyperion-login.json`, mode 0600, owned by the site user.
//! The token itself goes back to the panel inside a URL on the site's own
//! address and is kept nowhere. The module below, part of the Hyperion
//! must-use plugin, answers that URL: it hashes what it was given, compares
//! in constant time, deletes the ticket, and only then sets the auth cookie.
//!
//! # Who can read what
//!
//! * The ticket is beside the docroot, not under it, so no web server will
//!   hand it out, and 0600 keeps every other account on the node out.
//! * The site's own PHP can read it — and learns a hash. It could also write
//!   a ticket of its own, which gains it nothing: code running as the site
//!   already is the site.
//! * The token is never on a command line and never logged here. It does
//!   pass through the site's access log, as any query string does, by which
//!   time it has been spent.
//!
//! # One use
//!
//! `unlink()` is the claim: of two requests carrying the same token only one
//! removes the file, and the other is refused. A wrong token leaves the
//! ticket alone, or anybody could cancel a login by guessing at the URL.

use std::path::{Path, PathBuf};

use crate::wpplugin::Module;
use crate::AdapterError;

/// Bumped whenever [`LOGIN_TEMPLATE`] changes in a way that matters.
pub const LOGIN_VERSION: u32 = 1;

/// `<site dir>/<this>/` — the site's private temp directory.
pub const TICKET_DIR: &str = "tmp";

/// `<site dir>/tmp/<this>`. The module derives the same path.
pub const TICKET_FILE: &str = "hyperion-login.json";

/// How long a link works for.
pub const TICKET_TTL_SECS: i64 = 60;

/// The query parameter the token travels in.
pub const URL_PARAM: &str = "hyperion_login";

/// The module. Static except for `{{VERSION}}`.
const LOGIN_TEMPLATE: &str = r#"<?php
/**
 * Hyperion one-time login — loaded by mu-plugins/hyperion.php.
 *
 * Signs somebody in from the hosting panel through a link that works once
 * and for one minute. Managed by Hyperion — edits are overwritten.
 * Version: {{VERSION}}
 */
if (!defined('ABSPATH')) { exit; }
if (defined('HYPERION_LOGIN_VERSION') || class_exists('Hyperion_Login', false)) { return; }

define('HYPERION_LOGIN_VERSION', {{VERSION}});

// Inside a condition for the same reason as the other modules: a top-level
// class is bound when the file is compiled, before the check above runs.
if (!class_exists('Hyperion_Login', false)) {
    class Hyperion_Login {
        const PARAM = 'hyperion_login';

        public static function boot() {
            // An ordinary request hooks nothing.
            if (!isset($_GET[self::PARAM])) { return; }
            // `init`: pluggable functions and the cookie constants exist by
            // now. Early, so nothing else has answered the request first.
            add_action('init', array(__CLASS__, 'handle'), -1000);
        }

        /** Where the node leaves the ticket: beside the docroot, not under it. */
        public static function ticket_file() {
            return dirname(dirname(WP_CONTENT_DIR)) . '/tmp/hyperion-login.json';
        }

        /**
         * Spend the ticket `$token` belongs to: the user id it names, or 0.
         *
         * A token that does not match leaves the ticket where it is. One that
         * does match removes it whatever happens next, and `unlink()` is the
         * claim: of two requests with the same token, one gets `true`.
         */
        public static function claim($token, $now = null) {
            if (!is_string($token) || !preg_match('~^[0-9a-f]{64}$~', $token)) { return 0; }
            $now = $now === null ? time() : (int) $now;
            $file = self::ticket_file();
            if (is_link($file) || !is_file($file)) { return 0; }
            $raw = @file_get_contents($file, false, null, 0, 1024);
            $t = is_string($raw) ? json_decode($raw, true) : null;
            if (!is_array($t) || !isset($t['h'], $t['u'], $t['e'])
                || !is_string($t['h']) || !is_int($t['u']) || !is_int($t['e'])) {
                return 0;
            }
            if (!hash_equals($t['h'], hash('sha256', $token))) { return 0; }
            if (!@unlink($file)) { return 0; }
            if ($t['e'] < $now || $t['u'] <= 0) { return 0; }
            return $t['u'];
        }

        /**
         * Sign the ticket's user in. `array('ok' => true, 'to' => url)`, or
         * `array('ok' => false)` — without a reason, on purpose.
         */
        public static function answer($token) {
            $no = array('ok' => false);
            $uid = self::claim($token);
            if ($uid <= 0) { return $no; }
            // The ticket is gone by now; the rest is about who it named.
            $user = get_userdata($uid);
            if (!is_object($user) || empty($user->ID)
                || !in_array('administrator', (array) $user->roles, true)) {
                return $no;
            }
            wp_set_auth_cookie((int) $user->ID, false);
            return array('ok' => true, 'to' => admin_url());
        }

        public static function handle() {
            $token = isset($_GET[self::PARAM]) ? $_GET[self::PARAM] : '';
            $r = self::answer($token);
            nocache_headers();
            header('Referrer-Policy: no-referrer');
            header('X-Robots-Tag: noindex, nofollow');
            if (!empty($r['ok'])) {
                // The address the browser ends on carries no token.
                wp_safe_redirect($r['to'], 302, 'Hyperion');
                exit;
            }
            status_header(403);
            header('Content-Type: text/plain; charset=utf-8');
            echo "This login link has expired. Ask for a new one from the hosting panel.\n";
            exit;
        }
    }
    Hyperion_Login::boot();
}
"#;

/// The module body with the version marker filled in.
pub fn render_module() -> String {
    LOGIN_TEMPLATE.replace("{{VERSION}}", &LOGIN_VERSION.to_string())
}

/// Is the module installed and current?
pub async fn is_installed(root_dir: &str) -> bool {
    crate::wpplugin::module_state(root_dir, Module::Login, &render_module()).await
        == crate::wpplugin::FileState::Current
}

/// Is any copy of the module on disk, current or not?
pub async fn is_present(root_dir: &str) -> bool {
    crate::wpplugin::module_contents(root_dir, Module::Login)
        .await
        .is_some()
}

/// Write (or rewrite) the module, and the loader that includes it. `Ok(false)`
/// when the site is not WordPress.
pub async fn install(root_dir: &str, system_user: &str) -> Result<bool, AdapterError> {
    crate::wpplugin::install_module(root_dir, system_user, Module::Login, &render_module()).await
}

/// Remove it — best-effort.
pub async fn remove(root_dir: &str) {
    crate::wpplugin::remove_module(root_dir, Module::Login).await
}

/// What the node stores for one link. Holds no secret: the token is not
/// recoverable from its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    /// Lower-case hex SHA-256 of the token.
    pub token_sha256: String,
    /// The WordPress user the link signs in.
    pub user_id: u64,
    /// Unix seconds after which the link is refused.
    pub expires_at: i64,
}

impl Ticket {
    /// The file's content. Short keys, integers as integers: the module
    /// checks the types before it trusts any of it.
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "h": self.token_sha256,
            "u": self.user_id,
            "e": self.expires_at,
        })
        .to_string()
    }
}

/// Lower-case hex SHA-256 of `token`, as the ticket stores it.
pub fn token_hash(token: &str) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(token.as_bytes()))
}

/// A fresh token (256 bits from the OS, as 64 hex digits) and the ticket for
/// it. The token is the caller's to hand over once; nothing here keeps it.
pub fn new_ticket(user_id: u64, now: i64) -> (String, Ticket) {
    use rand::RngCore as _;
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = hex::encode(raw);
    let ticket = Ticket {
        token_sha256: token_hash(&token),
        user_id,
        expires_at: now + TICKET_TTL_SECS,
    };
    (token, ticket)
}

/// The address that spends `token` on the site at `domain`.
///
/// `admin-ajax.php` because it is the one address of a WordPress site that
/// always reaches PHP: no page cache stores it, and the vhost's wp-admin
/// address lock leaves it open. The module acts before WordPress looks at
/// what the request was for.
pub fn login_url(https: bool, domain: &str, token: &str) -> String {
    format!(
        "{}://{domain}/wp-admin/admin-ajax.php?action={URL_PARAM}&{URL_PARAM}={token}",
        if https { "https" } else { "http" }
    )
}

/// `<site dir>/tmp/hyperion-login.json` — the LOGICAL path, for tests and
/// messages. Never open this as root; [`store`] resolves it.
pub fn ticket_path(root_dir: &str) -> PathBuf {
    Path::new(root_dir)
        .parent()
        .unwrap_or(Path::new(root_dir))
        .join(TICKET_DIR)
        .join(TICKET_FILE)
}

/// The site's real `tmp` directory, refusing a symlink on the way.
async fn ticket_dir(root_dir: &str) -> Result<PathBuf, AdapterError> {
    let site_dir = Path::new(root_dir)
        .parent()
        .ok_or_else(|| AdapterError::Other("document root has no parent".into()))?;
    let dir = crate::files::resolve_inside_jail(site_dir, TICKET_DIR).await?;
    match tokio::fs::symlink_metadata(&dir).await {
        Ok(md) if md.file_type().is_dir() => Ok(dir),
        // Not created here: a root-made directory in the site would be one
        // the site's PHP cannot delete the ticket from.
        _ => Err(AdapterError::Other(
            "the website has no tmp directory beside its document root".into(),
        )),
    }
}

/// Put `ticket` where the site's module reads it, replacing any earlier one:
/// one link per site is outstanding at a time.
///
/// Mode 0600 from creation, handed to `owner` (the site user's uid and gid)
/// through the open descriptor before the file gets its name — so it is never
/// readable by another account, and a link planted on the name is replaced,
/// not written through. `None` leaves it owned by whoever runs this (tests,
/// and a development machine where that IS the site user).
pub async fn store(
    root_dir: &str,
    owner: Option<(u32, u32)>,
    ticket: &Ticket,
) -> Result<(), AdapterError> {
    let path = ticket_dir(root_dir).await?.join(TICKET_FILE);
    let body = ticket.to_json();
    match owner {
        Some((uid, gid)) => {
            crate::fs::atomic_write_owned(&path, body.as_bytes(), 0o600, uid, gid).await
        }
        None => crate::fs::atomic_write(&path, body.as_bytes(), 0o600).await,
    }
}

/// Drop a ticket that will not be used. Best-effort.
pub async fn clear(root_dir: &str) {
    if let Ok(dir) = ticket_dir(root_dir).await {
        let _ = tokio::fs::remove_file(dir.join(TICKET_FILE)).await;
    }
}

/// Is the Hyperion plugin on this site at all? A regular `hyperion.php` in
/// `mu-plugins`, whatever its version: [`install`] brings it up to date.
pub async fn plugin_present(root_dir: &str) -> bool {
    let rel = format!("wp-content/mu-plugins/{}", crate::wpplugin::LOADER_FILE);
    let Ok(path) = crate::files::resolve_inside_jail(Path::new(root_dir), &rel).await else {
        return false;
    };
    matches!(tokio::fs::symlink_metadata(&path).await, Ok(md) if md.file_type().is_file())
}

/// One row of `wp user list --format=json`. The id is a number in some
/// wp-cli versions and a string in others.
#[derive(serde::Deserialize)]
struct RawUserRow {
    #[serde(rename = "ID", default)]
    id: serde_json::Value,
    #[serde(default)]
    user_login: serde_json::Value,
}

/// The administrators in `wp user list` output, lowest id first. Rows without
/// a usable id or login are dropped.
pub fn parse_admins(raw: &str) -> Result<Vec<hyperion_types::wplogin::WpAdmin>, AdapterError> {
    let rows: Vec<RawUserRow> = crate::wpcli::parse_wp_json(raw, "wp user list")?;
    let mut out: Vec<hyperion_types::wplogin::WpAdmin> = rows
        .into_iter()
        .filter_map(|r| {
            let id = match &r.id {
                serde_json::Value::Number(n) => n.as_u64(),
                serde_json::Value::String(s) => s.trim().parse().ok(),
                _ => None,
            }?;
            let login = r.user_login.as_str()?.to_string();
            (id > 0 && !login.is_empty()).then_some(hyperion_types::wplogin::WpAdmin { id, login })
        })
        .collect();
    out.sort_by_key(|a| a.id);
    out.dedup_by_key(|a| a.id);
    Ok(out)
}

/// The site's WordPress administrators, lowest id first. Runs wp-cli as the
/// site user.
pub async fn admin_users(
    user: &str,
    htdocs: &str,
) -> Result<Vec<hyperion_types::wplogin::WpAdmin>, AdapterError> {
    let raw = crate::wpcli::run(
        user,
        htdocs,
        &[
            "user",
            "list",
            "--role=administrator",
            "--fields=ID,user_login",
            "--orderby=ID",
            "--order=ASC",
            "--format=json",
        ],
    )
    .await?;
    parse_admins(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn site() -> (tempfile::TempDir, String) {
        let site = tempfile::tempdir().expect("tmp");
        std::fs::create_dir_all(site.path().join("htdocs/wp-content")).expect("docroot");
        std::fs::create_dir_all(site.path().join("tmp")).expect("tmp");
        let root = site.path().join("htdocs").to_string_lossy().to_string();
        (site, root)
    }

    #[test]
    fn render_fills_the_version_marker() {
        let php = render_module();
        assert!(!php.contains("{{"), "template token left unfilled");
        assert!(php.contains("class Hyperion_Login"));
        assert!(php.contains(&format!("HYPERION_LOGIN_VERSION', {LOGIN_VERSION}")));
        // The module and the node agree on where the ticket is and what the
        // parameter is called.
        assert!(php.contains(&format!("/{TICKET_DIR}/{TICKET_FILE}")));
        assert!(php.contains(&format!("const PARAM = '{URL_PARAM}'")));
    }

    #[test]
    fn the_module_spends_the_ticket_before_it_signs_anybody_in() {
        let php = render_module();
        let unlink = php.find("@unlink($file)").expect("unlink");
        let cookie = php.find("wp_set_auth_cookie(").expect("cookie");
        let compare = php.find("hash_equals(").expect("compare");
        assert!(compare < unlink && unlink < cookie);
        // No reason is ever given.
        assert_eq!(php.matches("status_header(403)").count(), 1);
    }

    #[test]
    fn a_token_is_256_bits_and_the_ticket_holds_only_its_hash() {
        let (token, ticket) = new_ticket(7, 1_000);
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(ticket.token_sha256, token_hash(&token));
        assert_eq!(ticket.user_id, 7);
        assert_eq!(ticket.expires_at, 1_000 + TICKET_TTL_SECS);
        assert_eq!(TICKET_TTL_SECS, 60);
        let json = ticket.to_json();
        assert!(!json.contains(&token), "the token itself was stored");
        assert!(!format!("{ticket:?}").contains(&token));
        let (other, _) = new_ticket(7, 1_000);
        assert_ne!(token, other);
    }

    #[test]
    fn the_link_is_on_the_sites_own_address() {
        let url = login_url(true, "example.com", "ab12");
        assert_eq!(
            url,
            "https://example.com/wp-admin/admin-ajax.php?action=hyperion_login&hyperion_login=ab12"
        );
        assert!(login_url(false, "example.com", "ab12").starts_with("http://example.com/"));
    }

    #[tokio::test]
    async fn the_ticket_is_private_and_replaces_the_one_before() {
        let (site, root) = site();
        let (_, first) = new_ticket(1, 100);
        store(&root, None, &first).await.expect("store");
        let path = site.path().join("tmp").join(TICKET_FILE);
        assert_eq!(path, ticket_path(&root));
        let mode = std::fs::metadata(&path).expect("md").permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600, "{mode:o}");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            first.to_json()
        );

        let (_, second) = new_ticket(2, 200);
        store(&root, None, &second).await.expect("store again");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(v["h"], second.token_sha256);
        assert_eq!(v["u"], 2);
        assert_eq!(v["e"], 200 + TICKET_TTL_SECS);
        // Nothing but the ticket is left behind.
        let names: Vec<_> = std::fs::read_dir(site.path().join("tmp"))
            .expect("ls")
            .map(|e| e.expect("e").file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");

        clear(&root).await;
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn a_link_planted_on_the_ticket_is_replaced_not_written_through() {
        let (site, root) = site();
        let outside = tempfile::tempdir().expect("tmp2");
        let victim = outside.path().join("victim.conf");
        std::fs::write(&victim, "original").expect("victim");
        let path = site.path().join("tmp").join(TICKET_FILE);
        std::os::unix::fs::symlink(&victim, &path).expect("symlink");

        let (_, t) = new_ticket(1, 100);
        store(&root, None, &t).await.expect("store");
        assert_eq!(std::fs::read_to_string(&victim).expect("v"), "original");
        assert!(std::fs::symlink_metadata(&path)
            .expect("md")
            .file_type()
            .is_file());
    }

    #[tokio::test]
    async fn a_symlinked_or_missing_tmp_directory_is_refused() {
        let (site, root) = site();
        let outside = tempfile::tempdir().expect("tmp2");
        std::fs::remove_dir(site.path().join("tmp")).expect("rm");
        let (_, t) = new_ticket(1, 100);
        let err = store(&root, None, &t).await.expect_err("no tmp");
        assert!(err.to_string().contains("tmp directory"), "{err}");
        assert!(
            !site.path().join("tmp").exists(),
            "created as a side effect"
        );

        std::os::unix::fs::symlink(outside.path(), site.path().join("tmp")).expect("symlink");
        store(&root, None, &t).await.expect_err("symlinked tmp");
        assert!(!outside.path().join(TICKET_FILE).exists());
    }

    #[tokio::test]
    async fn the_plugin_counts_as_present_only_as_a_real_file() {
        let (site, root) = site();
        assert!(!plugin_present(&root).await);
        let mu = site.path().join("htdocs/wp-content/mu-plugins");
        std::fs::create_dir_all(&mu).expect("mu");
        std::os::unix::fs::symlink("/etc/hosts", mu.join("hyperion.php")).expect("symlink");
        assert!(!plugin_present(&root).await);
        std::fs::remove_file(mu.join("hyperion.php")).expect("rm");
        std::fs::write(mu.join("hyperion.php"), "<?php // older loader").expect("w");
        assert!(plugin_present(&root).await);
    }

    #[tokio::test]
    async fn install_detect_remove_round_trip() {
        let (_site, root) = site();
        assert!(!is_present(&root).await);
        assert!(install(&root, "").await.expect("install"));
        assert!(is_installed(&root).await && is_present(&root).await);
        assert!(plugin_present(&root).await, "the loader comes with it");
        remove(&root).await;
        assert!(!is_installed(&root).await && !is_present(&root).await);
    }

    #[test]
    fn administrators_are_read_from_either_shape_of_wp_cli_output() {
        let got = parse_admins(
            r#"[{"ID":12,"user_login":"zoe"},{"ID":"3","user_login":"alice"},{"ID":0,"user_login":"x"},{"ID":4}]"#,
        )
        .expect("parse");
        assert_eq!(
            got.iter()
                .map(|a| (a.id, a.login.as_str()))
                .collect::<Vec<_>>(),
            vec![(3, "alice"), (12, "zoe")]
        );
        // A PHP warning ahead of the JSON does not hide the list.
        let noisy = "Warning: Undefined property in /x.php on line 3\n[{\"ID\":1,\"user_login\":\"admin\"}]";
        assert_eq!(parse_admins(noisy).expect("noisy").len(), 1);
        assert!(parse_admins("[]").expect("empty").is_empty());
        assert!(parse_admins("Error: database").is_err());
    }
}
