//! `hostings`, `hosting_aliases` tables.

use crate::db::StateError;
use hyperion_types::{HostingId, HostingState, HostingSummary, PhpVersion};
use sqlx::SqlitePool;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostingRow {
    pub id: HostingId,
    pub domain: String,
    pub state: HostingState,
    pub system_user_id: i64,
    pub php_version: Option<PhpVersion>,
    pub root_dir: String,
    pub created_at: i64,
    pub updated_at: i64,
    /// Per-hosting ACME contact email. `None` means "fall back to
    /// agent-wide [acme] contact_email from agent.toml" — the same
    /// value that issue_real_cert defaults to when this is missing.
    pub acme_contact_email: Option<String>,
    /// "php" | "static" | "reverse_proxy" | "redirect". Defaults to
    /// "php" for pre-migration-014 rows.
    pub kind: String,
    /// Upstream URL for kind=reverse_proxy. None for other kinds.
    pub proxy_upstream_url: Option<String>,
    /// Stable identifier of the node this hosting was provisioned on.
    /// Read from `HYPERION_NODE_ID` env or `/etc/hostname` at create
    /// time (see `HostingService::current_node_id`). `None` for rows
    /// that pre-date migration 016 and haven't been backfilled yet.
    pub node_id: Option<String>,
    /// Migration 020 — operator-controlled vhost knobs. Default
    /// values match the pre-020 vhost rendering exactly.
    pub vhost_options: hyperion_types::VhostOptions,
    /// Migration 021 — WordPress + Redis app-layer toggles. Default
    /// values match a fresh non-WP hosting.
    pub wp_extras: hyperion_types::WpExtras,
    /// Migration 026 — when the row is `state = 'trashed'`, the
    /// unix-epoch second when delete was issued. `None` for any
    /// non-trashed row.
    pub trashed_at: Option<i64>,
}

pub async fn insert(
    pool: &SqlitePool,
    id: &HostingId,
    domain: &str,
    system_user_id: i64,
    php_version: Option<PhpVersion>,
    root_dir: &str,
    now: i64,
    node_id: Option<&str>,
) -> Result<(), StateError> {
    sqlx::query(
        r#"INSERT INTO hostings
           (id, domain, state, system_user_id, php_version, root_dir, created_at, updated_at, node_id)
           VALUES (?, ?, 'provisioning', ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(id.as_str())
    .bind(domain)
    .bind(system_user_id)
    .bind(php_version.map(|v| v.as_str()))
    .bind(root_dir)
    .bind(now)
    .bind(now)
    .bind(node_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Hostings that need PHP served through `system_user`'s pool on `version`,
/// by domain: id and domain of every one not offline or on its way out. A
/// pool is per user and version, so this is what decides whether it can go
/// and what it must allow.
pub async fn live_on_php_pool(
    pool: &SqlitePool,
    system_user: &str,
    version: PhpVersion,
) -> Result<Vec<(HostingId, String)>, StateError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT h.id, h.domain \
         FROM hostings h JOIN system_users u ON u.id = h.system_user_id \
         WHERE u.name = ? AND h.php_version = ? \
           AND h.state NOT IN ('suspended', 'trashed', 'deleting') \
         ORDER BY h.domain",
    )
    .bind(system_user)
    .bind(version.as_str())
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, domain)| (HostingId(id), domain))
        .collect())
}

/// Whether any hosting on `system_user` is online, whatever it runs. Its
/// processes are then that site's, however offline the others are.
pub async fn system_user_has_live_site(
    pool: &SqlitePool,
    system_user: &str,
) -> Result<bool, StateError> {
    let (live,): (i64,) = sqlx::query_as(
        "SELECT count(*) \
         FROM hostings h JOIN system_users u ON u.id = h.system_user_id \
         WHERE u.name = ? AND h.state NOT IN ('suspended', 'trashed', 'deleting')",
    )
    .bind(system_user)
    .fetch_one(pool)
    .await?;
    Ok(live > 0)
}

pub async fn insert_alias(
    pool: &SqlitePool,
    hosting_id: &HostingId,
    alias: &str,
) -> Result<(), StateError> {
    sqlx::query("INSERT INTO hosting_aliases (hosting_id, alias_domain) VALUES (?, ?)")
        .bind(hosting_id.as_str())
        .bind(alias)
        .execute(pool)
        .await?;
    Ok(())
}

/// The hosting that holds `alias`, as `(hosting id, primary domain)`. The
/// alias table is UNIQUE across hostings, so there is at most one.
pub async fn alias_owner(
    pool: &SqlitePool,
    alias: &str,
) -> Result<Option<(String, String)>, StateError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT h.id, h.domain FROM hosting_aliases a
         JOIN hostings h ON h.id = a.hosting_id
         WHERE a.alias_domain = ?",
    )
    .bind(alias)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Replace the full alias set for a hosting atomically (delete all, then
/// insert the new list). Used by HostingSetAliases. The UNIQUE constraint on
/// alias_domain still applies — a duplicate surfaces as an error and the
/// transaction rolls back, leaving the old aliases intact.
pub async fn replace_aliases(
    pool: &SqlitePool,
    hosting_id: &HostingId,
    new_aliases: &[String],
) -> Result<(), StateError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM hosting_aliases WHERE hosting_id = ?")
        .bind(hosting_id.as_str())
        .execute(&mut *tx)
        .await?;
    for alias in new_aliases {
        sqlx::query("INSERT INTO hosting_aliases (hosting_id, alias_domain) VALUES (?, ?)")
            .bind(hosting_id.as_str())
            .bind(alias)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn aliases(pool: &SqlitePool, hosting_id: &HostingId) -> Result<Vec<String>, StateError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT alias_domain FROM hosting_aliases WHERE hosting_id = ? ORDER BY alias_domain",
    )
    .bind(hosting_id.as_str())
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(s,)| s).collect())
}

/// Every hosting's real system user: `hosting id → (name, uid)`. A name derived
/// from the domain is only a guess, and an imported or renamed site defeats it.
pub async fn system_users_by_hosting(
    pool: &SqlitePool,
) -> Result<std::collections::HashMap<String, (String, i64)>, StateError> {
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT h.id, u.name, u.uid FROM hostings h
         JOIN system_users u ON u.id = h.system_user_id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, uid)| (id, (name, uid)))
        .collect())
}

/// Active hostings with the OWASP Core Rule Set on — whether this node
/// needs the rule set loaded at all (it costs memory in every nginx
/// process). Trashed hostings never count.
pub async fn count_crs_on(pool: &SqlitePool) -> Result<i64, StateError> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM hostings \
         WHERE crs_mode IN ('detect', 'block') AND state = 'active' AND trashed_at IS NULL",
    )
    .fetch_one(pool)
    .await?;
    Ok(n)
}

pub async fn set_state(
    pool: &SqlitePool,
    id: &HostingId,
    state: HostingState,
    now: i64,
) -> Result<(), StateError> {
    sqlx::query("UPDATE hostings SET state = ?, updated_at = ? WHERE id = ?")
        .bind(state.as_str())
        .bind(now)
        .bind(id.as_str())
        .execute(pool)
        .await?;
    Ok(())
}

/// Set state = Trashed + stamp trashed_at = now. The scheduler
/// reads `trashed_at` to decide when to GC; the UI uses it for
/// the "X days remaining" badge on /trash.
pub async fn mark_trashed(pool: &SqlitePool, id: &HostingId, now: i64) -> Result<(), StateError> {
    sqlx::query(
        "UPDATE hostings SET state = 'trashed', trashed_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(now)
    .bind(id.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

/// Restore a trashed hosting back to Active (clears trashed_at).
pub async fn unmark_trashed(pool: &SqlitePool, id: &HostingId, now: i64) -> Result<(), StateError> {
    sqlx::query(
        "UPDATE hostings SET state = 'active', trashed_at = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(id.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

/// Trashed rows whose retention window has expired (now -
/// trashed_at >= retention_secs). Caller passes the resolved
/// retention seconds — the state crate doesn't know about
/// the cluster config.
pub async fn list_trashed_expired(
    pool: &SqlitePool,
    now: i64,
    retention_secs: i64,
) -> Result<Vec<HostingRow>, StateError> {
    let cutoff = now - retention_secs;
    let ids: Vec<(String,)> = sqlx::query_as(
        "SELECT id FROM hostings WHERE state = 'trashed' AND trashed_at <= ? \
         ORDER BY trashed_at",
    )
    .bind(cutoff)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(ids.len());
    for (id,) in ids {
        if let Some(row) = get_by_id(pool, &HostingId(id)).await? {
            out.push(row);
        }
    }
    Ok(out)
}

/// Every secondary name of every live hosting on this node — aliases, the
/// Linux user, database names and users, FTP logins — as
/// `(hosting_id, kind, value)`. Backs the ⌘K search; trashed sites are left
/// out, the same as the hosting list leaves them out.
pub async fn search_terms(
    pool: &SqlitePool,
) -> Result<Vec<hyperion_types::HostingSearchTerm>, StateError> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT h.id, 'alias', a.alias_domain FROM hosting_aliases a \
           JOIN hostings h ON h.id = a.hosting_id WHERE h.state != 'trashed' \
         UNION ALL \
         SELECT h.id, 'system_user', s.name FROM hostings h \
           JOIN system_users s ON s.id = h.system_user_id WHERE h.state != 'trashed' \
         UNION ALL \
         SELECT h.id, 'database', d.db_name FROM databases d \
           JOIN hostings h ON h.id = d.hosting_id WHERE h.state != 'trashed' \
         UNION ALL \
         SELECT h.id, 'db_user', d.db_user FROM databases d \
           JOIN hostings h ON h.id = d.hosting_id WHERE h.state != 'trashed' \
         UNION ALL \
         SELECT h.id, 'ftp', f.login FROM ftp_accounts f \
           JOIN hostings h ON h.id = f.hosting_id WHERE h.state != 'trashed'",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(hosting_id, kind, value)| hyperion_types::HostingSearchTerm {
                hosting_id,
                kind,
                value,
            },
        )
        .collect())
}

/// Every domain a hosting on this node answers to: primary names and aliases,
/// trashed sites included.
pub async fn all_domains(pool: &SqlitePool) -> Result<Vec<String>, StateError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT domain FROM hostings UNION SELECT alias_domain FROM hosting_aliases",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(d,)| d).collect())
}

/// `(id, domain, php_version, trashed)` for every site with a PHP version,
/// trashed ones included — a trashed site still needs its branch to come
/// back. Read raw, without the allow-list parse: a row on a branch the panel
/// no longer offers must still show up, not fail the whole list.
pub async fn list_php_sites(
    pool: &SqlitePool,
) -> Result<Vec<(String, String, String, bool)>, StateError> {
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, domain, php_version, state FROM hostings \
          WHERE php_version IS NOT NULL AND php_version != '' ORDER BY domain",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, domain, php, state)| (id, domain, php, state == "trashed"))
        .collect())
}

/// How many distinct system users have an active PHP site. Sites of one user
/// share a pool, so each user counts once; static, proxy, redirect, suspended
/// and trashed sites cost no PHP process.
pub async fn count_active_php_users(pool: &SqlitePool) -> Result<i64, StateError> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT system_user_id) FROM hostings \
          WHERE kind = 'php' AND state = 'active' \
            AND php_version IS NOT NULL AND php_version != ''",
    )
    .fetch_one(pool)
    .await?;
    Ok(n)
}

/// All currently-trashed hostings (any age). Used by the
/// /trash page UI.
pub async fn list_trashed(pool: &SqlitePool) -> Result<Vec<HostingRow>, StateError> {
    let ids: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM hostings WHERE state = 'trashed' ORDER BY trashed_at DESC")
            .fetch_all(pool)
            .await?;
    let mut out = Vec::with_capacity(ids.len());
    for (id,) in ids {
        if let Some(row) = get_by_id(pool, &HostingId(id)).await? {
            out.push(row);
        }
    }
    Ok(out)
}

/// Read just the trashed_at timestamp (NULL for not-trashed).
/// Used by the service layer to compute "days remaining".
pub async fn get_trashed_at(pool: &SqlitePool, id: &HostingId) -> Result<Option<i64>, StateError> {
    let row: Option<(Option<i64>,)> =
        sqlx::query_as("SELECT trashed_at FROM hostings WHERE id = ?")
            .bind(id.as_str())
            .fetch_optional(pool)
            .await?;
    Ok(row.and_then(|(t,)| t))
}

pub async fn delete(pool: &SqlitePool, id: &HostingId) -> Result<(), StateError> {
    sqlx::query("DELETE FROM hostings WHERE id = ?")
        .bind(id.as_str())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn get_by_id(
    pool: &SqlitePool,
    id: &HostingId,
) -> Result<Option<HostingRow>, StateError> {
    fetch_one(
        pool,
        "WHERE id = ?",
        sqlx::query_as::<_, RawHostingHead>(QUERY_BASE).bind(id.as_str()),
    )
    .await
}

pub async fn get_by_domain(
    pool: &SqlitePool,
    domain: &str,
) -> Result<Option<HostingRow>, StateError> {
    fetch_one(
        pool,
        "WHERE domain = ?",
        sqlx::query_as::<_, RawHostingHead>(QUERY_DOMAIN).bind(domain),
    )
    .await
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<HostingSummary>, StateError> {
    // One SELECT feeds the whole hostings list: the row itself plus the
    // per-site facts the list shows (type, WP version, cert expiry, disk,
    // last backup). Each fact is a correlated subquery on an indexed key
    // (certificates.domain UNIQUE, hosting_usage PK, backup_runs
    // (hosting_id, state)), so the cost stays one lookup per row.
    //
    // Disk: traffic-only backfills insert hours with disk_used_bytes = 0
    // (see limits::upsert_usage_traffic), so the newest hour with a REAL
    // disk reading wins, not merely the newest hour.
    // Backup: the newest FINISHED run — a running one has no outcome yet.
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        Option<String>,
        i64,
        Option<String>,
        i64,
        String,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<i64>,
        Option<i64>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT h.id, h.domain, h.state, h.php_version, h.created_at, h.node_id, \
                h.maintenance_mode, \
                CASE WHEN h.kind = 'static' AND TRIM(h.redirect_url) <> '' \
                     THEN 'redirect' ELSE h.kind END, \
                (SELECT w.wp_version FROM wp_installs w WHERE w.hosting_id = h.id), \
                (SELECT c.not_after FROM certificates c WHERE c.domain = h.domain), \
                (SELECT c.issuer FROM certificates c WHERE c.domain = h.domain), \
                (SELECT u.disk_used_bytes FROM hosting_usage u \
                  WHERE u.hosting_id = h.id AND u.disk_used_bytes > 0 \
                  ORDER BY u.period DESC LIMIT 1), \
                (SELECT COALESCE(b.finished_at, b.started_at) FROM backup_runs b \
                  WHERE b.hosting_id = h.id AND b.state IN ('ok','failed') \
                  ORDER BY b.started_at DESC LIMIT 1), \
                (SELECT b.state FROM backup_runs b \
                  WHERE b.hosting_id = h.id AND b.state IN ('ok','failed') \
                  ORDER BY b.started_at DESC LIMIT 1) \
             FROM hostings h \
             WHERE h.state != 'trashed' \
             ORDER BY h.domain",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (
        id,
        domain,
        state,
        php_version,
        created_at,
        node_id,
        maintenance_mode,
        kind,
        wp_version,
        cert_not_after,
        cert_issuer,
        disk_bytes,
        last_backup_at,
        last_backup_state,
    ) in rows
    {
        out.push(HostingSummary {
            id: HostingId(id),
            domain,
            state: HostingState::from_str(&state).map_err(StateError::InvalidState)?,
            php_version: match php_version {
                Some(v) => Some(PhpVersion::from_str(&v).map_err(StateError::InvalidState)?),
                None => None,
            },
            created_at,
            node_id,
            maintenance_mode: maintenance_mode != 0,
            kind: Some(kind),
            wp_version,
            cert_not_after,
            cert_issuer,
            disk_bytes,
            last_backup_at,
            last_backup_ok: last_backup_state.map(|s| s == "ok"),
        });
    }
    Ok(out)
}

// --- internals ---

// Split the SELECT into two halves to stay under sqlx's
// 16-column FromRow tuple limit. Halve 1 = the "classic"
// hosting columns. Halve 2 = the vhost knobs from migration 020.
//
// We do TWO sequential queries keyed by the same id/domain — the
// second is a cheap UNIQUE-keyed lookup, so the latency hit is
// marginal vs. one big JOIN-shaped query.
type RawHostingHead = (
    String,         // id
    String,         // domain
    String,         // state
    i64,            // system_user_id
    Option<String>, // php_version
    String,         // root_dir
    i64,            // created_at
    i64,            // updated_at
    Option<String>, // acme_contact_email
    String,         // kind
    Option<String>, // proxy_upstream_url
    Option<String>, // node_id
    Option<i64>,    // trashed_at (NULL when not trashed)
);
/// The vhost-option columns.
///
/// A named `FromRow` struct rather than a tuple: sqlx only implements
/// `FromRow` for tuples up to a fixed arity, and this row has outgrown it.
/// It also stops a column being silently read into the wrong field the next
/// time one is added in the middle — with a tuple, position is the only
/// thing binding a value to its meaning.
#[derive(sqlx::FromRow)]
struct RawHostingVhost {
    basic_auth_enabled: i64,
    basic_auth_user: String,
    basic_auth_hash: String,
    force_https: i64,
    hsts_max_age: i64,
    custom_nginx_snippet: String,
    maintenance_mode: i64,
    fastcgi_cache_enabled: i64,
    fastcgi_cache_ttl: i64,
    redirect_url: String,
    redirect_code: i64,
    redirect_preserve_path: i64,
    waf_enabled: i64,
    signup_limit_enabled: i64,
    php_rate_limit_enabled: i64,
    wp_admin_allowlist: String,
    blocked_bots: String,
    blocked_countries: String,
    canonical_host: String,
    waf_level: String,
    waf_overrides: String,
    noindex: i64,
    crs_mode: String,
    crs_paranoia: i64,
    crs_threshold: i64,
    crs_wordpress: i64,
    crs_exclusions: String,
}

const QUERY_BASE: &str =
    "SELECT id, domain, state, system_user_id, php_version, root_dir, created_at, updated_at, \
            acme_contact_email, kind, proxy_upstream_url, node_id, trashed_at \
     FROM hostings WHERE id = ?";
const QUERY_DOMAIN: &str =
    "SELECT id, domain, state, system_user_id, php_version, root_dir, created_at, updated_at, \
            acme_contact_email, kind, proxy_upstream_url, node_id, trashed_at \
     FROM hostings WHERE domain = ?";
const QUERY_VHOST_BY_ID: &str =
    "SELECT basic_auth_enabled, basic_auth_user, basic_auth_hash, force_https, hsts_max_age, \
            custom_nginx_snippet, maintenance_mode, fastcgi_cache_enabled, fastcgi_cache_ttl, \
            redirect_url, redirect_code, redirect_preserve_path, waf_enabled, signup_limit_enabled, php_rate_limit_enabled, wp_admin_allowlist, \
             blocked_bots,
            blocked_countries, blocked_countries, \
            canonical_host, waf_level, waf_overrides, noindex, \
            crs_mode, crs_paranoia, crs_threshold, crs_wordpress, crs_exclusions \
     FROM hostings WHERE id = ?";

// Third row tuple for the WP/Redis extras (migration 021). Same PK
// lookup as the vhost half — single index hit per detail load.
type RawHostingWp = (
    i64,         // wp_debug_enabled
    i64,         // wp_debug_log
    i64,         // wp_debug_display
    i64,         // wp_debug_log_size_bytes
    i64,         // redis_enabled
    Option<i64>, // redis_db_number
    i64,         // redis_password_set
);

const QUERY_WP_BY_ID: &str =
    "SELECT wp_debug_enabled, wp_debug_log, wp_debug_display, wp_debug_log_size_bytes, \
            redis_enabled, redis_db_number, redis_password_set \
     FROM hostings WHERE id = ?";

async fn fetch_one<'a>(
    pool: &'a SqlitePool,
    _why: &'static str,
    q: sqlx::query::QueryAs<'a, sqlx::Sqlite, RawHostingHead, sqlx::sqlite::SqliteArguments<'a>>,
) -> Result<Option<HostingRow>, StateError> {
    let row = q.fetch_optional(pool).await?;
    let Some((
        id,
        domain,
        state,
        system_user_id,
        php_version,
        root_dir,
        created_at,
        updated_at,
        acme_contact_email,
        kind,
        proxy_upstream_url,
        node_id,
        trashed_at,
    )) = row
    else {
        return Ok(None);
    };
    // Second query for the vhost knob columns. We key on the same
    // id we just read so the lookup is a single PK hit.
    let vhost_row: Option<RawHostingVhost> = sqlx::query_as(QUERY_VHOST_BY_ID)
        .bind(&id)
        .fetch_optional(pool)
        .await?;
    let vhost_options = match vhost_row {
        Some(RawHostingVhost {
            basic_auth_enabled,
            basic_auth_user,
            basic_auth_hash,
            force_https,
            hsts_max_age,
            custom_nginx_snippet,
            maintenance_mode,
            fastcgi_cache_enabled,
            fastcgi_cache_ttl,
            redirect_url,
            redirect_code,
            redirect_preserve_path,
            waf_enabled,
            signup_limit_enabled,
            php_rate_limit_enabled,
            wp_admin_allowlist,
            blocked_bots,
            blocked_countries,
            canonical_host,
            waf_level,
            waf_overrides,
            noindex,
            crs_mode,
            crs_paranoia,
            crs_threshold,
            crs_wordpress,
            crs_exclusions,
        }) => hyperion_types::VhostOptions {
            basic_auth_enabled: basic_auth_enabled != 0,
            basic_auth_user,
            basic_auth_set: !basic_auth_hash.is_empty(),
            force_https: force_https != 0,
            hsts_max_age,
            custom_nginx_snippet,
            maintenance_mode: maintenance_mode != 0,
            fastcgi_cache_enabled: fastcgi_cache_enabled != 0,
            fastcgi_cache_ttl,
            redirect_url,
            redirect_code,
            redirect_preserve_path: redirect_preserve_path != 0,
            waf_enabled: waf_enabled != 0,
            signup_limit_enabled: signup_limit_enabled != 0,
            php_rate_limit_enabled: php_rate_limit_enabled != 0,
            wp_admin_allowlist,
            blocked_bots,
            blocked_countries,
            canonical_host,
            waf_level,
            waf_overrides,
            noindex: noindex != 0,
            crs_mode,
            crs_paranoia,
            crs_threshold,
            crs_wordpress: crs_wordpress != 0,
            crs_exclusions,
        },
        None => hyperion_types::VhostOptions::default(),
    };
    // Third lookup: WP/Redis extras (migration 021). Same PK hit.
    let wp_row: Option<RawHostingWp> = sqlx::query_as(QUERY_WP_BY_ID)
        .bind(&id)
        .fetch_optional(pool)
        .await?;
    let wp_extras = match wp_row {
        Some((
            wp_debug_enabled,
            wp_debug_log,
            wp_debug_display,
            wp_debug_log_size_bytes,
            redis_enabled,
            redis_db_number,
            redis_password_set,
        )) => hyperion_types::WpExtras {
            wp_debug_enabled: wp_debug_enabled != 0,
            wp_debug_log: wp_debug_log != 0,
            wp_debug_display: wp_debug_display != 0,
            wp_debug_log_size_bytes,
            redis_enabled: redis_enabled != 0,
            redis_db_number,
            redis_password_set: redis_password_set != 0,
        },
        None => hyperion_types::WpExtras::default(),
    };
    Ok(Some(HostingRow {
        id: HostingId(id),
        domain,
        state: HostingState::from_str(&state).map_err(StateError::InvalidState)?,
        system_user_id,
        php_version: match php_version {
            Some(v) => Some(PhpVersion::from_str(&v).map_err(StateError::InvalidState)?),
            None => None,
        },
        root_dir,
        created_at,
        updated_at,
        acme_contact_email,
        kind: logical_kind(&kind, &vhost_options.redirect_url),
        proxy_upstream_url,
        node_id,
        vhost_options,
        wp_extras,
        trashed_at,
    }))
}

/// Read the per-hosting basic-auth password hash (NOT exposed in
/// HostingRow.vhost_options — only the "is_set" bool is). Used by
/// the vhost render to write the .htpasswd file. Empty string when
/// basic auth isn't configured.
pub async fn get_basic_auth_hash(pool: &SqlitePool, id: &HostingId) -> Result<String, StateError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT basic_auth_hash FROM hostings WHERE id = ?")
            .bind(id.as_str())
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(s,)| s).unwrap_or_default())
}

/// Update the operator-controlled vhost knobs in one statement.
/// `basic_auth_hash` should be `None` when the operator left the
/// password field empty (preserves the existing stored hash) and
/// `Some(new_hash)` when a new value was provided. Empty new_hash
/// clears the credential.
#[allow(clippy::too_many_arguments)]
pub async fn set_vhost_options(
    pool: &SqlitePool,
    id: &HostingId,
    opts: &hyperion_types::VhostOptions,
    basic_auth_hash: Option<&str>,
    now: i64,
) -> Result<(), StateError> {
    let waf = opts.effective_waf_level();
    let crs = opts.crs_settings();
    // If hash is None, don't touch the column.
    if let Some(h) = basic_auth_hash {
        sqlx::query(
            "UPDATE hostings SET basic_auth_enabled=?, basic_auth_user=?, basic_auth_hash=?, \
                force_https=?, hsts_max_age=?, custom_nginx_snippet=?, \
                maintenance_mode=?, fastcgi_cache_enabled=?, fastcgi_cache_ttl=?, \
                redirect_url=?, redirect_code=?, redirect_preserve_path=?, \
                waf_enabled=?, signup_limit_enabled=?, php_rate_limit_enabled=?, wp_admin_allowlist=?, blocked_bots=?, blocked_countries=?, canonical_host=?, waf_level=?, waf_overrides=?, noindex=?, \
                crs_mode=?, crs_paranoia=?, crs_threshold=?, crs_wordpress=?, crs_exclusions=?, updated_at=? \
             WHERE id = ?",
        )
        .bind(opts.basic_auth_enabled as i64)
        .bind(&opts.basic_auth_user)
        .bind(h)
        .bind(opts.force_https as i64)
        .bind(opts.hsts_max_age)
        .bind(&opts.custom_nginx_snippet)
        .bind(opts.maintenance_mode as i64)
        .bind(opts.fastcgi_cache_enabled as i64)
        .bind(opts.fastcgi_cache_ttl)
        .bind(&opts.redirect_url)
        .bind(opts.redirect_code)
        .bind(opts.redirect_preserve_path as i64)
        .bind((waf != hyperion_types::waf::WafLevel::Off) as i64)
        // Immediately after waf_enabled in BOTH statements, matching the SQL
        // above. The trap this codebase has hit: a bind in the wrong position
        // shifts every later placeholder, so the statement still runs and
        // silently writes the wrong columns.
        .bind(opts.signup_limit_enabled as i64)
        .bind(opts.php_rate_limit_enabled as i64)
        .bind(&opts.wp_admin_allowlist)
        .bind(&opts.blocked_bots)
        .bind(&opts.blocked_countries)
        // POSITION MATTERS: canonical_host sits between wp_admin_allowlist
        // and updated_at in both UPDATE statements above — a bind out of
        // order here silently writes the wrong column (the sqlx
        // bind/placeholder trap this codebase has hit before).
        .bind(&opts.canonical_host)
        // waf_level / waf_overrides sit between canonical_host and
        // updated_at in both statements. The bool above is written from the
        // level, never independently, so the two cannot disagree on disk.
        .bind(waf.as_str())
        .bind(hyperion_types::waf::overrides_to_string(
            &hyperion_types::waf::parse_overrides(&opts.waf_overrides),
        ))
        // noindex is the last option column, right before updated_at.
        .bind(opts.noindex as i64)
        // The CRS columns sit between noindex and updated_at in both
        // statements, in this order. Written from the RESOLVED settings, so
        // the row never holds a value the vhost would not render.
        .bind(crs.mode.as_str())
        .bind(crs.paranoia)
        .bind(crs.threshold)
        .bind(crs.wordpress as i64)
        .bind(hyperion_types::crs::exclusions_to_string(&crs.exclusions))
        .bind(now)
        .bind(id.as_str())
        .execute(pool)
        .await?;
    } else {
        sqlx::query(
            "UPDATE hostings SET basic_auth_enabled=?, basic_auth_user=?, \
                force_https=?, hsts_max_age=?, custom_nginx_snippet=?, \
                maintenance_mode=?, fastcgi_cache_enabled=?, fastcgi_cache_ttl=?, \
                redirect_url=?, redirect_code=?, redirect_preserve_path=?, \
                waf_enabled=?, signup_limit_enabled=?, php_rate_limit_enabled=?, wp_admin_allowlist=?, blocked_bots=?, blocked_countries=?, canonical_host=?, waf_level=?, waf_overrides=?, noindex=?, \
                crs_mode=?, crs_paranoia=?, crs_threshold=?, crs_wordpress=?, crs_exclusions=?, updated_at=? \
             WHERE id = ?",
        )
        .bind(opts.basic_auth_enabled as i64)
        .bind(&opts.basic_auth_user)
        .bind(opts.force_https as i64)
        .bind(opts.hsts_max_age)
        .bind(&opts.custom_nginx_snippet)
        .bind(opts.maintenance_mode as i64)
        .bind(opts.fastcgi_cache_enabled as i64)
        .bind(opts.fastcgi_cache_ttl)
        .bind(&opts.redirect_url)
        .bind(opts.redirect_code)
        .bind(opts.redirect_preserve_path as i64)
        .bind((waf != hyperion_types::waf::WafLevel::Off) as i64)
        // Immediately after waf_enabled in BOTH statements, matching the SQL
        // above. The trap this codebase has hit: a bind in the wrong position
        // shifts every later placeholder, so the statement still runs and
        // silently writes the wrong columns.
        .bind(opts.signup_limit_enabled as i64)
        .bind(opts.php_rate_limit_enabled as i64)
        .bind(&opts.wp_admin_allowlist)
        .bind(&opts.blocked_bots)
        .bind(&opts.blocked_countries)
        // POSITION MATTERS: canonical_host sits between wp_admin_allowlist
        // and updated_at in both UPDATE statements above — a bind out of
        // order here silently writes the wrong column (the sqlx
        // bind/placeholder trap this codebase has hit before).
        .bind(&opts.canonical_host)
        // waf_level / waf_overrides sit between canonical_host and
        // updated_at in both statements. The bool above is written from the
        // level, never independently, so the two cannot disagree on disk.
        .bind(waf.as_str())
        .bind(hyperion_types::waf::overrides_to_string(
            &hyperion_types::waf::parse_overrides(&opts.waf_overrides),
        ))
        // noindex is the last option column, right before updated_at.
        .bind(opts.noindex as i64)
        // The CRS columns sit between noindex and updated_at in both
        // statements, in this order. Written from the RESOLVED settings, so
        // the row never holds a value the vhost would not render.
        .bind(crs.mode.as_str())
        .bind(crs.paranoia)
        .bind(crs.threshold)
        .bind(crs.wordpress as i64)
        .bind(hyperion_types::crs::exclusions_to_string(&crs.exclusions))
        .bind(now)
        .bind(id.as_str())
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Update the WP/Redis extras for one hosting.
///
/// Three split setters because callers want different update shapes:
/// - the WP debug toggle (operator action) writes debug + ttl + redis
///   flags but NOT the log-size sample
/// - the agent's hourly tick writes ONLY the log-size sample (we don't
///   want it to clobber the operator's other settings)
/// - the Redis enable flow writes ONLY the redis_* columns
///
/// All three accept an `i64` instead of `bool` at the SQL boundary —
/// SQLite has no native bool, and casting on the bind side keeps the
/// migration sane.
pub async fn set_wp_debug(
    pool: &SqlitePool,
    id: &HostingId,
    enabled: bool,
    log: bool,
    display: bool,
    now: i64,
) -> Result<(), StateError> {
    sqlx::query(
        "UPDATE hostings SET wp_debug_enabled=?, wp_debug_log=?, wp_debug_display=?, \
                             updated_at=? WHERE id = ?",
    )
    .bind(enabled as i64)
    .bind(log as i64)
    .bind(display as i64)
    .bind(now)
    .bind(id.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn set_wp_debug_log_size(
    pool: &SqlitePool,
    id: &HostingId,
    size_bytes: i64,
) -> Result<(), StateError> {
    sqlx::query("UPDATE hostings SET wp_debug_log_size_bytes=? WHERE id = ?")
        .bind(size_bytes)
        .bind(id.as_str())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn set_redis(
    pool: &SqlitePool,
    id: &HostingId,
    enabled: bool,
    db_number: Option<i64>,
    password_set: bool,
    now: i64,
) -> Result<(), StateError> {
    sqlx::query(
        "UPDATE hostings SET redis_enabled=?, redis_db_number=?, redis_password_set=?, \
                             updated_at=? WHERE id = ?",
    )
    .bind(enabled as i64)
    .bind(db_number)
    .bind(password_set as i64)
    .bind(now)
    .bind(id.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

/// Find the lowest unused Redis DB number across all hostings on this
/// agent. Used at provisioning time so two hostings on the same node
/// don't share a DB and clobber each other's cache.
///
/// Returns `Some(n)` for the smallest free slot in [0, max), or
/// `None` if every slot is taken (operator needs to bump
/// `databases` in /etc/redis/redis.conf and reload first).
pub async fn next_free_redis_db(pool: &SqlitePool, max: i64) -> Result<Option<i64>, StateError> {
    let taken: Vec<(i64,)> = sqlx::query_as(
        "SELECT redis_db_number FROM hostings \
         WHERE redis_enabled = 1 AND redis_db_number IS NOT NULL \
         ORDER BY redis_db_number",
    )
    .fetch_all(pool)
    .await?;
    let taken: std::collections::BTreeSet<i64> = taken.into_iter().map(|(n,)| n).collect();
    for n in 0..max {
        if !taken.contains(&n) {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// `(domain, upstream)` of every reverse-proxy hosting on this node that is
/// not in the trash, by domain. A suspended or failed one still counts: it
/// is still configured to forward to that address. Read raw, without the
/// row parse, so one odd row cannot hide the others.
pub async fn list_reverse_proxies(pool: &SqlitePool) -> Result<Vec<(String, String)>, StateError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT domain, proxy_upstream_url FROM hostings \
          WHERE kind = 'reverse_proxy' AND state != 'trashed' \
            AND proxy_upstream_url IS NOT NULL AND proxy_upstream_url != '' \
          ORDER BY domain",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// The kind a row is written with. The `kind` CHECK takes php, static and
/// reverse_proxy only, and a redirect is provisioned exactly like a static
/// website, so it is stored as one; [`logical_kind`] tells the two apart
/// when the row is read.
pub fn stored_kind(kind: &str) -> &str {
    if kind == "redirect" {
        "static"
    } else {
        kind
    }
}

/// The kind the rest of the code sees: a static website with an address to
/// send its visitors to is a redirect. Every reader of `hostings.kind` that
/// hands the value on goes through this (the list query spells the same rule
/// in SQL), so a redirect is never rendered or treated as a static website.
pub fn logical_kind(stored: &str, redirect_url: &str) -> String {
    if stored == "static" && !redirect_url.trim().is_empty() {
        "redirect".to_string()
    } else {
        stored.to_string()
    }
}

/// Set the hosting kind + upstream URL on an existing row.
/// `proxy_url` must be Some when `kind == "reverse_proxy"`, None otherwise.
pub async fn set_kind(
    pool: &SqlitePool,
    id: &HostingId,
    kind: &str,
    proxy_upstream_url: Option<&str>,
    now: i64,
) -> Result<(), StateError> {
    sqlx::query(
        "UPDATE hostings SET kind = ?, proxy_upstream_url = ?, updated_at = ? WHERE id = ?",
    )
    .bind(stored_kind(kind))
    .bind(proxy_upstream_url)
    .bind(now)
    .bind(id.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

/// Insert with explicit kind + optional proxy URL — used by the
/// reverse-proxy create flow. Falls back to the simpler `insert`
/// when kind=php.
pub async fn insert_with_kind(
    pool: &SqlitePool,
    id: &HostingId,
    domain: &str,
    system_user_id: i64,
    php_version: Option<PhpVersion>,
    root_dir: &str,
    kind: &str,
    proxy_upstream_url: Option<&str>,
    now: i64,
    node_id: Option<&str>,
) -> Result<(), StateError> {
    sqlx::query(
        r#"INSERT INTO hostings
           (id, domain, state, system_user_id, php_version, root_dir,
            created_at, updated_at, kind, proxy_upstream_url, node_id)
           VALUES (?, ?, 'provisioning', ?, ?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(id.as_str())
    .bind(domain)
    .bind(system_user_id)
    .bind(php_version.map(|v| v.as_str()))
    .bind(root_dir)
    .bind(now)
    .bind(now)
    .bind(stored_kind(kind))
    .bind(proxy_upstream_url)
    .bind(node_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// One-shot backfill: every hostings row with NULL node_id gets the
/// caller's node id. Called by the agent at startup so the list +
/// detail UIs show a node chip even for pre-migration rows.
pub async fn backfill_node_id(pool: &SqlitePool, node_id: &str) -> Result<u64, StateError> {
    let r = sqlx::query("UPDATE hostings SET node_id = ? WHERE node_id IS NULL")
        .bind(node_id)
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

/// Every hostings row, trashed ones included. The setup wizard refuses a
/// hostname change while this is non-zero: the master's node id is its
/// hostname, and these rows carry it.
pub async fn count_all(pool: &SqlitePool) -> Result<i64, StateError> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hostings")
        .fetch_one(pool)
        .await?;
    Ok(n)
}

/// Update (or clear) the per-hosting ACME contact email. `None` means
/// "use agent-wide default". Returns the row count touched (0 if the
/// hosting wasn't found).
pub async fn set_acme_contact_email(
    pool: &SqlitePool,
    id: &HostingId,
    email: Option<&str>,
    now: i64,
) -> Result<u64, StateError> {
    let r = sqlx::query("UPDATE hostings SET acme_contact_email = ?, updated_at = ? WHERE id = ?")
        .bind(email)
        .bind(now)
        .bind(id.as_str())
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

/// Update the hosting's `php_version` column. `None` means "drop
/// PHP, become a static site" — we accept it but the service layer
/// rejects it (static-vs-PHP is a kind change handled elsewhere) so
/// the DB level stays permissive.
pub async fn set_php_version(
    pool: &SqlitePool,
    id: &HostingId,
    php_version: Option<PhpVersion>,
    now: i64,
) -> Result<u64, StateError> {
    let r = sqlx::query("UPDATE hostings SET php_version = ?, updated_at = ? WHERE id = ?")
        .bind(php_version.map(|v| v.as_str()))
        .bind(now)
        .bind(id.as_str())
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::open_memory;
    use crate::system_users;

    async fn fresh_user(pool: &SqlitePool, name: &str, uid: i64) -> i64 {
        system_users::insert(pool, name, uid, &format!("/home/{name}"), "/x", 1)
            .await
            .expect("insert user")
    }

    #[tokio::test]
    async fn only_live_sites_on_that_user_and_version_are_on_a_pool() {
        let pool = open_memory().await.expect("open");
        let shared = fresh_user(&pool, "shared", 2001).await;
        let other = fresh_user(&pool, "other", 2002).await;
        for (domain, user, ver, state) in [
            ("z.cz", shared, PhpVersion::V8_3, HostingState::Active),
            ("a.cz", shared, PhpVersion::V8_3, HostingState::Active),
            (
                "new.cz",
                shared,
                PhpVersion::V8_3,
                HostingState::Provisioning,
            ),
            ("off.cz", shared, PhpVersion::V8_3, HostingState::Suspended),
            ("bin.cz", shared, PhpVersion::V8_3, HostingState::Trashed),
            ("gone.cz", shared, PhpVersion::V8_3, HostingState::Deleting),
            ("old.cz", shared, PhpVersion::V8_2, HostingState::Active),
            ("else.cz", other, PhpVersion::V8_3, HostingState::Suspended),
        ] {
            let id = HostingId::new_v7();
            insert(&pool, &id, domain, user, Some(ver), "/r", 1, None)
                .await
                .expect("insert");
            set_state(&pool, &id, state, 2).await.expect("state");
        }

        let domains: Vec<String> = live_on_php_pool(&pool, "shared", PhpVersion::V8_3)
            .await
            .expect("list")
            .into_iter()
            .map(|(_, d)| d)
            .collect();
        assert_eq!(domains, ["a.cz", "new.cz", "z.cz"]);
        assert!(system_user_has_live_site(&pool, "shared").await.expect("q"));
        assert!(!system_user_has_live_site(&pool, "other").await.expect("q"));
        assert!(!system_user_has_live_site(&pool, "nobody").await.expect("q"));
    }

    #[tokio::test]
    async fn insert_then_get_by_id() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "ex_cz", 1042).await;
        let id = HostingId::new_v7();
        insert(
            &pool,
            &id,
            "example.cz",
            suid,
            Some(PhpVersion::V8_3),
            "/home/ex_cz/example.cz/htdocs",
            42,
            None,
        )
        .await
        .expect("insert");
        let got = get_by_id(&pool, &id).await.expect("get").expect("present");
        assert_eq!(got.domain, "example.cz");
        assert_eq!(got.state, HostingState::Provisioning);
        assert_eq!(got.php_version, Some(PhpVersion::V8_3));
    }

    /// The list carries per-site facts from four side tables. Write each
    /// one, read the list back, and check every fact lands on the right
    /// field — a positional tuple misread here fails silently otherwise.
    #[tokio::test]
    async fn list_carries_site_facts() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "ex_cz", 1042).await;
        let id = HostingId::new_v7();
        insert(
            &pool,
            &id,
            "example.cz",
            suid,
            Some(PhpVersion::V8_3),
            "/x",
            1,
            None,
        )
        .await
        .expect("insert");
        let bare = HostingId::new_v7();
        insert(&pool, &bare, "bare.cz", suid, None, "/y", 2, None)
            .await
            .expect("insert bare");
        sqlx::query(
            "INSERT INTO wp_installs (hosting_id, site_url, wp_version, installed_at, last_pack_hash) \
             VALUES (?, 'https://example.cz', '6.6.2', 1, 'h')",
        )
        .bind(id.as_str())
        .execute(&pool)
        .await
        .expect("wp");
        sqlx::query(
            "INSERT INTO certificates (domain, issued_at, not_after, cert_path, key_path, issuer) \
             VALUES ('example.cz', 1, 9000, '/c', '/k', 'letsencrypt')",
        )
        .execute(&pool)
        .await
        .expect("cert");
        // Newest hour is a traffic-only backfill (disk 0) — must be skipped.
        for (period, disk) in [("2026-10-06-10", 5000_i64), ("2026-10-06-11", 0)] {
            sqlx::query(
                "INSERT INTO hosting_usage (hosting_id, period, disk_used_bytes) VALUES (?, ?, ?)",
            )
            .bind(id.as_str())
            .bind(period)
            .bind(disk)
            .execute(&pool)
            .await
            .expect("usage");
        }
        // ok at 100, then failed at 200, then a still-running one at 300.
        for (started, finished, st) in [
            (100_i64, Some(110_i64), "ok"),
            (200, Some(210), "failed"),
            (300, None, "running"),
        ] {
            sqlx::query(
                "INSERT INTO backup_runs (hosting_id, started_at, finished_at, state) VALUES (?, ?, ?, ?)",
            )
            .bind(id.as_str())
            .bind(started)
            .bind(finished)
            .bind(st)
            .execute(&pool)
            .await
            .expect("backup");
        }

        let rows = list(&pool).await.expect("list");
        let r = rows.iter().find(|r| r.id == id).expect("row");
        assert_eq!(r.kind.as_deref(), Some("php"));
        assert_eq!(r.wp_version.as_deref(), Some("6.6.2"));
        assert_eq!(r.cert_not_after, Some(9000));
        assert_eq!(r.cert_issuer.as_deref(), Some("letsencrypt"));
        assert_eq!(r.disk_bytes, Some(5000));
        assert_eq!(r.last_backup_at, Some(210));
        assert_eq!(r.last_backup_ok, Some(false));

        let b = rows.iter().find(|r| r.id == bare).expect("bare row");
        assert_eq!(b.wp_version, None);
        assert_eq!(b.cert_not_after, None);
        assert_eq!(b.disk_bytes, None);
        assert_eq!(b.last_backup_at, None);
        assert_eq!(b.last_backup_ok, None);
    }

    #[tokio::test]
    async fn domain_uniqueness() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "ex_cz", 1042).await;
        let id = HostingId::new_v7();
        insert(&pool, &id, "example.cz", suid, None, "/x", 1, None)
            .await
            .expect("first ok");
        let id2 = HostingId::new_v7();
        let r = insert(&pool, &id2, "example.cz", suid, None, "/y", 2, None).await;
        assert!(r.is_err(), "duplicate domain must fail");
    }

    #[tokio::test]
    async fn set_php_version_round_trip() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "ex_cz", 1042).await;
        let id = HostingId::new_v7();
        insert(
            &pool,
            &id,
            "example.cz",
            suid,
            Some(PhpVersion::V8_3),
            "/x",
            1,
            None,
        )
        .await
        .expect("insert");

        // Switch to 8.4.
        let n = set_php_version(&pool, &id, Some(PhpVersion::V8_4), 100)
            .await
            .expect("update");
        assert_eq!(n, 1, "should update exactly one row");
        let got = get_by_id(&pool, &id).await.expect("get").expect("present");
        assert_eq!(got.php_version, Some(PhpVersion::V8_4));
        assert_eq!(got.updated_at, 100, "updated_at should be refreshed");

        // Setting to None is accepted at the DB level (service layer
        // is what blocks it).
        let n = set_php_version(&pool, &id, None, 200).await.expect("clear");
        assert_eq!(n, 1);
        let got = get_by_id(&pool, &id).await.expect("get").expect("present");
        assert_eq!(got.php_version, None);
    }

    #[tokio::test]
    async fn state_check_rejects_invalid() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "ex_cz", 1042).await;
        // Insert valid, then try to set an invalid state via direct SQL.
        let id = HostingId::new_v7();
        insert(&pool, &id, "example.cz", suid, None, "/x", 1, None)
            .await
            .expect("ok");
        let bad = sqlx::query("UPDATE hostings SET state='bogus' WHERE id = ?")
            .bind(id.as_str())
            .execute(&pool)
            .await;
        assert!(bad.is_err(), "CHECK should refuse 'bogus'");
    }

    /// Verify the new acme_contact_email column round-trips.
    /// New hostings get NULL (= fall back to agent-wide email);
    /// set_acme_contact_email writes; reading via get_by_id returns it.
    #[tokio::test]
    async fn acme_contact_email_round_trip() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "ex_cz", 1042).await;
        let id = HostingId::new_v7();
        insert(&pool, &id, "example.cz", suid, None, "/x", 1, None)
            .await
            .expect("insert");

        // Default: NULL — operator hasn't set anything.
        let got = get_by_id(&pool, &id).await.expect("get").expect("present");
        assert_eq!(got.acme_contact_email, None,
            "fresh hostings must have NULL acme_contact_email so they fall back to the agent default");

        // Set to a concrete value.
        let n = set_acme_contact_email(&pool, &id, Some("ops@example.cz"), 2)
            .await
            .expect("set");
        assert_eq!(n, 1, "exactly one row updated");
        let got = get_by_id(&pool, &id).await.expect("get").expect("present");
        assert_eq!(got.acme_contact_email.as_deref(), Some("ops@example.cz"));
        assert_eq!(got.updated_at, 2, "updated_at bumped on set");

        // Clear (NULL → fall back to default again).
        let n = set_acme_contact_email(&pool, &id, None, 3)
            .await
            .expect("clear");
        assert_eq!(n, 1);
        let got = get_by_id(&pool, &id).await.expect("get").expect("present");
        assert_eq!(got.acme_contact_email, None);
    }

    /// Updating a non-existent hosting must return 0 rows touched
    /// rather than raising.
    #[tokio::test]
    async fn acme_contact_email_unknown_hosting_returns_zero() {
        let pool = open_memory().await.expect("open");
        let id = HostingId::new_v7();
        let n = set_acme_contact_email(&pool, &id, Some("x@y.z"), 1)
            .await
            .expect("update");
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn set_state_transitions() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "u", 1042).await;
        let id = HostingId::new_v7();
        insert(&pool, &id, "example.cz", suid, None, "/x", 1, None)
            .await
            .expect("ok");
        set_state(&pool, &id, HostingState::Active, 2)
            .await
            .expect("transition");
        let got = get_by_id(&pool, &id).await.expect("get").expect("present");
        assert_eq!(got.state, HostingState::Active);
        assert_eq!(got.updated_at, 2);
    }

    #[tokio::test]
    async fn search_terms_cover_every_secondary_name_of_live_sites() {
        let pool = open_memory().await.expect("open");
        let live_user = fresh_user(&pool, "eshop", 1101).await;
        let bin_user = fresh_user(&pool, "binned", 1102).await;
        let live = HostingId::new_v7();
        insert(&pool, &live, "eshop.cz", live_user, None, "/x", 1, None)
            .await
            .expect("live");
        let binned = HostingId::new_v7();
        insert(&pool, &binned, "bin.cz", bin_user, None, "/y", 1, None)
            .await
            .expect("binned");
        set_state(&pool, &binned, HostingState::Trashed, 2)
            .await
            .expect("trash");
        for id in [&live, &binned] {
            insert_alias(&pool, id, &format!("www.{}", id.as_str()))
                .await
                .expect("alias");
        }
        sqlx::query(
            r#"INSERT INTO databases (hosting_id, engine, db_name, db_user, secret_id, created_at)
               VALUES (?, 'mariadb', 'eshop_db', 'eshop_u', 'sec-s1', 1)"#,
        )
        .bind(live.as_str())
        .execute(&pool)
        .await
        .expect("db");
        sqlx::query(
            "INSERT INTO ftp_accounts (hosting_id, login, local_root, created_at) \
             VALUES (?, 'anna.eshop.cz', '/x', 1)",
        )
        .bind(live.as_str())
        .execute(&pool)
        .await
        .expect("ftp");

        let mut got: Vec<(String, String)> = search_terms(&pool)
            .await
            .expect("terms")
            .into_iter()
            .map(|t| {
                assert_eq!(t.hosting_id, live.as_str(), "trashed site leaked: {t:?}");
                (t.kind, t.value)
            })
            .collect();
        got.sort();
        let mut want = vec![
            ("alias".to_string(), format!("www.{}", live.as_str())),
            ("database".into(), "eshop_db".into()),
            ("db_user".into(), "eshop_u".into()),
            ("ftp".into(), "anna.eshop.cz".into()),
            ("system_user".into(), "eshop".into()),
        ];
        want.sort();
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn cascade_deletes_aliases_and_databases() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "u", 1042).await;
        let id = HostingId::new_v7();
        insert(&pool, &id, "example.cz", suid, None, "/x", 1, None)
            .await
            .expect("ok");
        insert_alias(&pool, &id, "www.example.cz")
            .await
            .expect("alias");
        // Use direct INSERT for databases (cleaner than going through
        // databases::insert which needs a SecretId).
        sqlx::query(
            r#"INSERT INTO databases (hosting_id, engine, db_name, db_user, secret_id, created_at)
               VALUES (?, 'mariadb', 'd', 'u', 'sec1', 1)"#,
        )
        .bind(id.as_str())
        .execute(&pool)
        .await
        .expect("db row");
        delete(&pool, &id).await.expect("delete");
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM hosting_aliases")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(n, 0, "aliases cascade");
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM databases")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(n, 0, "databases cascade");
    }

    #[tokio::test]
    async fn list_returns_summary() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "u", 1042).await;
        let a = HostingId::new_v7();
        let b = HostingId::new_v7();
        insert(
            &pool,
            &a,
            "a.cz",
            suid,
            Some(PhpVersion::V8_3),
            "/x",
            1,
            None,
        )
        .await
        .expect("ok");
        insert(&pool, &b, "b.cz", suid, None, "/y", 2, None)
            .await
            .expect("ok");
        let rows = list(&pool).await.expect("list");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].domain, "a.cz");
        assert_eq!(rows[0].php_version, Some(PhpVersion::V8_3));
        assert_eq!(rows[1].domain, "b.cz");
        assert_eq!(rows[1].php_version, None);
    }

    #[tokio::test]
    async fn get_by_domain_works() {
        let pool = open_memory().await.expect("open");
        let suid = fresh_user(&pool, "u", 1042).await;
        let id = HostingId::new_v7();
        insert(&pool, &id, "example.cz", suid, None, "/x", 1, None)
            .await
            .expect("ok");
        let got = get_by_domain(&pool, "example.cz")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(got.id, id);
        let missing = get_by_domain(&pool, "absent.cz").await.expect("get");
        assert!(missing.is_none());
    }
}
