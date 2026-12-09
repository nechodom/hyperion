//! `hosting_profiles` + `hosting_profile_apply` — templates of
//! limits/expiry/pricing the operator can apply to hostings in bulk.

use crate::db::StateError;
use hyperion_types::HostingId;
use sqlx::SqlitePool;

#[derive(Debug, Clone, PartialEq, Eq, Default, sqlx::FromRow)]
pub struct ProfileRow {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub php_memory_mb: i64,
    pub php_max_exec_secs: i64,
    pub php_max_children: i64,
    pub php_max_requests: i64,
    pub db_max_connections: i64,
    pub disk_hard_mb: Option<i64>,
    pub bw_monthly_mb: Option<i64>,
    pub expiry_grace_days: i64,
    pub expiry_warning_offsets: String,
    pub price_minor: Option<i64>,
    pub price_currency: Option<String>,
    pub price_interval: Option<String>,
    pub slack_webhook: Option<String>,
    /// Operator addresses that also get this profile's sites' alerts, on
    /// top of the cluster-wide `[email] default_to` (migration 063).
    /// Comma- or newline-separated; empty means "the cluster list only".
    #[sqlx(default)]
    pub alert_emails: String,
    /// Newline-separated WordPress plugin list. See profile.rs for
    /// the syntax (slug, @asset:<id>, trailing ! for activate).
    #[sqlx(default)]
    pub wp_plugins: String,
    #[sqlx(default)]
    pub wp_themes: String,
    /// Migration 027 — optional wizard pre-fill for PHP version
    /// ("8.1".."8.4"). `#[sqlx(default)]` so older agents
    /// pre-migration-027 still deserialise the row when read.
    #[sqlx(default)]
    pub default_php_version: Option<String>,
    /// Migration 027 — optional wizard pre-fill for DB engine
    /// ("mariadb" | "postgres" | "none").
    #[sqlx(default)]
    pub default_db_engine: Option<String>,
    /// Migration 045 — default action when a hosting created from this profile
    /// exceeds its disk hard cap: "notify" (default) or "suspend". Copied into
    /// the hosting's `hosting_kv` at create time.
    #[sqlx(default)]
    pub quota_exceed_action: String,
    /// Migration 046 — soft (warning) disk cap + memory cap, seeded into the
    /// enforced `hosting_quotas` row at apply (alongside `disk_hard_mb`).
    #[sqlx(default)]
    pub disk_soft_mb: Option<i64>,
    #[sqlx(default)]
    pub mem_limit_mib: Option<i64>,
    /// Migration 048 — recurring-backup cadence seeded at apply
    /// ("off"|"daily"|"weekly"|"monthly").
    #[sqlx(default)]
    pub backup_cadence: String,
    /// Migration 070 — custom backup FREQUENCY (days, used when
    /// `backup_cadence = "custom"`) and RETENTION overrides. Seeded into
    /// hosting_kv at apply; 0 = use the preset / node-wide rule.
    #[sqlx(default)]
    pub backup_interval_days: i64,
    #[sqlx(default)]
    pub backup_keep_days: i64,
    #[sqlx(default)]
    pub backup_keep_last: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct NewProfile {
    pub name: String,
    pub description: String,
    pub php_memory_mb: i64,
    pub php_max_exec_secs: i64,
    pub php_max_children: i64,
    pub php_max_requests: i64,
    pub db_max_connections: i64,
    pub disk_hard_mb: Option<i64>,
    pub bw_monthly_mb: Option<i64>,
    pub expiry_grace_days: i64,
    pub expiry_warning_offsets: String,
    pub price_minor: Option<i64>,
    pub price_currency: Option<String>,
    pub price_interval: Option<String>,
    pub slack_webhook: Option<String>,
    /// See ProfileRow::alert_emails.
    pub alert_emails: String,
    /// See ProfileRow::wp_plugins / wp_themes for the syntax.
    pub wp_plugins: String,
    pub wp_themes: String,
    /// See ProfileRow::default_php_version.
    pub default_php_version: Option<String>,
    /// See ProfileRow::default_db_engine.
    pub default_db_engine: Option<String>,
    /// See ProfileRow::quota_exceed_action ("notify" | "suspend").
    pub quota_exceed_action: String,
    /// See ProfileRow::disk_soft_mb / mem_limit_mib.
    pub disk_soft_mb: Option<i64>,
    pub mem_limit_mib: Option<i64>,
    /// See ProfileRow::backup_cadence.
    pub backup_cadence: String,
    /// See ProfileRow — custom frequency + retention overrides (0 = default).
    pub backup_interval_days: i64,
    pub backup_keep_days: i64,
    pub backup_keep_last: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileApplyRow {
    pub hosting_id: HostingId,
    pub profile_id: Option<i64>,
    pub price_minor: Option<i64>,
    pub price_currency: Option<String>,
    pub price_interval: Option<String>,
    pub next_billing_at: Option<i64>,
    /// Snapshot of the profile's Slack billing/expiry webhook at apply time
    /// (migration 047). billing_sweep reads this first so the channel survives
    /// a profile delete; `None` falls back to the live profile lookup.
    pub slack_webhook: Option<String>,
    /// Snapshot of the profile's operator alert addresses at apply time
    /// (migration 063), for the same reason `slack_webhook` is snapshotted.
    pub alert_emails: Option<String>,
    pub applied_at: i64,
    /// The price was set on the hosting itself and the operator asked it to
    /// survive a profile re-apply (migration 085). `upsert_apply` never
    /// touches it; only `set_price` does.
    pub price_pinned: bool,
}

pub async fn insert(pool: &SqlitePool, p: &NewProfile, now: i64) -> Result<i64, StateError> {
    let row: (i64,) = sqlx::query_as(
        r#"INSERT INTO hosting_profiles
           (name, description, php_memory_mb, php_max_exec_secs, php_max_children,
            php_max_requests, db_max_connections, disk_hard_mb, bw_monthly_mb,
            expiry_grace_days, expiry_warning_offsets, price_minor, price_currency,
            price_interval, slack_webhook, alert_emails, wp_plugins, wp_themes,
            default_php_version, default_db_engine, quota_exceed_action,
            disk_soft_mb, mem_limit_mib, backup_cadence,
            backup_interval_days, backup_keep_days, backup_keep_last,
            created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           RETURNING id"#,
    )
    .bind(&p.name)
    .bind(&p.description)
    .bind(p.php_memory_mb)
    .bind(p.php_max_exec_secs)
    .bind(p.php_max_children)
    .bind(p.php_max_requests)
    .bind(p.db_max_connections)
    .bind(p.disk_hard_mb)
    .bind(p.bw_monthly_mb)
    .bind(p.expiry_grace_days)
    .bind(&p.expiry_warning_offsets)
    .bind(p.price_minor)
    .bind(&p.price_currency)
    .bind(&p.price_interval)
    .bind(&p.slack_webhook)
    .bind(&p.alert_emails)
    .bind(&p.wp_plugins)
    .bind(&p.wp_themes)
    .bind(&p.default_php_version)
    .bind(&p.default_db_engine)
    .bind(&p.quota_exceed_action)
    .bind(p.disk_soft_mb)
    .bind(p.mem_limit_mib)
    .bind(&p.backup_cadence)
    .bind(p.backup_interval_days)
    .bind(p.backup_keep_days)
    .bind(p.backup_keep_last)
    .bind(now)
    .bind(now)
    .fetch_one(pool)
    .await?;
    Ok(row.0)
}

pub async fn update(
    pool: &SqlitePool,
    id: i64,
    p: &NewProfile,
    now: i64,
) -> Result<(), StateError> {
    sqlx::query(
        r#"UPDATE hosting_profiles SET
            name = ?, description = ?, php_memory_mb = ?, php_max_exec_secs = ?,
            php_max_children = ?, php_max_requests = ?, db_max_connections = ?,
            disk_hard_mb = ?, bw_monthly_mb = ?, expiry_grace_days = ?,
            expiry_warning_offsets = ?, price_minor = ?, price_currency = ?,
            price_interval = ?, slack_webhook = ?, alert_emails = ?, wp_plugins = ?, wp_themes = ?,
            default_php_version = ?, default_db_engine = ?, quota_exceed_action = ?,
            disk_soft_mb = ?, mem_limit_mib = ?, backup_cadence = ?,
            backup_interval_days = ?, backup_keep_days = ?, backup_keep_last = ?,
            updated_at = ?
           WHERE id = ?"#,
    )
    .bind(&p.name)
    .bind(&p.description)
    .bind(p.php_memory_mb)
    .bind(p.php_max_exec_secs)
    .bind(p.php_max_children)
    .bind(p.php_max_requests)
    .bind(p.db_max_connections)
    .bind(p.disk_hard_mb)
    .bind(p.bw_monthly_mb)
    .bind(p.expiry_grace_days)
    .bind(&p.expiry_warning_offsets)
    .bind(p.price_minor)
    .bind(&p.price_currency)
    .bind(&p.price_interval)
    .bind(&p.slack_webhook)
    .bind(&p.alert_emails)
    .bind(&p.wp_plugins)
    .bind(&p.wp_themes)
    .bind(&p.default_php_version)
    .bind(&p.default_db_engine)
    .bind(&p.quota_exceed_action)
    .bind(p.disk_soft_mb)
    .bind(p.mem_limit_mib)
    .bind(&p.backup_cadence)
    .bind(p.backup_interval_days)
    .bind(p.backup_keep_days)
    .bind(p.backup_keep_last)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<(), StateError> {
    sqlx::query("DELETE FROM hosting_profiles WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

const SELECT_ALL: &str =
    "SELECT id, name, description, php_memory_mb, php_max_exec_secs, php_max_children,
            php_max_requests, db_max_connections, disk_hard_mb, bw_monthly_mb,
            expiry_grace_days, expiry_warning_offsets, price_minor, price_currency,
            price_interval, slack_webhook, alert_emails, wp_plugins, wp_themes,
            default_php_version, default_db_engine, quota_exceed_action,
            disk_soft_mb, mem_limit_mib, backup_cadence,
            backup_interval_days, backup_keep_days, backup_keep_last,
            created_at, updated_at
     FROM hosting_profiles";

pub async fn list(pool: &SqlitePool) -> Result<Vec<ProfileRow>, StateError> {
    let q = format!("{} ORDER BY name", SELECT_ALL);
    let rows: Vec<ProfileRow> = sqlx::query_as::<_, ProfileRow>(&q).fetch_all(pool).await?;
    Ok(rows)
}

pub async fn get(pool: &SqlitePool, id: i64) -> Result<Option<ProfileRow>, StateError> {
    let q = format!("{} WHERE id = ?", SELECT_ALL);
    let row: Option<ProfileRow> = sqlx::query_as::<_, ProfileRow>(&q)
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row)
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_apply(
    pool: &SqlitePool,
    hosting_id: &HostingId,
    profile_id: Option<i64>,
    price_minor: Option<i64>,
    price_currency: Option<&str>,
    price_interval: Option<&str>,
    next_billing_at: Option<i64>,
    slack_webhook: Option<&str>,
    alert_emails: Option<&str>,
    now: i64,
) -> Result<(), StateError> {
    sqlx::query(
        r#"INSERT INTO hosting_profile_apply
            (hosting_id, profile_id, price_minor, price_currency, price_interval,
             next_billing_at, slack_webhook, alert_emails, applied_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(hosting_id) DO UPDATE SET
            profile_id = excluded.profile_id,
            price_minor = excluded.price_minor,
            price_currency = excluded.price_currency,
            price_interval = excluded.price_interval,
            next_billing_at = excluded.next_billing_at,
            slack_webhook = excluded.slack_webhook,
            alert_emails = excluded.alert_emails,
            applied_at = excluded.applied_at"#,
    )
    .bind(hosting_id.as_str())
    .bind(profile_id)
    .bind(price_minor)
    .bind(price_currency)
    .bind(price_interval)
    .bind(next_billing_at)
    .bind(slack_webhook)
    .bind(alert_emails)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Set the price on one hosting by hand (Lifecycle & billing card), outside
/// any profile. Creates the row when the site never had a profile. Leaves the
/// profile link, the apply time and the alert snapshots alone: this changes
/// what the site costs, not which profile it is on. `pinned` decides whether
/// the next profile apply keeps this price (see `ProfileApplyRow::price_pinned`).
#[allow(clippy::too_many_arguments)]
pub async fn set_price(
    pool: &SqlitePool,
    hosting_id: &HostingId,
    price_minor: Option<i64>,
    price_currency: Option<&str>,
    price_interval: Option<&str>,
    next_billing_at: Option<i64>,
    pinned: bool,
    now: i64,
) -> Result<(), StateError> {
    sqlx::query(
        r#"INSERT INTO hosting_profile_apply
            (hosting_id, profile_id, price_minor, price_currency, price_interval,
             next_billing_at, applied_at, price_pinned)
           VALUES (?, NULL, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(hosting_id) DO UPDATE SET
            price_minor = excluded.price_minor,
            price_currency = excluded.price_currency,
            price_interval = excluded.price_interval,
            next_billing_at = excluded.next_billing_at,
            price_pinned = excluded.price_pinned"#,
    )
    .bind(hosting_id.as_str())
    .bind(price_minor)
    .bind(price_currency)
    .bind(price_interval)
    .bind(next_billing_at)
    .bind(now)
    .bind(pinned)
    .execute(pool)
    .await?;
    Ok(())
}

/// How many LIVE hostings are on this profile (drives the "in use: N" badge +
/// the re-apply / delete-confirm copy). Trashed sites are excluded — they're on
/// their way out and shouldn't inflate the count or the re-apply scope.
pub async fn count_in_use(pool: &SqlitePool, profile_id: i64) -> Result<i64, StateError> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM hosting_profile_apply a
           JOIN hostings h ON h.id = a.hosting_id
          WHERE a.profile_id = ? AND h.state != 'trashed'",
    )
    .bind(profile_id)
    .fetch_one(pool)
    .await?;
    Ok(n)
}

/// Count of LIVE hostings per profile, for the profiles list ({profile_id: count}).
pub async fn counts_by_profile(pool: &SqlitePool) -> Result<Vec<(i64, i64)>, StateError> {
    let rows: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT a.profile_id, COUNT(*) FROM hosting_profile_apply a
           JOIN hostings h ON h.id = a.hosting_id
          WHERE a.profile_id IS NOT NULL AND h.state != 'trashed'
          GROUP BY a.profile_id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// The LIVE hosting ids currently on this profile — drives "re-apply to all".
/// Trashed sites are skipped so a bulk re-apply doesn't churn dead sites.
pub async fn hosting_ids_for_profile(
    pool: &SqlitePool,
    profile_id: i64,
) -> Result<Vec<String>, StateError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT a.hosting_id FROM hosting_profile_apply a
           JOIN hostings h ON h.id = a.hosting_id
          WHERE a.profile_id = ? AND h.state != 'trashed'",
    )
    .bind(profile_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(h,)| h).collect())
}

/// Move a hosting's billing clock (used by billing_sweep to advance the date
/// after a reminder fires, so the reminder doesn't re-fire every tick forever).
/// `None` clears it (a row with no interval should stop being due).
pub async fn set_next_billing(
    pool: &SqlitePool,
    hosting_id: &HostingId,
    next_billing_at: Option<i64>,
) -> Result<(), StateError> {
    sqlx::query("UPDATE hosting_profile_apply SET next_billing_at = ? WHERE hosting_id = ?")
        .bind(next_billing_at)
        .bind(hosting_id.as_str())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn get_apply(
    pool: &SqlitePool,
    hosting_id: &HostingId,
) -> Result<Option<ProfileApplyRow>, StateError> {
    let row: Option<(
        String,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<String>,
        i64,
        bool,
    )> = sqlx::query_as(
        "SELECT hosting_id, profile_id, price_minor, price_currency, price_interval,
                next_billing_at, slack_webhook, alert_emails, applied_at, price_pinned
         FROM hosting_profile_apply WHERE hosting_id = ?",
    )
    .bind(hosting_id.as_str())
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(
            hosting_id,
            profile_id,
            price_minor,
            price_currency,
            price_interval,
            next_billing_at,
            slack_webhook,
            alert_emails,
            applied_at,
            price_pinned,
        )| ProfileApplyRow {
            hosting_id: HostingId(hosting_id),
            profile_id,
            price_minor,
            price_currency,
            price_interval,
            next_billing_at,
            slack_webhook,
            alert_emails,
            applied_at,
            price_pinned,
        },
    ))
}

/// All LIVE hostings whose next billing is within `within_secs` of `now`.
/// Trashed sites are excluded — a site in the bin must stop generating billing
/// reminders.
pub async fn due_billings(
    pool: &SqlitePool,
    now: i64,
    within_secs: i64,
) -> Result<Vec<ProfileApplyRow>, StateError> {
    let rows: Vec<(
        String,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<String>,
        i64,
        bool,
    )> = sqlx::query_as(
        "SELECT a.hosting_id, a.profile_id, a.price_minor, a.price_currency, a.price_interval,
                a.next_billing_at, a.slack_webhook, a.alert_emails, a.applied_at, a.price_pinned
         FROM hosting_profile_apply a
           JOIN hostings h ON h.id = a.hosting_id
         WHERE a.next_billing_at IS NOT NULL AND a.next_billing_at <= ? AND h.state != 'trashed'
         ORDER BY a.next_billing_at",
    )
    .bind(now + within_secs)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                hosting_id,
                profile_id,
                price_minor,
                price_currency,
                price_interval,
                next_billing_at,
                slack_webhook,
                alert_emails,
                applied_at,
                price_pinned,
            )| ProfileApplyRow {
                hosting_id: HostingId(hosting_id),
                profile_id,
                price_minor,
                price_currency,
                price_interval,
                next_billing_at,
                slack_webhook,
                alert_emails,
                applied_at,
                price_pinned,
            },
        )
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::open_memory;

    #[tokio::test]
    async fn insert_then_list() {
        let pool = open_memory().await.expect("open");
        let p = NewProfile {
            name: "Pro".into(),
            description: "Mid-tier plan".into(),
            php_memory_mb: 512,
            php_max_exec_secs: 90,
            php_max_children: 20,
            php_max_requests: 2000,
            db_max_connections: 100,
            disk_hard_mb: Some(2048),
            bw_monthly_mb: Some(10_000),
            expiry_grace_days: 30,
            expiry_warning_offsets: "30,7,1".into(),
            price_minor: Some(19_900),
            price_currency: Some("CZK".into()),
            price_interval: Some("monthly".into()),
            slack_webhook: None,
            alert_emails: String::new(),
            wp_plugins: String::new(),
            wp_themes: String::new(),
            default_php_version: None,
            default_db_engine: None,
            quota_exceed_action: "suspend".into(),
            disk_soft_mb: Some(1024),
            mem_limit_mib: Some(256),
            backup_cadence: "custom".into(),
            backup_interval_days: 3,
            backup_keep_days: 30,
            backup_keep_last: 5,
        };
        let id = insert(&pool, &p, 100).await.expect("insert");
        assert!(id > 0);
        let all = list(&pool).await.expect("list");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "Pro");
        assert_eq!(all[0].price_minor, Some(19_900));
        assert_eq!(all[0].quota_exceed_action, "suspend");
        assert_eq!(all[0].disk_soft_mb, Some(1024));
        assert_eq!(all[0].mem_limit_mib, Some(256));
        assert_eq!(all[0].backup_cadence, "custom");
        // The custom-cadence + retention overrides must survive the round-trip:
        // a dropped bind here silently NULLs them (defaults to 0) and the
        // scheduler falls back to the node-wide cadence.
        assert_eq!(all[0].backup_interval_days, 3);
        assert_eq!(all[0].backup_keep_days, 30);
        assert_eq!(all[0].backup_keep_last, 5);
    }

    #[tokio::test]
    async fn update_persists_changes() {
        // Regression guard: update()'s bind chain must stay aligned with its SQL
        // placeholders. A missing bind makes the trailing params NULL, so the
        // statement becomes `WHERE id = NULL` and silently updates zero rows
        // while the caller still sees Ok — every profile edit a no-op.
        let pool = open_memory().await.expect("open");
        let id = insert(
            &pool,
            &NewProfile {
                name: "Pro".into(),
                php_memory_mb: 256,
                disk_hard_mb: Some(1024),
                disk_soft_mb: Some(512),
                mem_limit_mib: Some(128),
                quota_exceed_action: "notify".into(),
                ..Default::default()
            },
            100,
        )
        .await
        .expect("insert");

        update(
            &pool,
            id,
            &NewProfile {
                name: "Pro+".into(),
                php_memory_mb: 999,
                disk_hard_mb: Some(4096),
                disk_soft_mb: Some(3072),
                mem_limit_mib: Some(777),
                quota_exceed_action: "suspend".into(),
                ..Default::default()
            },
            200,
        )
        .await
        .expect("update");

        let row = get(&pool, id).await.expect("get").expect("row exists");
        assert_eq!(row.name, "Pro+");
        assert_eq!(row.php_memory_mb, 999);
        assert_eq!(row.disk_hard_mb, Some(4096));
        assert_eq!(row.disk_soft_mb, Some(3072));
        assert_eq!(row.mem_limit_mib, Some(777));
        assert_eq!(row.quota_exceed_action, "suspend");
        assert_eq!(row.updated_at, 200, "updated_at must advance, not go NULL");
    }

    #[tokio::test]
    async fn duplicate_name_rejected() {
        let pool = open_memory().await.expect("open");
        let p = NewProfile {
            name: "Basic".into(),
            ..Default::default()
        };
        insert(&pool, &p, 1).await.expect("first");
        assert!(insert(&pool, &p, 2).await.is_err());
    }
}

#[cfg(test)]
mod alert_email_tests {
    use super::*;
    use crate::db::open_memory;

    /// `hosting_profile_apply.hosting_id` is a foreign key into `hostings`,
    /// so an apply row needs a site to hang off.
    async fn seed_hosting(pool: &SqlitePool, id: &HostingId) {
        // `hostings.system_user_id` is itself a foreign key, so the site
        // needs a user before it can exist.
        sqlx::query(
            "INSERT INTO system_users (id, name, uid, home_dir, shell, created_at)
             VALUES (1000, 'test_user', 1000, '/home/test_user', '/usr/sbin/nologin', 100)",
        )
        .execute(pool)
        .await
        .expect("seed system user");
        crate::hostings::insert(
            pool,
            id,
            &format!("{}.example.cz", id.as_str()),
            1000,
            None,
            "/home/x/htdocs",
            100,
            None,
        )
        .await
        .expect("seed hosting");
    }

    fn profile_with_alerts(alerts: &str) -> NewProfile {
        NewProfile {
            name: "Klient XY".into(),
            expiry_warning_offsets: "30,7,1".into(),
            quota_exceed_action: "notify".into(),
            backup_cadence: "off".into(),
            alert_emails: alerts.into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn alert_addresses_round_trip_through_the_profile() {
        let pool = open_memory().await.expect("open");
        let id = insert(
            &pool,
            &profile_with_alerts("ops@klient.cz, it@klient.cz"),
            100,
        )
        .await
        .expect("insert");
        let got = get(&pool, id).await.expect("get").expect("row");
        assert_eq!(got.alert_emails, "ops@klient.cz, it@klient.cz");
    }

    /// A profile that has never named an address must read as empty, not as
    /// a NULL that panics the row decode — every profile predating migration
    /// 063 is in that state.
    #[tokio::test]
    async fn a_profile_without_addresses_reads_as_empty() {
        let pool = open_memory().await.expect("open");
        let id = insert(&pool, &profile_with_alerts(""), 100)
            .await
            .expect("insert");
        assert_eq!(
            get(&pool, id)
                .await
                .expect("get")
                .expect("row")
                .alert_emails,
            ""
        );
    }

    /// The snapshot is the whole point: deleting the profile sets
    /// `profile_id` NULL, and a live lookup would silently stop alerting the
    /// people this site's alerts were going to. Same guarantee migration 047
    /// gave the Slack webhook.
    #[tokio::test]
    async fn the_apply_snapshot_survives_deleting_the_profile() {
        let pool = open_memory().await.expect("open");
        let id = insert(&pool, &profile_with_alerts("ops@klient.cz"), 100)
            .await
            .expect("insert");
        let hosting = HostingId("h1".into());
        seed_hosting(&pool, &hosting).await;
        upsert_apply(
            &pool,
            &hosting,
            Some(id),
            None,
            None,
            None,
            None,
            None,
            Some("ops@klient.cz"),
            100,
        )
        .await
        .expect("apply");

        delete(&pool, id).await.expect("delete");

        let row = get_apply(&pool, &hosting)
            .await
            .expect("get_apply")
            .expect("row");
        assert_eq!(row.profile_id, None, "the FK should have gone NULL");
        assert_eq!(
            row.alert_emails.as_deref(),
            Some("ops@klient.cz"),
            "the addresses must outlive the profile"
        );
    }

    /// Re-applying replaces the snapshot — that is how an edited profile
    /// reaches sites already on it.
    #[tokio::test]
    async fn re_applying_updates_the_snapshot() {
        let pool = open_memory().await.expect("open");
        let hosting = HostingId("h1".into());
        seed_hosting(&pool, &hosting).await;
        for addrs in ["a@x.cz", "b@x.cz"] {
            upsert_apply(
                &pool,
                &hosting,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(addrs),
                100,
            )
            .await
            .expect("apply");
        }
        let row = get_apply(&pool, &hosting)
            .await
            .expect("get_apply")
            .expect("row");
        assert_eq!(row.alert_emails.as_deref(), Some("b@x.cz"));
    }

    /// A site that never had a profile can still be given a price; the row
    /// it creates carries no profile.
    #[tokio::test]
    async fn set_price_works_without_a_profile() {
        let pool = open_memory().await.expect("open");
        let hosting = HostingId("h1".into());
        seed_hosting(&pool, &hosting).await;
        set_price(
            &pool,
            &hosting,
            Some(240_000),
            Some("CZK"),
            Some("yearly"),
            Some(500),
            true,
            100,
        )
        .await
        .expect("set_price");
        let row = get_apply(&pool, &hosting).await.expect("get").expect("row");
        assert_eq!(row.profile_id, None);
        assert_eq!(row.price_minor, Some(240_000));
        assert_eq!(row.price_currency.as_deref(), Some("CZK"));
        assert_eq!(row.price_interval.as_deref(), Some("yearly"));
        assert_eq!(row.next_billing_at, Some(500));
        assert!(row.price_pinned);
    }

    /// Changing the price must not unlink the profile or lose the alert
    /// snapshot — the site is still on the same plan, it just costs more.
    #[tokio::test]
    async fn set_price_keeps_the_profile_link_and_snapshots() {
        let pool = open_memory().await.expect("open");
        let id = insert(&pool, &profile_with_alerts("ops@klient.cz"), 100)
            .await
            .expect("insert");
        let hosting = HostingId("h1".into());
        seed_hosting(&pool, &hosting).await;
        upsert_apply(
            &pool,
            &hosting,
            Some(id),
            Some(19_900),
            Some("CZK"),
            Some("monthly"),
            Some(300),
            Some("https://hooks.slack.com/x"),
            Some("ops@klient.cz"),
            100,
        )
        .await
        .expect("apply");
        set_price(
            &pool,
            &hosting,
            Some(200_000),
            Some("EUR"),
            Some("yearly"),
            Some(900),
            false,
            200,
        )
        .await
        .expect("set_price");
        let row = get_apply(&pool, &hosting).await.expect("get").expect("row");
        assert_eq!(row.profile_id, Some(id));
        assert_eq!(row.applied_at, 100, "a price edit is not a profile apply");
        assert_eq!(
            row.slack_webhook.as_deref(),
            Some("https://hooks.slack.com/x")
        );
        assert_eq!(row.alert_emails.as_deref(), Some("ops@klient.cz"));
        assert_eq!(row.price_minor, Some(200_000));
        assert_eq!(row.price_currency.as_deref(), Some("EUR"));
        assert_eq!(row.next_billing_at, Some(900));
        assert!(!row.price_pinned);
    }

    /// The pin belongs to the operator: a profile apply rewrites the price
    /// columns it is handed but never flips the pin.
    #[tokio::test]
    async fn upsert_apply_leaves_the_pin_alone() {
        let pool = open_memory().await.expect("open");
        let hosting = HostingId("h1".into());
        seed_hosting(&pool, &hosting).await;
        set_price(
            &pool,
            &hosting,
            Some(1),
            Some("CZK"),
            Some("yearly"),
            None,
            true,
            100,
        )
        .await
        .expect("set_price");
        upsert_apply(
            &pool,
            &hosting,
            None,
            Some(1),
            Some("CZK"),
            Some("yearly"),
            None,
            None,
            None,
            200,
        )
        .await
        .expect("apply");
        let row = get_apply(&pool, &hosting).await.expect("get").expect("row");
        assert!(row.price_pinned);
    }
}

/// One live hosting with whatever price row it has — see [`billing_rows`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct BillingHostingRow {
    pub hosting_id: String,
    pub domain: String,
    pub state: String,
    pub profile_id: Option<i64>,
    pub price_minor: Option<i64>,
    pub price_currency: Option<String>,
    pub price_interval: Option<String>,
    pub next_billing_at: Option<i64>,
    pub applied_at: Option<i64>,
}

/// Every LIVE hosting, priced or not, with its price snapshot and billing
/// clock — the read behind the payments calendar and the price list.
///
/// A LEFT JOIN on purpose: a site with no price row must still be listed,
/// or the price list would show an unpriced site as no site at all. Trashed
/// sites are left out for the same reason `due_billings` leaves them out;
/// suspended ones stay, because suspension is not cancellation.
pub async fn billing_rows(pool: &SqlitePool) -> Result<Vec<BillingHostingRow>, StateError> {
    let rows: Vec<BillingHostingRow> = sqlx::query_as(
        "SELECT h.id AS hosting_id, h.domain, h.state,
                a.profile_id, a.price_minor, a.price_currency, a.price_interval,
                a.next_billing_at, a.applied_at
           FROM hostings h
           LEFT JOIN hosting_profile_apply a ON a.hosting_id = h.id
          WHERE h.state != 'trashed'
          ORDER BY h.domain",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}
