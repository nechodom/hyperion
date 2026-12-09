//! Per-hosting monitoring config + samples.

use crate::db::StateError;
use hyperion_types::HostingId;
use sqlx::SqlitePool;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorConfig {
    pub hosting_id: HostingId,
    pub domain: String,
    pub enabled: bool,
    pub url_path: String,
    pub interval_secs: i64,
    pub alert_after_fails: i64,
    pub alert_email: Option<String>,
    pub alert_slack_webhook: Option<String>,
    pub alert_webhook_url: Option<String>,
    pub consecutive_fails: i64,
    pub last_alert_at: Option<i64>,
    pub alert_state: String,
}

/// All hostings where `monitor_enabled = 1`. Joins the monitor columns
/// from `hostings` for the agent's monitor_tick to walk.
pub async fn list_enabled(pool: &SqlitePool) -> Result<Vec<MonitorConfig>, StateError> {
    let rows: Vec<(
        String,
        String,
        i64,
        Option<String>,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
        Option<i64>,
        String,
    )> = sqlx::query_as(
        "SELECT id, domain, monitor_enabled, monitor_url_path, monitor_interval_secs,
                monitor_alert_after_fails, monitor_alert_email,
                monitor_alert_slack_webhook, monitor_alert_webhook_url,
                monitor_consecutive_fails, monitor_last_alert_at, monitor_alert_state
         FROM hostings
         WHERE monitor_enabled = 1 AND state = 'active'",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                domain,
                enabled,
                url_path,
                interval_secs,
                alert_after,
                ae,
                asw,
                awu,
                fails,
                last_at,
                state,
            )| MonitorConfig {
                hosting_id: HostingId(id),
                domain,
                enabled: enabled != 0,
                url_path: url_path.unwrap_or_else(|| "/".into()),
                interval_secs: interval_secs.unwrap_or(300).clamp(60, 3600),
                alert_after_fails: alert_after.unwrap_or(3).max(1),
                alert_email: ae,
                alert_slack_webhook: asw,
                alert_webhook_url: awu,
                consecutive_fails: fails,
                last_alert_at: last_at,
                alert_state: state,
            },
        )
        .collect())
}

/// Look up the monitor config for one hosting (used by the detail
/// page form to prefill). Returns None when the hosting doesn't exist.
pub async fn get(pool: &SqlitePool, id: &HostingId) -> Result<Option<MonitorConfig>, StateError> {
    let row: Option<(
        String,
        String,
        i64,
        Option<String>,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
        Option<i64>,
        String,
    )> = sqlx::query_as(
        "SELECT id, domain, monitor_enabled, monitor_url_path, monitor_interval_secs,
                monitor_alert_after_fails, monitor_alert_email,
                monitor_alert_slack_webhook, monitor_alert_webhook_url,
                monitor_consecutive_fails, monitor_last_alert_at, monitor_alert_state
         FROM hostings WHERE id = ?",
    )
    .bind(id.as_str())
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(
            rid,
            domain,
            enabled,
            url_path,
            interval_secs,
            alert_after,
            ae,
            asw,
            awu,
            fails,
            last_at,
            state,
        )| MonitorConfig {
            hosting_id: HostingId(rid),
            domain,
            enabled: enabled != 0,
            url_path: url_path.unwrap_or_else(|| "/".into()),
            interval_secs: interval_secs.unwrap_or(300).clamp(60, 3600),
            alert_after_fails: alert_after.unwrap_or(3).max(1),
            alert_email: ae,
            alert_slack_webhook: asw,
            alert_webhook_url: awu,
            consecutive_fails: fails,
            last_alert_at: last_at,
            alert_state: state,
        },
    ))
}

/// Persist the operator-set fields. `None` clears the column — EXCEPT for the
/// Slack webhook, which is a secret and therefore has three states.
///
/// The webhook is never sent back to the browser (it is a bearer credential:
/// whoever holds it can post as that app), so the form cannot echo it into a
/// `value=` the way it does for the e-mail and the generic webhook. That means
/// an empty field is not a request to clear it — the operator simply was not
/// shown it. Binding NULL for "empty" silently destroyed the integration every
/// time anyone saved the monitor form for an unrelated reason, while the page
/// promised "leave blank to keep".
///
/// So: `Set(v)` writes, `Clear` writes NULL, and `Keep` leaves the column
/// exactly as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretField<'a> {
    Keep,
    Clear,
    Set(&'a str),
}

#[allow(clippy::too_many_arguments)]
pub async fn set_config(
    pool: &SqlitePool,
    id: &HostingId,
    enabled: bool,
    url_path: Option<&str>,
    interval_secs: Option<i64>,
    alert_after_fails: Option<i64>,
    alert_email: Option<&str>,
    alert_slack_webhook: SecretField<'_>,
    alert_webhook_url: Option<&str>,
    now: i64,
) -> Result<(), StateError> {
    // `Keep` leaves the column out of the SET list entirely rather than
    // reading-then-writing it: no round trip, and no window in which a
    // concurrent write could be clobbered by a stale value.
    let slack_sql = match alert_slack_webhook {
        SecretField::Keep => "",
        _ => "monitor_alert_slack_webhook = ?,",
    };
    let sql = format!(
        "UPDATE hostings
         SET monitor_enabled = ?,
             monitor_url_path = ?,
             monitor_interval_secs = ?,
             monitor_alert_after_fails = ?,
             monitor_alert_email = ?,
             {slack_sql}
             monitor_alert_webhook_url = ?,
             updated_at = ?
         WHERE id = ?"
    );
    let mut q = sqlx::query(&sql)
        .bind(if enabled { 1 } else { 0 })
        .bind(url_path)
        .bind(interval_secs)
        .bind(alert_after_fails)
        .bind(alert_email);
    match alert_slack_webhook {
        SecretField::Keep => {}
        SecretField::Clear => q = q.bind(None::<&str>),
        SecretField::Set(v) => q = q.bind(Some(v)),
    }
    q.bind(alert_webhook_url)
        .bind(now)
        .bind(id.as_str())
        .execute(pool)
        .await?;
    Ok(())
}

/// Write only the alert channels — the e-mail list and (unless `Keep`) the
/// Slack webhook — and leave every other monitor column alone. Profile apply
/// uses this, so it never re-sends on/off, path or interval it did not read.
pub async fn set_alert_channels(
    pool: &SqlitePool,
    id: &HostingId,
    alert_email: Option<&str>,
    alert_slack_webhook: SecretField<'_>,
    now: i64,
) -> Result<(), StateError> {
    let slack_sql = match alert_slack_webhook {
        SecretField::Keep => "",
        _ => "monitor_alert_slack_webhook = ?,",
    };
    let sql = format!(
        "UPDATE hostings
         SET monitor_alert_email = ?,
             {slack_sql}
             updated_at = ?
         WHERE id = ?"
    );
    let mut q = sqlx::query(&sql).bind(alert_email);
    match alert_slack_webhook {
        SecretField::Keep => {}
        SecretField::Clear => q = q.bind(None::<&str>),
        SecretField::Set(v) => q = q.bind(Some(v)),
    }
    q.bind(now).bind(id.as_str()).execute(pool).await?;
    Ok(())
}

/// Bump the consecutive-failure counter. Returns the new value.
pub async fn record_fail(pool: &SqlitePool, id: &HostingId) -> Result<i64, StateError> {
    sqlx::query(
        "UPDATE hostings SET monitor_consecutive_fails = monitor_consecutive_fails + 1 WHERE id = ?",
    )
    .bind(id.as_str())
    .execute(pool)
    .await?;
    let (n,): (i64,) =
        sqlx::query_as("SELECT monitor_consecutive_fails FROM hostings WHERE id = ?")
            .bind(id.as_str())
            .fetch_one(pool)
            .await?;
    Ok(n)
}

/// Reset consecutive fails on success.
pub async fn reset_streak(pool: &SqlitePool, id: &HostingId) -> Result<(), StateError> {
    sqlx::query("UPDATE hostings SET monitor_consecutive_fails = 0 WHERE id = ?")
        .bind(id.as_str())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn set_alert_state(
    pool: &SqlitePool,
    id: &HostingId,
    state: &str,
    last_alert_at: Option<i64>,
) -> Result<(), StateError> {
    if let Some(t) = last_alert_at {
        sqlx::query(
            "UPDATE hostings SET monitor_alert_state = ?, monitor_last_alert_at = ? WHERE id = ?",
        )
        .bind(state)
        .bind(t)
        .bind(id.as_str())
        .execute(pool)
        .await?;
    } else {
        sqlx::query("UPDATE hostings SET monitor_alert_state = ? WHERE id = ?")
            .bind(state)
            .bind(id.as_str())
            .execute(pool)
            .await?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorSample {
    pub id: i64,
    pub hosting_id: HostingId,
    pub sampled_at: i64,
    pub success: bool,
    pub http_status: Option<i64>,
    pub response_ms: i64,
    pub error_message: Option<String>,
}

pub async fn insert_sample(
    pool: &SqlitePool,
    id: &HostingId,
    sampled_at: i64,
    success: bool,
    http_status: Option<i64>,
    response_ms: i64,
    error_message: Option<&str>,
) -> Result<(), StateError> {
    sqlx::query(
        "INSERT INTO monitor_samples
         (hosting_id, sampled_at, success, http_status, response_ms, error_message)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(id.as_str())
    .bind(sampled_at)
    .bind(if success { 1 } else { 0 })
    .bind(http_status)
    .bind(response_ms)
    .bind(error_message)
    .execute(pool)
    .await?;
    Ok(())
}

/// Last N samples for a hosting, oldest first (charting order).
pub async fn history(
    pool: &SqlitePool,
    id: &HostingId,
    limit: i64,
) -> Result<Vec<MonitorSample>, StateError> {
    let limit = limit.clamp(1, 2000);
    let rows: Vec<(i64, String, i64, i64, Option<i64>, i64, Option<String>)> = sqlx::query_as(
        "SELECT id, hosting_id, sampled_at, success, http_status, response_ms, error_message
         FROM monitor_samples
         WHERE hosting_id = ?
         ORDER BY sampled_at DESC
         LIMIT ?",
    )
    .bind(id.as_str())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let mut out: Vec<MonitorSample> = rows
        .into_iter()
        .map(|(id, hid, at, s, hs, ms, e)| MonitorSample {
            id,
            hosting_id: HostingId(hid),
            sampled_at: at,
            success: s != 0,
            http_status: hs,
            response_ms: ms,
            error_message: e,
        })
        .collect();
    out.reverse();
    Ok(out)
}

/// One UTC hour of one hosting's uptime check, rolled up from the samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorHourRow {
    pub hosting_id: HostingId,
    /// Start of the hour, unix seconds (a multiple of 3600).
    pub hour_start: i64,
    pub samples: i64,
    pub ok: i64,
    /// Mean response of the successful samples; 0 when there is none.
    pub avg_ms: i64,
}

/// Every hosting's samples from `since` on, one row per hosting and UTC
/// hour, ordered by hosting then hour. One round for the whole node: the
/// Monitoring page draws a bar per hour for every check at once.
///
/// An hour is half-open, `[hour, hour + 3600)`: a sample on the boundary
/// belongs to the hour it starts. Hours without a sample have no row.
pub async fn hours_since(pool: &SqlitePool, since: i64) -> Result<Vec<MonitorHourRow>, StateError> {
    // NOTE: exactly ONE positional bind (`since`).
    let rows: Vec<(String, i64, i64, i64, Option<f64>)> = sqlx::query_as(
        "SELECT hosting_id,
                (sampled_at / 3600) * 3600 AS hour_start,
                COUNT(*),
                COALESCE(SUM(success), 0),
                AVG(CASE WHEN success = 1 THEN response_ms END)
         FROM monitor_samples
         WHERE sampled_at >= ?
         GROUP BY hosting_id, hour_start
         ORDER BY hosting_id, hour_start",
    )
    .bind(since)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(hosting_id, hour_start, samples, ok, avg)| MonitorHourRow {
                hosting_id: HostingId(hosting_id),
                hour_start,
                samples,
                ok,
                avg_ms: avg.map_or(0, |a| a.round() as i64),
            },
        )
        .collect())
}

pub async fn prune_older_than(pool: &SqlitePool, cutoff_at: i64) -> Result<u64, StateError> {
    let r = sqlx::query("DELETE FROM monitor_samples WHERE sampled_at < ?")
        .bind(cutoff_at)
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::open_memory;

    async fn fresh_hosting(pool: &SqlitePool, name: &str) -> HostingId {
        // Use the byte sum so a single-letter username doesn't collide
        // with another single-letter username via the same UID.
        let uid: i64 = 2000 + name.bytes().map(|b| b as i64).sum::<i64>();
        let suid = crate::system_users::insert(pool, name, uid, &format!("/h/{name}"), "/x", 1)
            .await
            .expect("user");
        let id = HostingId::new_v7();
        crate::hostings::insert(pool, &id, &format!("{name}.cz"), suid, None, "/x", 1, None)
            .await
            .expect("hosting");
        // Move to active so list_enabled finds it.
        crate::hostings::set_state(pool, &id, hyperion_types::HostingState::Active, 2)
            .await
            .expect("active");
        id
    }

    #[tokio::test]
    async fn default_monitor_is_disabled() {
        let pool = open_memory().await.expect("open");
        let id = fresh_hosting(&pool, "example").await;
        let cfg = get(&pool, &id).await.expect("get").expect("present");
        assert!(!cfg.enabled);
        assert_eq!(cfg.url_path, "/");
        assert_eq!(cfg.interval_secs, 300);
        assert_eq!(cfg.alert_after_fails, 3);
        assert_eq!(cfg.alert_state, "ok");
    }

    /// The bug this three-state exists for: the webhook is a secret, so the
    /// form cannot echo it back, so an empty field is not a request to delete
    /// it. Binding NULL for "empty" meant that saving the monitor card to
    /// change the interval — or anything else — silently destroyed the Slack
    /// integration, while the page promised "leave blank to keep".
    #[tokio::test]
    async fn keep_leaves_the_webhook_alone_and_clear_removes_it() {
        let pool = open_memory().await.expect("open");
        let id = fresh_hosting(&pool, "keepme").await;
        let hook = "https://hooks.slack.com/services/A/B/C";
        set_config(
            &pool,
            &id,
            true,
            Some("/"),
            Some(60),
            Some(3),
            None,
            SecretField::Set(hook),
            None,
            10,
        )
        .await
        .expect("set");

        // An unrelated edit — a different interval, nothing about Slack.
        set_config(
            &pool,
            &id,
            true,
            Some("/"),
            Some(300),
            Some(3),
            None,
            SecretField::Keep,
            None,
            20,
        )
        .await
        .expect("keep");
        let cfg = get(&pool, &id).await.expect("get").expect("present");
        assert_eq!(cfg.interval_secs, 300, "the unrelated edit must apply");
        assert_eq!(
            cfg.alert_slack_webhook.as_deref(),
            Some(hook),
            "saving the card must not delete the webhook"
        );

        // Removing is explicit, and it works.
        set_config(
            &pool,
            &id,
            true,
            Some("/"),
            Some(300),
            Some(3),
            None,
            SecretField::Clear,
            None,
            30,
        )
        .await
        .expect("clear");
        let cfg = get(&pool, &id).await.expect("get").expect("present");
        assert!(cfg.alert_slack_webhook.is_none(), "Remove must remove");
    }

    #[tokio::test]
    async fn set_config_round_trips() {
        let pool = open_memory().await.expect("open");
        let id = fresh_hosting(&pool, "x").await;
        set_config(
            &pool,
            &id,
            true,
            Some("/health"),
            Some(120),
            Some(5),
            Some("ops@example.cz"),
            SecretField::Set("https://hooks.slack.com/services/A/B/C"),
            None,
            10,
        )
        .await
        .expect("set");
        let cfg = get(&pool, &id).await.expect("get").expect("present");
        assert!(cfg.enabled);
        assert_eq!(cfg.url_path, "/health");
        assert_eq!(cfg.interval_secs, 120);
        assert_eq!(cfg.alert_after_fails, 5);
        assert_eq!(cfg.alert_email.as_deref(), Some("ops@example.cz"));
        assert_eq!(
            cfg.alert_slack_webhook.as_deref(),
            Some("https://hooks.slack.com/services/A/B/C")
        );
        assert!(cfg.alert_webhook_url.is_none());
    }

    #[tokio::test]
    async fn list_enabled_only_returns_active_with_flag() {
        let pool = open_memory().await.expect("open");
        let a = fresh_hosting(&pool, "a").await;
        let b = fresh_hosting(&pool, "b").await;
        set_config(
            &pool,
            &a,
            true,
            None,
            None,
            None,
            None,
            SecretField::Keep,
            None,
            1,
        )
        .await
        .expect("a");
        // b stays disabled.
        let _ = b;
        let enabled = list_enabled(&pool).await.expect("list");
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].hosting_id, a);
    }

    #[tokio::test]
    async fn streak_record_and_reset() {
        let pool = open_memory().await.expect("open");
        let id = fresh_hosting(&pool, "x").await;
        let n1 = record_fail(&pool, &id).await.expect("fail 1");
        assert_eq!(n1, 1);
        let n2 = record_fail(&pool, &id).await.expect("fail 2");
        assert_eq!(n2, 2);
        reset_streak(&pool, &id).await.expect("reset");
        let cfg = get(&pool, &id).await.expect("get").expect("present");
        assert_eq!(cfg.consecutive_fails, 0);
    }

    #[tokio::test]
    async fn samples_history_ascending() {
        let pool = open_memory().await.expect("open");
        let id = fresh_hosting(&pool, "x").await;
        for ts in [300, 100, 200] {
            insert_sample(&pool, &id, ts, true, Some(200), 10, None)
                .await
                .expect("insert");
        }
        let hist = history(&pool, &id, 10).await.expect("hist");
        let ts: Vec<i64> = hist.iter().map(|s| s.sampled_at).collect();
        assert_eq!(ts, vec![100, 200, 300]);
    }

    #[tokio::test]
    async fn alert_state_set_round_trips() {
        let pool = open_memory().await.expect("open");
        let id = fresh_hosting(&pool, "x").await;
        set_alert_state(&pool, &id, "alerting", Some(500))
            .await
            .expect("alerting");
        let cfg = get(&pool, &id).await.expect("get").expect("present");
        assert_eq!(cfg.alert_state, "alerting");
        assert_eq!(cfg.last_alert_at, Some(500));
        set_alert_state(&pool, &id, "ok", None).await.expect("ok");
        let cfg = get(&pool, &id).await.expect("get").expect("present");
        assert_eq!(cfg.alert_state, "ok");
    }

    /// 2026-12-09 10:00:00 UTC, the start of an hour.
    const H: i64 = 1_796_810_400;

    async fn sample(pool: &SqlitePool, id: &HostingId, at: i64, ok: bool, ms: i64) {
        insert_sample(pool, id, at, ok, ok.then_some(200), ms, None)
            .await
            .expect("sample");
    }

    #[tokio::test]
    async fn hours_are_utc_half_open_and_a_boundary_sample_starts_its_hour() {
        let pool = open_memory().await.expect("open");
        let id = fresh_hosting(&pool, "hours").await;
        assert_eq!(H % 3600, 0);
        // The last second of 09:xx, then 10:00:00 exactly, then 10:59:59.
        sample(&pool, &id, H - 1, true, 100).await;
        sample(&pool, &id, H, true, 200).await;
        sample(&pool, &id, H + 3599, false, 5000).await;
        // 11:00:00 opens the next hour.
        sample(&pool, &id, H + 3600, true, 400).await;

        let rows = hours_since(&pool, H - 3600).await.expect("hours");
        let got: Vec<(i64, i64, i64, i64)> = rows
            .iter()
            .map(|r| (r.hour_start, r.samples, r.ok, r.avg_ms))
            .collect();
        assert_eq!(
            got,
            vec![
                (H - 3600, 1, 1, 100),
                // The failed sample counts, but not towards the speed.
                (H, 2, 1, 200),
                (H + 3600, 1, 1, 400),
            ]
        );
        assert!(rows.iter().all(|r| r.hosting_id == id));
    }

    #[tokio::test]
    async fn hours_leave_out_older_samples_and_keep_sites_apart() {
        let pool = open_memory().await.expect("open");
        let a = fresh_hosting(&pool, "alpha").await;
        let b = fresh_hosting(&pool, "bravo").await;
        sample(&pool, &a, H - 1, true, 100).await; // before `since`
        sample(&pool, &a, H + 10, true, 100).await;
        sample(&pool, &a, H + 70, true, 300).await;
        sample(&pool, &b, H + 10, false, 0).await;

        let rows = hours_since(&pool, H).await.expect("hours");
        assert_eq!(rows.len(), 2);
        let of = |id: &HostingId| rows.iter().find(|r| &r.hosting_id == id).expect("row");
        assert_eq!((of(&a).samples, of(&a).ok, of(&a).avg_ms), (2, 2, 200));
        // An hour of nothing but failures has no speed, not a zero-second one.
        assert_eq!((of(&b).samples, of(&b).ok, of(&b).avg_ms), (1, 0, 0));
        // A site that never ran a check has no row at all.
        assert!(hours_since(&pool, H + 7200)
            .await
            .expect("hours")
            .is_empty());
    }

    #[tokio::test]
    async fn pruning_takes_the_hours_with_the_samples() {
        let pool = open_memory().await.expect("open");
        let id = fresh_hosting(&pool, "prune").await;
        sample(&pool, &id, H + 5, true, 100).await;
        sample(&pool, &id, H + 3605, true, 100).await;
        assert_eq!(hours_since(&pool, 0).await.expect("hours").len(), 2);
        let gone = prune_older_than(&pool, H + 3600).await.expect("prune");
        assert_eq!(gone, 1);
        let left = hours_since(&pool, 0).await.expect("hours");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].hour_start, H + 3600);
    }
}
