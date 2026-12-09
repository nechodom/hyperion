//! The operator's own calendar entries (migration 094). Master only.

use crate::db::StateError;
use hyperion_types::{CalendarEntry, CalendarEntryInput};
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    name: String,
    kind: String,
    date: String,
    repeat: String,
    amount_minor: Option<i64>,
    currency: Option<String>,
    note: String,
    created_at: i64,
}

impl From<Row> for CalendarEntry {
    fn from(r: Row) -> Self {
        CalendarEntry {
            id: r.id,
            name: r.name,
            kind: r.kind,
            date: r.date,
            repeat: r.repeat,
            amount_minor: r.amount_minor,
            currency: r.currency,
            note: r.note,
            created_at: r.created_at,
        }
    }
}

/// Every entry, by first date then name.
pub async fn list(pool: &SqlitePool) -> Result<Vec<CalendarEntry>, StateError> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, name, kind, date, repeat, amount_minor, currency, note, created_at
           FROM calendar_entries ORDER BY date, name, id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(Into::into).collect())
}

/// Add every row, or none of them.
pub async fn insert_all(
    pool: &SqlitePool,
    rows: &[CalendarEntryInput],
    now: i64,
) -> Result<(), StateError> {
    let mut tx = pool.begin().await?;
    for r in rows {
        sqlx::query(
            "INSERT INTO calendar_entries
                (name, kind, date, repeat, amount_minor, currency, note, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&r.name)
        .bind(&r.kind)
        .bind(&r.date)
        .bind(&r.repeat)
        .bind(r.amount_minor)
        .bind(&r.currency)
        .bind(&r.note)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Replace one entry. `false` when no entry has that id.
pub async fn update(
    pool: &SqlitePool,
    id: i64,
    r: &CalendarEntryInput,
) -> Result<bool, StateError> {
    let done = sqlx::query(
        "UPDATE calendar_entries
            SET name = ?, kind = ?, date = ?, repeat = ?, amount_minor = ?, currency = ?, note = ?
          WHERE id = ?",
    )
    .bind(&r.name)
    .bind(&r.kind)
    .bind(&r.date)
    .bind(&r.repeat)
    .bind(r.amount_minor)
    .bind(&r.currency)
    .bind(&r.note)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// `false` when no entry has that id.
pub async fn delete(pool: &SqlitePool, id: i64) -> Result<bool, StateError> {
    let done = sqlx::query("DELETE FROM calendar_entries WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() > 0)
}
