-- The operator's own entries on the payments calendar: hostings paid for
-- elsewhere, domains, licences, one-off dates.
--
-- Master only; empty everywhere else. Nothing reads these but the panel's
-- Calendar tab — no tick, no reminder, no charge.

CREATE TABLE calendar_entries (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL,
    -- 'hosting' (a website hosted elsewhere) | 'event'
    kind          TEXT    NOT NULL DEFAULT 'hosting',
    -- First (or only) date as a calendar day, YYYY-MM-DD. A day, not an
    -- instant: it must not move when the panel's time zone does.
    date          TEXT    NOT NULL,
    -- 'none' | 'monthly' | 'quarterly' | 'yearly', by the calendar.
    repeat        TEXT    NOT NULL DEFAULT 'none',
    -- Minor units; NULL = a plain date with no amount.
    amount_minor  INTEGER,
    currency      TEXT,
    note          TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL
);

CREATE INDEX calendar_entries_date ON calendar_entries(date);
