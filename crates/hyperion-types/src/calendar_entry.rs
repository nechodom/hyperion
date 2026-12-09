//! The operator's own entries on the payments calendar: hostings paid for
//! somewhere else, domains, licences, one-off dates.
//!
//! Hyperion knows nothing about these beyond what was typed or imported.
//! They are shown, summed and exported; nothing is ever sent or charged for
//! them.

use chrono::{Months, NaiveDate};
use serde::{Deserialize, Serialize};

/// Longest name / note kept, in characters.
pub const NAME_MAX: usize = 120;
pub const NOTE_MAX: usize = 500;
/// Most rows one import may carry.
pub const IMPORT_MAX_ROWS: usize = 2000;

pub const KIND_HOSTING: &str = "hosting";
pub const KIND_EVENT: &str = "event";

/// What the operator types or imports. Every field is text or a plain
/// number so a form, a CSV row and the wire all carry the same thing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CalendarEntryInput {
    pub name: String,
    /// `hosting` (a website hosted elsewhere) or `event`.
    pub kind: String,
    /// First (or only) date, `YYYY-MM-DD`.
    pub date: String,
    /// `none` / `monthly` / `quarterly` / `yearly`.
    pub repeat: String,
    /// Minor units. `None` = no amount (a plain date).
    #[serde(default)]
    pub amount_minor: Option<i64>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub note: String,
}

/// A stored entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEntry {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub date: String,
    pub repeat: String,
    #[serde(default)]
    pub amount_minor: Option<i64>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub created_at: i64,
}

/// One change to the stored entries. Every operation answers with the full
/// list afterwards, so the page never renders from a stale copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CalendarEntriesOp {
    List,
    /// `id = None` adds, `Some` replaces that entry.
    Save {
        id: Option<i64>,
        input: CalendarEntryInput,
    },
    Delete {
        id: i64,
    },
    /// All rows or none: one bad row refuses the whole import.
    Import {
        rows: Vec<CalendarEntryInput>,
    },
}

fn repeat_months(repeat: &str) -> Option<u32> {
    match repeat {
        "monthly" => Some(1),
        "quarterly" => Some(3),
        "yearly" => Some(12),
        _ => None,
    }
}

impl CalendarEntryInput {
    /// The entry as it will be stored — trimmed, lower-cased where case does
    /// not matter — or the reason it is refused, in words an operator can
    /// act on.
    pub fn validated(&self) -> Result<Self, String> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return Err("a name is needed".into());
        }
        if name.chars().count() > NAME_MAX {
            return Err(format!("the name is longer than {NAME_MAX} characters"));
        }
        if name.chars().any(char::is_control) {
            return Err("the name holds a control character".into());
        }
        let kind = match self.kind.trim().to_ascii_lowercase().as_str() {
            "" | KIND_HOSTING | "external" | "webhosting" => KIND_HOSTING,
            KIND_EVENT => KIND_EVENT,
            other => return Err(format!("kind \"{other}\" is not hosting or event")),
        }
        .to_string();
        let date = parse_date(&self.date)
            .ok_or_else(|| format!("date \"{}\" is not YYYY-MM-DD", self.date.trim()))?;
        if !(2000..=2100).contains(&chrono::Datelike::year(&date)) {
            return Err("the date is outside 2000–2100".into());
        }
        let repeat = match self.repeat.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "once" | "no" => "none",
            "monthly" | "month" => "monthly",
            "quarterly" | "quarter" => "quarterly",
            "yearly" | "year" | "annual" | "annually" => "yearly",
            other => {
                return Err(format!(
                    "repeat \"{other}\" is not none, monthly, quarterly or yearly"
                ))
            }
        }
        .to_string();
        let currency = self
            .currency
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_string);
        let (amount_minor, currency) = match (self.amount_minor, currency) {
            (None, _) => (None, None),
            (Some(a), _) if a < 0 => return Err("the amount must not be negative".into()),
            (Some(_), None) => return Err("an amount needs a currency".into()),
            (Some(a), Some(c)) => {
                if c.chars().count() > 8 || c.chars().any(|ch| ch.is_control() || ch == ',') {
                    return Err(format!("currency \"{c}\" is not a currency code"));
                }
                // ISO letters are stored upper-case so "czk" and "CZK" sum
                // together; anything else (Kč) is kept as typed.
                let c = if c.chars().all(|ch| ch.is_ascii_alphabetic()) {
                    c.to_ascii_uppercase()
                } else {
                    c
                };
                (Some(a), Some(c))
            }
        };
        let note = self.note.trim().to_string();
        if note.chars().count() > NOTE_MAX {
            return Err(format!("the note is longer than {NOTE_MAX} characters"));
        }
        Ok(Self {
            name,
            kind,
            date: date.format("%Y-%m-%d").to_string(),
            repeat,
            amount_minor,
            currency,
            note,
        })
    }
}

/// `YYYY-MM-DD`, also `D.M.YYYY` (how a Czech spreadsheet writes it).
pub fn parse_date(s: &str) -> Option<NaiveDate> {
    let s = s.trim();
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .or_else(|_| NaiveDate::parse_from_str(&s.replace(' ', ""), "%d.%m.%Y"))
        .ok()
}

/// A typed amount → minor units. Accepts `199`, `199.5`, `199,50`,
/// `1 990,00`; refuses more than two decimals rather than rounding money.
pub fn parse_amount(s: &str) -> Result<Option<i64>, String> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '\u{a0}')
        .collect();
    if cleaned.is_empty() {
        return Ok(None);
    }
    let bad = || format!("amount \"{}\" is not a number", s.trim());
    let cleaned = cleaned.replace(',', ".");
    let (whole, frac) = cleaned.split_once('.').unwrap_or((&cleaned, ""));
    if whole.is_empty()
        || !whole.chars().all(|c| c.is_ascii_digit())
        || !frac.chars().all(|c| c.is_ascii_digit())
        || frac.len() > 2
        || whole.len() > 12
    {
        return Err(bad());
    }
    let whole: i64 = whole.parse().map_err(|_| bad())?;
    let frac: i64 = format!("{frac:0<2}").parse().map_err(|_| bad())?;
    Ok(Some(whole * 100 + frac))
}

impl CalendarEntry {
    pub fn first_date(&self) -> Option<NaiveDate> {
        parse_date(&self.date)
    }

    /// The amount over one year. `None` for a one-off or an entry with no
    /// amount — a one-off is not a yearly cost.
    pub fn yearly_minor(&self) -> Option<i64> {
        let per_year = i64::from(12 / repeat_months(&self.repeat)?);
        self.amount_minor?.checked_mul(per_year)
    }

    /// Every date this entry falls on in `[from, to)`.
    ///
    /// Repeats follow the calendar, unlike Hyperion's own 30-day clocks: a
    /// yearly entry lands on the same day every year, a monthly one on the
    /// same day of every month. A day the month does not have (the 31st,
    /// 29 February) falls on that month's last day, and the NEXT one goes
    /// back to the original day — each date is counted from the first, not
    /// from the one before it.
    pub fn dates_between(&self, from: NaiveDate, to: NaiveDate) -> Vec<NaiveDate> {
        let Some(first) = self.first_date() else {
            return Vec::new();
        };
        let in_range = |d: NaiveDate| d >= from && d < to;
        let Some(step) = repeat_months(&self.repeat) else {
            return if in_range(first) {
                vec![first]
            } else {
                Vec::new()
            };
        };
        // Start a step before `from` so clamping can never skip the first hit.
        let months_between = |a: NaiveDate, b: NaiveDate| {
            use chrono::Datelike;
            (b.year() - a.year()) * 12 + b.month() as i32 - a.month() as i32
        };
        let mut k = (months_between(first, from).max(0) as u32 / step).saturating_sub(1);
        let mut out = Vec::new();
        while let Some(d) = first.checked_add_months(Months::new(k * step)) {
            if d >= to {
                break;
            }
            if in_range(d) {
                out.push(d);
            }
            k += 1;
        }
        out
    }

    /// The first date on or after `from`.
    pub fn next_on_or_after(&self, from: NaiveDate) -> Option<NaiveDate> {
        // 13 months ahead covers one whole cycle of the longest repeat.
        let to = from.checked_add_months(Months::new(13))?;
        self.dates_between(from, to).into_iter().next()
    }
}

// ── CSV import ──────────────────────────────────────────────────────────

/// Split CSV text into records of fields. Quoted fields may hold the
/// delimiter, doubled quotes and line breaks. Blank lines are dropped.
fn csv_records(text: &str, delim: char) -> Vec<(usize, Vec<String>)> {
    let mut out = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut line = 1usize;
    let mut start = 1usize;
    let mut chars = text.chars().peekable();
    let mut flush = |fields: &mut Vec<String>, cur: &mut String, start: usize| {
        fields.push(std::mem::take(cur));
        if fields.iter().any(|f| !f.trim().is_empty()) {
            out.push((start, std::mem::take(fields)));
        } else {
            fields.clear();
        }
    };
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cur.push('"');
                }
                '"' => quoted = false,
                '\n' => {
                    line += 1;
                    cur.push(c);
                }
                _ => cur.push(c),
            }
            continue;
        }
        match c {
            '"' if cur.trim().is_empty() => {
                cur.clear();
                quoted = true;
            }
            '\r' => {}
            '\n' => {
                flush(&mut fields, &mut cur, start);
                line += 1;
                start = line;
            }
            c if c == delim => fields.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    flush(&mut fields, &mut cur, start);
    out
}

/// One refused line of an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvRowError {
    /// 1-based line in the pasted text.
    pub line: usize,
    pub message: String,
}

/// Read an import: a header line naming the columns, then one entry per
/// line. Returns the valid rows AND every refused line, so a preview can
/// show both; the caller saves only when the errors are empty.
///
/// Columns, in any order: `name`, `kind`, `date`, `repeat`, `amount`,
/// `currency`, `note`. The calendar's own exports are accepted as they are:
/// `domain` reads as the name, `interval` as the repeat, `next_payment` as
/// the date and `item` as the note. Comma or semicolon separated.
pub fn parse_entries_csv(text: &str) -> (Vec<CalendarEntryInput>, Vec<CsvRowError>) {
    let text = text.trim_start_matches('\u{feff}');
    let header_line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let delim = if header_line.matches(';').count() > header_line.matches(',').count() {
        ';'
    } else {
        ','
    };
    let mut records = csv_records(text, delim).into_iter();
    let Some((hline, header)) = records.next() else {
        return (
            Vec::new(),
            vec![CsvRowError {
                line: 1,
                message: "nothing to import".into(),
            }],
        );
    };
    let col = |names: &[&str]| {
        header
            .iter()
            .position(|h| names.contains(&h.trim().to_ascii_lowercase().as_str()))
    };
    let (c_name, c_kind, c_date, c_repeat, c_amount, c_currency, c_note) = (
        col(&["name", "domain"]),
        col(&["kind"]),
        col(&["date", "next_payment"]),
        col(&["repeat", "interval"]),
        col(&["amount"]),
        col(&["currency"]),
        col(&["note", "item"]),
    );
    let mut errors = Vec::new();
    if c_name.is_none() || c_date.is_none() {
        errors.push(CsvRowError {
            line: hline,
            message: "the first line must name the columns, with at least \"name\" and \"date\""
                .into(),
        });
        return (Vec::new(), errors);
    }
    let mut rows = Vec::new();
    for (line, rec) in records {
        if rows.len() + errors.len() >= IMPORT_MAX_ROWS {
            errors.push(CsvRowError {
                line,
                message: format!("more than {IMPORT_MAX_ROWS} rows — split the file"),
            });
            break;
        }
        // A spreadsheet-safe export prefixes a leading = + - @ with an
        // apostrophe; take it off again so a round trip is lossless.
        let get = |i: Option<usize>| {
            let v = i.and_then(|i| rec.get(i)).map_or("", |s| s.trim());
            match v.strip_prefix('\'') {
                Some(rest) if rest.starts_with(['=', '+', '-', '@']) => rest.to_string(),
                _ => v.to_string(),
            }
        };
        let amount_minor = match parse_amount(&get(c_amount)) {
            Ok(a) => a,
            Err(message) => {
                errors.push(CsvRowError { line, message });
                continue;
            }
        };
        let kind = get(c_kind);
        let input = CalendarEntryInput {
            name: get(c_name),
            // No kind column: an amount means a hosting bill, none an event.
            kind: if kind.is_empty() && amount_minor.is_none() {
                KIND_EVENT.into()
            } else {
                kind
            },
            date: get(c_date),
            repeat: get(c_repeat),
            amount_minor,
            currency: Some(get(c_currency)),
            note: get(c_note),
        };
        match input.validated() {
            Ok(v) => rows.push(v),
            Err(message) => errors.push(CsvRowError { line, message }),
        }
    }
    if rows.is_empty() && errors.is_empty() {
        errors.push(CsvRowError {
            line: hline,
            message: "no rows under the header".into(),
        });
    }
    (rows, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    fn entry(date: &str, repeat: &str, amount: Option<i64>) -> CalendarEntry {
        CalendarEntry {
            id: 1,
            name: "x".into(),
            kind: KIND_HOSTING.into(),
            date: date.into(),
            repeat: repeat.into(),
            amount_minor: amount,
            currency: amount.map(|_| "CZK".into()),
            note: String::new(),
            created_at: 0,
        }
    }

    fn input(name: &str, date: &str) -> CalendarEntryInput {
        CalendarEntryInput {
            name: name.into(),
            kind: "hosting".into(),
            date: date.into(),
            repeat: "yearly".into(),
            amount_minor: Some(120_000),
            currency: Some("czk".into()),
            note: String::new(),
        }
    }

    #[test]
    fn a_yearly_entry_lands_on_the_same_day_every_year() {
        let e = entry("2026-03-15", "yearly", Some(1));
        assert_eq!(
            e.dates_between(d(2026, 1, 1), d(2029, 1, 1)),
            vec![d(2026, 3, 15), d(2027, 3, 15), d(2028, 3, 15)]
        );
        // Nothing before its first date.
        assert!(e.dates_between(d(2025, 1, 1), d(2026, 3, 15)).is_empty());
    }

    #[test]
    fn the_31st_falls_on_the_last_day_and_then_returns() {
        let e = entry("2026-01-31", "monthly", Some(1));
        assert_eq!(
            e.dates_between(d(2026, 1, 1), d(2026, 5, 1)),
            vec![
                d(2026, 1, 31),
                d(2026, 2, 28),
                d(2026, 3, 31),
                d(2026, 4, 30)
            ]
        );
        // A window that opens after the clamped day still finds the next one.
        assert_eq!(
            e.dates_between(d(2026, 3, 1), d(2026, 4, 1)),
            vec![d(2026, 3, 31)]
        );
    }

    #[test]
    fn a_far_window_does_not_walk_from_the_first_date() {
        let e = entry("2000-01-31", "monthly", None);
        assert_eq!(
            e.dates_between(d(2099, 2, 1), d(2099, 3, 1)),
            vec![d(2099, 2, 28)]
        );
        let q = entry("2026-01-10", "quarterly", None);
        assert_eq!(
            q.dates_between(d(2026, 6, 1), d(2027, 1, 1)),
            vec![d(2026, 7, 10), d(2026, 10, 10)]
        );
    }

    #[test]
    fn a_one_off_is_one_date_and_no_yearly_cost() {
        let e = entry("2026-12-24", "none", Some(50_000));
        assert_eq!(
            e.dates_between(d(2026, 12, 1), d(2027, 1, 1)),
            vec![d(2026, 12, 24)]
        );
        assert!(e.dates_between(d(2027, 12, 1), d(2028, 1, 1)).is_empty());
        assert_eq!(e.yearly_minor(), None);
        assert_eq!(
            entry("2026-01-01", "monthly", Some(100)).yearly_minor(),
            Some(1200)
        );
        assert_eq!(
            entry("2026-01-01", "quarterly", Some(100)).yearly_minor(),
            Some(400)
        );
        assert_eq!(entry("2026-01-01", "yearly", None).yearly_minor(), None);
        assert_eq!(
            entry("2026-01-31", "monthly", None).next_on_or_after(d(2026, 2, 28)),
            Some(d(2026, 2, 28))
        );
    }

    #[test]
    fn validation_normalises_and_refuses() {
        let v = input("  klient.cz – Wedos ", "5.3.2027")
            .validated()
            .expect("ok");
        assert_eq!(v.name, "klient.cz – Wedos");
        assert_eq!(v.date, "2027-03-05");
        assert_eq!(v.currency.as_deref(), Some("CZK"));

        let mut e = input("x", "2026-01-01");
        e.amount_minor = None;
        e.currency = Some("CZK".into());
        e.kind = "event".into();
        e.repeat = String::new();
        let v = e.validated().expect("event without amount");
        assert_eq!((v.currency, v.repeat.as_str()), (None, "none"));

        let mut kc = input("x", "2026-01-01");
        kc.currency = Some("Kč".into());
        assert_eq!(kc.validated().unwrap().currency.as_deref(), Some("Kč"));

        for (bad, why) in [
            (input("", "2026-01-01"), "name"),
            (input("x", "2026-02-30"), "date"),
            (input("x", "1999-01-01"), "outside"),
            (input("x", "soon"), "date"),
        ] {
            let err = bad.validated().expect_err(why);
            assert!(err.contains(why), "{err}");
        }
        let mut no_cur = input("x", "2026-01-01");
        no_cur.currency = None;
        assert!(no_cur.validated().unwrap_err().contains("currency"));
        let mut neg = input("x", "2026-01-01");
        neg.amount_minor = Some(-1);
        assert!(neg.validated().is_err());
        let mut kind = input("x", "2026-01-01");
        kind.kind = "domain".into();
        assert!(kind.validated().unwrap_err().contains("kind"));
        let mut rep = input("x", "2026-01-01");
        rep.repeat = "weekly".into();
        assert!(rep.validated().unwrap_err().contains("repeat"));
    }

    #[test]
    fn amounts_are_read_without_rounding() {
        assert_eq!(parse_amount("199"), Ok(Some(19_900)));
        assert_eq!(parse_amount("199.5"), Ok(Some(19_950)));
        assert_eq!(parse_amount("1 990,00"), Ok(Some(199_000)));
        assert_eq!(parse_amount("1\u{a0}990.05"), Ok(Some(199_005)));
        assert_eq!(parse_amount("  "), Ok(None));
        for bad in ["12.345", "abc", "-5", "1.2.3", ".5", "1e3"] {
            assert!(parse_amount(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn csv_reads_quotes_semicolons_and_reports_bad_lines() {
        let text = "\u{feff}name;kind;date;repeat;amount;currency;note\n\
                    \"Wedos; klient.cz\";hosting;2027-01-15;yearly;1 200,00;czk;\"said \"\"ok\"\"\"\n\
                    \n\
                    Audit;event;1.6.2027;;;;\n\
                    bad;hosting;2027-13-01;yearly;10;CZK;\n\
                    worse;hosting;2027-01-01;yearly;ten;CZK;\n";
        let (rows, errors) = parse_entries_csv(text);
        assert_eq!(rows.len(), 2, "{errors:?}");
        assert_eq!(rows[0].name, "Wedos; klient.cz");
        assert_eq!(rows[0].amount_minor, Some(120_000));
        assert_eq!(rows[0].currency.as_deref(), Some("CZK"));
        assert_eq!(rows[0].note, "said \"ok\"");
        assert_eq!(
            (rows[1].kind.as_str(), rows[1].date.as_str()),
            ("event", "2027-06-01")
        );
        assert_eq!(rows[1].amount_minor, None);
        let lines: Vec<usize> = errors.iter().map(|e| e.line).collect();
        assert_eq!(lines, vec![5, 6], "{errors:?}");
        assert!(errors[0].message.contains("date") && errors[1].message.contains("amount"));
    }

    #[test]
    fn the_calendars_own_export_imports_back() {
        let text = "date,domain,server,item,amount,currency,interval\n\
                    2026-12-05,\"'=cmd.cz\",\"s1\",\"Hosting\",199.00,\"CZK\",\"monthly\"\n\
                    2026-12-24,\"Vánoce\",\"\",\"Event\",,\"\",\"none\"\n";
        let (rows, errors) = parse_entries_csv(text);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(rows[0].name, "=cmd.cz");
        assert_eq!(
            (
                rows[0].kind.as_str(),
                rows[0].repeat.as_str(),
                rows[0].amount_minor
            ),
            ("hosting", "monthly", Some(19_900))
        );
        assert_eq!(rows[0].note, "Hosting");
        assert_eq!(
            (rows[1].kind.as_str(), rows[1].repeat.as_str()),
            ("event", "none")
        );
    }

    #[test]
    fn a_file_without_the_needed_columns_is_refused_whole() {
        let (rows, errors) = parse_entries_csv("foo,bar\n1,2\n");
        assert!(rows.is_empty());
        assert!(errors[0].message.contains("name"));
        let (_, errors) = parse_entries_csv("   \n");
        assert_eq!(errors[0].message, "nothing to import");
        let (_, errors) = parse_entries_csv("name,date\n");
        assert_eq!(errors[0].message, "no rows under the header");
    }

    #[test]
    fn an_old_client_entry_still_decodes() {
        let e: CalendarEntry = serde_json::from_str(
            r#"{"id":1,"name":"a","kind":"event","date":"2026-01-01","repeat":"none"}"#,
        )
        .expect("decode");
        assert!(e.amount_minor.is_none() && e.note.is_empty());
    }
}
