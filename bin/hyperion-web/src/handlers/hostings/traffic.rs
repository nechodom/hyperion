//! Traffic by country card.

use super::*;

#[derive(Template)]
#[template(path = "_hosting_traffic_card.html")]
pub(super) struct TrafficCardTpl {
    pub(super) rows: Vec<hyperion_types::CountryTraffic>,
    pub(super) hours: i64,
    pub(super) error: Option<String>,
}

/// GET /hostings/:selector/traffic-panel — requests by country.
///
/// Lazy, like the other expensive cards: it parses the site's whole access
/// log, which is not something the detail page should wait on.
///
/// Every failure renders the card WITH the reason rather than a status
/// code — the placeholder it replaces is a spinner, and HTMX does not swap
/// on a non-2xx, so an error status would leave that spinner turning
/// forever.
pub async fn get_traffic_panel(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    axum::extract::Query(q): axum::extract::Query<TrafficPanelQuery>,
) -> Result<Response, AppError> {
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    let card = |rows: Vec<hyperion_types::CountryTraffic>, error: Option<String>| {
        Html(
            TrafficCardTpl { rows, hours, error }
                .render()
                .unwrap_or_default(),
        )
        .into_response()
    };
    let sel = match parse_selector(&selector) {
        Ok(s) => s,
        Err(e) => {
            return Ok(card(
                vec![],
                Some(format!("could not read the selector: {e}")),
            ))
        }
    };
    let (detail, owner) = match find_hosting_anywhere(&state, sel.clone()).await {
        Ok(v) => v,
        Err(e) => {
            return Ok(card(
                vec![],
                Some(format!("could not look up this site: {e}")),
            ))
        }
    };
    if require_hosting_access(
        &state,
        &ctx,
        detail.id.as_str(),
        false,
        Capability::HostingView,
    )
    .await
    .is_err()
    {
        return Ok(card(vec![], Some("not permitted".into())));
    }
    // The access log lives on the OWNING node, so the parse has to happen
    // there — shipping the log to the master would move gigabytes to answer
    // a page load.
    match crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::HostingCountryTraffic { sel, hours },
    )
    .await
    {
        Ok(RpcResponse::HostingCountryTraffic(rows)) => Ok(card(rows, None)),
        Ok(RpcResponse::Error(e)) => Ok(card(vec![], Some(e.to_string()))),
        Ok(_) => Ok(card(
            vec![],
            Some("unexpected response from the server".into()),
        )),
        Err(e) => Ok(card(vec![], Some(e.to_string()))),
    }
}

#[derive(serde::Deserialize)]
pub struct TrafficPanelQuery {
    pub hours: Option<i64>,
}

// ── Requests over time ───────────────────────────────────────────────────

/// Days the chart on a website's Activity tab covers.
const DAILY_DAYS: i64 = 14;
/// Hours its shorter view covers.
const HOURLY_HOURS: i64 = 24;

// The drawing, in the SVG's own units (viewBox 0 0 1040 200).
const PLOT_LEFT: f64 = 44.0;
const PLOT_RIGHT: f64 = 1030.0;
const PLOT_TOP: f64 = 20.0;
const PLOT_BASE: f64 = 160.0;
/// Corner of a bar's top, and the least a counted, non-empty bar stands.
const BAR_RADIUS: f64 = 4.0;
const BAR_MIN: f64 = 2.0;

/// Which of the two views is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum VisitRange {
    /// One bar per day, 14 days.
    Days,
    /// One bar per hour, 24 hours.
    Hours,
}

impl VisitRange {
    fn parse(s: Option<&str>) -> Self {
        match s {
            Some("24h") => VisitRange::Hours,
            _ => VisitRange::Days,
        }
    }
    pub(super) fn is_hours(&self) -> bool {
        matches!(self, VisitRange::Hours)
    }
}

/// One bar: a day or an hour.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct VisitMark {
    /// "Sat 22 Nov" or "14:00 to 15:00"; "today" / "this hour" for the last.
    pub(super) label: String,
    /// The short text under the bar, empty where none is drawn.
    pub(super) axis: String,
    pub(super) requests: i64,
    /// False where the server holds no count: before the website existed,
    /// or while the server was not counting. Not the same as zero.
    pub(super) known: bool,
    /// The whole column, for the pointer.
    pub(super) slot_x: f64,
    pub(super) slot_w: f64,
    /// Middle of the column, for texts.
    pub(super) mid_x: f64,
    /// The bar's outline; empty when there is nothing to draw.
    pub(super) path: String,
    /// What the pointer shows.
    pub(super) tip: String,
}

/// The chart as the template draws it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct VisitChart {
    pub(super) marks: Vec<VisitMark>,
    /// The top of the scale and its half, already written out.
    pub(super) y_max: String,
    pub(super) y_mid: String,
    pub(super) total: String,
    /// Label and figure of the fullest bar, when anything was counted.
    pub(super) busiest: Option<(String, String)>,
    /// Where the fullest bar's figure is written: x, y.
    pub(super) peak: Option<(f64, f64, String)>,
    /// How many bars have a count behind them.
    pub(super) known: usize,
}

impl VisitChart {
    /// The fullest bar, drawn a little stronger than the rest.
    pub(super) fn is_peak(&self, m: &VisitMark) -> bool {
        // The peak's figure is written at the middle of its column, and no
        // two columns share a middle.
        self.peak.as_ref().is_some_and(|p| p.0 == m.mid_x)
    }
}

/// 2410 as "2 410": groups of three, kept together by no-break spaces.
pub(super) fn group_int(n: i64) -> String {
    let digits = n.abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push('\u{a0}');
        }
        out.push(c);
    }
    if n < 0 {
        out.insert(0, '-');
    }
    out
}

/// The top of the scale: the next round figure at or above `v` whose half is
/// a whole number too, so both axis labels are plain.
pub(super) fn nice_ceiling(v: i64) -> i64 {
    if v <= 2 {
        return 2;
    }
    if v <= 4 {
        return 4;
    }
    let mut pow = 1i64;
    loop {
        // ×10 gives 10, 20, 40, 50, 100; ×100 adds 250.
        let mut steps = vec![pow, 2 * pow, 4 * pow, 5 * pow, 10 * pow];
        if pow >= 100 {
            steps.push(pow * 5 / 2);
            steps.sort_unstable();
        }
        if let Some(s) = steps.into_iter().find(|s| *s >= v && s % 2 == 0) {
            return s;
        }
        pow = pow.saturating_mul(10);
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// A bar standing on the baseline with a rounded top, as an SVG path.
fn bar_path(x: f64, w: f64, h: f64) -> String {
    let (x, w, h) = (round1(x), round1(w), round1(h));
    let top = round1(PLOT_BASE - h);
    if h < BAR_RADIUS * 2.0 {
        // Too short for corners.
        return format!("M{x} {PLOT_BASE}V{top}h{w}V{PLOT_BASE}z");
    }
    let r = BAR_RADIUS;
    format!(
        "M{x} {PLOT_BASE}V{}a{r} {r} 0 0 1 {r}-{r}h{}a{r} {r} 0 0 1 {r} {r}V{PLOT_BASE}z",
        round1(top + r),
        round1(w - 2.0 * r),
    )
}

/// `YYYY-MM-DD-HH` (a `hosting_usage` period, UTC) as the unix second the
/// hour starts.
pub(super) fn period_start(period: &str) -> Option<i64> {
    chrono::NaiveDateTime::parse_from_str(&format!("{period}:00:00"), "%Y-%m-%d-%H:%M:%S")
        .ok()
        .map(|d| d.and_utc().timestamp())
}

fn fmt_offset(ts: i64, offset_secs: i64, fmt: &str) -> String {
    chrono::DateTime::from_timestamp(ts + offset_secs, 0)
        .map(|d| d.format(fmt).to_string())
        .unwrap_or_default()
}

/// Lay hourly counts out as the chart. `hours` is `(start of a UTC hour,
/// requests)` in any order; `offset_secs` is the panel's distance from UTC,
/// so a day is the day the reader lives in.
///
/// An hour the server has no row for is unknown, and a day is known as soon
/// as one of its hours is.
pub(super) fn visit_chart(
    hours: &[(i64, i64)],
    range: VisitRange,
    now: i64,
    offset_secs: i64,
) -> VisitChart {
    // (label, axis text or empty, requests, known)
    let mut cols: Vec<(String, String, i64, bool)> = Vec::new();
    match range {
        VisitRange::Hours => {
            let this_hour = now - now.rem_euclid(3600);
            for i in 0..HOURLY_HOURS {
                let start = this_hour - (HOURLY_HOURS - 1 - i) * 3600;
                let hit = hours.iter().find(|(h, _)| *h == start);
                let from = fmt_offset(start, offset_secs, "%H:%M");
                let last = i == HOURLY_HOURS - 1;
                let label = if last {
                    "this hour".to_string()
                } else {
                    format!(
                        "{from} to {}",
                        fmt_offset(start + 3600, offset_secs, "%H:%M")
                    )
                };
                let axis = if last {
                    "now".to_string()
                } else if i % 6 == 0 {
                    from
                } else {
                    String::new()
                };
                cols.push((label, axis, hit.map_or(0, |(_, n)| *n), hit.is_some()));
            }
        }
        VisitRange::Days => {
            let day_of = |ts: i64| (ts + offset_secs).div_euclid(86_400);
            let today = day_of(now);
            for i in 0..DAILY_DAYS {
                let day = today - (DAILY_DAYS - 1 - i);
                let in_day: Vec<i64> = hours
                    .iter()
                    .filter(|(h, _)| day_of(*h) == day)
                    .map(|(_, n)| *n)
                    .collect();
                let last = i == DAILY_DAYS - 1;
                let label = if last {
                    "today".to_string()
                } else {
                    fmt_offset(day * 86_400, 0, "%a %-d %b")
                };
                let axis = if last {
                    "today".to_string()
                } else if i == 0 || i == DAILY_DAYS / 2 {
                    fmt_offset(day * 86_400, 0, "%-d %b")
                } else {
                    String::new()
                };
                cols.push((label, axis, in_day.iter().sum(), !in_day.is_empty()));
            }
        }
    }

    let n = cols.len() as f64;
    let slot = (PLOT_RIGHT - PLOT_LEFT) / n;
    let bar_w = match range {
        VisitRange::Days => 36.0,
        VisitRange::Hours => 22.0,
    };
    let most = cols.iter().map(|c| c.2).max().unwrap_or(0);
    let y_max = nice_ceiling(most);
    let marks: Vec<VisitMark> = cols
        .iter()
        .enumerate()
        .map(|(i, (label, axis, requests, known))| {
            let slot_x = PLOT_LEFT + slot * i as f64;
            let mid_x = slot_x + slot / 2.0;
            let h = if *requests > 0 {
                ((*requests as f64 / y_max as f64) * (PLOT_BASE - PLOT_TOP)).max(BAR_MIN)
            } else {
                0.0
            };
            let figure = if !*known {
                "not counted".to_string()
            } else if *requests == 1 {
                "1 request".to_string()
            } else {
                format!("{} requests", group_int(*requests))
            };
            VisitMark {
                label: label.clone(),
                axis: axis.clone(),
                requests: *requests,
                known: *known,
                slot_x: round1(slot_x),
                slot_w: round1(slot),
                mid_x: round1(mid_x),
                path: if h > 0.0 {
                    bar_path(mid_x - bar_w / 2.0, bar_w, h)
                } else {
                    String::new()
                },
                tip: format!("{label}: {figure}"),
            }
        })
        .collect();
    let peak_mark = marks
        .iter()
        .filter(|m| m.known && m.requests > 0)
        .max_by_key(|m| m.requests);
    let busiest = peak_mark.map(|m| (m.label.clone(), group_int(m.requests)));
    let peak = peak_mark.map(|m| {
        let h = (m.requests as f64 / y_max as f64) * (PLOT_BASE - PLOT_TOP);
        (
            m.mid_x,
            round1((PLOT_BASE - h - 6.0).max(12.0)),
            group_int(m.requests),
        )
    });
    VisitChart {
        known: marks.iter().filter(|m| m.known).count(),
        total: group_int(marks.iter().map(|m| m.requests).sum()),
        y_max: group_int(y_max),
        y_mid: group_int(y_max / 2),
        busiest,
        peak,
        marks,
    }
}

#[derive(Template)]
#[template(path = "_hosting_daily_card.html")]
pub(super) struct DailyCardTpl {
    /// The website's id, for the range buttons.
    pub(super) selector: String,
    pub(super) range: VisitRange,
    /// `None`: the website's server did not answer.
    pub(super) chart: Option<VisitChart>,
}

impl DailyCardTpl {
    fn hours(&self) -> bool {
        self.range.is_hours()
    }
    /// "day" / "hour", for the sentences.
    fn unit(&self) -> &'static str {
        if self.hours() {
            "hour"
        } else {
            "day"
        }
    }
    fn span(&self) -> &'static str {
        if self.hours() {
            "24 hours"
        } else {
            "14 days"
        }
    }
}

#[derive(serde::Deserialize)]
pub struct DailyPanelQuery {
    /// `24h` for the hourly view; anything else is the 14 days.
    pub range: Option<String>,
}

/// The panel's distance from UTC right now, in seconds.
fn local_offset_secs(now: i64) -> i64 {
    use chrono::{Local, Offset, TimeZone};
    Local
        .timestamp_opt(now, 0)
        .single()
        .map(|d| d.offset().fix().local_minus_utc() as i64)
        .unwrap_or(0)
}

/// GET /hostings/:selector/daily-panel[?range=24h] — requests per day for
/// two weeks, or per hour for a day.
///
/// Read from the hourly counts every server already keeps per website
/// (`hosting_usage`, filled from the website's visitor log every five
/// minutes), in one question to the owning server. A server that does not
/// answer gets a card that says so; somebody who may not see the website
/// gets nothing.
pub async fn get_daily_panel(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    axum::extract::Query(q): axum::extract::Query<DailyPanelQuery>,
) -> Result<Response, AppError> {
    let empty = || Ok(Html(String::new()).into_response());
    let Ok(sel) = parse_selector(&selector) else {
        return empty();
    };
    let Ok((detail, owner)) = find_hosting_anywhere(&state, sel).await else {
        return empty();
    };
    if require_hosting_access(
        &state,
        &ctx,
        detail.id.as_str(),
        false,
        Capability::HostingView,
    )
    .await
    .is_err()
    {
        return empty();
    }
    let range = VisitRange::parse(q.range.as_deref());
    let now = hyperion_types::now_secs();
    // Fifteen days of hours: the fourteen drawn, and the part of the oldest
    // one that a shifted day boundary reaches back into.
    let answer = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::HostingUsage {
            sel: HostingSelector::Id(detail.id.clone()),
            limit: (DAILY_DAYS + 1) * 24,
        },
    )
    .await;
    let chart = match answer {
        Ok(RpcResponse::HostingUsage(rows)) => {
            let hours: Vec<(i64, i64)> = rows
                .iter()
                .filter_map(|b| period_start(&b.period).map(|h| (h, b.php_requests)))
                .collect();
            Some(visit_chart(&hours, range, now, local_offset_secs(now)))
        }
        _ => None,
    };
    Ok(Html(
        DailyCardTpl {
            selector: detail.id.as_str().to_string(),
            range,
            chart,
        }
        .render()?,
    )
    .into_response())
}

#[cfg(test)]
mod daily_tests {
    use super::*;

    /// 2026-12-09 10:20:30 UTC, a Wednesday.
    const NOW: i64 = 1_796_811_630;
    const THIS_HOUR: i64 = NOW - NOW % 3600;

    #[test]
    fn a_period_is_the_start_of_its_utc_hour() {
        assert_eq!(period_start("2026-12-09-10"), Some(THIS_HOUR));
        assert_eq!(period_start("2026-12-09-00"), Some(THIS_HOUR - 10 * 3600));
        assert_eq!(period_start("nonsense"), None);
        assert_eq!(period_start(""), None);
    }

    #[test]
    fn the_scale_ends_on_a_round_figure_with_a_whole_half() {
        for (v, want) in [
            (0, 2),
            (1, 2),
            (3, 4),
            (5, 10),
            (11, 20),
            (21, 40),
            (41, 50),
            (99, 100),
            (101, 200),
            (2410, 2500),
            (2501, 4000),
            (9000, 10_000),
        ] {
            assert_eq!(nice_ceiling(v), want, "{v}");
            assert_eq!(nice_ceiling(v) % 2, 0);
        }
        assert_eq!(group_int(2410), "2\u{a0}410");
        assert_eq!(group_int(999), "999");
        assert_eq!(group_int(1_250_000), "1\u{a0}250\u{a0}000");
    }

    #[test]
    fn fourteen_days_sum_their_hours_and_today_is_last() {
        // Today 10:00 and 09:00, yesterday 23:00 UTC.
        let hours = [
            (THIS_HOUR, 5),
            (THIS_HOUR - 3600, 7),
            (THIS_HOUR - 11 * 3600, 100),
        ];
        let c = visit_chart(&hours, VisitRange::Days, NOW, 0);
        assert_eq!(c.marks.len(), 14);
        let (today, yesterday) = (&c.marks[13], &c.marks[12]);
        assert_eq!((today.label.as_str(), today.requests), ("today", 12));
        assert_eq!(
            (yesterday.label.as_str(), yesterday.requests),
            ("Tue 8 Dec", 100)
        );
        assert_eq!(today.tip, "today: 12 requests");
        assert_eq!(c.known, 2);
        assert_eq!(c.total, "112");
        assert_eq!(c.busiest, Some(("Tue 8 Dec".into(), "100".into())));
        assert_eq!(c.y_max, "100");
        assert_eq!(c.y_mid, "50");
        // Twelve days nothing was counted on: unknown, no bar, said so.
        assert!(c.marks[..12].iter().all(|m| !m.known && m.path.is_empty()));
        assert_eq!(c.marks[0].tip, "Thu 26 Nov: not counted");
        // The fullest bar reaches the top of the plot; bars stand in order.
        assert!(yesterday.path.starts_with("M"), "{}", yesterday.path);
        assert!(yesterday.path.contains("V24a4 4"), "{}", yesterday.path);
        assert!(c.marks.windows(2).all(|w| w[0].slot_x < w[1].slot_x));
        assert_eq!(c.marks[0].axis, "26 Nov");
        assert_eq!(c.marks[13].axis, "today");
    }

    #[test]
    fn a_day_is_the_readers_day_not_the_utc_one() {
        // 23:00 UTC yesterday is already today two hours east of UTC.
        let hours = [(THIS_HOUR - 11 * 3600, 100)];
        let utc = visit_chart(&hours, VisitRange::Days, NOW, 0);
        assert_eq!((utc.marks[12].requests, utc.marks[13].requests), (100, 0));
        let east = visit_chart(&hours, VisitRange::Days, NOW, 2 * 3600);
        assert_eq!((east.marks[12].requests, east.marks[13].requests), (0, 100));
        // Every hour lands in exactly one day, whatever the offset.
        for off in [-5 * 3600, 0, 3600, 2 * 3600] {
            let all: Vec<(i64, i64)> = (0..24 * 13).map(|k| (THIS_HOUR - k * 3600, 1)).collect();
            let c = visit_chart(&all, VisitRange::Days, NOW, off);
            assert_eq!(
                c.marks.iter().map(|m| m.requests).sum::<i64>(),
                24 * 13,
                "{off}"
            );
        }
    }

    #[test]
    fn twenty_four_hours_end_with_the_running_one() {
        let hours = [
            (THIS_HOUR, 3),
            (THIS_HOUR - 3600, 40),
            // Exactly 24 hours ago: one hour too old for the chart.
            (THIS_HOUR - 24 * 3600, 999),
            (THIS_HOUR - 23 * 3600, 0),
        ];
        let c = visit_chart(&hours, VisitRange::Hours, NOW, 3600);
        assert_eq!(c.marks.len(), 24);
        assert_eq!(c.marks[23].label, "this hour");
        assert_eq!(c.marks[23].requests, 3);
        assert_eq!(c.marks[22].label, "10:00 to 11:00", "local time, UTC+1");
        assert_eq!(c.marks[22].tip, "10:00 to 11:00: 40 requests");
        // Counted and empty is a zero, not a gap.
        assert!(c.marks[0].known && c.marks[0].requests == 0 && c.marks[0].path.is_empty());
        assert_eq!(c.marks[0].tip, "12:00 to 13:00: 0 requests");
        assert!(!c.marks[1].known);
        assert_eq!(c.total, "43");
        assert_eq!(c.known, 3);
        assert_eq!(c.marks[0].axis, "12:00");
        assert_eq!(c.marks[6].axis, "18:00");
        assert_eq!(c.marks[23].axis, "now");
        assert_eq!(c.marks[5].axis, "");
    }

    #[test]
    fn a_tiny_count_still_shows_and_nothing_counted_has_no_peak() {
        let c = visit_chart(
            &[(THIS_HOUR, 1), (THIS_HOUR - 3600, 5000)],
            VisitRange::Hours,
            NOW,
            0,
        );
        assert!(!c.marks[23].path.is_empty(), "one request is not invisible");
        assert_eq!(c.marks[23].tip, "this hour: 1 request");
        let none = visit_chart(&[], VisitRange::Days, NOW, 0);
        assert_eq!(none.known, 0);
        assert!(none.busiest.is_none() && none.peak.is_none());
        assert!(none.marks.iter().all(|m| m.path.is_empty()));
    }

    fn render(range: VisitRange, chart: Option<VisitChart>) -> String {
        DailyCardTpl {
            selector: "01HX".into(),
            range,
            chart,
        }
        .render()
        .expect("render")
    }

    #[test]
    fn the_card_draws_bars_a_tooltip_per_bar_and_the_same_numbers_as_a_table() {
        let hours: Vec<(i64, i64)> = (0..24 * 14)
            .map(|k| (THIS_HOUR - k * 3600, 10 + (k % 7) * 3))
            .collect();
        let html = render(
            VisitRange::Days,
            Some(visit_chart(&hours, VisitRange::Days, NOW, 0)),
        );
        assert!(html.contains(r#"id="daily""#));
        assert!(html.contains("Requests per day, last 14 days"));
        assert!(
            html.contains(r#"<svg class="vis-svg" role="img""#),
            "{html}"
        );
        assert!(html.contains("aria-label=\"Requests per day for the last 14 days"));
        assert_eq!(html.matches(r#"class="vis-bar""#).count(), 14);
        assert_eq!(html.matches("data-tip=").count(), 14);
        assert!(html.contains(r#"data-tip="today: "#));
        // The table carries every bar's figure.
        assert_eq!(html.matches("<tr><td>").count(), 14);
        assert!(html.contains("Show the numbers as a table"));
        // The switch: this view pressed, the other one a request away.
        assert!(html.contains(r#"hx-get="/hostings/01HX/daily-panel?range=24h""#));
        assert!(html.contains(r#"aria-pressed="true">14 days"#), "{html}");
        // Text is drawn in text colours; only the bars carry the series one.
        assert!(
            !html.contains("fill=\"#"),
            "no colour is written into the drawing"
        );

        let html = render(
            VisitRange::Hours,
            Some(visit_chart(&hours, VisitRange::Hours, NOW, 0)),
        );
        assert!(html.contains("Requests per hour, last 24 hours"));
        assert_eq!(html.matches(r#"class="vis-bar""#).count(), 24);
        assert!(html.contains(r#"aria-pressed="true">24 hours"#), "{html}");
        assert!(html.contains("this hour"));
    }

    #[test]
    fn nothing_counted_and_no_answer_are_said_in_plain_words() {
        let html = render(
            VisitRange::Days,
            Some(visit_chart(&[], VisitRange::Days, NOW, 0)),
        );
        assert!(html.contains("Nothing has been counted for this website yet."));
        assert!(!html.contains("<svg"));
        // The switch stays, so the other view is still a click away.
        assert!(html.contains("range=24h"));

        let html = render(VisitRange::Days, None);
        assert!(html.contains("did not answer"), "{html}");
        assert!(!html.contains("<svg"));

        // One day in: the chart is drawn and says why it is mostly empty.
        let html = render(
            VisitRange::Days,
            Some(visit_chart(&[(THIS_HOUR, 4)], VisitRange::Days, NOW, 0)),
        );
        assert!(html.contains("<svg"));
        assert!(html.contains("Counting started recently"), "{html}");
        assert_eq!(html.matches(r#"class="vis-bar""#).count(), 1);
    }
}
