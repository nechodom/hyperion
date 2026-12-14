//! Tests for `service::billing`.

use super::*;

/// The spolchemie.cz announcement: a 2 150 CZK/year hosting with a
/// 1 500 CZK/month plan printed "2150,00 CZK (yearly)" as THE price,
/// "1500.00" in the other format, raw English cycles, and no total.
#[test]
fn billing_prices_read_like_an_invoice() {
    use super::{billing_total, fmt_billing_price};
    let cs = LetterCatalog::new(LetterLang::Cs);
    let en = LetterCatalog::new(LetterLang::En);
    assert_eq!(
        fmt_billing_price(&cs, 150_000, "CZK", "monthly"),
        "1 500,00 CZK měsíčně"
    );
    assert_eq!(
        fmt_billing_price(&en, 215_000, "CZK", "yearly"),
        "2,150.00 CZK per year"
    );
    assert_eq!(
        fmt_billing_price(&cs, 5, "EUR", "quarterly"),
        "0,05 EUR čtvrtletně"
    );
    assert_eq!(
        fmt_billing_price(&cs, 100, "CZK", "weekly"),
        "1,00 CZK weekly"
    );

    // Mixed cycles add up per year: 2 150 + 12 × 1 500.
    assert_eq!(
        billing_total(&[(215_000, "CZK", "yearly"), (150_000, "CZK", "monthly")]),
        Some((2_015_000, "CZK".into(), "yearly".into()))
    );
    // One cycle stays on that cycle.
    assert_eq!(
        billing_total(&[(10_000, "CZK", "monthly"), (150_000, "CZK", "monthly")]),
        Some((160_000, "CZK".into(), "monthly".into()))
    );
    assert_eq!(
        billing_total(&[(1, "CZK", "monthly"), (1, "EUR", "monthly")]),
        None
    );
    assert_eq!(
        billing_total(&[(1, "CZK", "monthly"), (1, "CZK", "weekly")]),
        None
    );
    assert_eq!(billing_total(&[]), None);
}

/// The reminder goes out a lead window before the billing date, or on
/// the next pass when that moment has already gone.
#[test]
fn billing_reminder_lands_before_the_due_date() {
    use super::{billing_reminder_at, BILLING_REMINDER_LEAD_SECS};
    let now = 1_000_000;
    let due = now + 30 * 86_400;
    assert_eq!(
        billing_reminder_at(due, now),
        due - BILLING_REMINDER_LEAD_SECS
    );
    assert_eq!(billing_reminder_at(now + 86_400, now), now);
}

#[test]
fn advance_billing_date_steps_strictly_past_now() {
    use super::advance_billing_date;
    let day = 86400;
    // Just due now → advance exactly one interval past it.
    assert_eq!(
        advance_billing_date(1_000, "monthly", 1_000),
        Some(1_000 + 30 * day)
    );
    // Dormant agent (100 days late) → catch up to the FIRST future boundary,
    // not one step (which would still be in the past) and not 100 reminders.
    let now = 1_000 + 100 * day;
    let next = advance_billing_date(1_000, "monthly", now).expect("monthly");
    assert!(next > now, "must land strictly after now");
    assert_eq!((next - 1_000) % (30 * day), 0, "on an interval boundary");
    assert!(
        next - now <= 30 * day,
        "first future boundary, no overshoot"
    );
    // Unknown interval → no recurrence.
    assert_eq!(advance_billing_date(1_000, "weekly", 1_000), None);
}

#[tokio::test]
async fn a_hosting_price_needs_all_three_parts_or_none() {
    let pool = open_memory().await.expect("open");
    let s = svc(pool.clone(), happy_mocks());
    s.create(req("cena.cz")).await.expect("create");
    let sel = HostingSelector::Domain(Domain::parse("cena.cz").unwrap());
    for (cur, iv) in [
        (None, Some("yearly")),
        (Some("CZK"), None),
        (Some("KČ"), Some("yearly")),
        (Some("CZK"), Some("weekly")),
    ] {
        let err = s
            .hosting_price_set(
                sel.clone(),
                Some(100),
                cur.map(Into::into),
                iv.map(Into::into),
                false,
            )
            .await
            .expect_err("refused");
        assert!(
            matches!(err, RpcError::Validation { .. }),
            "{cur:?} {iv:?}: {err:?}"
        );
    }
    assert!(matches!(
        s.hosting_price_set(
            sel.clone(),
            Some(-1),
            Some("CZK".into()),
            Some("yearly".into()),
            false
        )
        .await,
        Err(RpcError::Validation { .. })
    ));
    // No amount drops the price, whatever else came along with it.
    let cleared = s
        .hosting_price_set(sel, None, Some("CZK".into()), Some("yearly".into()), true)
        .await
        .expect("clear");
    assert_eq!(cleared.price_minor, None);
    assert_eq!(cleared.price_interval, None);
    assert_eq!(cleared.next_billing_at, None, "no price, no billing clock");
    assert!(cleared.price_pinned);
}

#[tokio::test]
async fn billing_overview_lists_live_sites_with_snapshots() {
    let pool = open_memory().await.expect("open");
    let s = svc(pool.clone(), package_mocks_two_sites());
    for d in ["placeny.cz", "zdarma.cz", "kos.cz"] {
        s.create(req_no_db(d)).await.expect("create");
    }
    let sel = |d: &str| HostingSelector::Domain(Domain::parse(d).unwrap());
    let paid = s.get(sel("placeny.cz")).await.expect("get");
    for d in ["placeny.cz", "kos.cz"] {
        s.hosting_price_set(
            sel(d),
            Some(19_900),
            Some("CZK".into()),
            Some("monthly".into()),
            false,
        )
        .await
        .expect("price");
    }
    let plan = s
        .package_create(care_input("Péče", PackageFeatures::default()))
        .await
        .expect("plan");
    s.package_activate(sel("placeny.cz"), plan.id, None, None, None)
        .await
        .expect("activate");
    // Suspension is not cancellation; the bin is.
    sqlx::query("UPDATE hostings SET state = 'suspended' WHERE domain = 'placeny.cz'")
        .execute(&pool)
        .await
        .expect("suspend");
    sqlx::query("UPDATE hostings SET state = 'trashed' WHERE domain = 'kos.cz'")
        .execute(&pool)
        .await
        .expect("trash");

    let rows = s.billing_overview().await.expect("overview");
    let domains: Vec<&str> = rows.iter().map(|r| r.domain.as_str()).collect();
    assert_eq!(domains, ["placeny.cz", "zdarma.cz"], "trashed left out");

    let p = &rows[0];
    assert_eq!(p.hosting_id, paid.id.as_str());
    assert_eq!(p.state, "suspended");
    let price = p.price.as_ref().expect("priced");
    assert_eq!(
        (
            price.minor,
            price.currency.as_str(),
            price.interval.as_str()
        ),
        (19_900, "CZK", "monthly")
    );
    assert!(p.next_billing_at.is_some() && p.applied_at.is_some());
    assert_eq!(p.charges.len(), 1);
    assert_eq!(p.charges[0].name, "Péče");
    assert_eq!(p.charges[0].price.as_ref().map(|c| c.minor), Some(49_000));
    assert!(p.charges[0].next_billing_at.is_some() && p.charges[0].since.is_some());

    // An unpriced site is listed, not dropped.
    let free = &rows[1];
    assert!(free.price.is_none() && free.next_billing_at.is_none() && free.charges.is_empty());
}

#[tokio::test]
async fn calendar_entries_are_saved_validated_and_imported_whole() {
    use hyperion_types::{CalendarEntriesOp as Op, CalendarEntryInput};
    let pool = open_memory().await.expect("open");
    let s = svc(pool.clone(), happy_mocks());
    let input = |name: &str, date: &str| CalendarEntryInput {
        name: name.into(),
        kind: "hosting".into(),
        date: date.into(),
        repeat: "yearly".into(),
        amount_minor: Some(120_000),
        currency: Some("czk".into()),
        note: String::new(),
    };
    assert!(s
        .calendar_entries(Op::List, "kevin")
        .await
        .expect("list")
        .is_empty());

    let list = s
        .calendar_entries(
            Op::Save {
                id: None,
                input: input(" klient.cz ", "2027-03-05"),
            },
            "kevin",
        )
        .await
        .expect("add");
    assert_eq!(list.len(), 1);
    assert_eq!(
        (list[0].name.as_str(), list[0].currency.as_deref()),
        ("klient.cz", Some("CZK"))
    );
    let id = list[0].id;

    // A refused row changes nothing.
    assert!(matches!(
        s.calendar_entries(
            Op::Save {
                id: Some(id),
                input: input("", "2027-03-05")
            },
            "kevin"
        )
        .await,
        Err(RpcError::Validation { .. })
    ));
    assert!(matches!(
        s.calendar_entries(
            Op::Save {
                id: Some(id + 99),
                input: input("x", "2027-03-05")
            },
            "kevin"
        )
        .await,
        Err(RpcError::NotFound { .. })
    ));
    let list = s
        .calendar_entries(
            Op::Save {
                id: Some(id),
                input: input("jiny.cz", "2027-04-01"),
            },
            "kevin",
        )
        .await
        .expect("edit");
    assert_eq!(
        (list.len(), list[0].name.as_str(), list[0].date.as_str()),
        (1, "jiny.cz", "2027-04-01")
    );

    // One bad row refuses the whole import.
    let err = s
        .calendar_entries(
            Op::Import {
                rows: vec![input("a.cz", "2027-01-01"), input("b.cz", "2027-02-30")],
            },
            "kevin",
        )
        .await
        .expect_err("refused");
    assert!(
        matches!(&err, RpcError::Validation { message } if message.starts_with("row 2:")),
        "{err:?}"
    );
    assert_eq!(
        s.calendar_entries(Op::List, "kevin")
            .await
            .expect("list")
            .len(),
        1
    );

    let list = s
        .calendar_entries(
            Op::Import {
                rows: vec![input("a.cz", "2027-01-01"), input("b.cz", "2026-12-01")],
            },
            "kevin",
        )
        .await
        .expect("import");
    let names: Vec<&str> = list.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["b.cz", "a.cz", "jiny.cz"], "ordered by date");

    let list = s
        .calendar_entries(Op::Delete { id }, "kevin")
        .await
        .expect("delete");
    assert_eq!(list.len(), 2);
    assert!(matches!(
        s.calendar_entries(Op::Delete { id }, "kevin").await,
        Err(RpcError::NotFound { .. })
    ));
}
