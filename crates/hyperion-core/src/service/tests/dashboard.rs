//! Tests for `service::dashboard`.

use super::*;

#[test]
fn cert_alert_links_only_hosting_certs_to_hosting_detail() {
    use super::{cert_alert_href, wildcard_renew_hint};
    assert_eq!(cert_alert_href("a.cz", true, false), "/hostings/a.cz");
    assert_eq!(cert_alert_href("a.cz", true, true), "/hostings/a.cz");
    // A node's preview wildcard has no hosting: /hostings/<base> was a 404.
    assert_eq!(
        cert_alert_href("hosting.nechodom.cz", false, true),
        "/settings/https#preview-wildcard"
    );
    // The panel's own certificate.
    assert_eq!(
        cert_alert_href("panel.a.cz", false, false),
        "/settings/https"
    );
    assert!(wildcard_renew_hint(true).contains("SSL tab"));
    assert!(wildcard_renew_hint(false).contains("Preview certificates"));
}

/// The rest of the node's views of a trashed site: the dashboard, the
/// certificate overview, and the WordPress asset library.
#[tokio::test]
async fn a_trashed_site_raises_no_alert_lists_no_cert_and_runs_no_wp_cli() {
    let pool = open_memory().await.expect("open");
    let s = svc(pool.clone(), package_mocks());
    let site = hosting_for_packages(&s, "kos.cz").await;
    hyperion_state::hosting_kv::set(
        &pool,
        site.id.as_str(),
        CARE_REPORT_BLOCKED_KEY,
        "kos.cz",
        now_secs(),
    )
    .await
    .expect("marker");
    hyperion_state::certificates::upsert(
        &pool,
        "kos.cz",
        1,
        now_secs() + 60 * 86_400,
        "/c",
        "/k",
        "Let's Encrypt",
    )
    .await
    .expect("cert");
    let blocked =
        |alerts: &[DashboardAlert]| alerts.iter().any(|a| a.kind == "care_report_blocked");
    assert!(blocked(&s.dashboard_alerts().await.expect("alerts")));
    assert!(s
        .cert_overview()
        .await
        .expect("certs")
        .iter()
        .any(|c| c.domain == "kos.cz"));

    hyperion_state::hostings::mark_trashed(&pool, &site.id, now_secs())
        .await
        .expect("trash");

    assert!(
        !blocked(&s.dashboard_alerts().await.expect("alerts")),
        "nothing is owed to a site in the trash"
    );
    assert!(
        !s.cert_overview()
            .await
            .expect("certs")
            .iter()
            .any(|c| c.domain == "kos.cz"),
        "a trashed site's certificate is not one the operator runs"
    );
    let err = s
        .wp_install_from_asset(HostingSelector::Id(site.id.clone()), 1, false)
        .await
        .expect_err("wp-cli must not run for a trashed site");
    assert!(matches!(err, RpcError::Conflict { .. }), "{err:?}");
}

/// Each row of the dashboard's list carries one plain sentence as its title,
/// taken from the catalogue by the row's kind; the technical text stays in
/// the message.
#[tokio::test]
async fn dashboard_rows_carry_plain_titles() {
    let pool = open_memory().await.expect("open");
    let s = svc(pool.clone(), package_mocks());
    let site = hosting_for_packages(&s, "titles.cz").await;
    hyperion_state::hosting_kv::set(
        &pool,
        site.id.as_str(),
        CARE_REPORT_BLOCKED_KEY,
        "titles.cz",
        now_secs(),
    )
    .await
    .expect("marker");
    // A real certificate with five days left.
    hyperion_state::certificates::upsert(
        &pool,
        "titles.cz",
        1,
        now_secs() + 5 * 86_400 + 3600,
        "/c",
        "/k",
        "Let's Encrypt",
    )
    .await
    .expect("cert");
    let alerts = s.dashboard_alerts().await.expect("alerts");
    let of = |kind: &str| {
        alerts
            .iter()
            .find(|a| a.kind == kind)
            .unwrap_or_else(|| panic!("no {kind} row in {alerts:?}"))
    };
    assert_eq!(
        of("care_report_blocked").title,
        "A care report has nowhere to be sent"
    );
    let cert = of("cert_expiring");
    assert_eq!(cert.title, "The certificate runs out in 5 days");
    // The detail is still there, with the name of the website.
    assert!(cert.message.contains("titles.cz"), "{}", cert.message);
    assert!(
        alerts.iter().all(|a| !a.title.is_empty()),
        "every row has a title: {alerts:?}"
    );

    use super::dashboard_alert_title;
    let cat = crate::letters::LetterCatalog::default();
    assert_eq!(
        dashboard_alert_title(&cat, "disk_critical"),
        "The server's disk is almost full"
    );
    // A kind nobody wrote a title for shows its own text, never an id.
    assert_eq!(dashboard_alert_title(&cat, "brand_new_kind"), "");
    // One day is one day.
    assert_eq!(
        super::cert_expiring_title(&cat, 1),
        "The certificate runs out in 1 day"
    );
    assert_eq!(
        super::cert_expiring_title(&cat, 0),
        "The certificate runs out today"
    );
}
