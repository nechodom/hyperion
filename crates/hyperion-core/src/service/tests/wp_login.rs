//! Tests for `service::wp_login`.

use super::*;
use hyperion_adapters::wplogin;
use hyperion_types::wplogin::WpAdmin;

fn admin(id: u64, login: &str) -> WpAdmin {
    WpAdmin {
        id,
        login: login.into(),
    }
}

/// What the store was handed, so a test can compare it with the link.
type Stored = Arc<std::sync::Mutex<Vec<(String, String, wplogin::Ticket)>>>;

fn login_mocks(admins: Vec<WpAdmin>) -> (MockAdapterPort, Stored) {
    let stored: Stored = Default::default();
    let mut a = suspend_mocks();
    a.expect_wp_admin_users()
        .returning(move |_, _| Ok(admins.clone()));
    let seen = stored.clone();
    a.expect_wp_login_store().returning(move |root, user, t| {
        seen.lock()
            .expect("lock")
            .push((root.to_string(), user.to_string(), t));
        Ok(())
    });
    (a, stored)
}

/// A created hosting whose docroot is a WordPress-shaped temp tree carrying
/// the Hyperion loader.
async fn wp_site(
    s: &HostingService<MockAdapterPort>,
    pool: &SqlitePool,
    domain: &str,
) -> (tempfile::TempDir, String, HostingSelector) {
    s.create(req(domain)).await.expect("create");
    let sel = HostingSelector::Domain(Domain::parse(domain).expect("parse"));
    let id = s.get(sel.clone()).await.expect("get").id;
    let site = tempfile::tempdir().expect("dir");
    let root = site.path().join("htdocs");
    std::fs::create_dir_all(root.join("wp-content")).expect("docroot");
    std::fs::create_dir_all(site.path().join("tmp")).expect("tmp");
    let root = root.to_str().expect("utf8").to_string();
    sqlx::query("UPDATE hostings SET root_dir = ? WHERE id = ?")
        .bind(&root)
        .bind(id.as_str())
        .execute(pool)
        .await
        .expect("root");
    hyperion_adapters::wpplugin::ensure_loader(&root, "")
        .await
        .expect("loader");
    (site, root, sel)
}

async fn login_audit(pool: &SqlitePool) -> Vec<hyperion_state::audit::AuditEntry> {
    hyperion_state::audit::list(pool, 1000)
        .await
        .expect("audit")
        .into_iter()
        .filter(|e| e.action == "wordpress.login_link")
        .collect()
}

#[tokio::test]
async fn a_link_signs_in_the_first_administrator_and_keeps_only_a_hash() {
    let pool = open_memory().await.expect("open");
    let (mocks, stored) = login_mocks(vec![admin(3, "alice"), admin(9, "zoe")]);
    let s = svc(pool.clone(), mocks);
    let (_site, root, sel) = wp_site(&s, &pool, "login.cz").await;
    assert!(
        !wplogin::is_present(&root).await,
        "module lands on first use"
    );

    let before = now_secs();
    let link = s
        .wp_login_link(sel.clone(), None, "olga".into())
        .await
        .expect("link");
    assert_eq!(link.user, admin(3, "alice"));
    assert_eq!(link.valid_secs, 60);
    // On the site's own address, https because the site has a certificate.
    let token = link
        .url
        .strip_prefix(
            "https://login.cz/wp-admin/admin-ajax.php?action=hyperion_login&hyperion_login=",
        )
        .unwrap_or_else(|| panic!("unexpected address"));
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));

    let stored = stored.lock().expect("lock").clone();
    assert_eq!(stored.len(), 1);
    let (to_root, _user, ticket) = &stored[0];
    assert_eq!(to_root, &root);
    assert_eq!(ticket.token_sha256, wplogin::token_hash(token));
    assert_eq!(ticket.user_id, 3);
    assert!((before + 60..=now_secs() + 60).contains(&ticket.expires_at));
    assert!(!ticket.to_json().contains(token));
    assert!(
        wplogin::is_installed(&root).await,
        "the module that answers"
    );

    // The audit row names who, where and as whom — and not the link.
    let rows = login_audit(&pool).await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.actor_label, "olga");
    assert_eq!(row.result, "ok");
    assert!(row.payload_json.contains("login.cz") && row.payload_json.contains("alice"));
    assert!(!row.payload_json.contains(token) && !row.payload_json.contains("hyperion_login"));
    assert!(!format!("{link:?}").contains(token));

    // A second link is a different token.
    let again = s.wp_login_link(sel, None, "olga".into()).await.expect("2");
    assert_ne!(again.url, link.url);
}

#[tokio::test]
async fn the_operator_may_pick_an_administrator_but_nobody_else() {
    let pool = open_memory().await.expect("open");
    let (mocks, stored) = login_mocks(vec![admin(3, "alice"), admin(9, "zoe")]);
    let s = svc(pool.clone(), mocks);
    let (_site, _root, sel) = wp_site(&s, &pool, "pick.cz").await;

    let link = s
        .wp_login_link(sel.clone(), Some(9), "olga".into())
        .await
        .expect("link");
    assert_eq!(link.user, admin(9, "zoe"));
    assert_eq!(stored.lock().expect("lock")[0].2.user_id, 9);

    // An id that is not an administrator's: refused, nothing stored, audited.
    let err = s
        .wp_login_link(sel, Some(4), "olga".into())
        .await
        .expect_err("not an admin");
    assert!(err.to_string().contains("not an administrator"), "{err}");
    assert_eq!(stored.lock().expect("lock").len(), 1);
    let rows = login_audit(&pool).await;
    assert!(rows
        .iter()
        .any(|r| r.result == "refused" && r.actor_label == "olga"));
}

#[tokio::test]
async fn no_link_for_a_site_without_wordpress_the_plugin_or_an_administrator() {
    let pool = open_memory().await.expect("open");
    let (mocks, stored) = login_mocks(Vec::new());
    let s = svc(pool.clone(), mocks);
    let (site, root, sel) = wp_site(&s, &pool, "bare.cz").await;

    // No administrator.
    let err = s
        .wp_login_link(sel.clone(), None, "olga".into())
        .await
        .expect_err("no admin");
    assert!(err.to_string().contains("no administrator"), "{err}");

    // No plugin: Hyperion adds nothing to such a site, the module included.
    std::fs::remove_file(hyperion_adapters::wpplugin::loader_path(&root)).expect("rm loader");
    let err = s
        .wp_login_link(sel.clone(), None, "olga".into())
        .await
        .expect_err("no plugin");
    assert!(err.to_string().contains("plugin is not on"), "{err}");
    assert!(!wplogin::is_present(&root).await);
    let v = s.wp_login_view(sel.clone(), true).await.expect("view");
    assert!(v.is_wordpress && v.active && !v.plugin && v.admins.is_empty());

    // No WordPress.
    std::fs::remove_dir_all(site.path().join("htdocs/wp-content")).expect("rm wp");
    let err = s
        .wp_login_link(sel.clone(), None, "olga".into())
        .await
        .expect_err("no wp");
    assert!(err.to_string().contains("does not run WordPress"), "{err}");
    let v = s.wp_login_view(sel, true).await.expect("view");
    assert!(!v.is_wordpress && !v.plugin);

    assert!(stored.lock().expect("lock").is_empty());
    assert!(!wplogin::ticket_path(&root).exists());
    assert_eq!(
        login_audit(&pool).await.len(),
        3,
        "every refusal is on record"
    );
}

/// A link is a credential for a minute. A site without a certificate would
/// carry it in the clear, so none is made: no ticket, no module, and the
/// reason is the sentence the button shows.
#[tokio::test]
async fn no_link_for_a_site_without_a_certificate() {
    let pool = open_memory().await.expect("open");
    let (mocks, stored) = login_mocks(vec![admin(1, "admin")]);
    let s = svc(pool.clone(), mocks);
    let (_site, root, sel) = wp_site(&s, &pool, "plain.cz").await;
    let v = s.wp_login_view(sel.clone(), true).await.expect("view");
    assert!(!v.no_certificate && !v.admins.is_empty());

    sqlx::query("DELETE FROM certificates WHERE domain = 'plain.cz'")
        .execute(&pool)
        .await
        .expect("drop certificate");
    assert!(s.get(sel.clone()).await.expect("get").cert.is_none());

    let err = s
        .wp_login_link(sel.clone(), None, "olga".into())
        .await
        .expect_err("no certificate");
    match &err {
        RpcError::Conflict { message } => assert_eq!(
            message,
            "This website has no certificate yet, so a login link would travel unprotected. \
             Issue a certificate first."
        ),
        other => panic!("unexpected refusal: {other}"),
    }
    assert!(stored.lock().expect("lock").is_empty(), "no ticket");
    assert!(!wplogin::is_present(&root).await, "no module either");
    // The view says so, and WordPress is not booted for a list nobody uses.
    let v = s.wp_login_view(sel, true).await.expect("view");
    assert!(v.no_certificate && v.admins.is_empty());
    let rows = login_audit(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].result, "refused");
    assert!(!rows[0].payload_json.contains("http://"));
}

#[tokio::test]
async fn no_link_for_a_suspended_site() {
    let pool = open_memory().await.expect("open");
    let (mocks, stored) = login_mocks(vec![admin(1, "admin")]);
    let s = svc(pool.clone(), mocks);
    let (_site, _root, sel) = wp_site(&s, &pool, "paused.cz").await;
    let v = s.wp_login_view(sel.clone(), true).await.expect("view");
    assert!(v.is_wordpress && v.active && v.plugin);
    assert_eq!(v.admins, vec![admin(1, "admin")]);
    // Without `admins` WordPress is not booted for the answer.
    let cheap = s.wp_login_view(sel.clone(), false).await.expect("view");
    assert!(cheap.plugin && cheap.admins.is_empty());

    s.suspend(
        sel.clone(),
        hyperion_types::SuspendReason::Manual { message: None },
    )
    .await
    .expect("suspend");
    let err = s
        .wp_login_link(sel.clone(), None, "olga".into())
        .await
        .expect_err("suspended");
    assert!(matches!(err, RpcError::Conflict { .. }), "{err}");
    assert!(stored.lock().expect("lock").is_empty());
    let v = s.wp_login_view(sel, true).await.expect("view");
    assert!(!v.active && v.admins.is_empty());
}

#[tokio::test]
async fn a_failed_administrator_read_is_said_not_swallowed() {
    let pool = open_memory().await.expect("open");
    let mut mocks = happy_mocks();
    mocks.expect_wp_admin_users().returning(|_, _| {
        Err(hyperion_adapters::AdapterError::Other(
            "Error establishing a database connection".into(),
        ))
    });
    let s = svc(pool.clone(), mocks);
    let (_site, _root, sel) = wp_site(&s, &pool, "broken.cz").await;
    let v = s.wp_login_view(sel.clone(), true).await.expect("view");
    assert!(v.admins.is_empty());
    assert!(v.error.as_deref().unwrap_or("").contains("database"));
    let err = s
        .wp_login_link(sel, None, String::new())
        .await
        .expect_err("unreadable");
    assert!(err.to_string().contains("could not be read"), "{err}");
    // An older master sends no name; the row then names the machine.
    assert_eq!(login_audit(&pool).await[0].actor_label, "agent");
}

/// The plugin tick keeps a module that is on a site at this agent's version,
/// and does not put one on a site that never used the login.
#[tokio::test]
async fn the_tick_refreshes_the_module_only_where_it_already_is() {
    let pool = open_memory().await.expect("open");
    let (mocks, _stored) = login_mocks(vec![admin(1, "admin")]);
    let s = svc(pool.clone(), mocks);
    let (_site, root, _sel) = wp_site(&s, &pool, "tick.cz").await;
    s.wp_plugin_tick().await.expect("tick");
    assert!(!wplogin::is_present(&root).await);

    hyperion_adapters::wpplugin::install_module(
        &root,
        "",
        hyperion_adapters::wpplugin::Module::Login,
        "<?php // an older agent's module",
    )
    .await
    .expect("old module");
    assert!(wplogin::is_present(&root).await && !wplogin::is_installed(&root).await);
    s.wp_plugin_tick().await.expect("tick");
    assert!(wplogin::is_installed(&root).await);
}
