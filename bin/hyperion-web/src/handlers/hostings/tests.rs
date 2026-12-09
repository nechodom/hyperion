use super::*;

/// "Check DNS" and the banner at the top of the page answer the same
/// question, so a check has to carry the banner with it — one saying
/// "matches" under the other saying "DNS mismatch" is the bug this pins.
#[test]
fn dns_check_answer_refreshes_the_page_banner() {
    let check = |matches: bool| DnsCheckResult {
        domain: "example.cz".into(),
        resolved_a: vec!["192.0.2.1".into()],
        resolved_aaaa: vec![],
        our_public_ipv4: Some("192.0.2.1".into()),
        our_public_ipv6: None,
        matches,
        note: "note".into(),
        proxied: false,
        origin_cert_self_signed: false,
    };
    let oob = r#"<div id="dns-banner" hx-swap-oob="innerHTML">"#;

    let html = render_dns_check_with_banner(check(true)).unwrap();
    assert!(html.contains("matches ✓"), "{html}");
    assert!(html.contains(oob), "{html}");
    assert!(html.contains("DNS OK"), "{html}");
    assert!(!html.contains("DNS mismatch"), "{html}");

    let html = render_dns_check_with_banner(check(false)).unwrap();
    assert!(html.contains("no match ✗"), "{html}");
    assert!(html.contains(oob), "{html}");
    assert!(html.contains("DNS mismatch"), "{html}");
    assert!(!html.contains("DNS OK"), "{html}");

    // The swap only lands if the page has a target that survives the lazy load.
    let page = include_str!("../../../templates/hostings_detail.html");
    assert!(page.contains(r#"<div id="dns-banner" hx-get="#));
}

/// Notes, tags and the panel's `.user.ini` copy follow the site to its
/// new id; the PHP-memory automation and worker state (same `php.`
/// prefix, node state) do not — the bundle carries those.
#[test]
fn master_site_kv_is_notes_tags_and_php_ini_only() {
    for k in [
        "notes",
        "tags",
        "php.memory_limit",
        "php.upload_max_filesize",
    ] {
        assert!(is_master_site_kv(k), "{k}");
    }
    for k in [
        "php.mem_auto",
        "php.mem_auto_max_mb",
        "php.mem_auto_state",
        "php.workers_full",
        "php.workers_auto",
        "php.workers_auto_max",
        "php.workers_auto_state",
        "backup_at",
        "dkim",
        "staging_domain",
    ] {
        assert!(!is_master_site_kv(k), "{k}");
    }
}

#[test]
fn backup_schedule_reads_custom_period_and_time() {
    let kv = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    let s = BackupSchedule::from_kv(&kv(&[
        ("backup_cadence", "custom"),
        ("backup_interval_days", "3"),
        ("backup_at", "3:05"),
    ]));
    assert_eq!(s.period_secs(), Some(3 * 86_400));
    assert_eq!(s.at, "03:05");
    assert_eq!(s.label(), "Every 3 days at 03:05");
    // Custom with no valid period schedules nothing — same as the tick.
    let s = BackupSchedule::from_kv(&kv(&[
        ("backup_cadence", "custom"),
        ("backup_interval_days", "400"),
    ]));
    assert_eq!(s.period_secs(), None);
    // Unknown cadence and junk time fall back to off / any time.
    let s = BackupSchedule::from_kv(&kv(&[("backup_cadence", "hourly"), ("backup_at", "25:00")]));
    assert_eq!(s.cadence, "off");
    assert_eq!(s.at, "");
    assert_eq!(
        BackupSchedule::from_kv(&kv(&[("backup_cadence", "daily")])).label(),
        "Daily"
    );
}

#[test]
fn bare_name_drops_one_www_and_keeps_two_labels() {
    assert_eq!(
        bare_name_of("www.example.cz").as_deref(),
        Some("example.cz")
    );
    assert_eq!(bare_name_of("example.cz"), None);
    assert_eq!(bare_name_of("www.cz"), None);
}

fn bulk(ids: &str) -> Vec<i64> {
    BackupDeleteBulkForm {
        selector: "s".into(),
        backup_ids: ids.into(),
        offsite: String::new(),
    }
    .ids()
}

#[test]
fn bulk_backup_ids_parses_dedupes_and_rejects_garbage() {
    // Ordinary case: three ids, order preserved.
    assert_eq!(bulk("3,1,2"), vec![3, 1, 2]);
    // Whitespace tolerated (the field is joined client-side but be lenient).
    assert_eq!(bulk(" 5 , 6 "), vec![5, 6]);
    // Duplicates collapse — a doubled id must not delete-twice / miscount.
    assert_eq!(bulk("4,4,4"), vec![4]);
    // Non-numeric / non-positive fragments are dropped, not errors.
    assert_eq!(bulk("7,abc,,-1,0,8"), vec![7, 8]);
    // Empty field (nothing ticked) yields nothing — the handler no-ops.
    assert!(bulk("").is_empty());
}

#[test]
fn bulk_backup_ids_are_capped() {
    // A tampered POST can't fan out unbounded RPCs.
    let many: String = (1..=500)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(bulk(&many).len(), 100);
}

fn bulk_selected(s: &str) -> Vec<String> {
    BulkForm {
        action: "suspend".into(),
        selected: s.into(),
        asset_id: String::new(),
        activate: None,
    }
    .selected_ids()
}

#[test]
fn bulk_selected_ids_split_dedupe_drop_blanks_no_truncation() {
    // Ordinary case: three ids, order preserved.
    assert_eq!(bulk_selected("h-a,h-b,h-c"), vec!["h-a", "h-b", "h-c"]);
    // Whitespace tolerated; blank fragments (trailing/doubled commas) dropped.
    assert_eq!(bulk_selected(" h-a , , h-b ,"), vec!["h-a", "h-b"]);
    // Duplicates collapse — a doubled id must not act-twice / miscount.
    assert_eq!(bulk_selected("h-a,h-a,h-b"), vec!["h-a", "h-b"]);
    // Empty field (nothing ticked) yields nothing — the handler no-ops.
    assert!(bulk_selected("").is_empty());
    // The parser must NOT cap: a big "select all" has to come back whole so
    // post_bulk can REJECT it (and say so) rather than the parser silently
    // truncating it to a prefix that then finishes as a green "ok" job.
    let many: String = (0..2000)
        .map(|n| format!("h-{n}"))
        .collect::<Vec<_>>()
        .join(",");
    // 2000 exceeds MAX_BULK_SELECTION, so post_bulk will REJECT this batch
    // with a flash rather than the parser quietly returning a 1000-prefix.
    assert_eq!(bulk_selected(&many).len(), 2000);
}

/// The cluster lookup takes the FIRST node that answers, and the same
/// answer picks the node every later RPC is dispatched to. A node that
/// replies to every HostingGet would become the resolver for every
/// hosting in the cluster, so an answer that is not the hosting asked for
/// must be refused.
#[test]
fn a_node_cannot_answer_for_a_hosting_that_was_not_asked_for() {
    let asked_id = HostingSelector::Id(hyperion_types::HostingId("h-victim".into()));
    assert!(detail_matches(&asked_id, "h-victim", "victim.cz"));
    assert!(!detail_matches(&asked_id, "h-attacker", "attacker.cz"));
    // The domain matching is irrelevant when the id was asked for.
    assert!(!detail_matches(&asked_id, "h-attacker", "victim.cz"));

    let asked_domain =
        HostingSelector::Domain(hyperion_validate::Domain::parse("victim.cz").expect("parse"));
    assert!(detail_matches(&asked_domain, "h-victim", "victim.cz"));
    assert!(!detail_matches(&asked_domain, "h-victim", "attacker.cz"));
}

/// A domain is a hostname, and the selector often comes from something
/// the operator typed — so case must not decide whether a legitimate
/// node's answer is accepted.
#[test]
fn the_domain_comparison_ignores_case_but_not_the_domain() {
    let asked =
        HostingSelector::Domain(hyperion_validate::Domain::parse("victim.cz").expect("parse"));
    assert!(detail_matches(&asked, "h1", "VICTIM.cz"));
    assert!(detail_matches(&asked, "h1", "Victim.CZ"));
    // A prefix or a suffix is a different domain, not a near miss.
    assert!(!detail_matches(&asked, "h1", "victim.cz.evil"));
    assert!(!detail_matches(&asked, "h1", "notvictim.cz"));
    assert!(!detail_matches(&asked, "h1", ""));
}

/// After a Move the original stays behind SUSPENDED on the source node
/// under the same domain. A domain lookup that took the master's answer
/// first resolved every domain-addressed action to that parked copy.
#[test]
fn a_domain_lookup_prefers_the_live_copy_over_a_parked_one() {
    use hyperion_types::HostingState;
    let asked =
        HostingSelector::Domain(hyperion_validate::Domain::parse("moved.cz").expect("parse"));
    let mut pick = LookupPick::new(&asked);
    // Master answers first with the suspended original: keep asking.
    assert_eq!(pick.offer(HostingState::Suspended, "master"), None);
    // The worker that received the Move has the live one: take it.
    assert_eq!(pick.offer(HostingState::Active, "worker"), Some("worker"));
}

#[test]
fn a_parked_copy_is_still_found_when_it_is_the_only_one() {
    use hyperion_types::HostingState;
    let asked =
        HostingSelector::Domain(hyperion_validate::Domain::parse("parked.cz").expect("parse"));
    let mut pick = LookupPick::new(&asked);
    assert_eq!(pick.offer(HostingState::Trashed, "master"), None);
    assert_eq!(pick.offer(HostingState::Suspended, "worker"), None);
    // The FIRST parked answer wins — the master's, as before.
    assert_eq!(pick.into_fallback(), Some("master"));
}

/// An id names exactly one row, suspended or not — nothing to prefer.
#[test]
fn an_id_lookup_takes_the_first_match_whatever_its_state() {
    use hyperion_types::{HostingId, HostingState};
    let asked = HostingSelector::Id(HostingId::from("h1".to_string()));
    let mut pick = LookupPick::new(&asked);
    assert_eq!(
        pick.offer(HostingState::Suspended, "master"),
        Some("master")
    );
}

#[test]
fn a_failed_or_provisioning_site_is_live_for_lookup() {
    use hyperion_types::HostingState;
    let asked = HostingSelector::Domain(hyperion_validate::Domain::parse("x.cz").expect("parse"));
    for st in [
        HostingState::Active,
        HostingState::Failed,
        HostingState::Provisioning,
    ] {
        let mut pick = LookupPick::new(&asked);
        assert_eq!(pick.offer(st, 1), Some(1), "{st:?}");
    }
}

/// Render the site-health row for a given probe result.
fn render_health(report: hyperion_types::WpFatalReport) -> String {
    FatalCardTpl {
        report,
        selector: "example.com".into(),
        csrf_token: "t".into(),
        csrf_wp_debug: "t".into(),
        csrf_dropin: "t".into(),
        target_node: String::new(),
        wp_debug_enabled: false,
        error: None,
    }
    .render()
    .expect("health row renders")
}

/// A probe that got nothing back (curl's `000`) used to fall through to
/// "answers HTTP 0, no fatal error" with a green dot — over a site no
/// visitor could reach. It must say so, and why.
#[test]
fn no_answer_is_not_healthy() {
    let html = render_health(hyperion_types::WpFatalReport {
        http_status: 0,
        probe_error: "Couldn't connect to server".into(),
        ..Default::default()
    });
    assert!(html.contains("No answer from the front page"));
    // HTML-escaped on render, so match past the apostrophe.
    assert!(html.contains("t connect to server"));
    assert!(!html.contains("HTTP 0"));
    assert!(!html.contains("no fatal error"));
    assert!(!html.contains("chk-dot ok"));
}

/// A 4xx front page is not a WordPress fatal, but it is not healthy
/// either.
#[test]
fn error_page_is_not_healthy() {
    let html = render_health(hyperion_types::WpFatalReport {
        http_status: 404,
        ..Default::default()
    });
    assert!(html.contains("HTTP 404"));
    assert!(html.contains("document root"));
    assert!(!html.contains("chk-dot ok"));
}

#[test]
fn a_200_is_healthy() {
    let html = render_health(hyperion_types::WpFatalReport {
        http_status: 200,
        ..Default::default()
    });
    assert!(html.contains("answers HTTP 200, no fatal error"));
    assert!(html.contains("chk-dot ok"));
}

/// Render the integrity card for a given scan result.
fn render_integrity(scan: hyperion_types::WpIntegrityScanResult) -> String {
    IntegrityCardTpl {
        scan,
        selector: "example.com".into(),
        csrf_token: "t".into(),
        ..Default::default()
    }
    .render()
    .expect("integrity card renders")
}

fn content_item(
    kind: hyperion_types::content::ContentKind,
    key: &str,
) -> hyperion_types::content::ContentItem {
    hyperion_types::content::ContentItem {
        kind,
        key: key.into(),
        count: 3,
        places: vec!["posts:41".into()],
        snippet: r#"<a href="https://pills.spam.test/" style="display:none">"#.into(),
        first_seen: 1_700_000_000,
        at_first_scan: false,
        notified: false,
        in_db: true,
        on_page: false,
    }
}

fn render_content(
    content: Option<hyperion_types::content::ContentScanResult>,
    can_trust: bool,
) -> String {
    IntegrityCardTpl {
        scan: Default::default(),
        selector: "example.com".into(),
        csrf_token: "t".into(),
        can_trust,
        content,
        ..Default::default()
    }
    .render()
    .expect("integrity card renders")
}

fn content_read() -> hyperion_types::content::ContentScanResult {
    use hyperion_types::content::ContentLayer;
    hyperion_types::content::ContentScanResult {
        scanned_at: 1_700_000_000,
        watching_since: 1_700_000_000,
        db: ContentLayer::Complete,
        pages: ContentLayer::Complete,
        pages_fetched: 5,
        ..Default::default()
    }
}

/// A node from before the content monitor sends nothing, and the card must say
/// what it always said.
#[test]
fn without_a_content_result_the_card_still_says_the_database_is_not_scanned() {
    let html = render_content(None, true);
    assert!(html.contains("The database is not scanned"));
    assert!(!html.contains("data-content-verdict"));
    assert!(!html.contains("content-trust"));
}

#[test]
fn the_content_block_lists_findings_with_host_place_and_escaped_snippet() {
    use hyperion_types::content::ContentKind;
    let mut c = content_read();
    c.report_only = true;
    c.findings = vec![content_item(ContentKind::HiddenLink, "pills.spam.test")];
    c.review = vec![hyperion_types::content::ContentItem {
        at_first_scan: true,
        snippet: String::new(),
        ..content_item(ContentKind::ScriptHost, "tags.example.net")
    }];
    let html = render_content(Some(c), true);
    assert!(html.contains(r#"data-content-verdict="findings""#));
    assert!(!html.contains("The database is not scanned"));
    assert!(html.contains("Stored content and pages are checked separately"));
    assert!(html.contains("<code>pills.spam.test</code>"));
    assert!(html.contains("Hidden link"));
    assert!(html.contains("<code>posts:41</code>"));
    // The site's markup is shown as text, never as markup.
    assert!(!html.contains(r#"<a href="https://pills.spam.test/""#));
    assert!(html.contains("&lt;a href="));
    assert!(html.contains("already here when watching began"));
    assert!(html.contains("Database content read. 5 page(s) fetched."));
    assert!(html.contains("scripts are not run"));
    assert!(html.contains("Pilot: these results are shown here only"));
    // Trust: one form per item and one for the hosts to review, each with its
    // confirm text on the form itself.
    assert_eq!(
        html.matches(r#"hx-post="/hostings/integrity/content-trust""#)
            .count(),
        2
    );
    assert_eq!(
        html.matches(r#"hx-post="/hostings/integrity/content-trust-all""#)
            .count(),
        1
    );
    assert!(html.contains(r#"name="kind" value="hidden_link""#));
    assert!(html.contains(r#"name="key" value="pills.spam.test""#));
    for form in html
        .split("<form")
        .skip(1)
        .filter(|f| f.contains("content-trust"))
    {
        let open = form.split('>').next().expect("tag");
        assert!(open.contains("data-confirm-title="), "{open}");
    }
}

#[test]
fn without_the_trust_capability_the_content_block_offers_nothing_to_press() {
    use hyperion_types::content::ContentKind;
    let mut c = content_read();
    c.review = vec![content_item(ContentKind::FrameHost, "video.example.net")];
    let html = render_content(Some(c), false);
    assert!(html.contains(r#"data-content-verdict="review""#));
    assert!(!html.contains("content-trust"));
    assert!(html.contains("waiting for your provider to check"));
}

/// A layer that couldn't be read is named, and the block never says "nothing
/// new" over it.
#[test]
fn a_content_layer_that_could_not_be_read_is_never_nothing_new() {
    use hyperion_types::content::ContentLayer;
    let mut c = content_read();
    c.db = ContentLayer::Failed("wp-config.php names a database this website doesn't own".into());
    c.crawler_note =
        Some("the page as served to a crawler couldn't be compared (status 403)".into());
    let html = render_content(Some(c), true);
    assert!(html.contains(r#"data-content-verdict="partial""#));
    // The apostrophe is escaped on the way out, like everything in that line.
    assert!(html.contains("Database content couldn"));
    assert!(html.contains("be checked: wp-config.php names a database"));
    assert!(html.contains("Not compared with what a crawler is served"));
    assert!(!html.contains("Nothing new in the site"));

    let clean = render_content(Some(content_read()), true);
    assert!(clean.contains(r#"data-content-verdict="nothing-new""#));
    assert!(clean.contains("Nothing new in the site"));
}

/// The failure mode this whole card exists to prevent: a scan that
/// could not run must not produce a word an operator could forward to
/// a paying customer as "your site is fine".
#[test]
fn unchecked_never_renders_as_clean() {
    let html = render_integrity(integrity_not_checked("wp-cli exited 1".into()));
    assert!(html.contains(r#"data-verdict="never""#));
    assert!(html.contains("Couldn't check"));
    assert!(html.contains("not a clean result"));
    assert!(!html.contains("Clean —"));
    assert!(html.contains("wp-cli exited 1"));
}

/// Verified files with no malware scanner is its own verdict. ClamAV
/// being absent is normal, but it is not a clean bill of health —
/// checksum verification never looks inside `wp-content/uploads`.
#[test]
fn verified_without_clamav_is_not_clean() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        core_ok: true,
        wp_cli_ok: true,
        clamav_available: false,
        plugins_checked: 3,
        plugins_total: 3,
        scanned_at: 1_700_000_000,
        ..Default::default()
    });
    assert!(html.contains(r#"data-verdict="partial""#));
    assert!(html.contains("malware not scanned"));
    assert!(html.contains("ClamAV isn't installed"));
    // What the weekly pass covers: not only uploads/.
    assert!(html.contains("every file of the site but media and files over 64 MiB"));
    assert!(!html.contains("Clean —"));
}

/// ClamAV IS installed but this site has no pass yet — the week's pass was
/// skipped for memory, or hasn't come round. That must not be
/// rendered as "isn't installed": the operator who just added ClamAV
/// would go looking for a problem on the Services page that isn't there.
#[test]
fn installed_clamav_without_a_pass_is_not_called_missing() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        core_ok: true,
        wp_cli_ok: true,
        clamav_available: false,
        clamav_installed: true,
        plugins_checked: 3,
        plugins_total: 3,
        error: Some(
            "ClamAV skipped its pass: the server has less than 2 GiB of memory free".into(),
        ),
        scanned_at: 1_700_000_000,
        ..Default::default()
    });
    assert!(html.contains(r#"data-verdict="partial""#));
    assert!(html.contains("malware not scanned"));
    assert!(!html.contains("ClamAV isn't installed"));
    assert!(html.contains("ClamAV is installed"));
    assert!(html.contains("less than 2 GiB of memory free"));
    assert!(!html.contains("Clean —"));
}

/// ClamAV is the node's scheduled pass, not part of "Scan now", so the card says
/// when it last looked, and a skipped pass doesn't take that away.
#[test]
fn the_card_says_when_clamav_last_ran() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        clamav_available: true,
        clamav_installed: true,
        clamav_at: 1_700_000_000,
        error: Some(
            "ClamAV skipped its pass: the server has less than 2 GiB of memory free".into(),
        ),
        ..native_scan()
    });
    assert!(html.contains("ClamAV scanned the site's files"));
    assert!(html.contains("the server's scheduled pass"));
    assert!(html.contains("less than 2 GiB of memory free"));
    assert!(
        html.contains(r#"data-verdict="clean""#),
        "ClamAV is not part of clean"
    );
    let never = render_integrity(hyperion_types::WpIntegrityScanResult {
        clamav_available: true,
        clamav_at: 0,
        ..native_scan()
    });
    assert!(never.contains("the server's scheduled pass"));
    // Installed, never covered: the card says what to wait for and where to look.
    let waiting = render_integrity(hyperion_types::WpIntegrityScanResult {
        clamav_installed: true,
        ..native_scan()
    });
    assert!(waiting.contains("none has covered this site yet"));
    assert!(waiting.contains(r#"href="/antivirus#passes""#));
    assert!(!waiting.contains("2 GiB"), "the threshold is a setting now");
}

/// Both signals ran and both came back empty — the only state allowed
/// to say so.
#[test]
fn both_signals_clean_says_clean() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        core_ok: true,
        wp_cli_ok: true,
        clamav_available: true,
        plugins_checked: 3,
        plugins_total: 3,
        scanned_at: 1_700_000_000,
        ..Default::default()
    });
    assert!(html.contains(r#"data-verdict="clean""#));
    assert!(html.contains("Clean —"));
    assert!(html.contains("ClamAV scanned the site"));
}

/// Premium plugins have no published checksums. They must never be
/// counted or styled as findings — a card that flags Elementor Pro
/// every night is a card nobody reads.
#[test]
fn unknown_plugins_are_coverage_not_findings() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        core_ok: true,
        wp_cli_ok: true,
        clamav_available: true,
        plugins_unknown: vec!["elementor-pro".into(), "wp-rocket".into()],
        plugins_checked: 1,
        plugins_total: 3,
        scanned_at: 1_700_000_000,
        ..Default::default()
    });
    assert!(html.contains("this is normal"));
    assert!(html.contains("elementor-pro"));
    // Still clean: unknown coverage is not a finding.
    assert!(html.contains(r#"data-verdict="clean""#));
    assert!(!html.contains("need attention"));
}

/// Findings outrank a half-failed probe: something we DID see is more
/// actionable than something we couldn't, and the paths have to be on
/// screen either way.
#[test]
fn findings_are_listed_with_their_paths() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        wp_cli_ok: true,
        clamav_available: true,
        core_modified: vec!["wp-includes/load.php".into()],
        core_unexpected: vec!["wp-admin/x.php".into()],
        plugins_failed: vec![hyperion_types::WpIntegrityPluginResult {
            source: None,
            slug: "akismet".into(),
            issues: vec![hyperion_types::WpIntegrityFileIssue {
                path: "akismet.php".into(),
                message: "Checksum does not match".into(),
            }],
            ..Default::default()
        }],
        malware: vec![hyperion_types::WpMalwareHit {
            path: "/var/www/uploads/s.php".into(),
            signature: "Php.Trojan.Webshell-1".into(),
        }],
        scanned_at: 1_700_000_000,
        ..Default::default()
    });
    assert!(html.contains(r#"data-verdict="findings""#));
    assert!(html.contains("4 file(s) need attention"));
    assert!(html.contains("wp-includes/load.php"));
    assert!(html.contains("wp-admin/x.php"));
    assert!(html.contains("akismet.php"));
    assert!(html.contains("Php.Trojan.Webshell-1"));
    assert!(!html.contains("Clean —"));
}

/// A core finding the repair can actually fix gets the button; a plugin
/// that failed verification gets its own reinstall, carrying its slug.
#[test]
fn fixable_findings_offer_a_fix() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        wp_cli_ok: true,
        core_missing: vec!["license.txt".into(), "readme.html".into()],
        plugins_failed: vec![hyperion_types::WpIntegrityPluginResult {
            source: None,
            slug: "akismet".into(),
            issues: vec![hyperion_types::WpIntegrityFileIssue {
                path: "akismet.php".into(),
                message: "Checksum does not match".into(),
            }],
            ..Default::default()
        }],
        scanned_at: 1_700_000_000,
        ..Default::default()
    });
    assert!(html.contains(r#"hx-post="/hostings/integrity/repair-core""#));
    assert!(html.contains(r#"hx-post="/hostings/integrity/reinstall-plugin""#));
    assert!(html.contains(r#"name="slug" value="akismet""#));
    // Confirm attributes ride on the form, where the driver reads them.
    assert!(html.contains(r#"data-confirm-title="Repair WordPress core files""#));
}

/// The core repair puts official files back; it does not delete anything.
/// A card offering "Repair" for a file that SHOULDN'T exist would promise a
/// fix that leaves the dropper exactly where it was.
#[test]
fn unexpected_core_files_get_no_repair_button() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        wp_cli_ok: true,
        core_unexpected: vec!["wp-includes/x.php".into()],
        scanned_at: 1_700_000_000,
        ..Default::default()
    });
    assert!(!html.contains("/hostings/integrity/repair-core"));
    assert!(html.contains("aren't removed by any fix here"));
}

/// Opening the WordPress tab reads the stored result. `WpIntegrityScan`
/// runs wp-cli and maybe clamscan on the node, so the page-load request must
/// be the read-only one.
#[test]
fn integrity_panel_get_dispatches_stored_not_scan() {
    let sel = parse_selector("example.com").expect("selector");
    assert!(matches!(
        integrity_panel_request(sel),
        Request::WpIntegrityStored { .. }
    ));
    // …and the GET handler builds its request through that function only.
    let src = include_str!("integrity.rs");
    let get = src
        .split("pub async fn get_integrity_panel")
        .nth(1)
        .and_then(|rest| rest.split("/// Queue a scan").next())
        .expect("get_integrity_panel source");
    assert!(get.contains("integrity_stored_on_node"));
    assert!(!get.contains("WpIntegrityScan"));
}

/// A node from before `WpIntegrityStored` rejects the request by name; the
/// card says the node needs updating rather than echoing the parser error.
#[test]
fn an_old_node_renders_as_needs_updating() {
    let why = integrity_error_text("invalid request: unknown variant `wp_integrity_stored`");
    let html = render_integrity(integrity_not_checked(why));
    assert!(html.contains("this server needs updating to show scan results"));
    assert!(!html.contains("unknown variant"));
    assert!(html.contains(r#"data-verdict="never""#));
    assert!(!html.contains("Clean —"));
    assert_eq!(integrity_error_text("boom"), "boom");
}

/// A site nobody has scanned says so, and polls only while a scan is queued.
#[test]
fn never_scanned_says_not_scanned_and_only_a_queued_card_polls() {
    let html = render_integrity(Default::default());
    assert!(html.contains("Not scanned yet"));
    assert!(!html.contains("Clean —"));
    assert!(html.contains(r#"data-verdict="never""#));
    assert!(
        !html.contains("hx-trigger=\"every 10s\""),
        "idle card must not poll"
    );
    assert!(!html.contains(" disabled"));

    let queued = IntegrityCardTpl {
        scan: hyperion_types::WpIntegrityScanResult {
            scan_queued: true,
            ..Default::default()
        },
        selector: "example.com".into(),
        csrf_token: "t".into(),
        queued_since: 1_700_000_000,
        ..Default::default()
    }
    .render()
    .expect("renders");
    assert!(queued.contains(
        r#"hx-get="/hostings/example.com/integrity-panel?queued_at=1700000000" hx-trigger="every 10s""#
    ));
    assert!(queued.contains(r#"data-verdict="running""#));
    assert!(queued.contains("scan queued"));
    assert!(queued.contains(" disabled"));
    assert!(!queued.contains("Clean —"));
}

/// "Scan now" and the re-scan after a fix only ask the node, which answers at
/// once. A scan can wait an hour behind another site's: nothing here holds a
/// request or a job open for it.
#[test]
fn scan_now_only_asks_the_node() {
    let sel = HostingSelector::Domain(Domain::parse("example.com").expect("domain"));
    assert!(matches!(
        integrity_scan_request(sel),
        Request::WpIntegrityScanRequest { .. }
    ));
    let src = include_str!("integrity.rs");
    assert!(!src.contains("spawn_job"));
    assert!(!src.contains(&format!("Request::WpIntegrityScan{}", " {")));
    assert_eq!(src.matches("request_integrity_scan(&state").count(), 2);
}

/// The node's flag decides, for as long as the page has been waiting up to two
/// hours. A reload starts its own wait rather than never ending.
#[test]
fn a_card_polls_while_the_node_says_queued() {
    let now = 1_700_000_000;
    assert_eq!(poll_state(false, now - 60, now), (false, now - 60));
    assert_eq!(poll_state(false, 0, now), (false, now));
    assert_eq!(poll_state(true, now - 16 * 60, now), (true, now - 16 * 60));
    assert_eq!(poll_state(true, 0, now), (true, now), "after a reload");
    assert!(poll_state(true, now - 2 * 3600 + 1, now).0);
    assert!(!poll_state(true, now - 2 * 3600, now).0);
}

fn rule_hit(rel: &str) -> hyperion_types::SiteFileFinding {
    hyperion_types::SiteFileFinding {
        rel: rel.into(),
        kind: hyperion_types::FindingKind::RuleHit,
        severity: "high".into(),
        rule_id: Some("php.eval-base64".into()),
        line: 3,
        snippet: "eval(base64_decode($x))".into(),
        ..Default::default()
    }
}

/// A finished native scan of a WordPress site that found nothing.
fn native_scan() -> hyperion_types::WpIntegrityScanResult {
    hyperion_types::WpIntegrityScanResult {
        core_ok: true,
        wp_cli_ok: true,
        native_scan_ran: true,
        scanned_at: 1_794_055_205,
        plugins_checked: 3,
        plugins_total: 4,
        coverage: hyperion_types::ScanCoverage {
            plugins_verified: 3,
            plugins_total: 4,
            themes_verified: 1,
            themes_total: 2,
            files_watched: 1200,
            watching_since: 1_794_055_205,
            upstream_ran: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn verdict_findings_lists_the_rule_hit_and_says_attention() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        findings: vec![rule_hit("wp-content/uploads/x.php")],
        ..native_scan()
    });
    assert!(html.contains(r#"data-verdict="findings""#));
    assert!(html.contains("1 file(s) need attention"));
    assert!(html.contains("wp-content/uploads/x.php"));
    assert!(html.contains("php.eval-base64"));
    assert!(html.contains("line 3"));
    assert!(html.contains("chk-dot err"));
    assert!(!html.contains("Clean —"));
}

#[test]
fn verdict_review_counts_changes_and_is_not_clean() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        review: vec![hyperion_types::SiteFileFinding {
            rel: "wp-content/themes/t/new.js".into(),
            ..Default::default()
        }],
        ..native_scan()
    });
    assert!(html.contains(r#"data-verdict="review""#));
    assert!(html.contains("1 change(s) to review"));
    assert!(html.contains("wp-content/themes/t/new.js"));
    assert!(html.contains("chk-dot warn"));
    assert!(!html.contains("Clean —"));
}

/// ClamAV isn't needed for a clean native scan, and the coverage line says what
/// it did and didn't cover.
#[test]
fn verdict_clean_without_clamav() {
    let html = render_integrity(native_scan());
    assert!(html.contains(r#"data-verdict="clean""#));
    assert!(html.contains("Clean —"));
    assert!(html.contains("chk-dot ok"));
}

#[test]
fn verdict_partial_when_the_scan_did_not_cover_the_site() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        coverage: hyperion_types::ScanCoverage {
            partial_reasons: vec!["stopped after 500000 files".into()],
            ..native_scan().coverage
        },
        ..native_scan()
    });
    assert!(html.contains(r#"data-verdict="partial""#));
    assert!(html.contains("Partly checked"));
    assert!(!html.contains("Clean —"));
}

/// A scan in flight shows its spinner next to a standing finding instead of
/// hiding it, and stands in for the verdict when there is nothing else to say.
#[test]
fn verdict_running_keeps_standing_findings_visible() {
    let idle = render_integrity(hyperion_types::WpIntegrityScanResult {
        scan_queued: true,
        ..native_scan()
    });
    assert!(idle.contains(r#"data-verdict="running""#));
    assert!(idle.contains("No verdict until the scan finishes"));
    assert!(idle.contains("scanning in the background"));
    assert!(!idle.contains("Clean —"));

    let busy = render_integrity(hyperion_types::WpIntegrityScanResult {
        scan_queued: true,
        findings: vec![rule_hit("a/shell.php")],
        ..native_scan()
    });
    assert!(busy.contains(r#"data-verdict="findings""#));
    assert!(busy.contains("a/shell.php"));
    assert!(busy.contains("scanning in the background"));
}

#[test]
fn verdict_never_says_nothing_was_verified() {
    let html = render_integrity(Default::default());
    assert!(html.contains(r#"data-verdict="never""#));
    assert!(html.contains("Not scanned yet"));
    assert!(html.contains("nothing was verified"));
}

#[test]
fn coverage_line_names_database_not_scanned() {
    let html = render_integrity(native_scan());
    assert!(html.contains("The database is not scanned"));
    // …on a state with no scan too.
    assert!(render_integrity(Default::default()).contains("The database is not scanned"));
}

#[test]
fn coverage_line_counts_themes() {
    let html = render_integrity(native_scan());
    assert!(html.contains("3 of 4 plugin(s)"));
    assert!(html.contains("1 of 2 theme(s)"));
    assert!(html.contains("against wordpress.org"));
    assert!(html.contains("1200 files watched"));
}

#[test]
fn watching_since_shown_after_first_scan() {
    let html = render_integrity(native_scan());
    assert!(html.contains("since 2026-11-07"), "{html}");
    // Earlier changes can't be proven, and the card says why that date is there.
    let fresh = render_integrity(hyperion_types::WpIntegrityScanResult {
        coverage: hyperion_types::ScanCoverage {
            watching_since: 0,
            ..native_scan().coverage
        },
        ..native_scan()
    });
    assert!(!fresh.contains("watched since"));
}

#[test]
fn pilot_label_shown_while_report_only() {
    let pilot = render_integrity(hyperion_types::WpIntegrityScanResult {
        report_only: true,
        ..native_scan()
    });
    assert!(pilot.contains("running in test mode"));
    assert!(pilot.contains("don't send alerts yet"));
    let live = render_integrity(native_scan());
    assert!(!live.contains("test mode"));
    // The pilot changes no verdict: the panel shows what the scan found.
    let hit = render_integrity(hyperion_types::WpIntegrityScanResult {
        report_only: true,
        findings: vec![rule_hit("x.php")],
        ..native_scan()
    });
    assert!(hit.contains(r#"data-verdict="findings""#));
}

#[test]
fn partial_names_what_did_not_run() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        coverage: hyperion_types::ScanCoverage {
            partial_reasons: vec![
                "symlinked directories not looked at: <evil>".into(),
                "stopped after 500000 files".into(),
            ],
            ..native_scan().coverage
        },
        ..native_scan()
    });
    assert!(html.contains("didn't finish"));
    assert!(html.contains("stopped after 500000 files"));
    assert!(html.contains("symlinked directories not looked at: &lt;evil&gt;"));
    assert!(!html.contains("<evil>"));
    assert!(!html.contains("malware not scanned"));

    // WordPress, and the comparison could not run: no wp-cli, no blame on the site.
    let offline = render_integrity(hyperion_types::WpIntegrityScanResult {
        wp_cli_ok: false,
        coverage: hyperion_types::ScanCoverage {
            upstream_ran: false,
            ..native_scan().coverage
        },
        ..native_scan()
    });
    assert!(offline.contains(r#"data-verdict="partial""#));
    assert!(offline
        .contains("wordpress.org could not be reached or the WordPress version could not be read"));
    assert!(!offline.contains("wp-cli"));
    assert!(!offline.contains("Clean —"));
}

/// Everything a tenant controls reaches the page through askama's escaping, with
/// control characters made visible.
#[test]
fn snippet_is_escaped() {
    let nasty = hyperion_types::SiteFileFinding {
        rel: "up/<script>alert(1)</script>\u{1b}[31m\nx\u{202e}.php".into(),
        snippet: "<script>alert('s')</script>\u{7}".into(),
        rule_id: Some("<b>rule</b>".into()),
        domains: vec!["<i>evil.example</i>".into()],
        ..rule_hit("x")
    };
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        findings: vec![nasty.clone()],
        review: vec![nasty],
        coverage: hyperion_types::ScanCoverage {
            partial_reasons: vec!["<script>reason</script>".into()],
            ..native_scan().coverage
        },
        malware: vec![hyperion_types::WpMalwareHit {
            path: "/h/<script>m</script>".into(),
            signature: "<script>sig</script>".into(),
        }],
        ..native_scan()
    });
    assert!(!html.contains("<script"), "{html}");
    assert!(!html.contains("<b>rule"));
    assert!(!html.contains("<i>evil"));
    assert!(html.contains("&lt;script&gt;alert(1)"));
    for bad in ['\u{1b}', '\u{7}', '\u{202e}'] {
        assert!(!html.contains(bad), "{bad:?} leaked");
    }
    // A newline in a path doesn't break the line it sits on.
    assert!(!html.contains("\nx"));
}

#[test]
fn lists_are_capped_at_fifty_with_a_count() {
    let many: Vec<_> = (0..60).map(|i| rule_hit(&format!("f/{i}.php"))).collect();
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        findings: many.clone(),
        review: many,
        ..native_scan()
    });
    assert!(html.contains("f/49.php"));
    assert!(!html.contains("f/50.php"));
    assert!(html.contains("Showing 50 of 60"));
}

/// A whole plugin differing is one fact, worded as such.
#[test]
fn component_level_finding_says_the_plugin_no_longer_matches() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        plugins_failed: vec![hyperion_types::WpIntegrityPluginResult {
            source: None,
            slug: "akismet".into(),
            issues: vec![hyperion_types::WpIntegrityFileIssue {
                path: ".".into(),
                message: "9 of 10 files differ from wordpress.org, 0 added".into(),
            }],
            ..Default::default()
        }],
        findings: vec![hyperion_types::SiteFileFinding {
            rel: "wp-content/plugins/akismet".into(),
            kind: hyperion_types::FindingKind::UpstreamModified,
            severity: "high".into(),
            component: Some("akismet".into()),
            source_label: Some("wordpress.org".into()),
            snippet: "9 of 10 files differ from wordpress.org, 0 added".into(),
            ..Default::default()
        }],
        core_modified: vec![".".into()],
        ..native_scan()
    });
    assert!(html.contains("this plugin no longer matches wordpress.org"));
    assert!(html.contains("most of WordPress core no longer matches"));
    // The same fact isn't listed a second time under the findings.
    assert!(!html.contains("<code>wp-content/plugins/akismet</code>"));
    // Core's "." and the plugin's "." are one fact each.
    assert!(html.contains("2 file(s) need attention"));
}

/// A vendor package is not wordpress.org, and the card doesn't claim it is.
#[test]
fn component_finding_names_its_own_reference() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        plugins_failed: vec![hyperion_types::WpIntegrityPluginResult {
            source: None,
            slug: "elementor-pro".into(),
            issues: vec![hyperion_types::WpIntegrityFileIssue {
                path: ".".into(),
                message: "x".into(),
            }],
            ..Default::default()
        }],
        findings: vec![hyperion_types::SiteFileFinding {
            rel: "wp-content/plugins/elementor-pro".into(),
            kind: hyperion_types::FindingKind::UpstreamModified,
            component: Some("elementor-pro".into()),
            source_label: Some("vendor package".into()),
            ..Default::default()
        }],
        ..native_scan()
    });
    assert!(html.contains("this plugin no longer matches the vendor&#x27;s package"));
    // A private plugin sharing a slug with a wordpress.org one must not be offered
    // a replacement from wordpress.org.
    assert!(!html.contains("/hostings/integrity/reinstall-plugin"));
    assert!(!html.contains("Reinstall elementor-pro"));
    assert!(!html.contains("from wordpress.org and replaces"));
}

/// The reinstall button needs a positive "wordpress.org" label on a native
/// record: a missing one (findings cut by the cap) is not read as wordpress.org.
/// Slug text shown in the dialog is made printable.
#[test]
fn reinstall_needs_wordpress_org_as_the_reference() {
    let failed = |slug: &str| hyperion_types::WpIntegrityPluginResult {
        source: None,
        slug: slug.into(),
        issues: vec![hyperion_types::WpIntegrityFileIssue {
            path: "a.php".into(),
            message: "Checksum does not match".into(),
        }],
        ..Default::default()
    };
    let labelled = |slug: &str, label: &str| hyperion_types::SiteFileFinding {
        component: Some(slug.into()),
        source_label: Some(label.into()),
        kind: hyperion_types::FindingKind::UpstreamModified,
        ..Default::default()
    };
    let org = render_integrity(hyperion_types::WpIntegrityScanResult {
        plugins_failed: vec![failed("akismet\u{1b}")],
        findings: vec![labelled("akismet\u{1b}", "wordpress.org")],
        ..native_scan()
    });
    assert!(org.contains("/hostings/integrity/reinstall-plugin"));
    assert!(org.contains("Reinstall akismet\u{fffd}"));

    let unlabelled = render_integrity(hyperion_types::WpIntegrityScanResult {
        plugins_failed: vec![failed("akismet")],
        ..native_scan()
    });
    assert!(!unlabelled.contains("/hostings/integrity/reinstall-plugin"));
    assert!(unlabelled.contains("the list of files was cut short"));
    assert!(unlabelled.contains("can't tell which source this plugin was compared with"));
    assert!(!unlabelled.contains("not wordpress.org"));

    let vendor = render_integrity(hyperion_types::WpIntegrityScanResult {
        plugins_failed: vec![failed("acf-pro")],
        findings: vec![labelled("acf-pro", "vendor package")],
        ..native_scan()
    });
    assert!(!vendor.contains("/hostings/integrity/reinstall-plugin"));
    assert!(vendor.contains("don't match the vendor&#x27;s package"));
    assert!(vendor.contains("would install a different plugin"));
    assert!(!vendor.contains("the list of files was cut short"));

    // A record from before the label could only have meant wordpress.org.
    let old = render_integrity(hyperion_types::WpIntegrityScanResult {
        wp_cli_ok: true,
        scanned_at: 1,
        plugins_failed: vec![failed("akismet")],
        ..Default::default()
    });
    assert!(old.contains("/hostings/integrity/reinstall-plugin"));
}

/// The scan's error text reaches the page printable and escaped.
#[test]
fn scan_error_is_escaped_and_printable() {
    let html = render_integrity(integrity_not_checked(
        "<script>x</script>\u{1b}\nboom".into(),
    ));
    assert!(!html.contains("<script>"));
    assert!(!html.contains('\u{1b}'));
    assert!(html.contains("&lt;script&gt;"));
}

#[test]
fn theme_failures_are_listed() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        themes_failed: vec![hyperion_types::WpIntegrityPluginResult {
            source: None,
            slug: "twentytwentyfour".into(),
            issues: vec![hyperion_types::WpIntegrityFileIssue {
                path: "functions.php".into(),
                message: "Checksum does not match".into(),
            }],
            ..Default::default()
        }],
        ..native_scan()
    });
    assert!(html.contains(r#"data-verdict="findings""#));
    assert!(html.contains("Theme <code>twentytwentyfour</code>"));
    assert!(html.contains("functions.php"));
    assert!(html.contains("1 file(s) need attention"));
    // Nothing says it was compared with wordpress.org, so no button for it.
    assert!(!html.contains("reinstall-theme"));
}

fn card_for(can_manage: bool, can_trust: bool) -> String {
    let file = |rel: &str, kind, sha: &str| hyperion_types::SiteFileFinding {
        rel: rel.into(),
        kind,
        severity: "medium".into(),
        sha256: sha.into(),
        ..Default::default()
    };
    let scan = hyperion_types::WpIntegrityScanResult {
        findings: vec![hyperion_types::SiteFileFinding {
            rule_id: Some("php.eval".into()),
            severity: "high".into(),
            ..file(
                "wp-content/uploads/s.php",
                hyperion_types::FindingKind::RuleHit,
                "aa",
            )
        }],
        review: vec![
            file("new.php", hyperion_types::FindingKind::BaselineChange, "bb"),
            hyperion_types::SiteFileFinding {
                symlink: true,
                ..file("l.php", hyperion_types::FindingKind::BaselineChange, "cc")
            },
        ],
        ..native_scan()
    };
    IntegrityCardTpl {
        scan,
        selector: "example.com".into(),
        csrf_token: "t".into(),
        can_manage,
        can_trust,
        quarantine: hyperion_types::QuarantineList {
            items: vec![hyperion_types::QuarantinedFile {
                id: "ab".repeat(16),
                rel: "old\u{202e}.php".into(),
                time: 1_700_000_000,
                ..Default::default()
            }],
            total: 70,
        },
        ..Default::default()
    }
    .render()
    .expect("renders")
}

/// Why the vendor step didn't run is the site's own business. Which hosts its
/// package links name is the operator's, and no card shows it.
#[test]
fn the_card_shows_the_vendor_note_and_never_the_unlisted_hosts() {
    let mut scan = native_scan();
    scan.coverage.vendor_note = Some("wp-config.php couldn't be read here".into());
    scan.coverage.unknown_vendor_hosts = vec!["updates.vendor.example".into()];
    let html = IntegrityCardTpl {
        scan,
        selector: "example.com".into(),
        csrf_token: "t".into(),
        can_manage: true,
        can_trust: true,
        ..Default::default()
    }
    .render()
    .expect("renders");
    assert!(html.contains("be read here."), "{html}");
    assert!(!html.contains("updates.vendor.example"), "{html}");
    assert!(
        !html.contains("didn't finish"),
        "the note isn't a partial scan"
    );
}

fn card_of(scan: hyperion_types::WpIntegrityScanResult, can_trust: bool) -> String {
    IntegrityCardTpl {
        scan,
        selector: "example.com".into(),
        csrf_token: "t".into(),
        can_manage: true,
        can_trust,
        ..Default::default()
    }
    .render()
    .expect("renders")
}

/// What a vendor verified is said to be, and the headline doesn't credit
/// wordpress.org with it.
#[test]
fn the_card_counts_vendor_verified_apart_from_wordpress_org() {
    let mut scan = native_scan();
    scan.clamav_available = true;
    scan.coverage.upstream_ran = true;
    scan.plugins_checked = 3;
    scan.plugins_total = 4;
    scan.coverage.plugins_verified = 3;
    scan.coverage.plugins_vendor_verified = 2;
    scan.coverage.themes_verified = 1;
    scan.coverage.themes_total = 2;
    let html = card_of(scan.clone(), true);
    assert!(html.contains("core, 1 of 4 plugin(s)"), "{html}");
    assert!(
        html.contains("2 of 4 plugin(s) and 0 of 2 theme(s) against the vendor"),
        "{html}"
    );
    assert!(!html.contains("files match WordPress.org"), "{html}");
    assert!(
        html.contains("files match their reference copies"),
        "{html}"
    );

    scan.coverage.plugins_vendor_verified = 0;
    let html = card_of(scan, true);
    assert!(html.contains("core, 3 of 4 plugin(s)"), "{html}");
    assert!(!html.contains("against the vendor"), "{html}");
    assert!(html.contains("files match WordPress.org"), "{html}");
}

/// Held for review: no Quarantine next to something unproven, and the label says
/// why it's there. A wordpress.org difference in review keeps its button.
#[test]
fn a_held_vendor_difference_offers_no_quarantine() {
    let held = |label: &str| hyperion_types::SiteFileFinding {
        rel: "wp-content/plugins/pro/a.php".into(),
        kind: hyperion_types::FindingKind::UpstreamModified,
        severity: "medium".into(),
        sha256: "aa".into(),
        component: Some("pro".into()),
        source_label: Some(label.into()),
        ..Default::default()
    };
    let mut scan = native_scan();
    scan.review = vec![held(hyperion_types::VENDOR_PACKAGE_LABEL)];
    let html = card_of(scan.clone(), true);
    assert!(!html.contains("/hostings/integrity/quarantine"), "{html}");
    assert!(html.contains("not confirmed"), "{html}");

    scan.review = vec![held(hyperion_types::PACKAGES_DISAGREE_LABEL)];
    let html = card_of(scan.clone(), true);
    assert!(!html.contains("/hostings/integrity/quarantine"), "{html}");
    assert!(
        html.contains("packages for this version disagree"),
        "{html}"
    );

    scan.review = vec![held("wordpress.org")];
    assert!(card_of(scan, true).contains("/hostings/integrity/quarantine"));
}

/// Where a reference came from names other hostings, and forgetting it decides what
/// everyone's site is judged by: operators only.
#[test]
fn only_an_operator_sees_where_a_package_came_from_and_can_forget_it() {
    let mut scan = native_scan();
    scan.coverage.vendor_packages = vec![hyperion_types::VendorPackageInfo {
        slug: "pro".into(),
        version: "1.0".into(),
        final_host: "wpml.org".into(),
        hostings: vec!["01JOTHERTENANT".into()],
        at: 1_794_055_205,
        disputed: true,
        ..Default::default()
    }];
    let html = card_of(scan.clone(), true);
    assert!(
        html.contains(r#"hx-post="/hostings/integrity/vendor-forget""#),
        "{html}"
    );
    assert!(
        html.contains("data-confirm-title=\"Forget this package\""),
        "{html}"
    );
    assert!(html.contains("01JOTHERTENANT"), "{html}");
    assert!(html.contains("wpml.org"), "{html}");

    let customer = card_of(scan, false);
    assert!(!customer.contains("vendor-forget"), "{customer}");
    assert!(!customer.contains("01JOTHERTENANT"), "{customer}");
    assert!(!customer.contains("wpml.org"), "{customer}");
}

/// A stolen customer login can move a file out of harm's way and can't approve
/// one: no Trust anywhere on the card, and it says who is going to look.
#[test]
fn customer_cannot_trust_but_can_quarantine() {
    let html = card_for(true, false);
    assert!(html.contains(r#"hx-post="/hostings/integrity/quarantine""#));
    assert!(html.contains(r#"hx-post="/hostings/integrity/restore""#));
    assert!(!html.contains("/hostings/integrity/trust"));
    assert!(html.contains("waiting for your provider to check"));
}

/// Read-only: the items and the list are there, and no button the POST would refuse.
#[test]
fn viewer_can_do_neither() {
    let html = card_for(false, false);
    assert!(html.contains("new.php"));
    assert!(html.contains("In quarantine — 70"));
    assert!(!html.contains("/hostings/integrity/quarantine"));
    assert!(!html.contains("/hostings/integrity/restore"));
    assert!(!html.contains("/hostings/integrity/trust"));
}

/// Confirm attributes on the `<form>`, where the driver reads them.
#[test]
fn file_actions_confirm_on_the_form_and_say_what_matters() {
    let html = card_for(true, true);
    let form = |action: &str, marker: &str| -> String {
        html.split(&format!(r#"hx-post="/hostings/integrity/{action}""#))
            .skip(1)
            .filter_map(|part| part.split("</form>").next())
            .find(|f| f.contains(marker) && f.contains("data-confirm-title"))
            .unwrap_or_else(|| panic!("no {action} form for {marker}"))
            .to_string()
    };
    // A symlink can only be trusted, and the dialog says what that leaves out.
    let link = form("trust", r#"value="l.php""#);
    assert!(
        link.contains("target&#x27;s content isn&#x27;t scanned")
            || link.contains("target's content isn't scanned"),
        "{link}"
    );
    assert!(link.find("data-confirm-body").expect("body") < link.find("<button").expect("button"));
    assert!(!html
        .split(r#"hx-post="/hostings/integrity/quarantine""#)
        .any(|p| p
            .split("</form>")
            .next()
            .is_some_and(|f| f.contains(r#"value="l.php""#))));
    // Trust all counts what it takes, which isn't the rule hit in findings.
    let all = form("trust-all", "data-confirm-confirm-label");
    assert!(all.contains("Accepts 2 file(s)"), "{all}");
    assert!(all.contains("Trust 2 file(s)"), "{all}");
    assert!(all.contains("symlinks"), "{all}");
    // The list is capped by the node, and the card says what it isn't showing.
    assert!(html.contains("Showing 1 of 70 files."));
    assert!(html.contains(&"ab".repeat(16)));
    assert!(!html.contains('\u{202e}'));
}

/// Quarantine warns when the file is core, a component's, or looks loaded.
#[test]
fn quarantine_warns_where_the_site_may_break() {
    let scan_with = |rel: &str, kind| hyperion_types::WpIntegrityScanResult {
        findings: vec![hyperion_types::SiteFileFinding {
            rel: rel.into(),
            kind,
            rule_id: Some("php.eval".into()),
            sha256: "aa".into(),
            ..Default::default()
        }],
        ..native_scan()
    };
    let render = |scan| {
        IntegrityCardTpl {
            scan,
            selector: "example.com".into(),
            csrf_token: "t".into(),
            can_manage: true,
            ..Default::default()
        }
        .render()
        .expect("renders")
    };
    use hyperion_types::FindingKind as K;
    for (rel, kind) in [
        ("wp-includes/x.php", K::CoreModified),
        ("wp-content/plugins/p/x.php", K::UpstreamModified),
        ("wp-content/mu-plugins/x.php", K::RuleHit),
        ("wp-content/themes/t/functions.php", K::RuleHit),
        ("wp-content/plugins/p/p.php", K::RuleHit),
        ("wp-content/plugins/single.php", K::RuleHit),
        ("wp-content/object-cache.php", K::RuleHit),
        (".htaccess", K::RuleHit),
    ] {
        let html = render(scan_with(rel, kind));
        assert!(html.contains("it may break; restore is one click"), "{rel}");
    }
    for rel in [
        "wp-content/uploads/s.php",
        "wp-content/themes/t/inc/functions.php",
    ] {
        let html = render(scan_with(rel, K::RuleHit));
        assert!(html.contains("/hostings/integrity/quarantine"), "{rel}");
        assert!(!html.contains("it may break"), "{rel}");
    }
    // wp-config.php gets no button at all, and the node says why if asked.
    let html = render(scan_with("wp-config.php", K::RuleHit));
    assert!(!html.contains("/hostings/integrity/quarantine"));
}

/// A theme compared with wordpress.org gets the same fix as a plugin, and only then.
#[test]
fn reinstall_theme_is_for_wordpress_org_themes() {
    let themed = |label: Option<&str>, version: &str, can_manage: bool| {
        let scan = hyperion_types::WpIntegrityScanResult {
            findings: vec![hyperion_types::SiteFileFinding {
                rel: "wp-content/themes/t/x.php".into(),
                kind: hyperion_types::FindingKind::UpstreamModified,
                component: Some("t".into()),
                source_label: label.map(str::to_string),
                sha256: "aa".into(),
                ..Default::default()
            }],
            themes_failed: vec![hyperion_types::WpIntegrityPluginResult {
                source: None,
                slug: "t".into(),
                issues: vec![hyperion_types::WpIntegrityFileIssue {
                    path: "x.php".into(),
                    message: "Checksum does not match".into(),
                }],
                version: version.into(),
            }],
            ..native_scan()
        };
        IntegrityCardTpl {
            scan,
            selector: "example.com".into(),
            csrf_token: "t".into(),
            can_manage,
            ..Default::default()
        }
        .render()
        .expect("renders")
    };
    let ok = themed(Some("wordpress.org"), "2.5", true);
    assert!(ok.contains(r#"hx-post="/hostings/integrity/reinstall-theme""#));
    assert!(ok.contains("Downloads version 2.5 of t"));
    // The line under the theme can be quarantined too.
    assert!(ok.contains(r#"value="wp-content/themes/t/x.php""#));
    assert!(!themed(Some("vendor package"), "2.5", true).contains("reinstall-theme"));
    assert!(!themed(None, "2.5", true).contains("reinstall-theme"));
    assert!(!themed(Some("wordpress.org"), "", true).contains("reinstall-theme"));
    assert!(!themed(Some("wordpress.org"), "2.5", false).contains("reinstall-theme"));
}

/// A native record with no label says nothing about where a component came from.
#[test]
fn an_unlabelled_native_record_names_no_source() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        plugins_failed: vec![hyperion_types::WpIntegrityPluginResult {
            source: None,
            slug: "p".into(),
            issues: vec![hyperion_types::WpIntegrityFileIssue {
                path: ".".into(),
                message: "x".into(),
            }],
            ..Default::default()
        }],
        ..native_scan()
    });
    assert!(html.contains("don't match its source"), "{html}");
    assert!(html.contains("no longer matches its source"), "{html}");
    assert!(!html.contains("match wordpress.org"));
}

/// The reinstall buttons send the request the node checks, not the one that takes
/// any slug.
#[test]
fn reinstall_goes_through_the_checked_request() {
    let sel = parse_selector("example.com").expect("selector");
    assert!(matches!(
        integrity_reinstall_request(sel, "akismet".into(), true),
        Request::ScanComponentReinstall { theme: true, .. }
    ));
    let src = include_str!("integrity.rs");
    assert!(!src.contains("WpPluginAction::Reinstall"));
}

/// A file never read says so before anyone accepts it, and one read only in part
/// isn't called a malware match.
#[test]
fn trusting_something_unread_says_it_was_unread() {
    let render = |f: hyperion_types::SiteFileFinding| {
        IntegrityCardTpl {
            scan: hyperion_types::WpIntegrityScanResult {
                review: vec![f],
                ..native_scan()
            },
            selector: "example.com".into(),
            csrf_token: "t".into(),
            can_trust: true,
            ..Default::default()
        }
        .render()
        .expect("renders")
    };
    let unread = render(hyperion_types::SiteFileFinding {
        rel: "pad.php".into(),
        kind: hyperion_types::FindingKind::TooLargeToInspect,
        sha256: "aa".into(),
        snippet: "70000000 bytes: too large to read".into(),
        ..Default::default()
    });
    assert!(unread.contains("This file was never read"), "{unread}");
    // Not on offer in bulk.
    assert!(!unread.contains("/hostings/integrity/trust-all"));

    let part = render(hyperion_types::SiteFileFinding {
        rel: "big.php".into(),
        kind: hyperion_types::FindingKind::TooLargeToInspect,
        rule_id: Some("too_large_to_inspect".into()),
        sha256: "aa".into(),
        ..Default::default()
    });
    assert!(part.contains("never read to the end"), "{part}");
    assert!(!part.contains("matched a malware rule"), "{part}");
}

/// With no hash there's no button, and it says what to do instead.
#[test]
fn a_hard_linked_item_says_to_remove_it_over_sftp() {
    let html = IntegrityCardTpl {
        scan: hyperion_types::WpIntegrityScanResult {
            review: vec![hyperion_types::SiteFileFinding {
                rel: "a.php".into(),
                kind: hyperion_types::FindingKind::BaselineChange,
                snippet: hyperion_types::HARD_LINKED_SNIPPET.into(),
                ..Default::default()
            }],
            ..native_scan()
        },
        selector: "example.com".into(),
        csrf_token: "t".into(),
        can_manage: true,
        can_trust: true,
        ..Default::default()
    }
    .render()
    .expect("renders");
    assert!(html.contains("remove it over SFTP"), "{html}");
    assert!(!html.contains("/hostings/integrity/quarantine"));
    assert!(!html.contains(r#"/hostings/integrity/trust""#));
}

/// The card says why there's no verdict, and it isn't the scan's own.
#[test]
fn an_edited_record_says_it_is_being_checked_again() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        awaiting_rescan: true,
        clamav_available: true,
        ..native_scan()
    });
    assert!(html.contains(r#"data-verdict="running""#), "{html}");
    assert!(html.contains("re-checking after your change"), "{html}");
    assert!(!html.contains("Clean —"), "{html}");
}

/// A node too old to list quarantine doesn't take the rest of the card with it.
#[test]
fn an_unlistable_quarantine_says_so() {
    let html = IntegrityCardTpl {
        scan: native_scan(),
        selector: "example.com".into(),
        csrf_token: "t".into(),
        quarantine_note: Some(action_error_text("unknown variant `scan_quarantine_list`")),
        ..Default::default()
    }
    .render()
    .expect("renders");
    assert!(
        html.contains("Quarantined files can&#x27;t be listed: this server needs updating.")
            || html.contains("Quarantined files can't be listed: this server needs updating."),
        "{html}"
    );
}

/// An old node refuses these by name. A refusal reads as itself.
#[test]
fn action_errors_read_as_words() {
    assert_eq!(
        action_error_text("unknown variant `scan_file_trust`, expected one of"),
        "this server needs updating"
    );
    assert_eq!(
        action_error_text("conflict: this changed since the last scan; scan again"),
        "this changed since the last scan; scan again"
    );
}

/// A rule-carrying comparison standing alone is one file in the headline.
#[test]
fn headline_counts_a_lone_rule_carrying_comparison() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        findings: vec![hyperion_types::SiteFileFinding {
            rel: "wp-content/plugins/p/a.php".into(),
            kind: hyperion_types::FindingKind::UpstreamModified,
            rule_id: Some("php.eval".into()),
            component: Some("p".into()),
            ..Default::default()
        }],
        ..native_scan()
    });
    assert!(html.contains(r#"data-verdict="findings""#));
    assert!(html.contains("1 file(s) need attention"));
    assert!(!html.contains("0 file(s)"));
}

/// A tampered Hyperion mu-plugin has no section of its own: the card says it
/// needs attention, lists it, and offers to move it away.
#[test]
fn a_tampered_hyperion_file_is_listed_and_can_be_quarantined() {
    let html = card_of(
        hyperion_types::WpIntegrityScanResult {
            findings: vec![hyperion_types::SiteFileFinding {
                rel: "wp-content/mu-plugins/hyperion.php".into(),
                kind: hyperion_types::FindingKind::UpstreamModified,
                severity: "high".into(),
                sha256: "aa".into(),
                snippet: "differs from what this Hyperion version writes".into(),
                source_label: Some("hyperion".into()),
                ..Default::default()
            }],
            ..native_scan()
        },
        true,
    );
    assert!(html.contains(r#"data-verdict="findings""#), "{html}");
    assert!(html.contains("1 file(s) need attention"), "{html}");
    assert!(html.contains("Files that need a look — 1"), "{html}");
    assert!(
        html.contains("wp-content/mu-plugins/hyperion.php"),
        "{html}"
    );
    assert!(
        html.contains(r#"hx-post="/hostings/integrity/quarantine""#),
        "{html}"
    );
}

/// A site with no WordPress has no release to compare with, which is not a
/// failure, and its card never talks about wordpress.org.
fn non_wordpress_scan() -> hyperion_types::WpIntegrityScanResult {
    hyperion_types::WpIntegrityScanResult {
        native_scan_ran: true,
        scanned_at: 1_794_055_205,
        coverage: hyperion_types::ScanCoverage {
            no_upstream: true,
            files_watched: 80,
            watching_since: 1_794_055_205,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn non_wordpress_card_never_mentions_wordpress() {
    for scan in [
        non_wordpress_scan(),
        hyperion_types::WpIntegrityScanResult {
            findings: vec![rule_hit("index.php")],
            ..non_wordpress_scan()
        },
        hyperion_types::WpIntegrityScanResult {
            review: vec![hyperion_types::SiteFileFinding {
                rel: "a.js".into(),
                ..Default::default()
            }],
            ..non_wordpress_scan()
        },
        hyperion_types::WpIntegrityScanResult {
            coverage: hyperion_types::ScanCoverage {
                partial_reasons: vec!["stopped early".into()],
                ..non_wordpress_scan().coverage
            },
            ..non_wordpress_scan()
        },
    ] {
        let html = render_integrity(scan);
        assert!(!html.to_lowercase().contains("wordpress"), "{html}");
        assert!(!html.contains("plugin(s)"));
        assert!(!html.contains("theme(s)"));
    }
    let clean = render_integrity(non_wordpress_scan());
    assert!(clean.contains(r#"data-verdict="clean""#));
    assert!(clean.contains("80 files watched"));
    // ClamAV is optional and covers such a site too; the card doesn't call it a
    // fault, and the native scan's own reading is said first.
    assert!(clean.contains("files are read for known malware patterns; ClamAV is optional"));
    assert!(!clean.contains("tone-warn\">not scanned"));
}

/// Hostings other than WordPress ones get the card on the Activity tab: PHP
/// and static sites that have no WordPress, never a reverse proxy. The
/// overview holds only the sentence, the facts, the tasks and the details.
#[test]
fn card_on_overview_tab_for_php_kind_without_wordpress() {
    assert!(integrity_on_overview("php", false));
    assert!(integrity_on_overview("static", false));
    // WordPress keeps its row on the WordPress tab, and one card per site.
    assert!(!integrity_on_overview("php", true));
    let page = include_str!("../../../templates/hostings_detail.html");
    let overview = page
        .split(r#"id="tab-overview""#)
        .nth(1)
        .and_then(|r| r.split(r#"id="tab-ssl""#).next())
        .expect("overview tab");
    assert!(!overview.contains("integrity-panel"));
    let activity = page
        .split(r#"id="tab-monitor""#)
        .nth(1)
        .and_then(|r| r.split(r#"id="tab-docker""#).next())
        .expect("activity tab");
    assert!(activity.contains("self.integrity_on_overview()"));
    assert!(activity.contains(r#"hx-get="/hostings/{{ detail.id.as_str() }}/integrity-panel""#));
    assert_eq!(activity.matches("integrity-panel").count(), 1);
    // The WordPress tab still has its own row, under a WordPress site only.
    let wp = page
        .split(r#"id="tab-wordpress""#)
        .nth(1)
        .and_then(|r| r.split(r#"id="tab-settings""#).next())
        .expect("wordpress tab");
    assert!(wp.contains("integrity-panel"));
}

#[test]
fn no_card_for_reverse_proxy() {
    assert!(!integrity_on_overview("reverse_proxy", false));
    assert!(!integrity_on_overview("reverse_proxy", true));
    assert!(!integrity_on_overview("redirect", false));
}

/// Hits from an earlier pass still show when the latest pass couldn't run.
#[test]
fn clamav_hits_show_when_the_last_pass_did_not_run() {
    let html = render_integrity(hyperion_types::WpIntegrityScanResult {
        clamav_available: false,
        scanned_at: 1,
        malware: vec![hyperion_types::WpMalwareHit {
            path: "/home/x/a.php".into(),
            signature: "Php.Trojan.Webshell-1".into(),
        }],
        ..Default::default()
    });
    assert!(html.contains("Php.Trojan.Webshell-1"));
}

/// The outcome of a fix renders inside the row (HTMX won't swap an error
/// status), worded so a failure can't be read as success.
#[test]
fn fix_outcome_renders_in_the_card() {
    let ok = IntegrityCardTpl {
        scan: hyperion_types::WpIntegrityScanResult {
            wp_cli_ok: true,
            core_ok: true,
            ..Default::default()
        },
        selector: "example.com".into(),
        csrf_token: "t".into(),
        notice: Some((true, "WordPress 6.4.2 core files replaced.".into())),
        ..Default::default()
    }
    .render()
    .expect("renders");
    assert!(ok.contains("Fixed: WordPress 6.4.2 core files replaced."));
    let failed = IntegrityCardTpl {
        scan: integrity_not_checked("x".into()),
        selector: "example.com".into(),
        csrf_token: "t".into(),
        notice: Some((false, "download failed".into())),
        ..Default::default()
    }
    .render()
    .expect("renders");
    assert!(failed.contains("Fix failed: download failed"));
    assert!(failed.contains("tone-err"));
}

/// Every outdated row on the Updates row gets its own update button: each
/// core release (a major says what can break before anything runs), and each
/// plugin and theme by slug. A viewer without WpManage sees the rows but no
/// button the POST would refuse, and an up-to-date site names its release.
#[test]
fn the_updates_row_offers_every_update_by_hand() {
    let scan = |core_updates, findings| hyperion_types::WpVulnScanResult {
        checked: 4,
        core_version: "6.5.3".into(),
        core_checked: true,
        core_updates,
        findings,
        ..Default::default()
    };
    let finding =
        |slug: &str, kind: &str, from: &str, to: &str, major: bool| hyperion_types::WpVulnFinding {
            slug: slug.into(),
            name: slug.into(),
            kind: kind.into(),
            installed_version: from.into(),
            patched_version: to.into(),
            update_type: if major { "major" } else { "minor" }.into(),
            auto_updatable: !major,
            ..Default::default()
        };
    let full = || {
        scan(
            vec![
                hyperion_types::WpCoreUpdate {
                    version: "6.7.1".into(),
                    update_type: "major".into(),
                },
                hyperion_types::WpCoreUpdate {
                    version: "6.5.5".into(),
                    update_type: "minor".into(),
                },
            ],
            vec![
                finding("woocommerce", "plugin", "8.9.1", "9.4.0", true),
                finding("astra", "theme", "4.6.1", "4.6.9", false),
            ],
        )
    };
    let html = wp_updates::VulnPanelTpl::new(full(), "kos.cz".into(), true, "tok".into(), true)
        .render()
        .expect("render");
    assert_eq!(
        html.matches(r#"action="/hostings/wp/core-update""#).count(),
        2
    );
    assert!(html.contains(r#"name="version" value="6.7.1""#), "{html}");
    assert!(html.contains(r#"name="version" value="6.5.5""#), "{html}");
    assert!(html.contains("is a major release"), "{html}");
    assert!(html.contains("Update to 6.7.1"), "{html}");
    // Plugin and theme by slug, through the existing action endpoints.
    assert!(
        html.contains(r#"action="/hostings/wp/plugin-action""#),
        "{html}"
    );
    assert!(
        html.contains(r#"name="slug" value="woocommerce""#),
        "{html}"
    );
    assert!(
        html.contains(r#"action="/hostings/wp/theme-action""#),
        "{html}"
    );
    assert!(html.contains(r#"name="slug" value="astra""#), "{html}");
    assert_eq!(html.matches(r#"name="action" value="update""#).count(), 2);
    // The site's own row returns to the site, never to /vulns.
    assert!(!html.contains(r#"name="back""#), "{html}");
    // A major plugin release confirms first; a minor one does not.
    assert!(
        html.contains(r#"data-confirm-title="Update woocommerce to 9.4.0""#),
        "{html}"
    );
    assert!(
        !html.contains(r#"data-confirm-title="Update astra"#),
        "{html}"
    );

    let viewer = wp_updates::VulnPanelTpl::new(full(), "kos.cz".into(), true, "tok".into(), false)
        .render()
        .expect("render");
    assert!(viewer.contains("woocommerce"), "{viewer}");
    assert!(!viewer.contains("upd-act"), "{viewer}");
    assert!(!viewer.contains("core-update"), "{viewer}");

    let none = wp_updates::VulnPanelTpl::new(
        scan(vec![], vec![]),
        "kos.cz".into(),
        true,
        "tok".into(),
        true,
    )
    .render()
    .expect("render");
    assert!(!none.contains("core-update"), "{none}");
    assert!(!none.contains("upd-act"), "{none}");
    assert!(
        none.contains("WordPress 6.5.3 is the latest release"),
        "{none}"
    );
}
