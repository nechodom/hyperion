//! Runs the one-time login module under real PHP, outside WordPress, against
//! a ticket written by the node's own code.
//!
//! `tests/fixtures/wplogin_harness.php` stubs the WordPress calls the module
//! makes. What it cannot show is WordPress itself accepting the cookie; that
//! takes a real site.
//!
//! Skipped (loudly) on a machine without `php` on the PATH.

use std::process::Command;

#[test]
fn the_module_behaves_under_php() {
    if Command::new("php").arg("-v").output().is_err() {
        eprintln!("SKIPPED: no `php` on PATH — the login module was not executed");
        return;
    }
    let site = tempfile::TempDir::new().expect("tempdir");
    // macOS hands out /var/…, a link to /private/var/…; the node refuses a
    // linked site directory, as it should.
    let base = site.path().canonicalize().expect("canon");
    std::fs::create_dir_all(base.join("htdocs/wp-content")).expect("docroot");
    std::fs::create_dir_all(base.join("tmp")).expect("tmp");
    let module = base.join("login.php");
    std::fs::write(&module, hyperion_adapters::wplogin::render_module()).expect("module");

    let lint = Command::new("php")
        .arg("-l")
        .arg(&module)
        .output()
        .expect("php -l");
    assert!(
        lint.status.success(),
        "module does not parse:\n{}{}",
        String::from_utf8_lossy(&lint.stdout),
        String::from_utf8_lossy(&lint.stderr)
    );

    // The ticket the node writes is the one PHP reads.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    let (token, ticket) = hyperion_adapters::wplogin::new_ticket(7, now);
    let root = base.join("htdocs");
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("rt")
        .block_on(hyperion_adapters::wplogin::store(
            root.to_str().expect("utf8"),
            None,
            &ticket,
        ))
        .expect("store");

    let harness = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/wplogin_harness.php"
    );
    let out = Command::new("php")
        // A notice or a deprecation is a failure here: on a site it would be
        // a line in the customer's error log.
        .args(["-d", "error_reporting=E_ALL", "-d", "display_errors=stderr"])
        .arg(harness)
        .arg(&module)
        .arg(&base)
        .arg(&token)
        .output()
        .expect("run harness");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.trim().is_empty(),
        "harness failed:\n{stdout}\n{stderr}"
    );
    assert_eq!(stdout.trim(), "ok");
}
