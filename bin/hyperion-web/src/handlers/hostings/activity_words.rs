//! What an audit row says on a website's Activity tab: one plain sentence a
//! website's owner understands, and who did it.
//!
//! The audit log itself keeps the machine's words (`package.activate`, a
//! JSON payload, unix times). None of that reaches the Activity tab: every
//! action that can be about a website has a sentence here, a settings change
//! is told by the setting it touched, and an action without an entry falls
//! back to its name in words, with no detail. A few sentences carry one fact
//! from the payload (a version, a plugin's name, how long a certificate is
//! valid), and only after [`plain`] has passed it.

use serde_json::Value;

/// `(action, what happened, what was attempted)`. The second reads after
/// "Could not …" when the row says it failed.
#[rustfmt::skip]
const CATALOGUE: &[(&str, &str, &str)] = &[
    // The website itself.
    ("hosting.create", "The website was created", "create the website"),
    ("hosting.create.reclaim_trashed", "The website was created again from the trash", "create the website again from the trash"),
    ("hosting.created.announced", "The owner was told the website is ready", "tell the owner the website is ready"),
    ("hosting.delete", "The website was deleted", "delete the website"),
    ("hosting.purge", "The website was deleted for good", "delete the website for good"),
    ("hosting.trash", "The website was moved to the trash", "move the website to the trash"),
    ("hosting.trash.restore", "The website was taken back out of the trash", "take the website out of the trash"),
    ("hosting.suspend", "The website was switched off", "switch the website off"),
    ("hosting.resume", "The website was switched back on", "switch the website back on"),
    ("hosting.set_aliases", "The other addresses of the website were changed", "change the other addresses of the website"),
    ("hosting.set_vhost_options", "The web server settings were changed", "change the web server settings"),
    ("hosting.set_proxy_upstream", "Where the website forwards visitors was changed", "change where the website forwards visitors"),
    ("hosting.set_php_version", "The PHP version was changed", "change the PHP version"),
    ("hosting.set_limits", "The website's limits were changed", "change the website's limits"),
    ("hosting.quota.set", "The disk limit was changed", "change the disk limit"),
    ("hosting.set_expiry", "The end date of the website was set", "set the end date of the website"),
    ("hosting.clear_expiry", "The end date of the website was removed", "remove the end date of the website"),
    ("hosting.price.set", "The price of the website was changed", "change the price of the website"),
    ("hosting.acme_email.set", "The e-mail address for certificate notices was changed", "change the e-mail address for certificate notices"),
    ("hosting.kv.set", "A setting of this website was changed", "change a setting of this website"),
    ("hosting.cron.replace", "The scheduled tasks were changed", "change the scheduled tasks"),
    ("hosting.page_cache.purge", "The page cache was emptied", "empty the page cache"),
    ("hosting.canonical_host.wp_aligned", "WordPress was told the website's main address", "tell WordPress the website's main address"),
    ("hosting.set_redis", "The object cache was switched on or off", "switch the object cache"),
    ("hosting.rotate_redis_password", "The object cache got a new password", "give the object cache a new password"),
    ("hosting.set_wp_debug", "WordPress debugging was switched on or off", "switch WordPress debugging"),
    ("hosting.rotate_wp_debug_log", "The WordPress debug log was started afresh", "start the WordPress debug log afresh"),
    ("hosting.regguard_set", "Protection against fake sign-ups was changed", "change the protection against fake sign-ups"),
    ("hosting.formguard_set", "Protection of the contact forms was changed", "change the protection of the contact forms"),
    ("hosting.wp_registration", "Whether visitors may sign up was changed", "change whether visitors may sign up"),
    ("hosting.ban.add", "A visitor's address was blocked", "block a visitor's address"),
    ("hosting.ban.remove", "A blocked address was let in again", "let a blocked address in again"),
    // Files and permissions.
    ("hosting.file.write", "A file was saved", "save a file"),
    ("hosting.file.delete", "A file was deleted", "delete a file"),
    ("hosting.file.mkdir", "A folder was created", "create a folder"),
    ("hosting.file.rename", "A file was renamed or moved", "rename or move a file"),
    ("hosting.file.copy", "A file was copied", "copy a file"),
    ("hosting.file.unpack", "An archive was unpacked", "unpack an archive"),
    ("hosting.file.chmod", "Who may change a file was changed", "change who may change a file"),
    ("hosting.permissions.repair", "The file permissions were put right", "put the file permissions right"),
    ("hosting.repair_permissions", "The file permissions were put right", "put the file permissions right"),
    ("hosting.permissions.autoheal", "Hyperion put the file permissions right", "put the file permissions right"),
    ("hosting.permissions.autoheal.set", "Automatic repair of file permissions was switched on or off", "switch the automatic repair of file permissions"),
    // Logins.
    ("hosting.ftp.set_password", "The FTP password was changed", "change the FTP password"),
    ("hosting.ftp.disable", "FTP was switched off", "switch FTP off"),
    ("hosting.ftp.repair", "The FTP login was repaired", "repair the FTP login"),
    ("hosting.ftp.autoheal", "Hyperion repaired the FTP login", "repair the FTP login"),
    ("hosting.ftp.account_create", "An FTP login was added", "add an FTP login"),
    ("hosting.ftp.account_delete", "An FTP login was removed", "remove an FTP login"),
    ("hosting.ftp.account_reset", "The password of an FTP login was changed", "change the password of an FTP login"),
    ("hosting.sftp.set", "SFTP access was changed", "change SFTP access"),
    ("database.reset_password", "The database password was changed", "change the database password"),
    ("database.phpmyadmin_open", "The database was opened in phpMyAdmin", "open the database in phpMyAdmin"),
    // E-mail.
    ("hosting.dkim.enable", "E-mail signing was switched on", "switch e-mail signing on"),
    ("hosting.dkim.disable", "E-mail signing was switched off", "switch e-mail signing off"),
    ("hosting.dkim.verify", "E-mail signing was checked", "check e-mail signing"),
    ("hosting.wp_mail.autofix", "Hyperion repaired how WordPress sends e-mail", "repair how WordPress sends e-mail"),
    ("hosting.wp_mail.autofix.set", "Automatic repair of WordPress e-mail was switched on or off", "switch the automatic repair of WordPress e-mail"),
    ("hosting.wp_mail.override.set", "How WordPress sends e-mail was changed", "change how WordPress sends e-mail"),
    ("hosting.wp_mail.transport_heal", "Hyperion repaired how WordPress sends e-mail", "repair how WordPress sends e-mail"),
    // Backups, copies, moves.
    ("hosting.backup", "A backup was made", "make a backup"),
    ("backup.now", "A backup was made", "make a backup"),
    ("hosting.backup.pre_update", "A backup was made before updating", "make a backup before updating"),
    ("hosting.backup.remote", "A backup was copied off the server", "copy a backup off the server"),
    ("hosting.backup.s3", "A backup was copied to off-site storage", "copy a backup to off-site storage"),
    ("hosting.backup.prune", "Old backups were removed", "remove old backups"),
    ("hosting.backup.drop_local", "A backup kept off-site was removed from the server", "remove a backup kept off-site from the server"),
    ("hosting.backup.local_delete_all", "All backups on the server were deleted", "delete all backups on the server"),
    ("hosting.backup.offsite_delete", "A backup kept off-site was deleted", "delete a backup kept off-site"),
    ("hosting.backup.offsite_delete_all", "All backups kept off-site were deleted", "delete all backups kept off-site"),
    ("hosting.backup.offsite_prune", "Old backups kept off-site were removed", "remove old backups kept off-site"),
    ("hosting.backup.offsite_restore", "The website was brought back from a backup kept off-site", "bring the website back from a backup kept off-site"),
    ("backup.delete", "A backup was deleted", "delete a backup"),
    ("backup.restore", "The website was brought back from a backup", "bring the website back from a backup"),
    ("backup.offsite_backfill", "Missing backups were copied off-site", "copy missing backups off-site"),
    ("backup.offsite_orphan_delete", "A leftover backup kept off-site was deleted", "delete a leftover backup kept off-site"),
    ("backup.offsite_push_drop", "A backup was copied off-site and removed from the server", "copy a backup off-site and remove it from the server"),
    ("backup.target.upsert", "A place for off-site backups was set up", "set up a place for off-site backups"),
    ("backup.target.delete", "A place for off-site backups was removed", "remove a place for off-site backups"),
    ("backup.untracked.delete", "A leftover backup file was deleted", "delete a leftover backup file"),
    ("hosting.restore", "The website was brought back from a backup", "bring the website back from a backup"),
    ("hosting.restore_as_new", "A backup was brought back as a new website", "bring a backup back as a new website"),
    ("hosting.snapshot_restore", "The website was brought back from a snapshot", "bring the website back from a snapshot"),
    ("hosting.snapshot.delete", "A snapshot was deleted", "delete a snapshot"),
    ("hosting.migration.export", "The website was packed to move it", "pack the website to move it"),
    ("hosting.migration.import", "The website was brought in from another server", "bring the website in from another server"),
    ("hosting.migration.import_local", "The website was brought in from this server", "bring the website in from this server"),
    ("hosting.migration.import_url", "The website was brought in from a download link", "bring the website in from a download link"),
    ("hosting.gitsync.config", "Deploying from Git was set up", "set up deploying from Git"),
    ("hosting.gitsync.deploy", "The website was deployed from Git", "deploy the website from Git"),
    ("hosting.gitsync.disconnect", "Deploying from Git was turned off", "turn off deploying from Git"),
    ("hosting.gitsync.genkey", "A new deploy key was made", "make a new deploy key"),
    // Certificates.
    ("cert.issue", "A certificate was issued", "issue a certificate"),
    ("cert.issue.acme", "A certificate was issued", "issue a certificate"),
    ("cert.upload", "A certificate was uploaded", "upload a certificate"),
    ("cert.delete", "The certificate was removed", "remove the certificate"),
    ("cert.renew", "The certificate was renewed", "renew the certificate"),
    ("cert.renew.attempt", "Hyperion started renewing the certificate", "start renewing the certificate"),
    ("cert.renew.dns01_delegated", "The certificate was renewed through the DNS record", "renew the certificate through the DNS record"),
    ("cert.dns01.begin", "A certificate through a DNS record was started", "start a certificate through a DNS record"),
    ("cert.dns01.begin_domain", "A certificate through a DNS record was started", "start a certificate through a DNS record"),
    ("cert.dns01.finish", "A certificate through a DNS record was finished", "finish a certificate through a DNS record"),
    ("cert.dns01.finish_domain", "A certificate through a DNS record was finished", "finish a certificate through a DNS record"),
    ("cert.dns_check_skipped", "A certificate was asked for without checking the address first", "ask for a certificate"),
    ("cert.panel_adopted", "The certificate was taken over for the panel", "take the certificate over for the panel"),
    // Watching the website.
    ("monitor.alert", "The uptime check changed its state", "report the uptime check"),
    ("monitor.config.set", "The uptime check was changed", "change the uptime check"),
    ("monitor.alerts.from_profile", "Who gets alerts was taken over from the plan", "take over who gets alerts from the plan"),
    ("url_monitor.set", "An address check was changed", "change an address check"),
    ("url_monitor.delete", "An address check was removed", "remove an address check"),
    ("url_monitor.alert", "An address check changed its state", "report an address check"),
    ("quota.over", "The website went over its disk limit", "check the disk limit"),
    ("quota.suspend", "The website was switched off for going over its disk limit", "switch the website off for going over its disk limit"),
    ("quota.autoresume", "The website was switched back on: it is under its disk limit again", "switch the website back on"),
    ("quota.enable_kernel", "Disk limits were switched on for the server", "switch disk limits on for the server"),
    ("php.mem_auto.raise", "PHP was given more memory: the website ran out", "give PHP more memory"),
    ("php.mem_auto.restore", "PHP memory was set back to normal", "set PHP memory back to normal"),
    ("php.workers_auto.raise", "More visitors can now be served at once: the website was busy", "let more visitors be served at once"),
    ("php.workers_auto.restore", "How many visitors are served at once was set back to normal", "set back how many visitors are served at once"),
    ("php.uninstall.start", "A PHP version was removed from the server", "remove a PHP version from the server"),
    ("content.trust", "A change in the website's content was marked as expected", "mark a content change as expected"),
    ("content.trust_all", "All changes in the website's content were marked as expected", "mark the content changes as expected"),
    // Plans and care packages.
    ("profile.apply", "The plan was applied to the website", "apply the plan to the website"),
    ("profile.apply.wp", "The plan's plugins and themes were installed", "install the plan's plugins and themes"),
    ("package.activate", "A care package was switched on", "switch on a care package"),
    ("package.start", "A care package started", "start a care package"),
    ("package.cancel", "A care package was cancelled", "cancel a care package"),
    ("package.enforce", "The care package's settings were applied again", "apply the care package's settings again"),
    ("package.valid_from", "The start date of a care package was changed", "change the start date of a care package"),
    ("package.reprice", "The price of a care package was changed", "change the price of a care package"),
    ("package.set_price", "This site's care package price was changed", "change this site's care package price"),
    ("package.relist", "A care package was offered again", "offer a care package again"),
    ("package.create", "A care package was created", "create a care package"),
    ("package.update", "A care package was changed", "change a care package"),
    ("package.delete", "A care package was deleted", "delete a care package"),
    ("package.report.preview", "The care report was previewed", "preview the care report"),
    ("package.report.send", "The care report was sent", "send the care report"),
    // WordPress.
    ("wordpress.install", "WordPress was installed", "install WordPress"),
    ("wp.install", "WordPress was installed", "install WordPress"),
    ("wp.install_from_asset", "WordPress was installed from the library", "install WordPress from the library"),
    ("wordpress.detected", "WordPress was found on the website", "look for WordPress on the website"),
    ("wordpress.reset_password", "A WordPress password was changed", "change a WordPress password"),
    ("wp.reset_password", "A WordPress password was changed", "change a WordPress password"),
    ("wordpress.login_link", "Somebody logged in to WordPress from this panel", "log in to WordPress from this panel"),
    ("wp.core.update", "WordPress was updated", "update WordPress"),
    ("wp.core.auto_update", "Automatic WordPress updates were changed", "change automatic WordPress updates"),
    ("wp.plugin.action", "A plugin was changed", "change a plugin"),
    ("wp.theme.action", "A theme was changed", "change a theme"),
    ("wp.plugin.emergency_disable", "A plugin that broke the website was switched off", "switch off a plugin that broke the website"),
    ("wp.plugin.emergency_restore", "A plugin switched off in an emergency was switched back on", "switch a plugin back on"),
    ("hosting.wp.reinstall", "WordPress was installed afresh", "install WordPress afresh"),
    ("hosting.wp.core_repair", "WordPress's own files were repaired", "repair WordPress's own files"),
    ("hosting.wp.base_theme", "A basic theme was added so the website shows a page", "add a basic theme"),
    ("hosting.wp.object_cache_dropin", "The object cache file was put right", "put the object cache file right"),
    ("hosting.wp.system_cron_fallback", "WordPress's scheduled tasks were moved to the server", "move WordPress's scheduled tasks to the server"),
    ("wp.staging.create", "A test copy of the website was made", "make a test copy of the website"),
    ("wp.staging.push", "The test copy was put live", "put the test copy live"),
    ("wp.vuln.scan", "The website was checked for known security holes", "check the website for known security holes"),
    ("wp.integrity.scan", "WordPress's files were checked for changes", "check WordPress's files for changes"),
    ("wp.integrity.trust", "A changed file was marked as expected", "mark a changed file as expected"),
    ("wp.integrity.trust_all", "All changed files were marked as expected", "mark the changed files as expected"),
    ("wp.integrity.trust_imported", "The files of a moved website were marked as expected", "mark the files of a moved website as expected"),
    ("wp.integrity.auto_accept", "Changed files from an update were marked as expected", "mark changed files from an update as expected"),
    ("wp.integrity.quarantine", "A suspicious file was put aside", "put a suspicious file aside"),
    ("wp.integrity.restore", "A file put aside was brought back", "bring back a file put aside"),
    ("wp.integrity.vendor_forget", "A plugin's file list was forgotten", "forget a plugin's file list"),
];

/// Settings kept per website (`hosting.kv.set`), by the key that changed:
/// an exact key, or a prefix ending in `*`. The first match wins.
#[rustfmt::skip]
const SETTINGS: &[(&str, &str, &str)] = &[
    ("backup_keep_days", "How long backups are kept was changed", "change how long backups are kept"),
    ("backup_target", "Where backups are sent was changed", "change where backups are sent"),
    ("backup_cadence", "The backup schedule was changed", "change the backup schedule"),
    ("backup_interval_days", "The backup schedule was changed", "change the backup schedule"),
    ("backup_at", "The time of day for backups was changed", "change the time of day for backups"),
    ("backup*", "A backup setting was changed", "change a backup setting"),
    ("notes", "The notes about this website were changed", "change the notes about this website"),
    ("tags", "The tags of this website were changed", "change the tags of this website"),
    ("letters.*", "The language of letters to the owner was changed", "change the language of letters to the owner"),
    ("care_report_recipients", "Who gets the care report was changed", "change who gets the care report"),
    ("care_service_checks", "The care checklist was updated", "update the care checklist"),
    ("care*", "A care package setting was changed", "change a care package setting"),
    ("wp_auto_update", "Automatic WordPress updates were changed", "change automatic WordPress updates"),
    ("wp_core_update", "Automatic WordPress updates were changed", "change automatic WordPress updates"),
    ("wp_mail*", "How WordPress sends e-mail was changed", "change how WordPress sends e-mail"),
    ("waf*", "Automatic blocking of attackers was changed", "change the automatic blocking of attackers"),
    ("http_bruteforce*", "Watching for password guessing was changed", "change watching for password guessing"),
    ("staging*", "The test copy's settings were changed", "change the test copy's settings"),
    ("php.memory_limit", "PHP memory was changed", "change PHP memory"),
    ("php.upload_max_filesize", "The largest file visitors may upload was changed", "change the largest upload"),
    ("php.post_max_size", "The largest file visitors may upload was changed", "change the largest upload"),
    ("php.mem_auto*", "Automatic PHP memory was changed", "change automatic PHP memory"),
    ("php.workers*", "How many visitors are served at once was changed", "change how many visitors are served at once"),
    ("php*", "A PHP setting was changed", "change a PHP setting"),
    ("monitor*", "The uptime check was changed", "change the uptime check"),
    ("dkim*", "E-mail signing was changed", "change e-mail signing"),
    ("deploy*", "Deploying from Git was changed", "change deploying from Git"),
    ("gitsync*", "Deploying from Git was changed", "change deploying from Git"),
];

fn entry(action: &str) -> Option<(&'static str, &'static str)> {
    CATALOGUE
        .iter()
        .find(|(a, _, _)| *a == action)
        .map(|(_, done, tried)| (*done, *tried))
}

fn setting(key: &str) -> Option<(&'static str, &'static str)> {
    SETTINGS
        .iter()
        .find(|(k, _, _)| match k.strip_suffix('*') {
            Some(prefix) => key.starts_with(prefix),
            None => *k == key,
        })
        .map(|(_, done, tried)| (*done, *tried))
}

/// Does the catalogue have its own sentence for `action`?
#[cfg(test)]
pub(super) fn has_sentence(action: &str) -> bool {
    entry(action).is_some()
}

/// A short piece of payload text that is safe to put in a sentence: words,
/// a version, a plugin's slug. Never JSON, never a long number (a unix time
/// or an id), never anything long.
fn plain(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?.trim();
    if s.is_empty() || s.chars().count() > 48 {
        return None;
    }
    let ok_chars = s
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '+' | '(' | ')'));
    let mut run = 0usize;
    let mut longest = 0usize;
    for c in s.chars() {
        run = if c.is_ascii_digit() { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    (ok_chars && longest < 6).then(|| s.to_string())
}

/// A version number such as `8.3` or `6.6.2`.
fn version(v: Option<&Value>) -> Option<String> {
    plain(v).filter(|s| s.chars().all(|c| c.is_ascii_digit() || c == '.') && s.contains('.'))
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// An action without an entry, in words: `hosting.set_php_version` reads
/// "Set PHP version". No detail, whatever the payload held.
pub(super) fn readable_action(action: &str) -> String {
    let words: Vec<String> = action
        .split(['.', '_', '-'])
        .filter(|w| !w.is_empty())
        .enumerate()
        // The namespace in front says nothing to an owner.
        .filter(|(i, w)| !(*i == 0 && matches!(*w, "hosting" | "web" | "agent")))
        .map(|(_, w)| match w {
            "wp" | "wordpress" => "WordPress".to_string(),
            "php" => "PHP".into(),
            "ftp" => "FTP".into(),
            "sftp" => "SFTP".into(),
            "dkim" => "e-mail signing".into(),
            "db" => "database".into(),
            "kv" => "setting".into(),
            "cert" => "certificate".into(),
            "acme" => "certificate".into(),
            "waf" => "protection".into(),
            "mta" => "mail server".into(),
            w if w.chars().all(|c| c.is_ascii_alphabetic()) => w.to_string(),
            _ => String::new(),
        })
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        "Something was changed".into()
    } else {
        capital(&words.join(" "))
    }
}

/// Who did it, in words: a person's name, or Hyperion when the machine
/// acted on its own (the agent, the scheduler, an empty label).
pub(super) fn who_did_it(actor: &str) -> String {
    let a = actor.trim();
    if a.is_empty()
        || matches!(
            a.to_ascii_lowercase().as_str(),
            "agent" | "scheduler" | "system" | "hyperion" | "root"
        )
    {
        "By Hyperion itself".into()
    } else {
        format!("By {a}")
    }
}

/// The sentence for one audit row. `result` is the row's outcome (`ok`,
/// `failed`, `refused`, `skipped`, …) and `ts` its time, for sentences that
/// count days from it.
pub(super) fn audit_sentence(action: &str, payload_json: &str, result: &str, ts: i64) -> String {
    let payload: Value = serde_json::from_str(payload_json).unwrap_or(Value::Null);
    let get = |k: &str| payload.get(k);
    let failed = !matches!(result, "ok" | "skipped" | "");

    // A settings change is told by the setting it touched.
    let base = if action == "hosting.kv.set" {
        // The key is only matched, never printed.
        get("key")
            .and_then(Value::as_str)
            .and_then(setting)
            .or_else(|| entry(action))
    } else {
        entry(action)
    };
    let Some((done, tried)) = base else {
        let name = readable_action(action);
        return if failed {
            format!("{name}: did not work")
        } else {
            name
        };
    };
    if failed {
        return capital(&format!("could not {tried}"));
    }

    // One fact from the payload, where it helps.
    match action {
        "cert.renew" => {
            let outcome = get("outcome");
            let kind = outcome.and_then(|o| o.get("kind")).and_then(Value::as_str);
            if result == "skipped" || kind == Some("skipped") {
                return "The certificate did not need renewing yet".into();
            }
            if let Some(until) = outcome
                .and_then(|o| o.get("new_not_after"))
                .and_then(Value::as_i64)
            {
                let days = (until - ts).div_euclid(86_400);
                if (1..=400).contains(&days) {
                    let unit = if days == 1 { "day" } else { "days" };
                    return format!("{done} (valid {days} more {unit})");
                }
            }
            done.into()
        }
        "cert.issue.acme" if get("staging").and_then(Value::as_bool) == Some(true) => {
            "A test certificate was issued".into()
        }
        "hosting.set_php_version" => match version(get("to")) {
            Some(v) => format!("PHP was switched to version {v}"),
            None => done.into(),
        },
        "wp.core.update" => match version(get("version")) {
            Some(v) => format!("WordPress was updated to {v}"),
            None => done.into(),
        },
        "wp.plugin.action" | "wp.theme.action" => {
            let thing = if action == "wp.plugin.action" {
                "plugin"
            } else {
                "theme"
            };
            let name = plain(get("slug"));
            let what = match get("action").and_then(Value::as_str) {
                Some("install") => "was installed",
                Some("activate") => "was switched on",
                Some("deactivate") => "was switched off",
                Some("update") => "was updated",
                Some("update_all") => {
                    return format!("All {thing}s were updated");
                }
                Some("delete") => "was deleted",
                Some("reinstall") => "was installed afresh",
                Some("auto_update_enable") => "now updates itself",
                Some("auto_update_disable") => "no longer updates itself",
                Some("resume_auto_update") => "updates itself again",
                _ => return done.into(),
            };
            match name {
                Some(n) => format!("The {thing} {n} {what}"),
                None => format!("A {thing} {what}"),
            }
        }
        "package.activate" => {
            let name = plain(get("package_name"));
            let pending = get("pending").and_then(Value::as_bool) == Some(true);
            let again = get("reasserted").and_then(Value::as_bool) == Some(true);
            let what = if again {
                "was applied again"
            } else if pending {
                "was ordered and starts later"
            } else {
                "was switched on"
            };
            match name {
                Some(n) => format!("The care package {n} {what}"),
                None => format!("A care package {what}"),
            }
        }
        "monitor.alert" => match get("kind").and_then(Value::as_str) {
            Some("DOWN") => "The website stopped answering".into(),
            Some("RESOLVED") | Some("UP") => "The website answers again".into(),
            _ => done.into(),
        },
        _ => done.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every action an audit row is written with, read from the agent's
    /// source: the first string literal after each `append_audit(` or
    /// `append_audit_as(`, plus those handed in from a variable.
    fn written_actions() -> Vec<String> {
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/hyperion-core/src");
        let mut out = std::collections::BTreeSet::new();
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).expect("read dir") {
                let p = e.expect("entry").path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if p.extension().and_then(|x| x.to_str()) != Some("rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).expect("read");
                let mut rest = text.as_str();
                while let Some(at) = rest.find("append_audit") {
                    rest = &rest[at + "append_audit".len()..];
                    let rest_call = rest.strip_prefix("_as").unwrap_or(rest).trim_start();
                    if !rest_call.starts_with('(') {
                        continue;
                    }
                    let window: String = rest_call.chars().take(400).collect();
                    // The first "a.b" literal of lowercase words.
                    for lit in window.split('"').skip(1).step_by(2) {
                        if lit.contains('.')
                            && lit.split('.').all(|w| {
                                !w.is_empty()
                                    && w.chars().all(|c| {
                                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'
                                    })
                            })
                        {
                            out.insert(lit.to_string());
                            break;
                        }
                    }
                }
            }
        }
        // Handed to append_audit_as through a variable (content_scan.rs).
        out.insert("content.trust".into());
        out.insert("content.trust_all".into());
        out.into_iter().collect()
    }

    /// Text an owner should never be shown.
    fn raw(s: &str) -> Option<&'static str> {
        if s.contains('{') || s.contains('}') {
            return Some("a brace");
        }
        if s.contains('"') {
            return Some("a quote");
        }
        let mut run = 0;
        for c in s.chars() {
            run = if c.is_ascii_digit() { run + 1 } else { 0 };
            if run >= 10 {
                return Some("a 10-digit number");
            }
        }
        if s.contains('_') {
            return Some("a field name");
        }
        None
    }

    /// Payloads as hostile as the log holds: nested JSON, unix times, ids,
    /// field names, and long text in every field a sentence reads.
    const PAYLOADS: &[&str] = &[
        r#"{"package_id":7,"package_name":"Basic care","activation_id":1,"price_minor":49000,"next_billing_at":1797712413,"valid_from":null,"pending":false,"changed":[{"feature":"backup_cadence","from":"off","to":"daily"}]}"#,
        r#"{"key":"backup_keep_days"}"#,
        r#"{"key":"some_new_key_nobody_knows"}"#,
        r#"{"domain":"shop.example.com","outcome":{"kind":"renewed","new_not_after":1799999999}}"#,
        r#"{"action":"update","slug":"{\"x\":1}","state":"ok"}"#,
        r#"{"from":"8.2","to":"1797712413"}"#,
        r#"{"version":"{\"evil\":true}","run_id":1797712413,"output_tail":"Success: \"done\""}"#,
        r#"{"kind":"DOWN","channels":{"email":true}}"#,
        r#"{"package_name":"1797712413 \"quoted\" {x}","pending":true}"#,
        "not json at all {\"a\":1}",
        "",
    ];

    #[test]
    fn every_website_action_reads_as_a_plain_sentence() {
        let actions = written_actions();
        assert!(
            actions.len() > 150,
            "the scan of the agent's source stopped matching: {}",
            actions.len()
        );
        for action in actions
            .iter()
            .map(String::as_str)
            .chain(["hosting.set_limits", "nothing.known_here"])
        {
            for payload in PAYLOADS {
                for result in ["ok", "failed", "refused", "skipped"] {
                    let s = audit_sentence(action, payload, result, 1_796_811_630);
                    assert!(!s.is_empty(), "{action} {payload}");
                    if let Some(why) = raw(&s) {
                        panic!("{action} ({result}, {payload}) prints {why}: {s}");
                    }
                    assert!(s.chars().next().is_some_and(char::is_uppercase), "{s}");
                }
            }
        }
    }

    /// An action that can be about a website has its own sentence, so a new
    /// one cannot slip onto the Activity tab as its machine name.
    #[test]
    fn every_action_about_a_website_has_its_own_sentence() {
        const ABOUT_A_WEBSITE: &[&str] = &[
            "hosting.",
            "wp.",
            "wordpress.",
            "package.",
            "cert.",
            "monitor.",
            "database.",
            "php.",
            "quota.",
            "content.",
            "profile.apply",
            "backup.",
            "url_monitor.",
        ];
        let missing: Vec<String> = written_actions()
            .into_iter()
            .filter(|a| ABOUT_A_WEBSITE.iter().any(|p| a.starts_with(p)))
            .filter(|a| !has_sentence(a))
            .collect();
        assert!(missing.is_empty(), "no sentence for: {missing:?}");
    }

    #[test]
    fn the_lines_the_owner_complained_about_read_plainly() {
        assert_eq!(
            audit_sentence("package.activate", PAYLOADS[0], "ok", 0),
            "The care package Basic care was switched on"
        );
        assert_eq!(
            audit_sentence("hosting.kv.set", r#"{"key":"backup_keep_days"}"#, "ok", 0),
            "How long backups are kept was changed"
        );
        assert_eq!(
            audit_sentence("hosting.kv.set", r#"{"key":"backup_cadence"}"#, "ok", 0),
            "The backup schedule was changed"
        );
        assert_eq!(
            audit_sentence("hosting.kv.set", r#"{"key":"x_y"}"#, "ok", 0),
            "A setting of this website was changed"
        );
        let now = 1_796_811_630;
        let renewed = format!(
            r#"{{"domain":"a.example.com","outcome":{{"kind":"renewed","new_not_after":{}}}}}"#,
            now + 29 * 86_400 + 100
        );
        assert_eq!(
            audit_sentence("cert.renew", &renewed, "ok", now),
            "The certificate was renewed (valid 29 more days)"
        );
        assert_eq!(
            audit_sentence("cert.renew", "{}", "skipped", now),
            "The certificate did not need renewing yet"
        );
        assert_eq!(
            audit_sentence("cert.renew", "{}", "failed", now),
            "Could not renew the certificate"
        );
        assert_eq!(
            audit_sentence(
                "wp.plugin.action",
                r#"{"action":"update","slug":"akismet"}"#,
                "ok",
                0
            ),
            "The plugin akismet was updated"
        );
        assert_eq!(
            audit_sentence(
                "hosting.set_php_version",
                r#"{"from":"8.2","to":"8.3"}"#,
                "ok",
                0
            ),
            "PHP was switched to version 8.3"
        );
        // No entry: the name in words, and nothing from the payload.
        assert_eq!(
            audit_sentence("hosting.brand_new.thing", PAYLOADS[0], "ok", 0),
            "Brand new thing"
        );
        assert_eq!(
            readable_action("hosting.set_php_version"),
            "Set PHP version"
        );
    }

    #[test]
    fn who_did_it_is_a_name_or_hyperion() {
        assert_eq!(who_did_it("kevin"), "By kevin");
        for machine in ["agent", "scheduler", "", "  "] {
            assert_eq!(who_did_it(machine), "By Hyperion itself");
        }
    }
}
