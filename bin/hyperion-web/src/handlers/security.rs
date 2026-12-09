//! `GET /security` — the Security group's own page: one sentence, then what
//! needs somebody, then every area with its state.
//!
//! Each area already has a page that judges it (Certificates, WordPress
//! updates, Protection, Antivirus). This page asks the same questions those
//! pages ask and repeats their verdicts, so the two can never disagree; it
//! decides nothing by itself. The four are asked at once, so the page is as
//! slow as the slowest of them and not as their sum.

use crate::auth::AuthCtx;
use crate::error::AppError;
use crate::state::SharedState;
use askama::Template;
use axum::extract::State;
use axum::response::{Html, IntoResponse, Redirect, Response};
use hyperion_state::capabilities::Capability;

#[derive(Template)]
#[template(path = "security.html")]
struct SecurityTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    verdict: String,
    lead: String,
    areas: Vec<Area>,
    /// Servers that did not answer one of the questions: their part of an
    /// area's verdict is missing, and "all is well" must not hide that.
    unreachable: Vec<String>,
    /// A server whose answer failed authentication: it is in no count below.
    node_auth_warning: Option<String>,
}

/// One part of security as its own page judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Area {
    pub name: &'static str,
    /// What the area is, for somebody who has not met the word.
    pub what: &'static str,
    /// "ok", "warn" or "err".
    pub tone: &'static str,
    /// The area's own verdict sentence.
    pub state: String,
    pub href: &'static str,
    pub open: &'static str,
}

impl Area {
    pub fn needs_you(&self) -> bool {
        matches!(self.tone, "warn" | "err")
    }
}

/// How many areas need somebody, as the sentence over the page.
pub(crate) fn verdict(areas: &[Area]) -> String {
    match areas.iter().filter(|a| a.needs_you()).count() {
        0 => "Nothing in security needs you.".to_string(),
        1 => "1 thing needs you.".to_string(),
        n => format!("{n} things need you."),
    }
}

/// The line under the verdict: which areas are fine, by name.
pub(crate) fn lead(areas: &[Area]) -> String {
    let fine: Vec<&str> = areas
        .iter()
        .filter(|a| !a.needs_you())
        .map(|a| a.name)
        .collect();
    match fine.as_slice() {
        [] => "Each one opens the page where it is fixed.".to_string(),
        [one] => format!("{one} is fine."),
        many if many.len() == areas.len() => {
            "Certificates, updates, attack protection and the virus scan are all in order."
                .to_string()
        }
        [rest @ .., last] => format!("{} and {last} are fine.", rest.join(", ")),
    }
}

/// Certificates in one sentence, from the same bands the Certificates page
/// counts.
pub(crate) fn certs_area(rows: &[hyperion_types::CertOverviewItem]) -> Area {
    let count = |band: &str| rows.iter().filter(|r| r.band == band).count();
    let expired = count("expired");
    let critical = count("critical");
    let untrusted = rows.iter().filter(|r| r.issuer == "self-signed").count();
    let plural = |n: usize, one: &str, many: &str| {
        if n == 1 {
            format!("1 {one}")
        } else {
            format!("{n} {many}")
        }
    };
    let (tone, state) = if expired > 0 {
        (
            "err",
            format!(
                "{}. Browsers warn visitors.",
                plural(
                    expired,
                    "certificate has run out",
                    "certificates have run out"
                )
            ),
        )
    } else if critical > 0 {
        (
            "warn",
            format!(
                "{} within 7 days and {} not renewed.",
                plural(critical, "certificate runs out", "certificates run out"),
                if critical == 1 { "has" } else { "have" }
            ),
        )
    } else if untrusted > 0 {
        (
            "warn",
            format!(
                "{} no trusted certificate yet.",
                plural(untrusted, "website has", "websites have")
            ),
        )
    } else if rows.is_empty() {
        ("ok", "No website has a certificate yet.".to_string())
    } else {
        (
            "ok",
            if rows.len() == 1 {
                "The one certificate is valid; it renews by itself.".to_string()
            } else {
                format!(
                    "All {} certificates are valid; they renew by themselves.",
                    rows.len()
                )
            },
        )
    };
    Area {
        name: "Certificates",
        what: "The padlock and the https:// address of each website",
        tone,
        state,
        href: "/certs",
        open: "Open Certificates",
    }
}

pub async fn get_security(
    State(state): State<SharedState>,
    ctx: AuthCtx,
) -> Result<Response, AppError> {
    // Every website's state, so the same bar as the pages it repeats.
    if !(ctx.can(Capability::SecurityManage) && ctx.scope_all()) {
        return Ok(Redirect::to("/?flash_error=admin+role+required").into_response());
    }
    let now = hyperion_types::now_secs();
    // An area is shown only to somebody who may open its page: this page
    // must not be a way around that page's own bar.
    let see_certs = ctx.can(Capability::CertManage);
    let see_updates = ctx.can(Capability::WpVulnView);
    let (certs, updates, protection, antivirus) = tokio::join!(
        async {
            if see_certs {
                Some(super::certs::collect_overview(&state).await)
            } else {
                None
            }
        },
        async {
            if see_updates {
                Some(super::vulns::collect_all(&state).await)
            } else {
                None
            }
        },
        super::protection::gather(&state),
        super::antivirus::gather(&state),
    );
    let mut unreachable: Vec<String> = Vec::new();
    // A server whose answer could not be authenticated is left out of every
    // count. Each page says so in its own banner; here one line carries it.
    let mut unverified: Option<String> = None;
    let mut areas: Vec<Area> = Vec::new();

    if let Some((cert_rows, cert_failed)) = certs {
        if unverified.is_none() {
            unverified = super::node_auth_warning(&cert_failed);
        }
        for (n, e) in &cert_failed {
            if matches!(
                e,
                crate::dispatcher::DispatchError::ResponseAuthFailed { .. }
            ) {
                continue;
            }
            unreachable.push(if n.label.is_empty() {
                n.node_id.clone()
            } else {
                n.label.clone()
            });
        }
        areas.push(certs_area(&cert_rows));
    }
    if let Some((vuln_rows, vuln_auth, vuln_silent)) = updates {
        unverified = unverified.or(vuln_auth);
        unreachable.extend(vuln_silent);
        let (state, tone) = super::vulns::verdict(&vuln_rows, now);
        areas.push(Area {
            name: "WordPress updates",
            what: "Plugins, themes and WordPress itself on every website",
            tone,
            state,
            href: "/vulns",
            open: "Open updates",
        });
    }
    let (prot_nodes, prot_silent, prot_auth) = protection;
    unverified = unverified.or(prot_auth);
    unreachable.extend(prot_silent);
    let prot = super::protection::build(&prot_nodes, now);
    areas.push(Area {
        name: "Protection",
        what: "Requests refused as attacks, and addresses banned for trying",
        tone: prot.verdict_tone,
        state: prot.verdict,
        href: "/protection",
        open: "Open Protection",
    });
    let (av_nodes, av_silent, av_auth) = antivirus;
    unverified = unverified.or(av_auth);
    unreachable.extend(av_silent);
    let av = super::antivirus::build(&av_nodes, now);
    areas.push(Area {
        name: "Antivirus",
        what: "The scan of every website's files for malware",
        tone: av.verdict_tone,
        state: av.verdict,
        href: "/antivirus",
        open: "Open Antivirus",
    });
    unreachable.sort();
    unreachable.dedup();

    let tpl = SecurityTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "security",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        verdict: verdict(&areas),
        lead: lead(&areas),
        areas,
        unreachable,
        node_auth_warning: unverified,
    };
    Ok(Html(tpl.render()?).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(name: &'static str, tone: &'static str) -> Area {
        Area {
            name,
            what: "",
            tone,
            state: String::new(),
            href: "/",
            open: "Open",
        }
    }

    fn cert(band: &str, issuer: &str) -> hyperion_types::CertOverviewItem {
        hyperion_types::CertOverviewItem {
            domain: "a.example".to_string(),
            issuer: issuer.to_string(),
            band: band.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn the_sentence_counts_areas_and_a_notice_is_not_a_problem() {
        let all_fine = [area("Certificates", "ok"), area("Antivirus", "info")];
        assert_eq!(verdict(&all_fine), "Nothing in security needs you.");
        let one = [area("Certificates", "warn"), area("Antivirus", "ok")];
        assert_eq!(verdict(&one), "1 thing needs you.");
        assert_eq!(lead(&one), "Antivirus is fine.");
        let two = [
            area("Certificates", "err"),
            area("Updates", "warn"),
            area("Protection", "ok"),
            area("Antivirus", "ok"),
        ];
        assert_eq!(verdict(&two), "2 things need you.");
        assert_eq!(lead(&two), "Protection and Antivirus are fine.");
    }

    #[test]
    fn certificates_are_judged_worst_first() {
        let gone = certs_area(&[cert("expired", "letsencrypt"), cert("ok", "self-signed")]);
        assert_eq!(gone.tone, "err");
        assert_eq!(
            gone.state,
            "1 certificate has run out. Browsers warn visitors."
        );
        let late = certs_area(&[cert("critical", "letsencrypt"), cert("critical", "x")]);
        assert_eq!(
            late.state,
            "2 certificates run out within 7 days and have not renewed."
        );
        let own = certs_area(&[cert("ok", "self-signed"), cert("ok", "letsencrypt")]);
        assert_eq!(own.tone, "warn");
        assert_eq!(own.state, "1 website has no trusted certificate yet.");
        let fine = certs_area(&[cert("ok", "letsencrypt"), cert("warning", "letsencrypt")]);
        assert_eq!(fine.tone, "ok");
        assert_eq!(
            fine.state,
            "All 2 certificates are valid; they renew by themselves."
        );
        assert_eq!(certs_area(&[]).state, "No website has a certificate yet.");
    }
}
