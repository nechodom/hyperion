//! The website's tab strip. One partial, `_site_tabs.html`, draws it on the
//! website's page and on its Files page, so the two strips cannot drift
//! apart: which tabs a website has, their order and their words live here
//! and in that one file.

use hyperion_types::HostingDetail;

/// What the strip needs to know about the website and the page it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteTabs {
    /// The website's id, for links from another page.
    pub id: String,
    /// `php`, `static`, `reverse_proxy`, `redirect`, …
    pub kind: String,
    /// The reader may look at Docker (a reverse proxy then has a Docker tab).
    pub docker: bool,
    /// The strip is drawn on the Files page: every other tab is a link back
    /// into the website's page, and Files is the current one.
    pub on_files: bool,
    /// Dots beside a tab. The website's page knows them; the Files page does
    /// not load what they are made from, so there they stay off.
    pub wp_dot: bool,
    /// "", "warn" or "err".
    pub cert_dot: &'static str,
    pub alerting: bool,
}

impl SiteTabs {
    /// The strip on the Files page of `detail`.
    pub fn for_files(detail: &HostingDetail, docker: bool) -> Self {
        SiteTabs {
            id: detail.id.as_str().to_string(),
            kind: detail.kind.clone(),
            docker,
            on_files: true,
            wp_dot: false,
            cert_dot: "",
            alerting: false,
        }
    }

    /// Where a tab's `#hash` link is relative to: nothing on the website's
    /// own page, the page itself from anywhere else.
    pub fn base(&self) -> String {
        if self.on_files {
            format!("/hostings/{}", self.id)
        } else {
            String::new()
        }
    }

    /// A reverse proxy and a redirect run no WordPress.
    pub fn has_wordpress(&self) -> bool {
        self.kind != "reverse_proxy" && self.kind != "redirect"
    }

    /// A reverse proxy has no WordPress and no backups; what stands behind
    /// it is its main content, so it keeps a tab of its own.
    pub fn has_docker(&self) -> bool {
        self.docker && self.kind == "reverse_proxy"
    }

    pub fn has_backups(&self) -> bool {
        self.kind != "reverse_proxy"
    }
}

#[cfg(test)]
#[derive(askama::Template)]
#[template(source = r#"{% include "_site_tabs.html" %}"#, ext = "html")]
struct StripOnly {
    site_tabs: SiteTabs,
}

#[cfg(test)]
mod tests {
    use super::*;
    use askama::Template;

    fn tabs(kind: &str, docker: bool, on_files: bool) -> SiteTabs {
        SiteTabs {
            id: "01JTESTSITE0000000000000AA".into(),
            kind: kind.into(),
            docker,
            on_files,
            wp_dot: false,
            cert_dot: "",
            alerting: false,
        }
    }

    /// The words of the strip, in order.
    fn labels(html: &str) -> Vec<String> {
        html.split("<a class=\"tab")
            .skip(1)
            .map(|a| {
                let text = &a[a.find('>').expect("tag end") + 1..];
                text[..text.find('<').unwrap_or(text.len())]
                    .trim()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn both_pages_draw_the_same_tabs_for_every_kind() {
        for kind in ["php", "static", "reverse_proxy", "redirect"] {
            for docker in [false, true] {
                let here = StripOnly {
                    site_tabs: tabs(kind, docker, false),
                }
                .render()
                .expect("render");
                let files = StripOnly {
                    site_tabs: tabs(kind, docker, true),
                }
                .render()
                .expect("render");
                assert_eq!(labels(&here), labels(&files), "{kind} docker={docker}");
            }
        }
        let php = labels(
            &StripOnly {
                site_tabs: tabs("php", true, true),
            }
            .render()
            .unwrap(),
        );
        assert_eq!(
            php,
            [
                "Overview",
                "WordPress",
                "Files",
                "Domains",
                "Backups",
                "Activity",
                "Settings"
            ]
        );
        let proxy = labels(
            &StripOnly {
                site_tabs: tabs("reverse_proxy", true, false),
            }
            .render()
            .unwrap(),
        );
        assert_eq!(
            proxy,
            ["Overview", "Files", "Docker", "Domains", "Activity", "Settings"]
        );
    }

    #[test]
    fn on_the_files_page_the_tabs_lead_back_and_files_is_current() {
        let html = StripOnly {
            site_tabs: tabs("php", false, true),
        }
        .render()
        .unwrap();
        assert!(html.contains(r#"href="/hostings/01JTESTSITE0000000000000AA#monitor""#));
        assert!(html.contains(r#"class="tab active" href="/hostings/01JTESTSITE0000000000000AA/files" aria-current="page""#));
        // Without the tab script there, nothing claims to be a script tab.
        assert!(!html.contains("role=\"tab\"") && !html.contains("data-tab="));
        let here = StripOnly {
            site_tabs: tabs("php", false, false),
        }
        .render()
        .unwrap();
        assert!(here.contains(
            r##"<a class="tab" data-tab="monitor" data-panels="monitor traffic emails" href="#monitor" role="tab""##
        ));
        assert!(!here.contains("aria-current"));
    }
}
