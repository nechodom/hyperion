//! "Log in to WordPress" — signing a panel user in to a site's wp-admin
//! through a link that works once.

use serde::{Deserialize, Serialize};

/// Said instead of a link when the site has no certificate: the link is a
/// credential for a minute and must not cross the network in the clear. The
/// node refuses with these words and the panel's button shows them.
pub const NO_CERTIFICATE: &str = "This website has no certificate yet, so a login link would \
                                  travel unprotected. Issue a certificate first.";

/// One WordPress administrator of a site.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpAdmin {
    /// The WordPress user id.
    #[serde(default)]
    pub id: u64,
    /// The WordPress login name.
    #[serde(default)]
    pub login: String,
}

/// Whether a one-time login can be offered for a hosting, read from the
/// owning node.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpLoginView {
    /// The site is WordPress (has `wp-content`).
    #[serde(default)]
    pub is_wordpress: bool,
    /// The hosting is active: a suspended or trashed site answers nobody.
    #[serde(default)]
    pub active: bool,
    /// The Hyperion plugin is on the site. Its login module handles the link,
    /// and a site kept free of the plugin stays that way.
    #[serde(default)]
    pub plugin: bool,
    /// The site's administrators, lowest id first. Empty unless asked for.
    #[serde(default)]
    pub admins: Vec<WpAdmin>,
    /// Why the administrators could not be listed, when they were asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The site has no certificate, so no link is made for it: the link
    /// would travel unprotected. False from a node that does not say.
    #[serde(default)]
    pub no_certificate: bool,
}

/// A one-time login link, and who it signs in.
///
/// `url` is a credential for a minute: `Debug` never prints it.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpLoginLink {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub user: WpAdmin,
    /// Seconds the link stays valid for.
    #[serde(default)]
    pub valid_secs: u64,
}

impl std::fmt::Debug for WpLoginLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WpLoginLink")
            .field("url", &"<redacted>")
            .field("user", &self.user)
            .field("valid_secs", &self.valid_secs)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_the_link() {
        let l = WpLoginLink {
            url: "https://example.com/wp-admin/admin-ajax.php?hyperion_login=abc123".into(),
            user: WpAdmin {
                id: 1,
                login: "alice".into(),
            },
            valid_secs: 60,
        };
        let shown = format!("{l:?}");
        assert!(
            !shown.contains("abc123") && !shown.contains("example.com"),
            "{shown}"
        );
        assert!(shown.contains("alice"));
        // The wire form is unchanged.
        let json = serde_json::to_string(&l).expect("json");
        assert!(json.contains("abc123"));
    }
}
