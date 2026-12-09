//! "Log in to WordPress": a one-time link from the panel into a site's
//! wp-admin (see `hyperion_adapters::wplogin` for how the link works).

use super::*;
use hyperion_adapters::wplogin;
use hyperion_types::wplogin::{WpAdmin, WpLoginLink, WpLoginView, NO_CERTIFICATE};

impl<A: AdapterPort + 'static> HostingService<A> {
    /// Can a login be offered for this hosting? With `admins`, also who the
    /// site's administrators are — that boots WordPress, so it is only done
    /// when asked, and only for a site a link could be made for.
    pub async fn wp_login_view(
        &self,
        sel: HostingSelector,
        admins: bool,
    ) -> Result<WpLoginView, RpcError> {
        let detail = self.get(sel).await?;
        let is_wordpress = is_wordpress_root(&detail.root_dir).await;
        let active = detail.state == HostingState::Active;
        let plugin = is_wordpress && wplogin::plugin_present(&detail.root_dir).await;
        let no_certificate = detail.cert.is_none();
        let (admins, error) = if admins && active && plugin && !no_certificate {
            match self
                .adapters
                .wp_admin_users(&detail.system_user, &detail.root_dir)
                .await
            {
                Ok(list) => (list, None),
                Err(e) => (Vec::new(), Some(e.to_string())),
            }
        } else {
            (Vec::new(), None)
        };
        Ok(WpLoginView {
            is_wordpress,
            active,
            plugin,
            admins,
            error,
            no_certificate,
        })
    }

    /// Make a link that signs its opener in to the site's wp-admin as one of
    /// its administrators: `user_id`, or the one with the lowest id.
    ///
    /// Every call leaves an audit row naming `actor`, the site and the
    /// WordPress user — made or refused. The row never holds the link.
    pub async fn wp_login_link(
        &self,
        sel: HostingSelector,
        user_id: Option<u64>,
        actor: String,
    ) -> Result<WpLoginLink, RpcError> {
        let detail = self.get(sel).await?;
        let made = self.wp_login_issue(&detail, user_id).await;
        let (payload, result) = match &made {
            Ok(link) => (
                serde_json::json!({
                    "domain": detail.domain,
                    "wp_user": link.user.login,
                    "wp_user_id": link.user.id,
                }),
                "ok",
            ),
            Err(e) => (
                serde_json::json!({ "domain": detail.domain, "reason": e.to_string() }),
                "refused",
            ),
        };
        self.append_audit_as(
            0,
            if actor.is_empty() { "agent" } else { &actor },
            "wordpress.login_link",
            Some(detail.id.as_str()),
            &payload.to_string(),
            result,
        )
        .await;
        made
    }

    async fn wp_login_issue(
        &self,
        detail: &hyperion_types::HostingDetail,
        user_id: Option<u64>,
    ) -> Result<WpLoginLink, RpcError> {
        if detail.state != HostingState::Active {
            return Err(RpcError::Conflict {
                message: "the website is not active, so nobody can be signed in to it".into(),
            });
        }
        let (user, root) = (detail.system_user.trim(), detail.root_dir.trim());
        if user.is_empty() || root.is_empty() || !is_wordpress_root(root).await {
            return Err(RpcError::Validation {
                message: "this website does not run WordPress".into(),
            });
        }
        // Refused before anything is written: no ticket, no module.
        if detail.cert.is_none() {
            return Err(RpcError::Conflict {
                message: NO_CERTIFICATE.into(),
            });
        }
        // A site without the plugin is one Hyperion adds nothing to.
        if !wplogin::plugin_present(root).await {
            return Err(RpcError::Conflict {
                message:
                    "the Hyperion plugin is not on this website, and the login goes through it"
                        .into(),
            });
        }
        let admins = self
            .adapters
            .wp_admin_users(user, root)
            .await
            .map_err(|e| RpcError::Validation {
                message: format!("the website's administrators could not be read: {e}"),
            })?;
        let who: WpAdmin = match user_id {
            // Checked against what WordPress says now, never taken on trust:
            // the id came from a form.
            Some(id) => {
                admins
                    .into_iter()
                    .find(|a| a.id == id)
                    .ok_or_else(|| RpcError::Validation {
                        message: "that user is not an administrator of this website".into(),
                    })?
            }
            None => admins
                .into_iter()
                .next()
                .ok_or_else(|| RpcError::Conflict {
                    message: "this website has no administrator account".into(),
                })?,
        };
        // The module that answers the link, at this agent's version.
        if !wplogin::is_installed(root).await {
            let written = wplogin::install(root, user)
                .await
                .map_err(|e| RpcError::Internal_with(format!("login module: {e}")))?;
            if !written {
                return Err(RpcError::Validation {
                    message: "this website does not run WordPress".into(),
                });
            }
        }
        let (token, ticket) = wplogin::new_ticket(who.id, now_secs());
        self.adapters
            .wp_login_store(root, user, ticket)
            .await
            .map_err(|e| RpcError::Internal_with(format!("login ticket: {e}")))?;
        Ok(WpLoginLink {
            // Always https: a site without a certificate was refused above.
            url: wplogin::login_url(true, &detail.domain, &token),
            user: who,
            valid_secs: wplogin::TICKET_TTL_SECS as u64,
        })
    }
}

async fn is_wordpress_root(root_dir: &str) -> bool {
    !root_dir.is_empty()
        && tokio::fs::metadata(std::path::Path::new(root_dir).join("wp-content"))
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false)
}
