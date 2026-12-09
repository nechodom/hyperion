//! "Log in to WordPress": a button that opens a site's wp-admin in a new
//! tab, signed in as one of its administrators.
//!
//! The owning node makes a link that works once and for one minute (see
//! `hyperion_adapters::wplogin`); this file decides who may ask for one and
//! hands the link to the browser. The link is never logged, stored or put in
//! a redirect the panel's own CSP would refuse: the answer is a small page
//! that forwards the new tab to it.

use super::*;
use hyperion_types::wplogin::{WpAdmin, WpLoginView, NO_CERTIFICATE};

const OLD_NODE: &str = "The server this website is on runs an older version of Hyperion \
                        that cannot do this yet. Update that server, then try again.";

#[derive(Deserialize)]
pub struct WpLoginPanelQuery {
    /// `task`: the Overview's "Common tasks" entry. Anything else: the body
    /// of the WordPress tab's tool.
    #[serde(default)]
    place: String,
}

#[derive(Template)]
#[template(path = "_hosting_wp_login.html")]
pub(super) struct WpLoginTpl {
    pub(super) task: bool,
    pub(super) selector: String,
    /// The button is there to press.
    pub(super) offered: bool,
    /// Why it is not, in one line. `None` with `offered` false: say nothing.
    pub(super) reason: Option<String>,
    /// The site's administrators, lowest id first. Only read for the tool.
    pub(super) admins: Vec<WpAdmin>,
    pub(super) csrf_wp_login: String,
}

impl WpLoginTpl {
    /// Who a click signs in when nobody picks.
    fn first(&self) -> &str {
        self.admins.first().map(|a| a.login.as_str()).unwrap_or("")
    }
}

/// The view as a decision: offered, or the one line that says why not.
pub(super) fn offer(view: &WpLoginView, with_admins: bool) -> Result<(), String> {
    if !view.is_wordpress {
        return Err("This website does not run WordPress.".into());
    }
    if !view.active {
        return Err("The website is suspended. Resume it first.".into());
    }
    if !view.plugin {
        return Err(
            "The Hyperion plugin is not on this website, and the login goes through it.".into(),
        );
    }
    if view.no_certificate {
        return Err(NO_CERTIFICATE.into());
    }
    if with_admins {
        if let Some(e) = &view.error {
            return Err(format!(
                "The website's administrators could not be read: {}",
                first_line(e)
            ));
        }
        if view.admins.is_empty() {
            return Err("This website has no administrator account.".into());
        }
    }
    Ok(())
}

fn first_line(s: &str) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    let line = line.strip_prefix("other: ").unwrap_or(line);
    line.chars().take(200).collect()
}

/// A node's refusal as a sentence for the operator.
fn refusal(e: &hyperion_rpc::RpcError) -> String {
    use hyperion_rpc::RpcError;
    let text = match e {
        RpcError::Validation { message } | RpcError::Conflict { message } => message.clone(),
        other => other.to_string(),
    };
    if text.contains("unknown variant") {
        return OLD_NODE.to_string();
    }
    let text = first_line(&text);
    let mut chars = text.chars();
    let mut out: String = match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => "The website's server refused.".into(),
    };
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// A request that never got an answer. A worker from before this request
/// existed cannot decode it and answers "bad request body".
fn dispatch_failure(e: &crate::dispatcher::DispatchError) -> Option<String> {
    match e {
        crate::dispatcher::DispatchError::Remote(inner)
            if inner.to_string().contains("bad request body") =>
        {
            Some(OLD_NODE.to_string())
        }
        _ => None,
    }
}

/// Is `url` on `domain` itself, over http(s), at a path? The node is asked
/// for a link to the site's own address; one that points anywhere else is not
/// handed to a browser.
pub(super) fn on_own_address(url: &str, domain: &str) -> bool {
    !domain.is_empty()
        && ["https://", "http://"].iter().any(|scheme| {
            url.strip_prefix(scheme)
                .and_then(|rest| rest.strip_prefix(domain))
                .is_some_and(|rest| rest.starts_with('/'))
        })
}

fn fragment(
    state: &SharedState,
    ctx: &AuthCtx,
    task: bool,
    selector: String,
    outcome: Result<Vec<WpAdmin>, Option<String>>,
) -> Response {
    let (offered, reason, admins) = match outcome {
        Ok(admins) => (true, None, admins),
        Err(reason) => (false, reason, Vec::new()),
    };
    no_store(
        Html(
            WpLoginTpl {
                task,
                selector,
                offered,
                reason,
                admins,
                csrf_wp_login: csrf_token_for(state, ctx, "/hostings/wp/login"),
            }
            .render()
            .unwrap_or_default(),
        )
        .into_response(),
    )
}

/// GET /hostings/:selector/wp-login-panel — the button, or why there is none.
///
/// `?place=task` is the Overview entry: it asks the node only whether a login
/// can be offered. The tool on the WordPress tab also lists the site's
/// administrators, which boots WordPress, so it is loaded when opened.
pub async fn get_wp_login_panel(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    axum::extract::Query(q): axum::extract::Query<WpLoginPanelQuery>,
) -> Result<Response, AppError> {
    let task = q.place == "task";
    let say = |why: &str| Err(Some(why.to_string()));
    let Ok(sel) = parse_selector(&selector) else {
        return Ok(fragment(&state, &ctx, task, selector, Err(None)));
    };
    let Ok((detail, owner)) = find_hosting_anywhere(&state, sel).await else {
        return Ok(fragment(&state, &ctx, task, selector, Err(None)));
    };
    let id = detail.id.as_str().to_string();
    // Somebody who may not manage WordPress here gets no button, and on the
    // Overview no row either.
    if require_hosting_access(&state, &ctx, &id, true, Capability::WpManage)
        .await
        .is_err()
    {
        let outcome = if task {
            Err(None)
        } else {
            say("Your account may not manage WordPress on this website.")
        };
        return Ok(fragment(&state, &ctx, task, id, outcome));
    }
    let outcome = match crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::WpLoginView {
            sel: HostingSelector::Id(detail.id.clone()),
            admins: !task,
        },
    )
    .await
    {
        Ok(RpcResponse::WpLoginView(v)) => match offer(&v, !task) {
            Ok(()) => Ok(v.admins),
            // A site without WordPress has no such task at all.
            Err(_) if task && !v.is_wordpress => Err(None),
            Err(why) => Err(Some(why)),
        },
        Ok(RpcResponse::Error(e)) => Err(Some(refusal(&e))),
        Ok(_) => say("The website's server gave an answer Hyperion did not expect."),
        Err(e) => Err(Some(dispatch_failure(&e).unwrap_or_else(|| {
            "The website's server could not be asked right now.".to_string()
        }))),
    };
    Ok(fragment(&state, &ctx, task, id, outcome))
}

#[derive(Deserialize)]
pub struct WpLoginForm {
    selector: String,
    /// The administrator to sign in as; empty or absent means the first.
    #[serde(default)]
    wp_user_id: Option<String>,
}

#[derive(Template)]
#[template(path = "wp_login_open.html")]
struct WpLoginOpenTpl<'a> {
    url: &'a str,
    domain: &'a str,
    user: &'a str,
}

/// POST /hostings/wp/login — make the link and send the (new) tab to it.
///
/// Gated like every other WordPress action on a site: `WpManage` on a
/// hosting the caller may manage. A viewer holds neither.
pub async fn post_wp_login(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<WpLoginForm>,
) -> Result<Response, AppError> {
    let sel = match require_manage_for_selector(&state, &ctx, &form.selector, Capability::WpManage)
        .await
    {
        Ok(s) => s,
        Err(r) => return Ok(r),
    };
    let user_id = match form
        .wp_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(s) => Some(
            s.parse::<u64>()
                .map_err(|_| AppError::BadRequest("That is not a WordPress user.".into()))?,
        ),
    };
    let (detail, owner) = find_hosting_anywhere(&state, sel).await?;
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner.as_deref(),
        Request::WpLoginLink {
            sel: HostingSelector::Id(detail.id.clone()),
            user_id,
            actor: ctx.username.clone(),
        },
    )
    .await;
    let link = match resp {
        Ok(RpcResponse::WpLoginLink(link)) => link,
        Ok(RpcResponse::Error(e)) => return Err(AppError::Conflict(refusal(&e))),
        Ok(_) => return Err(AppError::Internal("unexpected response".into())),
        Err(e) => {
            return Err(match dispatch_failure(&e) {
                Some(old) => AppError::Conflict(old),
                None => e.into(),
            })
        }
    };
    if !on_own_address(&link.url, &detail.domain) {
        return Err(AppError::Internal(
            "the server answered with a link that is not on the website's own address".into(),
        ));
    }
    let page = WpLoginOpenTpl {
        url: &link.url,
        domain: &detail.domain,
        user: &link.user.login,
    }
    .render()
    .map_err(|e| AppError::Internal(format!("render: {e}")))?;
    // The page's own `<meta name="referrer">` keeps the panel's address out
    // of the site's log; the response header is the panel-wide one.
    Ok(no_store(Html(page).into_response()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view() -> WpLoginView {
        WpLoginView {
            is_wordpress: true,
            active: true,
            plugin: true,
            admins: vec![WpAdmin {
                id: 1,
                login: "alice".into(),
            }],
            error: None,
            no_certificate: false,
        }
    }

    #[test]
    fn a_site_without_a_certificate_gets_the_reason_instead_of_a_button() {
        let mut v = view();
        v.no_certificate = true;
        let why = "This website has no certificate yet, so a login link would travel \
                   unprotected. Issue a certificate first.";
        assert_eq!(offer(&v, true).unwrap_err(), why);
        assert_eq!(offer(&v, false).unwrap_err(), why);
        // The node's own refusal reads the same, unchanged.
        assert_eq!(
            refusal(&hyperion_rpc::RpcError::Conflict {
                message: NO_CERTIFICATE.into()
            }),
            why
        );
        // An older node does not say: the button stays, as before.
        let old: WpLoginView =
            serde_json::from_str(r#"{"is_wordpress":true,"active":true,"plugin":true}"#)
                .expect("old node");
        assert!(!old.no_certificate && offer(&old, false).is_ok());
        let html = render(true, false, Some(why), &[]);
        assert!(!html.contains("<form") && html.contains("Issue a certificate first."));
    }

    #[test]
    fn the_button_is_offered_only_when_a_link_could_be_made() {
        assert!(offer(&view(), true).is_ok());
        // The Overview entry does not read the administrators.
        let mut v = view();
        v.admins.clear();
        assert!(offer(&v, false).is_ok());
        assert!(offer(&v, true).unwrap_err().contains("no administrator"));

        let mut v = view();
        v.is_wordpress = false;
        assert!(offer(&v, true)
            .unwrap_err()
            .contains("does not run WordPress"));
        let mut v = view();
        v.active = false;
        assert!(offer(&v, true).unwrap_err().contains("suspended"));
        let mut v = view();
        v.plugin = false;
        assert!(offer(&v, true).unwrap_err().contains("plugin is not on"));
        let mut v = view();
        v.error = Some("other: Error establishing a database connection\nmore".into());
        let why = offer(&v, true).unwrap_err();
        assert!(
            why.ends_with("Error establishing a database connection"),
            "{why}"
        );
    }

    #[test]
    fn a_link_off_the_sites_own_address_is_not_handed_on() {
        let d = "example.com";
        assert!(on_own_address(
            "https://example.com/wp-admin/admin-ajax.php?x=1",
            d
        ));
        assert!(on_own_address("http://example.com/", d));
        for bad in [
            "https://example.com.evil.test/wp-admin/",
            "https://example.com@evil.test/",
            "https://example.com:8443/",
            "https://evil.test/?example.com/",
            "//example.com/",
            "javascript:alert(1)",
            "https://example.com",
            "",
        ] {
            assert!(!on_own_address(bad, d), "{bad}");
        }
        assert!(!on_own_address("https:///x", ""));
    }

    #[test]
    fn an_old_node_and_a_refusal_read_as_sentences() {
        use hyperion_rpc::RpcError;
        assert_eq!(
            refusal(&RpcError::Validation {
                message: "invalid request: unknown variant `wp_login_link`".into()
            }),
            OLD_NODE
        );
        assert_eq!(
            refusal(&RpcError::Conflict {
                message: "the website is not active, so nobody can be signed in to it".into()
            }),
            "The website is not active, so nobody can be signed in to it."
        );
    }

    fn render(task: bool, offered: bool, reason: Option<&str>, admins: &[(u64, &str)]) -> String {
        WpLoginTpl {
            task,
            selector: "01HX".into(),
            offered,
            reason: reason.map(str::to_string),
            admins: admins
                .iter()
                .map(|(id, login)| WpAdmin {
                    id: *id,
                    login: (*login).into(),
                })
                .collect(),
            csrf_wp_login: "tok".into(),
        }
        .render()
        .expect("render")
    }

    #[test]
    fn the_task_entry_opens_a_new_tab_or_says_why_not() {
        let html = render(true, true, None, &[]);
        assert!(html.contains(r#"action="/hostings/wp/login""#));
        // `target` is what keeps the detail page's in-place submit off it.
        assert!(html.contains(r#"target="_blank""#));
        assert!(html.contains("Log in to WordPress"));
        assert!(html.contains("The link works once and for one minute."));

        let html = render(
            true,
            false,
            Some("The Hyperion plugin is not on this website."),
            &[],
        );
        assert!(!html.contains("<form") && !html.contains("<button"));
        assert!(html.contains("The Hyperion plugin is not on this website."));

        // Nothing to say: nothing on the page.
        assert_eq!(render(true, false, None, &[]).trim(), "");
    }

    #[test]
    fn the_tool_names_who_is_signed_in_and_lets_several_be_picked_from() {
        let one = render(false, true, None, &[(3, "alice")]);
        assert!(one.contains("signed in as <strong>alice</strong>"));
        assert!(one.contains("The link works once and for one minute."));
        assert!(!one.contains("<select"));
        assert!(one.contains(r#"name="wp_user_id" value="3""#));
        assert!(one.contains(r#"target="_blank""#));

        let two = render(false, true, None, &[(3, "alice"), (9, "<zoe>")]);
        assert!(two.contains("<select"));
        assert!(two.contains(r#"<option value="3" selected>alice</option>"#));
        assert!(two.contains("&lt;zoe&gt;") && !two.contains("<zoe>"));

        let off = render(
            false,
            false,
            Some("The website is suspended. Resume it first."),
            &[],
        );
        assert!(!off.contains("<form"));
        assert!(off.contains("The website is suspended. Resume it first."));
        assert!(off.contains(r#"id="wp-login-body""#));
    }

    #[test]
    fn the_page_that_opens_the_link_forwards_and_leaks_no_referrer() {
        let html = WpLoginOpenTpl {
            url: "https://example.com/wp-admin/admin-ajax.php?action=hyperion_login&hyperion_login=ab12",
            domain: "example.com",
            user: "alice",
        }
        .render()
        .expect("render");
        assert!(html.contains(
            r#"<meta http-equiv="refresh" content="0;url=https://example.com/wp-admin/admin-ajax.php?action=hyperion_login&amp;hyperion_login=ab12">"#
        ), "{html}");
        assert!(html.contains(r#"<meta name="referrer" content="no-referrer">"#));
        assert!(html.contains("alice") && html.contains("example.com"));
        assert!(!html.contains("<script"));
    }
}
