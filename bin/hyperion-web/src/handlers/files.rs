//! `/hostings/<sel>/files` — the file manager, scoped to the hosting's
//! htdocs root. Path traversal and symlinks are refused at the adapter; this
//! module owns what the browser sees: URLs, the banner, which controls a role
//! gets, and the line endings a `<textarea>` would otherwise rewrite.

use crate::auth::AuthCtx;
use crate::error::AppError;
use crate::filters;
use crate::handlers::hostings::{parse_selector_public, require_hosting_access, SiteTabs};
use crate::state::SharedState;
use askama::Template;
use axum::extract::{Multipart, Path, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use base64::Engine;
use hyperion_rpc::codec::{Request, Response as RpcResponse};
use hyperion_rpc::RpcError;
use hyperion_state::capabilities::Capability;
use hyperion_types::{HostingFileContent, HostingFileEntry};
use serde::Deserialize;

/// Per-file cap, as the adapter enforces it. Said once so the hint, the
/// refusal and the limit cannot drift apart again.
const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_FILE_LABEL: &str = "64 MiB";
/// Whole-request cap for an upload: several files, each under the per-file
/// cap. Fields are read and written one at a time, so this bounds the
/// request, not the memory held.
pub const UPLOAD_BODY_LIMIT: usize = 512 * 1024 * 1024;

#[derive(Template)]
#[template(path = "hosting_files.html")]
struct FilesTpl<'a> {
    username: &'a str,
    user_initial: char,
    active: &'static str,
    css_version: &'static str,
    htmx_version: &'static str,
    selector: String,
    domain: String,
    /// The folder being listed, or the folder of the file being viewed.
    rel_path: String,
    /// `Some` everywhere but the root: where "up" goes.
    parent_path: Option<String>,
    breadcrumbs: Vec<(String, String)>,
    entries: Vec<HostingFileEntry>,
    hidden_count: usize,
    /// Set when `?file=` — the page is then the viewer, not the listing.
    viewer: Option<HostingFileContent>,
    /// Base name of the viewed file.
    viewer_name: String,
    /// `1\n2\n3…` for the viewer's gutter.
    gutter: String,
    line_count: usize,
    error: Option<String>,
    ok: Option<String>,
    /// Whether this user may write here: the same check the write handlers
    /// make, so a button never leads to a 403.
    can_write: bool,
    /// One CSRF token used by every form on the page.
    csrf_token: String,
    /// The viewer is an editor (`?file=…&edit=1`, and the file is editable).
    edit_mode: bool,
    max_file_label: &'static str,
    /// The website's tab strip, the same partial as on its own page.
    site_tabs: SiteTabs,
}

#[derive(Deserialize, Default)]
pub struct FilesQuery {
    #[serde(default)]
    pub path: String,
    /// A file's full rel_path: render the viewer instead of the listing.
    #[serde(default)]
    pub file: Option<String>,
    /// "1" → the viewer is an editor.
    #[serde(default)]
    pub edit: Option<String>,
    /// Outcome of the POST that redirected here.
    #[serde(default)]
    pub ok: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// The outcome banner a redirect carries.
enum Flash<'a> {
    Ok(&'a str),
    Err(&'a str),
}

impl Flash<'_> {
    fn query(&self) -> String {
        match self {
            Flash::Ok(m) => format!("ok={}", enc(m)),
            Flash::Err(m) => format!("error={}", enc(m)),
        }
    }
}

/// One component of a query string. Names here are whatever a tenant put on
/// disk — `a&b #1.txt`, `50%.csv` — so every path in a URL goes through this.
fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// An agent refusal as a sentence for the banner: the validation text itself,
/// without the transport's "validation failed:" label in front of it.
fn say(e: &RpcError) -> String {
    let text = match e {
        RpcError::Validation { message } => message.clone(),
        other => other.to_string(),
    };
    // The adapter's catch-all error prints as "other: …"; the label is ours,
    // not something to show an operator.
    text.strip_prefix("other: ").unwrap_or(&text).to_string()
}

/// A single path component an operator typed: a name, not a path.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.chars().any(char::is_control)
}

fn join(dir: &str, name: &str) -> String {
    let dir = dir.trim_matches('/');
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Put back the line endings the file had.
///
/// A browser submits a `<textarea>` with CRLF line breaks whatever was in it,
/// so saving the form's text verbatim turned every LF file — which is every
/// file on a Linux host — into a CRLF one. Normalise to LF first, then to
/// CRLF only when that is what the file used.
pub fn restore_eol(text: &str, crlf: bool) -> String {
    let lf = text.replace("\r\n", "\n");
    if crlf {
        lf.replace('\n', "\r\n")
    } else {
        lf
    }
}

/// `Content-Disposition` for a download. A header value is ASCII, and site
/// files are not (`příloha.pdf`): the plain `filename` gets a safe stand-in
/// and `filename*` carries the real name, percent-encoded (RFC 6266).
pub fn content_disposition(name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut star = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~') {
            star.push(b as char);
        } else {
            star.push_str(&format!("%{b:02X}"));
        }
    }
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{star}")
}

fn gutter_for(content: &str) -> (String, usize) {
    let n = content.lines().count().max(1);
    let mut g = String::with_capacity(n * 4);
    for i in 1..=n {
        if i > 1 {
            g.push('\n');
        }
        g.push_str(&i.to_string());
    }
    (g, n)
}

/// The reader may look at Docker, so a reverse proxy shows its Docker tab
/// (the website's page decides it the same way).
fn docker_tab(ctx: &AuthCtx) -> bool {
    ctx.can(Capability::DockerView) && ctx.scope_all()
}

/// May this user change files of this hosting? Mirrors `authorize_file_write`.
async fn may_write(state: &SharedState, ctx: &AuthCtx, hosting_id: &str) -> bool {
    !ctx.is_read_only()
        && require_hosting_access(state, ctx, hosting_id, true, Capability::HostingFiles)
            .await
            .is_ok()
}

/// Everything `render` needs beyond the request itself.
struct Page {
    selector: String,
    domain: String,
    rel_path: String,
    entries: Vec<HostingFileEntry>,
    viewer: Option<HostingFileContent>,
    error: Option<String>,
    ok: Option<String>,
    can_write: bool,
    want_edit: bool,
    tabs: SiteTabs,
}

fn render(state: &SharedState, ctx: &AuthCtx, p: Page) -> Result<Response, AppError> {
    let edit_mode =
        p.want_edit && p.can_write && p.viewer.as_ref().is_some_and(|v| !v.lossy && !v.truncated);
    let (gutter, line_count) = p
        .viewer
        .as_ref()
        .map(|v| gutter_for(&v.content))
        .unwrap_or_default();
    let viewer_name = p
        .viewer
        .as_ref()
        .map(|v| base_name(&v.rel_path).to_string())
        .unwrap_or_default();
    let tpl = FilesTpl {
        username: &ctx.username,
        user_initial: super::user_initial(&ctx.username),
        active: "hostings",
        css_version: super::css_version(),
        htmx_version: super::htmx_version(),
        selector: p.selector,
        domain: p.domain,
        parent_path: (!p.rel_path.is_empty()).then(|| parent_dir(&p.rel_path)),
        breadcrumbs: build_breadcrumbs(&p.rel_path),
        hidden_count: p.entries.iter().filter(|e| e.name.starts_with('.')).count(),
        rel_path: p.rel_path,
        entries: p.entries,
        viewer: p.viewer,
        viewer_name,
        gutter,
        line_count,
        error: p.error,
        ok: p.ok,
        can_write: p.can_write,
        csrf_token: super::session_csrf_token(state, ctx),
        edit_mode,
        max_file_label: MAX_FILE_LABEL,
        site_tabs: p.tabs,
    };
    Ok(Html(tpl.render()?).into_response())
}

pub async fn get_files(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    axum::extract::Query(q): axum::extract::Query<FilesQuery>,
) -> Result<Response, AppError> {
    let sel = parse_selector_public(&selector)?;
    // Cross-node aware lookup — file operations MUST run on the node that
    // owns the hosting (the files are on that node's disk, not master's).
    let (detail, owner_node) =
        crate::handlers::hostings::find_hosting_anywhere(&state, sel.clone()).await?;
    let target = owner_node.as_deref();
    // READ-only browsing: gate on view, not the write cap, so a read-only
    // role can still inspect files. Writes go through authorize_file_write.
    if let Err(r) = require_hosting_access(
        &state,
        &ctx,
        detail.id.as_str(),
        false,
        Capability::HostingView,
    )
    .await
    {
        return Ok(r);
    }
    let can_write = may_write(&state, &ctx, detail.id.as_str()).await;
    let rel = q.path.trim_matches('/').to_string();
    let tabs = SiteTabs::for_files(&detail, docker_tab(&ctx));
    let mut page = Page {
        tabs,
        selector,
        domain: detail.domain,
        rel_path: rel.clone(),
        entries: vec![],
        viewer: None,
        error: q.error.clone().filter(|m| !m.is_empty()),
        ok: q.ok.clone().filter(|m| !m.is_empty()),
        can_write,
        want_edit: q.edit.as_deref() == Some("1"),
    };

    if let Some(file_path) = q.file.as_deref().map(|f| f.trim_matches('/')) {
        let resp = crate::dispatcher::dispatch_to_node(
            &state,
            target,
            Request::HostingFileRead {
                sel: sel.clone(),
                rel_path: file_path.to_string(),
            },
        )
        .await?;
        match resp {
            // The viewer is the whole page; no listing to fetch.
            RpcResponse::HostingFileRead(c) => {
                page.rel_path = parent_dir(file_path);
                page.viewer = Some(c);
                return render(&state, &ctx, page);
            }
            // Could not open it: say why, above the folder it lives in.
            RpcResponse::Error(e) => {
                page.rel_path = parent_dir(file_path);
                page.error = Some(format!("{}: {}", base_name(file_path), say(&e)));
            }
            _ => return Err(AppError::Internal("unexpected response".into())),
        }
    }

    let list = list_dir(&state, target, sel, page.rel_path.clone()).await;
    page.entries = list.entries;
    if page.error.is_none() {
        page.error = list.error;
    }
    render(&state, &ctx, page)
}

#[derive(Deserialize)]
pub struct EditSaveForm {
    pub selector: String,
    pub rel_path: String,
    pub content: String,
    /// `HostingFileContent::version` from when the editor was opened.
    #[serde(default)]
    pub version: String,
    /// "1" when the file used CRLF line endings.
    #[serde(default)]
    pub crlf: String,
}

pub async fn post_edit_save(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<EditSaveForm>,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let sel = parse_selector_public(&form.selector)?;
    let (owner_node, domain) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    let crlf = form.crlf == "1";
    let text = restore_eol(&form.content, crlf);
    let refusal = if text.len() > MAX_FILE_BYTES {
        Some(format!(
            "Too large to save (the limit is {MAX_FILE_LABEL})."
        ))
    } else {
        let resp = crate::dispatcher::dispatch_to_node(
            &state,
            owner_node.as_deref(),
            Request::HostingFileWrite {
                sel: sel.clone(),
                rel_path: form.rel_path.clone(),
                bytes_b64: base64::engine::general_purpose::STANDARD.encode(text.as_bytes()),
                expect_version: Some(form.version.clone()).filter(|v| !v.is_empty()),
                create_only: false,
            },
        )
        .await?;
        match resp {
            RpcResponse::HostingFileWrite => None,
            RpcResponse::Error(e) => Some(say(&e)),
            _ => return Err(AppError::Internal("unexpected response".into())),
        }
    };
    let Some(why) = refusal else {
        // Stay in the editor so the operator can keep iterating.
        return Ok(Redirect::to(&format!(
            "/hostings/{}/files?file={}&edit=1&{}",
            enc(&form.selector),
            enc(&form.rel_path),
            Flash::Ok("Saved").query()
        ))
        .into_response());
    };

    // Not saved. A redirect would throw away what was typed, so the editor is
    // rendered right here with the text still in it.
    let mut version = form.version.clone();
    let mut error = format!("Not saved: {why}.");
    if why.contains("changed on disk") {
        // Hand the editor the file's CURRENT version: the operator has now
        // been told, so pressing Save again is a decision to overwrite.
        version = match crate::dispatcher::dispatch_to_node(
            &state,
            owner_node.as_deref(),
            Request::HostingFileRead {
                sel,
                rel_path: form.rel_path.clone(),
            },
        )
        .await
        {
            Ok(RpcResponse::HostingFileRead(c)) => c.version,
            _ => String::new(),
        };
        error = "Not saved: this file changed on disk after you opened it. \
                 Your text is still below. Saving again will overwrite the other change; \
                 open the file in a new tab first to see what it was."
            .into();
    }
    let size = text.len() as u64;
    let (site, _) = crate::handlers::hostings::find_hosting_anywhere(
        &state,
        parse_selector_public(&form.selector)?,
    )
    .await?;
    let tabs = SiteTabs::for_files(&site, docker_tab(&ctx));
    render(
        &state,
        &ctx,
        Page {
            tabs,
            selector: form.selector,
            domain,
            rel_path: parent_dir(&form.rel_path),
            entries: vec![],
            viewer: Some(HostingFileContent {
                mime: String::new(),
                size,
                content: text.replace("\r\n", "\n"),
                truncated: false,
                version,
                lossy: false,
                crlf,
                rel_path: form.rel_path,
            }),
            error: Some(error),
            ok: None,
            can_write: true,
            want_edit: true,
        },
    )
}

// ─────────── Write handlers ───────────

/// Guard: refuse non-writers up front so we don't even round-trip
/// to the agent. The agent enforces too, but bouncing early is
/// cheaper + gives a nicer error.
fn require_write(ctx: &AuthCtx) -> Option<Response> {
    if ctx.is_read_only() {
        return Some((StatusCode::FORBIDDEN, "viewer role cannot modify files").into_response());
    }
    None
}

/// Resolve a file-manager selector's owner node AND enforce that the caller has
/// **manage** access to that specific hosting. Returns the owner node and the
/// hosting's domain.
///
/// SECURITY: the write handlers (edit-save / delete / mkdir / rename / upload /
/// new-file) previously only checked `require_write` (= "not the viewer role"),
/// so any tenant-scoped operator or customer could write/delete/upload into ANY
/// hosting's tree just by passing a different selector — e.g. overwrite a
/// victim's `wp-config.php` or drop a PHP webshell into another tenant's site
/// (→ RCE). The READ handlers already gate with `require_hosting_access`; this
/// brings the writes to parity (manage level). On any failure it returns the
/// Response to send (Forbidden / NotFound), mirroring `require_hosting_access`.
async fn authorize_file_write(
    state: &SharedState,
    ctx: &AuthCtx,
    sel: &hyperion_rpc::wire::HostingSelector,
) -> Result<(Option<String>, String), Response> {
    let (detail, owner_node) = crate::handlers::hostings::find_hosting_anywhere(state, sel.clone())
        .await
        .map_err(|e| e.into_response())?;
    require_hosting_access(
        state,
        ctx,
        detail.id.as_str(),
        true,
        Capability::HostingFiles,
    )
    .await?;
    Ok((owner_node, detail.domain))
}

fn redirect_back(selector: &str, dir: &str, flash: Flash<'_>) -> Response {
    Redirect::to(&format!(
        "/hostings/{}/files?path={}&{}",
        enc(selector),
        enc(dir.trim_matches('/')),
        flash.query()
    ))
    .into_response()
}

#[derive(Deserialize)]
pub struct DeleteForm {
    pub selector: String,
    pub rel_path: String,
    /// Folder to return to.
    #[serde(default)]
    pub dir: String,
    /// "1" → a folder goes with everything in it. The form sends it only for
    /// folders, behind a dialog that makes the operator type the name.
    #[serde(default)]
    pub recursive: String,
}

pub async fn post_delete(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<DeleteForm>,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let sel = parse_selector_public(&form.selector)?;
    let (owner_node, _) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner_node.as_deref(),
        Request::HostingFileDelete {
            sel,
            rel_path: form.rel_path.clone(),
            recursive: form.recursive == "1",
        },
    )
    .await?;
    let name = base_name(&form.rel_path);
    match resp {
        RpcResponse::HostingFileDelete => Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Ok(&format!("Deleted {name}")),
        )),
        RpcResponse::Error(e) => Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(&format!("Could not delete {name}: {}", say(&e))),
        )),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

#[derive(Deserialize)]
pub struct NameForm {
    pub selector: String,
    /// The folder we're sitting in.
    #[serde(default)]
    pub dir: String,
    /// New name (single component — no slashes).
    pub name: String,
}

const BAD_NAME: &str = "That name will not work: a name cannot be empty, “.” or “..”, \
                        or contain a slash.";

pub async fn post_mkdir(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<NameForm>,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let name = form.name.trim();
    if !valid_name(name) {
        return Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(BAD_NAME),
        ));
    }
    let sel = parse_selector_public(&form.selector)?;
    let (owner_node, _) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner_node.as_deref(),
        Request::HostingFileMkdir {
            sel,
            rel_path: join(&form.dir, name),
        },
    )
    .await?;
    match resp {
        RpcResponse::HostingFileMkdir => Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Ok(&format!("Created folder {name}")),
        )),
        RpcResponse::Error(e) => Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(&format!("Could not create {name}: {}", say(&e))),
        )),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

/// Create an empty file and open it in the editor.
pub async fn post_new_file(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<NameForm>,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let name = form.name.trim();
    if !valid_name(name) {
        return Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(BAD_NAME),
        ));
    }
    let sel = parse_selector_public(&form.selector)?;
    let (owner_node, _) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    // `create_only` is the real guard, but a node on an older release ignores
    // the field and would overwrite. Look first, so "New file" can never
    // empty an existing one whatever the node runs.
    let listing = list_dir(
        &state,
        owner_node.as_deref(),
        sel.clone(),
        form.dir.trim_matches('/').to_string(),
    )
    .await;
    if let Some(e) = listing.error {
        return Ok(redirect_back(&form.selector, &form.dir, Flash::Err(&e)));
    }
    if listing.entries.iter().any(|e| e.name == name) {
        return Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(&format!("{name} already exists here.")),
        ));
    }
    let rel_path = join(&form.dir, name);
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner_node.as_deref(),
        Request::HostingFileWrite {
            sel,
            rel_path: rel_path.clone(),
            bytes_b64: String::new(),
            expect_version: None,
            create_only: true,
        },
    )
    .await?;
    match resp {
        RpcResponse::HostingFileWrite => Ok(Redirect::to(&format!(
            "/hostings/{}/files?file={}&edit=1",
            enc(&form.selector),
            enc(&rel_path)
        ))
        .into_response()),
        RpcResponse::Error(e) => Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(&format!("Could not create {name}: {}", say(&e))),
        )),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

#[derive(Deserialize)]
pub struct RenameForm {
    pub selector: String,
    #[serde(default)]
    pub dir: String,
    pub from: String,
    /// New name (single component). `name` is what the shared name dialog
    /// posts; `to_name` is the field's older spelling.
    #[serde(alias = "to_name")]
    pub name: String,
}

pub async fn post_rename(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<RenameForm>,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let to_name = form.name.trim();
    if !valid_name(to_name) {
        return Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(BAD_NAME),
        ));
    }
    let old = base_name(&form.from).to_string();
    if to_name == old {
        return Ok(redirect_back(&form.selector, &form.dir, Flash::Ok("")));
    }
    // The new name is a sibling of the old one.
    let to = join(&parent_dir(&form.from), to_name);
    let sel = parse_selector_public(&form.selector)?;
    let (owner_node, _) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        owner_node.as_deref(),
        Request::HostingFileRename {
            sel,
            from: form.from.clone(),
            to,
        },
    )
    .await?;
    match resp {
        RpcResponse::HostingFileRename => Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Ok(&format!("Renamed {old} to {to_name}")),
        )),
        RpcResponse::Error(e) => Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(&format!("Could not rename {old}: {}", say(&e))),
        )),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

/// The most items one bulk action takes. A page lists far fewer than this
/// in practice; the cap keeps one request from holding a node for minutes.
const BULK_MAX: usize = 200;

#[derive(Deserialize)]
pub struct BulkForm {
    pub selector: String,
    /// The folder the page is showing, to come back to.
    #[serde(default)]
    pub dir: String,
    /// `delete`, `move` or `copy`.
    pub action: String,
    /// The chosen paths as one JSON array of strings. One field on purpose:
    /// `axum::Form` cannot collect a repeated key into a list.
    pub paths: String,
    /// For `move` and `copy`: the folder to put them in, from the web root.
    /// Empty is the web root itself.
    #[serde(default)]
    pub dest: String,
}

/// A destination folder as typed: slashes trimmed, and no step that climbs
/// or stands still. The agent keeps every path inside the website anyway;
/// this only turns a typo into a plain message.
fn clean_dest(dest: &str) -> Option<String> {
    let d = dest.trim().trim_matches('/');
    if d.split('/').any(|c| {
        (c.is_empty() && !d.is_empty()) || c == "." || c == ".." || c.chars().any(char::is_control)
    }) || d.contains('\\')
    {
        return None;
    }
    Some(d.to_string())
}

/// "3 items" / "1 item".
fn items(n: usize) -> String {
    format!("{n} item{}", if n == 1 { "" } else { "s" })
}

/// POST /hostings/files/bulk: delete or move several files and folders at
/// once, or move a single one. Each path is its own call to the website's
/// server, in order; one that fails does not stop the rest, and the banner
/// names what did not go through and why.
pub async fn post_bulk(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<BulkForm>,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let back = |flash: Flash<'_>| redirect_back(&form.selector, &form.dir, flash);
    let paths: Vec<String> = match serde_json::from_str::<Vec<String>>(&form.paths) {
        Ok(v) => v.into_iter().filter(|p| !p.trim().is_empty()).collect(),
        Err(_) => return Ok(back(Flash::Err("Nothing was selected."))),
    };
    if paths.is_empty() {
        return Ok(back(Flash::Err("Nothing was selected.")));
    }
    if paths.len() > BULK_MAX {
        return Ok(back(Flash::Err(&format!(
            "That is more than {BULK_MAX} items at once. Select fewer, or delete the folder they are in."
        ))));
    }
    let (moving, copying) = match form.action.as_str() {
        "delete" => (false, false),
        "move" => (true, false),
        "copy" => (false, true),
        _ => return Ok(back(Flash::Err("That action is not known."))),
    };
    let dest = if moving || copying {
        match clean_dest(&form.dest) {
            Some(d) => d,
            None => {
                return Ok(back(Flash::Err(
                    "That folder will not work: write it from the website's top folder, \
                     for example wp-content/uploads, without “..”.",
                )))
            }
        }
    } else {
        String::new()
    };
    let sel = parse_selector_public(&form.selector)?;
    let (owner_node, domain) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    if copying {
        return copy_many(
            &state,
            &ctx,
            CopyJob {
                sel,
                owner_node,
                domain,
                selector: form.selector.clone(),
                dir: form.dir.clone(),
                dest,
                paths,
            },
        )
        .await;
    }
    let mut done = 0usize;
    let mut failed: Vec<String> = Vec::new();
    for path in &paths {
        let name = base_name(path).to_string();
        let req = if moving {
            let to = join(&dest, &name);
            if to.trim_matches('/') == path.trim_matches('/') {
                // Already there: nothing to do, and not a failure.
                done += 1;
                continue;
            }
            Request::HostingFileRename {
                sel: sel.clone(),
                from: path.clone(),
                to,
            }
        } else {
            // A folder goes with everything in it; the page asked first.
            Request::HostingFileDelete {
                sel: sel.clone(),
                rel_path: path.clone(),
                recursive: true,
            }
        };
        match crate::dispatcher::dispatch_to_node(&state, owner_node.as_deref(), req).await {
            Ok(RpcResponse::HostingFileDelete) | Ok(RpcResponse::HostingFileRename) => done += 1,
            Ok(RpcResponse::Error(e)) => failed.push(format!("{name}: {}", say(&e))),
            Ok(_) => failed.push(format!(
                "{name}: the server answered with something unexpected"
            )),
            Err(e) => failed.push(format!("{name}: {e}")),
        }
    }
    let verb = if moving { "Moved" } else { "Deleted" };
    let where_to = if moving {
        format!(
            " to {}",
            if dest.is_empty() {
                "the top folder"
            } else {
                dest.as_str()
            }
        )
    } else {
        String::new()
    };
    if failed.is_empty() {
        return Ok(back(Flash::Ok(&format!(
            "{verb} {}{where_to}",
            items(done)
        ))));
    }
    // A long list of reasons does not fit a banner; the first few say enough.
    let shown: Vec<&str> = failed.iter().take(3).map(String::as_str).collect();
    let more = failed.len().saturating_sub(shown.len());
    let mut msg = format!(
        "{verb} {}{where_to}. {} did not go through: {}",
        items(done),
        items(failed.len()),
        shown.join("; ")
    );
    if more > 0 {
        msg.push_str(&format!("; and {more} more"));
    }
    Ok(back(Flash::Err(&msg)))
}

// ─────────── Copy, unpack, permissions, download as one file ───────────

/// What an older worker's refusal of a request it has never heard of reads
/// as, for the banner.
const OLD_NODE: &str = "The server this website is on runs an older version of Hyperion \
                        that cannot do this yet. Update that server, then try again.";

/// An agent's refusal of one of the newer file actions, as a sentence.
fn refusal(e: &RpcError) -> String {
    let text = say(e);
    if text.contains("unknown variant") {
        OLD_NODE.to_string()
    } else {
        text
    }
}

/// A request that never got an answer. A worker from before these actions
/// existed cannot decode them and answers "bad request body"; that is said
/// in plain words instead of as a transport fault.
fn dispatch_failure(e: &crate::dispatcher::DispatchError) -> String {
    match e {
        crate::dispatcher::DispatchError::Remote(inner)
            if inner.to_string().contains("bad request body") =>
        {
            OLD_NODE.to_string()
        }
        crate::dispatcher::DispatchError::Remote(_) => format!(
            "The website's server did not accept the request. If it runs an older version \
             of Hyperion, update it first. ({e})"
        ),
        other => other.to_string(),
    }
}

/// A file name that says "archive": what "Unpack here" is offered for. The
/// agent decides by the same endings.
pub fn is_archive(name: &str) -> bool {
    hyperion_adapters::file_ops::is_archive_name(name)
}

/// The name a copy gets when it stays beside the original:
/// `photo.jpg` → `photo copy.jpg`, then `photo copy 2.jpg`.
fn copy_name(name: &str, taken: &dyn Fn(&str) -> bool) -> String {
    // A leading dot is part of the name (`.htaccess`), not an extension.
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    let mut n = 1usize;
    loop {
        let candidate = if n == 1 {
            format!("{stem} copy{ext}")
        } else {
            format!("{stem} copy {n}{ext}")
        };
        if !taken(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// Copies at most this large, of plain files only, are made while the
/// browser waits. Anything bigger, and every folder, is a background job.
const COPY_INLINE_BYTES: u64 = 64 * 1024 * 1024;
const COPY_INLINE_ITEMS: usize = 20;

struct CopyJob {
    sel: hyperion_rpc::wire::HostingSelector,
    owner_node: Option<String>,
    domain: String,
    selector: String,
    dir: String,
    dest: String,
    paths: Vec<String>,
}

/// One `HostingFileCopy`, as (copied, skipped) or the reason it failed.
async fn copy_one(
    state: &SharedState,
    target: Option<&str>,
    sel: &hyperion_rpc::wire::HostingSelector,
    from: &str,
    to: &str,
) -> Result<(u64, u64), String> {
    match crate::dispatcher::dispatch_to_node(
        state,
        target,
        Request::HostingFileCopy {
            sel: sel.clone(),
            from: from.to_string(),
            to: to.to_string(),
        },
    )
    .await
    {
        Ok(RpcResponse::HostingFileCopy { copied, skipped }) => Ok((copied, skipped)),
        Ok(RpcResponse::Error(e)) => Err(refusal(&e)),
        Ok(_) => Err("the server answered with something unexpected".into()),
        Err(e) => Err(dispatch_failure(&e)),
    }
}

/// The `copy` action of the bulk form: one item or many, into `dest`.
///
/// A copy that stays in the folder it came from gets "copy" added to its
/// name. Anywhere else a taken name is refused by the website's server, not
/// replaced. A few small files are copied right away; folders and anything
/// large run as a background job, so closing the tab does not stop half-way.
async fn copy_many(state: &SharedState, ctx: &AuthCtx, job: CopyJob) -> Result<Response, AppError> {
    let here = job.dir.trim_matches('/').to_string();
    let listing = list_dir(
        state,
        job.owner_node.as_deref(),
        job.sel.clone(),
        here.clone(),
    )
    .await;
    let same_folder = job.dest == here;
    if same_folder {
        if let Some(e) = &listing.error {
            return Ok(redirect_back(&job.selector, &job.dir, Flash::Err(e)));
        }
    }
    // (from, to, shown name)
    let mut plan: Vec<(String, String, String)> = Vec::new();
    for path in &job.paths {
        let name = base_name(path.trim_matches('/')).to_string();
        let to_name = if same_folder {
            copy_name(&name, &|c| {
                listing.entries.iter().any(|e| e.name == c)
                    || plan.iter().any(|(_, to, _)| base_name(to) == c)
            })
        } else {
            name.clone()
        };
        plan.push((path.clone(), join(&job.dest, &to_name), name));
    }
    let where_to = if same_folder {
        " here".to_string()
    } else if job.dest.is_empty() {
        " to the top folder".to_string()
    } else {
        format!(" to {}", job.dest)
    };
    let small = plan.len() <= COPY_INLINE_ITEMS && {
        let sizes: Vec<Option<u64>> = plan
            .iter()
            .map(|(from, _, _)| {
                listing
                    .entries
                    .iter()
                    .find(|e| e.rel_path.trim_matches('/') == from.trim_matches('/'))
                    .filter(|e| e.kind == "file")
                    .map(|e| e.size)
            })
            .collect();
        sizes.iter().all(Option::is_some)
            && sizes.iter().flatten().sum::<u64>() <= COPY_INLINE_BYTES
    };
    if small {
        let mut done = 0usize;
        let mut failed: Vec<String> = Vec::new();
        for (from, to, name) in &plan {
            match copy_one(state, job.owner_node.as_deref(), &job.sel, from, to).await {
                Ok(_) => done += 1,
                Err(why) => failed.push(format!("{name}: {why}")),
            }
        }
        let flash = if failed.is_empty() {
            return Ok(redirect_back(
                &job.selector,
                &job.dir,
                Flash::Ok(&format!("Copied {}{where_to}", items(done))),
            ));
        } else {
            format!(
                "Copied {}{where_to}. {} did not go through: {}",
                items(done),
                items(failed.len()),
                failed
                    .iter()
                    .take(3)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        };
        return Ok(redirect_back(&job.selector, &job.dir, Flash::Err(&flash)));
    }

    let payload = serde_json::json!({
        "dir": here,
        "dest": job.dest,
        "items": plan.len(),
    })
    .to_string();
    let job_state = state.clone();
    let (sel, owner_node) = (job.sel, job.owner_node);
    let job_id = crate::handlers::jobs::spawn_job(
        state.clone(),
        "files_copy",
        Some(&job.domain),
        &payload,
        &ctx.username,
        ctx.session.as_ref().map(|s| s.user_id).unwrap_or(0),
        move |reporter| async move {
            let beat = reporter.heartbeat("Copying…");
            let total = plan.len();
            let mut failed: Vec<String> = Vec::new();
            for (i, (from, to, name)) in plan.iter().enumerate() {
                let pct = (5 + i * 90 / total.max(1)) as i64;
                reporter
                    .step(&format!("Copying {name} ({} of {total})…", i + 1), pct, "")
                    .await;
                match copy_one(&job_state, owner_node.as_deref(), &sel, from, to).await {
                    Ok((copied, skipped)) => {
                        let mut line =
                            format!("{name}: {} copied{where_to}", items(copied as usize));
                        if skipped > 0 {
                            line.push_str(&format!(
                                "; {} left out (special files, or files with a second name)",
                                items(skipped as usize)
                            ));
                        }
                        line.push('\n');
                        reporter.step(&format!("Copied {name}"), pct, &line).await;
                    }
                    Err(why) => {
                        reporter
                            .step(
                                &format!("{name} was not copied"),
                                pct,
                                &format!("{name}: not copied: {why}\n"),
                            )
                            .await;
                        failed.push(format!("{name}: {why}"));
                    }
                }
            }
            beat.abort();
            if failed.is_empty() {
                reporter.step("Done", 100, "").await;
                reporter.finish(true, None).await;
            } else {
                reporter
                    .finish(
                        false,
                        Some(format!(
                            "{} of {total} not copied: {}",
                            failed.len(),
                            failed.join("; ")
                        )),
                    )
                    .await;
            }
        },
    )
    .await?;
    Ok(Redirect::to(&format!("/jobs/{job_id}")).into_response())
}

#[derive(Deserialize)]
pub struct UnpackForm {
    pub selector: String,
    /// The archive, from the web root.
    pub rel_path: String,
    /// Folder to return to.
    #[serde(default)]
    pub dir: String,
    /// "1" → files that are already there are replaced.
    #[serde(default)]
    pub overwrite: String,
}

/// POST /hostings/files/unpack: unpack an archive into the folder it is in.
/// Always a background job: an archive's size says little about how long
/// it takes or how much it holds.
pub async fn post_unpack(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<UnpackForm>,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let name = base_name(form.rel_path.trim_matches('/')).to_string();
    if !is_archive(&name) {
        return Ok(redirect_back(
            &form.selector,
            &form.dir,
            Flash::Err(&format!(
                "{name} is not an archive that can be unpacked here. \
                 It has to end in .zip, .tar.gz, .tgz or .tar."
            )),
        ));
    }
    let sel = parse_selector_public(&form.selector)?;
    let (owner_node, domain) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    let overwrite = form.overwrite == "1";
    let rel_path = form.rel_path.clone();
    let payload = serde_json::json!({
        "rel_path": rel_path,
        "overwrite": overwrite,
    })
    .to_string();
    let job_state = state.clone();
    let job_id = crate::handlers::jobs::spawn_job(
        state.clone(),
        "files_unpack",
        Some(&domain),
        &payload,
        &ctx.username,
        ctx.session.as_ref().map(|s| s.user_id).unwrap_or(0),
        move |reporter| async move {
            reporter
                .step(&format!("Checking and unpacking {name}…"), 10, "")
                .await;
            let beat = reporter.heartbeat("Unpacking…");
            let resp = crate::dispatcher::dispatch_to_node(
                &job_state,
                owner_node.as_deref(),
                Request::HostingFileUnpack {
                    sel,
                    rel_path,
                    overwrite,
                },
            )
            .await;
            beat.abort();
            let why = match resp {
                Ok(RpcResponse::HostingFileUnpack {
                    files,
                    dirs,
                    skipped,
                }) => {
                    let mut line = format!(
                        "Unpacked {} into {} new folder(s).",
                        items(files as usize),
                        dirs
                    );
                    if skipped > 0 {
                        line.push_str(&format!(
                            " {} already there and left as they were.",
                            items(skipped as usize)
                        ));
                    }
                    line.push('\n');
                    reporter.step("Done", 100, &line).await;
                    reporter.finish(true, None).await;
                    return;
                }
                Ok(RpcResponse::Error(e)) => refusal(&e),
                Ok(_) => "the server answered with something unexpected".to_string(),
                Err(e) => dispatch_failure(&e),
            };
            reporter
                .finish(false, Some(format!("{name} was not unpacked: {why}")))
                .await;
        },
    )
    .await?;
    Ok(Redirect::to(&format!("/jobs/{job_id}")).into_response())
}

#[derive(Deserialize)]
pub struct ChmodForm {
    pub selector: String,
    pub rel_path: String,
    /// Folder to return to.
    #[serde(default)]
    pub dir: String,
    /// What the listing said the entry is: `dir` or `file`. Only picks which
    /// of a preset's two modes applies; the website's server looks for itself.
    #[serde(default)]
    pub kind: String,
    /// `standard`, `private`, `shared` or `custom`.
    pub preset: String,
    /// For `custom`: three octal digits.
    #[serde(default)]
    pub mode: String,
    /// "1" → a folder's contents too.
    #[serde(default)]
    pub recursive: String,
}

/// The (file, folder) modes a choice on the permissions form stands for.
///
/// A folder needs "enter" wherever a file has "read", so each preset is a
/// pair. A custom mode typed for a folder is taken as the folder's; files
/// inside get the same without the run bits, which is what the typed number
/// means for a folder and what nobody wants on every file.
fn chmod_modes(preset: &str, custom: &str, is_dir: bool) -> Result<(u32, u32), String> {
    match preset {
        "standard" => Ok((0o644, 0o755)),
        "private" => Ok((0o600, 0o700)),
        "shared" => Ok((0o664, 0o775)),
        "custom" => {
            let t = custom.trim();
            // `0644` is how many people write it; a fourth digit that is not
            // zero asks for setuid, setgid or sticky.
            let digits = match t.len() {
                4 if t.starts_with('0') => &t[1..],
                _ => t,
            };
            if t.len() == 4 && !t.starts_with('0') {
                return Err(
                    "Special permissions (a fourth digit: setuid, setgid, sticky) cannot be \
                     set here. Use three digits, for example 644."
                        .into(),
                );
            }
            if digits.len() != 3 || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return Err(
                    "Write the permissions as three digits from 0 to 7, for example 644 or 750."
                        .into(),
                );
            }
            let m = u32::from_str_radix(digits, 8).map_err(|e| e.to_string())?;
            Ok(if is_dir { (m & !0o111, m) } else { (m, m) })
        }
        _ => Err("Choose who may change this first.".into()),
    }
}

/// POST /hostings/files/chmod: set the permissions of one file or folder.
/// Right away for the entry alone; a background job when a folder's
/// contents are included.
pub async fn post_chmod(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Form(form): Form<ChmodForm>,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let back = |flash: Flash<'_>| redirect_back(&form.selector, &form.dir, flash);
    let is_dir = form.kind == "dir";
    let (file_mode, dir_mode) = match chmod_modes(&form.preset, &form.mode, is_dir) {
        Ok(m) => m,
        Err(why) => return Ok(back(Flash::Err(&why))),
    };
    let recursive = is_dir && form.recursive == "1";
    let name = base_name(form.rel_path.trim_matches('/')).to_string();
    let sel = parse_selector_public(&form.selector)?;
    let (owner_node, domain) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    let req = Request::HostingFileChmod {
        sel,
        rel_path: form.rel_path.clone(),
        mode: file_mode,
        dir_mode: Some(dir_mode),
        recursive,
    };
    if !recursive {
        let set = if is_dir { dir_mode } else { file_mode };
        return Ok(
            match crate::dispatcher::dispatch_to_node(&state, owner_node.as_deref(), req).await {
                Ok(RpcResponse::HostingFileChmod { .. }) => back(Flash::Ok(&format!(
                    "Permissions of {name} are now {set:03o}"
                ))),
                Ok(RpcResponse::Error(e)) => back(Flash::Err(&format!(
                    "Permissions of {name} were not changed: {}",
                    refusal(&e)
                ))),
                Ok(_) => return Err(AppError::Internal("unexpected response".into())),
                Err(e) => back(Flash::Err(&format!(
                    "Permissions of {name} were not changed: {}",
                    dispatch_failure(&e)
                ))),
            },
        );
    }
    let payload = serde_json::json!({
        "rel_path": form.rel_path,
        "files": format!("{file_mode:03o}"),
        "folders": format!("{dir_mode:03o}"),
    })
    .to_string();
    let job_state = state.clone();
    let job_id = crate::handlers::jobs::spawn_job(
        state.clone(),
        "files_chmod",
        Some(&domain),
        &payload,
        &ctx.username,
        ctx.session.as_ref().map(|s| s.user_id).unwrap_or(0),
        move |reporter| async move {
            reporter
                .step(
                    &format!(
                        "Setting {name} and everything inside: folders {dir_mode:03o}, files {file_mode:03o}…"
                    ),
                    10,
                    "",
                )
                .await;
            let beat = reporter.heartbeat("Setting permissions…");
            let resp =
                crate::dispatcher::dispatch_to_node(&job_state, owner_node.as_deref(), req).await;
            beat.abort();
            let why = match resp {
                Ok(RpcResponse::HostingFileChmod { changed, skipped }) => {
                    let mut line = format!("Changed {}.", items(changed as usize));
                    if skipped > 0 {
                        line.push_str(&format!(
                            " {} left alone (links, special files, files with a second name).",
                            items(skipped as usize)
                        ));
                    }
                    line.push('\n');
                    reporter.step("Done", 100, &line).await;
                    reporter.finish(true, None).await;
                    return;
                }
                Ok(RpcResponse::Error(e)) => refusal(&e),
                Ok(_) => "the server answered with something unexpected".to_string(),
                Err(e) => dispatch_failure(&e),
            };
            reporter
                .finish(
                    false,
                    Some(format!("Permissions of {name} were not changed: {why}")),
                )
                .await;
        },
    )
    .await?;
    Ok(Redirect::to(&format!("/jobs/{job_id}")).into_response())
}

#[derive(Deserialize)]
pub struct ZipQuery {
    /// One file or folder, from the web root.
    pub path: String,
    /// Folder to return to if it cannot be packed.
    #[serde(default)]
    pub dir: String,
}

#[derive(Deserialize)]
pub struct ZipForm {
    /// The chosen paths as one JSON array of strings.
    pub paths: String,
    #[serde(default)]
    pub dir: String,
}

/// GET /hostings/<sel>/files/zip?path=…: one folder (or file) as a .zip.
pub async fn get_zip(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    axum::extract::Query(q): axum::extract::Query<ZipQuery>,
) -> Result<Response, AppError> {
    zip_response(&state, &ctx, &selector, vec![q.path], &q.dir).await
}

/// POST /hostings/<sel>/files/zip: the ticked rows as one .zip. A POST only
/// because a long list of paths does not fit a URL; it changes nothing.
pub async fn post_zip(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    Form(form): Form<ZipForm>,
) -> Result<Response, AppError> {
    let paths: Vec<String> = serde_json::from_str::<Vec<String>>(&form.paths).unwrap_or_default();
    zip_response(&state, &ctx, &selector, paths, &form.dir).await
}

/// Pack `paths` on the website's server and hand the .zip to the browser.
/// Reading is enough to download, as for a single file. Packed while the
/// browser waits: a download has to arrive in the request that asked for
/// it, and the size is capped so that wait stays short.
async fn zip_response(
    state: &SharedState,
    ctx: &AuthCtx,
    selector: &str,
    paths: Vec<String>,
    dir: &str,
) -> Result<Response, AppError> {
    let sel = parse_selector_public(selector)?;
    let (detail, owner_node) =
        crate::handlers::hostings::find_hosting_anywhere(state, sel.clone()).await?;
    if let Err(r) = require_hosting_access(
        state,
        ctx,
        detail.id.as_str(),
        false,
        Capability::HostingView,
    )
    .await
    {
        return Ok(r);
    }
    let back = |flash: Flash<'_>| redirect_back(selector, dir, flash);
    let paths: Vec<String> = paths
        .into_iter()
        .map(|p| p.trim_matches('/').to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if paths.is_empty() {
        return Ok(back(Flash::Err("Nothing was selected.")));
    }
    if paths.len() > BULK_MAX {
        return Ok(back(Flash::Err(&format!(
            "That is more than {BULK_MAX} items at once. Select fewer, or download the folder they are in."
        ))));
    }
    let file_name = match paths.as_slice() {
        [one] => format!("{}.zip", base_name(one)),
        _ => format!("{}-files.zip", detail.domain),
    };
    let resp = crate::dispatcher::dispatch_to_node(
        state,
        owner_node.as_deref(),
        Request::HostingFileZip { sel, paths },
    )
    .await;
    match resp {
        Ok(RpcResponse::HostingFileZip { bytes_b64 }) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(bytes_b64.as_bytes())
                .map_err(|e| AppError::Internal(format!("b64: {e}")))?;
            Ok((
                [
                    (header::CONTENT_TYPE, "application/zip".to_string()),
                    (header::CONTENT_DISPOSITION, content_disposition(&file_name)),
                ],
                bytes,
            )
                .into_response())
        }
        Ok(RpcResponse::Error(e)) => Ok(back(Flash::Err(&format!(
            "Not downloaded: {}",
            refusal(&e)
        )))),
        Ok(_) => Err(AppError::Internal("unexpected response".into())),
        Err(e) => Ok(back(Flash::Err(&format!(
            "Not downloaded: {}",
            dispatch_failure(&e)
        )))),
    }
}

/// Upload via multipart — every `file` field is one uploaded file, `dir` is
/// the destination folder (sent first, so it is known before the files).
/// CSRF rides in the `?_csrf=` query string per the multipart pattern.
///
/// Files are written as they arrive, one at a time, and the outcome is one
/// banner: how many landed, and which did not and why.
pub async fn post_upload(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    mut mp: Multipart,
) -> Result<Response, AppError> {
    if let Some(r) = require_write(&ctx) {
        return Ok(r);
    }
    let sel = parse_selector_public(&selector)?;
    // Authorize (manage access to THIS hosting) before reading the body, so
    // an unauthorized cross-tenant upload is rejected early.
    let (owner_node, _) = match authorize_file_write(&state, &ctx, &sel).await {
        Ok(n) => n,
        Err(resp) => return Ok(resp),
    };
    let mut dir = String::new();
    let mut done = 0usize;
    let mut failed: Vec<String> = Vec::new();
    // A multipart error is almost always the body cap. That is the
    // operator's file being too big, not a server fault: say so on the page
    // instead of the "something went wrong on our side" 500.
    let cut_short = |done: usize| {
        format!(
            "The upload was cut short{}: the request was too large or malformed. \
             The limit is {MAX_FILE_LABEL} per file.",
            if done > 0 {
                format!(" after {done} file(s)")
            } else {
                String::new()
            }
        )
    };
    loop {
        let field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => return Ok(redirect_back(&selector, &dir, Flash::Err(&cut_short(done)))),
        };
        match field.name().unwrap_or("") {
            "dir" => {
                dir = match field.text().await {
                    Ok(t) => t,
                    Err(_) => {
                        return Ok(redirect_back(&selector, &dir, Flash::Err(&cut_short(done))))
                    }
                };
            }
            "file" => {
                // Never trust a client's file name: keep the last component.
                // An empty one is the browser's "no file chosen".
                let raw = field.file_name().unwrap_or("").replace('\\', "/");
                let name = base_name(&raw).to_string();
                let bytes = match field.bytes().await {
                    Ok(b) => b,
                    Err(_) => {
                        return Ok(redirect_back(&selector, &dir, Flash::Err(&cut_short(done))))
                    }
                };
                if name.is_empty() {
                    continue;
                }
                if !valid_name(&name) {
                    failed.push(format!("{name}: not a usable file name"));
                    continue;
                }
                if bytes.len() > MAX_FILE_BYTES {
                    failed.push(format!("{name}: larger than {MAX_FILE_LABEL}"));
                    continue;
                }
                let resp = crate::dispatcher::dispatch_to_node(
                    &state,
                    owner_node.as_deref(),
                    Request::HostingFileWrite {
                        sel: sel.clone(),
                        rel_path: join(&dir, &name),
                        bytes_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
                        expect_version: None,
                        create_only: false,
                    },
                )
                .await?;
                match resp {
                    RpcResponse::HostingFileWrite => done += 1,
                    RpcResponse::Error(e) => failed.push(format!("{name}: {}", say(&e))),
                    _ => return Err(AppError::Internal("unexpected response".into())),
                }
            }
            _ => {} // ignore unknown fields
        }
    }
    let uploaded = match done {
        1 => "Uploaded 1 file".to_string(),
        n => format!("Uploaded {n} files"),
    };
    if !failed.is_empty() {
        let lead = if done > 0 {
            format!("{uploaded}, but not: ")
        } else {
            "Not uploaded: ".to_string()
        };
        return Ok(redirect_back(
            &selector,
            &dir,
            Flash::Err(&format!("{lead}{}", failed.join("; "))),
        ));
    }
    if done == 0 {
        return Ok(redirect_back(
            &selector,
            &dir,
            Flash::Err("No file was chosen."),
        ));
    }
    Ok(redirect_back(&selector, &dir, Flash::Ok(&uploaded)))
}

#[derive(Deserialize)]
pub struct DownloadQuery {
    pub path: String,
}

pub async fn get_download(
    State(state): State<SharedState>,
    ctx: AuthCtx,
    Path(selector): Path<String>,
    axum::extract::Query(q): axum::extract::Query<DownloadQuery>,
) -> Result<Response, AppError> {
    let sel = parse_selector_public(&selector)?;
    // Cross-node aware — the file lives on the owner node's disk.
    let (detail, owner_node) =
        crate::handlers::hostings::find_hosting_anywhere(&state, sel.clone()).await?;
    let target = owner_node.as_deref();
    // Read access is enough for download — same as the inline reader.
    if let Err(r) = require_hosting_access(
        &state,
        &ctx,
        detail.id.as_str(),
        false,
        // READ-only browsing/download: gate on view, not the write cap, so a
        // read-only role (Viewer) can still inspect files. The WRITE handlers go
        // through authorize_file_write → HostingFiles.
        Capability::HostingView,
    )
    .await
    {
        return Ok(r);
    }
    let resp = crate::dispatcher::dispatch_to_node(
        &state,
        target,
        Request::HostingFileDownload {
            sel,
            rel_path: q.path.clone(),
        },
    )
    .await?;
    match resp {
        RpcResponse::HostingFileDownload {
            rel_path,
            bytes_b64,
            mime,
        } => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(bytes_b64.as_bytes())
                .map_err(|e| AppError::Internal(format!("b64: {e}")))?;
            // Browser-safe download filename (strip path).
            let fname = std::path::Path::new(&rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("download.bin");
            Ok((
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CONTENT_DISPOSITION, content_disposition(fname)),
                ],
                bytes,
            )
                .into_response())
        }
        RpcResponse::Error(e) => Err(AppError::from(e)),
        _ => Err(AppError::Internal("unexpected response".into())),
    }
}

struct DirListing {
    entries: Vec<HostingFileEntry>,
    error: Option<String>,
}

async fn list_dir(
    state: &SharedState,
    target: Option<&str>,
    sel: hyperion_rpc::wire::HostingSelector,
    rel_path: String,
) -> DirListing {
    match crate::dispatcher::dispatch_to_node(
        state,
        target,
        Request::HostingFileList { sel, rel_path },
    )
    .await
    {
        Ok(RpcResponse::HostingFileList { entries, .. }) => DirListing {
            entries,
            error: None,
        },
        Ok(RpcResponse::Error(e)) => DirListing {
            entries: vec![],
            error: Some(say(&e)),
        },
        Ok(_) => DirListing {
            entries: vec![],
            error: Some("unexpected response".into()),
        },
        Err(e) => DirListing {
            entries: vec![],
            error: Some(format!("rpc: {e}")),
        },
    }
}

fn parent_dir(path: &str) -> String {
    match path.trim_matches('/').rfind('/') {
        Some(i) => path.trim_matches('/')[..i].to_string(),
        None => String::new(),
    }
}

/// `fmt_bytes` from the stats handler is `&i64 -> String`, but file
/// sizes are `u64`. Convert here so the template doesn't need a cast
/// (askama can't parse `as i64`).
pub fn fmt_size_u64(n: &u64) -> String {
    crate::handlers::stats::fmt_bytes(&(*n as i64))
}

/// Build clickable breadcrumb segments. Each tuple is (display, link path).
fn build_breadcrumbs(rel_path: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    out.push(("htdocs".to_string(), String::new()));
    if rel_path.is_empty() {
        return out;
    }
    let mut accum = String::new();
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        if !accum.is_empty() {
            accum.push('/');
        }
        accum.push_str(seg);
        out.push((seg.to_string(), accum.clone()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_dir_handles_typical_cases() {
        assert_eq!(parent_dir(""), "");
        assert_eq!(parent_dir("file.txt"), "");
        assert_eq!(parent_dir("dir/file.txt"), "dir");
        assert_eq!(parent_dir("a/b/c.txt"), "a/b");
        assert_eq!(parent_dir("/a/b/"), "a");
    }

    #[test]
    fn breadcrumbs_split_correctly() {
        assert_eq!(
            build_breadcrumbs(""),
            vec![("htdocs".to_string(), "".to_string())]
        );
        assert_eq!(
            build_breadcrumbs("wp-content/themes"),
            vec![
                ("htdocs".to_string(), "".to_string()),
                ("wp-content".to_string(), "wp-content".to_string()),
                ("themes".to_string(), "wp-content/themes".to_string()),
            ]
        );
    }

    /// A browser sends CRLF for every line break in a textarea. An LF file
    /// must come back LF, a CRLF file CRLF, and neither may grow `\r\r\n`.
    #[test]
    fn a_save_keeps_the_files_line_endings() {
        let from_browser = "<?php\r\necho 1;\r\n";
        assert_eq!(restore_eol(from_browser, false), "<?php\necho 1;\n");
        assert_eq!(restore_eol(from_browser, true), "<?php\r\necho 1;\r\n");
        // A script that posts LF gets the same result.
        assert_eq!(restore_eol("a\nb\n", true), "a\r\nb\r\n");
        assert_eq!(restore_eol("a\nb\n", false), "a\nb\n");
        // A leading blank line is content.
        assert_eq!(restore_eol("\r\nfirst", false), "\nfirst");
    }

    #[test]
    fn download_names_survive_as_a_header() {
        let v = content_disposition("příloha (1).pdf");
        assert!(
            v.contains("filename*=UTF-8''p%C5%99%C3%ADloha%20%281%29.pdf"),
            "{v}"
        );
        assert!(v.contains("filename=\"p__loha (1).pdf\""), "{v}");
        // The point of the exercise: axum can put it on a response.
        axum::http::HeaderValue::from_str(&v).expect("a valid header value");
        // Nothing a name holds may close the quoted string or add a header.
        let hostile = content_disposition("a\"; x=\"b\r\nSet-Cookie: c.txt");
        assert!(!hostile.contains('\r') && !hostile.contains('\n'));
        assert_eq!(hostile.matches('"').count(), 2, "{hostile}");
        axum::http::HeaderValue::from_str(&hostile).expect("still valid");
    }

    #[test]
    fn paths_in_urls_are_encoded_not_html_escaped() {
        let e = enc("a&b #1+50%?.txt");
        for c in ['&', '#', '+', '%', '?', ' '] {
            // `%` and `+` appear only as the encoding's own syntax.
            if c != '%' && c != '+' {
                assert!(!e.contains(c), "{c:?} left bare in {e}");
            }
        }
        let back: String = url::form_urlencoded::parse(format!("p={e}").as_bytes())
            .next()
            .expect("pair")
            .1
            .into_owned();
        assert_eq!(back, "a&b #1+50%?.txt");
        assert_eq!(
            filters::urlq("wp-content/a b").expect("filter"),
            "wp-content%2Fa+b"
        );
    }

    #[test]
    fn names_are_single_components() {
        for ok in ["a.txt", ".htaccess", "příloha.pdf", "a b", "..hidden"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "a\\b", "a\nb", "a\0b"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert_eq!(join("", "a"), "a");
        assert_eq!(join("/x/y/", "a"), "x/y/a");
    }

    #[test]
    fn the_gutter_numbers_every_line() {
        assert_eq!(gutter_for(""), ("1".to_string(), 1));
        assert_eq!(gutter_for("a\nb\n"), ("1\n2".to_string(), 2));
        assert_eq!(gutter_for("a\nb\nc"), ("1\n2\n3".to_string(), 3));
    }

    #[test]
    fn refusals_read_as_sentences() {
        let e = RpcError::Validation {
            message: "other: path already exists".into(),
        };
        assert_eq!(say(&e), "path already exists");
    }

    #[test]
    fn flashes_carry_their_kind() {
        assert_eq!(Flash::Ok("Saved").query(), "ok=Saved");
        assert_eq!(Flash::Err("no & no").query(), "error=no+%26+no");
    }
}

#[cfg(test)]
mod bulk_tests {
    use super::{chmod_modes, clean_dest, copy_name, is_archive, items};

    #[test]
    fn a_destination_is_a_plain_path_from_the_top_folder() {
        assert_eq!(
            clean_dest(" /wp-content/uploads/ ").as_deref(),
            Some("wp-content/uploads")
        );
        assert_eq!(
            clean_dest("").as_deref(),
            Some(""),
            "empty is the top folder"
        );
        assert_eq!(clean_dest("/").as_deref(), Some(""));
    }

    #[test]
    fn a_destination_that_climbs_or_stands_still_is_refused() {
        for bad in ["..", "a/../b", "./a", "a//b", "a\\b", "a/./b"] {
            assert!(clean_dest(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_copy_beside_the_original_gets_a_free_name() {
        let none = |_: &str| false;
        assert_eq!(copy_name("photo.jpg", &none), "photo copy.jpg");
        assert_eq!(copy_name("uploads", &none), "uploads copy");
        assert_eq!(copy_name(".htaccess", &none), ".htaccess copy");
        let taken = |n: &str| n == "photo copy.jpg" || n == "photo copy 2.jpg";
        assert_eq!(copy_name("photo.jpg", &taken), "photo copy 3.jpg");
    }

    #[test]
    fn permission_choices_are_a_pair_and_never_special() {
        assert_eq!(chmod_modes("standard", "", false), Ok((0o644, 0o755)));
        assert_eq!(chmod_modes("private", "", true), Ok((0o600, 0o700)));
        assert_eq!(chmod_modes("shared", "", true), Ok((0o664, 0o775)));
        // Typed for a file: exactly that. For a folder: files inside lose
        // the run bits.
        assert_eq!(chmod_modes("custom", "755", false), Ok((0o755, 0o755)));
        assert_eq!(chmod_modes("custom", " 0750 ", true), Ok((0o640, 0o750)));
        for bad in [
            "4755", "2755", "1777", "75", "7555", "88a", "", "rwx", "-644", "+64",
        ] {
            assert!(chmod_modes("custom", bad, false).is_err(), "{bad:?}");
        }
        assert!(chmod_modes("", "644", false).is_err());
        assert!(chmod_modes("anything", "644", false).is_err());
    }

    #[test]
    fn archives_are_told_by_their_ending() {
        for yes in ["site.zip", "Backup.TAR.GZ", "theme.tgz", "x.tar"] {
            assert!(is_archive(yes), "{yes}");
        }
        for no in ["notes.txt", "data.gz", "zip", "archive.rar", "x.tar.bz2"] {
            assert!(!is_archive(no), "{no}");
        }
    }

    #[test]
    fn one_item_is_not_plural() {
        assert_eq!(items(1), "1 item");
        assert_eq!(items(2), "2 items");
    }
}
