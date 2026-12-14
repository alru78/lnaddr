//! The node's status, for people: what it publishes, and the page that shows
//! it.
//!
//! The node itself opens no port. With a public directory
//! (`LNADDR_NODE_PUBLIC_DIR`) it writes its public key (`node.pubkey`) and
//! its state (`status.json`) there, and `lnaddr-node page` serves a
//! read-only page from those files, from another process (a node platform
//! runs it in its own container). Nothing secret is written: the key is the
//! public one, the backend appears by kind, and no payment is listed.
//!
//! Without its settings the node waits in setup mode instead of exiting:
//! it makes its key, publishes it, and the page walks through what to enter
//! and where. A node platform restarts it once the settings change.

use std::future::IntoFuture;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use axum::extract::State as Extract;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use nostr_sdk::prelude::ToBech32;
use serde::{Deserialize, Serialize};

use crate::gateway::admin::{ago, asset, esc, html, layout};
use crate::node::config::{self, Config, KEY_FILE};
use crate::node::platform::{self, Kind as PlatformKind};

/// The node's public key, as an npub, inside the public directory.
pub const PUBKEY_FILE: &str = "node.pubkey";
/// The node's state, inside the public directory.
pub const STATUS_FILE: &str = "status.json";
/// How often a serving node rewrites its status.
pub const STATUS_EVERY: Duration = Duration::from_secs(10);
/// A serving node whose status is older than this is not ready.
pub const STALE_AFTER_SECS: u64 = 60;
/// Where the page listens unless `LNADDR_NODE_PAGE_LISTEN` says otherwise.
pub const DEFAULT_PAGE_LISTEN: &str = "0.0.0.0:8080";
const QUICKSTART: &str = "https://deadhop.run/docs/lnaddr/quickstart.html";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Waiting for its settings.
    Setup,
    /// Connecting to its relays.
    Starting,
    /// Answering its gateways.
    Serving,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relay {
    pub url: String,
    pub connected: bool,
}

/// What `status.json` holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub version: u32,
    pub state: State,
    pub npub: String,
    pub platform: Option<PlatformKind>,
    pub updated_at: u64,
    /// Setup: why the node waits, as the configuration check said it.
    #[serde(default)]
    pub problem: Option<String>,
    /// Setup: the settings still to enter, by their environment names.
    #[serde(default)]
    pub missing: Vec<String>,
    #[serde(default)]
    pub network: Option<String>,
    /// The backend's kind (LND, Core Lightning, …).
    #[serde(default)]
    pub backend: Option<String>,
    /// The last time the backend failed to make an invoice, as it said.
    #[serde(default)]
    pub backend_error: Option<String>,
    #[serde(default)]
    pub gateways: usize,
    #[serde(default)]
    pub admins: usize,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub relays: Vec<Relay>,
    #[serde(default)]
    pub tor: bool,
    #[serde(default)]
    pub invoices_made: u64,
    #[serde(default)]
    pub invoices_failed: u64,
}

impl Status {
    fn new(state: State, npub: String, platform: Option<PlatformKind>) -> Self {
        Status {
            version: 1,
            state,
            npub,
            platform,
            updated_at: crate::unix_now(),
            problem: None,
            missing: Vec::new(),
            network: None,
            backend: None,
            backend_error: None,
            gateways: 0,
            admins: 0,
            addresses: Vec::new(),
            relays: Vec::new(),
            tor: false,
            invoices_made: 0,
            invoices_failed: 0,
        }
    }

    /// What a configured node reports, before its service runs.
    pub fn configured(state: State, npub: String, cfg: &Config) -> Self {
        Status {
            network: Some(crate::node::service::network_name(cfg.network).into()),
            backend: Some(backend_label(cfg.backend.kind).into()),
            gateways: cfg.gateways.len(),
            admins: cfg.admins.len(),
            addresses: cfg.addresses.keys().cloned().collect(),
            relays: cfg
                .relays
                .iter()
                .map(|url| Relay {
                    url: url.clone(),
                    connected: false,
                })
                .collect(),
            tor: cfg.platform.as_ref().is_some_and(|p| p.use_tor),
            ..Status::new(state, npub, cfg.platform.as_ref().map(|p| p.kind))
        }
    }
}

/// A backend as people call it.
pub fn backend_label(kind: crate::node::backend::Kind) -> &'static str {
    use crate::node::backend::Kind;
    match kind {
        Kind::Lnd => "LND",
        Kind::Cln => "Core Lightning",
        Kind::Phoenixd => "phoenixd",
        Kind::Lnbits => "LNbits",
    }
}

/// Write the public key and the status into `dir`, each atomically.
pub fn publish(dir: &Path, status: &Status) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    write_public(&dir.join(PUBKEY_FILE), &format!("{}\n", status.npub))?;
    let json = serde_json::to_string_pretty(status).expect("a status always serialises");
    write_public(&dir.join(STATUS_FILE), &json)
}

/// Readable by the page's process, which may run as another user.
fn write_public(path: &Path, content: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content)
        .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)))
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The status in `dir`, or `None` when there is none (or it cannot be read).
pub fn read_status(dir: &Path) -> Option<Status> {
    let text = std::fs::read_to_string(dir.join(STATUS_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Setup mode: the configuration was refused (`problem`), but the node has
/// a public directory to say so. Make the key, publish it and what is
/// missing, and wait until `shutdown`.
pub async fn setup_mode(
    problem: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    public: &Path,
    shutdown: crate::Shutdown,
) -> Result<(), String> {
    let dir = config::data_dir_only(config::BUILTIN, lookup);
    crate::files::open_dir(&dir)?;
    let keys = crate::files::load_or_create_keys(&dir.join(KEY_FILE))?;
    let npub = keys.public_key().to_bech32().expect("keys encode");
    let platform = platform::Platform::from_lookup(lookup).ok().flatten().map(|p| p.kind);
    let status = Status {
        problem: Some(problem.to_string()),
        missing: config::missing(config::BUILTIN, lookup)
            .into_iter()
            .map(String::from)
            .collect(),
        ..Status::new(State::Setup, npub.clone(), platform)
    };
    publish(public, &status)?;
    tracing::warn!(%npub, %problem, "waiting for settings (setup mode); the status page says what to enter");
    shutdown.await;
    Ok(())
}

/// Rewrite the status of a serving node every [`STATUS_EVERY`] until the
/// task is aborted.
pub async fn status_loop(running: std::sync::Arc<crate::node::service::Service>, npub: String, dir: PathBuf) {
    loop {
        let status = serving(&running, &npub).await;
        if let Err(e) = publish(&dir, &status) {
            tracing::warn!(error = %e, "could not write the status");
        }
        tokio::time::sleep(STATUS_EVERY).await;
    }
}

/// The status of a running node, as it is now.
pub async fn serving(svc: &crate::node::service::Service, npub: &str) -> Status {
    let relays = deadhop_netengine::netruntime::NetworkHost::relay_states(svc)
        .await
        .into_iter()
        .map(|r| Relay {
            url: r.url,
            connected: r.connected,
        })
        .collect();
    let (addresses, made, failed) = svc.snapshot();
    Status {
        addresses,
        relays,
        backend_error: svc.last_error(),
        invoices_made: made,
        invoices_failed: failed,
        ..Status::configured(State::Serving, npub.to_string(), svc.config())
    }
}

/// Whether the node in `dir` serves now: an exit code for a health check.
pub fn ready(dir: Option<&Path>, now: u64, out: &mut dyn Write) -> ExitCode {
    let Some(dir) = dir else {
        let _ = writeln!(out, "not ready: set LNADDR_NODE_PUBLIC_DIR");
        return ExitCode::FAILURE;
    };
    let (ok, why) = match read_status(dir) {
        None => (false, "no status yet".to_string()),
        Some(s) if s.state == State::Setup => (false, "waiting for its settings (setup mode)".into()),
        Some(s) if s.state == State::Starting => (false, "connecting to its relays".into()),
        Some(s) if now.saturating_sub(s.updated_at) > STALE_AFTER_SECS => (
            false,
            format!("its status is {} s old", now.saturating_sub(s.updated_at)),
        ),
        Some(s) => {
            let up = s.relays.iter().filter(|r| r.connected).count();
            (up > 0, format!("{up} of {} relays connected", s.relays.len()))
        }
    };
    let _ = writeln!(out, "{}: {why}", if ok { "ready" } else { "not ready" });
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// ---- The page ----

struct Page {
    dir: PathBuf,
    /// The platform as the page's own environment says, until the node
    /// has reported one.
    platform: Option<PlatformKind>,
}

/// Serve the status page from `dir` on `listen` until `shutdown`.
pub async fn serve_page(
    dir: PathBuf,
    listen: String,
    platform: Option<PlatformKind>,
    shutdown: crate::Shutdown,
) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("status page on {listen}: {e}"))?;
    tracing::info!(%listen, "status page listening");
    // The shutdown future stays on this task; axum hears of it by channel.
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(listener, router(dir, platform)).with_graceful_shutdown(async move {
        let _ = stopped.await;
    });
    let (served, _) = tokio::join!(server.into_future(), async move {
        shutdown.await;
        stop.send(())
    });
    served.map_err(crate::why)
}

pub fn router(dir: PathBuf, platform: Option<PlatformKind>) -> Router {
    let page = std::sync::Arc::new(Page { dir, platform });
    Router::new()
        .route("/", get(index))
        .route("/assets/{file}", get(asset))
        .fallback(|| async {
            html(
                StatusCode::NOT_FOUND,
                layout(
                    "Not found",
                    None,
                    "<h1>Not found.</h1><p class=\"lead\"><a href=\"/\">Back to the status</a></p>",
                ),
            )
        })
        .with_state(page)
}

async fn index(Extract(p): Extract<std::sync::Arc<Page>>) -> Response {
    let status = read_status(&p.dir);
    let mut r = html(StatusCode::OK, render(status.as_ref(), p.platform, crate::unix_now()));
    // A page that follows the node by itself: no script, a refresh.
    r.headers_mut()
        .insert(axum::http::header::REFRESH, axum::http::HeaderValue::from_static("10"));
    r
}

/// What each setting the setup page names is called on the platforms' forms.
const LABELS: [(&str, &str, &str); 3] = [
    (
        "LNADDR_NODE_GATEWAYS",
        "Gateway keys",
        "the key your gateway prints with <code>lnaddr-gateway pubkey</code>",
    ),
    (
        "LNADDR_NODE_ADDRESSES",
        "Addresses",
        "the names before the @, comma-separated: <code>you</code> for you@yourdomain",
    ),
    (
        "LNADDR_NODE_BACKEND",
        "Lightning node",
        "set by the package, which connects to LND on this machine",
    ),
];

fn setting_rows(missing: &[String], platform: Option<PlatformKind>) -> String {
    LABELS
        .iter()
        .filter(|(name, ..)| platform.is_none() || *name != "LNADDR_NODE_BACKEND" || missing.iter().any(|m| m == name))
        .map(|(name, label, about)| {
            let shown = if platform.is_some() { label } else { name };
            let (dot, state) = if missing.iter().any(|m| m == name) {
                ("dot", "to enter")
            } else {
                ("dot ok", "entered")
            };
            format!("<tr><td><span class=\"{dot}\"></span> {state}</td><td class=\"mono\">{shown}</td><td>{about}</td></tr>")
        })
        .collect()
}

fn key_card(npub: &str, what: &str) -> String {
    format!(
        "<div class=\"card\"><div class=\"lbl\">This node's key</div><p class=\"mono\">{}</p><p class=\"muted\">{what}</p></div>",
        esc(npub)
    )
}

/// The page for `status` (none yet: the node has not started).
pub fn render(status: Option<&Status>, fallback: Option<PlatformKind>, now: u64) -> String {
    let Some(s) = status else {
        return layout(
            "Starting",
            None,
            "<h1>Starting.</h1><p class=\"lead\">The node has not reported yet. This page refreshes by itself.</p>",
        );
    };
    let place = esc(platform::settings_place(s.platform.or(fallback)));
    let body = match s.state {
        State::Setup => {
            let problem = match &s.problem {
                Some(p) if s.missing.is_empty() => {
                    format!("<p class=\"note bad\">The node refused a setting: {}</p>", esc(p))
                }
                Some(p) => format!("<p class=\"note\">The node says: {}</p>", esc(p)),
                None => String::new(),
            };
            format!(
                "<h1>Set up your Lightning address.</h1>\
<p class=\"lead\">lnaddr gives your Lightning node an address like you@yourdomain.com without opening a port here. \
A gateway on a public host answers wallets, and asks this node for each invoice over Nostr relays, end to end encrypted.</p>{problem}\
<h2>1. Run a gateway on a public host</h2><div class=\"card\"><p>Any small server that serves your domain will do: run \
<code>lnaddr-gateway</code> there, behind a reverse proxy. The <a href=\"{QUICKSTART}\">quick start</a> walks through it.</p></div>\
<h2>2. Give the gateway this node's key</h2>{key}\
<h2>3. Enter the gateway's key and your addresses</h2><div class=\"card\"><p>Enter them in {place}. The node starts serving once it has them.</p>\
<table><tbody>{rows}</tbody></table></div>",
                key = key_card(
                    &s.npub,
                    "On the gateway, add it as a node: <code>LNADDR_GATEWAY_NODE</code>, or a <code>[[nodes]]</code> entry in its configuration file."
                ),
                rows = setting_rows(&s.missing, s.platform.or(fallback)),
            )
        }
        State::Starting => format!(
            "<h1>Starting.</h1><p class=\"lead\">Connecting to its relays. This page refreshes by itself.</p>{}",
            key_card(&s.npub, "Your gateway lists this key as its node.")
        ),
        State::Serving => serving_body(s, &place, now),
    };
    layout(
        match s.state {
            State::Setup => "Setup",
            State::Starting => "Starting",
            State::Serving => "Status",
        },
        None,
        &body,
    )
}

fn serving_body(s: &Status, place: &str, now: u64) -> String {
    let up = s.relays.iter().filter(|r| r.connected).count();
    let tile = |label: &str, value: String| {
        format!("<div class=\"tile\"><div class=\"lbl\">{label}</div><div class=\"v\">{value}</div></div>")
    };
    let backend = s.backend.as_deref().unwrap_or("backend");
    let stale = now.saturating_sub(s.updated_at) > STALE_AFTER_SECS;
    let mut notes = String::new();
    if stale {
        notes += &format!(
            "<p class=\"note bad\">The node last reported {}: it may have stopped.</p>",
            ago(Some(now.saturating_sub(s.updated_at)))
        );
    }
    if up == 0 && !stale {
        notes += "<p class=\"note bad\">No relay is connected: your gateway cannot reach this node.</p>";
    }
    if s.addresses.is_empty() {
        notes += &format!("<p class=\"note bad\">No addresses yet: enter them in {place}.</p>");
    }
    if let Some(e) = &s.backend_error {
        notes += &format!(
            "<p class=\"note bad\">{} failed to make an invoice: {}</p>",
            esc(backend),
            esc(e)
        );
    }
    let addresses: String = s
        .addresses
        .iter()
        .map(|a| format!("<tr><td class=\"mono\">{}@</td></tr>", esc(a)))
        .collect();
    let relays: String = s
        .relays
        .iter()
        .map(|r| {
            let (dot, what) = if r.connected {
                ("dot ok", "connected")
            } else {
                ("dot", "not connected")
            };
            format!(
                "<tr><td class=\"mono\">{}</td><td><span class=\"{dot}\"></span> {what}</td></tr>",
                esc(&r.url)
            )
        })
        .collect();
    format!(
        "<h1>Serving.</h1><p class=\"lead\">Wallets reach your addresses through your gateway, and this node answers it over \
Nostr relays. It opens no port.</p>{notes}<div class=\"tiles\">{}{}{}{}</div>\
<h2>Addresses</h2><div class=\"card\"><p class=\"muted\">Each answers as <code>name@</code> your gateway's domain.</p>\
<table><tbody>{addresses}</tbody></table></div>{key}\
<h2>Relays</h2><div class=\"card\"><p class=\"muted\">Relays through Tor: {tor}.</p><table><tbody>{relays}</tbody></table></div>\
<p class=\"muted\">Change these in {place}. Payments and their comments are in your gateway's admin interface \
(<code>lnaddr-gateway node invoices</code>). Updated {updated}.</p>",
        tile("Relays connected", format!("{up} of {}", s.relays.len())),
        tile("Gateways", s.gateways.to_string()),
        tile("Invoices made", s.invoices_made.to_string()),
        tile(
            "Lightning node",
            format!(
                "{} {}",
                esc(backend),
                if s.backend_error.is_some() { "⚠" } else { "✓" }
            )
        ),
        key = key_card(&s.npub, "Your gateway lists this key as its node."),
        tor = if s.tor { "on" } else { "off" },
        updated = ago(Some(now.saturating_sub(s.updated_at))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::backend::Kind;
    use crate::node::service::tests::test_config;

    fn setup(missing: &[&str], problem: &str, platform: Option<PlatformKind>) -> Status {
        Status {
            problem: Some(problem.into()),
            missing: missing.iter().map(|m| m.to_string()).collect(),
            ..Status::new(State::Setup, "npub1node".into(), platform)
        }
    }

    #[test]
    fn the_setup_page_walks_through_what_is_missing_on_each_platform() {
        let s = setup(
            &["LNADDR_NODE_GATEWAYS", "LNADDR_NODE_ADDRESSES"],
            "gateways: set it",
            Some(PlatformKind::Umbrel),
        );
        let page = render(Some(&s), None, s.updated_at);
        assert!(page.contains("Set up your Lightning address"), "{page}");
        assert!(page.contains("npub1node"));
        assert!(page.contains("right-click its icon"), "Umbrel's form is named");
        assert!(page.contains("Gateway keys") && page.contains("to enter"));
        assert!(!page.contains("Lightning node</td>"), "the package sets the backend");
        assert!(page.contains("The node says: gateways: set it"));

        let s = setup(&[], "gateways: \"npub1x\" is not a nostr public key", None);
        let page = render(Some(&s), Some(PlatformKind::Startos), s.updated_at);
        assert!(
            page.contains("Actions, Configure"),
            "the page's own platform until the node reports one"
        );
        assert!(page.contains("The node refused a setting: gateways: &quot;npub1x&quot;"));
        assert!(page.contains("entered"));

        let s = Status {
            problem: None,
            ..setup(&["LNADDR_NODE_BACKEND"], "", None)
        };
        let page = render(Some(&s), None, s.updated_at);
        assert!(page.contains("LNADDR_NODE_GATEWAYS") && page.contains("LNADDR_NODE_BACKEND"));
        assert!(page.contains("LNADDR_NODE_* environment"));
        assert!(!page.contains("note"), "no problem, no note");
    }

    #[test]
    fn the_serving_page_says_what_needs_attention() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config("http://127.0.0.1:1", Kind::Lnd, dir.path());
        let mut s = Status::configured(State::Serving, "npub1node".into(), &cfg);
        s.relays[0].connected = true;
        let page = render(Some(&s), None, s.updated_at);
        assert!(page.contains("Serving.") && page.contains("1 of 1") && page.contains("alice@"));
        assert!(page.contains("LND ✓") && page.contains("Tor: off"));
        assert!(!page.contains("note bad"), "{page}");

        s.relays[0].connected = false;
        s.addresses.clear();
        s.backend_error = Some("connection <refused>".into());
        s.backend = None;
        s.tor = true;
        let page = render(Some(&s), Some(PlatformKind::Umbrel), s.updated_at);
        assert!(page.contains("No relay is connected"));
        assert!(page.contains("No addresses yet: enter them in the app&#39;s settings in umbrelOS"));
        assert!(page.contains("backend failed to make an invoice: connection &lt;refused&gt;"));
        assert!(page.contains("backend ⚠") && page.contains("Tor: on"));

        let page = render(Some(&s), None, s.updated_at + STALE_AFTER_SECS + 120);
        assert!(page.contains("last reported 3m ago: it may have stopped"), "{page}");
        assert!(
            !page.contains("No relay is connected"),
            "a stale status says nothing of relays"
        );
    }

    #[test]
    fn backends_are_named_as_people_name_them() {
        let names: Vec<_> = [Kind::Lnd, Kind::Cln, Kind::Phoenixd, Kind::Lnbits]
            .map(backend_label)
            .into();
        assert_eq!(names, ["LND", "Core Lightning", "phoenixd", "LNbits"]);
    }

    #[test]
    fn starting_and_unknown_states_have_pages() {
        let page = render(None, None, 0);
        assert!(page.contains("has not reported yet"));
        let s = Status::new(State::Starting, "npub1node".into(), None);
        let page = render(Some(&s), None, 0);
        assert!(page.contains("Connecting to its relays") && page.contains("npub1node"));
    }

    #[test]
    fn status_files_are_published_and_ready_reads_them() {
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path().join("public");
        let mut out = Vec::new();
        assert_eq!(ready(None, 0, &mut out), ExitCode::FAILURE);
        assert_eq!(ready(Some(&public), 0, &mut out), ExitCode::FAILURE);
        assert!(read_status(&public).is_none());

        let mut s = Status::new(State::Setup, "npub1node".into(), Some(PlatformKind::Startos));
        publish(&public, &s).unwrap();
        assert_eq!(
            std::fs::read_to_string(public.join(PUBKEY_FILE)).unwrap(),
            "npub1node\n"
        );
        assert_eq!(read_status(&public), Some(s.clone()));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(public.join(STATUS_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644, "the page may run as another user");
        let now = s.updated_at;
        assert_eq!(ready(Some(&public), now, &mut out), ExitCode::FAILURE);

        s.state = State::Starting;
        publish(&public, &s).unwrap();
        assert_eq!(ready(Some(&public), now, &mut out), ExitCode::FAILURE);

        s.state = State::Serving;
        s.relays = vec![Relay {
            url: "wss://relay.example".into(),
            connected: false,
        }];
        publish(&public, &s).unwrap();
        assert_eq!(ready(Some(&public), now, &mut out), ExitCode::FAILURE, "no relay");
        s.relays[0].connected = true;
        publish(&public, &s).unwrap();
        assert_eq!(ready(Some(&public), now, &mut out), ExitCode::SUCCESS);
        assert_eq!(
            ready(Some(&public), now + STALE_AFTER_SECS + 1, &mut out),
            ExitCode::FAILURE
        );
        let text = String::from_utf8(out).unwrap();
        for why in [
            "set LNADDR_NODE_PUBLIC_DIR",
            "no status yet",
            "setup mode",
            "connecting",
            "0 of 1 relays",
            "ready: 1 of 1",
            "s old",
        ] {
            assert!(text.contains(why), "{why}: {text}");
        }

        // A directory that cannot be made, a file that cannot be written.
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(publish(&file.join("sub"), &s).is_err());
        std::fs::create_dir(public.join("status.tmp")).unwrap();
        assert!(publish(&public, &s).is_err());
    }

    #[tokio::test]
    async fn a_status_that_cannot_be_written_is_logged_and_retried() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config("http://127.0.0.1:1", Kind::Lnd, dir.path());
        let svc = std::sync::Arc::new(crate::node::service::Service::new(cfg));
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let ran = tokio::time::timeout(
            Duration::from_millis(300),
            status_loop(svc.clone(), "npub1node".into(), file.join("public")),
        )
        .await;
        assert!(ran.is_err(), "it keeps going");
        let s = serving(&svc, "npub1node").await;
        assert_eq!((s.state, s.addresses.len()), (State::Serving, 2));
    }

    #[tokio::test]
    async fn the_page_is_served_with_its_assets() {
        let dir = tempfile::tempdir().unwrap();
        publish(dir.path(), &Status::new(State::Starting, "npub1node".into(), None)).unwrap();
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let e = serve_page(
            dir.path().into(),
            taken.local_addr().unwrap().to_string(),
            None,
            Box::pin(std::future::pending()),
        )
        .await
        .unwrap_err();
        assert!(e.starts_with("status page on"), "{e}");
        drop(taken);

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let listen = format!("127.0.0.1:{port}");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = serve_page(
            dir.path().into(),
            listen.clone(),
            Some(PlatformKind::Umbrel),
            Box::pin(async move {
                let _ = stopped.await;
            }),
        );
        let visit = async {
            let client = crate::tls::http_client(Duration::from_secs(5));
            let get = |path: &str| client.get(format!("http://{listen}{path}")).send();
            // join! polls the server first, and it binds at once.
            let index = get("/").await.expect("the page is up");
            assert_eq!(index.status(), 200);
            assert_eq!(index.headers()["refresh"], "10");
            assert!(index.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("default-src 'none'"));
            assert!(index.text().await.unwrap().contains("npub1node"));
            assert_eq!(get("/assets/app.css").await.unwrap().status(), 200);
            assert_eq!(get("/nope").await.unwrap().status(), 404);
            stop.send(()).unwrap();
        };
        let (served, ()) = tokio::join!(server, visit);
        served.unwrap();
    }
}
