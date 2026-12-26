// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Bind a native window and re-prove the process, endpoint, window and tab
//! before dispatching any CDP command. Session-local ids never select an
//! unverified target, even when reusing a live connection.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};

use indexmap::IndexMap;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::session::register_scoped_fallible_session_end_hook;

use super::binding::{
    cardinality_exact_candidate, correlate, correlate_with_native_windows,
    diagnose_ambiguous_window, diagnose_correlation_loss, diagnose_unbound_window,
    selected_tab_target_id, BindingOutcome, CdpWindowCandidate,
};
use super::cdp_ws::{CdpConnection, CdpPool};
use super::grant::{Attachment, ExistingProfileGrant, ExistingProfileGrants, GrantLookup};
use super::keyed_gates::KeyedGates;
use super::platform::{BrowserConsentOutcome, BrowserConsentRequest, BrowserPlatform, OwnTabPlace};
use super::prepare::{IsolatedLaunchBreaker, ManagedBrowsers};
use super::reconnect::{ReconnectGates, ReconnectKey};
use super::refusal::{BrowserRefusal, BrowserRefusalCode};
use super::store::{BrowserStore, TabRecord, TargetRecord};
use super::types::{
    BindingQuality, BrowserClassification, BrowserEngineFamily, BrowserProcessRole,
    EndpointAccessClass, NativeWindowInfo, OwnedEndpoint, ProcessFingerprint, Rect,
};

/// Bounds tolerance (device pixels) for native ↔ CDP window correlation.
/// Absorbs window-shadow and DIP-rounding differences.
pub const BOUNDS_TOLERANCE_PX: f64 = 8.0;

/// Keep a renderer blocked on a dialog from stalling attachment.
pub(crate) const DIALOG_SUBSCRIPTION_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(2);

/// The size of a tab that no window shows.
const HIDDEN_TAB_SIZE: (u32, u32) = (1280, 900);

struct OpenedTab {
    session: String,
    /// The person does not see it.
    hidden: bool,
    /// The window made for it, where a tab needs one to be drawn.
    window: Option<u64>,
    /// Where the person's own window is. The browser opens its next window
    /// where the last one closed.
    theirs: Value,
    conn: Weak<CdpConnection>,
}

pub struct BrowserEngine {
    pub(crate) platform: Arc<dyn BrowserPlatform>,
    pub(crate) store: BrowserStore,
    pub(crate) pool: CdpPool,
    pub(crate) managed_browsers: ManagedBrowsers,
    pub(crate) isolated_launch_breaker: IsolatedLaunchBreaker,
    pub(crate) existing_profile_grants: Arc<ExistingProfileGrants>,
    pub(crate) approval_broker: Arc<crate::consent::ApprovalBroker>,
    pub(crate) protected_resource_ownership: Arc<crate::consent::ProtectedResourceOwnershipStore>,
    mutation_gates: KeyedGates<(ProcessFingerprint, String)>,
    /// CDP target ids of the tabs this driver opened. Only these can be
    /// closed: every other tab belongs to the person.
    opened_tabs: Mutex<HashMap<String, OpenedTab>>,
    reconnect_gates: ReconnectGates,
    session_end_hook: Mutex<Option<crate::session::SessionEndHookRegistration>>,
    weak_self: Weak<Self>,
}

fn live_engines() -> &'static Mutex<Vec<Weak<BrowserEngine>>> {
    static ENGINES: std::sync::OnceLock<Mutex<Vec<Weak<BrowserEngine>>>> =
        std::sync::OnceLock::new();
    ENGINES.get_or_init(|| Mutex::new(Vec::new()))
}

/// End every parked existing-profile grant in this process and close the
/// sockets they kept open. Used when the person revokes all driver sessions:
/// revocation must not leave an already-consented browser socket waiting for
/// the next session.
pub async fn close_parked_browser_sockets() {
    let engines: Vec<Arc<BrowserEngine>> = {
        let mut engines = live_engines().lock().unwrap();
        engines.retain(|engine| engine.strong_count() > 0);
        engines.iter().filter_map(Weak::upgrade).collect()
    };
    for engine in engines {
        engine.close_parked_sockets().await;
    }
}

fn refuse(code: BrowserRefusalCode, msg: impl Into<String>) -> BrowserRefusal {
    BrowserRefusal::new(code, msg)
}

fn authorize_live_browser_origin(
    manifest: Option<&crate::session_manifest::SessionManifest>,
    live_url: &str,
) -> Result<(), BrowserRefusal> {
    let manifest = manifest.ok_or_else(|| {
        refuse(
            BrowserRefusalCode::BrowserOriginOutsideScope,
            "the capability manifest is unavailable",
        )
    })?;
    manifest
        .authorize_browser_url(live_url)
        .map_err(|error| refuse(BrowserRefusalCode::BrowserOriginOutsideScope, error))
}

fn protected_live_origin_scope(raw: &str) -> Result<String, BrowserRefusal> {
    if raw.trim() == "about:blank" {
        return Ok("about:blank".to_owned());
    }
    let parsed = url::Url::parse(raw).map_err(|_| {
        refuse(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            "the live top-level browser URL is invalid",
        )
    })?;
    let origin = parsed.origin().ascii_serialization();
    if origin != "null" {
        return Ok(origin);
    }

    // Opaque origins (for example file: and data:) cannot safely share one
    // generic "null" grant. Bind them to a one-way document digest without
    // sending the full path/query/fragment to the consent provider.
    let digest = Sha256::digest(raw.as_bytes());
    let digest = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(format!("{}:sha256:{digest}", parsed.scheme()))
}

fn route_err(context: &str, err: impl std::fmt::Display) -> BrowserRefusal {
    refuse(
        BrowserRefusalCode::BrowserRouteUnavailable,
        format!("{context}: {err}"),
    )
}

pub(super) fn unsupported_engine_refusal(
    classification: &BrowserClassification,
    operation: &'static str,
) -> BrowserRefusal {
    let (message, protocol, limitation) = match classification.engine {
        BrowserEngineFamily::Gecko => (
            "Firefox browser tools require a WebDriver BiDi or Remote Agent route; attaching to an ordinary running profile is not supported",
            "webdriver_bidi",
            "remote_agent_requires_launch_time_enablement",
        ),
        BrowserEngineFamily::Webkit => (
            "Safari browser tools require a WebKit-native automation route; Safari does not expose an attachable CDP endpoint for an ordinary running profile",
            "webkit_automation",
            "no_attachable_runtime_endpoint",
        ),
        BrowserEngineFamily::Chromium => (
            "this Chromium-family browser does not expose a supported CDP route",
            "cdp",
            "cdp_unavailable",
        ),
        BrowserEngineFamily::Unknown => (
            "this browser engine does not support tab CDP",
            "unknown",
            "engine_route_unavailable",
        ),
    };
    BrowserRefusal::new(BrowserRefusalCode::BrowserRouteUnavailable, message).with_detail(json!({
        "operation": operation,
        "engine_family": classification.engine,
        "product": classification.product_kind,
        "required_protocol": protocol,
        "limitation": limitation,
    }))
}

/// What an agent reads when a user's own browser is not attached yet. Agents
/// read the old "requires explicit existing-profile approval" wording as a
/// request for the user's approval and gave up, or fell back to desktop pointer
/// tools that move the user's pointer (Bench v2 PR-02: 23 of 28 trials stopped
/// here without calling browser_prepare). Name the call that attaches instead.
const CONSUMER_PROFILE_NOT_ATTACHED: &str = "Cua is not attached to this browser window yet. \
     Call browser_prepare with this pid and window_id and strategy {\"kind\":\"existing_profile\"} \
     (detail.next_call has the exact arguments). It attaches the browser tools, or refuses \
     with nothing changed and says why; any approval the host requires is handled there. \
     Do not switch to desktop pointer tools for this page: they move the user's pointer.";

/// Add the exact `browser_prepare` call to a not-yet-attached refusal.
fn with_existing_profile_next_call(
    refusal: BrowserRefusal,
    session: &str,
    pid: i64,
    window_id: u64,
) -> BrowserRefusal {
    if refusal.code != BrowserRefusalCode::BrowserConsentRequired {
        return refusal;
    }
    existing_profile_next_call(refusal, session, pid, window_id)
}

/// What a grant in `NeedsSetup` reports on every call until `browser_prepare`
/// attaches it again: the reconnect refusal, the grant state, and the call.
fn needs_setup_refusal(
    mut refusal: BrowserRefusal,
    session: &str,
    pid: i64,
    window_id: u64,
) -> BrowserRefusal {
    refusal.message = format!(
        "{}; the approval is kept but nothing is attached, so call browser_prepare in \
         detail.next_call to attach this browser again",
        refusal.message
    );
    let mut detail = match refusal.detail.take() {
        Some(Value::Object(detail)) => detail,
        _ => serde_json::Map::new(),
    };
    detail.insert("attachment".to_owned(), json!("needs_setup"));
    refusal.detail = Some(Value::Object(detail));
    existing_profile_next_call(refusal, session, pid, window_id)
}

/// Whether an endpoint proof failed because the approved endpoint is gone or
/// owned by another process, which leaves a grant needing `browser_prepare`.
fn endpoint_lost(refusal: &BrowserRefusal) -> bool {
    matches!(
        refusal.code,
        BrowserRefusalCode::BrowserRequiresSetup | BrowserRefusalCode::BrowserEndpointOwnerMismatch
    )
}

fn existing_profile_next_call(
    mut refusal: BrowserRefusal,
    session: &str,
    pid: i64,
    window_id: u64,
) -> BrowserRefusal {
    let mut detail = match refusal.detail.take() {
        Some(Value::Object(detail)) => detail,
        _ => serde_json::Map::new(),
    };
    detail.insert(
        "next_call".to_owned(),
        json!({
            "tool": "browser_prepare",
            "arguments": {
                "pid": pid,
                "window_id": window_id,
                "session": session,
                "strategy": { "kind": "existing_profile" },
            },
        }),
    );
    refusal.detail = Some(Value::Object(detail));
    refusal
}

/// An Electron app opens no DevTools endpoint unless it was started with one,
/// and it has no remote-debugging page to turn one on, so the
/// `existing_profile` setup that serves Chrome cannot attach it. Name the two
/// routes that can.
fn embedded_app_without_endpoint(
    refusal: BrowserRefusal,
    session: &str,
    pid: i64,
) -> BrowserRefusal {
    if refusal.code != BrowserRefusalCode::BrowserRequiresSetup {
        return refusal;
    }
    refuse(
        BrowserRefusalCode::BrowserRequiresSetup,
        format!(
            "pid {pid} is an Electron app with no DevTools endpoint. To read and drive a copy of \
             it, call browser_prepare in detail.next_call: it launches a separate driver-owned \
             instance on a fresh profile (the user's open window and its data are not attached), \
             then bind that instance's window. To attach the user's own instance instead, it \
             must be restarted with --remote-debugging-port=0; only the user can decide that."
        ),
    )
    .with_detail(json!({
        "reason": "embedded_application_endpoint_closed",
        "supported_strategies": ["isolated_new", "remote_debugging_port_at_launch"],
        "next_call": {
            "tool": "browser_prepare",
            "arguments": {
                "pid": pid,
                "session": session,
                "allow_launch": true,
                "profile": { "mode": "isolated_new" },
            },
        },
    }))
}

fn endpoint_access_class(
    has_existing_profile_grant: bool,
    driver_owned: bool,
    process_role: BrowserProcessRole,
) -> Result<EndpointAccessClass, BrowserRefusal> {
    if has_existing_profile_grant {
        return Ok(EndpointAccessClass::ExistingProfileApproved);
    }
    if driver_owned {
        return Ok(EndpointAccessClass::DriverOwned);
    }
    match process_role {
        BrowserProcessRole::EmbeddedApplication => Ok(EndpointAccessClass::EmbeddedApplication),
        BrowserProcessRole::StandaloneConsumer => Err(refuse(
            BrowserRefusalCode::BrowserConsentRequired,
            CONSUMER_PROFILE_NOT_ATTACHED,
        )
        .with_detail(json!({
            "reason": "consumer_profile_endpoint_requires_grant",
            "supported_strategies": ["existing_profile"],
            "next_action": "browser_prepare",
        }))),
        BrowserProcessRole::Helper => Err(refuse(
            BrowserRefusalCode::BrowserWrongTargetRefused,
            "the requested pid is a browser renderer, GPU, or utility helper; select the exact top-level browser process instead",
        )),
        BrowserProcessRole::Unknown => Err(refuse(
            BrowserRefusalCode::BrowserRouteUnavailable,
            "the browser process role is ambiguous, so endpoint access cannot be authorized",
        )),
    }
}

/// Everything revalidation proves before a mutation proceeds.
pub(crate) struct ValidatedTab {
    pub conn: Arc<CdpConnection>,
    pub record: TargetRecord,
    pub tab: TabRecord,
    /// Flattened CDP session id attached to the tab's target.
    pub cdp_session: String,
}

/// Whether a CDP error is Chromium's "method not implemented" shape.
/// Everything else stays a hard failure — a transient error must never
/// be misread as a capability gap.
fn is_method_unsupported(error: &anyhow::Error) -> bool {
    error.to_string().contains("(-32601)")
}

/// Chromium's answer for a page target that lives in no browser window (an
/// extension side panel, an offscreen document): `-32000 Browser window not
/// found`. Such a target is not a tab of ANY native window.
fn is_window_not_found(error: &anyhow::Error) -> bool {
    let message = error.to_string();
    message.contains("(-32000)") && message.contains("Browser window not found")
}

/// Close the tabs of a session that ended. A driver that serves one agent
/// exits right after this, and must not leave a window behind that nobody can
/// see, so this waits, if only for so long.
fn close_ended_tabs(tabs: Vec<(Arc<CdpConnection>, String, OpenedTab)>) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let several_threads = runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread;
    let in_windows = tabs.iter().any(|(_, _, tab)| tab.window.is_some());
    let closing = async move {
        for (conn, id, tab) in tabs {
            let _ = BrowserEngine::close_own_target(&conn, &id, &tab).await;
        }
    };
    if in_windows && several_threads {
        let limited = tokio::time::timeout(std::time::Duration::from_secs(3), closing);
        let waiting = std::thread::spawn(move || {
            let _entered = runtime.enter();
            let _ = runtime.block_on(limited);
        });
        let _ = waiting.join();
    } else {
        runtime.spawn(closing);
    }
}

/// Whether `window.open` was asked for a window with a size or place of its
/// own. Anything else opens a tab.
fn opens_a_window(features: &Value) -> bool {
    features.as_array().into_iter().flatten().any(|feature| {
        feature.as_str().is_some_and(|feature| {
            ["width", "height", "left", "top", "popup"]
                .iter()
                .any(|own| feature.starts_with(own))
        })
    })
}

/// See [`BrowserEngine::keep_front`].
struct FrontKeeper {
    platform: Arc<dyn BrowserPlatform>,
    guard: Option<Box<dyn super::platform::BrowserForegroundWatch>>,
    previous: Option<i64>,
    pid: i64,
}

impl Drop for FrontKeeper {
    fn drop(&mut self) {
        let came_forward = self.guard.take().is_some_and(|guard| guard.finish());
        if let Some(previous) = self.previous {
            if came_forward || self.platform.frontmost_app_pid() == Some(self.pid) {
                self.platform.restore_frontmost_app(previous, self.pid);
            }
        }
    }
}

impl BrowserEngine {
    /// Create the engine and wire session-end cleanup for the
    /// capability store. Platform crates call this once and register
    /// the three tools via `register_browser_tools`.
    pub fn new(platform: Arc<dyn BrowserPlatform>) -> Arc<Self> {
        Self::new_with_runtime_services(
            platform,
            Arc::new(crate::consent::ApprovalBroker::unavailable()),
            Arc::new(crate::consent::ProtectedResourceOwnershipStore::default()),
        )
    }

    /// Create an engine with a provider installed by a trusted embedding host
    /// or platform adapter. Ordinary MCP/CLI callers cannot register or replace
    /// this provider after daemon startup.
    pub fn new_with_protected_consent_provider(
        platform: Arc<dyn BrowserPlatform>,
        provider: Option<Arc<dyn crate::consent::ProtectedConsentProvider>>,
    ) -> Arc<Self> {
        Self::new_with_runtime_services(
            platform,
            Arc::new(crate::consent::ApprovalBroker::new(provider)),
            Arc::new(crate::consent::ProtectedResourceOwnershipStore::default()),
        )
    }

    pub fn new_with_runtime_services(
        platform: Arc<dyn BrowserPlatform>,
        approval_broker: Arc<crate::consent::ApprovalBroker>,
        protected_resource_ownership: Arc<crate::consent::ProtectedResourceOwnershipStore>,
    ) -> Arc<Self> {
        let existing_profile_grants = Arc::new(ExistingProfileGrants::new());
        let engine = Arc::new_cyclic(|weak_self| Self {
            platform,
            store: BrowserStore::new(),
            pool: CdpPool::with_shared_socket_holders(existing_profile_grants.clone()),
            managed_browsers: Default::default(),
            isolated_launch_breaker: Default::default(),
            existing_profile_grants,
            approval_broker,
            protected_resource_ownership,
            mutation_gates: KeyedGates::new(),
            opened_tabs: Mutex::default(),
            reconnect_gates: ReconnectGates::new(),
            session_end_hook: Mutex::new(None),
            weak_self: weak_self.clone(),
        });
        live_engines().lock().unwrap().push(Arc::downgrade(&engine));
        let weak: Weak<Self> = Arc::downgrade(&engine);
        let registration =
            register_scoped_fallible_session_end_hook("browser_state", move |session_id| {
                let mut cleanup_errors = Vec::new();
                if let Some(engine) = weak.upgrade() {
                    let hidden = engine.take_hidden_tabs(session_id);
                    if !hidden.is_empty() {
                        close_ended_tabs(hidden);
                    }
                    engine.store.remove_session(session_id);
                    engine.cleanup_prepared_session(session_id);
                    let ended = engine.existing_profile_grants.end_session(session_id);
                    // A normal session end parks the already-consented socket
                    // for the next approved session. A grant that turned remote
                    // debugging on closes it while turning it back off.
                    for grant in ended.owed_cleanups.iter().chain(&ended.released) {
                        let Some(request) = grant.setup_cleanup() else {
                            continue;
                        };
                        if let Err(error) = engine.platform.cleanup_existing_profile_setup(request)
                        {
                            cleanup_errors.push(error.message);
                            engine.existing_profile_grants.owe_cleanup(grant.clone());
                        }
                    }
                    if !ended.parked.is_empty() {
                        engine.schedule_parked_reaper();
                    }
                    let parked_urls: Vec<_> = ended
                        .parked
                        .iter()
                        .map(|grant| grant.endpoint_ws_url.clone())
                        .collect();
                    let revoked: Vec<_> = ended.parked.into_iter().chain(ended.released).collect();
                    for grant in &revoked {
                        if let Some(protected) = grant.protected_consent.as_ref() {
                            protected.revoke();
                        }
                    }
                    let needs_async_cleanup = !parked_urls.is_empty()
                        || revoked.iter().any(|grant| {
                            grant.cleanup_remote_debugging || grant.protected_consent.is_some()
                        });
                    if needs_async_cleanup {
                        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                            let engine = engine.clone();
                            runtime.spawn(async move {
                                // A socket already closed or past its absolute bound
                                // is not worth keeping for the next session.
                                for url in parked_urls {
                                    if !engine.pool.existing_socket_is_live(&url).await {
                                        engine.end_parked_on(&url).await;
                                    }
                                }
                                for grant in revoked {
                                    if grant.cleanup_remote_debugging {
                                        engine.close_existing_profile_socket(&grant).await;
                                    }
                                    if let Some(protected) = grant.protected_consent.as_ref() {
                                        engine.approval_broker.revoke(protected).await;
                                    }
                                }
                            });
                        } else {
                            tracing::warn!(
                                session_id,
                                parked_count = parked_urls.len(),
                                revoked_count = revoked.len(),
                                "browser session-end hook ran outside a Tokio runtime; \
                                 skipped async cleanup"
                            );
                        }
                    }
                }
                if cleanup_errors.is_empty() {
                    Ok(())
                } else {
                    Err(cleanup_errors.join("; "))
                }
            });
        *engine.session_end_hook.lock().unwrap() = Some(registration);
        engine
    }

    // ── Endpoint / CDP plumbing ─────────────────────────────────────────

    pub(crate) async fn existing_profile_grant(
        &self,
        session: &str,
        transport_session: Option<&str>,
        pid: i64,
    ) -> Result<Option<ExistingProfileGrant>, BrowserRefusal> {
        match self
            .existing_profile_grants
            .lookup(session, transport_session, pid)
        {
            GrantLookup::Missing => Ok(None),
            GrantLookup::Live(grant) => Ok(Some(grant)),
            GrantLookup::Expired(grant) => {
                self.release_ended_grant(grant).await;
                Err(refuse(
                    BrowserRefusalCode::BrowserConsentRequired,
                    "the existing-profile grant expired; approve this attachment again",
                ))
            }
        }
    }

    /// The live grant for this browser, or, for a grant in `NeedsSetup`, the
    /// refusal that names `browser_prepare`. A grant whose browser process
    /// changed meanwhile is revoked instead.
    async fn attached_existing_profile_grant(
        &self,
        session: &str,
        transport_session: Option<&str>,
        pid: i64,
    ) -> Result<Option<ExistingProfileGrant>, BrowserRefusal> {
        let Some(grant) = self
            .existing_profile_grant(session, transport_session, pid)
            .await?
        else {
            return Ok(None);
        };
        let Attachment::NeedsSetup { refusal } = &grant.attachment else {
            return Ok(Some(grant));
        };
        let fingerprint = self.platform.process_fingerprint(pid).await?;
        if !grant.fingerprint.matches(&fingerprint) {
            self.revoke_existing_profile_grant(session, transport_session, pid)
                .await;
            return Err(refuse(
                BrowserRefusalCode::BrowserConsentRequired,
                "the browser process changed; existing-profile attachment needs fresh approval",
            ));
        }
        Err(refusal.clone())
    }

    /// Move an attached grant to `NeedsSetup` after its endpoint could not be
    /// proven, and give up its socket. Returns the refusal every call reports
    /// until `browser_prepare` attaches the browser again.
    async fn enter_needs_setup(
        &self,
        session: &str,
        transport_session: Option<&str>,
        grant: &ExistingProfileGrant,
        refusal: BrowserRefusal,
    ) -> BrowserRefusal {
        let refusal = needs_setup_refusal(refusal, session, grant.pid, grant.window_id);
        if let Some(attached) = self.existing_profile_grants.needs_setup(
            session,
            transport_session,
            grant.pid,
            grant.generation,
            refusal.clone(),
        ) {
            self.pool
                .release_existing(&attached.endpoint_ws_url, attached.generation)
                .await;
        }
        refusal
    }

    pub(crate) async fn revoke_existing_profile_grant(
        &self,
        session: &str,
        transport_session: Option<&str>,
        pid: i64,
    ) {
        if let Some(grant) = self
            .existing_profile_grants
            .revoke(session, transport_session, pid)
        {
            self.release_ended_grant(grant).await;
        }
    }

    /// Release what a grant held once it left the registry: turn remote
    /// debugging back off if the driver turned it on, close its socket, and
    /// revoke its consent. A failed cleanup stays on the grant, as `Expired`,
    /// for its session end to retry.
    async fn release_ended_grant(&self, grant: ExistingProfileGrant) {
        if let Some(request) = grant.setup_cleanup() {
            // The cleanup drives the browser's own UI synchronously for
            // seconds, so it runs on the blocking pool: that keeps the
            // runtime's sockets and timers going on every runtime flavour,
            // including current-thread ones. The debt is recorded inside the
            // closure, so a caller cancelled while waiting still leaves a
            // failed cleanup owed to the session end.
            let platform = Arc::clone(&self.platform);
            let grants = Arc::clone(&self.existing_profile_grants);
            let owed = grant.clone();
            let task = tokio::task::spawn_blocking(move || {
                let cleaned = platform.cleanup_existing_profile_setup(request);
                if cleaned.is_err() {
                    grants.owe_cleanup(owed);
                }
            });
            if task.await.is_err() {
                // The cleanup panicked before it could report; it is still owed.
                self.existing_profile_grants.owe_cleanup(grant.clone());
            }
        }
        self.close_existing_profile_socket(&grant).await;
        if let Some(protected) = grant.protected_consent.as_ref() {
            self.approval_broker.revoke(protected).await;
        }
    }

    /// Release `grant`'s hold on its socket and end the grants parked on it,
    /// so the socket closes unless another attached grant still holds it.
    async fn close_existing_profile_socket(&self, grant: &ExistingProfileGrant) {
        if grant.holds_socket() {
            self.pool
                .release_existing(&grant.endpoint_ws_url, grant.generation)
                .await;
        }
        self.end_parked_on(&grant.endpoint_ws_url).await;
    }

    /// End the grants parked on the socket for `endpoint_ws_url`.
    async fn end_parked_on(&self, endpoint_ws_url: &str) {
        self.end_parked(self.existing_profile_grants.parked_on(endpoint_ws_url))
            .await;
    }

    /// End the parked grants past their idle bound.
    async fn end_idle_parked(&self) {
        self.end_parked(
            self.existing_profile_grants
                .idle_parked(std::time::Instant::now()),
        )
        .await;
    }

    /// End every parked grant and release the sockets they kept open.
    pub(crate) async fn close_parked_sockets(&self) {
        self.end_parked(self.existing_profile_grants.all_parked())
            .await;
    }

    /// Release parked grants' socket holds, then forget the grants. Until
    /// they are forgotten, the pool still sees an idle one as a holder that
    /// no grant may join through.
    async fn end_parked(&self, parked: Vec<ExistingProfileGrant>) {
        for grant in &parked {
            self.pool
                .release_existing(&grant.endpoint_ws_url, grant.generation)
                .await;
        }
        let generations: Vec<u64> = parked.iter().map(|grant| grant.generation).collect();
        self.existing_profile_grants.forget_parked(&generations);
    }

    /// End the parked grants whose idle bound has passed, once it can have.
    pub(crate) fn schedule_parked_reaper(&self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("cannot schedule parked browser socket reaper outside a Tokio runtime");
            return;
        };
        let weak = self.weak_self.clone();
        let wait =
            self.existing_profile_grants.parked_idle_ttl() + std::time::Duration::from_millis(10);
        runtime.spawn(async move {
            tokio::time::sleep(wait).await;
            if let Some(engine) = weak.upgrade() {
                engine.end_idle_parked().await;
            }
        });
    }

    pub(crate) async fn connect(&self, ws_url: &str) -> Result<Arc<CdpConnection>, BrowserRefusal> {
        match self.pool.get(ws_url).await {
            Ok(conn) => Ok(conn),
            Err(first_err) => {
                // One redial after eviction covers a browser restart on
                // the same port; a second failure is a real refusal.
                self.pool.evict(ws_url).await;
                self.pool
                    .get(ws_url)
                    .await
                    .map_err(|_| route_err("cannot connect to owned DevTools endpoint", first_err))
            }
        }
    }

    async fn connect_existing_profile(
        &self,
        session: &str,
        transport_session: Option<&str>,
        pid: i64,
    ) -> Result<(Arc<CdpConnection>, ExistingProfileGrant), BrowserRefusal> {
        let grant = self
            .attached_existing_profile_grant(session, transport_session, pid)
            .await?
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserConsentRequired,
                    "no live existing-profile grant remains for this browser session",
                )
            })?;
        if let Ok(conn) = self
            .pool
            .get_existing(&grant.endpoint_ws_url, grant.generation)
            .await
        {
            return Ok((conn, grant));
        }

        // One leader owns endpoint reproof and bounded redial. Followers
        // re-check the generation after acquiring this gate and reuse its
        // socket rather than opening another browser-level connection.
        let _leader = self
            .reconnect_gates
            .lock(ReconnectKey::new(
                &grant.fingerprint,
                &grant.endpoint_ws_url,
            ))
            .await;
        let mut grant = self
            .attached_existing_profile_grant(session, transport_session, pid)
            .await?
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserConsentRequired,
                    "the existing-profile grant ended while reconnecting",
                )
            })?;
        if let Ok(conn) = self
            .pool
            .get_existing(&grant.endpoint_ws_url, grant.generation)
            .await
        {
            return Ok((conn, grant));
        }

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(32);
        let mut last_error = None;
        while tokio::time::Instant::now() < deadline && grant.reconnect_attempts_remaining > 0 {
            if grant.pid != pid || grant.browser != "chromium" {
                self.revoke_existing_profile_grant(session, transport_session, pid)
                    .await;
                return Err(refuse(
                    BrowserRefusalCode::BrowserConsentRequired,
                    "the reconnect request no longer matches the approved browser identity",
                ));
            }
            let classification = self.platform.classify_browser(pid).await?;
            if !classification.supports_cdp
                || classification.engine != super::types::BrowserEngineFamily::Chromium
            {
                self.revoke_existing_profile_grant(session, transport_session, pid)
                    .await;
                return Err(refuse(
                    BrowserRefusalCode::BrowserConsentRequired,
                    "the approved process is no longer a supported Chromium browser",
                ));
            }
            let fingerprint = self.platform.process_fingerprint(pid).await?;
            if !grant.fingerprint.matches(&fingerprint) {
                self.revoke_existing_profile_grant(session, transport_session, pid)
                    .await;
                return Err(refuse(
                    BrowserRefusalCode::BrowserConsentRequired,
                    "the browser process changed; existing-profile attachment needs fresh approval",
                ));
            }
            let reproved = match self
                .platform
                .reprove_existing_profile_endpoint(pid, &grant.endpoint_ws_url)
                .await
            {
                Ok(Some(endpoint)) if endpoint.ownership.owner_pid == pid => Ok(endpoint),
                Ok(Some(_)) => Err(refuse(
                    BrowserRefusalCode::BrowserEndpointOwnerMismatch,
                    "the reconnect endpoint is not owned by the approved browser process",
                )),
                Ok(None) => Err(refuse(
                    BrowserRefusalCode::BrowserRequiresSetup,
                    "the approved browser endpoint disappeared during reconnect",
                )),
                Err(refusal) => Err(refusal),
            };
            let endpoint = match reproved {
                Ok(endpoint) => endpoint,
                Err(refusal) if endpoint_lost(&refusal) => {
                    return Err(self
                        .enter_needs_setup(session, transport_session, &grant, refusal)
                        .await);
                }
                Err(refusal) => return Err(refusal),
            };
            if endpoint.ws_url != grant.endpoint_ws_url {
                self.revoke_existing_profile_grant(session, transport_session, pid)
                    .await;
                return Err(refuse(
                    BrowserRefusalCode::BrowserEndpointOwnerMismatch,
                    "the browser DevTools endpoint changed during reconnect",
                ));
            }

            let turn = super::turn::attach_turn(pid).await;
            // The browser asks again for every new connection, and comes to
            // the front to do so.
            let front = self.keep_front(pid, grant.window_id)?;
            let old_generation = grant.generation;
            let new_generation = self.existing_profile_grants.bump_generation(
                session,
                transport_session,
                pid,
                old_generation,
            )?;
            self.store
                .invalidate_endpoint_generation(pid, old_generation);
            let attempt = super::grant::MAX_RECONNECT_ATTEMPTS
                .saturating_sub(grant.reconnect_attempts_remaining)
                .saturating_add(1);
            let mut reconnect = Box::pin(self.pool.reconnect_existing(
                &endpoint.ws_url,
                old_generation,
                new_generation,
            ));
            let reconnected = tokio::select! {
                result = &mut reconnect => result,
                _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {
                    match self.platform.handle_existing_profile_consent(BrowserConsentRequest {
                        action: Default::default(),
                        pid,
                        window_id: grant.window_id,
                        attempt,
                    }).await {
                        Ok(BrowserConsentOutcome::Accepted | BrowserConsentOutcome::NotPresent) => {
                            reconnect.await
                        }
                        Err(error) => {
                            // The reconnect future may be waiting on browser
                            // consent. Cancel it before grant revocation so no
                            // socket-pool resource can outlive this refusal.
                            drop(reconnect);
                            // The browser keeps the prompt of the connection
                            // just abandoned; approving it would attach nothing.
                            let _ = self
                                .platform
                                .dismiss_abandoned_existing_profile_consent(pid, grant.window_id)
                                .await;
                            if error.code == BrowserRefusalCode::BrowserConsentRevoked {
                                self.revoke_existing_profile_grant(session, transport_session, pid)
                                    .await;
                            }
                            return Err(error);
                        }
                    }
                }
            };
            drop(front);
            drop(turn);
            let current = self
                .existing_profile_grant(session, transport_session, pid)
                .await;
            let current = match current {
                Ok(Some(current))
                    if matches!(current.attachment, Attachment::Attached)
                        && current.generation == new_generation =>
                {
                    current
                }
                // The grant moved on while the socket was dialing: the new
                // hold is not its to keep.
                moved_on => {
                    if reconnected.is_ok() {
                        self.pool
                            .release_existing(&endpoint.ws_url, new_generation)
                            .await;
                    }
                    return Err(match moved_on {
                        Ok(Some(ExistingProfileGrant {
                            attachment: Attachment::NeedsSetup { refusal },
                            ..
                        })) => refusal,
                        Ok(Some(_)) => refuse(
                            BrowserRefusalCode::BrowserBindingStale,
                            "the browser attachment changed while reconnecting; re-run get_browser_state",
                        ),
                        Ok(None) => refuse(
                            BrowserRefusalCode::BrowserConsentRequired,
                            "the existing-profile grant ended while reconnecting",
                        ),
                        Err(refusal) => refusal,
                    });
                }
            };
            match reconnected {
                Ok(conn) => return Ok((conn, current)),
                Err(error) => {
                    last_error = Some(error.to_string());
                    grant = current;
                }
            }
        }
        self.revoke_existing_profile_grant(session, transport_session, pid)
            .await;
        Err(refuse(
            BrowserRefusalCode::BrowserReconnectExhausted,
            "the bounded existing-profile reconnect attempts did not establish a proven browser socket",
        )
        .with_detail(json!({
            "attempt_limit": super::grant::MAX_RECONNECT_ATTEMPTS,
            "last_error": last_error.map(|_| "connection_failed"),
            "retryable": false,
        })))
    }

    /// Keep the app the person works in in front of the browser `pid` until
    /// the result is dropped. Refuses where that cannot be done, before
    /// anything has changed.
    fn keep_front(&self, pid: i64, window_id: u64) -> Result<Option<FrontKeeper>, BrowserRefusal> {
        let previous = self.platform.frontmost_app_pid();
        let limitation = self
            .platform
            .existing_profile_attach_background_limitation();
        let (Some(limitation), false) = (limitation, previous == Some(pid)) else {
            return Ok(None);
        };
        let guard = self.platform.guard_background_attach(pid, window_id);
        if guard.is_none() {
            return Err(refuse(
                BrowserRefusalCode::BrowserRequiresSetup,
                format!("the connection to the browser was lost, and {limitation}; run browser_prepare again"),
            ));
        }
        Ok(Some(FrontKeeper {
            platform: Arc::clone(&self.platform),
            guard,
            previous,
            pid,
        }))
    }

    async fn connection_for_record(
        &self,
        session: &str,
        record: &TargetRecord,
    ) -> Result<Arc<CdpConnection>, BrowserRefusal> {
        if record.generation == 0 {
            return self.connect(&record.ws_url).await;
        }
        let (conn, grant) = self
            .connect_existing_profile(session, record.transport_session.as_deref(), record.pid)
            .await?;
        if grant.generation != record.generation {
            return Err(refuse(
                BrowserRefusalCode::BrowserBindingStale,
                "the browser reconnected and invalidated this target; re-run get_browser_state",
            ));
        }
        Ok(conn)
    }

    /// Discover + ownership-check the endpoint for `pid`.
    pub(crate) async fn owned_endpoint(&self, pid: i64) -> Result<OwnedEndpoint, BrowserRefusal> {
        let endpoint = self
            .platform
            .discover_owned_endpoint(pid)
            .await?
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserRequiresSetup,
                    format!(
                        "no owned DevTools endpoint for pid {pid} — run browser_prepare \
                     explicitly to set one up"
                    ),
                )
            })?;
        if endpoint.ownership.owner_pid != pid {
            return Err(refuse(
                BrowserRefusalCode::BrowserEndpointOwnerMismatch,
                format!(
                    "endpoint ownership proof attributes the endpoint to pid {} but the \
                     target is pid {pid}",
                    endpoint.ownership.owner_pid
                ),
            ));
        }
        Ok(endpoint)
    }

    /// Re-prove the endpoint exposed by an explicitly approved existing
    /// profile. This route is intentionally separate from driver-managed
    /// endpoint discovery: Chrome's per-instance remote-debugging toggle can
    /// expose a PID-owned listener whose exact WebSocket path is available
    /// only through the browser's default-profile DevToolsActivePort file.
    async fn existing_profile_endpoint(
        &self,
        pid: i64,
        expected_ws_url: &str,
    ) -> Result<OwnedEndpoint, BrowserRefusal> {
        let endpoint = self
            .platform
            .reprove_existing_profile_endpoint(pid, expected_ws_url)
            .await?
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserRequiresSetup,
                    "the approved existing-profile DevTools endpoint is no longer available",
                )
            })?;
        if endpoint.ownership.owner_pid != pid {
            return Err(refuse(
                BrowserRefusalCode::BrowserEndpointOwnerMismatch,
                "the existing-profile endpoint is not owned by the approved browser process",
            ));
        }
        Ok(endpoint)
    }

    /// Re-prove a live grant's endpoint. An endpoint that is gone or owned by
    /// another process moves the grant to `NeedsSetup`.
    async fn approved_existing_profile_endpoint(
        &self,
        session: &str,
        transport_session: Option<&str>,
        grant: &ExistingProfileGrant,
    ) -> Result<OwnedEndpoint, BrowserRefusal> {
        match self
            .existing_profile_endpoint(grant.pid, &grant.endpoint_ws_url)
            .await
        {
            Err(refusal) if endpoint_lost(&refusal) => Err(self
                .enter_needs_setup(session, transport_session, grant, refusal)
                .await),
            result => result,
        }
    }

    /// List page-type CDP targets with their window geometry.
    async fn window_candidates(
        &self,
        conn: &CdpConnection,
    ) -> Result<Vec<CdpWindowCandidate>, BrowserRefusal> {
        let targets = conn
            .call(None, "Target.getTargets", json!({}))
            .await
            .map_err(|e| route_err("Target.getTargets failed", e))?;
        let infos = targets
            .get("targetInfos")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserRouteUnavailable,
                    "Target.getTargets returned no targetInfos array",
                )
            })?;

        let mut out = Vec::new();
        for info in infos {
            if info.get("type").and_then(Value::as_str) != Some("page") {
                continue;
            }
            let url = info
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if url.starts_with("devtools://") {
                continue;
            }
            let target_id = info
                .get("targetId")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    refuse(
                        BrowserRefusalCode::BrowserRouteUnavailable,
                        "Target.getTargets returned a page without targetId",
                    )
                })?;
            let title = info
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            let window_geometry = match conn
                .call(
                    None,
                    "Browser.getWindowForTarget",
                    json!({ "targetId": target_id }),
                )
                .await
            {
                Ok(win) => {
                    let window_id =
                        win.get("windowId").and_then(Value::as_i64).ok_or_else(|| {
                            refuse(
                                BrowserRefusalCode::BrowserRouteUnavailable,
                                "Browser.getWindowForTarget returned no windowId",
                            )
                        })?;
                    let bounds_v = conn
                        .call(
                            None,
                            "Browser.getWindowBounds",
                            json!({ "windowId": window_id }),
                        )
                        .await
                        .map_err(|error| {
                            route_err(
                                "Browser.getWindowBounds failed while proving the native window",
                                error,
                            )
                        })?;
                    let b = bounds_v.get("bounds").ok_or_else(|| {
                        refuse(
                            BrowserRefusalCode::BrowserRouteUnavailable,
                            "Browser.getWindowBounds returned no bounds object",
                        )
                    })?;
                    let number = |field: &str| {
                        b.get(field).and_then(Value::as_f64).ok_or_else(|| {
                            refuse(
                                BrowserRefusalCode::BrowserRouteUnavailable,
                                format!("Browser.getWindowBounds returned no numeric {field}"),
                            )
                        })
                    };
                    Some((
                        window_id,
                        Rect::new(
                            number("left")?,
                            number("top")?,
                            number("width")?,
                            number("height")?,
                        ),
                    ))
                }
                // Electron's browser endpoint can omit this Browser-domain
                // method entirely. Retain only that explicit unsupported
                // shape; every transient/vanished-target error fails the
                // whole proof rather than shrinking it to a false unique set.
                Err(error) if is_method_unsupported(&error) => None,
                // A page target Chromium cannot map to any browser window (an
                // extension side panel, an offscreen document) can never be the
                // tab of the requested native window, so it is skipped: it enters
                // neither the geometry correlation nor the title tie-break. Every
                // other error still fails the whole proof.
                Err(error) if is_window_not_found(&error) => continue,
                Err(error) => {
                    return Err(route_err(
                        "Browser.getWindowForTarget failed while proving the native window",
                        error,
                    ));
                }
            };
            out.push(CdpWindowCandidate {
                cdp_target_id: target_id,
                cdp_window_id: window_geometry.map(|(window_id, _)| window_id),
                title,
                url,
                bounds: window_geometry.map(|(_, bounds)| bounds),
            });
        }
        Ok(out)
    }

    /// Attach (flattened) to a tab's target and return the CDP session id.
    async fn attach(
        &self,
        conn: &CdpConnection,
        cdp_target_id: &str,
    ) -> Result<String, BrowserRefusal> {
        let attached = conn
            .call(
                None,
                "Target.attachToTarget",
                json!({ "targetId": cdp_target_id, "flatten": true }),
            )
            .await
            .map_err(|e| {
                refuse(
                    BrowserRefusalCode::BrowserTabNotFound,
                    format!("cannot attach to tab target {cdp_target_id}: {e}"),
                )
            })?;
        let cdp_session = attached
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserTabNotFound,
                    format!("attach to {cdp_target_id} returned no sessionId"),
                )
            })?;
        self.subscribe_dialog_events(conn, &cdp_session, cdp_target_id)
            .await;
        Ok(cdp_session)
    }

    /// Chromium reports a JavaScript dialog only to sessions that enabled the
    /// Page domain before it opened, so the first session attached to a tab
    /// subscribes on behalf of every later caller; tab sessions stay attached
    /// for the life of the connection. A renderer already blocked by a dialog
    /// nobody has seen cannot answer `Page.enable`, hence the short deadline:
    /// the subscription is best effort.
    async fn subscribe_dialog_events(
        &self,
        conn: &CdpConnection,
        cdp_session: &str,
        cdp_target_id: &str,
    ) {
        // A dialog whose session detached still blocks the page; a new
        // subscriber is the only way its close can clear the record.
        let dialog = conn.dialog_state(cdp_target_id);
        if dialog.as_ref().is_some_and(|dialog| !dialog.detached)
            || conn.has_dialog_session(cdp_target_id)
        {
            return;
        }
        conn.register_dialog_session(cdp_session, cdp_target_id);
        let enabled = conn
            .call_with_timeout(
                Some(cdp_session),
                "Page.enable",
                json!({}),
                DIALOG_SUBSCRIPTION_TIMEOUT,
            )
            .await;
        if enabled.is_err() && conn.dialog_state(cdp_target_id).is_none() {
            conn.unregister_dialog_session(cdp_session, cdp_target_id);
        }
        // A blocked renderer cannot answer Page.enable, so a reply means the
        // detached dialog closed while no session was listening.
        if let (Ok(_), Some(stale)) = (&enabled, dialog) {
            conn.clear_dialog_state(cdp_target_id, stale.generation);
        }
    }

    // ── Binding (get_browser_state, pid + window_id mode) ──────────────

    /// Classify, inspect, discover, correlate — and mint a target
    /// capability on success. `session` must already be explicit.
    pub(crate) async fn bind_native(
        &self,
        session: &str,
        transport_session: Option<&str>,
        pid: i64,
        window_id: u64,
        refresh_target_id: Option<&str>,
    ) -> Result<(String, TargetRecord), BrowserRefusal> {
        let class = self.platform.classify_browser(pid).await?;
        if !class.is_browser {
            return Err(refuse(
                BrowserRefusalCode::BrowserRouteUnavailable,
                format!("pid {pid} is not a recognized browser process"),
            ));
        }
        if !class.supports_cdp {
            return Err(unsupported_engine_refusal(&class, "bind_native_window"));
        }

        let mut grant = self
            .attached_existing_profile_grant(session, transport_session, pid)
            .await?;
        let driver_owned = self.is_driver_owned_pid_for_session(session, pid).await
            || match transport_session {
                Some(owner) => self.is_driver_owned_pid_for_session(owner, pid).await,
                None => false,
            };
        let access_class = endpoint_access_class(grant.is_some(), driver_owned, class.process_role)
            .map_err(|refusal| with_existing_profile_next_call(refusal, session, pid, window_id))?;

        let native = self.native_window_checked(pid, window_id).await?;
        let fingerprint = self.platform.process_fingerprint(pid).await?;
        let endpoint = if let Some(live_grant) = &grant {
            self.approved_existing_profile_endpoint(session, transport_session, live_grant)
                .await?
        } else {
            self.owned_endpoint(pid).await.map_err(|refusal| {
                if access_class == EndpointAccessClass::EmbeddedApplication {
                    embedded_app_without_endpoint(refusal, session, pid)
                } else {
                    refusal
                }
            })?
        };
        if let Some(grant) = &grant {
            if !grant.fingerprint.matches(&fingerprint)
                || grant.endpoint_ws_url != endpoint.ws_url
                || grant.window_id != window_id
            {
                return Err(refuse(
                    BrowserRefusalCode::BrowserBindingStale,
                    "the approved browser process, endpoint, or native window changed; approve the existing profile again",
                ));
            }
        }
        let conn = if grant.is_some() {
            let (conn, live_grant) = self
                .connect_existing_profile(session, transport_session, pid)
                .await?;
            grant = Some(live_grant);
            conn
        } else {
            self.connect(&endpoint.ws_url).await?
        };
        let candidates = self.window_candidates(&conn).await?;

        let mut correlation = correlate(&native, &candidates, BOUNDS_TOLERANCE_PX);
        if matches!(correlation, BindingOutcome::Ambiguous(_)) {
            if let Some(windows) = self.platform.native_windows(pid).await? {
                correlation = correlate_with_native_windows(
                    &native,
                    &candidates,
                    &windows,
                    BOUNDS_TOLERANCE_PX,
                );
            }
        }
        let (candidate, quality) = match correlation {
            BindingOutcome::Bound {
                candidate,
                quality: BindingQuality::Exact,
            } => (candidate, BindingQuality::Exact),
            BindingOutcome::Bound {
                candidate,
                quality: BindingQuality::Heuristic,
            } => {
                let only_native_window = self
                    .platform
                    .is_only_exact_native_window(pid, window_id)
                    .await?;
                match cardinality_exact_candidate(
                    &native.title,
                    native.title_shape,
                    &candidates,
                    only_native_window,
                ) {
                    Some(exact) => (exact, BindingQuality::Exact),
                    None => (candidate, BindingQuality::Heuristic),
                }
            }
            BindingOutcome::Ambiguous(candidate_count) => {
                let loss = diagnose_ambiguous_window(&native, &candidates, BOUNDS_TOLERANCE_PX);
                return Err(refuse(
                    BrowserRefusalCode::BrowserBindingAmbiguous,
                    format!(
                        "multiple CDP targets match the native window and the title \
                         tie-break cannot pick a unique one: {}",
                        loss.hint
                    ),
                )
                .with_detail(json!({
                    "candidate_count": candidate_count,
                    "cause": loss.cause,
                    "native_bounds": native.bounds,
                })));
            }
            BindingOutcome::None => {
                let only_native_window = self
                    .platform
                    .is_only_exact_native_window(pid, window_id)
                    .await?;
                match cardinality_exact_candidate(
                    &native.title,
                    native.title_shape,
                    &candidates,
                    only_native_window,
                ) {
                    Some(exact) => (exact, BindingQuality::Exact),
                    None => {
                        let message = format!(
                            "no CDP target correlates with native window {window_id} of \
                             pid {pid} — refusing rather than guessing"
                        );
                        return Err(
                            match diagnose_unbound_window(&native, &candidates, BOUNDS_TOLERANCE_PX)
                            {
                                Some(loss) => refuse(
                                    BrowserRefusalCode::BrowserWrongTargetRefused,
                                    format!("{message}: {}", loss.hint),
                                )
                                .with_detail(json!({
                                    "cause": loss.cause,
                                    "native_bounds": native.bounds,
                                })),
                                None => {
                                    refuse(BrowserRefusalCode::BrowserWrongTargetRefused, message)
                                }
                            },
                        );
                    }
                }
            }
        };

        // Tabs = page targets living in the bound CDP window. Selection is a
        // separate proof from native-window correlation: a representative CDP
        // target is only a window handle and must never be reported as active.
        let selected_cdp_target_id = selected_tab_target_id(
            &native.title,
            native.title_shape,
            &candidates,
            candidate.cdp_window_id,
        );
        let mut tabs = IndexMap::new();
        for c in candidates.iter().filter(|c| match candidate.cdp_window_id {
            Some(window_id) => c.cdp_window_id == Some(window_id),
            None => c.cdp_target_id == candidate.cdp_target_id,
        }) {
            let tab_id = self.store.mint_tab_id();
            tabs.insert(
                tab_id.clone(),
                TabRecord {
                    tab_id,
                    cdp_target_id: c.cdp_target_id.clone(),
                    title: c.title.clone(),
                    url: c.url.clone(),
                    active: selected_cdp_target_id.map(|selected| selected == c.cdp_target_id),
                    hidden: false,
                    generation: grant.as_ref().map_or(0, |grant| grant.generation),
                },
            );
        }

        let record = TargetRecord {
            target_id: String::new(),
            pid,
            window_id,
            ws_url: endpoint.ws_url.clone(),
            endpoint_owner_pid: endpoint.ownership.owner_pid,
            endpoint_transport: endpoint.transport,
            endpoint_access_class: access_class,
            generation: grant.as_ref().map_or(0, |grant| grant.generation),
            transport_session: grant
                .as_ref()
                .map(|grant| grant.transport_session.clone())
                .or_else(|| transport_session.map(str::to_owned)),
            fingerprint,
            native_title: native.title.clone(),
            native_bounds: native.bounds,
            cdp_target_id: candidate.cdp_target_id.clone(),
            cdp_window_id: candidate.cdp_window_id,
            quality,
            tabs,
        };
        let target_id = if let Some(id) = refresh_target_id {
            self.store.refresh_target(session, id, record)?;
            id.to_owned()
        } else {
            self.store.mint_target(session, record)
        };
        let record = self.store.get_target(session, &target_id)?;
        Ok((target_id, record))
    }

    pub(crate) async fn native_window_checked(
        &self,
        pid: i64,
        window_id: u64,
    ) -> Result<NativeWindowInfo, BrowserRefusal> {
        let native = self.platform.native_window(pid, window_id).await?;
        if native.ownership.owner_pid != pid {
            return Err(refuse(
                BrowserRefusalCode::BrowserWrongTargetRefused,
                format!(
                    "native ownership proof attributes window {window_id} to pid {} — \
                     not the requested pid {pid}",
                    native.ownership.owner_pid
                ),
            ));
        }
        Ok(native)
    }

    // ── Revalidation (before every mutation) ────────────────────────────

    /// Re-prove the entire binding chain for a mutation on one tab.
    /// Exact-or-refused: heuristic bindings never reach the mutation
    /// path.
    pub(super) async fn validate_tab(
        &self,
        session: &str,
        target_id: &str,
        tab_id: &str,
    ) -> Result<ValidatedTab, BrowserRefusal> {
        let record = self.store.get_target(session, target_id)?;

        if record.quality != BindingQuality::Exact {
            return Err(refuse(
                BrowserRefusalCode::BrowserWrongTargetRefused,
                "this binding is heuristic (title-only) — mutations require an exact \
                 bounds- or cardinality-correlated binding",
            ));
        }

        let tab = record.tabs.get(tab_id).cloned().ok_or_else(|| {
            refuse(
                BrowserRefusalCode::BrowserTabNotFound,
                format!("tab {tab_id} is not known for target {target_id}"),
            )
        })?;

        if record.generation != tab.generation {
            return Err(refuse(
                BrowserRefusalCode::BrowserBindingStale,
                "the tab capability belongs to an older browser connection generation",
            ));
        }
        let grant = if record.generation > 0 {
            let grant = self
                .attached_existing_profile_grant(
                    session,
                    record.transport_session.as_deref(),
                    record.pid,
                )
                .await?
                .ok_or_else(|| {
                    refuse(
                        BrowserRefusalCode::BrowserConsentRequired,
                        "the existing-profile grant ended; approve and bind the browser again",
                    )
                })?;
            if grant.generation != record.generation {
                return Err(refuse(
                    BrowserRefusalCode::BrowserBindingStale,
                    "the browser connection generation changed; re-run get_browser_state",
                ));
            }
            Some(grant)
        } else {
            None
        };

        match record.endpoint_access_class {
            EndpointAccessClass::DriverOwned => {
                let lifecycle_is_live = self
                    .is_driver_owned_pid_for_session(session, record.pid)
                    .await
                    || match record.transport_session.as_deref() {
                        Some(owner) => {
                            self.is_driver_owned_pid_for_session(owner, record.pid)
                                .await
                        }
                        None => false,
                    };
                if !lifecycle_is_live {
                    return Err(refuse(
                        BrowserRefusalCode::BrowserConsentRequired,
                        "the driver-owned browser lifecycle ended; prepare and bind it again",
                    ));
                }
            }
            EndpointAccessClass::ExistingProfileApproved => {
                if record.generation == 0 {
                    return Err(refuse(
                        BrowserRefusalCode::BrowserBindingStale,
                        "the approved existing-profile binding has no live connection generation",
                    ));
                }
            }
            EndpointAccessClass::EmbeddedApplication => {
                let classification = self.platform.classify_browser(record.pid).await?;
                if classification.process_role != BrowserProcessRole::EmbeddedApplication {
                    return Err(refuse(
                        BrowserRefusalCode::BrowserBindingStale,
                        "the process is no longer proven to be the approved embedded browser host",
                    ));
                }
            }
            EndpointAccessClass::ExternalConsumerBrowser => {
                return Err(refuse(
                    BrowserRefusalCode::BrowserConsentRequired,
                    "a standalone consumer browser cannot use the generation-zero endpoint route",
                ));
            }
        }

        // 1. Process fingerprint — pid reuse / restart detection.
        let fp_now = self.platform.process_fingerprint(record.pid).await?;
        if !record.fingerprint.matches(&fp_now) {
            return Err(refuse(
                BrowserRefusalCode::BrowserBindingStale,
                format!(
                    "process fingerprint for pid {} changed since binding — the browser \
                     restarted or the pid was reused",
                    record.pid
                ),
            ));
        }

        // 2. Native window still exists and is still owned by the pid. A
        //    hidden tab lives in none, and goes on when the window is closed.
        let native = if tab.hidden {
            None
        } else {
            Some(
                self.native_window_checked(record.pid, record.window_id)
                    .await?,
            )
        };

        // 3. Endpoint still owned and unchanged.
        let endpoint = if let Some(grant) = &grant {
            self.approved_existing_profile_endpoint(
                session,
                record.transport_session.as_deref(),
                grant,
            )
            .await?
        } else {
            self.owned_endpoint(record.pid).await?
        };
        if endpoint.ws_url != record.ws_url {
            return Err(refuse(
                BrowserRefusalCode::BrowserBindingStale,
                "the owned DevTools endpoint changed since binding — re-run \
                 get_browser_state",
            ));
        }
        if endpoint.transport != record.endpoint_transport {
            return Err(refuse(
                BrowserRefusalCode::BrowserBindingStale,
                "the DevTools endpoint transport changed since binding; prepare and bind again",
            ));
        }

        // 4. CDP target still a page in the bound CDP window, with either
        //    matching geometry or the same singleton cardinality proof.
        let conn = self.connection_for_record(session, &record).await?;
        if let Some(native) = &native {
            self.prove_tab_in_window(&record, &tab, native, &conn)
                .await?;
        } else {
            conn.call(
                None,
                "Target.getTargetInfo",
                json!({ "targetId": tab.cdp_target_id }),
            )
            .await
            .map_err(|_| {
                refuse(
                    BrowserRefusalCode::BrowserTabNotFound,
                    format!("tab {tab_id} is gone; open another one"),
                )
            })?;
        }

        // Keep page-local CDP handles usable across raw commands. Only reuse
        // after re-proving the complete binding above, never across grants.
        let cdp_session = match conn.tab_session(tab_id) {
            Some(id) => id,
            None => {
                let id = self.attach(&conn, &tab.cdp_target_id).await?;
                conn.remember_tab_session(tab_id, &id);
                id
            }
        };
        let dispatch_context = crate::tool::current_dispatch_authorization_context();
        if dispatch_context
            .as_deref()
            .is_some_and(|context| context.capability_manifest().is_some())
        {
            let live_url = self
                .live_top_level_url(&conn, &cdp_session, &tab.cdp_target_id, false)
                .await?;
            // A browser mutation admitted for a delegated session must use
            // that exact session's capability manifest. Falling back to the
            // process compatibility manifest would let a missing task-local
            // context borrow unrelated authority.
            let manifest = dispatch_context
                .as_deref()
                .ok_or_else(|| {
                    refuse(
                        BrowserRefusalCode::BrowserOriginOutsideScope,
                        "the browser authorization context is unavailable",
                    )
                })?
                .capability_manifest();
            authorize_live_browser_origin(manifest, &live_url)?;
        }
        Ok(ValidatedTab {
            conn,
            record,
            tab,
            cdp_session,
        })
    }

    /// The CDP target is still a page in the bound CDP window, and that is
    /// still the bound native window.
    async fn prove_tab_in_window(
        &self,
        record: &TargetRecord,
        tab: &TabRecord,
        native: &NativeWindowInfo,
        conn: &CdpConnection,
    ) -> Result<(), BrowserRefusal> {
        let candidates = self.window_candidates(conn).await?;
        let live = candidates
            .iter()
            .find(|c| c.cdp_target_id == tab.cdp_target_id)
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserTabNotFound,
                    format!("tab {} no longer has a live CDP page target", tab.tab_id),
                )
            })?;
        if let Some(bound_window_id) = record.cdp_window_id {
            if live.cdp_window_id != Some(bound_window_id) {
                return Err(refuse(
                    BrowserRefusalCode::BrowserWrongTargetRefused,
                    "the tab moved to a different browser window since binding",
                ));
            }
            let geometry_matches = live
                .bounds
                .is_some_and(|bounds| bounds.approx_eq(&native.bounds, BOUNDS_TOLERANCE_PX));
            let correlation_still_exact = if geometry_matches {
                true
            } else {
                let only_native_window = self
                    .platform
                    .is_only_exact_native_window(record.pid, record.window_id)
                    .await?;
                cardinality_exact_candidate(
                    &native.title,
                    native.title_shape,
                    &candidates,
                    only_native_window,
                )
                .is_some_and(|candidate| candidate.cdp_window_id == Some(bound_window_id))
            };
            if !correlation_still_exact {
                let loss = diagnose_correlation_loss(
                    native,
                    Some(bound_window_id),
                    live.bounds,
                    &candidates,
                    BOUNDS_TOLERANCE_PX,
                );
                return Err(refuse(
                    BrowserRefusalCode::BrowserWrongTargetRefused,
                    format!(
                        "CDP window no longer has an exact geometry or singleton-cardinality \
                         correlation with the native window — refusing to mutate it: {}",
                        loss.hint
                    ),
                )
                .with_detail(json!({
                    "cause": loss.cause,
                    "native_bounds": native.bounds,
                    "browser_window_bounds": live.bounds,
                })));
            }
        } else if candidates.len() != 1
            || live.cdp_window_id.is_some()
            || self
                .platform
                .is_only_exact_native_window(record.pid, record.window_id)
                .await?
                != Some(true)
        {
            return Err(refuse(
                BrowserRefusalCode::BrowserWrongTargetRefused,
                "the embedded browser is no longer provably single-page and single-window",
            ));
        }
        Ok(())
    }

    /// The URL of the tab's live top-level document.
    ///
    /// The frame tree is the renderer's answer and the usual proof. While a
    /// JavaScript dialog is open the renderer is blocked and `Page.getFrameTree`
    /// never replies, so the browser process's own record of the target is
    /// used instead: the document cannot navigate until the dialog is handled.
    /// That record also does when the page itself is left alone (`opaque`), so
    /// that a crashed or frozen tab does not stand in the way of another one.
    async fn live_top_level_url(
        &self,
        conn: &CdpConnection,
        cdp_session: &str,
        cdp_target_id: &str,
        opaque: bool,
    ) -> Result<String, BrowserRefusal> {
        let from_browser = opaque || conn.dialog_state(cdp_target_id).is_some();
        let (method, params, session, pointer) = if from_browser {
            (
                "Target.getTargetInfo",
                json!({ "targetId": cdp_target_id }),
                None,
                "/targetInfo/url",
            )
        } else {
            (
                "Page.getFrameTree",
                json!({}),
                Some(cdp_session),
                "/frameTree/frame/url",
            )
        };
        let reply = conn.call(session, method, params).await.map_err(|error| {
            route_err("could not prove the live top-level browser document", error)
        })?;
        reply
            .pointer(pointer)
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserOriginOutsideScope,
                    "the live top-level browser origin could not be proven",
                )
            })
    }

    pub(crate) async fn attest_protected_tab(
        &self,
        session: &str,
        target_id: &str,
        tab_id: &str,
        opaque: bool,
    ) -> Result<(ValidatedTab, String), BrowserRefusal> {
        let validated = self.validate_tab(session, target_id, tab_id).await?;
        let live_url = self
            .live_top_level_url(
                &validated.conn,
                &validated.cdp_session,
                &validated.tab.cdp_target_id,
                opaque,
            )
            .await?;
        let live_origin = protected_live_origin_scope(&live_url)?;
        Ok((validated, live_origin))
    }

    /// Open a tab for the caller. By default the browser does not show it
    /// anywhere: it has the person's sign-ins, but no place in a window, so
    /// nothing in it can come to the front. `in_window` puts it, inactive,
    /// among the tabs of the bound window instead. Returns the tab id and
    /// whether it is hidden.
    pub(crate) async fn open_tab(
        &self,
        session: &str,
        validated: &ValidatedTab,
        url: &str,
        in_window: bool,
    ) -> Result<(String, bool), BrowserRefusal> {
        let record = &validated.record;
        let conn = &validated.conn;
        let place = if in_window {
            OwnTabPlace::BoundWindow
        } else {
            self.platform.own_tab_place()
        };
        let mut request = json!({ "url": "about:blank", "background": true });
        let mut before = HashSet::new();
        let mut theirs = Value::Null;
        match place {
            OwnTabPlace::Nowhere => request["hidden"] = json!(true),
            OwnTabPlace::WindowAt(left, top) => {
                for (key, value) in [
                    ("newWindow", json!(true)),
                    ("left", json!(left)),
                    ("top", json!(top)),
                    ("width", json!(HIDDEN_TAB_SIZE.0)),
                    ("height", json!(HIDDEN_TAB_SIZE.1)),
                ] {
                    request[key] = value;
                }
                before = self.platform.browser_windows(record.pid);
                theirs = self.window_of(conn, &validated.tab.cdp_target_id).await["bounds"].take();
            }
            OwnTabPlace::BoundWindow => {}
        }
        let created = conn
            .call(None, "Target.createTarget", request)
            .await
            .map_err(|e| route_err("the browser did not open a new tab", e))?;
        let cdp_target_id = created["targetId"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| {
                refuse(
                    BrowserRefusalCode::BrowserRouteUnavailable,
                    "the browser returned no id for the new tab",
                )
            })?;
        let mut own_window = None;
        if let OwnTabPlace::WindowAt(left, top) = place {
            own_window = self
                .conceal_new_window(record.pid, &before, (left, top))
                .await;
        }
        let placed = conn
            .call(
                None,
                "Browser.getWindowForTarget",
                json!({ "targetId": cdp_target_id }),
            )
            .await;
        // A browser that does not know hidden tabs opens an ordinary one.
        let windowless = placed.as_ref().is_err_and(is_window_not_found);
        let hidden = windowless || own_window.is_some();
        let window = placed.ok().and_then(|window| window["windowId"].as_i64());
        // Never leave a stray tab behind in a window nobody asked for.
        if !hidden && (window.is_none() || window != record.cdp_window_id) {
            let _ = conn
                .call(
                    None,
                    "Target.closeTarget",
                    json!({ "targetId": cdp_target_id }),
                )
                .await;
            return Err(refuse(
                BrowserRefusalCode::BrowserWrongTargetRefused,
                "the browser put the new tab in another window, so it was closed again; \
                 bind that window or bring the intended one forward in the browser",
            )
            .with_detail(json!({ "reason": "new_tab_window_mismatch" })));
        }
        self.opened_tabs.lock().unwrap().insert(
            cdp_target_id.clone(),
            OpenedTab {
                session: session.to_owned(),
                hidden,
                window: own_window,
                theirs,
                conn: Arc::downgrade(conn),
            },
        );
        let cdp_session = self
            .set_up_own_tab(conn, &cdp_target_id, hidden, windowless)
            .await?;
        if own_window.is_some() {
            self.mind_popups(conn, record.pid, &cdp_target_id, &cdp_session);
        }
        let tab_id = self.store.mint_tab_id();
        conn.remember_tab_session(&tab_id, &cdp_session);
        let tab = TabRecord {
            tab_id: tab_id.clone(),
            cdp_target_id,
            title: String::new(),
            url: url.to_owned(),
            active: Some(false),
            generation: record.generation,
            hidden,
        };
        self.store.add_tab(session, &record.target_id, tab)?;
        if url != "about:blank" {
            conn.call(Some(&cdp_session), "Page.navigate", json!({ "url": url }))
                .await
                .map_err(|e| route_err("the new tab is open, but did not navigate", e))?;
        }
        Ok((tab_id, hidden))
    }

    async fn window_of(&self, conn: &CdpConnection, cdp_target_id: &str) -> Value {
        conn.call(
            None,
            "Browser.getWindowForTarget",
            json!({ "targetId": cdp_target_id }),
        )
        .await
        .unwrap_or_default()
    }

    /// Attach to a tab the driver opened, and let its page run as if somebody
    /// looked at it. Returns the CDP session.
    async fn set_up_own_tab(
        &self,
        conn: &CdpConnection,
        cdp_target_id: &str,
        hidden: bool,
        windowless: bool,
    ) -> Result<String, BrowserRefusal> {
        let cdp_session = self.attach(conn, cdp_target_id).await?;
        let mut steps = Vec::new();
        if windowless {
            steps.push((
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": HIDDEN_TAB_SIZE.0, "height": HIDDEN_TAB_SIZE.1,
                    "deviceScaleFactor": 1, "mobile": false
                }),
            ));
        }
        if hidden || self.platform.own_tab_place() == OwnTabPlace::BoundWindow {
            steps.push((
                "Emulation.setFocusEmulationEnabled",
                json!({ "enabled": true }),
            ));
        }
        for (method, params) in steps {
            conn.call(Some(&cdp_session), method, params)
                .await
                .map_err(|e| route_err("the new tab could not be set up", e))?;
        }
        Ok(cdp_session)
    }

    /// The window that has just been opened for a tab, taken out of sight. It
    /// is recognized by its place, where no screen is and which differs each
    /// time, so that agents who open one at the same moment do not mix them
    /// up. The proportion of the two numbers is the same at any display scale.
    async fn conceal_new_window(
        &self,
        pid: i64,
        before: &HashSet<u64>,
        (left, top): (i32, i32),
    ) -> Option<u64> {
        let proportion = f64::from(left) / f64::from(top);
        for attempt in 0..150 {
            for window in self.platform.browser_windows(pid) {
                if before.contains(&window) {
                    continue;
                }
                let Ok(native) = self.platform.native_window(pid, window).await else {
                    continue;
                };
                let (x, y) = (native.bounds.x, native.bounds.y);
                let exact = (x / y.max(1.0) - proportion).abs() < 0.0004;
                let off_screen = x >= f64::from(left) - 50.0;
                if exact || (off_screen && attempt > 100) {
                    self.platform.conceal_window(window);
                    return Some(window);
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        None
    }

    /// A page may open a window of a size of its own, and the browser puts
    /// that on the screen. While the tab is open, such windows follow it out
    /// of sight.
    fn mind_popups(
        &self,
        conn: &Arc<CdpConnection>,
        pid: i64,
        cdp_target_id: &str,
        cdp_session: &str,
    ) {
        const REFRESH: std::time::Duration = std::time::Duration::from_millis(500);
        let engine = self.weak_self.clone();
        let conn = Arc::downgrade(conn);
        let (target, session) = (cdp_target_id.to_owned(), cdp_session.to_owned());
        let Some(mut events) = conn.upgrade().map(|conn| conn.subscribe()) else {
            return;
        };
        let mut known = self.platform.browser_windows(pid);
        let mut read_at = std::time::Instant::now();
        tokio::spawn(async move {
            loop {
                let event = tokio::time::timeout(REFRESH, events.recv()).await;
                let Some(engine) = engine.upgrade() else {
                    return;
                };
                if conn.upgrade().is_none()
                    || !engine.opened_tabs.lock().unwrap().contains_key(&target)
                {
                    return;
                }
                match event {
                    Ok(None) => return,
                    Ok(Some(event))
                        if event.method == "Page.windowOpen"
                            && event.session_id.as_deref() == Some(&session)
                            && opens_a_window(&event.params["windowFeatures"]) =>
                    {
                        for _ in 0..200 {
                            let new = engine.platform.browser_windows(pid);
                            if let Some(window) = new.iter().find(|w| !known.contains(w)) {
                                engine.platform.conceal_window(*window);
                                known = new;
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        }
                        read_at = std::time::Instant::now();
                    }
                    _ if read_at.elapsed() >= REFRESH => {
                        known = engine.platform.browser_windows(pid);
                        read_at = std::time::Instant::now();
                    }
                    _ => {}
                }
            }
        });
    }

    /// What the page of an unseen tab opened becomes an unseen tab as well:
    /// `(tab id, address)` of each. A tab without a window cannot open any, so
    /// one is opened for it.
    pub(crate) async fn adopt_popups(
        &self,
        session: &str,
        validated: &ValidatedTab,
    ) -> Vec<(String, String)> {
        let mut adopted = Vec::new();
        if !validated.tab.hidden {
            return adopted;
        }
        let conn = &validated.conn;
        let mut wanted = conn
            .browser_state()
            .take_popups(&validated.tab.cdp_target_id);
        if self.platform.own_tab_place() == OwnTabPlace::Nowhere {
            for url in wanted {
                if let Ok((tab_id, _)) = self.open_tab(session, validated, &url, false).await {
                    adopted.push((tab_id, url));
                }
            }
            return adopted;
        }
        let Ok(mut targets) = conn.call(None, "Target.getTargets", json!({})).await else {
            return adopted;
        };
        for info in targets["targetInfos"]
            .as_array_mut()
            .map(std::mem::take)
            .unwrap_or_default()
        {
            let (Some(id), Some(opener)) = (info["targetId"].as_str(), info["openerId"].as_str())
            else {
                continue;
            };
            {
                let mut opened = self.opened_tabs.lock().unwrap();
                let ours = opened.get(opener).is_some_and(|tab| tab.session == session);
                if !ours || info["type"] != "page" || opened.contains_key(id) {
                    continue;
                }
                opened.insert(
                    id.to_owned(),
                    OpenedTab {
                        session: session.to_owned(),
                        hidden: true,
                        window: None,
                        theirs: Value::Null,
                        conn: Arc::downgrade(conn),
                    },
                );
            }
            let Ok(cdp_session) = self.set_up_own_tab(conn, id, true, false).await else {
                continue;
            };
            self.mind_popups(conn, validated.record.pid, id, &cdp_session);
            let tab_id = self.store.mint_tab_id();
            conn.remember_tab_session(&tab_id, &cdp_session);
            // One that has only just been opened has no address yet.
            let asked = (!wanted.is_empty()).then(|| wanted.remove(0));
            let url = info["url"]
                .as_str()
                .filter(|url| !url.is_empty() && *url != "about:blank")
                .map(str::to_owned)
                .or(asked)
                .unwrap_or_default();
            let tab = TabRecord {
                tab_id: tab_id.clone(),
                cdp_target_id: id.to_owned(),
                title: String::new(),
                url: url.clone(),
                active: Some(false),
                generation: validated.record.generation,
                hidden: true,
            };
            if self
                .store
                .add_tab(session, &validated.record.target_id, tab)
                .is_ok()
            {
                adopted.push((tab_id, url));
            }
        }
        adopted
    }

    /// Show the person a tab that is in a window of its own. `false` if this
    /// one is in none.
    pub(crate) fn reveal_tab(&self, validated: &ValidatedTab) -> bool {
        let window = self
            .opened_tabs
            .lock()
            .unwrap()
            .get(&validated.tab.cdp_target_id)
            .and_then(|tab| tab.window);
        window.is_some_and(|window| self.platform.reveal_window(window))
    }

    /// Before a window of an agent's closes: leave the browser with the place
    /// of the person's window as the last one it saw.
    async fn close_own_target(
        conn: &CdpConnection,
        id: &str,
        tab: &OpenedTab,
    ) -> anyhow::Result<()> {
        if tab.window.is_some() && tab.theirs["windowState"] == "normal" {
            let mut place = tab.theirs.clone();
            if let Some(place) = place.as_object_mut() {
                place.remove("windowState");
            }
            let own = conn
                .call(
                    None,
                    "Browser.getWindowForTarget",
                    json!({ "targetId": id }),
                )
                .await
                .unwrap_or_default();
            let _ = conn
                .call(
                    None,
                    "Browser.setWindowBounds",
                    json!({ "windowId": own["windowId"], "bounds": place }),
                )
                .await;
        }
        conn.call(None, "Target.closeTarget", json!({ "targetId": id }))
            .await
            .map(|_| ())
    }

    /// Close a tab this driver opened. Any other tab is the person's.
    pub(crate) async fn close_opened_tab(
        &self,
        validated: &ValidatedTab,
    ) -> Result<(), BrowserRefusal> {
        let cdp_target_id = &validated.tab.cdp_target_id;
        let opened = self.opened_tabs.lock().unwrap().remove(cdp_target_id);
        let Some(opened) = opened else {
            return Err(refuse(
                BrowserRefusalCode::BrowserWrongTargetRefused,
                "only a tab opened through this driver can be closed; this one is the user's",
            ));
        };
        if let Err(error) = Self::close_own_target(&validated.conn, cdp_target_id, &opened).await {
            self.opened_tabs
                .lock()
                .unwrap()
                .insert(cdp_target_id.clone(), opened);
            return Err(route_err("the tab did not close", error));
        }
        self.store
            .remove_tab(&validated.record.target_id, &validated.tab.tab_id);
        Ok(())
    }

    /// The hidden tabs of an ended session. Nobody could see or close them.
    fn take_hidden_tabs(&self, session: &str) -> Vec<(Arc<CdpConnection>, String, OpenedTab)> {
        let mut opened = self.opened_tabs.lock().unwrap();
        let ended: Vec<_> = opened
            .iter()
            .filter(|(_, tab)| tab.session == session)
            .map(|(id, _)| id.clone())
            .collect();
        ended
            .into_iter()
            .filter_map(|id| {
                let tab = opened.remove(&id)?;
                let conn = tab.conn.upgrade().filter(|_| tab.hidden)?;
                Some((conn, id, tab))
            })
            .collect()
    }

    /// Serialize the full revalidate-dispatch-verify interval by the real CDP
    /// target rather than by a caller-controlled session id.
    pub(crate) async fn lock_mutation(
        &self,
        session: &str,
        target_id: &str,
        tab_id: &str,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, BrowserRefusal> {
        let record = self.store.get_target(session, target_id)?;
        let tab = record.tabs.get(tab_id).ok_or_else(|| {
            refuse(
                BrowserRefusalCode::BrowserTabNotFound,
                format!("tab {tab_id} is not known for target {target_id}"),
            )
        })?;
        Ok(self
            .mutation_gates
            .lock((record.fingerprint, tab.cdp_target_id.clone()))
            .await)
    }

    /// Chrome's PDF viewer lives in a separate renderer. Only accept a
    /// single extension iframe announced beneath this verified tab before
    /// the auto-attach acknowledgement. Never trust a caller's child id.
    pub(super) async fn pdf_viewer_tree(&self, tab: &ValidatedTab) -> Option<Value> {
        let conn = &tab.conn;
        let parent = &tab.cdp_session;
        let tree = conn
            .call(Some(parent), "Page.getFrameTree", json!({}))
            .await
            .ok()?;
        if tree["frameTree"]["frame"]["mimeType"] != "application/pdf" {
            return None;
        }
        let mut events = conn.subscribe();
        conn.call(
            Some(parent),
            "Target.setAutoAttach",
            json!({"autoAttach":true, "waitForDebuggerOnStart":false, "flatten":true}),
        )
        .await
        .ok()?;
        let mut children = std::iter::from_fn(|| events.try_recv().ok()).filter(|event| {
            event.method == "Target.attachedToTarget"
                && event.session_id.as_ref() == Some(parent)
                && event.params["targetInfo"]["type"] == "iframe"
        });
        let viewer = match (children.next(), children.next()) {
            (Some(child), None)
                if child.params["targetInfo"]["url"]
                    .as_str()
                    .is_some_and(|url| url.starts_with("chrome-extension://"))
                    && child.params["targetInfo"]["targetId"].is_string()
                    && child.params["sessionId"].is_string() =>
            {
                conn.call_with_timeout(
                    child.params["sessionId"].as_str(),
                    "Accessibility.getFullAXTree",
                    json!({}),
                    std::time::Duration::from_millis(750),
                )
                .await
                .ok()
            }
            _ => None,
        };
        // Disabling auto-attach also detaches the children. The pooled tab
        // session must not keep collecting child sessions across turns.
        let _ = conn
            .call(
                Some(parent),
                "Target.setAutoAttach",
                json!({"autoAttach":false, "waitForDebuggerOnStart":false, "flatten":true}),
            )
            .await;
        viewer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A platform whose remote-debugging cleanup blocks the calling thread
    /// for `delay` and then fails, as a stuck browser UI would.
    struct SlowCleanupPlatform {
        delay: std::time::Duration,
        started: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl BrowserPlatform for SlowCleanupPlatform {
        fn cleanup_existing_profile_setup(
            &self,
            _request: super::super::platform::ExistingProfileSetupRequest,
        ) -> Result<bool, BrowserRefusal> {
            self.started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(self.delay);
            Err(BrowserRefusal::new(
                BrowserRefusalCode::BrowserRequiresSetup,
                "cleanup failed",
            ))
        }

        async fn classify_browser(&self, _: i64) -> Result<BrowserClassification, BrowserRefusal> {
            unreachable!()
        }
        async fn native_window(&self, _: i64, _: u64) -> Result<NativeWindowInfo, BrowserRefusal> {
            unreachable!()
        }
        async fn is_only_exact_native_window(
            &self,
            _: i64,
            _: u64,
        ) -> Result<Option<bool>, BrowserRefusal> {
            unreachable!()
        }
        async fn discover_owned_endpoint(
            &self,
            _: i64,
        ) -> Result<Option<OwnedEndpoint>, BrowserRefusal> {
            unreachable!()
        }
        async fn process_fingerprint(
            &self,
            _: i64,
        ) -> Result<crate::browser::types::ProcessFingerprint, BrowserRefusal> {
            unreachable!()
        }
        async fn prepare_endpoint(
            &self,
            _: crate::browser::platform::PrepareRequest,
        ) -> Result<crate::browser::platform::PrepareOutcome, BrowserRefusal> {
            unreachable!()
        }
    }

    fn engine_with_owed_cleanup(
        delay: std::time::Duration,
    ) -> (Arc<BrowserEngine>, Arc<SlowCleanupPlatform>) {
        let platform = Arc::new(SlowCleanupPlatform {
            delay,
            started: Default::default(),
        });
        let engine = BrowserEngine::new(platform.clone());
        let grant = engine.existing_profile_grants.mint(
            "s",
            None,
            42,
            9,
            crate::browser::types::ProcessFingerprint {
                pid: 42,
                start_time: Some(7),
                executable: Some("chrome".to_owned()),
            },
            "chromium".to_owned(),
            crate::browser::types::BrowserProduct::GoogleChrome,
            "ws://127.0.0.1:1/devtools/browser/x".to_owned(),
            true,
            None,
        );
        assert!(grant.setup_cleanup().is_some());
        (engine, platform)
    }

    /// How long a 10 ms timer task takes to fire while a grant's cleanup
    /// blocks its thread for 1.5 s.
    async fn timer_latency_during_cleanup() -> std::time::Duration {
        let (engine, platform) = engine_with_owed_cleanup(std::time::Duration::from_millis(1500));
        let revoke = tokio::spawn({
            let engine = engine.clone();
            async move { engine.revoke_existing_profile_grant("s", None, 42).await }
        });
        while !platform.started.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let started = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let latency = started.elapsed();
        revoke.await.unwrap();
        // A failed cleanup stays owed to the session end.
        assert_eq!(
            engine
                .existing_profile_grants
                .end_session("s")
                .owed_cleanups
                .len(),
            1
        );
        latency
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn ended_grant_cleanup_keeps_a_multi_thread_runtime_running() {
        assert!(timer_latency_during_cleanup().await < std::time::Duration::from_millis(1000));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ended_grant_cleanup_keeps_a_current_thread_runtime_running() {
        assert!(timer_latency_during_cleanup().await < std::time::Duration::from_millis(1000));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cancelled_release_still_owes_a_failed_cleanup() {
        let (engine, platform) = engine_with_owed_cleanup(std::time::Duration::from_millis(300));
        let revoke = tokio::spawn({
            let engine = engine.clone();
            async move { engine.revoke_existing_profile_grant("s", None, 42).await }
        });
        while !platform.started.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        revoke.abort();
        let _ = revoke.await;
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        assert_eq!(
            engine
                .existing_profile_grants
                .end_session("s")
                .owed_cleanups
                .len(),
            1
        );
    }

    #[test]
    fn endpoint_access_policy_requires_grants_for_standalone_consumers() {
        assert_eq!(
            endpoint_access_class(true, false, BrowserProcessRole::StandaloneConsumer).unwrap(),
            EndpointAccessClass::ExistingProfileApproved
        );
        assert_eq!(
            endpoint_access_class(false, true, BrowserProcessRole::StandaloneConsumer).unwrap(),
            EndpointAccessClass::DriverOwned
        );
        assert_eq!(
            endpoint_access_class(false, false, BrowserProcessRole::EmbeddedApplication).unwrap(),
            EndpointAccessClass::EmbeddedApplication
        );

        let consumer = endpoint_access_class(false, false, BrowserProcessRole::StandaloneConsumer)
            .unwrap_err();
        assert_eq!(consumer.code, BrowserRefusalCode::BrowserConsentRequired);
        assert_eq!(
            consumer.detail.unwrap()["reason"],
            "consumer_profile_endpoint_requires_grant"
        );
        assert_eq!(
            endpoint_access_class(false, false, BrowserProcessRole::Helper)
                .unwrap_err()
                .code,
            BrowserRefusalCode::BrowserWrongTargetRefused
        );
        assert_eq!(
            endpoint_access_class(false, false, BrowserProcessRole::Unknown)
                .unwrap_err()
                .code,
            BrowserRefusalCode::BrowserRouteUnavailable
        );
    }

    #[cfg(feature = "yaml")]
    #[test]
    fn live_browser_origin_decision_refuses_redirect_outside_manifest_scope() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session-policy.yaml");
        std::fs::write(
            &path,
            r#"
version: 1
mode: bounded
expires_after: 1h
idle_timeout: 10m
resources:
  browser:
    origins: [https://app.example.com]
allow:
  tools: [browser_cdp]
"#,
        )
        .unwrap();
        let manifest = crate::session_manifest::load_manifest(&path).unwrap();

        authorize_live_browser_origin(Some(&manifest), "https://app.example.com/work").unwrap();
        let refusal =
            authorize_live_browser_origin(Some(&manifest), "https://attacker.example/redirected")
                .unwrap_err();
        assert_eq!(refusal.code, BrowserRefusalCode::BrowserOriginOutsideScope);
        assert!(authorize_live_browser_origin(None, "https://app.example.com").is_err());
    }
}
