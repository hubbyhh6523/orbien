//! OIDC dashboard login (#8 slice 2): Authorization Code flow with PKCE
//! against one operator-configured issuer, via the `openidconnect`
//! crate for discovery, token exchange and ID-token verification
//! (signature, `iss`, `aud`, `exp`, `nonce`).
//!
//! ## Flow
//! 1. `GET /api/v1/auth/oidc/start` fetches (and caches) discovery +
//!    JWKS, mints `state`/`nonce`/PKCE verifier, stores them in a
//!    signed, short-lived, callback-path-scoped `SameSite=Lax` cookie,
//!    and redirects the browser to the provider.
//! 2. `GET /api/v1/auth/oidc/callback` verifies the cookie signature,
//!    state match and single use, exchanges the code, verifies the ID
//!    token, maps claims to a dashboard role (fail-closed), and mints
//!    a normal session cookie with identity `oidc:<iss>:<sub>`.
//!
//! The state-cookie signing key is generated per process; a restart
//! invalidates in-flight logins (acceptable — the user retries).
//!
//! ## SSRF guardrails
//! Enabling OIDC gives the server a new outbound-HTTP surface: it
//! fetches URLs from the configured issuer and from the discovery
//! document (token/JWKS/end-session endpoints). Every such request
//! goes through [`GuardedHttpClient`], which enforces, per request:
//! HTTPS only and no private/loopback/reserved targets unless
//! `allowPrivateIssuer` is set (plain HTTP is tied to that same
//! explicit opt-in), no redirects, a 10 s timeout, and a 1 MiB
//! response cap. Hostnames are additionally filtered after DNS
//! resolution by [`GuardedResolver`], so a public name resolving to a
//! private address (rebinding) is refused at connect time. The
//! reqwest client is built without proxy support, so environment
//! proxy variables cannot reroute these fetches; the IdP must be
//! directly reachable from the server.

use super::{
    audit::{self, AuditActor},
    auth::{cookie_secure, extract_cookie, session_cookie_ttl, Role},
    DashState,
};
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use base64::Engine;
use hmac::{Hmac, Mac};
use openidconnect::{
    core::{CoreAuthenticationFlow, CoreClient},
    AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret, CsrfToken,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, ProviderMetadataWithLogout, RedirectUrl, Scope, SignatureVerificationError,
    TokenResponse,
};

/// Client type `from_provider_metadata` produces (auth URL set, token
/// URL maybe-set — discovery may omit it, which we reject ourselves).
type OidcClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;
use orbien_core::config::{oidc_url_guard, DashboardRole, OidcConfig};
use rand::RngExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const STATE_COOKIE: &str = "orbien_oidc_state";
const STATE_TTL_SECS: u64 = 600;
const MAX_USED_STATES: usize = 4096;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Discovery failures are negative-cached this long so an
/// unauthenticated caller cannot make the server hammer the IdP by
/// reloading the start endpoint.
const DISCOVERY_RETRY_AFTER: Duration = Duration::from_secs(10);
/// Minimum interval between JWKS-rotation refetches (unknown `kid`).
const REFETCH_MIN_INTERVAL: Duration = Duration::from_secs(2);

type HmacSha256 = Hmac<Sha256>;

// ── runtime state ─────────────────────────────────────────────────────────────

pub struct OidcState {
    cfg: OidcConfig,
    redirect_url: String,
    http: GuardedHttpClient,
    metadata: tokio::sync::RwLock<Option<Arc<ProviderMetadataWithLogout>>>,
    last_discovery_failure: Mutex<Option<Instant>>,
    last_refetch: Mutex<Option<Instant>>,
    signing_key: [u8; 32],
    /// Hashes of consumed `state` values → when consumed. A state is
    /// single-use even though its cookie signature stays valid.
    used_states: Mutex<HashMap<String, Instant>>,
}

impl OidcState {
    pub fn new(cfg: OidcConfig, redirect_url: String) -> anyhow::Result<Self> {
        let http = GuardedHttpClient::new(cfg.allow_private_issuer)?;
        Ok(Self {
            cfg,
            redirect_url,
            http,
            metadata: tokio::sync::RwLock::new(None),
            last_discovery_failure: Mutex::new(None),
            last_refetch: Mutex::new(None),
            signing_key: rand::rng().random(),
            used_states: Mutex::new(HashMap::new()),
        })
    }

    fn client(&self, metadata: &ProviderMetadataWithLogout) -> anyhow::Result<OidcClient> {
        Ok(CoreClient::from_provider_metadata(
            metadata.clone(),
            ClientId::new(self.cfg.client_id.clone()),
            Some(ClientSecret::new(self.cfg.client_secret.clone())),
        )
        .set_redirect_uri(RedirectUrl::new(self.redirect_url.clone())?))
    }

    /// Cached discovery metadata, fetched lazily on first use. The IdP
    /// being down must not block dashboard startup (break-glass exists
    /// for exactly that), so nothing here runs at boot.
    async fn metadata(&self) -> Result<Arc<ProviderMetadataWithLogout>, String> {
        if let Some(m) = self.metadata.read().await.as_ref() {
            return Ok(m.clone());
        }
        if let Some(failed) = *self.last_discovery_failure.lock().unwrap() {
            if failed.elapsed() < DISCOVERY_RETRY_AFTER {
                return Err("identity provider unreachable (recent discovery failure)".into());
            }
        }
        match self.fetch_metadata().await {
            Ok(m) => {
                *self.metadata.write().await = Some(m.clone());
                Ok(m)
            }
            Err(e) => {
                *self.last_discovery_failure.lock().unwrap() = Some(Instant::now());
                Err(e)
            }
        }
    }

    /// Force one discovery+JWKS refetch (JWKS rotation: the ID token's
    /// `kid` is unknown to the cached key set). Rate-limited globally;
    /// returns `None` when the limiter says no, in which case the
    /// login simply fails and the user can retry.
    async fn refetch_metadata(&self) -> Option<Arc<ProviderMetadataWithLogout>> {
        {
            let mut last = self.last_refetch.lock().unwrap();
            if let Some(t) = *last {
                if t.elapsed() < REFETCH_MIN_INTERVAL {
                    return None;
                }
            }
            *last = Some(Instant::now());
        }
        match self.fetch_metadata().await {
            Ok(m) => {
                *self.metadata.write().await = Some(m.clone());
                Some(m)
            }
            Err(e) => {
                tracing::warn!("oidc discovery refetch failed: {e}");
                None
            }
        }
    }

    async fn fetch_metadata(&self) -> Result<Arc<ProviderMetadataWithLogout>, String> {
        let issuer = IssuerUrl::new(self.cfg.issuer.trim().to_string())
            .map_err(|e| format!("invalid issuer URL: {e}"))?;
        let metadata = ProviderMetadataWithLogout::discover_async(issuer, &self.http)
            .await
            .map_err(|e| format!("discovery failed: {e}"))?;
        // The discovery document decides where the browser and the
        // token request go; hold every endpoint to the same guard as
        // the issuer itself. (Endpoints may legitimately live on a
        // different public host — e.g. Google — so this is a
        // scheme/target check, not a same-host check.)
        let allow_private = self.cfg.allow_private_issuer;
        let mut endpoints = vec![
            metadata.authorization_endpoint().url().as_str(),
            metadata.jwks_uri().url().as_str(),
        ];
        if let Some(token) = metadata.token_endpoint() {
            endpoints.push(token.url().as_str());
        }
        if let Some(end) = &metadata.additional_metadata().end_session_endpoint {
            endpoints.push(end.url().as_str());
        }
        for endpoint in endpoints {
            oidc_url_guard(endpoint, allow_private)
                .map_err(|e| format!("discovery endpoint rejected: {e}"))?;
        }
        if metadata.token_endpoint().is_none() {
            return Err("discovery document has no token endpoint".into());
        }
        Ok(Arc::new(metadata))
    }

    /// End-session URL for logout, when enabled and discovery has been
    /// fetched. The frontend (slice 3) follows it; the server never
    /// calls it directly.
    pub fn end_session_url(&self, id_token: Option<&str>, post_logout: &str) -> Option<String> {
        if !self.cfg.end_session_on_logout {
            return None;
        }
        let metadata = self.metadata.try_read().ok()?;
        let endpoint = metadata
            .as_ref()?
            .additional_metadata()
            .end_session_endpoint
            .as_ref()?;
        let mut url = endpoint.url().clone();
        {
            let mut q = url.query_pairs_mut();
            if let Some(token) = id_token {
                q.append_pair("id_token_hint", token);
            }
            if !post_logout.is_empty() {
                q.append_pair("post_logout_redirect_uri", post_logout);
            }
            q.append_pair("client_id", &self.cfg.client_id);
        }
        Some(url.to_string())
    }

    fn consume_state(&self, state: &str) -> bool {
        let hash = hex::encode(Sha256::digest(state.as_bytes()));
        let mut used = self.used_states.lock().unwrap();
        used.retain(|_, t| t.elapsed() < Duration::from_secs(STATE_TTL_SECS));
        if used.contains_key(&hash) || used.len() >= MAX_USED_STATES {
            return false;
        }
        used.insert(hash, Instant::now());
        true
    }
}

// ── guarded HTTP client (SSRF) ────────────────────────────────────────────────

/// reqwest client plus per-request guardrails, implementing the
/// `openidconnect`/`oauth2` async HTTP client trait so discovery,
/// JWKS and token requests all pass through it.
struct GuardedHttpClient {
    client: reqwest::Client,
    allow_private: bool,
}

impl GuardedHttpClient {
    fn new(allow_private: bool) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .https_only(!allow_private)
            .dns_resolver(Arc::new(GuardedResolver { allow_private }))
            .user_agent(concat!("orbien-server/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            client,
            allow_private,
        })
    }

    async fn call_inner(
        &self,
        request: reqwest::Request,
    ) -> Result<oauth2::HttpResponse, OidcHttpError> {
        let url = request.url().to_string();
        oidc_url_guard(&url, self.allow_private).map_err(OidcHttpError::Guardrail)?;
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(OidcHttpError::Transport)?;
        if response.status().is_redirection() {
            return Err(OidcHttpError::Guardrail(
                "redirects are not followed for OIDC endpoints".into(),
            ));
        }
        // Read with a hard cap instead of trusting Content-Length.
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(OidcHttpError::Transport)? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(OidcHttpError::Guardrail(
                    "OIDC endpoint response exceeds 1 MiB cap".into(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let mut builder = http::Response::builder().status(response.status().as_u16());
        for (name, value) in response.headers() {
            builder = builder.header(name.as_str(), value.as_bytes());
        }
        builder
            .body(body)
            .map_err(|e| OidcHttpError::Guardrail(format!("building response: {e}")))
    }
}

#[derive(Debug)]
enum OidcHttpError {
    Guardrail(String),
    Transport(reqwest::Error),
}

impl std::fmt::Display for OidcHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Guardrail messages name the rule, never the request body
            // (the token request carries the client secret and code).
            Self::Guardrail(msg) => write!(f, "OIDC request refused: {msg}"),
            Self::Transport(e) => write!(f, "OIDC request failed: {e}"),
        }
    }
}
impl std::error::Error for OidcHttpError {}

impl<'c> oauth2::AsyncHttpClient<'c> for GuardedHttpClient {
    type Error = OidcHttpError;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<oauth2::HttpResponse, Self::Error>> + Send + 'c,
        >,
    >;

    fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
        Box::pin(async move {
            // Convert the oauth2 http::Request into a reqwest request.
            let (parts, body) = request.into_parts();
            let mut req = self
                .client
                .request(
                    reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
                        .map_err(|e| OidcHttpError::Guardrail(e.to_string()))?,
                    parts.uri.to_string(),
                )
                .body(body);
            for (name, value) in &parts.headers {
                req = req.header(name.as_str(), value.as_bytes());
            }
            let req = req
                .build()
                .map_err(|e| OidcHttpError::Guardrail(e.to_string()))?;
            self.call_inner(req).await
        })
    }
}

/// DNS resolver that drops private/loopback answers unless the
/// operator opted into a private issuer. This is the connect-time
/// half of the SSRF guard: a public issuer hostname that resolves (or
/// rebinds) to a private address is refused.
struct GuardedResolver {
    allow_private: bool,
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                .filter(|addr| allow_private || !orbien_core::config::ip_is_private(addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!(
                    "OIDC host {host} resolves only to private addresses (allowPrivateIssuer is off)"
                )
                .into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

// ── state cookie ──────────────────────────────────────────────────────────────

#[derive(serde::Serialize, Deserialize)]
struct StatePayload {
    state: String,
    nonce: String,
    verifier: String,
    exp: u64,
}

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn sign_state(key: &[u8; 32], payload: &StatePayload) -> String {
    let body = b64url(&serde_json::to_vec(payload).unwrap());
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body.as_bytes());
    format!("{body}.{}", b64url(&mac.finalize().into_bytes()))
}

fn verify_state(key: &[u8; 32], cookie: &str, now: u64) -> Option<StatePayload> {
    let (body, sig) = cookie.split_once('.')?;
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(sig)
        .ok()?;
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body.as_bytes());
    mac.verify_slice(&sig).ok()?;
    let payload: StatePayload = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .ok()?,
    )
    .ok()?;
    if payload.exp <= now {
        return None;
    }
    Some(payload)
}

fn state_cookie(value: &str, clear: bool, secure: bool) -> HeaderValue {
    let secure_flag = if secure { "; Secure" } else { "" };
    if clear {
        HeaderValue::from_str(&format!(
            "{STATE_COOKIE}=; HttpOnly{secure_flag}; Path=/api/v1/auth/oidc/callback; SameSite=Lax; Max-Age=0"
        ))
        .unwrap()
    } else {
        HeaderValue::from_str(&format!(
            "{STATE_COOKIE}={value}; HttpOnly{secure_flag}; Path=/api/v1/auth/oidc/callback; SameSite=Lax; Max-Age={STATE_TTL_SECS}"
        ))
        .unwrap()
    }
}

fn random_hex() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ── claim mapping (pure, unit-tested) ─────────────────────────────────────────

/// Claims the mapping reads. `sub`/`email`/`email_verified` come from
/// the verified ID token via openidconnect; `groups`/`hd`/names are
/// read from the same token's payload after verification.
#[derive(Debug, Default)]
pub struct OidcClaims {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub hd: Option<String>,
    pub groups: Vec<String>,
    pub display_name: Option<String>,
}

/// Why a login was refused, as an audit-log category. Never carries
/// claim values beyond what the audit actor already names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    SubjectNotAllowed,
    DomainNotAllowed,
    EmailMissing,
    EmailUnverified,
    NoRoleMapping,
}

impl RejectReason {
    pub fn category(self) -> &'static str {
        match self {
            Self::SubjectNotAllowed => "subject_not_allowed",
            Self::DomainNotAllowed => "domain_not_allowed",
            Self::EmailMissing => "email_missing",
            Self::EmailUnverified => "email_unverified",
            Self::NoRoleMapping => "no_role_mapping",
        }
    }
}

fn to_role(role: DashboardRole) -> Role {
    match role {
        DashboardRole::Admin => Role::Admin,
        DashboardRole::Viewer => Role::Viewer,
    }
}

/// Admission + role mapping, fail-closed (#8 decisions 4–6):
///
/// 1. A non-empty `allowedSubjects` is an allowlist: unlisted subjects
///    are refused outright, whatever their groups say.
/// 2. A non-empty `allowedDomains` requires an `email` whose domain
///    matches exactly (case-insensitive, no subdomains); a present
///    `hd` must also be listed.
/// 3. `requireEmailVerified` (default) requires `email_verified=true`.
/// 4. Role: explicit `allowedSubjects` role wins; otherwise group
///    mapping (`admin` wins among mapped groups); an allowlisted
///    subject with no mapped group gets `viewer`; anyone else needs
///    an explicitly configured `defaultRole` or is refused.
pub fn map_role(cfg: &OidcConfig, claims: &OidcClaims) -> Result<Role, RejectReason> {
    let listed = cfg
        .allowed_subjects
        .iter()
        .find(|entry| entry.sub() == claims.sub);
    if !cfg.allowed_subjects.is_empty() && listed.is_none() {
        return Err(RejectReason::SubjectNotAllowed);
    }

    if !cfg.allowed_domains.is_empty() {
        let email = claims.email.as_deref().ok_or(RejectReason::EmailMissing)?;
        let domain = email
            .rsplit_once('@')
            .map(|(_, d)| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .ok_or(RejectReason::DomainNotAllowed)?;
        let allowed = |d: &str| {
            cfg.allowed_domains
                .iter()
                .any(|a| a.trim().eq_ignore_ascii_case(d))
        };
        if !allowed(&domain) {
            return Err(RejectReason::DomainNotAllowed);
        }
        if let Some(hd) = claims.hd.as_deref() {
            if !allowed(&hd.trim().to_ascii_lowercase()) {
                return Err(RejectReason::DomainNotAllowed);
            }
        }
    }

    if cfg.require_email_verified {
        match (&claims.email, claims.email_verified) {
            (None, _) => return Err(RejectReason::EmailMissing),
            (Some(_), Some(true)) => {}
            (Some(_), _) => return Err(RejectReason::EmailUnverified),
        }
    }

    if let Some(role) = listed.and_then(|entry| entry.role()) {
        return Ok(to_role(role));
    }
    let mut mapped: Option<Role> = None;
    for group in &claims.groups {
        if let Some(role) = cfg.role_map.get(group) {
            let role = to_role(*role);
            if role == Role::Admin {
                return Ok(Role::Admin);
            }
            mapped = Some(Role::Viewer);
        }
    }
    if let Some(role) = mapped {
        return Ok(role);
    }
    if listed.is_some() {
        return Ok(Role::Viewer);
    }
    cfg.default_role
        .map(to_role)
        .ok_or(RejectReason::NoRoleMapping)
}

/// Pull the custom claims (groups under the configured claim name,
/// `hd`, display name) out of an ID token payload. Only ever called
/// on a token openidconnect has already verified.
fn payload_claims(
    id_token: &str,
    group_claim: &str,
) -> (Vec<String>, Option<String>, Option<String>) {
    let Some(payload) = id_token.split('.').nth(1) else {
        return (Vec::new(), None, None);
    };
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload) else {
        return (Vec::new(), None, None);
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return (Vec::new(), None, None);
    };
    let groups = match value.get(group_claim) {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(serde_json::Value::String(single)) => vec![single.clone()],
        _ => Vec::new(),
    };
    let hd = value.get("hd").and_then(|v| v.as_str()).map(str::to_string);
    let display = value
        .get("preferred_username")
        .and_then(|v| v.as_str())
        .or_else(|| value.get("name").and_then(|v| v.as_str()))
        .map(str::to_string);
    (groups, hd, display)
}

// ── handlers ──────────────────────────────────────────────────────────────────

fn oidc_state(state: &DashState) -> Option<Arc<OidcState>> {
    state.auth.as_ref().and_then(|a| a.oidc())
}

fn fail(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

/// #8 slice 3: browser-facing OIDC failures land back on the login
/// page with a coarse error code the UI translates. The code is the
/// only thing in the URL — no provider text, claim values, or other
/// detail (the audit log keeps the precise category).
fn login_error(code: &str) -> Response {
    Redirect::to(&format!("/login?error={code}")).into_response()
}

/// Map an audit category to the login-page error code.
fn ui_error_code(category: &str) -> &'static str {
    match category {
        // Provider refused (user cancelled, consent denied, ...).
        "provider_error" => "oidc_denied",
        // Login state cookie missing/invalid/mismatched/replayed.
        "callback_malformed"
        | "state_cookie_missing"
        | "state_cookie_invalid"
        | "state_mismatch"
        | "state_replay" => "oidc_state",
        // IdP could not be reached for discovery/JWKS.
        "discovery_failed" => "oidc_unreachable",
        // Authenticated but not admitted (domain/subject/role policy).
        "subject_not_allowed"
        | "domain_not_allowed"
        | "email_missing"
        | "email_unverified"
        | "no_role_mapping" => "oidc_not_allowed",
        // Token exchange/verification and local misconfiguration.
        _ => "oidc_failed",
    }
}

fn audit_failure(peer: std::net::IpAddr, identity: &str, category: &str) {
    audit::event_detail(
        "login.failure",
        &AuditActor::login("oidc", identity),
        identity,
        "failure",
        Some(peer),
        category,
    );
}

pub async fn oidc_start(
    State(state): State<Arc<DashState>>,
    headers: axum::http::HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(oidc) = oidc_state(&state) else {
        return fail(StatusCode::NOT_FOUND, "oidc login is not enabled");
    };
    let metadata = match oidc.metadata().await {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!("oidc start: {e}");
            audit_failure(peer.ip(), "unknown", "discovery_failed");
            return login_error(ui_error_code("discovery_failed"));
        }
    };
    let client = match oidc.client(&metadata) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("oidc start: client setup failed: {e}");
            return login_error(ui_error_code("misconfigured"));
        }
    };
    let state_value = random_hex();
    let nonce_value = random_hex();
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut request = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            {
                let s = state_value.clone();
                move || CsrfToken::new(s)
            },
            {
                let n = nonce_value.clone();
                move || Nonce::new(n)
            },
        )
        .add_scope(Scope::new("profile".into()))
        .add_scope(Scope::new("email".into()))
        .set_pkce_challenge(challenge);
    for scope in &oidc.cfg.scopes {
        request = request.add_scope(Scope::new(scope.clone()));
    }
    let (url, _, _) = request.url();
    let payload = StatePayload {
        state: state_value,
        nonce: nonce_value,
        verifier: verifier.secret().clone(),
        exp: now_unix() + STATE_TTL_SECS,
    };
    let secure = cookie_secure(&headers, state.cfg.external_url(), &state.trusted_proxies, state.cfg.tls.enabled());
    let mut res = Redirect::temporary(url.as_str()).into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        state_cookie(&sign_state(&oidc.signing_key, &payload), false, secure),
    );
    res
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn oidc_callback(
    State(state): State<Arc<DashState>>,
    headers: axum::http::HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let Some(oidc) = oidc_state(&state) else {
        return fail(StatusCode::NOT_FOUND, "oidc login is not enabled");
    };
    let secure = cookie_secure(&headers, state.cfg.external_url(), &state.trusted_proxies, state.cfg.tls.enabled());
    let clear_state = state_cookie("", true, secure);
    let reject = |category: &str| {
        audit_failure(peer.ip(), "unknown", category);
        let mut res = login_error(ui_error_code(category));
        res.headers_mut()
            .insert(header::SET_COOKIE, clear_state.clone());
        res
    };

    if query.error.is_some() {
        // Provider-side refusal (user cancelled, consent denied, ...).
        // The provider's error_description is not reflected or logged.
        return reject("provider_error");
    }
    let (Some(code), Some(state_param)) = (query.code, query.state) else {
        return reject("callback_malformed");
    };
    let Some(cookie) = extract_cookie(&headers, STATE_COOKIE) else {
        return reject("state_cookie_missing");
    };
    let Some(payload) = verify_state(&oidc.signing_key, &cookie, now_unix()) else {
        return reject("state_cookie_invalid");
    };
    if !orbien_core::auth::constant_time_eq(state_param.as_bytes(), payload.state.as_bytes()) {
        return reject("state_mismatch");
    }
    if !oidc.consume_state(&payload.state) {
        return reject("state_replay");
    }

    let metadata = match oidc.metadata().await {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!("oidc callback: {e}");
            return reject("discovery_failed");
        }
    };
    let client = match oidc.client(&metadata) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("oidc callback: client setup failed: {e}");
            return reject("misconfigured");
        }
    };
    let exchange = match client.exchange_code(AuthorizationCode::new(code)) {
        Ok(req) => req,
        Err(e) => {
            tracing::warn!("oidc token exchange unavailable: {e}");
            return reject("token_exchange_failed");
        }
    };
    let token_response = match exchange
        .set_pkce_verifier(PkceCodeVerifier::new(payload.verifier.clone()))
        .request_async(&oidc.http)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            // Error text from the token endpoint never includes our
            // secret or the code; log it, return a generic message.
            tracing::warn!("oidc token exchange failed: {e}");
            return reject("token_exchange_failed");
        }
    };
    let Some(id_token) = token_response.id_token() else {
        return reject("id_token_missing");
    };
    let nonce = Nonce::new(payload.nonce.clone());
    let claims = match id_token.claims(&client.id_token_verifier(), &nonce) {
        Ok(c) => c.clone(),
        Err(first_err) => {
            // Unknown kid = possibly a rotated signing key: refetch
            // discovery+JWKS once (rate-limited) and verify again
            // before refusing. Other failures (bad signature, nonce,
            // audience, expiry) never trigger a refetch.
            let unknown_kid = matches!(
                first_err,
                ClaimsVerificationError::SignatureVerification(
                    SignatureVerificationError::NoMatchingKey
                )
            );
            let retried = match if unknown_kid {
                oidc.refetch_metadata().await
            } else {
                None
            } {
                Some(fresh) => oidc.client(&fresh).ok().and_then(|c| {
                    id_token
                        .claims(&c.id_token_verifier(), &nonce)
                        .ok()
                        .cloned()
                }),
                None => None,
            };
            match retried {
                Some(c) => c,
                None => {
                    tracing::warn!("oidc ID token verification failed: {first_err}");
                    return reject("token_invalid");
                }
            }
        }
    };

    let (groups, hd, display_name) =
        payload_claims(id_token.to_string().as_str(), &oidc.cfg.group_claim);
    let mapped = OidcClaims {
        sub: claims.subject().to_string(),
        email: claims.email().as_ref().map(|e| e.to_string()),
        email_verified: claims.email_verified(),
        hd,
        groups,
        display_name,
    };
    let identity = format!("oidc:{}:{}", claims.issuer().as_str(), mapped.sub);
    let role = match map_role(&oidc.cfg, &mapped) {
        Ok(role) => role,
        Err(reason) => {
            audit_failure(peer.ip(), &identity, reason.category());
            let mut res = login_error(ui_error_code(reason.category()));
            res.headers_mut().insert(header::SET_COOKIE, clear_state);
            return res;
        }
    };
    let username = mapped
        .display_name
        .clone()
        .or_else(|| mapped.email.clone())
        .unwrap_or_else(|| mapped.sub.clone());
    let Some(auth) = &state.auth else {
        return login_error(ui_error_code("misconfigured"));
    };
    // Keep the ID token only when end-session-on-logout needs it as
    // id_token_hint; otherwise it is dropped here.
    let stored_id_token = oidc.cfg.end_session_on_logout.then(|| id_token.to_string());
    let ttl = oidc.cfg.session_ttl();
    let token = auth.create_session_oidc(&username, &identity, role, ttl, stored_id_token);
    audit::event_detail(
        "login.success",
        &AuditActor::login("oidc", &identity),
        &identity,
        "success",
        Some(peer.ip()),
        match role {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        },
    );
    let mut res = Redirect::to("/").into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie_ttl(&token, false, secure, ttl),
    );
    res.headers_mut().append(header::SET_COOKIE, clear_state);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbien_core::config::{DashboardRole, OidcAllowedSubject};

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example.com".into(),
            client_id: "orbien".into(),
            client_secret: "secret".into(),
            allowed_domains: vec!["example.com".into()],
            role_map: [
                ("admins".to_string(), DashboardRole::Admin),
                ("viewers".to_string(), DashboardRole::Viewer),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        }
    }

    fn claims() -> OidcClaims {
        OidcClaims {
            sub: "sub-1".into(),
            email: Some("user@example.com".into()),
            email_verified: Some(true),
            hd: None,
            groups: vec!["viewers".into()],
            display_name: None,
        }
    }

    #[test]
    fn group_mapping_and_admin_wins() {
        assert_eq!(map_role(&cfg(), &claims()), Ok(Role::Viewer));
        let mut c = claims();
        c.groups = vec!["viewers".into(), "admins".into()];
        assert_eq!(map_role(&cfg(), &c), Ok(Role::Admin));
    }

    #[test]
    fn fail_closed_without_default_role() {
        let mut c = claims();
        c.groups = vec!["unmapped".into()];
        assert_eq!(map_role(&cfg(), &c), Err(RejectReason::NoRoleMapping));
        // Even with neither roleMap nor allowedSubjects configured.
        let mut bare = cfg();
        bare.role_map.clear();
        assert_eq!(map_role(&bare, &claims()), Err(RejectReason::NoRoleMapping));
        // Explicit defaultRole admits.
        bare.default_role = Some(DashboardRole::Viewer);
        assert_eq!(map_role(&bare, &claims()), Ok(Role::Viewer));
    }

    #[test]
    fn allowed_domains_exact_case_insensitive() {
        let mut c = claims();
        c.email = Some("User@EXAMPLE.COM".into());
        assert_eq!(map_role(&cfg(), &c), Ok(Role::Viewer));
        for email in [
            "user@sub.example.com",     // subdomain spoof
            "user@example.com.evil.io", // suffix spoof
            "user@notexample.com",
            "user@",
            "not-an-email",
        ] {
            c.email = Some(email.into());
            assert_eq!(
                map_role(&cfg(), &c),
                Err(RejectReason::DomainNotAllowed),
                "{email}"
            );
        }
        c.email = None;
        assert_eq!(map_role(&cfg(), &c), Err(RejectReason::EmailMissing));
    }

    #[test]
    fn hd_must_be_allowed_when_present() {
        let mut c = claims();
        c.hd = Some("example.com".into());
        assert_eq!(map_role(&cfg(), &c), Ok(Role::Viewer));
        c.hd = Some("other.example.net".into());
        assert_eq!(map_role(&cfg(), &c), Err(RejectReason::DomainNotAllowed));
    }

    #[test]
    fn email_verified_required_by_default() {
        let mut c = claims();
        c.email_verified = Some(false);
        assert_eq!(map_role(&cfg(), &c), Err(RejectReason::EmailUnverified));
        c.email_verified = None;
        assert_eq!(map_role(&cfg(), &c), Err(RejectReason::EmailUnverified));
        c.email = None;
        assert_eq!(map_role(&cfg(), &c), Err(RejectReason::EmailMissing));
    }

    #[test]
    fn allowed_subjects_allowlist_and_role_override() {
        let mut config = cfg();
        config.allowed_subjects = vec![
            OidcAllowedSubject::Simple("sub-1".into()),
            OidcAllowedSubject::Detailed {
                sub: "sub-2".into(),
                role: Some(DashboardRole::Admin),
            },
        ];
        // Listed without role: group mapping still picks the role.
        assert_eq!(map_role(&config, &claims()), Ok(Role::Viewer));
        // Listed without role and no mapped group: viewer floor.
        let mut c = claims();
        c.groups = vec![];
        assert_eq!(map_role(&config, &c), Ok(Role::Viewer));
        // Explicit role overrides groups.
        let mut c = claims();
        c.sub = "sub-2".into();
        assert_eq!(map_role(&config, &c), Ok(Role::Admin));
        // Unlisted subject refused even in the admins group.
        let mut c = claims();
        c.sub = "sub-3".into();
        c.groups = vec!["admins".into()];
        assert_eq!(map_role(&config, &c), Err(RejectReason::SubjectNotAllowed));
    }

    #[test]
    fn unverified_allowed_only_via_subject_allowlist() {
        let mut config = cfg();
        config.allowed_domains.clear();
        config.require_email_verified = false;
        config.allowed_subjects = vec![OidcAllowedSubject::Detailed {
            sub: "sub-1".into(),
            role: Some(DashboardRole::Admin),
        }];
        let mut c = claims();
        c.email = None;
        c.email_verified = None;
        c.groups = vec![];
        assert_eq!(map_role(&config, &c), Ok(Role::Admin));
    }

    #[test]
    fn ui_error_codes_are_coarse() {
        assert_eq!(ui_error_code("provider_error"), "oidc_denied");
        assert_eq!(ui_error_code("state_replay"), "oidc_state");
        assert_eq!(ui_error_code("state_mismatch"), "oidc_state");
        assert_eq!(ui_error_code("discovery_failed"), "oidc_unreachable");
        assert_eq!(ui_error_code("domain_not_allowed"), "oidc_not_allowed");
        assert_eq!(ui_error_code("no_role_mapping"), "oidc_not_allowed");
        assert_eq!(ui_error_code("token_invalid"), "oidc_failed");
        assert_eq!(ui_error_code("anything_else"), "oidc_failed");
    }

    #[test]
    fn state_cookie_sign_verify_tamper_expire() {
        let key = [7u8; 32];
        let payload = StatePayload {
            state: "s".into(),
            nonce: "n".into(),
            verifier: "v".into(),
            exp: 2000,
        };
        let cookie = sign_state(&key, &payload);
        let verified = verify_state(&key, &cookie, 1000).unwrap();
        assert_eq!(verified.state, "s");
        assert!(verify_state(&key, &cookie, 2000).is_none(), "expired");
        assert!(
            verify_state(&[8u8; 32], &cookie, 1000).is_none(),
            "wrong key"
        );
        let tampered = format!("{}x", &cookie[..cookie.len() - 1]);
        assert!(verify_state(&key, &tampered, 1000).is_none(), "tampered");
        assert!(verify_state(&key, "garbage", 1000).is_none());
    }

    #[test]
    fn payload_claims_groups_string_or_array() {
        let payload = b64url(
            serde_json::json!({"groups": ["a", "b"], "hd": "example.com",
                                "preferred_username": "u"})
            .to_string()
            .as_bytes(),
        );
        let token = format!("header.{payload}.sig");
        let (groups, hd, name) = payload_claims(&token, "groups");
        assert_eq!(groups, vec!["a", "b"]);
        assert_eq!(hd.as_deref(), Some("example.com"));
        assert_eq!(name.as_deref(), Some("u"));
        let payload = b64url(
            serde_json::json!({"roles": "admins"})
                .to_string()
                .as_bytes(),
        );
        let (groups, _, _) = payload_claims(&format!("h.{payload}.s"), "roles");
        assert_eq!(groups, vec!["admins"]);
    }
}
