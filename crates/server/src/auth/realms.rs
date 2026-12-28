//! DB-backed auth realms.
//!
//! The `auth_realm` table is the **authority** for how password logins and the
//! interactive OIDC login are wired. This module owns:
//!
//! * the typed, serde-checked shapes of each realm `config` jsonb
//!   ([`CredForwardRealmConfig`], [`OidcRealmConfig`],
//!   [`super::trusted_header::TrustedHeaderRealmConfig`]) plus their validation,
//!   secret **redaction** (for API responses) and secret **merge** (write-only
//!   updates keep the stored secret when the caller omits it);
//! * [`RealmAuth`] — the per-instance snapshot cache that rebuilds the
//!   password [`Chain`] and the [`OidcRuntime`] from the realm rows. Admin
//!   writes invalidate the local snapshot immediately; other instances
//!   converge within `auth.realm_cache_ttl_seconds` (the table is the shared
//!   authority — no in-memory-only state, no advisory locks);
//! * **secrets at rest** (review P1.5): the secret keys of a realm config are
//!   stripped from the stored jsonb and sealed into `auth_realm.secrets_enc`
//!   via [`forge_db::secret_dao`]; every reader goes through the *logical*
//!   config ([`forge_db::secret_dao::realm_config`]);
//! * the **legacy-config import** ([`seed_auth_realms`]): the `[oidc]` and
//!   `[auth.upstream_basic]` TOML blocks become realm rows, with
//!   drift detection — a changed block keeps re-applying only while the row is
//!   untouched since the last seed; the moment an admin edits the row through
//!   the API, the database is the authority and the TOML stops clobbering it.
//!   Whether an `oidc` realm creates accounts (`auto_provision`) is never the
//!   block's: the realm keeps its own.
//!
//! ## Fail-closed posture
//! A snapshot rebuild error (DB down, malformed realm config) never *grants*:
//! the wire password path reports "no chain" (deny), the login endpoint 503s,
//! and OIDC routes report login unavailable. A malformed single realm is
//! skipped with an error log so one bad row cannot take down the others.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use forge_cache::Cache;
use forge_core::auth::local_password::DEFAULT_QUEUE_TIMEOUT;
use forge_core::auth::{
    AuthProvider, CapturedPasswordProvider, Chain, ChainSource, ChainUnavailable, CredKeyPepper,
    ForwardLimits, ForwardingRealmGuard, LocalPasswordProvider, PasswordHashLimiter,
    UpstreamBasicProvider, ValidatedCredentialCache,
};
use forge_core::net::ssrf;
use forge_core::oidc::{AssertionClaims, ClientAuth};
use forge_crypto::service::EnvelopeService;
use forge_db::model::AuthRealm;
use forge_db::{auth_realm_dao, authz_dao, secret_dao};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sqlx::PgPool;

use super::issuer::{AssertionIssuer, RealmAssertion};
use super::settings::AuthSettingsCache;
use super::OidcRuntime;
use crate::config::{ClientAuthentication, Config, OidcConfig};

/// `forge_setting` key marking the first realm import as done. Gates only the
/// initial `local`-realm priority adjustment; per-kind seed fingerprints (see
/// [`seed_auth_realms`]) govern config re-application.
pub const REALMS_SEEDED_KEY: &str = "auth_realms_seeded";

/// Realm kinds (string forms match the `auth_realm.kind` CHECK).
pub const KIND_LOCAL: &str = "local";
pub const KIND_OIDC: &str = "oidc";
pub const KIND_CRED_FORWARD: &str = "credential_forwarding";
pub const KIND_WORKLOAD_IDENTITY: &str = "workload_identity";
pub const KIND_TRUSTED_HEADER: &str = "trusted_header";

// ─── typed realm configs ─────────────────────────────────────────────────────

/// `config` shape for a `credential_forwarding` realm. Mirrors the
/// `[auth.upstream_basic]` block (flattened — the cache TTLs and pepper live at
/// the top level of the json document).
///
/// `key_pepper` is a **secret**: write-only at the API layer ([`redact_config`]
/// strips it / [`merge_secrets`] keeps the stored value when omitted) and
/// redacted from `Debug`.
///
/// Unknown keys are refused, so a misspelled gate (`identity_pth`,
/// `required_group`) never silently takes its permissive default. Stored rows
/// are parsed with this type too: a field removed later must stay accepted.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredForwardRealmConfig {
    /// Upstream endpoint hit with the user's Basic credentials (http/https).
    pub url: String,
    /// HTTP method (Nexus status is `GET`).
    #[serde(default = "default_method")]
    pub method: String,
    /// Status codes meaning "credentials valid".
    #[serde(default = "default_success_status")]
    pub success_status: Vec<u16>,
    /// Status codes meaning "definitively rejected".
    #[serde(default = "default_reject_status")]
    pub reject_status: Vec<u16>,
    /// Connect timeout (ms).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Total request timeout (ms).
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    /// Optional coarse allow-gate: only accept a success when the user holds
    /// one of these groups. Empty ⇒ any success accepted. Requires `groups_path`.
    #[serde(default)]
    pub required_groups: Vec<String>,
    /// `.`-separated path into the JSON body locating the user's groups.
    #[serde(default)]
    pub groups_path: String,
    /// Optional upstream group that maps to forge admin. Every login that
    /// fetches the groups re-applies it (grants and demotes).
    #[serde(default)]
    pub admin_group: String,
    /// `.`-separated path into the JSON success body naming the account the
    /// upstream authenticated (e.g. `login`). When set it must equal the
    /// forwarded name (the local part of the username), or the credential is
    /// rejected — required for an upstream that accepts a secret with any
    /// username (personal access tokens). Empty ⇒ the upstream must itself
    /// bind username to secret.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub identity_path: String,
    /// Accept a plain-`http` `url` that is not loopback. Off: every login
    /// sends a password there, so it must be https.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_http: bool,
    /// Gone in 2.0: a credential-forwarding realm creates no accounts (an
    /// administrator creates each one, `POST /admin/users` with the realm).
    /// Accepted only as `false`, and never stored.
    #[serde(default, skip_serializing)]
    pub auto_provision: Option<bool>,
    /// Keep an argon2id hash of every password the upstream accepts on the
    /// account, so an administrator can later switch the realm's accounts to
    /// local ones and retire the upstream. Off by default;
    /// turning it off deletes the kept hashes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub capture_password_hash: bool,
    /// Stop forwarding: sign the realm's accounts in with the password hashes
    /// it kept instead of asking the upstream
    /// ([`forge_core::auth::CapturedPasswordProvider`]); an account without
    /// one can no longer sign in. Requires `capture_password_hash`, which
    /// keeps the hashes from being deleted under it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub captured_password_only: bool,
    /// Accept the realm's passwords from clients over HTTP Basic (the feeds,
    /// `docker login`, `npm login --auth-type=legacy`), as a Nexus that
    /// checks them does. On by default; off, the realm's users sign their
    /// clients in with tokens, and only the browser login takes their
    /// passwords. (`accept_client_passwords` in the config.)
    #[serde(default = "default_true", rename = "accept_client_passwords")]
    pub accepts_clients: bool,
    /// How long a *good* credential is trusted without re-forwarding (seconds).
    #[serde(default = "default_positive_ttl")]
    pub positive_ttl_secs: u64,
    /// How long a *bad* credential is remembered (seconds).
    #[serde(default = "default_negative_ttl")]
    pub negative_ttl_secs: u64,
    /// Server-held secret keying the validated-credential cache HMAC.
    /// **Write-only / redacted.**
    #[serde(default)]
    pub key_pepper: String,
}

/// The built-in role of an account a realm creates on its own (an `oidc`
/// realm's first login, a `trusted_header` realm's first request), its
/// `new_account_access`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewAccountAccess {
    /// The built-in `reader` role: the account reads every repository.
    #[default]
    Reader,
    /// No built-in role: the account reads only what the roles an
    /// administrator assigns it grant.
    RolesOnly,
}

impl NewAccountAccess {
    pub(crate) fn is_reader(&self) -> bool {
        *self == Self::Reader
    }

    /// The name of the built-in role a new account gets, if any.
    pub fn role_name(self) -> Option<&'static str> {
        match self {
            Self::Reader => Some(authz_dao::READER_ROLE),
            Self::RolesOnly => None,
        }
    }
}

/// `config` shape for the built-in `local` realm.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRealmConfig {
    /// Accept local accounts' passwords from clients over HTTP Basic. Off by
    /// default: local users sign their clients in with tokens (API tokens,
    /// `npm login --auth-type=web`), and only the browser login takes their
    /// passwords. A password a client sends for a local account is then
    /// refused, never forwarded to a credential-forwarding realm.
    /// (`accept_client_passwords` in the config.)
    #[serde(default, rename = "accept_client_passwords")]
    pub accepts_clients: bool,
}

impl LocalRealmConfig {
    /// The stored config of the local realm; one that does not parse accepts
    /// no passwords from clients (fail closed).
    fn of(realm: &AuthRealm, config: &JsonValue) -> Self {
        serde_json::from_value(config.clone()).unwrap_or_else(|e| {
            tracing::error!(realm = %realm.name, error = %e, "local realm config unreadable; it accepts no passwords from clients");
            Self::default()
        })
    }
}

impl std::fmt::Debug for CredForwardRealmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredForwardRealmConfig")
            .field("url", &self.url)
            .field("method", &self.method)
            .field("key_pepper", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// `config` shape for an `oidc` realm. Mirrors the `[oidc]` block, minus what
/// is derived: the redirect URL is always
/// `{public_base_url}/auth/oidc/callback`, and the session lifetimes are auth
/// settings ([`super::AuthSettings`]).
///
/// `client_secret` is a **secret** (write-only / redacted), like `key_pepper`
/// above. With `client_authentication = "federated_credential"` there is none:
/// forge signs a client assertion itself ([`OidcRealmConfig::federated_credential`]).
/// Unknown keys are refused, as there (a misspelled `required_claims`
/// would let every account of a multi-tenant issuer sign in).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcRealmConfig {
    /// OIDC issuer URL (`https`, unless `allow_http_issuer` for dev IdPs).
    pub issuer: String,
    /// OAuth client (application) id.
    pub client_id: String,
    /// OAuth client secret. **Write-only / redacted.** Not kept with
    /// `client_authentication = "federated_credential"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_secret: String,
    /// How forge authenticates at the IdP's token endpoint: with
    /// `client_secret` (the default), or with a client assertion it signs
    /// itself (`federated_credential`, an Entra federated identity
    /// credential).
    #[serde(
        default,
        skip_serializing_if = "ClientAuthentication::is_client_secret"
    )]
    pub client_authentication: ClientAuthentication,
    /// `aud` of the client assertions (`federated_credential`); unset:
    /// Entra's `api://AzureADTokenExchange` (sovereign clouds use their own).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion_audience: Option<String>,
    /// Requested scopes (`openid` added implicitly when missing).
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// Leeway (seconds) on `exp`/`nbf`/`iat` ID-token validation.
    #[serde(default = "default_clock_skew")]
    pub clock_skew_seconds: u64,
    /// Permit a plain-`http` issuer (dev/test IdPs only).
    #[serde(default)]
    pub allow_http_issuer: bool,
    /// Claim used as the username (default `preferred_username`).
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// Claim carrying the user's email.
    #[serde(default = "default_email_claim")]
    pub email_claim: String,
    /// Claim carrying the display name.
    #[serde(default = "default_display_name_claim")]
    pub display_name_claim: String,
    /// Create an `app_user` on first successful login when no link exists.
    #[serde(default = "default_true")]
    pub auto_provision: bool,
    /// The built-in role of an account a login creates (`auto_provision`).
    #[serde(default, skip_serializing_if = "NewAccountAccess::is_reader")]
    pub new_account_access: NewAccountAccess,
    /// Link a new OIDC identity to an existing user by username. Off by
    /// default; password accounts and admins are never linked by name.
    #[serde(default)]
    pub link_existing_by_username: bool,
    /// Group/role values that grant `is_admin` (empty ⇒ never).
    #[serde(default)]
    pub admin_groups: Vec<String>,
    /// Claim matched against `admin_groups`.
    #[serde(default = "default_admin_claim")]
    pub admin_claim: String,
    /// Allow-gate: claim name → allowed values; every listed claim must carry
    /// one of them, or the login is refused (e.g. `{"tid": ["<tenant id>"]}`
    /// for a multi-tenant Entra app, `{"hd": ["corp.example"]}` for Google).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub required_claims: std::collections::BTreeMap<String, Vec<String>>,
    /// Identifier-first routing rule: a login identifier whose email
    /// domain (the part after `@`, case-insensitive) is in this list is routed
    /// to this realm (`oidc_redirect`). Empty ⇒ never matched by identifier;
    /// the realm is still offered as a button in `combined` mode.
    #[serde(default)]
    pub login_domains: Vec<String>,
    /// Display label for the login button (`Login with <label>`); defaults to
    /// the realm name.
    #[serde(default)]
    pub button_label: Option<String>,
    /// Hosts besides the issuer's that the IdP's token, JWKS and
    /// authorization endpoints may use (Google: `oauth2.googleapis.com`,
    /// `www.googleapis.com`). Empty ⇒ the issuer's host only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_hosts: Vec<String>,
}

impl std::fmt::Debug for OidcRealmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcRealmConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("client_authentication", &self.client_authentication)
            .finish_non_exhaustive()
    }
}

/// What the IdP's federated credential for an `oidc` realm must name: the
/// claims of the client assertions forge signs for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FederatedCredential {
    /// Forge's issuer URL (`server.public_base_url`).
    pub issuer: String,
    /// `{client_id}@{issuer of the realm}`
    /// ([`forge_core::oidc::assertion::federated_subject`]).
    pub subject: String,
    /// The realm's `assertion_audience`.
    pub audience: String,
}

impl OidcRealmConfig {
    /// The federated credential this realm authenticates with when it uses
    /// `client_authentication = "federated_credential"`, forge being the
    /// issuer `forge_issuer`.
    pub fn federated_credential(&self, forge_issuer: &str) -> Option<FederatedCredential> {
        (self.client_authentication == ClientAuthentication::FederatedCredential).then(|| {
            FederatedCredential {
                issuer: forge_issuer.trim_end_matches('/').to_string(),
                subject: forge_core::oidc::assertion::federated_subject(
                    &self.issuer,
                    &self.client_id,
                ),
                audience: self.assertion_audience.clone().unwrap_or_else(|| {
                    forge_core::oidc::assertion::DEFAULT_ASSERTION_AUDIENCE.to_string()
                }),
            }
        })
    }
}

/// [`OidcRealmConfig::federated_credential`] of a stored realm `config`, for
/// API responses (`None` for any other realm, or a config that does not
/// parse).
pub fn federated_credential(
    kind: &str,
    config: &JsonValue,
    forge_issuer: &str,
) -> Option<FederatedCredential> {
    if kind != KIND_OIDC {
        return None;
    }
    serde_json::from_value::<OidcRealmConfig>(config.clone())
        .ok()?
        .federated_credential(forge_issuer)
}

fn default_method() -> String {
    "GET".into()
}
fn default_success_status() -> Vec<u16> {
    vec![200]
}
fn default_reject_status() -> Vec<u16> {
    vec![401, 403]
}
fn default_connect_timeout_ms() -> u64 {
    2000
}
fn default_request_timeout_ms() -> u64 {
    5000
}
fn default_positive_ttl() -> u64 {
    300
}
fn default_negative_ttl() -> u64 {
    30
}
fn default_true() -> bool {
    true
}
fn default_oidc_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into(), "email".into()]
}
fn default_clock_skew() -> u64 {
    60
}
fn default_username_claim() -> String {
    "preferred_username".into()
}
fn default_email_claim() -> String {
    "email".into()
}
fn default_display_name_claim() -> String {
    "name".into()
}
fn default_admin_claim() -> String {
    "roles".into()
}

// ─── validation / redaction / secret merge ──────────────────────────────────

/// Which json keys of a realm `config` are secrets (write-only, redacted,
/// encrypted at rest).
pub fn secret_keys(kind: &str) -> &'static [&'static str] {
    match kind {
        KIND_OIDC => &["client_secret"],
        KIND_CRED_FORWARD => &["key_pepper"],
        KIND_TRUSTED_HEADER => &["secret"],
        _ => &[],
    }
}

/// Parse + validate a realm `config` document for `kind`. Returns a normalized
/// document (kind-specific defaults filled) or a human-readable error. Every
/// kind refuses unknown keys (the `<key>_set` markers of [`redact_config`],
/// which a client may echo back, are dropped first).
pub fn validate_config(kind: &str, config: &JsonValue) -> Result<JsonValue, String> {
    let config = &without_secret_markers(kind, config);
    match kind {
        KIND_LOCAL => {
            let cfg: LocalRealmConfig = serde_json::from_value(config.clone())
                .map_err(|e| format!("invalid config: {e}"))?;
            Ok(serde_json::to_value(&cfg).expect("serializable"))
        }
        KIND_CRED_FORWARD => {
            let cfg: CredForwardRealmConfig = serde_json::from_value(config.clone())
                .map_err(|e| format!("invalid config: {e}"))?;
            ssrf::validate_credential_forward_url(&cfg.url, cfg.allow_http)
                .map_err(|e| format!("invalid url: {e}"))?;
            if cfg.key_pepper.trim().is_empty() {
                return Err(
                    "key_pepper must not be empty (it keys the validated-credential cache HMAC)"
                        .into(),
                );
            }
            if !cfg.required_groups.is_empty() && cfg.groups_path.trim().is_empty() {
                return Err("required_groups is set but groups_path is empty".into());
            }
            if cfg.captured_password_only && !cfg.capture_password_hash {
                return Err(
                    "captured_password_only needs capture_password_hash (the kept hashes \
                     are what the accounts then sign in with)"
                        .into(),
                );
            }
            if cfg.auto_provision == Some(true) {
                return Err(
                    "auto_provision is gone: a credential-forwarding realm creates no accounts; \
                     create them under Admin → Users (POST /admin/users with \"realm\")"
                        .into(),
                );
            }
            if !matches!(
                cfg.method.to_ascii_uppercase().as_str(),
                "GET" | "POST" | "HEAD" | "PUT"
            ) {
                return Err(format!("unsupported method {:?}", cfg.method));
            }
            Ok(serde_json::to_value(&cfg).expect("serializable"))
        }
        KIND_OIDC => {
            let mut cfg: OidcRealmConfig = serde_json::from_value(config.clone())
                .map_err(|e| format!("invalid config: {e}"))?;
            cfg.endpoint_hosts = normalize_endpoint_hosts(&cfg.endpoint_hosts)?;
            let issuer = url::Url::parse(cfg.issuer.trim())
                .map_err(|e| format!("invalid issuer {:?}: {e}", cfg.issuer))?;
            match issuer.scheme() {
                "https" => {}
                "http" if cfg.allow_http_issuer => {}
                other => {
                    return Err(format!(
                        "issuer must be https (got {other:?}); set allow_http_issuer for a dev IdP"
                    ))
                }
            }
            if cfg.client_id.trim().is_empty() {
                return Err("client_id must not be empty".into());
            }
            cfg.assertion_audience = cfg
                .assertion_audience
                .map(|audience| audience.trim().to_string())
                .filter(|audience| !audience.is_empty());
            match cfg.client_authentication {
                ClientAuthentication::ClientSecret => {
                    if cfg.client_secret.trim().is_empty() {
                        return Err("client_secret must not be empty".into());
                    }
                }
                // Nothing sends a secret any more: it is not kept (switching
                // back takes a new one, as for another issuer).
                ClientAuthentication::FederatedCredential => cfg.client_secret.clear(),
            }
            Ok(serde_json::to_value(&cfg).expect("serializable"))
        }
        KIND_WORKLOAD_IDENTITY => super::wif::validate_workload_identity_config(config),
        KIND_TRUSTED_HEADER => super::trusted_header::validate_trusted_header_config(config),
        other => Err(format!("unknown realm kind {other:?}")),
    }
}

/// `endpoint_hosts` lowercased and checked: each one a bare host name (no
/// scheme, port, path or wildcard).
pub(crate) fn normalize_endpoint_hosts(hosts: &[String]) -> Result<Vec<String>, String> {
    hosts
        .iter()
        .map(|raw| {
            let host = raw.trim().to_ascii_lowercase();
            let is_name = !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
            let parses = url::Url::parse(&format!("https://{host}/"))
                .is_ok_and(|url| url.host_str() == Some(host.as_str()));
            if is_name && parses {
                Ok(host)
            } else {
                Err(format!("endpoint_hosts: {raw:?} is not a host name"))
            }
        })
        .collect()
}

/// `config` without the `<key>_set` markers [`redact_config`] puts in place of
/// the secrets.
fn without_secret_markers(kind: &str, config: &JsonValue) -> JsonValue {
    let mut doc = config.clone();
    if let JsonValue::Object(map) = &mut doc {
        for key in secret_keys(kind) {
            map.remove(&format!("{key}_set"));
        }
    }
    doc
}

/// Strip secrets from a realm `config` for an API response: each secret key is
/// removed and replaced by a `<key>_set: bool` marker so the UI can show
/// "a secret is stored" without ever echoing it.
pub fn redact_config(kind: &str, config: &JsonValue) -> JsonValue {
    let mut doc = config.clone();
    if let JsonValue::Object(map) = &mut doc {
        for key in secret_keys(kind) {
            let set = map
                .remove(*key)
                .map(|v| matches!(&v, JsonValue::String(s) if !s.is_empty()))
                .unwrap_or(false);
            map.insert(format!("{key}_set"), JsonValue::Bool(set));
        }
    }
    doc
}

/// Config keys a realm's stored secrets are bound to: the secret belongs to
/// that party, so changing any of them requires entering the secret again
/// (the ciphertext is bound to them as well).
fn secret_binding_keys(kind: &str) -> &'static [&'static str] {
    secret_dao::realm_secret_binding_keys(kind)
}

/// Whether `key` differs between two config documents (strings compared
/// trimmed and without a trailing `/`).
fn binding_changed(stored: &JsonValue, incoming: &JsonValue, key: &str) -> bool {
    let norm = |doc: &JsonValue| {
        doc.get(key)
            .and_then(JsonValue::as_str)
            .map(|v| v.trim().trim_end_matches('/').to_string())
    };
    norm(stored) != norm(incoming)
}

/// Merge a config **update** with the stored document's secrets: when the
/// incoming document omits a secret key (or sends `null` / `""`), the stored
/// value is kept — secrets are write-only, so the admin UI round-trips the
/// redacted view without clobbering them. A stored secret is **not** carried
/// over when the party it belongs to changes (an OIDC realm's `issuer` or
/// `client_id`): sending the old IdP's client secret to a new issuer would
/// hand it to whoever runs that issuer, so the update must supply a new one.
pub fn merge_secrets(kind: &str, stored: &JsonValue, incoming: &JsonValue) -> JsonValue {
    let mut doc = incoming.clone();
    let rebound = secret_binding_keys(kind)
        .iter()
        .any(|key| binding_changed(stored, incoming, key));
    if let JsonValue::Object(map) = &mut doc {
        for key in secret_keys(kind) {
            // Drop the redaction marker if the UI echoed it back.
            map.remove(&format!("{key}_set"));
            let incoming_blank = match map.get(*key) {
                None | Some(JsonValue::Null) => true,
                Some(JsonValue::String(s)) => s.is_empty(),
                _ => false,
            };
            if incoming_blank {
                match stored.get(*key).filter(|_| !rebound) {
                    Some(stored_secret) => {
                        map.insert((*key).to_string(), stored_secret.clone());
                    }
                    None => {
                        map.remove(*key);
                    }
                }
            }
        }
    }
    doc
}

// ─── snapshot runtime ────────────────────────────────────────────────────────

/// The OIDC half of a snapshot: the realm row's identity plus the built
/// login runtime.
#[derive(Clone)]
pub struct OidcRealmRuntime {
    /// `auth_realm.name` of the backing row.
    pub realm_name: String,
    /// Display label for login buttons.
    pub label: String,
    /// Identifier-first routing domains (lowercased).
    pub login_domains: Vec<String>,
    /// Whether the realm authenticates with forge's own client assertions.
    pub federated: bool,
    /// The flow runtime (discovery/JWKS client, claim mapping, sessions).
    pub runtime: OidcRuntime,
}

/// One coherent view of the realm table, plus everything built from it.
pub struct RealmSnapshot {
    /// When its build started, before the realm table was read: a realm
    /// written later may be missing.
    built_at: Instant,
    /// All realm rows, in try-order (priority ascending).
    pub realms: Vec<AuthRealm>,
    /// The password chain over the enabled password-capable realms (`local`,
    /// `credential_forwarding`), or `None` when none are enabled: the
    /// browser login's (`POST /auth/login`).
    pub chain: Option<Arc<Chain>>,
    /// The chain of the passwords clients send (HTTP Basic on the feeds and
    /// `/v2/token`, `npm login --auth-type=legacy`): the realms that accept
    /// them (`accept_client_passwords`), and each realm that does not as a
    /// reject-only guard of its names: the local realm's
    /// ([`LocalPasswordProvider::reject_only`]), a credential-forwarding
    /// realm's ([`ForwardingRealmGuard`]). `None` when no realm accepts
    /// passwords from clients: the path is off, and a client signs in with a
    /// token.
    pub client_chain: Option<Arc<Chain>>,
    /// The (at most one — admin API invariant) enabled OIDC realm's runtime.
    pub oidc: Option<OidcRealmRuntime>,
    /// Enabled `workload_identity` (WIF) realms, each with its issuer-scoped
    /// JWKS verifier. Multiple issuers are supported (GitLab, GitHub Actions,
    /// …) — unlike OIDC there is no single-realm invariant.
    pub workload: Vec<super::wif::WorkloadIdentityRealm>,
    /// Normalized issuer strings from every enabled WIF row, including rows
    /// whose remaining config is malformed. Token routing consults this before
    /// falling through so a matching JWT is rejected terminally rather than
    /// reinterpreted as a Basic credential by a later realm.
    pub workload_configured_issuers: Vec<String>,
    /// Issuers named by more than one enabled WIF row. Raw DB writes or legacy
    /// data can bypass the admin/DB uniqueness checks; routing such an issuer is
    /// ambiguous and must reject rather than depend on realm priority.
    pub workload_ambiguous_issuers: Vec<String>,
    /// Enabled `trusted_header` realms, in try-order: the first whose secret
    /// a request carries names its caller.
    pub trusted_header: Vec<super::trusted_header::TrustedHeaderRealm>,
}

impl RealmSnapshot {
    /// The enabled OIDC realm, if any.
    pub fn oidc(&self) -> Option<&OidcRealmRuntime> {
        self.oidc.as_ref()
    }

    /// Whether the enabled OIDC realm authenticates with forge's own client
    /// assertions (so the issuer keys must exist).
    pub fn uses_assertion_issuer(&self) -> bool {
        self.oidc.as_ref().is_some_and(|o| o.federated)
    }

    /// Whether a `trusted_header` realm is enabled, one skipped as malformed
    /// (and so not in [`Self::trusted_header`]) included.
    fn enables_trusted_header(&self) -> bool {
        self.realms
            .iter()
            .any(|r| r.enabled && r.kind == KIND_TRUSTED_HEADER)
    }
}

/// How often [`RealmAuth::refreshed`] may rebuild the snapshot at most.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// How long past its TTL [`RealmAuth::current_or_stale`] still serves a
/// snapshot with an enabled trusted-header realm that cannot be rebuilt, and
/// one without such a realm before it tries to rebuild it first.
///
/// Long enough for a database restart or failover, which take seconds to a
/// few minutes, to pass unnoticed by the requests that carry no credentials.
/// Short enough to bound how long a realm disabled or deleted elsewhere
/// still names accounts.
const MAX_OVERDUE: Duration = Duration::from_secs(5 * 60);

/// Per-instance snapshot cache over the `auth_realm` table.
///
/// `snapshot()` serves a cached [`RealmSnapshot`] until the TTL lapses, then
/// rebuilds it from the database (two cheap queries + pure construction).
/// `written()`, `reordered()` and `invalidate()` drop the cached snapshot
/// (call one after every admin write so the local instance converges
/// immediately; peers converge within TTL).
/// `refreshed()` rebuilds early for a credential issued under a realm
/// configuration a peer already has and this instance does not yet.
/// `current_or_stale()` serves a check every request makes without waiting
/// on a rebuild, within the limits it documents.
pub struct RealmAuth {
    pool: PgPool,
    cache: Cache,
    config: Arc<Config>,
    /// The auth settings: the session service an OIDC login signs in with.
    settings: Arc<AuthSettingsCache>,
    ttl: Duration,
    /// [`MAX_OVERDUE`], unless a test set another.
    max_overdue: Duration,
    snapshot: tokio::sync::RwLock<Option<Arc<RealmSnapshot>>>,
    /// When a rebuild of [`RealmAuth::snapshot`] last failed.
    last_failure: std::sync::Mutex<Option<Instant>>,
    /// When [`RealmAuth::refreshed`] last rebuilt the snapshot.
    last_refresh: std::sync::Mutex<Option<Instant>>,
    /// The snapshot built last, for [`RealmAuth::current_or_stale`]: read
    /// without the lock a rebuild holds. Outlives an admin write that leaves
    /// it right about the trusted-header realms ([`RealmAuth::written`]).
    latest: std::sync::Mutex<Option<Arc<RealmSnapshot>>>,
    /// Whether a rebuild [`RealmAuth::current_or_stale`] started still runs.
    rebuilding: AtomicBool,
    /// Decrypts `auth_realm.secrets_enc`.
    envelope: Arc<EnvelopeService>,
    /// Per-provider bounds on concurrent upstream credential forwards
    /// (`auth.credential_forward_max_concurrent`). Lives here, not in the
    /// snapshot, so a snapshot rebuild never resets a bound while forwards
    /// started by the previous build are still in flight.
    forward_limits: Arc<ForwardLimits>,
    /// Bounds concurrent argon2 work across every snapshot's providers
    /// (`auth.password_verify_concurrency`): the local provider's
    /// verifications and the hashes credential-forwarding realms keep.
    /// Outlives rebuilds.
    password_limiter: Arc<PasswordHashLimiter>,
    /// Signs the client assertions of a `federated_credential` OIDC realm.
    assertion_issuer: AssertionIssuer,
}

impl RealmAuth {
    /// Build the (empty) cache; the first `snapshot()` call populates it.
    /// A `federated_credential` OIDC realm signs its client assertions with
    /// `assertion_issuer`; `settings` say whether passwords are accepted over
    /// HTTP Basic and own the session service OIDC logins use; `envelope`
    /// opens the realms' sealed secrets.
    pub fn new(
        pool: PgPool,
        cache: Cache,
        config: Arc<Config>,
        assertion_issuer: AssertionIssuer,
        settings: Arc<AuthSettingsCache>,
        envelope: Arc<EnvelopeService>,
    ) -> Self {
        let ttl = Duration::from_secs(config.auth.realm_cache_ttl_seconds.max(1));
        let forward_limits = Arc::new(ForwardLimits::new(
            config.auth.credential_forward_max_concurrent,
        ));
        let password_limiter = Arc::new(PasswordHashLimiter::new(
            config.auth.password_verify_concurrency,
            DEFAULT_QUEUE_TIMEOUT,
        ));
        Self {
            pool,
            cache,
            config,
            settings,
            ttl,
            max_overdue: MAX_OVERDUE,
            snapshot: tokio::sync::RwLock::new(None),
            last_failure: std::sync::Mutex::new(None),
            last_refresh: std::sync::Mutex::new(None),
            latest: std::sync::Mutex::new(None),
            rebuilding: AtomicBool::new(false),
            envelope,
            forward_limits,
            password_limiter,
            assertion_issuer,
        }
    }

    /// Use `limiter` for the local provider's argon2 verifications instead of
    /// one sized by `auth.password_verify_concurrency` (a test holds its
    /// permits to observe whether a verification runs).
    pub fn with_password_limiter(mut self, limiter: Arc<PasswordHashLimiter>) -> Self {
        self.password_limiter = limiter;
        self
    }

    /// Use `max_overdue` instead of [`MAX_OVERDUE`] (a test does not wait that
    /// long).
    pub fn with_max_overdue(mut self, max_overdue: Duration) -> Self {
        self.max_overdue = max_overdue;
        self
    }

    /// The current snapshot (cached within TTL; rebuilt from the DB after).
    /// Callers that wait for the same rebuild share its failure: each trying
    /// again in turn would queue them for a connection timeout apiece.
    pub async fn snapshot(&self) -> anyhow::Result<Arc<RealmSnapshot>> {
        let asked = Instant::now();
        if let Some(s) = self.snapshot.read().await.as_ref() {
            if s.built_at.elapsed() < self.ttl {
                return Ok(s.clone());
            }
        }
        let mut slot = self.snapshot.write().await;
        // Double-check: another task may have rebuilt while we waited.
        if let Some(s) = slot.as_ref() {
            if s.built_at.elapsed() < self.ttl {
                return Ok(s.clone());
            }
        }
        if self.last_failure().is_some_and(|at| at > asked) {
            anyhow::bail!("the realm snapshot rebuild this request waited for failed");
        }
        let snap = match self.build().await {
            Ok(snap) => Arc::new(snap),
            Err(e) => {
                *self
                    .last_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
                return Err(e);
            }
        };
        *slot = Some(snap.clone());
        self.keep_latest(&snap);
        Ok(snap)
    }

    /// The snapshot for a check every request makes (the trusted-header
    /// realms, asked for each request a trusted proxy forwards): the current
    /// one, or, once it is due, the one at hand while a rebuild runs in the
    /// background, so that a slow or unreachable database does not hold up
    /// requests that carry no credentials at all.
    ///
    /// Without a snapshot it waits for one and fails with the rebuild, as
    /// [`Self::snapshot`] does: nobody then knows which realms are enabled,
    /// nor whether any is. Past [`MAX_OVERDUE`] after its TTL, the one at hand
    /// no longer serves unseen:
    ///
    /// * with an enabled trusted-header realm, it is as good as none;
    /// * without one, it serves only once a rebuild failed, and then for as
    ///   long as they fail: an outage does not refuse the requests of an
    ///   installation without such a realm (#607). A realm enabled on another
    ///   instance meanwhile is not known here until the table can be read, and
    ///   its headers are ignored that long. After a recent failure the rebuild
    ///   runs in the background, so that requests do not each wait for a
    ///   connection.
    ///
    /// Only the trusted-header realms of the answer are current: a write to
    /// another realm may have been made here since ([`Self::written`]).
    pub async fn current_or_stale(self: &Arc<Self>) -> anyhow::Result<Arc<RealmSnapshot>> {
        let Some(held) = self.at_hand() else {
            return self.snapshot().await;
        };
        let age = held.built_at.elapsed();
        if age < self.ttl {
            return Ok(held);
        }
        let failed_recently = self
            .last_failure()
            .is_some_and(|at| at.elapsed() < self.max_overdue);
        if age < self.ttl + self.max_overdue || (failed_recently && !held.enables_trusted_header())
        {
            self.rebuild_in_background();
            return Ok(held);
        }
        match self.snapshot().await {
            Ok(snap) => Ok(snap),
            // Asked again: a trusted-header realm may have been written here
            // during the wait, which voids what `held` knew.
            Err(e) => self
                .at_hand()
                .filter(|s| !s.enables_trusted_header())
                .ok_or(e),
        }
    }

    /// Start a rebuild, unless one started here still runs.
    fn rebuild_in_background(self: &Arc<Self>) {
        if self.rebuilding.swap(true, Ordering::AcqRel) {
            return;
        }
        let realms = self.clone();
        tokio::spawn(async move {
            if let Err(e) = realms.snapshot().await {
                tracing::error!(error = %e, "realm snapshot rebuild failed; the previous one stays in use for now");
            }
            realms.rebuilding.store(false, Ordering::Release);
        });
    }

    fn at_hand(&self) -> Option<Arc<RealmSnapshot>> {
        self.latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn last_failure(&self) -> Option<Instant> {
        *self
            .last_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn keep_latest(&self, snap: &Arc<RealmSnapshot>) {
        *self
            .latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snap.clone());
    }

    /// A snapshot built after `seen`, for a caller holding a credential issued
    /// under a realm configuration `seen` does not have. Realm edits drop only
    /// the snapshot of the instance that took them, so another instance may
    /// already issue credentials under a configuration `seen` predates.
    ///
    /// Callers that saw the same snapshot share one rebuild. Such rebuilds run
    /// at most once per [`MIN_REFRESH_INTERVAL`]; within it the current
    /// snapshot is returned, so credentials that match no configuration cost
    /// no more than that.
    pub async fn refreshed(&self, seen: &Arc<RealmSnapshot>) -> anyhow::Result<Arc<RealmSnapshot>> {
        let mut slot = self.snapshot.write().await;
        if let Some(current) = slot.as_ref() {
            if current.built_at > seen.built_at && current.built_at.elapsed() < self.ttl {
                return Ok(current.clone());
            }
            let recent = self
                .last_refresh
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some_and(|at| at.elapsed() < MIN_REFRESH_INTERVAL);
            if recent {
                return Ok(current.clone());
            }
        }
        let snap = Arc::new(self.build().await?);
        *self
            .last_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
        *slot = Some(snap.clone());
        self.keep_latest(&snap);
        Ok(snap)
    }

    /// Drop the cached snapshot (after a realm write of any kind).
    pub async fn invalidate(&self) {
        self.drop_snapshot(false).await;
    }

    /// Drop the cached snapshot after an admin write to `realm` (created,
    /// updated or deleted).
    ///
    /// A write to a realm of another kind enables no trusted-header realm. So
    /// a snapshot without one stays at hand for [`Self::current_or_stale`],
    /// as old as it is, and an unreachable database does not refuse requests
    /// no realm could name (#607).
    pub async fn written(&self, realm: &AuthRealm) {
        self.drop_snapshot(realm.kind != KIND_TRUSTED_HEADER).await;
    }

    /// Drop the cached snapshot after an admin reordered the realms, which
    /// enables none (see [`Self::written`]).
    pub async fn reordered(&self) {
        self.drop_snapshot(true).await;
    }

    /// Drop the cached snapshot. With `keep_without_trusted_header`, one with
    /// no enabled trusted-header realm stays for [`Self::current_or_stale`].
    async fn drop_snapshot(&self, keep_without_trusted_header: bool) {
        // Held to the end: a rebuild that read the table before the write
        // stores its snapshot before this drops it, never after.
        let mut slot = self.snapshot.write().await;
        *slot = None;
        let mut latest = self
            .latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !keep_without_trusted_header
            || latest.as_ref().is_some_and(|s| s.enables_trusted_header())
        {
            *latest = None;
        }
    }

    /// Rebuild the snapshot from the realm table.
    async fn build(&self) -> anyhow::Result<RealmSnapshot> {
        let built_at = Instant::now();
        let realms = auth_realm_dao::list_realms(&self.pool).await?;

        // The credential-forwarding providers built, in order, each with
        // whether its realm accepts passwords from clients, and the realm's id.
        let mut forwarding: Vec<(Arc<dyn AuthProvider>, bool, i64)> = Vec::new();
        let mut oidc: Option<OidcRealmRuntime> = None;
        let mut workload: Vec<super::wif::WorkloadIdentityRealm> = Vec::new();
        let mut workload_configured_issuers: Vec<String> = Vec::new();
        let mut trusted_header: Vec<super::trusted_header::TrustedHeaderRealm> = Vec::new();

        // Where the local provider goes (the number of forwarding providers
        // ahead of it), and whether its realm accepts passwords from clients.
        let mut local_at: Option<(usize, bool)> = None;

        for realm in realms.iter().filter(|r| r.enabled) {
            // The logical config (encrypted secrets merged in). A realm whose
            // secrets cannot be decrypted is skipped: fail closed.
            let config = match secret_dao::realm_config(&self.envelope, realm).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(realm = %realm.name, error = %e, "realm secrets unreadable; realm skipped");
                    continue;
                }
            };
            match realm.kind.as_str() {
                // Inserted once the loop knows what follows it.
                KIND_LOCAL => {
                    local_at = local_at.or(Some((
                        forwarding.len(),
                        LocalRealmConfig::of(realm, &config).accepts_clients,
                    )))
                }
                KIND_CRED_FORWARD => match self.build_cred_forward(realm, &config) {
                    Ok((provider, accepts)) => forwarding.push((provider, accepts, realm.id)),
                    // One malformed row must not take down the other realms;
                    // its own logins fail (closed) until an admin fixes it.
                    Err(e) => {
                        tracing::error!(realm = %realm.name, error = %e, "credential-forwarding realm skipped");
                    }
                },
                KIND_OIDC => {
                    if oidc.is_some() {
                        // The admin API refuses a second enabled OIDC realm;
                        // a raw DB write could still create one — first wins.
                        tracing::error!(realm = %realm.name, "second enabled oidc realm ignored (only one oidc realm can be enabled)");
                        continue;
                    }
                    match self.build_oidc(realm, &config) {
                        Ok(rt) => oidc = Some(rt),
                        Err(e) => {
                            tracing::error!(realm = %realm.name, error = %e, "oidc realm skipped");
                        }
                    }
                }
                KIND_WORKLOAD_IDENTITY => {
                    if let Some(issuer) = realm
                        .config
                        .get("issuer")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .map(|issuer| issuer.trim_end_matches('/'))
                        .filter(|issuer| !issuer.is_empty())
                    {
                        workload_configured_issuers.push(issuer.to_string());
                    }
                    match super::wif::WorkloadIdentityRealm::build(realm, &self.cache) {
                        Ok(w) => workload.push(w),
                        // One malformed WIF realm must not take down the others; its
                        // own tokens fail (closed) until an admin fixes it.
                        Err(e) => {
                            tracing::error!(realm = %realm.name, error = %e, "workload_identity realm skipped");
                        }
                    }
                }
                KIND_TRUSTED_HEADER => {
                    match super::trusted_header::TrustedHeaderRealm::build(realm, &config) {
                        Ok(r) => trusted_header.push(r),
                        // Its headers then name nobody: the requests carrying
                        // them go on without its accounts.
                        Err(e) => {
                            tracing::error!(realm = %realm.name, error = %e, "trusted_header realm skipped");
                        }
                    }
                }
                other => {
                    tracing::error!(realm = %realm.name, kind = %other, "unknown realm kind skipped");
                }
            }
        }

        // The browser login's chain: every realm checks its passwords.
        let browser_forwarding: Vec<(Arc<dyn AuthProvider>, bool)> = forwarding
            .iter()
            .map(|(provider, _, _)| (provider.clone(), true))
            .collect();
        let chain = self.password_chain(local_at.map(|(at, _)| (at, true)), &browser_forwarding);
        // The clients' chain: the realms that accept their passwords, and
        // each realm that does not as a reject-only guard of its names, in
        // its place, so that its accounts' passwords stop there and never
        // reach the upstream of a credential-forwarding realm behind it
        // (#647 for the local realm, #756 for a forwarding one). Without any
        // realm that accepts them, the path is off.
        let accepted = local_at.is_some_and(|(_, accepts)| accepts)
            || forwarding.iter().any(|(_, accepts, _)| *accepts);
        let client_chain = if accepted {
            let client_forwarding: Vec<(Arc<dyn AuthProvider>, bool)> = forwarding
                .iter()
                .map(|(provider, accepts, realm_id)| {
                    if *accepts {
                        (provider.clone(), true)
                    } else {
                        let guard: Arc<dyn AuthProvider> = Arc::new(ForwardingRealmGuard::new(
                            provider.id(),
                            *realm_id,
                            self.pool.clone(),
                        ));
                        (guard, false)
                    }
                })
                .collect();
            self.password_chain(local_at, &client_forwarding)
        } else {
            None
        };
        workload_configured_issuers.sort();
        let workload_ambiguous_issuers = workload_configured_issuers
            .windows(2)
            .filter(|pair| pair[0] == pair[1])
            .map(|pair| pair[0].clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        workload_configured_issuers.dedup();

        Ok(RealmSnapshot {
            built_at,
            realms,
            chain,
            client_chain,
            oidc,
            workload,
            workload_configured_issuers,
            workload_ambiguous_issuers,
            trusted_header,
        })
    }

    /// A password chain of the `forwarding` providers, each with whether it
    /// asks an upstream (a [`ForwardingRealmGuard`] does not), with the local
    /// provider inserted after the first `at` of them when `local` is
    /// `Some((at, verifies))` (checking passwords, or
    /// [`LocalPasswordProvider::reject_only`]). `None` when it holds no
    /// provider.
    fn password_chain(
        &self,
        local: Option<(usize, bool)>,
        forwarding: &[(Arc<dyn AuthProvider>, bool)],
    ) -> Option<Arc<Chain>> {
        let mut providers: Vec<Box<dyn AuthProvider>> = forwarding
            .iter()
            .map(|(provider, _)| Box::new(provider.clone()) as Box<dyn AuthProvider>)
            .collect();
        if let Some((at, verifies)) = local {
            // With a forwarding provider after it, names the local store does
            // not own go upstream next, and the local provider need not
            // equalize their timing with a dummy hash. Decided from the
            // providers actually built: a forwarding realm that is skipped
            // (fail closed) makes no upstream call, and neither does a
            // realm's guard, so the local provider must pay the dummy hash
            // itself.
            let provider = LocalPasswordProvider::with_limiter(
                self.pool.clone(),
                self.password_limiter.clone(),
            )
            .forwarding_follows(forwarding[at..].iter().any(|(_, asks)| *asks));
            let provider = if verifies {
                provider
            } else {
                provider.reject_only()
            };
            providers.insert(at, Box::new(provider));
        }
        (!providers.is_empty()).then(|| Arc::new(Chain::new(providers)))
    }

    /// Build the per-realm credential-forwarding provider, with whether the
    /// realm accepts passwords from clients.
    fn build_cred_forward(
        &self,
        realm: &AuthRealm,
        config: &JsonValue,
    ) -> anyhow::Result<(Arc<dyn AuthProvider>, bool)> {
        let cfg: CredForwardRealmConfig =
            serde_json::from_value(config.clone()).map_err(|e| anyhow::anyhow!("config: {e}"))?;
        // Also for rows stored before the https rule: never forward passwords
        // in the clear to a non-loopback host unless the realm says so.
        ssrf::validate_credential_forward_url(&cfg.url, cfg.allow_http)
            .map_err(|e| anyhow::anyhow!("url: {e}"))?;
        let connect_timeout = Duration::from_millis(cfg.connect_timeout_ms);
        let request_timeout = Duration::from_millis(cfg.request_timeout_ms);
        // Never follows redirects: a 3xx is judged (as unavailable) by the
        // provider instead of the page it points at.
        let client = ssrf::credential_forward_client(connect_timeout)
            .map_err(|e| anyhow::anyhow!("build credential-forwarding client: {e}"))?;
        // Realm-scoped: keys the validated-credential cache per realm.
        let provider_id = format!("realm:{}", realm.name);
        // Bind cached verdicts to this exact realm config: after an edit (a
        // new required group or identity_path, another URL, …) every verdict
        // cached under the old config is unreachable, so none outlives the
        // policy that produced it.
        let mut pepper = cfg.key_pepper.clone().into_bytes();
        pepper.push(0);
        pepper.extend_from_slice(&<sha2::Sha256 as sha2::Digest>::digest(
            config.to_string().as_bytes(),
        ));
        let cred_cache = ValidatedCredentialCache::new(
            self.cache.clone(),
            self.pool.clone(),
            CredKeyPepper::new(pepper),
            Duration::from_secs(cfg.positive_ttl_secs),
            Duration::from_secs(cfg.negative_ttl_secs),
        )
        .with_forward_limit(self.forward_limits.for_provider(&provider_id))
        // The request's own timeout normally fires first (and is logged as
        // such); the cache's deadline is the backstop its lease is sized by.
        .with_forward_timeout(request_timeout + Duration::from_secs(1));
        let accepts_clients = cfg.accepts_clients;
        if cfg.captured_password_only {
            // The upstream is no longer asked; the accounts' kept hashes
            // decide, through the same (re-keyed) verdict cache.
            return Ok((
                Arc::new(CapturedPasswordProvider::new(
                    provider_id,
                    realm.id,
                    self.pool.clone(),
                    cred_cache,
                    self.password_limiter.clone(),
                )),
                accepts_clients,
            ));
        }
        let core = forge_core::auth::UpstreamBasicConfig {
            url: cfg.url,
            method: cfg.method.to_ascii_uppercase(),
            success_status: cfg.success_status,
            reject_status: cfg.reject_status,
            connect_timeout,
            request_timeout,
            required_groups: cfg.required_groups,
            groups_path: cfg.groups_path,
            identity_path: cfg.identity_path,
            admin_group: cfg.admin_group,
            provider_id,
            realm_id: Some(realm.id),
            capture_password_hash: cfg.capture_password_hash,
        };
        Ok((
            Arc::new(
                UpstreamBasicProvider::new(core, client, cred_cache)
                    .with_hash_limiter(self.password_limiter.clone()),
            ),
            accepts_clients,
        ))
    }

    /// Build the OIDC login runtime from a realm row.
    fn build_oidc(
        &self,
        realm: &AuthRealm,
        config: &JsonValue,
    ) -> anyhow::Result<OidcRealmRuntime> {
        let cfg: OidcRealmConfig =
            serde_json::from_value(config.clone()).map_err(|e| anyhow::anyhow!("config: {e}"))?;
        let base = self.config.public_base_url();
        let federated = cfg.federated_credential(self.assertion_issuer.issuer());
        let auth = match &federated {
            None => ClientAuth::Secret(cfg.client_secret.clone()),
            Some(credential) => {
                if !credential.issuer.starts_with("https://") {
                    tracing::warn!(
                        realm = %realm.name,
                        issuer = %credential.issuer,
                        "oidc realm authenticates with a federated credential, but the public base \
                         URL forge publishes as its issuer is not https: Entra refuses such an issuer"
                    );
                }
                ClientAuth::Assertion(Arc::new(RealmAssertion {
                    issuer: self.assertion_issuer.clone(),
                    claims: AssertionClaims {
                        issuer: credential.issuer.clone(),
                        subject: credential.subject.clone(),
                        audience: credential.audience.clone(),
                    },
                }))
            }
        };
        // Synthesize the legacy-shaped OidcConfig the runtime builder takes;
        // the redirect URL is always derived from the public base URL.
        let oidc_config = OidcConfig {
            enabled: true,
            issuer: cfg.issuer.clone(),
            client_id: cfg.client_id.clone(),
            client_secret: cfg.client_secret.clone(),
            client_authentication: cfg.client_authentication,
            assertion_audience: cfg.assertion_audience.clone(),
            redirect_url: format!("{base}/auth/oidc/callback"),
            scopes: cfg.scopes.clone(),
            clock_skew_seconds: cfg.clock_skew_seconds,
            allow_private_issuer: cfg.allow_http_issuer,
            username_claim: cfg.username_claim.clone(),
            email_claim: cfg.email_claim.clone(),
            display_name_claim: cfg.display_name_claim.clone(),
            link_existing_by_username: cfg.link_existing_by_username,
            admin_groups: cfg.admin_groups.clone(),
            admin_claim: cfg.admin_claim.clone(),
            required_claims: cfg.required_claims.clone(),
            endpoint_hosts: cfg.endpoint_hosts.clone(),
            removed_session_idle_ttl_seconds: None,
            removed_session_absolute_ttl_seconds: None,
        };
        let runtime = OidcRuntime::build(
            &oidc_config,
            cfg.auto_provision,
            cfg.new_account_access.role_name(),
            auth,
            self.settings.sessions().clone(),
            &base,
            self.cache.clone(),
        )?;
        Ok(OidcRealmRuntime {
            realm_name: realm.name.clone(),
            label: cfg
                .button_label
                .clone()
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| realm.name.clone()),
            login_domains: cfg
                .login_domains
                .iter()
                .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect(),
            federated: federated.is_some(),
            runtime,
        })
    }
}

/// The wire Basic source asks here for the current password chain (the chain
/// follows runtime realm edits). Fail-closed: a snapshot error reports
/// "no chain", which denies the password path without touching token/anon
/// handling.
#[async_trait::async_trait]
impl ChainSource for RealmAuth {
    async fn password_chain(&self) -> Result<Option<Arc<Chain>>, ChainUnavailable> {
        match self.snapshot().await {
            Ok(s) => Ok(s.client_chain.clone()),
            Err(e) => {
                tracing::error!(error = %e, "realm snapshot failed; password path denied");
                Err(ChainUnavailable)
            }
        }
    }
}

// ─── legacy-config import (seed with drift detection) ───────────────────────

/// Prefix of the current seed-marker format (see [`seed_fingerprint`]).
const SEED_FINGERPRINT_V2: &str = "v2:";

/// Fingerprint a seeded realm config: sha256 hex (via the token hasher) of
/// its canonical serde_json form **without its secret keys**. Used to detect
/// whether a seeded realm row has been modified since the last import.
///
/// The secrets are left out because the marker is stored in plaintext in
/// `forge_setting` next to the plaintext `auth_realm.config`: a hash over the
/// whole document let anyone with a database dump test guesses for an
/// encrypted `client_secret` / `key_pepper` offline. A secret changed
/// through the admin API is caught by [`forget_seed`] instead, which drops
/// the marker.
fn seed_fingerprint(kind: &str, config: &JsonValue) -> String {
    let mut doc = config.clone();
    if let JsonValue::Object(map) = &mut doc {
        for key in secret_keys(kind) {
            map.remove(*key);
        }
    }
    format!(
        "{SEED_FINGERPRINT_V2}{}",
        forge_core::auth::token::hash_token(&doc.to_string())
    )
}

/// The `forge_setting` key holding the seed fingerprint for a realm kind.
fn seed_fingerprint_key(kind: &str) -> String {
    format!("auth_realm_seed_{kind}")
}

/// The realm row a legacy config block of `kind` is imported into.
fn seed_name(kind: &str) -> Option<&'static str> {
    match kind {
        KIND_CRED_FORWARD => Some("upstream-basic"),
        KIND_OIDC => Some("oidc"),
        _ => None,
    }
}

/// Record that `realm` is about to be changed through the admin API: when it
/// is the row a legacy config block was imported into, drop the seed marker,
/// so the block no longer re-applies over the change (the database is the
/// authority from now on). Call it before the write: if the write then
/// fails, the block merely stops re-applying.
pub async fn forget_seed(pool: &PgPool, realm: &forge_db::model::AuthRealm) -> sqlx::Result<()> {
    if seed_name(&realm.kind) == Some(realm.name.as_str()) {
        authz_dao::delete_setting(pool, &seed_fingerprint_key(&realm.kind)).await?;
    }
    Ok(())
}

/// Import the legacy `[oidc]` / `[auth.upstream_basic]` TOML blocks into
/// `auth_realm` rows.
///
/// Semantics ("config-as-seed with drift detection"):
/// * **First boot** (no realm of the kind): insert a realm row from the block
///   and record a fingerprint of the seeded config in `forge_setting`.
/// * **Later boots with the block still present**: if the seeded row's config
///   still matches the recorded fingerprint and nobody edited it through the
///   admin API, a *changed* block re-applies — operators who manage forge
///   purely through TOML keep working the way they always did. The moment the
///   row's config is edited via the API the marker is dropped
///   ([`forget_seed`]) and the TOML block stops clobbering it (the database
///   is the authority). The fingerprint covers the non-secret fields only
///   ([`seed_fingerprint`]).
/// * A renamed/deleted seeded row is left alone (the operator took over).
/// * No block sets an `oidc` realm's `auto_provision` (#313): the seed creates
///   the realm with it on, the default, and a re-apply keeps the stored value.
/// * An `[auth.upstream_basic]` realm goes in at its slot in `[auth]
///   providers`, an `[oidc]` one after the last realm. When another realm
///   holds the slot, say one created through the admin API, it goes after the
///   last realm too, and a warning names the realm holding the slot.
///
/// The one-shot `forge_setting` marker [`REALMS_SEEDED_KEY`] gates only the
/// initial `local`-realm priority adjustment (which must not fight later
/// manual reorders). When another realm holds `local`'s slot, `local` stays
/// where it is.
///
/// Seeded secrets are sealed with `envelope` like admin writes, and the
/// drift fingerprint is taken over the *logical* config.
pub async fn seed_auth_realms(
    config: &Config,
    pool: &PgPool,
    envelope: &EnvelopeService,
) -> anyhow::Result<()> {
    let first_import =
        authz_dao::get_setting(pool, REALMS_SEEDED_KEY).await? != Some("true".to_string());

    // Priority slots follow the configured provider order: (index + 1) * 10.
    let slot = |idx: usize| ((idx + 1) * 10) as i32;
    let provider_idx = |id: &str| config.auth.providers.iter().position(|p| p == id);

    if first_import {
        // The schema seeds the built-in local row at priority 10;
        // move it to its configured slot when the order says otherwise.
        let desired = provider_idx("local-password").map(slot).unwrap_or(10);
        move_local_realm(pool, desired).await?;
    }

    if let Some(ub) = config.auth.upstream_basic.as_ref().filter(|u| u.enabled) {
        let cfg = CredForwardRealmConfig {
            url: ub.url.clone(),
            method: ub.method.to_ascii_uppercase(),
            success_status: ub.success_status.clone(),
            reject_status: ub.reject_status.clone(),
            connect_timeout_ms: ub.connect_timeout_ms,
            request_timeout_ms: ub.request_timeout_ms,
            required_groups: ub.required_groups.clone(),
            groups_path: ub.groups_path.clone(),
            identity_path: ub.identity_path.clone(),
            allow_http: ub.allow_http,
            admin_group: ub.admin_group.clone(),
            auto_provision: None,
            capture_password_hash: false,
            captured_password_only: false,
            accepts_clients: true,
            positive_ttl_secs: ub.cache.positive_ttl_secs,
            negative_ttl_secs: ub.cache.negative_ttl_secs,
            key_pepper: ub.cache.key_pepper.clone(),
        };
        let priority = provider_idx("upstream-basic").map(slot).unwrap_or(20);
        apply_seed(
            pool,
            envelope,
            KIND_CRED_FORWARD,
            Some(priority),
            serde_json::to_value(&cfg).expect("serializable"),
        )
        .await?;
    }

    if let Some(o) = config.oidc.as_ref().filter(|o| o.enabled) {
        let federated = o.client_authentication == ClientAuthentication::FederatedCredential;
        let cfg = OidcRealmConfig {
            issuer: o.issuer.clone(),
            client_id: o.client_id.clone(),
            // Never kept for a federated credential (see `validate_config`).
            client_secret: if federated {
                String::new()
            } else {
                o.client_secret.clone()
            },
            client_authentication: o.client_authentication,
            assertion_audience: o
                .assertion_audience
                .as_deref()
                .map(str::trim)
                .filter(|audience| !audience.is_empty())
                .map(str::to_string),
            scopes: o.scopes.clone(),
            clock_skew_seconds: o.clock_skew_seconds,
            allow_http_issuer: o.allow_private_issuer,
            username_claim: o.username_claim.clone(),
            email_claim: o.email_claim.clone(),
            display_name_claim: o.display_name_claim.clone(),
            // The realm's own: a re-apply keeps the stored value (`apply_seed`).
            auto_provision: true,
            new_account_access: NewAccountAccess::default(),
            link_existing_by_username: o.link_existing_by_username,
            admin_groups: o.admin_groups.clone(),
            admin_claim: o.admin_claim.clone(),
            required_claims: o.required_claims.clone(),
            login_domains: Vec::new(),
            button_label: None,
            endpoint_hosts: normalize_endpoint_hosts(&o.endpoint_hosts)
                .map_err(anyhow::Error::msg)?,
        };
        apply_seed(
            pool,
            envelope,
            KIND_OIDC,
            None,
            serde_json::to_value(&cfg).expect("serializable"),
        )
        .await?;
    }

    if first_import {
        authz_dao::set_setting(pool, REALMS_SEEDED_KEY, "true").await?;
    }
    Ok(())
}

/// Move the built-in `local` realm to `priority`, its slot in the configured
/// order, unless another realm holds that slot: then `local` stays where it
/// is. The slot is checked under the lock realm creates take, so none takes it
/// before the move.
async fn move_local_realm(pool: &PgPool, priority: i32) -> anyhow::Result<()> {
    let mut tx = forge_db::begin(pool).await?;
    auth_realm_dao::lock_priorities(&mut tx).await?;
    let local = auth_realm_dao::find_realm_by_name(&mut *tx, "local").await?;
    if let Some(local) = local.filter(|local| local.priority != priority) {
        match auth_realm_dao::find_realm_by_priority(&mut *tx, priority).await? {
            Some(holder) => tracing::warn!(
                realm = %local.name,
                slot = priority,
                held_by = %holder.name,
                priority = local.priority,
                "the local realm's slot in the configured order is taken; \
                 it stays where it is (reorder under Admin → Authentication)"
            ),
            None => {
                auth_realm_dao::update_realm(
                    &mut *tx,
                    local.id,
                    forge_db::auth_realm_dao::AuthRealmUpdate {
                        name: local.name,
                        enabled: local.enabled,
                        priority,
                        config: local.config,
                    },
                )
                .await?;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Insert or fingerprint-refresh one seeded realm row (see
/// [`seed_auth_realms`] for the drift-detection contract). A missing row
/// goes in at `priority`, or after the last realm when `None`.
async fn apply_seed(
    pool: &PgPool,
    envelope: &EnvelopeService,
    kind: &str,
    priority: Option<i32>,
    config: JsonValue,
) -> anyhow::Result<()> {
    let name = seed_name(kind).expect("a seeded realm kind");
    let key = seed_fingerprint_key(kind);

    match auth_realm_dao::find_realm_by_name(pool, name).await? {
        None => {
            // No seeded row (first boot, or the operator deleted/renamed it).
            // Only insert when the kind is absent entirely — an operator who
            // renamed the row or created their own realm of this kind has
            // taken over and the TOML block is ignored.
            if !auth_realm_dao::kind_exists(pool, kind).await? {
                let fingerprint = seed_fingerprint(kind, &config);
                // Checked again under the lock the insert takes: an instance
                // booting at the same time may have imported the block in the
                // meantime. That instance records the marker.
                let seeded = secret_dao::seed_realm_with_secrets(
                    pool,
                    envelope,
                    kind,
                    name,
                    priority,
                    &config,
                    secret_keys(kind),
                )
                .await?;
                if seeded.is_some() {
                    authz_dao::set_setting(pool, &key, &fingerprint).await?;
                    tracing::info!(realm = %name, %kind, "imported legacy config into auth_realm");
                }
            }
        }
        Some(existing) if existing.kind == kind => {
            // Compare the logical config (encrypted secrets merged in). If the
            // secrets cannot be read here, leave the row alone.
            let Ok(existing_config) = secret_dao::realm_config(envelope, &existing).await else {
                tracing::warn!(realm = %name, "seeded realm secrets unreadable; skipping re-apply");
                return Ok(());
            };
            let Some(last_seed) = authz_dao::get_setting(pool, &key).await? else {
                return Ok(());
            };
            // The marker this boot may still re-apply under. An admin edit
            // drops the marker before it writes ([`forget_seed`]), so every
            // write below is a compare-and-set against it: a seed racing an
            // edit backs off instead of re-creating the marker over it.
            if !last_seed.starts_with(SEED_FINGERPRINT_V2) {
                // A marker in another format (pre-release builds hashed the
                // secrets too) counts as an edited row's: it is dropped, and
                // the block no longer re-applies.
                authz_dao::delete_setting(pool, &key).await?;
                return Ok(());
            }
            if last_seed != seed_fingerprint(kind, &existing_config) {
                return Ok(());
            }
            let marker = last_seed;
            // The block sets neither `auto_provision` nor
            // `new_account_access`: the realm keeps its own.
            let mut config = config;
            if kind == KIND_OIDC {
                for key in ["auto_provision", "new_account_access"] {
                    if let (Some(map), Some(kept)) =
                        (config.as_object_mut(), existing_config.get(key))
                    {
                        map.insert(key.to_string(), kept.clone());
                    }
                }
            }
            if existing_config == config {
                return Ok(());
            }
            // The marker covers the config as written, the kept value
            // included: the next boot compares it with the row.
            let fingerprint = seed_fingerprint(kind, &config);
            // The row is written only while it is still the one compared
            // above, and the marker only while it is still `marker`.
            let mut tx = forge_db::begin(pool).await?;
            let applied = secret_dao::update_realm_with_secrets_if_unchanged(
                &mut tx,
                envelope,
                &existing,
                forge_db::auth_realm_dao::AuthRealmUpdate {
                    name: existing.name.clone(),
                    enabled: existing.enabled,
                    priority: existing.priority,
                    config,
                },
                secret_keys(kind),
            )
            .await?
            .is_some()
                && authz_dao::replace_setting(&mut *tx, &key, &marker, &fingerprint).await?;
            if applied {
                if kind == KIND_WORKLOAD_IDENTITY {
                    forge_db::workload_api_key_dao::revoke_realm(&mut tx, existing.id).await?;
                }
                tx.commit().await?;
                tracing::info!(realm = %name, %kind, "re-applied changed legacy config (row unmodified since seed)");
            } else {
                tx.rollback().await?;
                tracing::info!(realm = %name, %kind, "seeded realm changed while its legacy config was re-applied; left as is");
            }
        }
        Some(_) => {
            // A realm with the seed name but a different kind: operator-made;
            // never touch it.
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cred_forward_config_validates_and_normalizes() {
        let ok = validate_config(
            KIND_CRED_FORWARD,
            &json!({"url": "https://nexus.internal/status", "key_pepper": "p3pper"}),
        )
        .expect("valid");
        // Defaults filled in by normalization.
        assert_eq!(ok["method"], "GET");
        assert_eq!(ok["success_status"], json!([200]));
        assert_eq!(ok["positive_ttl_secs"], 300);

        // Loopback/private upstream URLs are fine; bad scheme is not.
        assert!(validate_config(
            KIND_CRED_FORWARD,
            &json!({"url": "http://127.0.0.1:8081/s", "key_pepper": "p"}),
        )
        .is_ok());
        // Passwords go there: plain http to another host needs allow_http.
        assert!(validate_config(
            KIND_CRED_FORWARD,
            &json!({"url": "http://nexus.internal/s", "key_pepper": "p"}),
        )
        .is_err());
        let allowed = validate_config(
            KIND_CRED_FORWARD,
            &json!({"url": "http://nexus.internal/s", "key_pepper": "p", "allow_http": true}),
        )
        .expect("explicitly allowed");
        assert_eq!(allowed["allow_http"], true);
        assert!(validate_config(
            KIND_CRED_FORWARD,
            &json!({"url": "ftp://x/s", "key_pepper": "p"}),
        )
        .is_err());
        // Missing pepper / groups_path inconsistency rejected.
        assert!(validate_config(KIND_CRED_FORWARD, &json!({"url": "https://x/s"})).is_err());
        assert!(validate_config(
            KIND_CRED_FORWARD,
            &json!({"url": "https://x/s", "key_pepper": "p", "required_groups": ["g"]}),
        )
        .is_err());
    }

    #[test]
    fn kept_password_options_validate() {
        let base = json!({"url": "https://nexus.internal/status", "key_pepper": "p"});
        let with = |extra: serde_json::Value| {
            let mut config = base.clone();
            config
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            validate_config(KIND_CRED_FORWARD, &config)
        };
        // Off by default, and then absent from the stored document.
        let plain = with(json!({})).unwrap();
        assert!(plain.get("capture_password_hash").is_none());
        assert!(plain.get("captured_password_only").is_none());
        // The key the database fences a kept hash on.
        let keep = with(json!({"capture_password_hash": true})).unwrap();
        assert_eq!(
            keep[forge_db::user_dao::CAPTURE_PASSWORD_HASH_KEY],
            json!(true)
        );
        // Stopping forwarding needs the hashes to be kept.
        let err = with(json!({"captured_password_only": true})).unwrap_err();
        assert!(err.contains("capture_password_hash"), "{err}");
        let only =
            with(json!({"capture_password_hash": true, "captured_password_only": true})).unwrap();
        assert_eq!(only["captured_password_only"], json!(true));
    }

    #[test]
    fn realm_configs_refuse_unknown_keys_but_not_secret_markers() {
        let cred = json!({"url": "https://nexus.internal/status", "key_pepper": "p"});
        let oidc = json!({
            "issuer": "https://login.microsoftonline.com/tid/v2.0",
            "client_id": "cid",
            "client_secret": "shh",
        });
        for (kind, base, typo) in [
            (KIND_CRED_FORWARD, &cred, "identity_pth"),
            (KIND_CRED_FORWARD, &cred, "required_group"),
            (KIND_CRED_FORWARD, &cred, "autoprovision"),
            (KIND_OIDC, &oidc, "required_claim"),
            (KIND_OIDC, &oidc, "auto_provison"),
        ] {
            let mut config = base.clone();
            config[typo] = json!("x");
            let err = validate_config(kind, &config).expect_err(typo);
            assert!(err.contains(&format!("unknown field `{typo}`")), "{err}");
        }
        // The redaction markers are dropped, not refused, and never stored.
        let mut echoed = cred.clone();
        echoed["key_pepper_set"] = json!(true);
        let ok = validate_config(KIND_CRED_FORWARD, &echoed).expect("marker dropped");
        assert!(ok.get("key_pepper_set").is_none());
        let mut echoed = oidc.clone();
        echoed["client_secret_set"] = json!(true);
        assert!(validate_config(KIND_OIDC, &echoed).is_ok());
    }

    #[test]
    fn oidc_endpoint_hosts_are_host_names_and_normalized() {
        let mut config = json!({
            "issuer": "https://accounts.google.com",
            "client_id": "cid",
            "client_secret": "shh",
            "endpoint_hosts": [" OAuth2.googleapis.com ", "www.googleapis.com"],
        });
        let ok = validate_config(KIND_OIDC, &config).expect("valid");
        assert_eq!(
            ok["endpoint_hosts"],
            json!(["oauth2.googleapis.com", "www.googleapis.com"])
        );
        for bad in [
            "https://oauth2.googleapis.com",
            "host:443",
            "host/path",
            "",
            "*.googleapis.com",
        ] {
            config["endpoint_hosts"] = json!([bad]);
            assert!(validate_config(KIND_OIDC, &config).is_err(), "{bad:?}");
        }
        // Absent stays absent in the stored document.
        config.as_object_mut().unwrap().remove("endpoint_hosts");
        let ok = validate_config(KIND_OIDC, &config).expect("valid");
        assert!(ok.get("endpoint_hosts").is_none());
    }

    #[test]
    fn oidc_config_validates_issuer_and_secrets() {
        let base = json!({
            "issuer": "https://login.microsoftonline.com/tid/v2.0",
            "client_id": "cid",
            "client_secret": "shh",
        });
        let ok = validate_config(KIND_OIDC, &base).expect("valid");
        assert_eq!(ok["username_claim"], "preferred_username");

        // http issuer requires the dev opt-in.
        let mut http = base.clone();
        http["issuer"] = json!("http://idp.test/v2.0");
        assert!(validate_config(KIND_OIDC, &http).is_err());
        http["allow_http_issuer"] = json!(true);
        assert!(validate_config(KIND_OIDC, &http).is_ok());

        // Missing secret rejected.
        let mut nosecret = base.clone();
        nosecret["client_secret"] = json!("");
        assert!(validate_config(KIND_OIDC, &nosecret).is_err());
    }

    #[test]
    fn a_federated_credential_oidc_realm_keeps_no_secret_and_names_its_credential() {
        let config = validate_config(
            KIND_OIDC,
            &json!({
                "issuer": "https://login.microsoftonline.com/tenant/v2.0/",
                "client_id": "app",
                "client_authentication": "federated_credential",
                "client_secret": "nothing sends it",
                "assertion_audience": "  ",
            }),
        )
        .expect("valid without a secret");
        assert!(config.get("client_secret").is_none(), "{config}");
        assert!(config.get("assertion_audience").is_none(), "{config}");
        assert_eq!(
            config["client_authentication"],
            json!("federated_credential")
        );
        assert_eq!(
            redact_config(KIND_OIDC, &config)["client_secret_set"],
            json!(false)
        );
        assert_eq!(
            federated_credential(KIND_OIDC, &config, "https://forge.example/"),
            Some(FederatedCredential {
                issuer: "https://forge.example".into(),
                subject: "app@https://login.microsoftonline.com/tenant/v2.0".into(),
                audience: "api://AzureADTokenExchange".into(),
            })
        );

        // A client-secret realm is stored exactly as before.
        let secret = validate_config(
            KIND_OIDC,
            &json!({"issuer": "https://idp.example", "client_id": "c", "client_secret": "s"}),
        )
        .unwrap();
        assert!(secret.get("client_authentication").is_none(), "{secret}");
        assert!(secret.get("assertion_audience").is_none(), "{secret}");
        assert!(federated_credential(KIND_OIDC, &secret, "https://forge.example").is_none());
        assert!(
            federated_credential(KIND_CRED_FORWARD, &config, "https://forge.example").is_none()
        );

        assert!(validate_config(
            KIND_OIDC,
            &json!({"issuer": "https://idp.example", "client_id": "c", "client_authentication": "certificate"}),
        )
        .is_err());
    }

    #[test]
    fn local_config_takes_its_flag_and_workload_identity_validates() {
        // The local realm's config is whether it accepts passwords from
        // clients (off until set); any other key is refused.
        for (config, accepts) in [
            (json!({}), false),
            (json!({"accept_client_passwords": true}), true),
            (json!({"accept_client_passwords": false}), false),
        ] {
            assert_eq!(
                validate_config(KIND_LOCAL, &config).unwrap(),
                json!({ "accept_client_passwords": accepts })
            );
        }
        assert!(validate_config(KIND_LOCAL, &json!({"anything": 1})).is_err());
        // A credential-forwarding realm accepts them until set.
        let forwarding = validate_config(
            KIND_CRED_FORWARD,
            &json!({"url": "https://nexus.example/status", "key_pepper": "p"}),
        )
        .unwrap();
        assert_eq!(forwarding["accept_client_passwords"], true);
        // workload_identity validates through the WIF module:
        // an empty config is rejected (no issuer/audiences/rules)…
        assert!(validate_config(KIND_WORKLOAD_IDENTITY, &json!({})).is_err());
        // …and a complete one is accepted.
        assert!(validate_config(
            KIND_WORKLOAD_IDENTITY,
            &json!({
                "issuer": "https://gitlab.example",
                "allowed_audiences": ["forge"],
                "rules": [{"role": "ci", "conditions": [{"claim": "sub", "any_of": ["s"]}]}],
            }),
        )
        .is_ok());
        assert!(validate_config("nope", &json!({})).is_err());
    }

    #[test]
    fn redaction_strips_secrets_and_marks_presence() {
        let cfg = json!({"url": "https://x/s", "key_pepper": "p3pper"});
        let red = redact_config(KIND_CRED_FORWARD, &cfg);
        assert!(red.get("key_pepper").is_none());
        assert_eq!(red["key_pepper_set"], json!(true));

        let cfg = json!({"issuer": "https://x", "client_id": "c", "client_secret": ""});
        let red = redact_config(KIND_OIDC, &cfg);
        assert!(red.get("client_secret").is_none());
        assert_eq!(red["client_secret_set"], json!(false));
    }

    #[test]
    fn a_trusted_header_secret_is_write_only() {
        let stored = validate_config(
            KIND_TRUSTED_HEADER,
            &json!({
                "username_header": "X-Forwarded-User",
                "secret_header": "X-Forge-Proxy-Secret",
                "secret": "0123456789abcdef0123456789abcdef",
            }),
        )
        .expect("valid");
        let redacted = redact_config(KIND_TRUSTED_HEADER, &stored);
        assert!(redacted.get("secret").is_none());
        assert_eq!(redacted["secret_set"], json!(true));
        // The UI sends the redacted view back: the stored secret is kept.
        let merged = merge_secrets(KIND_TRUSTED_HEADER, &stored, &redacted);
        assert_eq!(merged["secret"], stored["secret"]);
        assert_eq!(validate_config(KIND_TRUSTED_HEADER, &merged), Ok(stored));
    }

    #[test]
    fn oidc_client_secret_is_dropped_when_the_issuer_or_client_changes() {
        let stored = json!({"issuer": "https://idp.example/", "client_id": "forge", "client_secret": "s3cret"});
        // Same issuer (trailing slash aside) and client: the secret is kept.
        let kept = merge_secrets(
            KIND_OIDC,
            &stored,
            &json!({"issuer": "https://idp.example", "client_id": "forge", "client_secret_set": true}),
        );
        assert_eq!(kept["client_secret"], json!("s3cret"));
        // A new issuer or client id must come with a new secret.
        for incoming in [
            json!({"issuer": "https://evil.example", "client_id": "forge"}),
            json!({"issuer": "https://idp.example", "client_id": "other"}),
        ] {
            let merged = merge_secrets(KIND_OIDC, &stored, &incoming);
            assert!(merged.get("client_secret").is_none(), "{incoming}");
            assert!(validate_config(KIND_OIDC, &merged).is_err());
        }
        let supplied = merge_secrets(
            KIND_OIDC,
            &stored,
            &json!({"issuer": "https://evil.example", "client_id": "forge", "client_secret": "new"}),
        );
        assert_eq!(supplied["client_secret"], json!("new"));
    }

    #[test]
    fn merge_keeps_stored_secret_when_omitted_or_blank() {
        let stored = json!({"url": "https://x/s", "key_pepper": "old-secret"});
        // Omitted → kept.
        let merged = merge_secrets(KIND_CRED_FORWARD, &stored, &json!({"url": "https://y/s"}));
        assert_eq!(merged["key_pepper"], "old-secret");
        assert_eq!(merged["url"], "https://y/s");
        // Blank → kept; echoed redaction marker dropped.
        let merged = merge_secrets(
            KIND_CRED_FORWARD,
            &stored,
            &json!({"url": "https://y/s", "key_pepper": "", "key_pepper_set": true}),
        );
        assert_eq!(merged["key_pepper"], "old-secret");
        assert!(merged.get("key_pepper_set").is_none());
        // Provided → replaced.
        let merged = merge_secrets(
            KIND_CRED_FORWARD,
            &stored,
            &json!({"url": "https://y/s", "key_pepper": "new-secret"}),
        );
        assert_eq!(merged["key_pepper"], "new-secret");
    }
}
